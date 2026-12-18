import asyncio
import json
import logging
import time

from . import core, monitor, nodes, openvpn
from .bot import manager as bot
from .db import ex, get_setting, q, q1
from .events import sync_event

log = logging.getLogger("sync")

INTERVAL = 60
SUSPEND_SECONDS = 600
OVER_GRACE = 150
OVER_SINCE: dict[int, float] = {}
LAST_RUN = {"at": 0.0, "took": 0.0}


async def poll_stats(node):
    try:
        res = await nodes.call(node, "GET", "/api/stats")
        return node, res
    except nodes.NodeError as e:
        mark(node, "offline", str(e))
        return node, None


def mark(node, status, error=""):
    if status == "online":
        ex("UPDATE nodes SET status='online', error='', last_seen=? WHERE id=?", (time.time(), node["id"]))
    else:
        ex("UPDATE nodes SET status=?, error=? WHERE id=?", (status, error[:500], node["id"]))


INBOUND_KEYS = ("id", "port", "transport", "sni", "dest", "private_key", "public_key", "short_id", "path",
                "service_name", "protocol", "server_key", "obfs", "cert_pem", "key_pem", "upstream", "extra_users")


def _agent_ok(node, need: str) -> bool:
    v = (json.loads(node.get("info") or "{}").get("version") or "0").split(".")
    try:
        return tuple(int(x) for x in v) >= tuple(int(x) for x in need.split("."))
    except ValueError:
        return False


_PANEL_IPS = {"at": 0.0, "ips": set()}
_LOCK_STATUS = {}


def lock_status(node):
    if node.get("status") != "online":
        return "unknown"
    checked, enabled, key = _LOCK_STATUS.get(node["id"], (0, None, None))
    if (time.monotonic() - checked > 2 * INTERVAL or key != node.get("cert_pem")
            or enabled != (get_setting("hide_node_api", "1") == "1")):
        return "unknown"
    return "verified" if enabled else "disabled"


def _panel_ips() -> set:
    import socket
    from urllib.parse import urlsplit
    try:
        host = urlsplit(core.public_url()).hostname
    except ValueError:
        return set()
    if _PANEL_IPS.get("host") == host and _PANEL_IPS["at"] > time.time() - 30:
        return _PANEL_IPS["ips"]
    ips = set()
    try:
        ips = {a[4][0] for a in socket.getaddrinfo(host, None)} if host else set()
    except OSError:
        pass
    _PANEL_IPS.update(at=time.time(), ips=ips, host=host)
    return ips


def _panel_host() -> str:
    import ipaddress
    from urllib.parse import urlsplit
    try:
        host = urlsplit(core.public_url()).hostname or ""
    except ValueError:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        return host.lower()


def desired_state(node, users) -> dict:
    vpns = q("SELECT * FROM vpns WHERE node_id=? AND enabled=1", (node["id"],))
    if not _agent_ok(node, "1.1.0"):
        vpns = [v for v in vpns if (v.get("protocol") or "vless") == "vless"]
    if not _agent_ok(node, "1.3.0"):
        vpns = [v for v in vpns if not v.get("upstream_id") and v.get("dest") != "self"]
    out = []
    for v in vpns:
        if v.get("upstream_id"):
            up = q1("""SELECT u.*, n.host AS n_host, n.info AS n_info FROM vpns u JOIN nodes n ON n.id=u.node_id
                       WHERE u.id=? AND u.enabled=1""", (v["upstream_id"],))
            if not up or not v.get("bridge_uuid") or not _agent_ok({"info": up["n_info"]}, "1.3.0"):
                continue
            v = {**v, "upstream": core.client_outbound({"uuid": v["bridge_uuid"]}, up,
                                                       core._host({"host": up["n_host"]}).strip("[]"), "up")}
        bridges = q("SELECT id, bridge_uuid FROM vpns WHERE upstream_id=? AND enabled=1 AND bridge_uuid!=''", (v["id"],))
        if bridges:
            v = {**v, "extra_users": [[f"b{b['id']}", b["bridge_uuid"]] for b in bridges]}
        out.append(v)
    vpns = out
    socks = ({"port": int(node["socks_port"]), "user": node["socks_user"], "pass": node["socks_pass"]}
             if node.get("socks_port") and node.get("socks_pass") and _agent_ok(node, "1.2.3") else None)
    mtproto = None
    if node.get("mt_port") and node.get("mt_key") and _agent_ok(node, "1.7.0"):
        mtproto = {"port": int(node["mt_port"]), "domain": node.get("mt_domain") or "",
                   "users": {f"u{u['id']}": core.mt_secret(node, u) for u in users}}
    return {
        **({"openvpn": openvpn.desired(node["id"])} if _agent_ok(node, "2.0.0") else {}),
        "mtproto": mtproto,
        "api_lock": get_setting("hide_node_api", "1") == "1",
        "panel_ips": sorted(_panel_ips()),
        "panel_host": _panel_host(),
        "panel_url": core.public_url(),
        "socks": socks,
        "inbounds": [{k: (v.get(k) or ("vless" if k == "protocol" else "")) if k not in ("id", "port") else v[k]
                      for k in INBOUND_KEYS} for v in vpns],
        "users": [{"email": f"u{u['id']}", "uuid": u["uuid"], "block_torrent": bool(u["block_torrent"])}
                  for u in users],
    }


_NODE_LOCKS = {}


def node_lock(nid: int):
    return _NODE_LOCKS.setdefault(nid, asyncio.Lock())


def ovpn_result(sent, result):
    if not isinstance(result, dict) or result.get("ok") is not True:
        detail = result.get("error") if isinstance(result, dict) else None
        return str(detail or "Узел не подтвердил OpenVPN")[:250]
    reports = result.get("networks")
    if not isinstance(reports, list) or len(reports) != len(sent):
        return "Неполный ответ OpenVPN"
    expected = {net["id"]: {d["id"] for d in net["devices"]} for net in sent}
    for report in reports:
        if not isinstance(report, dict) or type(report.get("id")) is not int or report["id"] not in expected:
            return "Неизвестная сеть в ответе OpenVPN"
        devices = expected.pop(report["id"])
        online = report.get("online")
        if (type(report.get("sessions_known")) is not bool or not isinstance(online, list)
                or any(type(i) is not int or i not in devices for i in online)):
            return "Некорректный список сессий OpenVPN"
    return ""


async def push_state(node, users, force=False, *, retry=False):
    nid = node["id"]
    async with node_lock(nid):
        # A queued background sync must not re-enable a device revoked while it waited.
        if "cert_pem" in node:
            fresh = q1("SELECT * FROM nodes WHERE id=?", (nid,))
            if not fresh or fresh["cert_pem"] != node["cert_pem"]:
                return None if retry else "Сервер изменился"
            if retry and (fresh["status"] != "offline" or fresh["api_key"] != node["api_key"]):
                return None
            node, users = fresh, active_users()
        state = desired_state(node, users)
        if force:
            state["force"] = True
        sent = state.get("openvpn")
        try:
            result = await nodes.call(node, "PUT", "/api/state", state, timeout=90 if sent else 40)
        except nodes.NodeError as exc:
            _LOCK_STATUS.pop(nid, None)
            if sent is not None:
                openvpn.acknowledge(nid, sent, False, "Нет подтверждения от сервера")
            mark(node, "error" if "Xray" in str(exc) else "offline", str(exc))
            return str(exc)
        _LOCK_STATUS.pop(nid, None)
        if not isinstance(result, dict):
            result = {}
        reason = ""
        if result.get("api_lock_error") or result.get("api_lock_verified") is not state["api_lock"]:
            reason = ("Work API: проверьте iptables и ip6tables" if result.get("api_lock_error")
                      else "Work API: нет подтверждения правил. Обновите work до 1.7.5 или новее")
        else:
            _LOCK_STATUS[nid] = (time.monotonic(), state["api_lock"], node.get("cert_pem"))
        if sent is not None:
            report = result.get("openvpn")
            reason = reason or ovpn_result(sent, report)
            if not reason and sent != openvpn.desired(nid):
                reason = "Конфигурация OpenVPN изменилась во время синхронизации"
                sync_event().set()
            openvpn.acknowledge(nid, sent, not reason, reason, networks=report["networks"] if not reason else None)
        elif openvpn.node_busy(nid):
            reason = reason or "Для OpenVPN требуется work 2.0.0 или новее"
            openvpn.acknowledge(nid, openvpn.desired(nid), False, reason)
        mark(node, "error" if reason else "online", reason)
        return reason or None


def active_users():
    now = time.time()
    return [u for u in q("SELECT * FROM users") if core.user_status(u, now) == "active"]


async def retry_startup(node):
    try:
        for delay in (2, 5, 10):
            await asyncio.sleep(delay)
            if not await push_state(node, [], retry=True):
                break
    except Exception:
        log.exception("startup sync failed for node %s", node["id"])


async def sync_all(startup_tasks=None):
    t0 = time.time()
    all_nodes = q("SELECT * FROM nodes")

    results = await asyncio.gather(*(poll_stats(n) for n in all_nodes))
    traffic, online = {}, {}
    try:
        await monitor.observe(results)
    except Exception:
        log.exception("monitor")
    for _node, res in results:
        if not res:
            continue
        info = json.loads(_node.get("info") or "{}")
        if res.get("version") and (res["version"] != info.get("version") or info.get("updating")):
            info.pop("updating", None)
            info["version"] = res["version"]
            ex("UPDATE nodes SET info=? WHERE id=?", (json.dumps(info), _node["id"]))
        for email, d in (res.get("traffic") or {}).items():
            t = traffic.setdefault(email, [0, 0])
            t[0] += int(d.get("up", 0))
            t[1] += int(d.get("down", 0))
        for email, ips in (res.get("online") or {}).items():
            online.setdefault(email, set()).update(ips)

    for email, (up, down) in traffic.items():
        if email.startswith("u") and email[1:].isdigit():
            ex("UPDATE users SET used_up=used_up+?, used_down=used_down+? WHERE id=?",
               (up, down, int(email[1:])))

    now = time.time()
    users = q("SELECT * FROM users")
    for u in users:
        ips = sorted(online.get(f"u{u['id']}", set()))
        if ips:
            ex("UPDATE users SET online_ips=?, online_at=? WHERE id=?", (json.dumps(ips), now, u["id"]))
        elif u["online_ips"] != "[]":
            ex("UPDATE users SET online_ips='[]' WHERE id=?", (u["id"],))
        over = bool(u["device_limit"] and len(ips) > u["device_limit"] and core.user_status(u, now) == "active"
                    and get_setting("device_mode", "ip") != "hwid")
        if not over:
            OVER_SINCE.pop(u["id"], None)
        elif now - OVER_SINCE.setdefault(u["id"], now) >= OVER_GRACE:
            OVER_SINCE.pop(u["id"], None)
            ex("UPDATE users SET suspended_until=? WHERE id=?", (now + SUSPEND_SECONDS, u["id"]))
            en = core.user_lang(u) == "en"
            await bot.notify(u["tg_id"],
                             (f"⚠️ Devices connected: {len(ips)}, allowed: {u['device_limit']}. "
                              f"Access suspended for {SUSPEND_SECONDS // 60} minutes.") if en else
                             (f"⚠️ Подключено устройств: {len(ips)}, разрешено: {u['device_limit']}. "
                              f"Доступ приостановлен на {SUSPEND_SECONDS // 60} минут."))

    reminders = (q("SELECT * FROM users WHERE tg_id IS NOT NULL AND expires_at>0 AND enabled=1 AND forever=0")
                 if bot.bot and bot.sales_enabled() else [])
    for u in reminders:
        left = u["expires_at"] - now
        if 0 < left < 3 * core.DAY and not u["notified_3d"]:
            ex("UPDATE users SET notified_3d=1 WHERE id=?", (u["id"],))
            await bot.notify(u["tg_id"], (f"⏳ Your subscription ends {core.fmt_date(u['expires_at'])}. Renew: /buy")
                             if core.user_lang(u) == "en" else
                             (f"⏳ Подписка заканчивается {core.fmt_date(u['expires_at'])}. Продлить: /buy"))
        elif left <= 0 and not u["notified_exp"]:
            ex("UPDATE users SET notified_exp=1 WHERE id=?", (u["id"],))
            await bot.notify(u["tg_id"], "❌ Your subscription has ended. Renew: /buy" if core.user_lang(u) == "en"
                             else "❌ Подписка закончилась. Продлить: /buy")

    active = [u for u in q("SELECT * FROM users") if core.user_status(u, now) == "active"]

    async def send(node):
        error = await push_state(node, active)
        if error and startup_tasks is not None:
            startup_tasks.append(asyncio.create_task(retry_startup(node)))

    await asyncio.gather(*(send(n) for n in all_nodes))

    LAST_RUN.update(at=time.time(), took=round(time.time() - t0, 2))


async def sync_loop():
    ev = sync_event()
    retries = []
    first = True
    try:
        while True:
            ev.clear()
            try:
                startup_tasks = retries if first else None
                first = False
                await sync_all(startup_tasks)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("sync failed")
            try:
                await asyncio.wait_for(ev.wait(), timeout=INTERVAL)
                await asyncio.sleep(1.5)
            except asyncio.TimeoutError:
                pass
    finally:
        for task in retries:
            task.cancel()
        await asyncio.gather(*retries, return_exceptions=True)
