import asyncio
import math
import contextlib
import base64
import json
import re
import socket
import uuid
import logging
import secrets
import time
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

import hashlib
import hmac
import random

from . import backup, botui, core, devices, growth, monitor, nodes, notices, openvpn, payments, promo, qr, scan, stats, stub, update
from .i18n import LANG, tr
from .bot import manager as bot
from .db import DEFAULT_SETTINGS, ex, get_setting, init_db, prices, q, q1, set_setting, transaction, telegram_enabled
from .events import request_sync
from .legacy_http import active_url
from . import ip_https
from .sync import node_lock, lock_status, LAST_RUN, _agent_ok, active_users, push_state, sync_loop

log = logging.getLogger("panel")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
STATIC = Path(__file__).resolve().parent.parent / "static"
SESSION_TTL = 30 * core.DAY
COOKIE = "vp_s"
FAILS: dict[str, list[float]] = {}

TRANSPORTS = ("tcp", "xhttp", "grpc")
PROTO_LABEL = {"vless": "VLESS", "trojan": "Trojan", "ss": "Shadowsocks", "hy2": "Hysteria2"}
FINGERPRINTS = ("chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized")


class ApiError(Exception):
    def __init__(self, msg, code=400, extra=None):
        super().__init__(msg)
        self.code = code
        self.extra = extra or {}


def ok(data=None, **kw):
    return JSONResponse(data if data is not None else {"ok": True, **kw})


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _sess(tok: str) -> str:
    return hashlib.sha256(("hv-session:" + tok).encode()).hexdigest()


def _cookie_name(request, name):
    return "__Secure-" + name if getattr(request, "scope", {}).get("ip_tls") else name


def current_admin(request: Request):
    tok = request.cookies.get(_cookie_name(request, COOKIE))
    if not tok:
        return None
    s = q1("SELECT * FROM sessions WHERE token=?", (_sess(tok),))
    if not s or s["created"] + SESSION_TTL < time.time():
        return None
    scan.trust(client_ip(request))
    return q1("SELECT id, username FROM admins WHERE id=?", (s["admin_id"],))


def api(handler, auth=True):
    async def wrapper(request: Request):
        LANG.set("en" if request.headers.get("x-lang", "") == "en" else "ru")
        if auth and not current_admin(request):
            return JSONResponse({"error": tr("Требуется вход")}, status_code=401)
        try:
            return await handler(request)
        except ApiError as e:
            return JSONResponse({"error": tr(str(e)), **e.extra}, status_code=e.code)
        except nodes.NodeError as e:
            return JSONResponse({"error": tr(str(e))}, status_code=502)
        except (ValueError, KeyError, TypeError) as e:
            return JSONResponse({"error": ("Invalid data: " if LANG.get() == "en" else "Некорректные данные: ") + str(e)},
                                status_code=400)
    return wrapper


def bot_status() -> dict:
    st = bot.status()
    st["error"] = tr(st.get("error", ""))
    st["route"] = tr(st.get("route", ""))
    return st


async def body(request: Request) -> dict:
    try:
        d = await request.json()
    except Exception:
        return {}
    return d if isinstance(d, dict) else {}


DUMMY_HASH = core.hash_password(secrets.token_hex(8))


async def login(request: Request):
    ip = client_ip(request)
    now = time.time()
    _prune(FAILS, 600)
    FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 600]
    FAILS["*"] = [t for t in FAILS.get("*", []) if now - t < 600]
    if len(FAILS[ip]) >= 5 or len(FAILS["*"]) >= 50:
        raise ApiError("Слишком много попыток. Подождите 10 минут.", 429)
    d = await body(request)
    a = q1("SELECT * FROM admins WHERE username=?", (str(d.get("username", "")).strip(),))
    good = core.check_password(str(d.get("password", "")), a["pass_hash"] if a else DUMMY_HASH)
    if not a or not good:
        FAILS[ip].append(now)
        FAILS["*"].append(now)
        await asyncio.sleep(1)
        raise ApiError("Неверный логин или пароль", 401)
    tok = secrets.token_urlsafe(32)
    ex("INSERT INTO sessions(token,admin_id,created) VALUES(?,?,?)", (_sess(tok), a["id"], now))
    ex("DELETE FROM sessions WHERE created<?", (now - SESSION_TTL,))
    resp = ok()
    resp.set_cookie(_cookie_name(request, COOKIE), tok, max_age=int(SESSION_TTL), httponly=True, samesite="strict",
                    path=request.app.state.base + "/", secure=request.url.scheme == "https")
    return resp


async def logout(request: Request):
    ex("DELETE FROM sessions WHERE token=?", (_sess(request.cookies.get(_cookie_name(request, COOKIE), "")),))
    resp = ok()
    resp.delete_cookie(_cookie_name(request, COOKIE), path=request.app.state.base + "/", secure=bool(request.scope.get("ip_tls")))
    return resp


async def me(request: Request):
    a = current_admin(request)
    if not a:
        raise ApiError("Требуется вход", 401)
    cfg = payments.load()
    return ok({"username": a["username"], "title": get_setting("panel_title", "VPN"),
               "telegram_enabled": telegram_enabled(), "payment_mode": cfg["mode"], "payment_currency": cfg["currency"],
               "lang": get_setting("lang", "ru") or "ru", "version": panel_versions()["master"]})


async def change_admin(request: Request):
    a = current_admin(request)
    d = await body(request)
    full = q1("SELECT * FROM admins WHERE id=?", (a["id"],))
    if not core.check_password(str(d.get("current", "")), full["pass_hash"]):
        raise ApiError("Текущий пароль неверен")
    username = str(d.get("username") or a["username"]).strip()
    pw = str(d.get("password") or "")
    if pw and len(pw) < 8:
        raise ApiError("Пароль должен быть не короче 8 символов")
    ex("UPDATE admins SET username=?, pass_hash=? WHERE id=?",
       (username, core.hash_password(pw) if pw else full["pass_hash"], a["id"]))
    if pw:
        token = request.cookies.get(_cookie_name(request, COOKIE), "")
        ex("DELETE FROM sessions WHERE admin_id=? AND token!=?", (a["id"], _sess(token)))
    return ok()


async def overview(request: Request):
    users = q("SELECT * FROM users")
    t = time.time()
    st = {}
    for u in users:
        s = core.user_status(u, t)
        st[s] = st.get(s, 0) + 1
    pays = q("""SELECT p.*, u.name, u.tg_username, pr.code AS promo_code FROM payments p
                LEFT JOIN users u ON u.id=p.user_id LEFT JOIN promos pr ON pr.id=p.promo_id
                ORDER BY p.id DESC LIMIT 15""")
    month_ago = t - 30 * core.DAY
    return ok({
        "users_total": len(users),
        "users_by_status": st,
        "online": sum(1 for u in users if u["online_ips"] != "[]"),
        "traffic_total": sum(u["used_up"] + u["used_down"] for u in users),
        "stars_total": (q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE currency='XTR'") or {})["s"],
        "stars_30d": (q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE currency='XTR' AND created>?", (month_ago,)) or {})["s"],
        "revenue_30d": [{"currency": r["currency"], "sum": r["s"], "text": payments.fmt(r["s"], r["currency"])} for r in
                        q("SELECT currency, SUM(amount) s FROM payments WHERE created>? AND amount>0 GROUP BY currency", (month_ago,))],
        "revenue_total": [{"currency": r["currency"], "sum": r["s"], "count": r["c"], "text": payments.fmt(r["s"], r["currency"])} for r in
                          q("SELECT currency, SUM(amount) s, COUNT(*) c FROM payments WHERE amount>0 GROUP BY currency ORDER BY currency='XTR' DESC, s DESC")],
        "nodes": q("SELECT id,name,host,country_code,status FROM nodes"),
        "vpns": (q1("SELECT COUNT(*) c FROM vpns") or {})["c"],
        "payments": pays,
        "bot": bot_status(),
        "sync": LAST_RUN,
    })


_VER_CACHE: dict = {}


def panel_versions() -> dict:
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    src = root / "src" if (root / "src" / "VERSION").exists() else root
    agent = ""
    try:
        m = re.search(r'^VERSION = "(.+?)"', (src / "node" / "agent.py").read_text(), re.M)
        agent = m.group(1) if m else ""
    except OSError:
        pass
    _VER_CACHE.update(master=update.installed_version(), agent=agent)
    if _VER_CACHE.get("at", 0) < time.time() - 300:
        host = re.sub(r"^https?://", "", core.public_url()).split("/")[0].split(":")[0].strip("[]")
        ips = set()
        try:
            ips = {a[4][0] for a in socket.getaddrinfo(host, None)} if host else set()
        except OSError:
            pass
        _VER_CACHE.update(at=time.time(), master_ips=ips)
    return _VER_CACHE


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "0")[:3])


def node_out(n: dict) -> dict:
    d = {k: v for k, v in n.items() if k not in ("api_key", "cert_pem", "socks_user", "socks_pass", "mt_key", "net_last")}
    d["api_lock_status"] = lock_status(n)
    d["socks_on"] = bool(n.get("socks_port") and n.get("socks_pass"))
    d["mt_on"] = bool(n.get("mt_port") and n.get("mt_key"))
    d["traffic"] = monitor.traffic_out(n)
    d["info"] = json.loads(n.get("info") or "{}")
    d["error"] = tr(n.get("error") or "")
    d["flag"] = core.flag(n["country_code"])
    d["vpn_count"] = (q1("SELECT COUNT(*) c FROM vpns WHERE node_id=?", (n["id"],)) or {})["c"]
    pv = panel_versions()
    d["is_master"] = bool(n.get("ip") and n["ip"] in pv["master_ips"]) or n.get("host") in pv["master_ips"]
    d["master_version"] = pv["master"] if d["is_master"] else ""
    nv = d["info"].get("version", "")
    rel = update.state()
    latest = max([v for v in (pv["agent"], rel.get("latest_agent", "")) if v] or [""], key=_vt)
    d["agent_outdated"] = bool(latest and nv and _vt(nv) < _vt(latest))
    d["agent_latest"] = latest
    d["can_update"] = d["agent_outdated"] and bool(nv) and bool(rel.get("latest_agent")) \
        and _vt(nv) < _vt(rel["latest_agent"])
    return d


async def refresh_node(node_id: int):
    n = q1("SELECT * FROM nodes WHERE id=?", (node_id,))
    try:
        info = await nodes.call(n, "GET", "/api/info", timeout=15)
        ex("UPDATE nodes SET info=?, status='online', error='', last_seen=? WHERE id=?",
           (json.dumps(info), time.time(), node_id))
    except nodes.NodeError as e:
        ex("UPDATE nodes SET status='offline', error=? WHERE id=?", (str(e)[:500], node_id))
    g = await nodes.geo(n["host"])
    if g.get("country_code"):
        ex("UPDATE nodes SET country_code=?, country=?, city=?, ip=? WHERE id=?",
           (g["country_code"], g["country"], g["city"], g["ip"], node_id))
    elif g.get("ip"):
        ex("UPDATE nodes SET ip=? WHERE id=?", (g["ip"], node_id))


async def _live_info(n: dict, timeout: float = 6) -> bool:
    try:
        info = await asyncio.wait_for(nodes.call(n, "GET", "/api/info", timeout=timeout), timeout + 1)
        ex("UPDATE nodes SET info=?, status=CASE WHEN status='offline' THEN 'online' ELSE status END, last_seen=? WHERE id=?",
           (json.dumps(info), time.time(), n["id"]))
        return True
    except (nodes.NodeError, asyncio.TimeoutError):
        return False


async def nodes_list(request: Request):
    all_nodes = q("SELECT * FROM nodes ORDER BY id")
    if request.query_params.get("live") == "1":
        await asyncio.gather(*(_live_info(n) for n in all_nodes))
        all_nodes = q("SELECT * FROM nodes ORDER BY id")
    return ok({"nodes": [node_out(n) for n in all_nodes],
               "master_version": panel_versions()["master"], "agent_latest": panel_versions()["agent"]})


async def nodes_add(request: Request):
    d = await body(request)
    k = nodes.parse_key(str(d.get("key", "")))
    if q1("SELECT id FROM nodes WHERE host=? AND port=?", (k["host"], k["port"])):
        raise ApiError("Этот сервер уже подключён")
    pem = await asyncio.to_thread(nodes.fetch_cert, k["host"], k["port"], k["fp"])
    probe = {"id": -1, "host": k["host"], "port": k["port"], "api_key": k["api_key"], "cert_pem": pem}
    try:
        await nodes.call(probe, "GET", "/api/ping", timeout=10)
    finally:
        nodes.forget(-1)
    g = await nodes.geo(k["host"])
    name = str(d.get("name") or "").strip() or (
        ", ".join(x for x in (g.get("country"), g.get("city")) if x) or k["host"])
    nid = ex("""INSERT INTO nodes(name,host,port,api_key,cert_pem,ip,country_code,country,city,status,
                last_seen,created) VALUES(?,?,?,?,?,?,?,?,?,'online',?,?)""",
             (name, k["host"], k["port"], k["api_key"], pem, g.get("ip", k["host"]),
              g.get("country_code", ""), g.get("country", ""), g.get("city", ""), time.time(), time.time()))
    await refresh_node(nid)
    request_sync()
    return ok(node_out(q1("SELECT * FROM nodes WHERE id=?", (nid,))))


def check_detach(nid: int):
    if openvpn.node_busy(nid):
        raise ApiError("Сначала отключите сети OpenVPN, дождитесь синхронизации и удалите их", 409)


async def node_one(request: Request):
    nid = int(request.path_params["id"])
    n = q1("SELECT * FROM nodes WHERE id=?", (nid,))
    if not n:
        raise ApiError("Сервер не найден", 404)
    if request.method == "DELETE":
        async with node_lock(nid):
            check_detach(nid)
            try:
                await nodes.call(n, "PUT", "/api/state", {"inbounds": [], "users": []}, timeout=15)
            except nodes.NodeError:
                pass
            check_detach(nid)
            with transaction():
                ex("DELETE FROM vpns WHERE node_id=?", (nid,))
                ex("DELETE FROM nodes WHERE id=?", (nid,))
            nodes.forget(nid)
        return ok()
    if request.method == "PATCH":
        d = await body(request)
        if d.get("key"):
            check_detach(nid)
        if "name" in d:
            ex("UPDATE nodes SET name=? WHERE id=?", (str(d["name"]).strip()[:60], nid))
        if d.get("country_code"):
            ex("UPDATE nodes SET country_code=? WHERE id=?", (str(d["country_code"]).upper()[:2], nid))
        if "tl_gb" in d:
            try:
                gb = max(0.0, min(1_000_000.0, float(d.get("tl_gb") or 0)))
                day = max(1, min(31, int(d.get("tl_day") or 1)))
            except (TypeError, ValueError):
                raise ApiError("Лимит трафика: укажите число")
            period = d.get("tl_period") if d.get("tl_period") in ("month", "day") else "month"
            mode = d.get("tl_mode") if d.get("tl_mode") in ("both", "out") else "both"
            reset = period != n.get("tl_period") or day != int(n.get("tl_day") or 1)
            ex("UPDATE nodes SET tl_gb=?, tl_period=?, tl_day=?, tl_mode=? WHERE id=?", (gb, period, day, mode, nid))
            if reset:
                ex("UPDATE nodes SET tl_start=0, tl_over=0 WHERE id=?", (nid,))
            elif gb <= 0 or (n.get("tl_used") or 0) < gb * core.GB:
                ex("UPDATE nodes SET tl_over=0 WHERE id=?", (nid,))
        if d.get("tl_reset"):
            ex("UPDATE nodes SET tl_used=0, tl_over=0 WHERE id=?", (nid,))
        if d.get("key"):
            k = nodes.parse_key(d["key"])
            pem = await asyncio.to_thread(nodes.fetch_cert, k["host"], k["port"], k["fp"])
            check_detach(nid)
            ex("UPDATE nodes SET host=?, port=?, api_key=?, cert_pem=? WHERE id=?",
               (k["host"], k["port"], k["api_key"], pem, nid))
            nodes.forget(nid)
        request_sync()
    if request.method == "GET" and request.query_params.get("live") == "1":
        alive = await _live_info(n, timeout=5)
        return ok({**node_out(q1("SELECT * FROM nodes WHERE id=?", (nid,))), "live": alive})
    return ok(node_out(q1("SELECT * FROM nodes WHERE id=?", (nid,))))


async def node_action(request: Request):
    nid = int(request.path_params["id"])
    n = q1("SELECT * FROM nodes WHERE id=?", (nid,))
    if not n:
        raise ApiError("Сервер не найден", 404)
    act = request.path_params["action"]
    if act == "refresh":
        await refresh_node(nid)
        request_sync()
    elif act == "restart":
        r = await nodes.call(n, "POST", "/api/xray/restart")
        if not r.get("ok"):
            raise ApiError("Не удалось перезапустить Xray: " + r.get("error", ""))
    return ok(node_out(q1("SELECT * FROM nodes WHERE id=?", (nid,))))


def _tcp_check(host: str, port: int, timeout=4) -> tuple[bool, str]:
    import socket
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"{(time.time() - t0) * 1000:.0f} мс"
    except Exception as e:
        return False, str(e)[:150]


async def node_diag(request: Request):
    nid = int(request.path_params["id"])
    n = q1("SELECT * FROM nodes WHERE id=?", (nid,))
    if not n:
        raise ApiError("Сервер не найден", 404)
    await push_state(n, active_users())
    try:
        res = await nodes.call(n, "GET", "/api/diag?lang=" + LANG.get(), timeout=120)
    except nodes.NodeError as e:
        if "404" in str(e) or "Not Found" in str(e):
            raise ApiError("На сервере старая версия work-панели — обновите её: bash install-node.sh")
        raise
    checks = res.get("checks", [])
    drift = abs(time.time() - float(res.get("time") or time.time()))
    checks.insert(0, {"name": "Время на сервере совпадает с master", "status": "ok" if drift < 60 else "warn",
                      "detail": f"расхождение {drift:.0f} с", "hint": "Включите синхронизацию времени: timedatectl set-ntp true"})
    for v in q("SELECT * FROM vpns WHERE node_id=? AND enabled=1", (nid,)):
        okk, d = await asyncio.to_thread(_tcp_check, n["host"], int(v["port"]))
        checks.append({"name": f"Порт {v['port']} доступен с master-сервера (как для клиентов из России)",
                       "status": "ok" if okk else "fail", "detail": d,
                       "hint": "Порт закрыт снаружи: откройте его в фаерволе хостера (security groups) и в ufw, "
                               "или IP сервера блокируется — попробуйте другой порт/транспорт"})
    for ch in checks:
        for k in ("name", "detail", "hint"):
            ch[k] = tr(ch.get(k, ""))
    return ok({"checks": checks, "error_log": res.get("error_log", ""), "node": node_out(n)})


async def reload_all(request: Request):
    users = active_users()
    results = []
    for n in q("SELECT * FROM nodes ORDER BY id"):
        await refresh_node(n["id"])
        err = await push_state(n, users, force=True)
        results.append({"id": n["id"], "name": n["name"], "flag": core.flag(n["country_code"]), "country_code": n["country_code"],
                        "ok": err is None, "error": tr(err or "")})
    try:
        await asyncio.wait_for(asyncio.shield(bot.start()), timeout=25)
    except asyncio.TimeoutError:
        bot.error = "Подключение к Telegram занимает слишком долго — проверьте способ подключения"
    request_sync()
    return ok({"nodes": results, "bot": bot_status(), "users": len(users)})


def vpn_out(v):
    n = q1("SELECT id,name,host,country_code,status FROM nodes WHERE id=?", (v["node_id"],)) or {}
    d = {k: val for k, val in v.items() if k not in ("private_key", "key_pem", "cert_pem")}
    d["node"] = {**n, "flag": core.flag(n.get("country_code", ""))} if n else None
    return d


PORT_CANDIDATES = [443, 8443, 2053, 2083, 2087, 2096, 9443, 10443]


def _ver_ok(info: dict, need: str) -> bool:
    return bool(info.get("version")) and _vt(info["version"]) >= _vt(need)


async def _release(n: dict, ports: list[int]):
    if ports:
        try:
            await nodes.call(n, "POST", "/api/port/release", {"ports": ports}, timeout=8)
        except nodes.NodeError:
            pass


async def _reach(n: dict, ports: list[int]) -> dict | None:
    info = json.loads(n.get("info") or "{}")
    if not _ver_ok(info, "1.0.0"):
        return None
    try:
        lst = await nodes.call(n, "POST", "/api/port/listen", {"ports": ports, "seconds": 12, "open_fw": True}, timeout=15)
    except nodes.NodeError:
        return None
    testable = set(lst.get("listening", [])) | {int(p) for p, who in (lst.get("busy") or {}).items() if who == "xray"}
    if not testable:
        return {}
    tports = sorted(testable)
    probers = [x for x in q("SELECT * FROM nodes WHERE id!=? AND status='online'", (n["id"],))
               if _ver_ok(json.loads(x.get("info") or "{}"), "1.0.0")][:3]
    pv = panel_versions()
    same_server = (n.get("ip") in pv["master_ips"]) or (n.get("host") in pv["master_ips"])

    async def by_node(pr):
        try:
            r = await nodes.call(pr, "POST", "/api/port/probe", {"host": n["host"], "ports": tports, "timeout": 3}, timeout=10)
            return pr["name"], {int(k): v.get("ok") for k, v in (r.get("results") or {}).items()}
        except nodes.NodeError:
            return pr["name"], None

    async def by_master():
        res = await asyncio.gather(*(asyncio.to_thread(_tcp_check, n["host"], p, 3) for p in tports))
        return "master", {p: r[0] for p, r in zip(tports, res)}

    jobs = [by_node(pr) for pr in probers] + ([] if same_server else [by_master()])
    if not jobs:
        await _release(n, lst.get("listening", []))
        return None
    out = {p: {"ok": 0, "total": 0, "from": []} for p in tports}
    results = await asyncio.gather(*jobs)
    await _release(n, lst.get("listening", []))
    for name, res in results:
        if res is None:
            continue
        for p in tports:
            if p in res:
                out[p]["total"] += 1
                if res[p]:
                    out[p]["ok"] += 1
                out[p]["from"].append(name)
    return out


async def port_guard(node_id: int, port: int, vid: int | None, force: bool = False, protocol: str = "vless") -> dict:
    n = q1("SELECT * FROM nodes WHERE id=?", (node_id,))
    if not n:
        raise ApiError("Выберите подключённый сервер")
    try:
        info = await nodes.call(n, "GET", "/api/info", timeout=10)
        ex("UPDATE nodes SET info=? WHERE id=?", (json.dumps(info), node_id))
        n["info"] = json.dumps(info)
    except nodes.NodeError:
        info = json.loads(n.get("info") or "{}")
    udp_only = protocol == "hy2"
    busy = {} if udp_only else {int(p): who for p, who in (info.get("busy_ports") or {}).items()}
    if not udp_only:
        busy[int(n["port"])] = "work-панель"
    mine = {"udp"} if udp_only else ({"tcp", "udp"} if protocol in ("ss", "socks") else {"tcp"})
    for v in q("SELECT port, name, protocol FROM vpns WHERE node_id=? AND id!=?", (node_id, vid or 0)):
        other = {"udp"} if v["protocol"] == "hy2" else ({"tcp", "udp"} if v["protocol"] == "ss" else {"tcp"})
        if mine & other:
            busy[int(v["port"])] = f"VPN «{v['name']}»"
    if protocol != "socks" and n.get("socks_port") and n.get("socks_pass"):
        busy[int(n["socks_port"])] = "SOCKS5"
    if protocol != "mtproto" and n.get("mt_port") and n.get("mt_key"):
        busy[int(n["mt_port"])] = "MTProto"
    def check_openvpn():
        if openvpn.port_used(node_id, port):
            raise ApiError(f"Порт {port} занят OpenVPN", 409, {"code": "port_busy", "suggest": []})
    check_openvpn()
    free = [p for p in PORT_CANDIDATES if p not in busy and p != port and not openvpn.port_used(node_id, p)]

    if port in busy:
        r = await _reach(n, free[:5]) if free else None
        sugg = [p for p in free if r is None or (p in r and (r[p]["ok"] > 0 or r[p]["total"] == 0))][:4] or free[:4]
        raise ApiError(f"Порт {port} занят: {busy[port]}", extra={"code": "port_busy", "suggest": sugg})

    if force or udp_only:
        return {"checked": False}
    r = await _reach(n, [port] + free[:4])
    check_openvpn()
    if r is None:
        return {"checked": False}
    pr = r.get(port)
    if pr is None:
        raise ApiError(f"Не удалось проверить порт {port} на сервере — попробуйте ещё раз",
                       extra={"code": "port_unreachable", "suggest": [p for p in free[:4] if p in r and r[p]["ok"] > 0],
                              "can_force": True})
    if pr and pr["total"] > 0 and pr["ok"] == 0:
        sugg = [p for p in free[:4] if p in r and r[p]["ok"] > 0]
        raise ApiError(f"Порт {port} недоступен снаружи (проверено с: {', '.join(pr['from'])})",
                       extra={"code": "port_unreachable", "suggest": sugg, "can_force": True})
    return {"checked": bool(pr and pr["total"]), "from": pr["from"] if pr else []}


HOST_RE = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,99}")
SERVICE_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def validate_vpn(d: dict, node_id: int, vid: int | None = None) -> dict:
    out = {}
    n = q1("SELECT * FROM nodes WHERE id=?", (node_id,))
    if not n:
        raise ApiError("Выберите подключённый сервер")
    port = int(d.get("port") or 443)
    if not 1 <= port <= 65535:
        raise ApiError("Порт должен быть от 1 до 65535")
    protocol = d.get("protocol") or "vless"
    if protocol not in core.PROTOCOLS:
        raise ApiError("Неизвестный протокол")
    info = json.loads(n.get("info") or "{}")
    if protocol != "vless" and info.get("version") and not _ver_ok(info, "1.1.0"):
        raise ApiError(f"Протокол {PROTO_LABEL[protocol]} требует work-панель 1.1.0 или новее — обновите её в разделе «Обновления»")
    if protocol == "hy2":
        xv = re.search(r"(\d+\.\d+\.\d+)", info.get("xray") or "")
        if xv and _vt(xv.group(1)) < _vt(core.HY2_MIN_XRAY):
            raise ApiError(f"Hysteria2 требует Xray {core.HY2_MIN_XRAY} или новее (на сервере {xv.group(1)}) — "
                           "обновите Xray: hidevp → Xray → Переустановить")
    transport = d.get("transport", "tcp") if protocol in core.REALITY_PROTOCOLS else ""
    if protocol in core.REALITY_PROTOCOLS and transport not in TRANSPORTS:
        raise ApiError("Неизвестный транспорт")
    fp = d.get("fingerprint", "chrome")
    if fp not in FINGERPRINTS:
        raise ApiError("Неизвестный отпечаток")
    sni = str(d.get("sni") or "www.microsoft.com").strip().lower()
    sni = sni.replace("https://", "").replace("http://", "").split("/")[0]
    if not sni or not HOST_RE.fullmatch(sni):
        raise ApiError("Укажите домен для маскировки: только латиница, цифры, точки и дефисы")
    path = str(d.get("path") or "").strip()
    if transport == "xhttp" and not path:
        path = "/" + secrets.token_hex(6)
    if path and not path.startswith("/"):
        path = "/" + path
    if path and not PATH_RE.fullmatch(path):
        raise ApiError("Путь XHTTP: латиница, цифры и символы / - _ . ~, до 100 символов")
    service = str(d.get("service_name") or "").strip() or (secrets.token_hex(5) if transport == "grpc" else "")
    if service and not SERVICE_RE.fullmatch(service):
        raise ApiError("Имя сервиса gRPC: латиница, цифры и символы - _ ., до 64 символов")
    steal = bool(d.get("steal")) if "steal" in d else d.get("dest") == "self"
    if protocol not in core.REALITY_PROTOCOLS:
        steal = False
    if steal:
        if info.get("version") and not _ver_ok(info, "1.3.0"):
            raise ApiError("Свой сайт (self-steal) требует work-панель 1.3.0 или новее — обновите её в разделе «Обновления»")
        if "." not in sni or sni.replace(".", "").isdigit():
            raise ApiError("Для своего сайта укажите домен, например nl.example.com")
        own80 = (info.get("busy_ports") or {}).get("80")
        if own80 and own80 not in ("hidevp-caddy", "nginx"):
            raise ApiError(f"Порт 80 на сервере занят ({own80}) — он нужен для выпуска сертификата Let's Encrypt. "
                           "Освободите порт 80 (подходит и nginx master-панели) или используйте другой сервер")
        try:
            addrs = {a[4][0] for a in socket.getaddrinfo(sni, None)}
        except OSError:
            addrs = set()
        node_ips = {x for x in (n.get("ip"), n.get("host")) if x}
        if not addrs:
            raise ApiError(f"Домен {sni} не найден в DNS — создайте A-запись на IP сервера {n.get('ip') or n['host']}")
        if not addrs & node_ips and not d.get("force"):
            raise ApiError(f"Домен {sni} указывает на {', '.join(sorted(addrs))}, а не на IP сервера "
                           f"{n.get('ip') or n['host']} — исправьте A-запись (без проксирования Cloudflare)",
                           extra={"code": "dns_mismatch", "can_force": True})
    upstream_id = int(d.get("upstream_id") or 0)
    if upstream_id:
        up = q1("SELECT * FROM vpns WHERE id=?", (upstream_id,))
        if not up or up["id"] == vid:
            raise ApiError("Выберите VPN для выхода в каскаде")
        if up.get("upstream_id"):
            raise ApiError("Нельзя строить каскад через другой каскад — выберите обычное подключение")
        if up["node_id"] == node_id:
            raise ApiError("Каскад должен идти через другой сервер")
        if not up["enabled"]:
            raise ApiError(f"VPN «{up['name']}» выключен — включите его или выберите другой")
        if info.get("version") and not _ver_ok(info, "1.3.0"):
            raise ApiError("Каскад требует work-панель 1.3.0 или новее на входном сервере — обновите её")
        upn = q1("SELECT * FROM nodes WHERE id=?", (up["node_id"],)) or {}
        if not _ver_ok(json.loads(upn.get("info") or "{}"), "1.3.0"):
            raise ApiError(f"Каскад требует work-панель 1.3.0 или новее на сервере «{upn.get('name', '?')}» — обновите её")
        if (up.get("protocol") or "vless") == "hy2":
            xv = re.search(r"(\d+\.\d+\.\d+)", info.get("xray") or "")
            if xv and _vt(xv.group(1)) < _vt(core.HY2_MIN_XRAY):
                raise ApiError(f"Выход через Hysteria2 требует Xray {core.HY2_MIN_XRAY} или новее на входном сервере")
    if vid and not (1 if d.get("enabled", True) else 0):
        used = q("SELECT name FROM vpns WHERE upstream_id=? AND enabled=1", (vid,))
        if used:
            raise ApiError("Это подключение используется как выход в каскаде: " + ", ".join(f"«{x['name']}»" for x in used)
                           + " — сначала выключите или измените их")
    if protocol == "ss":
        sni, fp = "", ""
    elif protocol == "hy2":
        fp = ""
    label = PROTO_LABEL[protocol] + (f" {transport.upper()}" if protocol in core.REALITY_PROTOCOLS and transport != "tcp" else "")
    out.update(node_id=node_id, port=port, transport=transport, fingerprint=fp, sni=sni, protocol=protocol,
               dest="self" if steal else (f"{sni}:443" if sni else ""), path=path, service_name=service,
               upstream_id=upstream_id,
               obfs_on=bool(d.get("obfs_on", bool(d.get("obfs")))),
               name=str(d.get("name") or "").strip()[:60] or f"{n['name']} · {label}",
               descr=" ".join(str(d.get("descr") or "").split())[:30],
               enabled=1 if d.get("enabled", True) else 0, sort=int(d.get("sort") or 0))
    return out


def vpn_secrets(vid: int, v: dict, regen: bool = False):
    """Ключи для протокола VPN: создаются, если их нет (или при перевыпуске)."""
    cur = q1("SELECT * FROM vpns WHERE id=?", (vid,))
    proto = v["protocol"]
    if proto in core.REALITY_PROTOCOLS and (regen or not cur.get("private_key")):
        priv, pub = core.reality_keypair()
        ex("UPDATE vpns SET private_key=?, public_key=?, short_id=? WHERE id=?", (priv, pub, secrets.token_hex(4), vid))
    if v.get("upstream_id") and (regen or not cur.get("bridge_uuid")):
        ex("UPDATE vpns SET bridge_uuid=? WHERE id=?", (str(uuid.uuid4()), vid))
    if proto == "ss" and (regen or not cur.get("server_key")):
        ex("UPDATE vpns SET server_key=? WHERE id=?", (core.ss_server_key(), vid))
    if proto == "hy2":
        if regen or not cur.get("cert_pem"):
            cert, key, pin = core.self_signed_cert(v["sni"] or "www.microsoft.com")
            ex("UPDATE vpns SET cert_pem=?, key_pem=?, cert_pin=? WHERE id=?", (cert, key, pin, vid))
        if not v.get("obfs_on"):
            ex("UPDATE vpns SET obfs='' WHERE id=?", (vid,))
        elif regen or not cur.get("obfs"):
            ex("UPDATE vpns SET obfs=? WHERE id=?", (secrets.token_urlsafe(12), vid))


async def ovpn_push(nid: int):
    node = q1("SELECT * FROM nodes WHERE id=?", (nid,))
    if not node:
        return "Сервер не найден"
    if not _agent_ok(node, "2.0.0"):
        return "Обновите work до 2.0.0 или новее"
    return await push_state(node, active_users())


async def ovpn_api(request: Request):
    if request.method == "GET":
        return JSONResponse(openvpn.overview(), headers={"cache-control": "no-store"})
    network = request.path_params.get("id")
    action = request.path_params.get("action")
    data = await body(request)
    if action == "issue":
        try:
            profile = await openvpn.issue(network, data, ovpn_push)
        finally:
            # Reconcile a possible revocation even after a timeout or interrupted download.
            request_sync()
        return Response(profile, media_type="application/x-openvpn-profile", headers={
            "content-disposition": f'attachment; filename="hidevp-{network}.ovpn"',
            "cache-control": "private, no-store", "pragma": "no-cache",
        })
    if action == "sync":
        error = await ovpn_push(openvpn.network_node(network))
        if error:
            raise ApiError(error, 502)
        return ok()
    if action == "revoke":
        profile_id = data.get("profile_id")
        if type(profile_id) is not int or not 1 <= profile_id < 2**63:
            raise ApiError("Выберите профиль OpenVPN")
        result = openvpn.revoke(network, profile_id)
    elif action is not None:
        raise ApiError("Неизвестное действие", 404)
    elif request.method == "PATCH":
        result = openvpn.update(network, data)
    elif request.method == "DELETE":
        result = openvpn.remove(network)
    else:
        result = openvpn.create(data)
    request_sync()
    return ok(result)


async def vpns_list(request: Request):
    if request.method == "POST":
        d = await body(request)
        v = validate_vpn(d, int(d.get("node_id") or 0))
        await port_guard(v["node_id"], v["port"], None, bool(d.get("force")), v["protocol"])
        vid = ex("""INSERT INTO vpns(name,node_id,port,transport,sni,dest,fingerprint,path,service_name,enabled,sort,
                    protocol,upstream_id,descr,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (v["name"], v["node_id"], v["port"], v["transport"], v["sni"], v["dest"], v["fingerprint"],
                  v["path"], v["service_name"], v["enabled"], v["sort"], v["protocol"], v["upstream_id"], v["descr"],
                  time.time()))
        vpn_secrets(vid, v, regen=True)
        request_sync()
        return ok(vpn_out(q1("SELECT * FROM vpns WHERE id=?", (vid,))))
    return ok([vpn_out(v) for v in q("SELECT * FROM vpns ORDER BY sort, id")])


async def vpn_one(request: Request):
    vid = int(request.path_params["id"])
    v = q1("SELECT * FROM vpns WHERE id=?", (vid,))
    if not v:
        raise ApiError("VPN не найден", 404)
    if request.method == "DELETE":
        used = q("SELECT name FROM vpns WHERE upstream_id=?", (vid,))
        if used:
            raise ApiError("Это подключение используется как выход в каскаде: " + ", ".join(f"«{x['name']}»" for x in used)
                           + " — сначала удалите или измените их")
        ex("DELETE FROM vpns WHERE id=?", (vid,))
        request_sync()
        return ok()
    if request.method == "PATCH":
        d = await body(request)
        merged = {**v, **d}
        nv = validate_vpn(merged, int(merged["node_id"]), vid)
        if (nv["port"] != v["port"] or nv["node_id"] != v["node_id"] or nv["protocol"] != (v.get("protocol") or "vless")
                or (nv["enabled"] and not v["enabled"])):
            await port_guard(nv["node_id"], nv["port"], vid, bool(d.get("force")), nv["protocol"])
        ex("""UPDATE vpns SET name=?,node_id=?,port=?,transport=?,sni=?,dest=?,fingerprint=?,path=?,
              service_name=?,enabled=?,sort=?,protocol=?,upstream_id=?,descr=? WHERE id=?""",
           (nv["name"], nv["node_id"], nv["port"], nv["transport"], nv["sni"], nv["dest"], nv["fingerprint"],
            nv["path"], nv["service_name"], nv["enabled"], nv["sort"], nv["protocol"], nv["upstream_id"], nv["descr"],
            vid))
        vpn_secrets(vid, nv, regen=bool(d.get("regen_keys")))
        request_sync()
    return ok(vpn_out(q1("SELECT * FROM vpns WHERE id=?", (vid,))))


async def account_fields(request: Request) -> dict:
    try:
        data = await request.json()
    except ValueError:
        raise ApiError("Некорректные данные пользователя")
    if not isinstance(data, dict):
        raise ApiError("Некорректные данные пользователя")
    fields = {}
    for key in ("name", "note", "phone", "lang"):
        if key in data:
            value = data[key]
            if not isinstance(value, str):
                raise ApiError("Некорректное поле " + key)
            value.encode("utf-8")
            if key == "phone":
                phone = core.normalize_phone(value)
                if value.strip() and not phone:
                    raise ApiError("Неверный номер телефона")
                value = phone
            elif key == "lang" and value not in ("ru", "en"):
                raise ApiError("Некорректный язык")
            elif key == "name":
                value = value.strip()[:80]
            fields[key] = value[:500]
    for key in ("forever", "enabled", "block_torrent"):
        if key in data:
            if data[key] not in (True, False):
                raise ApiError("Некорректное поле " + key)
            fields[key] = int(data[key])
    for key in ("device_limit", "traffic_limit_gb", "used_gb", "expires_at", "days"):
        if key not in data:
            continue
        raw = data[key]
        try:
            if isinstance(raw, bool):
                raise ValueError
            value = float(raw)
            if not math.isfinite(value) or value < 0:
                raise ValueError
            if key == "device_limit":
                if not value.is_integer() or value > 2147483647:
                    raise ValueError
                fields[key] = int(value)
            elif key in ("traffic_limit_gb", "used_gb"):
                size = int(value * core.GB)
                if size >= 2**63:
                    raise ValueError
                if key == "used_gb":
                    fields.update(used_up=0, used_down=size)
                else:
                    fields["traffic_limit"] = size
            else:
                if key == "days":
                    if request.method != "POST" or "expires_at" in data:
                        raise ValueError
                    value = time.time() + value * core.DAY if value else 0
                if value > 253402214400:
                    raise ValueError
                core.fmt_date(value)
                fields["expires_at"] = value
        except (ValueError, TypeError, OverflowError, OSError):
            raise ApiError("Некорректное поле " + key)
    if "expires_at" in fields or "forever" in fields:
        fields.update(notified_3d=0, notified_exp=0)
    return fields


def save_account(uid, fields):
    if "phone" in fields:
        core.update_phone(uid, fields.pop("phone"))
    if fields:
        ex(f"UPDATE users SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", (*fields.values(), uid))


async def users_list(request: Request):
    if request.method == "POST":
        fields = await account_fields(request)
        fields.setdefault("traffic_limit", 0)
        fields.setdefault("device_limit", 0)
        with transaction():
            uid = core.create_user()["id"]
            save_account(uid, fields)
            result = ok(core.user_public(q1("SELECT * FROM users WHERE id=?", (uid,))))
        request_sync()
        return result
    return ok([core.user_public(u) for u in q("SELECT * FROM users ORDER BY id DESC")])


async def user_one(request: Request):
    uid = int(request.path_params["id"])
    if request.method in ("DELETE", "PATCH"):
        fields = await account_fields(request) if request.method == "PATCH" else {}
        with transaction():
            u = q1("SELECT * FROM users WHERE id=?", (uid,))
            if not u:
                raise ApiError("Пользователь не найден", 404)
            if request.method == "DELETE":
                ex("INSERT INTO archived_users(id,uuid,tg_id,deleted) VALUES(?,?,?,?)",
                   (uid, u["uuid"], u["tg_id"], time.time()))
                ex("DELETE FROM users WHERE id=?", (uid,))
                CODES.pop(u["phone"], None)
            else:
                save_account(uid, fields)
        request_sync()
        if request.method == "DELETE":
            return ok()
    u = q1("SELECT * FROM users WHERE id=?", (uid,))
    if not u:
        raise ApiError("Пользователь не найден", 404)
    d = core.user_public(u)
    d["links"] = core.user_links(d)
    d["devices"] = devices.list_for(uid)
    d["device_mode"] = devices.mode()
    d["ref"] = growth.ref_stats(uid)
    d["ref_by_name"] = (lambda r: (r["name"] or ("@" + r["tg_username"] if r["tg_username"] else f"#{r['id']}")) if r else "")(
        q1("SELECT id, name, tg_username FROM users WHERE id=?", (d.get("ref_by") or 0,)))
    d["payments"] = q("SELECT p.*, pr.code AS promo_code FROM payments p LEFT JOIN promos pr ON pr.id=p.promo_id "
                      "WHERE p.user_id=? ORDER BY p.id DESC", (uid,))
    return ok(d)


async def user_action(request: Request):
    uid = int(request.path_params["id"])
    if not q1("SELECT id FROM users WHERE id=?", (uid,)):
        raise ApiError("Пользователь не найден", 404)
    act = request.path_params["action"]
    d = await body(request)
    if act == "reset_traffic":
        ex("UPDATE users SET used_up=0, used_down=0 WHERE id=?", (uid,))
    elif act == "extend":
        core.extend_user(uid, float(d.get("days") or 30))
    elif act == "regen":
        core.regen_user(uid)
    elif act == "unsuspend":
        ex("UPDATE users SET suspended_until=0 WHERE id=?", (uid,))
    elif act == "devdel":
        if d.get("all"):
            devices.clear(uid)
        else:
            devices.remove(uid, int(d.get("id") or 0))
        return ok()
    elif act == "message":
        if not telegram_enabled() or not bot.bot:
            raise ApiError("Бот не запущен")
        u = q1("SELECT tg_id FROM users WHERE id=?", (uid,))
        if not u["tg_id"]:
            raise ApiError("У пользователя нет Telegram")
        await bot.notify(u["tg_id"], str(d.get("text", ""))[:3500])
    else:
        raise ApiError("Неизвестное действие")
    request_sync()
    return ok()


def promo_out(p: dict) -> dict:
    d = dict(p)
    d["plans"] = promo.plan_list(p)
    d["stats"] = promo.stats(p["id"])
    d["bot_link"] = f"https://t.me/{bot.username}?start={p['code']}" if telegram_enabled() and bot.username else ""
    t = time.time()
    d["state"] = ("disabled" if not p["enabled"] else "expired" if p["expires_at"] and p["expires_at"] < t
                  else "exhausted" if p["max_uses"] and p["used"] >= p["max_uses"] else "active")
    return d


def validate_promo(d: dict, pid: int = 0) -> dict:
    code = str(d.get("code", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_\-]{3,32}", code):
        raise ApiError("Промокод: 3–32 символа, латинские буквы, цифры, - и _")
    if q1("SELECT id FROM promos WHERE code=? COLLATE NOCASE AND id!=?", (code, pid)):
        raise ApiError("Такой промокод уже есть")
    discount = int(d.get("discount") or 0)
    if not 1 <= discount <= 100:
        raise ApiError("Скидка должна быть от 1 до 100%")
    plans = sorted({int(m) for m in d.get("plans") or [] if int(m) in payments.PLAN_OPTIONS})
    max_uses = max(0, int(d.get("max_uses") or 0))
    return {"code": code, "discount": discount, "months": ",".join(map(str, plans)),
            "expires_at": float(d.get("expires_at") or 0), "max_uses": max_uses,
            "reusable": 1 if d.get("reusable") else 0, "new_only": 1 if d.get("new_only") else 0,
            "enabled": 0 if d.get("enabled") is False else 1, "note": str(d.get("note") or "")[:200]}


async def promos_list(request: Request):
    if request.method == "POST":
        v = validate_promo(await body(request))
        pid = ex("INSERT INTO promos(code,discount,months,expires_at,max_uses,reusable,new_only,enabled,note,created) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?)", (*v.values(), time.time()))
        return ok(promo_out(promo.get(pid)))
    return ok([promo_out(p) for p in q("SELECT * FROM promos WHERE IFNULL(kind,'')='' ORDER BY id DESC")])


async def promo_one(request: Request):
    pid = int(request.path_params["id"])
    p = promo.get(pid)
    if not p:
        raise ApiError("Промокод не найден", 404)
    if request.method == "DELETE":
        ex("DELETE FROM promos WHERE id=?", (pid,))
        ex("UPDATE users SET promo_id=0 WHERE promo_id=?", (pid,))
        return ok()
    if request.method == "PATCH":
        d = await body(request)
        v = validate_promo({**p, "plans": promo.plan_list(p), **d}, pid)
        ex(f"UPDATE promos SET {', '.join(f'{k}=?' for k in v)} WHERE id=?", (*v.values(), pid))
        if d.get("reset_used"):
            ex("UPDATE promos SET used=0 WHERE id=?", (pid,))
    out = promo_out(promo.get(pid))
    out["uses"] = q("""SELECT pu.*, u.name, u.tg_username FROM promo_uses pu LEFT JOIN users u ON u.id=pu.user_id
                       WHERE pu.promo_id=? ORDER BY pu.id DESC LIMIT 100""", (pid,))
    return ok(out)


def _zip_response(data: bytes, name: str) -> Response:
    return Response(data, media_type="application/zip",
                    headers={"content-disposition": f'attachment; filename="{name}"', "cache-control": "no-store"})


async def after_restore():
    nodes._ctx_cache.clear()
    request_sync()
    CODES.clear()
    asyncio.create_task(bot.start())


async def backup_download(request: Request):
    try:
        parts = backup.clean_parts(request.query_params.get("parts") or "")
        data = await asyncio.to_thread(backup.make_zip, parts)
    except backup.BackupError as e:
        raise ApiError(str(e))
    suffix = "" if parts == backup.ALL_PARTS else "-partial"
    return _zip_response(data, f"hidevp-backup{suffix}-{time.strftime('%Y%m%d-%H%M')}.zip")


async def backup_restore(request: Request):
    mode = request.query_params.get("mode", "merge")
    data = await request.body()
    if not data:
        raise ApiError("Выберите файл резервной копии")
    try:
        res = await asyncio.to_thread(backup.restore, data, mode)
    except backup.BackupError as e:
        raise ApiError(str(e))
    await after_restore()
    return ok(res)


async def backups_list(request: Request):
    return ok(backup.list_backups())


async def backup_schedule(request: Request):
    if request.method == "PUT":
        d = await body(request)
        if "auto" in d:
            if d["auto"] not in ("off", *backup.PERIODS):
                raise ApiError("Неизвестный период")
            set_setting("backup_auto", d["auto"])
        if "keep" in d:
            try:
                keep = int(d["keep"])
            except (TypeError, ValueError):
                keep = 0
            if not 1 <= keep <= 100:
                raise ApiError("Хранить можно от 1 до 100 копий")
            set_setting("backup_keep", str(keep))
    return ok(backup.schedule())


async def backup_loop():
    await asyncio.sleep(60)
    while True:
        try:
            if backup.scheduled_due():
                p = await asyncio.to_thread(backup.auto_backup, "scheduled")
                log.info("scheduled backup %s", p.name)
        except Exception:
            log.exception("scheduled backup")
        await asyncio.sleep(600)


def _pay_out(cfg: dict) -> dict:
    enabled = site_methods({}, cfg)
    warning = ""
    if cfg["mode"] == "auto" and not any(m != "manual" for m in enabled):
        warning = ("Нет доступных автоматических способов оплаты. Проверьте цены и подключите "
                   "ЮKassa, ЮMoney, Platega или работающего бота Telegram с настроенным способом оплаты.")
    return {"config": cfg, "enabled": enabled, "warning": warning, "currencies": payments.CURRENCIES,
            "assets": list(payments.CRYPTO_ASSETS), "stars_prices": {str(k): v for k, v in prices().items()},
            "plan_options": list(payments.PLAN_OPTIONS),
            "methods": {m: {"ru": n[0], "en": n[1], "ready": payments.configured(m, cfg)} for m, n in payments.METHOD_NAMES.items()},
            "pending": payments.manual_pending(), "bot": bot_status(), "admins": admin_notify_state(),
            "yoomoney_hook": (core.public_url() + "/pay/yoomoney") if core.public_url() else ""}


async def pay_record(request: Request):
    try:
        recorded = payments.record_manual(await body(request), current_admin(request)["username"])
    except payments.PayError as e:
        raise ApiError(str(e))
    if recorded:
        request_sync()
    return ok(duplicate=not recorded)


async def user_cancel(request: Request):
    with transaction():
        u = find_user_by_token(request.path_params["token"])
        oid = request.path_params["id"]
        if not u or not q1("SELECT id FROM manual_payments WHERE id=? AND user_id=? AND created>=? AND status='new'",
                           (oid, u["id"], u["created"] or 0)):
            raise ApiError("Заявка недоступна для отмены", 409)
        ex("UPDATE manual_payments SET status='cancelled' WHERE id=? AND status='new'", (oid,))
    return ok({"manual_order": None})


async def user_claim(request: Request):
    with transaction():
        u = find_user_by_token(request.path_params["token"])
        oid = request.path_params["id"]
        if not u or not q1("SELECT id FROM manual_payments WHERE id=? AND user_id=? AND created>=?",
                           (oid, u["id"], u["created"] or 0)):
            raise ApiError("Заявка не найдена", 404)
        ex("UPDATE manual_payments SET status='claimed', claimed=? WHERE id=? AND status='new'", (time.time(), oid))
        order = q1("SELECT * FROM manual_payments WHERE id=?", (oid,))
        return ok({"manual_order": payments.public_order(order)})


async def pay_manual(request: Request):
    oid, act = int(request.path_params["id"]), request.path_params["action"]
    if act not in ("confirm", "reject"):
        raise ApiError("Неизвестное действие")
    a = current_admin(request)
    st = await bot.manual_decide(oid, act == "confirm", "admin:" + a["username"])
    if not st:
        raise ApiError("Заявка уже обработана")
    return ok({"status": st, "pending": payments.manual_pending()})


async def pay_settings(request: Request):
    if request.method == "PUT":
        try:
            cfg = payments.save(await body(request))
            if bot.bot:
                asyncio.create_task(bot.refresh_commands())
        except payments.PayError as e:
            raise ApiError(str(e))
    else:
        cfg = payments.load()
    result = _pay_out(cfg)
    if request.method == "GET":
        result["reviews"] = q("SELECT user_id,charge,amount,currency,method,created FROM payment_reviews ORDER BY id DESC")
    return ok(result)


async def pay_check_crypto(request: Request):
    d = await body(request)
    cfg = payments.load()
    if d.get("token"):
        cfg["crypto"].update(token=str(d["token"]).strip(), testnet=bool(d.get("testnet")))
    try:
        return ok(await asyncio.to_thread(payments.crypto_check, cfg))
    except payments.PayError as e:
        raise ApiError(str(e))


async def user_pay(request: Request):
    u = find_user_by_token(request.path_params["token"])
    if not u:
        raise ApiError("Пользователь не найден", 404)
    if not _rate("pay:" + u["token"], 10, 3600):
        raise ApiError("Слишком много запросов. Попробуйте через час.", 429)
    d = await body(request)
    try:
        method, months = str(d.get("method", "")), int(str(d.get("months") or 0))
    except (TypeError, ValueError):
        raise ApiError("Тариф недоступен.")
    cfg = payments.load()
    if method not in site_methods(u, cfg) or not payments.base_price(method, months, cfg):
        raise ApiError("Тариф недоступен.")
    LANG.set(core.user_lang(u))
    try:
        if method == "manual":
            base, amount, discount = bot._offer(u, months, method)
            if amount == 0:
                raise payments.PayError("free")
            order = payments.create_manual(u, months, amount, base, discount)
            return ok({"manual_order": payments.public_order(order)})
        url = await bot.invoice_link(u, months, method)
    except payments.PayError as e:
        if str(e) == "free":
            return ok({"free": True, "bot": bot_link()})
        raise ApiError(str(e))
    except Exception as e:
        log.warning("site payment %s: %s", method, e)
        raise ApiError("Не удалось создать счёт. Попробуйте другой способ оплаты или позже.", 502)
    return ok({"url": url})


def site_methods(u: dict, cfg: dict) -> list:
    if u.get("forever"):
        return []
    ready = telegram_enabled() and bot.bot and bot.status()["running"] and not bot.error
    return [method for method in payments.enabled(cfg)
            if method in payments.EXT or method == "manual" or ready]


def site_plans(u: dict) -> list:
    cfg = payments.load()
    methods = site_methods(u, cfg)
    if not methods:
        return []
    p = promo.get(u.get("promo_id") or 0)
    if p and promo.check(p, u):
        p = None
    out = []
    for m in payments.plans(cfg):
        opts = []
        for meth in methods:
            base, cost = payments.quote(meth, m, p, cfg)
            if base:
                cur = payments.currency(meth, cfg)
                opts.append({"method": meth, "price": payments.fmt(cost, cur), "full": payments.fmt(base, cur),
                             "discount": cost != base})
        if opts:
            out.append({"months": m, "options": opts})
    return out


async def notices_api(request: Request):
    if request.method == "POST":
        try:
            n = notices.create(await body(request))
        except notices.NoticeError as e:
            raise ApiError(str(e))
        return ok(n)
    return ok({"items": notices.list_all(), "kinds": notices.KINDS, "bot": bot_status(),
               "users": (q1("SELECT COUNT(*) c FROM users WHERE tg_id IS NOT NULL AND tg_id!=0") or {})["c"]})


async def notice_one(request: Request):
    nid = int(request.path_params["id"])
    if request.method == "DELETE":
        ex("DELETE FROM notices WHERE id=?", (nid,))
        cnt = notices.sent_messages(nid)
        if cnt:
            asyncio.create_task(notices.delete_sent(bot, nid))
        return ok({"tg_deleting": cnt})
    old = notices.get(nid)
    try:
        n = notices.update(nid, await body(request))
    except notices.NoticeError as e:
        raise ApiError(str(e))
    if old and (old["text"], old["text_en"], old["kind"]) != (n["text"], n["text_en"], n["kind"]) and notices.sent_messages(nid):
        asyncio.create_task(notices.edit_sent(bot, n))
    return ok(n)


async def notice_send(request: Request):
    n = notices.get(int(request.path_params["id"]))
    if not n:
        raise ApiError("Уведомление не найдено")
    if not telegram_enabled() or not bot.bot:
        raise ApiError("Бот не запущен")
    ex("UPDATE notices SET sent_at=? WHERE id=?", (time.time(), n["id"]))
    asyncio.create_task(notices.broadcast(bot, n))
    return ok({"started": True})


async def stats_api(request: Request):
    return ok(await asyncio.to_thread(stats.report, stats.parse(request.query_params)))


async def stats_csv(request: Request):
    data = await asyncio.to_thread(stats.export_csv, stats.parse(request.query_params))
    return Response(data, media_type="text/csv; charset=utf-8",
                    headers={"content-disposition": f'attachment; filename="hidevp-payments-{time.strftime("%Y%m%d")}.csv"'})


def _tg_hint(err: str) -> str:
    e = err.lower()
    if not err:
        return ""
    if "chat not found" in e or "initiate conversation" in e or "blocked" in e or "deactivated" in e:
        return "Откройте бота с этого аккаунта и нажмите «Старт» (/start) — без этого бот не может писать"
    if "бот не запущен" in e:
        return "Бот не запущен — проверьте токен"
    return err[:200]


def admin_notify_state() -> dict:
    try:
        last = json.loads(get_setting("admin_notify") or "{}")
    except ValueError:
        last = {}
    ids = sorted(bot.admin_ids())
    res = last.get("results") or {}
    return {"ids": ids, "ts": last.get("ts", 0),
            "results": [{"id": i, "ok": res.get(str(i)) == "", "known": str(i) in res,
                         "error": _tg_hint(res.get(str(i), ""))} for i in ids]}


async def admin_link(request: Request):
    if not telegram_enabled() or not bot.username:
        raise ApiError("Бот не запущен")
    code = secrets.token_hex(4).upper()
    set_setting("admin_link", json.dumps({"code": code, "until": time.time() + 900}))
    return ok({"code": code, "url": f"https://t.me/{bot.username}?start=admin_{code}", "bot": bot.username, "ttl": 900})


async def admin_test(request: Request):
    if not telegram_enabled() or not bot.bot:
        raise ApiError("Бот не запущен")
    if not bot.admin_ids():
        raise ApiError("Не указан ни один Telegram ID администратора")
    await bot.notify_admins(TA_test())
    return ok(admin_notify_state())


def TA_test() -> str:
    return ("🔔 Проверка: уведомления администратору HideVP приходят." if get_setting("lang", "ru") != "en"
            else "🔔 Test: HideVP admin notifications are delivered.")


async def admin_notify_get(request: Request):
    return ok(admin_notify_state())


async def bot_ui(request: Request):
    if request.method == "PUT":
        try:
            cfg = botui.save(await body(request))
        except botui.BotUiError as e:
            raise ApiError(str(e))
        except (TypeError, ValueError):
            raise ApiError("Неверные данные")
    else:
        cfg = botui.load()
    return ok({"config": cfg, "defaults": botui.defaults(), "builtin": botui.BUILTIN, "hints": botui.BUILTIN_HINT,
               "placeholders": botui.PLACEHOLDERS, "bot": bot_status(),
               "title": get_setting("panel_title", "VPN"), "support": get_setting("support"),
               "public_url": core.public_url()})


async def backup_create(request: Request):
    d = await body(request)
    try:
        parts = backup.clean_parts(d.get("parts") or "")
        p = await asyncio.to_thread(backup.auto_backup, "manual", parts)
    except backup.BackupError as e:
        raise ApiError(str(e))
    return ok({"name": p.name})


async def backup_file(request: Request):
    name = request.path_params["name"]
    try:
        data = backup.read_backup(name)
    except backup.BackupError as e:
        raise ApiError(str(e), 404)
    if request.method == "POST":
        try:
            res = await asyncio.to_thread(backup.restore, data, request.query_params.get("mode", "replace"))
        except backup.BackupError as e:
            raise ApiError(str(e))
        await after_restore()
        return ok(res)
    if request.method == "DELETE":
        (backup.BACKUP_DIR / Path(name).name).unlink(missing_ok=True)
        return ok()
    return _zip_response(data, name)


async def update_state(request: Request):
    if request.method == "POST":
        return ok(await asyncio.to_thread(update.check))
    return ok(update.state())


async def update_master(request: Request):
    d = await body(request)
    manager = ip_https.manager()
    if manager and manager.busy:
        raise ApiError("Дождитесь завершения текущей операции", 409)
    if manager and manager.active and d.get("rollback") and update.vt(str(d.get("version") or "")) < (2, 0, 4):
        raise ApiError("Перед откатом на старую версию отключите HTTPS по IP", 409)
    if d.get("rollback") and any(openvpn.node_busy(n["id"]) for n in q("SELECT id FROM nodes")):
        raise ApiError("Откат требует предварительного удаления сетей OpenVPN", 409)
    try:
        res = await asyncio.to_thread(update.start_master_update, str(d.get("version") or "") or None,
                                      bool(d.get("rollback")))
    except update.UpdateError as e:
        raise ApiError(str(e))
    return ok(res)


async def update_log(request: Request):
    return JSONResponse({"log": update.read_log(), **update.state()}, headers={"cache-control": "no-store"})


async def node_update(request: Request):
    nid = int(request.path_params["id"])
    n = q1("SELECT * FROM nodes WHERE id=?", (nid,))
    if not n:
        raise ApiError("Сервер не найден", 404)
    info = json.loads(n.get("info") or "{}")
    if not info.get("version"):
        raise ApiError("Нет связи с work-панелью — нажмите «Обновить» на карточке сервера")
    if update.STATE.get("updating") and node_out(n)["is_master"]:
        raise ApiError("Идёт обновление master-панели — work-панель на этом сервере обновится вместе с ней")
    d = await body(request)
    version, rollback = str(d.get("version") or "") or None, bool(d.get("rollback"))
    try:
        payload = await asyncio.to_thread(update.agent_payload, version)
        if _vt(payload["version"]) < (2, 0, 0):
            check_detach(nid)
        if version:
            update.target_check(payload["version"], info.get("version", ""), rollback)
        elif not payload["version"] or _vt(payload["version"]) <= _vt(info.get("version", "")):
            raise update.UpdateError("Нет информации об обновлении")
    except update.UpdateError as e:
        raise ApiError(str(e))
    try:
        r = await nodes.call(n, "POST", "/api/self-update", payload, timeout=180)
    except nodes.NodeError as e:
        raise ApiError(f"Узел «{n['name']}»: {e}")
    ex("UPDATE nodes SET info=? WHERE id=?", (json.dumps({**info, "updating": payload["version"]}), nid))
    return ok({"started": True, "version": payload["version"], **(r or {})})


def _node_or_404(request: Request) -> dict:
    n = q1("SELECT * FROM nodes WHERE id=?", (int(request.path_params["id"]),))
    if not n:
        raise ApiError("Сервер не найден", 404)
    return n


async def node_socks(request: Request):
    n = _node_or_404(request)
    if request.method == "GET":
        return ok({"on": bool(n.get("socks_port") and n.get("socks_pass")), "port": n.get("socks_port") or 0,
                   "links": core.socks_links(n), "agent_ok": _agent_ok(n, "1.2.3"),
                   "agent": json.loads(n.get("info") or "{}").get("version", "")})
    if request.method == "DELETE":
        ex("UPDATE nodes SET socks_port=0, socks_user='', socks_pass='' WHERE id=?", (n["id"],))
        request_sync()
        return ok()
    d = await body(request)
    try:
        port = int(d.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ApiError("Укажите порт от 1 до 65535")
    if not _agent_ok(n, "1.2.3"):
        raise ApiError("SOCKS5 работает с work-панелью 1.2.3 и новее — сначала обновите сервер")
    if port != int(n.get("socks_port") or 0) or not n.get("socks_pass"):
        await port_guard(n["id"], port, None, bool(d.get("force")), "socks")
    user, pw = n.get("socks_user") or "", n.get("socks_pass") or ""
    if d.get("regen") or not pw:
        user, pw = "u" + secrets.token_hex(4), secrets.token_urlsafe(18)
    ex("UPDATE nodes SET socks_port=?, socks_user=?, socks_pass=? WHERE id=?", (port, user, pw, n["id"]))
    request_sync()
    n = q1("SELECT * FROM nodes WHERE id=?", (n["id"],))
    return ok({"on": True, "port": port, "links": core.socks_links(n), "agent_ok": True})


async def docs(request: Request):
    lang = "en" if LANG.get() == "en" else "ru"
    return ok({"html": (STATIC / "docs" / f"{lang}.html").read_text(encoding="utf-8")})


async def node_update_log(request: Request):
    n = q1("SELECT * FROM nodes WHERE id=?", (int(request.path_params["id"]),))
    if not n:
        raise ApiError("Сервер не найден", 404)
    try:
        r = await nodes.call(n, "GET", "/api/update-log", timeout=8)
        return JSONResponse({"log": update.progress_log((r or {}).get("log", "")),
                             "version": (r or {}).get("version", ""), "reachable": True},
                            headers={"cache-control": "no-store"})
    except nodes.NodeError as e:
        return ok({"log": "", "version": "", "reachable": False, "error": str(e)})


async def updates_overview(request: Request):
    force = request.query_params.get("force") == "1"
    st = await asyncio.to_thread(update.check) if force or not update.STATE["checked_at"] else update.state()
    st = {**st, "error": tr(st.get("error", ""))}
    rel = await asyncio.to_thread(update.releases, force)
    pv = panel_versions()
    stale = [n for n in q("SELECT * FROM nodes") if force or json.loads(n.get("info") or "{}").get("updating")]
    if stale:
        await asyncio.gather(*(_live_info(n, timeout=5) for n in stale))
    items = []
    for n in q("SELECT * FROM nodes ORDER BY id"):
        d = node_out(n)
        items.append({"id": n["id"], "name": n["name"], "host": n["host"], "flag": d["flag"], "status": n["status"],
                      "version": d["info"].get("version", ""), "updating": d["info"].get("updating", ""),
                      "is_master": d["is_master"], "error": d["error"]})
    return ok({"master": {"installed": pv["master"], "agent_files": pv["agent"]}, "update": st,
               "releases": rel["items"], "releases_error": rel["error"], "nodes": items})


async def notify_update(st: dict):
    await bot.notify_admins(
        (f"⬆️ Доступна новая версия HideVP: <b>{st['latest_version']}</b> (у вас {st['installed']}).\n"
         "Обновить: админка → Обновления.") if get_setting("lang", "ru") != "en" else
        (f"⬆️ A new HideVP version is available: <b>{st['latest_version']}</b> (you have {st['installed']}).\n"
         "Update: admin panel → Updates."))


SETTING_KEYS = ("panel_title", "public_url", "bot_enabled", "bot_token", "admin_tg_ids", "support",
                "default_traffic_limit_gb", "default_device_limit", "tg_route", "tg_node_id", "tg_proxy", "lang",
                "auto_select", "client_fragment", "stub_on", "stub_kind", "stub_title", "stub_html", "cabinet_path",
                "hide_node_api") + tuple(k for k in DEFAULT_SETTINGS if k.startswith("app_")) + (
                "device_mode", "hwid_ttl_days", "hwid_strict", "sub_hide_offline", "trial_days", "trial_phone", "ref_on",
                "ref_days", "ref_new_days", "wb_on", "wb_days", "wb_discount", "wb_valid", "churn_on", "scan_detect",
                "scan_ban", "scan_digest", "mon_on", "mon_down_min", "mon_disk", "mon_mem", "mon_xray")
FLAG_KEYS = ("hwid_strict", "sub_hide_offline", "trial_phone", "ref_on", "wb_on", "churn_on", "scan_detect", "scan_ban",
             "scan_digest", "mon_on", "mon_xray")
INT_KEYS = {"hwid_ttl_days": (1, 365, "Срок хранения устройства"), "trial_days": (0, 90, "Пробный период"),
            "ref_days": (0, 365, "Бонус за друга"), "ref_new_days": (0, 365, "Бонус другу"),
            "wb_days": (1, 60, "Через сколько дней"), "wb_discount": (1, 100, "Скидка"), "wb_valid": (1, 60, "Срок промокода"),
            "mon_down_min": (1, 120, "Время недоступности"), "mon_disk": (50, 99, "Порог диска"), "mon_mem": (50, 100, "Порог памяти")}
APP_FLAGS = ("app_web", "app_ping_open", "app_pin", "app_expand", "app_hide", "app_expire", "app_hide_url")
APP_CHOICES = {"app_ping": ("", "proxy", "proxy-head", "tcp", "icmp"), "app_sort": ("", "without", "ping", "alphabet"),
               "app_autoconnect": ("", "lastused", "lowestdelay", "random")}
RESERVED_PATHS = {"sub", "u", "api", "assets", "logout", "favicon.ico", "robots.txt"}
TG_KEYS = ("bot_enabled", "bot_token", "tg_route", "tg_node_id", "tg_proxy")


def validate_app_setting(k: str, v: str) -> str:
    v = " ".join(v.split()) if k != "app_announce" else v.replace("\r", "")
    if k in APP_CHOICES and v not in APP_CHOICES[k]:
        raise ApiError("Неизвестное значение настройки приложения")
    if k == "app_title":
        return v[:25]
    if k == "app_desc":
        return v[:200]
    if k == "app_announce":
        if len(v) > 200:
            raise ApiError("Объявление: до 200 символов")
        return v
    if k == "app_interval":
        try:
            n = int(v or 6)
        except ValueError:
            raise ApiError("Интервал обновления: целое число часов")
        if not 1 <= n <= 168:
            raise ApiError("Интервал обновления: от 1 до 168 часов")
        return str(n)
    if k == "app_announce_url" and v and not re.fullmatch(r"https?://[^\s<>\"']{3,300}", v):
        raise ApiError("Ссылка объявления должна начинаться с https://")
    if k == "app_email" and v and not re.fullmatch(r"[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}", v):
        raise ApiError("Неверный e-mail поддержки")
    if k == "app_provider" and v and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v):
        raise ApiError("Provider ID: латиница, цифры, дефис и подчёркивание")
    return v


def _b64h(text: str) -> str:
    return "base64:" + base64.b64encode(text.encode()).decode()


def public_support() -> str:
    value = get_setting("support").strip()
    if not telegram_enabled() and (re.fullmatch(r"@?[A-Za-z0-9_]{4,32}", value) or
                                   re.match(r"(?i)(tg:|(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)(?:/|$))", value)):
        return ""
    return value


def support_url() -> str:
    sup = public_support()
    if sup.startswith(("http://", "https://")):
        return sup
    if re.fullmatch(r"@?[A-Za-z0-9_]{4,32}", sup):
        return "https://t.me/" + sup.lstrip("@")
    return ""


def app_headers(u: dict) -> dict:
    g = get_setting
    title = (g("app_title") or g("panel_title", "VPN") or "VPN")[:25]
    st = core.user_status(u)
    h = {
        "profile-title": _b64h(title),
        "profile-update-interval": g("app_interval") or "6",
        "subscription-userinfo": f"upload={u['used_up']}; download={u['used_down']}; "
                                 f"total={u['traffic_limit']}; expire={0 if u.get('forever') else int(u['expires_at'])}",
        "content-disposition": f'attachment; filename="{title}"'.encode("ascii", "ignore").decode(),
        "cache-control": "no-store",
    }
    if g("app_web") != "0":
        h["profile-web-page-url"] = core.user_page_url(u)
    if g("app_desc"):
        h["profile-description"] = _b64h(g("app_desc"))
    if support_url():
        h["support-url"] = support_url()
    if g("app_email"):
        h["support-email"] = g("app_email")
    ann = notices.announce(u, core.user_lang(u)) or g("app_announce")
    if st != "active":
        ann = f"Подписка неактивна: {core.STATUS_TEXT[st]}" if core.user_lang(u) != "en" else \
            f"Subscription inactive: {core.STATUS_TEXT_EN[st]}"
    if ann:
        h["announce"] = _b64h(ann[:200])
    if g("app_announce_url") and ann:
        h["announce-url"] = g("app_announce_url")
    if g("app_provider"):
        h["providerid"] = g("app_provider")
    for key, header in (("app_ping", "ping-type"), ("app_sort", "subscriptions-sort-type"),
                        ("app_autoconnect", "subscription-autoconnect-type")):
        if g(key):
            h[header] = g(key)
    if g("app_autoconnect"):
        h["subscription-autoconnect"] = "1"
    if g("app_ping_open") == "1":
        h["subscription-ping-onopen-enabled"] = "1"
    if g("app_pin") == "1":
        h["subscription-pin"] = "1"
    if g("app_expand") == "1":
        h["subscriptions-collapse"] = "0"
        h["subscriptions-expand-now"] = "1"
    if g("app_hide") == "1":
        h["hide-settings"] = "1"
    if g("app_hide_url") == "1":
        h["hide-url"] = "1"
    if g("app_expire") != "0" and not u.get("forever"):
        h["sub-expire"] = "1"
        h["notification-subs-expire"] = "1"
        h["sub-expire-button-link"] = core.user_page_url(u)
    return h


async def ip_access(request: Request):
    """No client-supplied host, port, ACME server, command or filesystem path."""
    manager = ip_https.manager() if request.app.state.ip_listener else None
    local = (request.scope.get("server") or ("",))[0] == "127.0.0.1"
    if manager is None:
        domain = get_setting("public_url").startswith("https://")
        state = dict(supported=False, reason="domain" if domain else "local", ip="", port=0,
                     mode="https" if domain else "http", busy=False, renewing=False, expires_at=0, error="")
    else:
        state = manager.status(local)
    if request.method == "POST":
        if not manager or not state["supported"] or not manager.current():
            raise ApiError("Войдите напрямую по публичному IPv4 панели", 403)
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise ApiError("Требуется JSON")
        d = await body(request)
        actor = current_admin(request)
        if not actor:
            raise ApiError("Требуется вход", 401)
        if manager.busy or update.state()["updating"]:
            raise ApiError("Дождитесь завершения текущей операции", 409)
        if d.get("mode") == "https" and not manager.active:
            if d.get("agree") is not True:
                raise ApiError("Подтвердите условия выпуска сертификата")
            if not manager.begin():
                raise ApiError("Повторите попытку через минуту", 429)
        elif d.get("mode") == "http" and manager.active:
            if not request.scope.get("ip_tls") or d.get("confirm") is not True:
                raise ApiError("Подтвердите переход на HTTP", 403)
            admin_id = actor["id"]
            key = "https:" + str(admin_id)
            now = time.time()
            FAILS[key] = [t for t in FAILS.get(key, []) if now - t < 600]
            if len(FAILS[key]) >= 5:
                raise ApiError("Слишком много попыток. Подождите 10 минут.", 429)
            admin = q1("SELECT pass_hash FROM admins WHERE id=?", (admin_id,))
            if not core.check_password(str(d.get("password", "")), admin["pass_hash"]):
                FAILS[key].append(now)
                raise ApiError("Текущий пароль неверен", 403)
            FAILS.pop(key, None)
            manager.disable()
        else:
            raise ApiError("Проверьте выбранный протокол", 409)
        state = manager.status()
    return JSONResponse(state, headers={"cache-control": "no-store"})


async def settings(request: Request):
    if request.method == "PUT":
        d = await body(request)
        old_tg = [get_setting(k) for k in TG_KEYS]
        if "bot_enabled" in d:
            if str(d["bot_enabled"]) not in ("0", "1"):
                raise ApiError("Укажите 0 или 1 для Telegram")
            if str(d["bot_enabled"]) == "0":
                if not str(d.get("bot_token") or "").strip():
                    d.pop("bot_token", None)
                if telegram_enabled() and d.get("confirm_bot_disable") is not True:
                    pending = q1("SELECT id FROM manual_payments WHERE status IN ('new','claimed') LIMIT 1")
                    if pending or {"stars", "card"}.intersection(payments.enabled()):
                        raise ApiError("Проверьте незавершённые оплаты и заявки. После отключения бот не получит "
                                       "подтверждения платежей Telegram.", 409, {"confirm_bot_disable": True})
        changes = {}
        for k in SETTING_KEYS:
            if k in d:
                v = str(d[k]).strip()
                if k == "public_url":
                    v = v.rstrip("/")
                    manager = ip_https.manager()
                    if manager and (manager.active or manager.busy):
                        if v in (core.public_url(), get_setting("public_url").rstrip("/")):
                            continue
                        raise ApiError("Измените адрес через SSH", 409)
                    if v and not v.startswith("https://") and v not in (active_url(), "http://127.0.0.1:" + get_setting("web_port")):
                        raise ApiError("Для публичного адреса требуется HTTPS")
                if k.startswith("app_"):
                    v = validate_app_setting(k, v)
                if k in ("auto_select", "client_fragment", "stub_on", "hide_node_api") + APP_FLAGS + FLAG_KEYS:
                    v = "1" if v in ("1", "true", "True") else "0"
                if k in INT_KEYS:
                    lo, hi, label = INT_KEYS[k]
                    try:
                        n = int(float(v or 0))
                    except ValueError:
                        raise ApiError(f"{tr(label)}: укажите число")
                    if not lo <= n <= hi:
                        raise ApiError(f"{tr(label)}: от {lo} до {hi}")
                    v = str(n)
                if k == "device_mode" and v not in ("ip", "hwid", "both"):
                    raise ApiError("Неизвестный способ подсчёта устройств")
                if k == "stub_kind" and v not in stub.KINDS:
                    raise ApiError("Неизвестный вид страницы-заглушки")
                if k == "stub_html":
                    v = str(d[k])
                    if len(v) > 300_000:
                        raise ApiError("Свой HTML слишком большой — до 300 КБ")
                if k == "stub_title":
                    v = v[:120]
                if k == "cabinet_path":
                    v = v.strip("/").lower()
                    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,39}", v):
                        raise ApiError("Адрес кабинета: 3–40 символов, латиница, цифры и дефис")
                    if v in RESERVED_PATHS or v == get_setting("web_path").strip("/").lower():
                        raise ApiError("Этот адрес кабинета занят — выберите другой")
                if k == "lang" and v not in ("ru", "en"):
                    raise ApiError("Неизвестное действие")
                if k == "tg_route" and v not in ("direct", "node", "proxy"):
                    raise ApiError("Неизвестный способ подключения к Telegram")
                if k == "tg_proxy" and v and not v.startswith(("socks5://", "socks5h://", "http://", "https://")):
                    raise ApiError("Прокси: формат socks5://host:port или http://host:port")
                changes[k] = v
        if "prices" in d:
            try:
                changes["prices"] = json.dumps(payments.stars_prices(d["prices"]))
            except payments.PayError as e:
                raise ApiError(str(e))
        with transaction():
            if changes.get("scan_ban") == "0" and get_setting("scan_ban") == "1":
                ex("UPDATE scanners SET banned_until=0")
            if "public_url" in changes and get_setting("legacy_http") == "1" and changes["public_url"] != active_url():
                set_setting("legacy_http", "0")
                set_setting("listen_host", "127.0.0.1")
            for key, value in changes.items():
                set_setting(key, value)
            if get_setting("stub_on") == "1" and not get_setting("cabinet_path"):
                set_setting("cabinet_path", "c-" + secrets.token_hex(4))
            if not telegram_enabled():
                set_setting("admin_link", "")
        if not telegram_enabled():
            CODES.clear()
        if "hide_node_api" in d or "sub_hide_offline" in d:
            request_sync()
        if [get_setting(k) for k in TG_KEYS] != old_tg or d.get("restart_bot"):
            try:
                await asyncio.wait_for(asyncio.shield(bot.start()), timeout=25)
            except asyncio.TimeoutError:
                bot.error = "Подключение к Telegram занимает слишком долго — проверьте способ подключения"
    out = {k: get_setting(k) for k in SETTING_KEYS}
    out["public_url"] = core.public_url()
    out["prices"] = {str(k): v for k, v in prices().items()}
    out["bot"] = bot_status()
    out["nodes"] = [{"id": n["id"], "name": n["name"], "flag": core.flag(n["country_code"]), "country_code": n["country_code"],
                     "status": n["status"], "info": json.loads(n["info"] or "{}")}
                    for n in q("SELECT * FROM nodes ORDER BY id")]
    out["web_port"] = get_setting("web_port")
    out["web_path"] = get_setting("web_path")
    out["cabinet_url"] = core.cabinet_url()
    return ok(out)


def find_user_by_token(token: str):
    return q1("SELECT * FROM users WHERE token=?", (token,)) if token else None


async def subscription(request: Request):
    u = find_user_by_token(request.path_params["token"])
    if not u:
        return not_found(request)
    dev = devices.check(u, dict(request.headers), client_ip(request)) if core.user_status(u) == "active" else "ok"
    links = core.user_links(u) if core.user_status(u) == "active" and dev == "ok" else []
    headers = app_headers(u)
    if dev != "ok":
        en = core.user_lang(u) == "en"
        msg = ((f"Device limit reached ({devices.limit_for(u)}). Unlink an old device on your page."
                if en else f"Достигнут лимит устройств ({devices.limit_for(u)}). Отвяжите старое устройство на своей странице.")
               if dev == "limit" else
               ("Open the subscription in Happ or INCY." if en else "Откройте подписку в приложении Happ или INCY."))
        headers["announce"] = _b64h(msg)
    ua = request.headers.get("user-agent", "").lower()
    if (core.json_sub_on() and core.user_status(u) == "active" and links
            and (any(k in ua for k in ("happ", "incy")) or request.query_params.get("format") == "json")):
        body_json = json.dumps(core.user_json(u, core.user_lang(u)), ensure_ascii=False)
        return Response(body_json, media_type="application/json; charset=utf-8", headers=headers)
    payload = base64.b64encode("\n".join(links).encode()).decode()
    return Response(payload, media_type="text/plain; charset=utf-8", headers=headers)


async def user_page(request: Request):
    u = find_user_by_token(request.path_params["token"])
    if not u:
        return not_found(request)
    st = core.user_status(u)
    data = {
        "title": get_setting("panel_title", "VPN"),
        "name": u["name"] or (("@" + u["tg_username"]) if u["tg_username"] else f"Пользователь #{u['id']}"),
        "status": st, "status_text": core.STATUS_TEXT[st],
        "expires": core.expires_text(u), "expires_ts": 0 if u.get("forever") else u["expires_at"],
        "forever": bool(u.get("forever")),
        "days_left": max(0, int((u["expires_at"] - time.time()) // core.DAY)) if u["expires_at"] else 0,
        "used": u["used_up"] + u["used_down"], "up": u["used_up"], "down": u["used_down"],
        "limit": u["traffic_limit"], "device_limit": u["device_limit"],
        "devices": len(json.loads(u["online_ips"] or "[]")) if devices.mode() == "ip" else len(devices.list_for(u["id"])),
        "device_mode": devices.mode(),
        "device_list": [{"id": x["id"], "name": " ".join(y for y in (x["model"], x["os"]) if y).strip(),
                         "last": x["last_seen"]} for x in devices.list_for(u["id"])] if devices.hwid_on() else [],
        "mtproxy": [{"name": x["name"], "cc": (x["cc"] or "").lower() if re.fullmatch(r"[A-Za-z]{2}", x["cc"] or "") else "",
                     "url": x["url"]} for x in core.mt_links(u)],
        "ref": ({"link": growth.ref_link(bot.username, u), **growth.ref_stats(u["id"]),
                 "days_bonus": growth._int("ref_days", 7)} if bot.sales_enabled() and get_setting("ref_on", "0") == "1" and bot.username else None),
        "sub_url": core.sub_url(u), "happ": core.happ_link(u), "incy": core.incy_link(u), "qr": qr.svg(core.sub_url(u)),
        "logged_in": request.cookies.get(_cookie_name(request, USER_COOKIE)) == u["token"],
        "servers": [{"name": core.render_name(r["name"], u, r["n_name"] or ""), "flag": core.flag(r["n_cc"]),
                     "cc": (r["n_cc"] or "").lower() if re.fullmatch(r"[A-Za-z]{2}", r["n_cc"] or "") else ""}
                    for r in core._vpn_rows()],
        "telegram_enabled": telegram_enabled(), "bot": bot.username if telegram_enabled() else "",
        "support": public_support(), "lang": core.user_lang(u),
        "payment_mode": payments.load()["mode"],
        "manual_order": payments.public_order(payments.latest_manual(u)),
        "plans": [] if u.get("forever") else site_plans(u),
        "notices": notices.public(u, core.user_lang(u)),
        "promo": (lambda p: {"code": p["code"], "discount": p["discount"]} if p and not promo.check(p, u) else None)(
            promo.get(u.get("promo_id") or 0)),
    }
    if not data["plans"]:
        data["promo"] = None
    page = (STATIC / "user.html").read_text(encoding="utf-8")
    page = page.replace("__DATA__", json.dumps(data, ensure_ascii=False).replace("</", "<\\/"))
    return HTMLResponse(page, headers={"cache-control": "no-store"})


async def user_device(request: Request):
    u = find_user_by_token(request.path_params["token"])
    if not u:
        raise ApiError("Пользователь не найден", 404)
    devices.remove(u["id"], int(request.path_params["id"]))
    return ok()


async def payment_return(request: Request):
    # A browser redirect is not proof of payment. Never read or echo query parameters.
    en = request.headers.get("accept-language", "").lower().startswith("en")
    title = "Return to your account" if en else "Возврат в личный кабинет"
    hint = ("Go back to the original tab and refresh the page to check your subscription. "
            "If you closed it, reopen your personal link." if en else
            "Вернитесь в исходную вкладку и обновите страницу, чтобы проверить срок доступа. "
            "Если вы закрыли вкладку, снова откройте личную ссылку.")
    return HTMLResponse(f"""<!doctype html><html lang="{'en' if en else 'ru'}"><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>
        <style>body{{color-scheme:light dark;font:17px/1.5 system-ui;max-width:34em;margin:12vh auto;padding:1.5em}}
        h1{{font-size:1.45em}}</style><main><h1>{title}</h1><p>{hint}</p></main></html>""",
        headers={"cache-control": "no-store", "referrer-policy": "no-referrer"})


async def yoomoney_hook(request: Request):
    from urllib.parse import parse_qsl
    raw = (await request.body())[:20000]
    form = dict(parse_qsl(raw.decode("utf-8", "ignore"), keep_blank_values=True))
    cfg = payments.load()
    if not payments.ym_verify(form, cfg["yoomoney"].get("secret", "")):
        log.warning("yoomoney: bad signature from %s", client_ip(request))
        return PlainTextResponse("bad signature", status_code=400)
    row = q1("SELECT * FROM ext_payments WHERE provider='yoomoney' AND ext_id=?", (form.get("label", ""),))
    if not row:
        return PlainTextResponse("ok")
    if (form.get("currency") != "643" or form.get("test_notification") == "true"
            or form.get("codepro") == "true" or form.get("unaccepted") == "true"):
        return PlainTextResponse("ok")
    try:
        amount = form.get("withdraw_amount") if form.get("sign") else form.get("amount")
        paid = int(round(float(amount or form.get("amount") or 0) * 100))
    except (ValueError, OverflowError):
        paid = 0
    await payments.ext_mark_paid(row, paid, bot.on_ext_paid)
    return PlainTextResponse("ok")


def _public_v4(a: str) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global


async def node_ip_hook(request: Request):
    if not _rate("nodeip:" + client_ip(request), 20, 3600):
        return JSONResponse({"error": "rate"}, status_code=429)
    d = await body(request)
    old, new = str(d.get("old") or ""), str(d.get("host") or "")
    try:
        port, ts = int(d.get("port") or 0), int(d.get("ts") or 0)
    except (TypeError, ValueError):
        return not_found(request)
    if not _public_v4(new) or abs(time.time() - ts) > 600:
        return not_found(request)
    node = None
    for n in q("SELECT * FROM nodes WHERE port=?", (port,)):
        calc = hmac.new(n["api_key"].encode(), f"{old}|{new}|{port}|{ts}".encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(calc, str(d.get("sig") or "")):
            node = n
            break
    if not node:
        return not_found(request)
    if node["host"] != new:
        probe = {**node, "id": -node["id"] - 1000, "host": new}
        try:
            await nodes.call(probe, "GET", "/api/ping", timeout=10)
        except nodes.NodeError as e:
            nodes.forget(probe["id"])
            log.warning("node %s announced %s but is not reachable there: %s", node["id"], new, e)
            return JSONResponse({"error": "unreachable"}, status_code=409)
        nodes.forget(probe["id"])
        ex("UPDATE nodes SET host=?, ip=? WHERE id=?", (new, new, node["id"]))
        nodes.forget(node["id"])
        log.info("node %s ip %s -> %s", node["id"], node["host"], new)
        asyncio.create_task(refresh_node(node["id"]))
        request_sync()
        await bot.notify_admins((f"🌐 Server “{node['name']}” changed IP: {node['host']} → {new}. Subscriptions update when users refresh them."
                                 if get_setting("lang", "ru") == "en" else
                                 f"🌐 Сервер «{node['name']}» сменил IP: {node['host']} → {new}. Подписки обновятся, когда пользователи обновят их в приложении."))
    return ok()


async def growth_api(request: Request):
    keys = ("trial_days", "trial_phone", "ref_on", "ref_days", "ref_new_days", "wb_on", "wb_days", "wb_discount",
            "wb_valid", "churn_on")
    return ok({"settings": {k: get_setting(k) for k in keys}, "report": growth.report(), "bot": bot.username if telegram_enabled() else "",
               "churn_labels": {k: {"ru": v[0], "en": v[1]} for k, v in growth.CHURN.items()}})


async def scanners_api(request: Request):
    if request.method == "POST":
        d = await body(request)
        act, ip = d.get("action"), str(d.get("ip") or "")[:64]
        if act == "unban":
            scan.unban(ip)
        elif act == "forget":
            scan.forget(ip)
        else:
            raise ApiError("Неизвестное действие")
    return ok({"items": scan.listing(), "detect": get_setting("scan_detect", "1"), "ban": get_setting("scan_ban", "0"),
               "digest": get_setting("scan_digest", "0")})


async def node_mtproto(request: Request):
    n = _node_or_404(request)
    if request.method == "GET":
        return ok({"on": bool(n.get("mt_port") and n.get("mt_key")), "port": n.get("mt_port") or 0,
                   "domain": n.get("mt_domain") or "", "agent_ok": _agent_ok(n, "1.7.0"),
                   "agent": json.loads(n.get("info") or "{}").get("version", ""),
                   "users": len(active_users()) if n.get("mt_port") else 0})
    if request.method == "DELETE":
        ex("UPDATE nodes SET mt_port=0 WHERE id=?", (n["id"],))
        request_sync()
        return ok()
    d = await body(request)
    try:
        port = int(d.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ApiError("Укажите порт от 1 до 65535")
    domain = str(d.get("domain") or "").strip().lower()
    if not HOST_RE.fullmatch(domain):
        raise ApiError("Укажите домен для маскировки: только латиница, цифры, точки и дефисы")
    if not _agent_ok(n, "1.7.0"):
        raise ApiError("MTProto-прокси работает с work-панелью 1.7.0 и новее — сначала обновите сервер")
    if port != int(n.get("mt_port") or 0):
        await port_guard(n["id"], port, None, bool(d.get("force")), "mtproto")
    key = n.get("mt_key") or ""
    if d.get("regen") or not key:
        key = secrets.token_hex(16)
    ex("UPDATE nodes SET mt_port=?, mt_domain=?, mt_key=? WHERE id=?", (port, domain, key, n["id"]))
    request_sync()
    return ok({"on": True, "port": port, "domain": domain})


async def pay_check_ext(request: Request):
    d = await body(request)
    prov = d.get("provider")
    if prov not in ("yookassa", "platega"):
        raise ApiError("Неизвестное действие")
    cfg = payments.load()
    for k, v in (d.get("config") or {}).items():
        if k in cfg[prov] and isinstance(v, str) and v.strip():
            cfg[prov][k] = v.strip()
    if not payments.configured(prov, cfg):
        raise ApiError("Укажите ключи доступа")
    try:
        return ok({"result": await asyncio.to_thread(payments.check_ext, prov, cfg)})
    except payments.PayError as e:
        raise ApiError(str(e))


async def user_lang(request: Request):
    u = find_user_by_token(request.path_params["token"])
    d = await body(request)
    if u and d.get("lang") in ("ru", "en"):
        ex("UPDATE users SET lang=? WHERE id=?", (d["lang"], u["id"]))
    return ok()


USER_COOKIE = "hv_u"
CODE_TTL = 300
CODES = core.login_codes
AUTH_HITS: dict[str, list[float]] = {}


def _rate(key: str, limit: int, window: int) -> bool:
    now = time.time()
    hits = [t for t in AUTH_HITS.get(key, []) if now - t < window]
    AUTH_HITS[key] = hits
    if len(hits) >= limit:
        return False
    hits.append(now)
    return True


def bot_link() -> str:
    return f"https://t.me/{bot.username}" if telegram_enabled() and bot.username else ""


def not_found(request: Request = None):
    if request is not None:
        scan.miss(client_ip(request), request.url.path, request.headers.get("user-agent", ""))
    if core.stub_on():
        return HTMLResponse(stub.NGINX_404, status_code=404, headers={"server": "nginx"})
    return PlainTextResponse("Not Found", status_code=404)


async def not_found_handler(request: Request, exc):
    return not_found(request)


async def home(request: Request):
    if scan.banned(client_ip(request)):
        return HTMLResponse(stub.NGINX_404, status_code=404, headers={"server": "nginx"})
    if core.stub_on():
        page = stub.render(get_setting("stub_kind", "personal"), get_setting("stub_title", ""), get_setting("stub_html", ""))
        return HTMLResponse(page, headers={"server": "nginx", "cache-control": "public, max-age=600"})
    return cabinet_page(request)


async def cabinet(request: Request):
    if core.stub_on() and request.path_params["slug"] == get_setting("cabinet_path") and not scan.banned(client_ip(request)):
        return cabinet_page(request)
    return not_found(request)


def cabinet_page(request: Request):
    tok = request.cookies.get(_cookie_name(request, USER_COOKIE))
    if tok and find_user_by_token(tok):
        return RedirectResponse(f"/u/{tok}", status_code=302)
    data = {"title": get_setting("panel_title", "VPN"), "bot": bot_link(), "support": public_support(),
            "telegram_enabled": telegram_enabled(),
            "lang": get_setting("lang", "ru") or "ru"}
    page = (STATIC / "login.html").read_text(encoding="utf-8")
    page = page.replace("__DATA__", json.dumps(data, ensure_ascii=False).replace("</", "<\\/"))
    return HTMLResponse(page, headers={"cache-control": "no-store"})


async def auth_request(request: Request):
    if not telegram_enabled():
        raise ApiError("Вход по телефону отключён. Используйте личную ссылку.", 403)
    d = await body(request)
    phone = core.normalize_phone(d.get("phone", ""))
    if not phone:
        raise ApiError("Введите номер телефона полностью")
    ip = client_ip(request)
    if scan.banned(ip):
        raise ApiError("Слишком много запросов. Попробуйте через час.", 429)
    _prune(AUTH_HITS, 3600)
    _prune(CODES, CODE_TTL)
    if not _rate("ip:" + ip, 10, 3600) or not _rate("all", 300, 3600):
        raise ApiError("Слишком много запросов. Попробуйте через час.", 429)
    u = q1("SELECT * FROM users WHERE phone=? AND tg_id IS NOT NULL", (phone,))
    if not u:
        await asyncio.sleep(random.uniform(0.3, 0.9))
        return ok({"status": "sent", "wait": 60, "bot": bot_link()})
    prev = CODES.get(phone)
    if prev and time.time() - prev["created"] < 60:
        return ok({"status": "sent", "wait": int(60 - (time.time() - prev["created"]))})
    if not _rate("phone:" + phone, 5, 3600):
        raise ApiError("Слишком много кодов для этого номера. Попробуйте через час.", 429)
    code = f"{random.SystemRandom().randint(0, 999999):06d}"
    pending = {"user_id": u["id"], "token": u["token"], "created": time.time(), "attempts": 0}
    CODES[phone] = pending
    try:
        sent = await bot.send_login_code(u["tg_id"], code, core.user_lang(u))
    finally:
        if CODES.get(phone) is pending:
            CODES.pop(phone)
        else:
            pending = None
    if not sent:
        raise ApiError("Не удалось отправить код в Telegram. Откройте бота и нажмите /start.", 503)
    if pending:
        CODES[phone] = dict(pending, code=code)
    return ok({"status": "sent", "wait": 60, "bot": bot_link()})


async def auth_verify(request: Request):
    if not telegram_enabled():
        raise ApiError("Вход по телефону отключён. Используйте личную ссылку.", 403)
    d = await body(request)
    phone = core.normalize_phone(d.get("phone", ""))
    entry = CODES.get(phone)
    if not _rate("verify:" + client_ip(request), 30, 3600):
        raise ApiError("Слишком много запросов. Попробуйте через час.", 429)
    if entry and "code" not in entry:
        raise ApiError("Дождитесь отправки кода")
    if not entry or time.time() - entry["created"] > CODE_TTL:
        CODES.pop(phone, None)
        raise ApiError("Неверный или устаревший код. Запросите новый.")
    entry["attempts"] += 1
    if entry["attempts"] > 5:
        CODES.pop(phone, None)
        raise ApiError("Слишком много неверных попыток. Запросите новый код.")
    if not hmac.compare_digest(str(d.get("code", "")).strip(), entry["code"]):
        raise ApiError(f"Неверный код. Осталось попыток: {5 - entry['attempts']}")
    CODES.pop(phone, None)
    u = q1("SELECT * FROM users WHERE id=? AND phone=? AND token=?",
           (entry["user_id"], phone, entry.get("token")))
    if not u:
        raise ApiError("Пользователь не найден")
    resp = ok({"redirect": f"/u/{u['token']}"})
    resp.set_cookie(_cookie_name(request, USER_COOKIE), u["token"], max_age=180 * 86400, httponly=True, samesite="lax",
                    path="/", secure=request.url.scheme == "https")
    return resp


async def user_logout(request: Request):
    resp = RedirectResponse("/" + get_setting("cabinet_path") if core.stub_on() else "/", status_code=302)
    resp.delete_cookie(_cookie_name(request, USER_COOKIE), path="/", secure=bool(request.scope.get("ip_tls")))
    return resp


CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")


def _host_only(h: str) -> str:
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h.split("]")[0] + "]"
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


MAX_BODY = 2 * 1024 * 1024
BIG_BODY = 101 * 1024 * 1024


def admin_allowed(peer: str) -> bool:
    import ipaddress
    rule = get_setting("admin_allow", "local")
    if rule == "public":
        return True
    try:
        addr = ipaddress.ip_address(peer)
        return addr.is_loopback or (rule != "local" and any(
            addr in ipaddress.ip_network(net) for net in rule.split()))
    except ValueError:
        return False


class SecurityMiddleware:

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        path = scope.get("path", "")
        peer = (scope.get("client") or ("",))[0]
        state = scope["app"].state
        base = state.base
        server = scope.get("server")
        address = getattr(state, "admin_http", None)
        direct = address is not None and server == address
        legacy = getattr(state, "legacy_url", "")
        local = peer in ("127.0.0.1", "::1")
        if (direct or legacy) and any(k in ("forwarded", "x-real-ip") or k.startswith("x-forwarded-") for k in headers):
            return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
        redirect_host = None
        ip_listener = getattr(state, "ip_listener", False)
        if direct or (legacy and not (local and server and server[0] == "127.0.0.1")):
            if direct:
                host = f"{address[0]}:{address[1]}"
                if get_setting("public_url").startswith("https://"):
                    return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
            else:
                # The actual destination can be a private IPv4 behind NAT.
                host = legacy.removeprefix("http://")
                if (not server or server[1] != int(host.rsplit(":", 1)[1])
                        or server[0].startswith("127.") or active_url() != legacy):
                    return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
            hosts = [v for k, v in scope["headers"] if k.lower() == b"host"]
            origins = [v for k, v in scope["headers"] if k.lower() == b"origin"]
            scheme = scope.get("scheme")
            tls = scheme == "https"
            # Browsers omit the default port when serializing Host and Origin.
            names = {host.encode()}
            if host.endswith(":443" if tls else ":80"):
                names.add(host.rsplit(":", 1)[0].encode())
            if (scheme not in ("http", "https") or len(hosts) != 1 or hosts[0] not in names
                    or (scope["method"] not in ("GET", "HEAD", "OPTIONS") and origins
                        and (len(origins) != 1 or origins[0] not in {scheme.encode() + b"://" + name for name in names}))):
                return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
            if ip_listener and not tls and server[1] == 80 and scope["method"] == "GET":
                token = re.fullmatch(r"/\.well-known/acme-challenge/([A-Za-z0-9_-]{1,256})", path)
                if token:
                    from .ip_cert import challenge
                    content = challenge(token[1])
                    return await PlainTextResponse(content or b"", status_code=200 if content else 404,
                                                   headers={"Cache-Control": "no-store"})(scope, receive, send)
            if direct and not (path in (base, base + "/") or path.startswith(base + "/api/")
                               or re.fullmatch(r"/assets/flags/[a-z]{2}\.svg", path)):
                return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
            if ip_listener:
                if ip_https.enabled():
                    if tls:
                        scope["ip_tls"] = True
                    else:
                        redirect_host = host
            if tls and not scope.get("ip_tls"):
                return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
        elif ip_listener and scope.get("scheme") != "http":
            return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
        elif scope.get("scheme") == "http" and not local:
            return await JSONResponse({"error": "HTTPS required"}, status_code=403)(scope, receive, send)
        if (direct or path == base or path.startswith(base + "/")) and not admin_allowed(peer):
            return await JSONResponse({"error": "Forbidden"}, status_code=403)(scope, receive, send)
        if redirect_host:
            if scope["method"] not in ("GET", "HEAD"):
                return await JSONResponse({"error": "HTTPS required"}, status_code=403)(scope, receive, send)
            from urllib.parse import quote_from_bytes
            raw = scope.get("raw_path") or path.encode()
            target = "https://" + redirect_host + "/" + quote_from_bytes(raw[1:], safe="/%:@!$&'()*+,;=-._~")
            if scope.get("query_string"):
                target += "?" + quote_from_bytes(scope["query_string"], safe="/?%:@!$&'()*+,;=-._~")
            return await RedirectResponse(target, status_code=307, headers={
                "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})(scope, receive, send)
        if scope["method"] not in ("GET", "HEAD", "OPTIONS") and "/api/" in path:
            origin = headers.get("origin", "")
            if origin and origin != "null":
                from urllib.parse import urlsplit
                if _host_only(urlsplit(origin).netloc) != _host_only(headers.get("host", "")):
                    resp = JSONResponse({"error": "Forbidden (origin)"}, status_code=403)
                    return await resp(scope, receive, send)
            elif origin == "null":
                resp = JSONResponse({"error": "Forbidden (origin)"}, status_code=403)
                return await resp(scope, receive, send)
        limit = BIG_BODY if path.endswith(("/api/backup/restore", "/api/backups/restore")) else MAX_BODY
        try:
            clen = int(headers.get("content-length") or 0)
        except ValueError:
            clen = 0
        if clen > limit:
            resp = JSONResponse({"error": "Request too large"}, status_code=413)
            return await resp(scope, receive, send)
        seen = {"n": 0}

        async def limited_receive():
            message = await receive()
            if message["type"] == "http.request":
                seen["n"] += len(message.get("body", b""))
                if seen["n"] > limit:
                    raise RuntimeError("request body too large")
            return message
        https = scope.get("scheme") == "https"

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                h = list(message.get("headers", []))
                have = {k.lower() for k, _ in h}
                extra = {b"x-content-type-options": b"nosniff", b"x-frame-options": b"DENY",
                         b"referrer-policy": b"no-referrer", b"content-security-policy": CSP.encode(),
                         b"permissions-policy": b"camera=(), microphone=(), geolocation=()"}
                if scope.get("ip_tls"):
                    cookies = Request(scope).cookies
                    expired = PlainTextResponse()
                    if COOKIE in cookies:
                        expired.delete_cookie(COOKIE, path=base + "/")
                    if USER_COOKIE in cookies:
                        expired.delete_cookie(USER_COOKIE, path="/")
                    h.extend((k, v) for k, v in expired.raw_headers if k == b"set-cookie")
                elif https:
                    extra[b"strict-transport-security"] = b"max-age=15552000"
                h += [(k, v) for k, v in extra.items() if k not in have]
                message["headers"] = h
            await send(message)
        return await self.app(scope, limited_receive, send_wrapper)


def _prune(d: dict, window: int):
    if len(d) > 5000:
        now = time.time()
        for k in [k for k, v in d.items() if not v or now - (v[-1] if isinstance(v, list) else v.get("created", 0)) > window]:
            d.pop(k, None)


def build_app(admin_http=None, ip_listener=False) -> Starlette:
    init_db()
    base = "/" + get_setting("web_path").strip("/")

    async def admin_page(request: Request):
        if not request.url.path.endswith("/"):
            return RedirectResponse(base + "/")
        page = (STATIC / "admin.html").read_text(encoding="utf-8")
        page = page.replace("__PANEL_LANG__", "en" if get_setting("lang", "ru") == "en" else "ru")
        return HTMLResponse(page, headers={"cache-control": "no-store"})

    routes = [
        Route(base, admin_page), Route(base + "/", admin_page),
        Route(base + "/api/login", api(login, auth=False), methods=["POST"]),
        Route(base + "/api/logout", api(logout, auth=False), methods=["POST"]),
        Route(base + "/api/me", api(me, auth=False)),
        Route(base + "/api/admin", api(change_admin), methods=["POST"]),
        Route(base + "/api/ip-https", api(ip_access), methods=["GET", "POST"]),
        Route(base + "/api/overview", api(overview)),
        Route(base + "/api/nodes", api(nodes_list)),
        Route(base + "/api/nodes", api(nodes_add), methods=["POST"]),
        Route(base + "/api/nodes/{id:int}", api(node_one), methods=["GET", "PATCH", "DELETE"]),
        Route(base + "/api/nodes/{id:int}/diag", api(node_diag), methods=["POST"]),
        Route(base + "/api/nodes/{id:int}/update", api(node_update), methods=["POST"]),
        Route(base + "/api/nodes/{id:int}/update-log", api(node_update_log)),
        Route(base + "/api/docs", api(docs)),
        Route(base + "/api/nodes/{id:int}/socks", api(node_socks), methods=["GET", "PUT", "DELETE"]),
        Route(base + "/api/nodes/{id:int}/mtproto", api(node_mtproto), methods=["GET", "PUT", "DELETE"]),
        Route(base + "/api/growth", api(growth_api)),
        Route(base + "/api/scanners", api(scanners_api), methods=["GET", "POST"]),
        Route(base + "/api/payments/check-ext", api(pay_check_ext), methods=["POST"]),
        Route(base + "/api/nodes/{id:int}/{action}", api(node_action), methods=["POST"]),
        Route(base + "/api/reload", api(reload_all), methods=["POST"]),
        Route(base + "/api/openvpn", api(ovpn_api), methods=["GET", "POST"]),
        Route(base + "/api/openvpn/{id:int}", api(ovpn_api), methods=["PATCH", "DELETE"]),
        Route(base + "/api/openvpn/{id:int}/{action}", api(ovpn_api), methods=["POST"]),
        Route(base + "/api/vpns", api(vpns_list), methods=["GET", "POST"]),
        Route(base + "/api/vpns/{id:int}", api(vpn_one), methods=["GET", "PATCH", "DELETE"]),
        Route(base + "/api/users", api(users_list), methods=["GET", "POST"]),
        Route(base + "/api/users/{id:int}", api(user_one), methods=["GET", "PATCH", "DELETE"]),
        Route(base + "/api/users/{id:int}/{action}", api(user_action), methods=["POST"]),
        Route(base + "/api/settings", api(settings), methods=["GET", "PUT"]),
        Route(base + "/api/promos", api(promos_list), methods=["GET", "POST"]),
        Route(base + "/api/update", api(update_state), methods=["GET", "POST"]),
        Route(base + "/api/update/master", api(update_master), methods=["POST"]),
        Route(base + "/api/update/log", api(update_log)),
        Route(base + "/api/updates", api(updates_overview)),
        Route(base + "/api/backup", api(backup_download)),
        Route(base + "/api/backup/restore", api(backup_restore), methods=["POST"]),
        Route(base + "/api/backups", api(backups_list)),
        Route(base + "/api/backup/schedule", api(backup_schedule), methods=["GET", "PUT"]),
        Route(base + "/api/bot/ui", api(bot_ui), methods=["GET", "PUT"]),
        Route(base + "/api/bot/admins", api(admin_notify_get)),
        Route(base + "/api/stats", api(stats_api)),
        Route(base + "/api/stats/payments.csv", api(stats_csv)),
        Route(base + "/api/bot/admins/link", api(admin_link), methods=["POST"]),
        Route(base + "/api/bot/admins/test", api(admin_test), methods=["POST"]),
        Route(base + "/api/notices", api(notices_api), methods=["GET", "POST"]),
        Route(base + "/api/notices/{id:int}", api(notice_one), methods=["PUT", "DELETE"]),
        Route(base + "/api/notices/{id:int}/send", api(notice_send), methods=["POST"]),
        Route(base + "/api/payments", api(pay_settings), methods=["GET", "PUT"]),
        Route(base + "/api/payments/check-crypto", api(pay_check_crypto), methods=["POST"]),
        Route(base + "/api/payments/record", api(pay_record), methods=["POST"]),
        Route(base + "/api/payments/manual/{id:int}/{action}", api(pay_manual), methods=["POST"]),
        Route(base + "/api/backups/create", api(backup_create), methods=["POST"]),
        Route(base + "/api/backups/{name}", api(backup_file), methods=["GET", "POST", "DELETE"]),
        Route(base + "/api/promos/{id:int}", api(promo_one), methods=["GET", "PATCH", "DELETE"]),
        Route("/sub/{token}", subscription),
        Route("/u/{token}", user_page),
        Route("/u/{token}/lang", user_lang, methods=["POST"]),
        Route("/u/{token}/manual/{id:int}/cancel", api(user_cancel, auth=False), methods=["POST"]),
        Route("/u/{token}/manual/{id:int}/claim", api(user_claim, auth=False), methods=["POST"]),
        Route("/u/{token}/pay", api(user_pay, auth=False), methods=["POST"]),
        Route("/u/{token}/device/{id:int}", api(user_device, auth=False), methods=["DELETE"]),
        Route("/payment/return", payment_return),
        Route("/pay/yoomoney", yoomoney_hook, methods=["POST"]),
        Route("/api/node/ip", node_ip_hook, methods=["POST"]),
        Route("/", home),
        Mount("/assets/flags", StaticFiles(directory=STATIC / "flags"), name="flags"),
        Route("/api/auth/request", api(auth_request, auth=False), methods=["POST"]),
        Route("/api/auth/verify", api(auth_verify, auth=False), methods=["POST"]),
        Route("/logout", user_logout),
        Route("/{slug:str}", cabinet),
    ]

    @contextlib.asynccontextmanager
    async def lifespan(app):
        if ip_listener:
            ip_https.start(app.state)
        bot_task = asyncio.create_task(bot.start())
        task = asyncio.create_task(sync_loop())
        upd_task = asyncio.create_task(update.loop(notify_update))
        bk_task = asyncio.create_task(backup_loop())
        cr_task = asyncio.create_task(payments.crypto_loop(bot.on_crypto_paid))
        nt_task = asyncio.create_task(notices.loop(bot))
        extra = [asyncio.create_task(payments.ext_loop(bot.on_ext_paid)), asyncio.create_task(growth.loop(bot)),
                 asyncio.create_task(scan.loop(bot))]
        yield
        if ip_listener:
            await ip_https.stop()
        for x in extra:
            x.cancel()
        task.cancel()
        upd_task.cancel()
        bk_task.cancel()
        cr_task.cancel()
        nt_task.cancel()
        bot_task.cancel()
        await bot.stop()

    from starlette.middleware import Middleware
    app = Starlette(routes=routes, lifespan=lifespan, middleware=[Middleware(SecurityMiddleware)],
                    exception_handlers={404: not_found_handler, 405: not_found_handler})
    app.state.base = base
    app.state.ip_listener = ip_listener
    app.state.admin_http = admin_http
    app.state.legacy_url = active_url() if not admin_http else ""
    return app
