"""Independent OpenVPN groups. Private device keys are never persisted."""
from contextlib import contextmanager
import threading
import hashlib
import ipaddress
import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import core
from .db import ex, q, q1, transaction
from .events import request_sync

PEM = serialization.Encoding.PEM
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_issuing = set()
restore_lock = threading.Lock()


@contextmanager
def _edit():
    if not restore_lock.acquire(blocking=False):
        raise OpenVPNError("Идёт восстановление копии. Повторите после завершения")
    try:
        with transaction():
            yield
    finally:
        restore_lock.release()


class OpenVPNError(ValueError):
    pass


def _pem(key):
    return key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _certificate(cn, issuer=None, signing_key=None, purpose=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    ca = issuer is None
    end = now + timedelta(days=3650 if ca else (825 if purpose == ExtendedKeyUsageOID.CLIENT_AUTH else 3649))
    if issuer:
        end = min(end, issuer.not_valid_after_utc)
        if end <= now + timedelta(minutes=5):
            raise OpenVPNError("Истёк срок сертификата сети")
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name if ca else issuer.subject)
            .serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((signing_key or key).public_key()), False))
    if purpose:
        cert = cert.add_extension(x509.ExtendedKeyUsage([purpose]), False)
    return cert.sign(signing_key or key, hashes.SHA256()), key


def _pki():
    ca, signing = _certificate("hvca-" + secrets.token_hex(16))
    server, key = _certificate("hvs-" + secrets.token_hex(16), ca, signing, ExtendedKeyUsageOID.SERVER_AUTH)
    static = ("-----BEGIN OpenVPN Static key V1-----\n" + "".join(secrets.token_hex(16) + "\n" for _ in range(16))
              + "-----END OpenVPN Static key V1-----\n")
    return {"ca": ca.public_bytes(PEM).decode(), "ca_key": _pem(signing), "cert": server.public_bytes(PEM).decode(),
            "key": _pem(key), "tls_crypt": static}


def _id(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise OpenVPNError("Неверный идентификатор")
    return value


def _name(value, limit=64):
    if not isinstance(value, str) or not 0 < len(value.strip()) <= limit or not value.strip().isprintable():
        raise OpenVPNError(f"Укажите название до {limit} символов")
    return value.strip()


def _network(nid):
    row = q1("SELECT * FROM openvpn_networks WHERE id=?", (_id(nid),))
    if not row:
        raise OpenVPNError("Сеть OpenVPN не найдена")
    return row


def network_node(nid):
    return _network(nid)["node_id"]


def node_busy(node_id):
    return bool(q1("SELECT 1 FROM openvpn_networks WHERE node_id=?", (_id(node_id),)))


def port_used(node_id, port):
    return bool(q1("SELECT 1 FROM openvpn_networks WHERE node_id=? AND port=?", (_id(node_id), port)))


def _compatible(node):
    try:
        version = json.loads(node["info"] or "{}")["version"]
        return tuple(map(int, version.split("."))) >= (2, 0, 0)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def _host(node):
    host = node["host"] or ""
    if not _compatible(node):
        raise OpenVPNError("Обновите work до 2.0.0 или новее")
    if len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                                  for label in host.split(".")):
        raise OpenVPNError("Для OpenVPN нужен IPv4 или DNS-адрес узла")
    if re.fullmatch(r"[0-9.]+", host):
        try:
            ip = ipaddress.IPv4Address(host)
            if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved or ip.is_link_local:
                raise ValueError
        except ValueError:
            raise OpenVPNError("Неверный адрес узла")
    return host


def _private(raw):
    try:
        if not isinstance(raw, str) or "/" not in raw:
            raise ValueError
        net = ipaddress.IPv4Network(raw)
        if any(net.subnet_of(block) for block in PRIVATE):
            return net
    except ValueError:
        pass
    raise OpenVPNError("Используйте частную подсеть IPv4 в формате CIDR")


def _topology(data):
    mode = data.get("mode")
    subnet = _private(data.get("subnet"))
    if subnet.prefixlen != 24 or mode not in ("office", "mesh", "full"):
        raise OpenVPNError("Нужны подсеть /24 и режим office, mesh или full")
    routes, dns = data.get("routes", []), data.get("dns", [])
    if not isinstance(routes, list) or not isinstance(dns, list) or len(routes) > 64 or len(dns) > 3:
        raise OpenVPNError("Допустимо до 64 маршрутов и до 3 адресов DNS")
    if bool(routes) != (mode == "office") or (mode == "mesh" and dns):
        raise OpenVPNError("Маршруты обязательны только в офисной сети. В mesh DNS не задаётся")
    routes = [_private(raw) for raw in routes]
    for i, route in enumerate(routes):
        if route.overlaps(subnet) or any(route.overlaps(r) for r in routes[:i]):
            raise OpenVPNError("Пересечение подсетей или маршрутов")
    for row in q("SELECT subnet,routes FROM openvpn_networks"):
        existing = _private(row["subnet"])
        if (subnet.overlaps(existing) or any(existing.overlaps(r) for r in routes)
                or any(subnet.overlaps(_private(r)) for r in json.loads(row["routes"]))):
            raise OpenVPNError("Подсеть пересекается с другой сетью OpenVPN")
    if mode == "full" and not dns:
        dns = ["1.1.1.1"]
    for raw in dns:
        try:
            if not isinstance(raw, str):
                raise ValueError
            addr = ipaddress.IPv4Address(raw)
            if mode == "office" and any(addr in r for r in routes):
                continue
            if mode == "full" and addr.is_global and not addr.is_multicast:
                continue
        except ValueError:
            pass
        raise OpenVPNError("DNS должен быть в офисном маршруте или публичным в полном туннеле")
    return mode, str(subnet), json.dumps(list(map(str, routes))), json.dumps(dns)


def _enabled(value):
    if type(value) is not bool:
        raise OpenVPNError("Флаг сети должен быть логическим")
    return int(value)


def _members(nid, values):
    if not isinstance(values, list) or len(values) > 253:
        raise OpenVPNError("Допустимо до 253 участников")
    selected = {_id(v) for v in values}
    current = {r["user_id"] for r in q("SELECT user_id FROM openvpn_members WHERE network_id=?", (nid,))}
    for uid in selected - current:
        if not q1("SELECT id FROM users WHERE id=?", (uid,)):
            raise OpenVPNError("Участник не найден")
        ex("INSERT INTO openvpn_members(network_id,user_id) VALUES(?,?)", (nid, uid))
    for uid in current - selected:
        # Cascading delete destroys all grants. Rejoining requires a new certificate.
        ex("DELETE FROM openvpn_members WHERE network_id=? AND user_id=?", (nid, uid))


def _result(nid):
    return {"ok": True, "id": nid}


def create(data):
    if not isinstance(data, dict) or set(data) - {"name", "node_id", "port", "mode", "subnet", "routes", "dns", "enabled", "members"}:
        raise OpenVPNError("Неверные параметры сети")
    node_id, port = _id(data.get("node_id")), _id(data.get("port"))
    name = _name(data.get("name"))
    with _edit():
        node = q1("SELECT * FROM nodes WHERE id=?", (node_id,))
        if not node:
            raise OpenVPNError("Узел не найден")
        host = _host(node)
        info = json.loads(node["info"] or "{}")
        if (not 1024 <= port <= 65535 or port in (node["port"], node["mt_port"], node["socks_port"])
                or str(port) in (info.get("busy_ports") or {}) or port_used(node_id, port)
                or q1("SELECT 1 FROM vpns WHERE node_id=? AND port=?", (node_id, port))):
            raise OpenVPNError("Выберите свободный порт от 1024 до 65535")
        if q1("SELECT COUNT(*) n FROM openvpn_networks WHERE node_id=?", (node_id,))["n"] >= 64:
            raise OpenVPNError("На узле уже 64 сети")
        if q1("SELECT 1 FROM openvpn_networks WHERE name=?", (name,)):
            raise OpenVPNError("Название сети уже используется")
        topology = _topology(data)
        for ip in (host, node["ip"]):
            if ip and re.fullmatch(r"[0-9.]+", ip) and ipaddress.IPv4Address(ip) in _private(topology[1]):
                raise OpenVPNError("Адрес узла попадает в подсеть туннеля")
        pki = _pki()
        nid = ex("""INSERT INTO openvpn_networks(node_id,name,port,mode,subnet,routes,dns,enabled,ca,ca_key,cert,key,tls_crypt)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (node_id, name, port, *topology, _enabled(data.get("enabled", True)), pki["ca"], pki["ca_key"],
                  pki["cert"], pki["key"], pki["tls_crypt"]))
        _members(nid, data.get("members", []))
    return _result(nid)


def update(nid, data):
    if not isinstance(data, dict) or not data or set(data) - {"name", "members", "enabled"}:
        raise OpenVPNError("Изменить можно только название, состав группы и состояние сети")
    with _edit():
        row = _network(nid)
        name = _name(data.get("name", row["name"]))
        if q1("SELECT 1 FROM openvpn_networks WHERE name=? AND id!=?", (name, nid)):
            raise OpenVPNError("Название сети уже используется")
        enabled = _enabled(data.get("enabled", bool(row["enabled"])))
        if enabled:
            _host(q1("SELECT * FROM nodes WHERE id=?", (row["node_id"],)))
        ex("UPDATE openvpn_networks SET name=?,enabled=?,synced_hash='',sessions_known=0 WHERE id=?", (name, enabled, nid))
        if "members" in data:
            _members(nid, data["members"])
    return _result(nid)


def remove(nid):
    with _edit():
        row = _network(nid)
        if row["enabled"] or not _confirmed(row, desired(row["node_id"])):
            raise OpenVPNError("Сначала отключите сеть и дождитесь подтверждения узла")
        ex("DELETE FROM openvpn_networks WHERE id=?", (nid,))
    return _result(nid)


def revoke(nid, profile_id):
    with transaction() as db:
        _network(nid)
        if not db.execute("UPDATE openvpn_profiles SET revoked=1 WHERE network_id=? AND id=?", (nid, _id(profile_id))).rowcount:
            raise OpenVPNError("Профиль не найден")
    return _result(nid)


def _profiles(node_id):
    return q("""SELECT p.*,u.enabled,u.forever,u.expires_at,u.traffic_limit,u.used_up,u.used_down,u.suspended_until,
                        u.device_limit,n.enabled AS network_enabled
                FROM openvpn_profiles p JOIN openvpn_networks n ON p.network_id=n.id
                JOIN openvpn_members m ON m.network_id=p.network_id AND m.user_id=p.user_id
                JOIN users u ON u.id=p.user_id WHERE n.node_id=? ORDER BY p.id""", (node_id,))


def desired(node_id):
    nets = {row["id"]: row for row in q("""SELECT id,mode,port,subnet,routes,dns,ca,cert,key,tls_crypt
        FROM openvpn_networks WHERE node_id=? AND enabled=1 ORDER BY id""", (node_id,))}
    if not nets:
        return []
    for net in nets.values():
        net.update(routes=json.loads(net["routes"]), dns=json.loads(net["dns"]), devices=[])
    now = time.time()
    for profile in _profiles(node_id):
        if (not profile["network_enabled"] or profile["revoked"] or profile["expires"] <= now
                or (not profile["delivered"] and profile["cn"] not in _issuing)
                or core.user_status(profile, now) != "active"):
            continue
        expires = profile["expires"] if profile["forever"] else min(profile["expires"], int(profile["expires_at"]))
        if expires <= now:
            continue
        device = {k: profile[k] for k in ("id", "cn", "ip", "serial", "fingerprint")}
        device["expires"] = expires
        nets[profile["network_id"]]["devices"].append(device)
    return list(nets.values())


def _digest(state):
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _confirmed(row, state):
    fresh = not row["enabled"] or 0 <= time.time() - row["synced_at"] < 180
    return bool(fresh and row["synced_hash"] and not row["error"] and row["synced_hash"] == _digest(state))


def acknowledge(node_id, sent, success, error="", networks=None):
    with transaction():
        if not node_busy(node_id):
            return
        if sent != desired(node_id):
            success, error = False, "Состояние изменилось, требуется новая синхронизация"
        reports = {r["id"]: r for r in (networks or [])}
        if success and (networks is None or set(reports) != {n["id"] for n in sent}):
            success, error = False, "Неполное подтверждение узла"
        if not success:
            ex("UPDATE openvpn_networks SET synced_hash='',error=?,sessions_known=0,online='[]' WHERE node_id=?",
               (str(error or "Узел не подтвердил изменения")[:250], node_id))
            return
        digest, stamp = _digest(sent), time.time()
        for row in q("SELECT id FROM openvpn_networks WHERE node_id=?", (node_id,)):
            report = reports.get(row["id"], {})
            ex("""UPDATE openvpn_networks SET synced_hash=?,synced_at=?,error='',sessions_known=?,online=? WHERE id=?""",
               (digest, stamp, int(report.get("sessions_known") is True), json.dumps(report.get("online", [])), row["id"]))


def overview():
    users = [{"id": u["id"], "name": u["name"] or u["tg_username"] or f"#{u['id']}",
              "status": core.user_status(u), "device_limit": u["device_limit"],
              "expires_at": u["expires_at"], "forever": bool(u["forever"])}
             for u in q("SELECT * FROM users ORDER BY id")]
    nodes = [{"id": n["id"], "name": n["name"], "host": n["host"], "compatible": _compatible(n)}
             for n in q("SELECT id,name,host,info FROM nodes ORDER BY id")]
    networks = []
    for node in nodes:
        if not node_busy(node["id"]):
            continue
        state = desired(node["id"])
        active = {d["id"] for net in state for d in net["devices"]}
        profiles = _profiles(node["id"])
        for row in q("SELECT * FROM openvpn_networks WHERE node_id=? ORDER BY id", (node["id"],)):
            net = {k: row[k] for k in ("id", "name", "node_id", "port", "mode", "subnet", "error", "synced_at")}
            synced = node["compatible"] and _confirmed(row, state)
            if not synced and not net["error"] and row["synced_hash"] and time.time() - row["synced_at"] >= 180:
                net["error"] = "Нет свежего подтверждения узла"
            known = synced and bool(row["sessions_known"]) and time.time() - row["synced_at"] < 180
            online = set(json.loads(row["online"])) if known else set()
            members = [r["user_id"] for r in q("SELECT user_id FROM openvpn_members WHERE network_id=? ORDER BY user_id", (row["id"],))]
            net.update(routes=json.loads(row["routes"]), dns=json.loads(row["dns"]), enabled=bool(row["enabled"]),
                       members=members, synced=synced, sessions_known=known, profiles=[])
            for p in profiles:
                if p["network_id"] == row["id"]:
                    item = {k: p[k] for k in ("id", "user_id", "device", "ip", "created", "expires")}
                    item.update(revoked=bool(p["revoked"]), active=p["id"] in active, online=p["id"] in online)
                    net["profiles"].append(item)
            networks.append(net)
    return {"networks": networks, "nodes": nodes, "users": users}


def _reserve(nid, uid, device):
    network = _network(nid)
    node = q1("SELECT * FROM nodes WHERE id=?", (network["node_id"],))
    host = _host(node)
    user = q1("""SELECT u.* FROM users u JOIN openvpn_members m ON m.user_id=u.id
                 WHERE m.network_id=? AND u.id=?""", (nid, uid))
    now = time.time()
    if not network["enabled"] or not user or core.user_status(user, now) != "active":
        raise OpenVPNError("Профиль доступен только активному участнику включённой сети")
    if q1("SELECT COUNT(*) n FROM openvpn_profiles WHERE user_id=? AND created>?", (uid, now - 60))["n"] >= 10:
        raise OpenVPNError("Слишком много выпусков. Повторите через минуту")
    live = q("SELECT device,user_id,network_id,ip FROM openvpn_profiles WHERE revoked=0 AND expires>? "
             "AND (network_id=? OR user_id=?)", (now, nid, uid))
    if any(p["user_id"] == uid and p["network_id"] == nid and p["device"].casefold() == device.casefold() for p in live):
        raise OpenVPNError("Профиль уже выпущен. Для повторной выдачи отзовите прежний")
    if sum(p["user_id"] == uid for p in live) >= (user["device_limit"] or 253):
        raise OpenVPNError("Достигнут лимит профилей пользователя")
    occupied = {p["ip"] for p in live if p["network_id"] == nid}
    subnet = _private(network["subnet"])
    ip = next((str(subnet[i]) for i in range(2, 255) if str(subnet[i]) not in occupied), None)
    if not ip:
        raise OpenVPNError("В сети нет свободных адресов")
    if not re.fullmatch(r"-----BEGIN OpenVPN Static key V1-----\n(?:[a-f0-9]{32}\n){16}-----END OpenVPN Static key V1-----\n",
                        network["tls_crypt"]) or not 1024 <= _id(network["port"]) <= 65535:
        raise OpenVPNError("Проверьте параметры восстановленной сети")
    cn = "hvp-" + secrets.token_hex(16)
    ca = x509.load_pem_x509_certificate(network["ca"].encode())
    signing = serialization.load_pem_private_key(network["ca_key"].encode(), password=None)
    server = x509.load_pem_x509_certificate(network["cert"].encode())
    if server.not_valid_after_utc.timestamp() <= now:
        raise OpenVPNError("Истёк срок серверного сертификата")
    server.verify_directly_issued_by(ca)
    server_cn = server.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if not re.fullmatch("hvs-[0-9a-f]{32}", server_cn):
        raise OpenVPNError("Неверное имя серверного сертификата")
    cert, key = _certificate(cn, ca, signing, ExtendedKeyUsageOID.CLIENT_AUTH)
    cert.verify_directly_issued_by(ca)
    pid = ex("""INSERT INTO openvpn_profiles(network_id,user_id,device,cn,ip,serial,fingerprint,created,expires)
                VALUES(?,?,?,?,?,?,?,?,?)""",
             (nid, uid, device, cn, ip, format(cert.serial_number, "x"), cert.fingerprint(hashes.SHA256()).hex(),
              now, int(cert.not_valid_after_utc.timestamp())))
    profile = (f"client\ndev tun\nproto udp4\nremote {host} {network['port']}\nresolv-retry infinite\nnobind\n"
               f"remote-cert-tls server\nverify-x509-name {server_cn} name\ntls-version-min 1.2\n"
               "data-ciphers AES-256-GCM:AES-128-GCM\nauth-nocache\nverb 3\n"
               f"<ca>\n{ca.public_bytes(PEM).decode()}</ca>\n<cert>\n{cert.public_bytes(PEM).decode()}</cert>\n"
               f"<key>\n{_pem(key)}</key>\n<tls-crypt>\n{network['tls_crypt']}</tls-crypt>\n")
    return network["node_id"], pid, cn, profile


async def issue(nid, data, push):
    if not isinstance(data, dict) or set(data) != {"user_id", "device"}:
        raise OpenVPNError("Выберите участника и укажите устройство")
    with transaction():
        node_id, pid, cn, profile = _reserve(nid, _id(data["user_id"]), _name(data["device"], 48))
    # A worker restart loses this in-memory marker, so an interrupted issuance can never grant access.
    _issuing.add(cn)
    delivered = False
    try:
        error = await push(node_id)
        with transaction() as db:
            state = desired(node_id)
            if (error or not _confirmed(_network(nid), state)
                    or not any(d["id"] == pid and d["cn"] == cn for n in state for d in n["devices"])):
                raise OpenVPNError("Узел не подтвердил выдачу профиля. Проверьте синхронизацию")
            if not db.execute("UPDATE openvpn_profiles SET delivered=1 WHERE id=? AND cn=? AND revoked=0",
                              (pid, cn)).rowcount:
                raise OpenVPNError("Профиль отозван во время выпуска")
        delivered = True
        return profile
    finally:
        _issuing.discard(cn)
        if not delivered:
            ex("UPDATE openvpn_profiles SET revoked=1 WHERE id=? AND cn=?", (pid, cn))
            request_sync()
