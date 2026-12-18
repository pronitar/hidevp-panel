import asyncio
import base64
import urllib.error
import urllib.request
import contextlib
import hashlib
import hmac
import json
import ipaddress
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import uuid as uuidlib
import time
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

if __package__:
    from . import ovpn
else:
    import ovpn

VERSION = "2.0.2"

BASE = Path(os.environ.get("NODE_HOME", "/opt/hidevp-panel/node"))
DATA = BASE / "data"
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CONFIG = Path(os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json"))
ACCESS_LOG = Path(os.environ.get("XRAY_ACCESS_LOG", "/var/log/xray/access.log"))
ERROR_LOG = os.environ.get("XRAY_ERROR_LOG", "/var/log/xray/error.log")
XRAY_SERVICE = os.environ.get("XRAY_SERVICE", "xray")
API_PORT = 10085
STEAL_PORT = int(os.environ.get("HIDEVP_STEAL_PORT", "8444"))
CADDY_UNIT = "hidevp-caddy"
CADDY_DIR = Path("/var/lib/hidevp-caddy")
CADDY_VERSION = "2.10.2"
SITE_DIR = DATA / "site"
ONLINE_WINDOW = 180

STATE_FILE = DATA / "state.json"
HASH_FILE = DATA / "config.sha256"
STRUCT_FILE = DATA / "config.struct.sha256"

PENDING: dict[str, dict[str, int]] = {}
SEEN: dict[str, dict[str, float]] = {}
LOG_POS = 0

LOG_RE = re.compile(
    r"from (?:tcp:|udp:)?\[?([0-9a-fA-F.:]+?)\]?:\d+ accepted .*?email: (\S+)"
)


def node_conf() -> dict:
    return json.loads((DATA / "node.json").read_text())


def diag_uuid() -> str:
    path = DATA / "node.json"
    conf = json.loads(path.read_text())
    if not conf.get("diag_uuid"):
        conf["diag_uuid"] = str(uuidlib.uuid4())
        path.write_text(json.dumps(conf, indent=2))
    return conf["diag_uuid"]


CLEAN_ENV = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


def run(cmd, timeout=30):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=CLEAN_ENV)
    except FileNotFoundError as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


XRAY_PROTOCOL = {"vless": "vless", "trojan": "trojan", "ss": "shadowsocks", "hy2": "hysteria"}
SS_METHOD = "2022-blake3-aes-128-gcm"
HY2_MIN_XRAY = (26, 3, 27)


def xray_semver() -> tuple:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", xray_version())
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def hy2_supported() -> bool:
    return xray_semver() >= HY2_MIN_XRAY


def ss_user_key(server_key: str, user_uuid: str) -> str:
    return base64.b64encode(hmac.new(server_key.encode(), user_uuid.encode(), hashlib.sha256).digest()[:16]).decode()


def inbound_settings(ib: dict, ids: list[tuple[str, str]]) -> dict:
    proto = ib.get("protocol") or "vless"
    if proto == "trojan":
        return {"clients": [{"password": uid, "email": e} for e, uid in ids]}
    if proto == "ss":
        return {"method": SS_METHOD, "password": ib["server_key"], "network": "tcp,udp",
                "clients": [{"password": ss_user_key(ib["server_key"], uid), "email": e} for e, uid in ids]}
    if proto == "hy2":
        return {"version": 2, "clients": [{"auth": uid, "email": e} for e, uid in ids]}
    flow = "xtls-rprx-vision" if ib.get("transport", "tcp") == "tcp" else ""
    return {"clients": [{"id": uid, "email": e, **({"flow": flow} if flow else {})} for e, uid in ids],
            "decryption": "none"}


def _transport(stream: dict, ib: dict) -> dict:
    t = ib.get("transport") or "tcp"
    if t == "grpc":
        stream["grpcSettings"] = {"serviceName": ib.get("service_name") or "grpc"}
    elif t == "xhttp":
        stream["xhttpSettings"] = {"path": ib.get("path") or "/", "mode": "auto"}
    return stream


def _hy2_extra(stream: dict, ib: dict) -> dict:
    if ib.get("obfs"):
        stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": ib["obfs"]}}]}
    return stream


def server_stream(ib: dict) -> dict:
    if (ib.get("protocol") or "vless") == "hy2":
        return _hy2_extra({
            "network": "hysteria", "security": "tls",
            "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificate": ib["cert_pem"].strip().splitlines(),
                                                              "key": ib["key_pem"].strip().splitlines()}]},
            "hysteriaSettings": {"version": 2, "masquerade": {"type": "proxy", "url": f"https://{ib['sni']}",
                                                              "rewriteHost": True}},
        }, ib)
    dest = f"127.0.0.1:{STEAL_PORT}" if ib.get("dest") == "self" else ib["dest"]
    return _transport({
        "network": ib.get("transport") or "tcp", "security": "reality",
        "realitySettings": {"show": False, "dest": dest, "xver": 0, "serverNames": [ib["sni"]],
                            "privateKey": ib["private_key"], "shortIds": [ib["short_id"]]},
    }, ib)


def client_outbound(ib: dict, uid: str, host: str = "127.0.0.1") -> dict:
    proto = ib.get("protocol") or "vless"
    port = int(ib["port"])
    if proto == "ss":
        return {"protocol": "shadowsocks", "settings": {"servers": [{
            "address": host, "port": port, "method": SS_METHOD,
            "password": f"{ib['server_key']}:{ss_user_key(ib['server_key'], uid)}"}]}}
    if proto == "hy2":
        return {"protocol": "hysteria", "settings": {"version": 2, "address": host, "port": port},
                "streamSettings": _hy2_extra({
                    "network": "hysteria", "security": "tls",
                    "tlsSettings": {"serverName": ib["sni"], "alpn": ["h3"],
                                    "pinnedPeerCertSha256": hashlib.sha256(_pem_der(ib["cert_pem"])).hexdigest()},
                    "hysteriaSettings": {"version": 2, "auth": uid}}, ib)}
    stream = _transport({"network": ib.get("transport") or "tcp", "security": "reality",
                         "realitySettings": {"serverName": ib["sni"], "fingerprint": "chrome",
                                             "publicKey": ib["public_key"], "shortId": ib["short_id"],
                                             "spiderX": "/"}}, ib)
    if proto == "trojan":
        return {"protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": uid}]},
                "streamSettings": stream}
    user = {"id": uid, "encryption": "none"}
    if (ib.get("transport") or "tcp") == "tcp":
        user["flow"] = "xtls-rprx-vision"
    return {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            "streamSettings": stream}


def _pem_der(pem: str) -> bytes:
    body = "".join(line for line in pem.strip().splitlines() if not line.startswith("-----"))
    return base64.b64decode(body)


def port_protos(ib: dict) -> list[str]:
    proto = ib.get("protocol") or "vless"
    return ["udp"] if proto == "hy2" else (["tcp", "udp"] if proto == "ss" else ["tcp"])


def torrent_rule(emails: list[str]) -> dict:
    return {"type": "field", "ruleTag": "torrent", "user": emails, "protocol": ["bittorrent"], "outboundTag": "block"}


def build_config(state: dict) -> dict:
    users = state.get("users", [])
    inbounds = [{
        "tag": "api", "listen": "127.0.0.1", "port": API_PORT,
        "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"},
    }]
    hy2 = hy2_supported()
    for ib in state.get("inbounds", []):
        proto = ib.get("protocol") or "vless"
        if proto == "hy2" and not hy2:
            continue
        ids = ([("diag", diag_uuid())] + [(u["email"], u["uuid"]) for u in users]
               + [(e, uid) for e, uid in (ib.get("extra_users") or [])])
        inbounds.append({
            "tag": f"in-{ib['id']}", "listen": "0.0.0.0", "port": int(ib["port"]),
            "protocol": XRAY_PROTOCOL[proto],
            "settings": inbound_settings(ib, ids),
            **({"streamSettings": server_stream(ib)} if proto != "ss" else {}),
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        })

    socks = state.get("socks") or {}
    if socks.get("port") and socks.get("pass"):
        inbounds.append({
            "tag": "socks-admin", "listen": "0.0.0.0", "port": int(socks["port"]), "protocol": "socks",
            "settings": {"auth": "password", "accounts": [{"user": socks["user"], "pass": socks["pass"]}], "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        })

    rules = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
    torrent_users = [u["email"] for u in users if u.get("block_torrent")]
    if torrent_users:
        rules.append(torrent_rule(torrent_users))
    rules.append({"type": "field", "ip": ["geoip:private"], "outboundTag": "block"})
    upstreams = []
    for ib in state.get("inbounds", []):
        up = ib.get("upstream")
        if up and any(i["tag"] == f"in-{ib['id']}" for i in inbounds):
            upstreams.append({**up, "tag": f"up-{ib['id']}"})
            rules.append({"type": "field", "inboundTag": [f"in-{ib['id']}"], "outboundTag": f"up-{ib['id']}"})

    return {
        "log": {"loglevel": "warning", "access": str(ACCESS_LOG), "error": ERROR_LOG},
        "api": {"tag": "api", "services": ["StatsService", "HandlerService", "RoutingService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True,
                             "handshake": 4, "connIdle": 300}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "direct"},
                      {"protocol": "blackhole", "tag": "block"}] + upstreams,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def xray_running() -> bool:
    return run(["systemctl", "is-active", "--quiet", XRAY_SERVICE]).returncode == 0


def xray_version() -> str:
    r = run([XRAY_BIN, "version"], timeout=10)
    return (r.stdout.splitlines() or ["не установлен"])[0] if r.returncode == 0 else "не установлен"


def collect_stats():
    r = run([XRAY_BIN, "api", "statsquery", f"--server=127.0.0.1:{API_PORT}", "-reset"], timeout=15)
    if r.returncode != 0 or not r.stdout.strip():
        return
    try:
        data = json.loads(r.stdout)
    except json.JSONDecodeError:
        return
    for s in data.get("stat") or []:
        parts = s.get("name", "").split(">>>")
        if len(parts) == 4 and parts[0] == "user" and parts[2] == "traffic":
            value = int(s.get("value", 0) or 0)
            if value:
                d = PENDING.setdefault(parts[1], {"up": 0, "down": 0})
                d["up" if parts[3] == "uplink" else "down"] += value


def scan_log():
    global LOG_POS
    if not ACCESS_LOG.exists():
        return
    size = ACCESS_LOG.stat().st_size
    if size < LOG_POS:
        LOG_POS = 0
    with open(ACCESS_LOG, "rb") as f:
        f.seek(LOG_POS)
        chunk = f.read().decode("utf-8", "ignore")
        LOG_POS = f.tell()
    now = time.time()
    for m in LOG_RE.finditer(chunk):
        SEEN.setdefault(m.group(2), {})[m.group(1)] = now
    if size > 20 * 1024 * 1024:
        open(ACCESS_LOG, "w").close()
        LOG_POS = 0
    with contextlib.suppress(OSError):
        if os.path.getsize(ERROR_LOG) > 20 * 1024 * 1024:
            open(ERROR_LOG, "w").close()


def online_ips() -> dict[str, list[str]]:
    now = time.time()
    out = {}
    for email, ips in list(SEEN.items()):
        fresh = {ip: t for ip, t in ips.items() if now - t <= ONLINE_WINDOW}
        if fresh:
            SEEN[email] = fresh
            out[email] = sorted(fresh)
        else:
            SEEN.pop(email, None)
    return out


def ensure_log_perms():
    import pwd
    user = (run(["systemctl", "show", "-p", "User", "--value", XRAY_SERVICE]).stdout or "").strip() or "nobody"
    if user == "root":
        return
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return
    for path in {ACCESS_LOG.parent, Path(ERROR_LOG).parent}:
        try:
            path.mkdir(parents=True, exist_ok=True)
            os.chown(path, pw.pw_uid, pw.pw_gid)
            os.chmod(path, 0o750)
        except OSError:
            pass
    for f in (ACCESS_LOG, Path(ERROR_LOG)):
        try:
            f.touch(exist_ok=True)
            os.chown(f, pw.pw_uid, pw.pw_gid)
            os.chmod(f, 0o640)
        except OSError:
            pass


def ufw_allowed(status: str, port: int, proto: str = "tcp") -> bool:
    return re.search(rf"^{int(port)}(/{proto})?\s+ALLOW", status, re.M) is not None


def ufw_allow(ports) -> list[int]:
    st = run(["ufw", "status"])
    if st.returncode != 0 or "Status: active" not in st.stdout:
        return []
    opened = []
    for item in ports:
        p, proto = (item, "tcp") if isinstance(item, int) or str(item).isdigit() else item
        if not ufw_allowed(st.stdout, int(p), proto):
            if run(["ufw", "allow", f"{int(p)}/{proto}"]).returncode == 0:
                opened.append(int(p))
    return opened


TEMP: dict[int, socket.socket] = {}


def release(ports=None):
    for p in list(TEMP if ports is None else ports):
        sock = TEMP.pop(int(p), None)
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


def temp_listen(ports: list[int], seconds: float = 10, open_fw: bool = True) -> dict:
    owners = _port_owners()
    res = {"listening": [], "busy": {}, "ufw_opened": []}
    free = []
    for p in ports:
        p = int(p)
        if p in TEMP:
            res["listening"].append(p)
            continue
        if p in owners:
            res["busy"][str(p)] = owners[p]
            continue
        free.append(p)
    if open_fw:
        res["ufw_opened"] = ufw_allow(free)
    deadline = time.time() + min(max(seconds, 3), 30)
    for p in free:
        srv = None
        for _ in range(6):
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", p))
                srv.listen(16)
                srv.settimeout(0.5)
                break
            except OSError as e:
                srv.close()
                srv = None
                err = str(e)[:80]
                time.sleep(0.3)
        if srv is None:
            res["busy"][str(p)] = err
            continue

        TEMP[p] = srv

        def serve(sock=srv, port=p):
            while time.time() < deadline and TEMP.get(port) is sock:
                try:
                    c, _ = sock.accept()
                    c.close()
                except socket.timeout:
                    pass
                except OSError:
                    break
            if TEMP.get(port) is sock:
                release([port])
        threading.Thread(target=serve, daemon=True).start()
        res["listening"].append(p)
    return res


def probe(host: str, ports: list[int], timeout: float = 3) -> dict:
    out = {}

    def one(p):
        t0 = time.time()
        try:
            with socket.create_connection((host, int(p)), timeout=timeout):
                out[str(p)] = {"ok": True, "ms": round((time.time() - t0) * 1000)}
        except Exception as e:
            out[str(p)] = {"ok": False, "error": str(e)[:80]}
    ths = [threading.Thread(target=one, args=(p,)) for p in ports[:12]]
    [t.start() for t in ths]
    [t.join(timeout + 1) for t in ths]
    return out


def struct_digest(cfg: dict) -> str:
    c = json.loads(json.dumps(cfg))
    for ib in c["inbounds"]:
        if "clients" in ib.get("settings", {}):
            ib["settings"]["clients"] = [x for x in ib["settings"]["clients"]
                                         if not re.fullmatch(r"u\d+", x.get("email", ""))]
    c["routing"]["rules"] = [r for r in c["routing"]["rules"] if r.get("ruleTag") != "torrent"]
    return hashlib.sha256(json.dumps(c, sort_keys=True).encode()).hexdigest()


def _api(*args, files: dict | None = None) -> str:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        paths = []
        for name, data in (files or {}).items():
            fp = Path(td) / name
            fp.write_text(json.dumps(data))
            paths.append(str(fp))
        r = run([XRAY_BIN, "api", args[0], f"--server=127.0.0.1:{API_PORT}", "-t", "5", *args[1:], *paths],
                timeout=30)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        raise RuntimeError(out[-500:])
    return out


def _count(out: str, word: str) -> int:
    m = re.search(rf"{word} (\d+) user", out)
    return int(m.group(1)) if m else -1


def hot_apply(prev: dict, state: dict, cfg: dict):
    old = {u["email"]: u for u in prev.get("users", [])}
    new = {u["email"]: u for u in state.get("users", [])}
    gone = sorted(e for e, u in old.items() if e not in new or new[e]["uuid"] != u["uuid"])
    came = sorted(e for e, u in new.items() if e not in old or old[e]["uuid"] != u["uuid"])
    for ib in cfg["inbounds"]:
        if "clients" not in ib.get("settings", {}):
            continue
        if gone:
            out = _api("rmu", f"-tag={ib['tag']}", *gone)
            if _count(out, "Removed") != len(gone):
                raise RuntimeError(out[-300:])
        if came:
            part = json.loads(json.dumps(ib))
            part["settings"]["clients"] = [c for c in part["settings"]["clients"] if c.get("email") in came]
            out = _api("adu", files={"in.json": {"inbounds": [part]}})
            if _count(out, "Added") != len(came):
                raise RuntimeError(out[-300:])
    t_old = sorted(e for e, u in old.items() if u.get("block_torrent"))
    t_new = sorted(e for e, u in new.items() if u.get("block_torrent"))
    if t_old != t_new:
        _api("adrules", files={"r.json": {"routing": {"rules": cfg["routing"]["rules"]}}})


HOST_RE = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


def steal_domains(state: dict) -> list[str]:
    return sorted({ib["sni"] for ib in state.get("inbounds", [])
                   if ib.get("dest") == "self" and HOST_RE.fullmatch(str(ib.get("sni") or ""))
                   and (ib.get("protocol") or "vless") in ("vless", "trojan")})


CADDY_BIN = "/usr/local/lib/hidevp/hidevp-caddy"


def _system_caddy() -> str:
    for c in ("/usr/bin/caddy", "/usr/local/bin/caddy"):
        if os.path.exists(c):
            return c
    return ""


def install_caddy() -> str:
    if os.path.exists(CADDY_BIN):
        return CADDY_BIN
    os.makedirs(os.path.dirname(CADDY_BIN), exist_ok=True)
    src = _system_caddy()
    if src:
        run(["install", "-m", "755", src, CADDY_BIN])
        return CADDY_BIN
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, "amd64")
    url = (f"https://github.com/caddyserver/caddy/releases/download/v{CADDY_VERSION}/"
           f"caddy_{CADDY_VERSION}_linux_{arch}.tar.gz")
    r = run(["bash", "-c", f"set -e; t=$(mktemp -d); curl -fsSL -m 120 -o $t/c.tgz '{url}'; "
                           f"tar -xzf $t/c.tgz -C $t caddy; install -m 755 $t/caddy {CADDY_BIN}; rm -rf $t"],
            timeout=180)
    if r.returncode == 0 and os.path.exists(CADDY_BIN):
        return CADDY_BIN
    apt = run(["bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -y caddy"], timeout=240)
    if apt.returncode == 0 and _system_caddy():
        run(["systemctl", "disable", "--now", "caddy"])
        run(["install", "-m", "755", _system_caddy(), CADDY_BIN])
    if not os.path.exists(CADDY_BIN):
        raise ValueError("Не удалось установить Caddy для своего сайта: " + ((r.stderr or "") + (apt.stderr or ""))[-300:])
    return CADDY_BIN


SITE_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{d}</title><style>body{{font:16px/1.6 system-ui,sans-serif;max-width:640px;margin:12vh auto;padding:0 20px;color:#222}}
h1{{font-size:28px;margin:0 0 8px}}p{{color:#555}}footer{{margin-top:48px;font-size:13px;color:#999}}</style></head>
<body><h1>{d}</h1><p>Personal homepage. Notes, photos and small projects will appear here soon.</p>
<footer>&copy; {y} {d}</footer></body></html>"""


NGINX_STEAL = Path("/etc/nginx/conf.d/hidevp-steal.conf")
ACME_PORT = STEAL_PORT + 1


def _nginx_steal(domains: list[str]) -> bool:
    if not domains:
        if NGINX_STEAL.exists():
            NGINX_STEAL.unlink()
            run(["systemctl", "reload", "nginx"])
        return False
    if _port_owners("tcp").get(80) != "nginx" or not Path("/etc/nginx/conf.d").is_dir():
        if NGINX_STEAL.exists():
            NGINX_STEAL.unlink()
            run(["systemctl", "reload", "nginx"])
        return False
    text = (f"server {{\n    listen 80;\n    server_name {' '.join(domains)};\n"
            f"    location / {{\n        proxy_pass http://127.0.0.1:{ACME_PORT};\n"
            f"        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $remote_addr;\n    }}\n}}\n")
    if not NGINX_STEAL.exists() or NGINX_STEAL.read_text() != text:
        old = NGINX_STEAL.read_text() if NGINX_STEAL.exists() else None
        NGINX_STEAL.write_text(text)
        t = run(["nginx", "-t"])
        if t.returncode != 0:
            if old is None:
                NGINX_STEAL.unlink()
            else:
                NGINX_STEAL.write_text(old)
            raise ValueError("nginx не принял настройку для своего сайта: " + (t.stderr or t.stdout)[-300:])
        run(["systemctl", "reload", "nginx"])
    return True


def ensure_steal(domains: list[str]):
    conf = DATA / "Caddyfile"
    unit = Path(f"/etc/systemd/system/{CADDY_UNIT}.service")
    via_nginx = _nginx_steal(domains)
    if not domains:
        if unit.exists():
            run(["systemctl", "disable", "--now", CADDY_UNIT])
        return
    b = install_caddy()
    SITE_DIR.mkdir(parents=True, exist_ok=True)
    for d in domains:
        page = SITE_DIR / d / "index.html"
        if not page.exists():
            page.parent.mkdir(parents=True, exist_ok=True)
            page.write_text(SITE_HTML.format(d=d, y=time.strftime("%Y")))
    blocks = [f"{{\n\tadmin off\n\thttp_port {ACME_PORT if via_nginx else 80}\n}}"]
    for d in domains:
        if via_nginx:
            blocks.append(f"http://{d} {{\n\tbind 127.0.0.1\n\troot * {SITE_DIR / d}\n\tfile_server\n}}")
        else:
            blocks.append(f"http://{d} {{\n\tredir https://{{host}}{{uri}} permanent\n}}")
        blocks.append(f"https://{d}:{STEAL_PORT} {{\n\tbind 127.0.0.1\n\ttls {{\n\t\tissuer acme {{\n"
                      f"\t\t\tdisable_tlsalpn_challenge\n\t\t}}\n\t}}\n\troot * {SITE_DIR / d}\n\tfile_server\n}}")
    text = "\n\n".join(blocks) + "\n"
    CADDY_DIR.mkdir(parents=True, exist_ok=True)
    unit_text = (f"[Unit]\nDescription=HideVP site\nAfter=network-online.target\n\n[Service]\n"
                 f"Environment=XDG_DATA_HOME={CADDY_DIR} XDG_CONFIG_HOME={CADDY_DIR}\n"
                 f"ExecStart={b} run --config {conf} --adapter caddyfile\nRestart=always\nRestartSec=5\n"
                 f"LimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n")
    changed = not conf.exists() or conf.read_text() != text
    if not unit.exists() or unit.read_text() != unit_text:
        unit.write_text(unit_text)
        run(["systemctl", "daemon-reload"])
        changed = True
    conf.write_text(text)
    ufw_allow([(80, "tcp")])
    active = run(["systemctl", "is-active", "--quiet", CADDY_UNIT]).returncode == 0
    if changed or not active:
        run(["systemctl", "enable", CADDY_UNIT])
        r = run(["systemctl", "restart", CADDY_UNIT])
        if r.returncode != 0:
            log = run(["journalctl", "-u", CADDY_UNIT, "-n", "8", "--no-pager", "-o", "cat"]).stdout
            raise ValueError("Не запустился сайт для self-steal (Caddy): " + log[-400:])


def xray_config_gid() -> int:
    import grp
    import pwd

    def prop(name):
        result = run(["systemctl", "show", "-p", name, "--value", XRAY_SERVICE])
        result.check_returncode()
        return result.stdout.strip()

    group = prop("Group")
    if group:
        return int(group) if group.isdecimal() else grp.getgrnam(group).gr_gid
    user = prop("User") or "root"
    return (pwd.getpwuid(int(user)) if user.isdecimal() else pwd.getpwnam(user)).pw_gid


def write_xray_config(text: str, *, validate: bool):
    gid = xray_config_gid()
    directory = XRAY_CONFIG.parent
    if not directory.exists():
        directory.mkdir(mode=0o700, parents=True)
        os.chown(directory, 0, gid)
        os.chmod(directory, 0o750)
    with tempfile.NamedTemporaryFile(dir=directory, suffix=".json", delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_text(text, encoding="utf-8")
        if validate:
            test = run([XRAY_BIN, "run", "-test", "-c", str(tmp)])
            if test.returncode != 0:
                raise ValueError("Xray отклонил конфигурацию: " + (test.stdout + test.stderr)[-1500:])
        os.chown(tmp, 0, gid)
        os.chmod(tmp, 0o640)
        os.replace(tmp, XRAY_CONFIG)
    finally:
        tmp.unlink(missing_ok=True)


def apply_state(state: dict) -> dict:
    force = bool(state.pop("force", False))
    cfg = build_config(state)
    text = json.dumps(cfg, indent=2, ensure_ascii=False)
    digest = hashlib.sha256(text.encode()).hexdigest()
    struct = struct_digest(cfg)
    try:
        prev = json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else None
    except ValueError:
        prev = None
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False))
    running = xray_running()
    if not force and HASH_FILE.exists() and HASH_FILE.read_text() == digest and running:
        return {"changed": False}
    if (not force and running and prev is not None and STRUCT_FILE.exists()
            and STRUCT_FILE.read_text() == struct):
        try:
            collect_stats()
            hot_apply(prev, state, cfg)
            write_xray_config(text, validate=False)
            HASH_FILE.write_text(digest)
            return {"changed": True, "restarted": False}
        except Exception as e:
            print("hot apply failed, restarting xray:", e, flush=True)
    collect_stats()
    ensure_steal(steal_domains(state))
    write_xray_config(text, validate=True)
    HASH_FILE.write_text(digest)
    STRUCT_FILE.write_text(struct)
    ensure_log_perms()
    socks = state.get("socks") or {}
    ufw_allow([(int(i["port"]), pr) for i in state.get("inbounds", []) for pr in port_protos(i)]
              + ([(int(socks["port"]), "tcp"), (int(socks["port"]), "udp")] if socks.get("port") else []))
    run(["systemctl", "restart", XRAY_SERVICE])
    time.sleep(1.5)
    if not xray_running():
        tail = run(["journalctl", "-u", XRAY_SERVICE, "-n", "15", "--no-pager", "-o", "cat"]).stdout
        busy = [f"{p} ({who})" for p, who in {**_port_owners("udp"), **_port_owners()}.items()
                if p in {int(i["port"]) for i in state.get("inbounds", [])} and "xray" != who]
        msg = "Xray не запустился после применения настроек."
        if busy:
            msg += " Порт занят другой программой: " + ", ".join(busy) + "."
        raise ValueError(msg + " " + tail[-600:])
    return {"changed": True, "restarted": True}


MT_UNIT = "hidevp-mtproto"
MT_CONF = DATA / "mtproto.py"
MT_STATE = DATA / "mtproto.json"
MT_DIR = BASE / "mtproto"
MT_DOMAIN_RE = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


def _v6_ok() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sk:
            sk.bind(("::", 0))
        return True
    except OSError:
        return False


def mt_config_text(cfg: dict) -> str:
    users = {k: v for k, v in (cfg.get("users") or {}).items()
             if re.fullmatch(r"u\d{1,10}", str(k)) and re.fullmatch(r"[0-9a-f]{32}", str(v))}
    if not users:
        users = {"none": secrets.token_hex(16)}
    lines = [f"PORT = {int(cfg['port'])}",
             "USERS = " + json.dumps(users, sort_keys=True),
             'MODES = {"classic": False, "secure": False, "tls": True}',
             f"TLS_DOMAIN = {json.dumps(cfg['domain'])}",
             "STATS_PRINT_PERIOD = 86400"]
    if not _v6_ok():
        lines.append("LISTEN_ADDR_IPV6 = None")
    return "\n".join(lines) + "\n"


def ensure_mtproto(cfg: dict | None):
    unit = Path(f"/etc/systemd/system/{MT_UNIT}.service")
    if not cfg or not cfg.get("port") or not MT_DOMAIN_RE.fullmatch(str(cfg.get("domain") or "")):
        if unit.exists():
            run(["systemctl", "disable", "--now", MT_UNIT])
            unit.unlink()
            run(["systemctl", "daemon-reload"])
        with contextlib.suppress(OSError):
            MT_STATE.unlink()
        return
    if not (MT_DIR / "mtprotoproxy.py").exists():
        raise ValueError("MTProto: на сервере нет файлов прокси — обновите work-панель")
    port = int(cfg["port"])
    text = mt_config_text(cfg)
    py = BASE / "venv" / "bin" / "python"
    unit_text = (f"[Unit]\nDescription=HideVP MTProto\nAfter=network-online.target\n\n[Service]\n"
                 f"WorkingDirectory={MT_DIR}\nExecStart={py if py.exists() else 'python3'} {MT_DIR / 'mtprotoproxy.py'} {MT_CONF}\n"
                 f"Restart=always\nRestartSec=5\nStandardOutput=null\nLimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n")
    try:
        prev = json.loads(MT_STATE.read_text()) if MT_STATE.exists() else {}
    except ValueError:
        prev = {}
    restart = False
    if not unit.exists() or unit.read_text() != unit_text:
        unit.write_text(unit_text)
        run(["systemctl", "daemon-reload"])
        restart = True
    if prev.get("port") != port or prev.get("domain") != cfg["domain"]:
        restart = True
    old = MT_CONF.read_text() if MT_CONF.exists() else ""
    if old != text:
        MT_CONF.write_text(text)
        os.chmod(MT_CONF, 0o600)
    active = run(["systemctl", "is-active", "--quiet", MT_UNIT]).returncode == 0
    if restart or not active:
        ufw_allow([(port, "tcp")])
        run(["systemctl", "enable", MT_UNIT])
        r = run(["systemctl", "restart", MT_UNIT])
        time.sleep(1)
        if r.returncode != 0 or run(["systemctl", "is-active", "--quiet", MT_UNIT]).returncode != 0:
            log = run(["journalctl", "-u", MT_UNIT, "-n", "8", "--no-pager", "-o", "cat"]).stdout
            raise ValueError("MTProto-прокси не запустился: " + log[-400:])
    elif old != text:
        run(["systemctl", "kill", "-s", "SIGUSR2", MT_UNIT])
    MT_STATE.write_text(json.dumps({"port": port, "domain": cfg["domain"]}))


def mt_running() -> bool:
    return MT_STATE.exists() and run(["systemctl", "is-active", "--quiet", MT_UNIT]).returncode == 0


def net_counters() -> dict:
    rx = tx = 0
    try:
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
            name, data = line.split(":", 1)
            name = name.strip()
            if name == "lo" or name.startswith(("docker", "veth", "br-", "virbr", "tun", "wg", "awg")):
                continue
            v = data.split()
            rx += int(v[0])
            tx += int(v[8])
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except (OSError, ValueError, IndexError):
        return {}
    return {"rx": rx, "tx": tx, "boot": boot}


def quick_health() -> dict:
    import shutil
    out = {"xray_running": xray_running()}
    try:
        du = shutil.disk_usage("/")
        out["disk_pct"] = round(du.used / du.total * 100, 1) if du.total else 0
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0])
        if mem.get("MemTotal"):
            out["mem_pct"] = round((mem["MemTotal"] - mem.get("MemAvailable", 0)) / mem["MemTotal"] * 100, 1)
    except (OSError, ValueError):
        pass
    if MT_STATE.exists():
        out["mtproto_running"] = mt_running()
    return out


DIAG_LANG = {"v": "ru"}


def L(ru: str, en: str) -> str:
    return en if DIAG_LANG["v"] == "en" else ru


def _check(name, ok, detail="", hint="", warn=False):
    return {"name": name, "status": "ok" if ok else ("warn" if warn else "fail"), "detail": detail, "hint": hint}


def _port_owners(proto: str = "tcp") -> dict[int, str]:
    r = run(["ss", "-lunpH" if proto == "udp" else "-ltnpH"])
    owners = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            try:
                port = int(parts[3].rsplit(":", 1)[1])
            except ValueError:
                continue
            m = re.search(r'users:\(\("([^"]+)"', line)
            owners.setdefault(port, m.group(1) if m else "?")
    return owners


def _tls_probe(host: str, timeout=6, addr: str = "", port: int = 443) -> tuple[bool, str]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((addr or host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                ver = s.version()
        return ver == "TLSv1.3", f"{ver}"
    except Exception as e:
        return False, str(e)[:200]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _selftest(ib: dict) -> tuple[bool, str]:
    proto = ib.get("protocol") or "vless"
    if proto in ("vless", "trojan") and not ib.get("public_key"):
        return False, L("нет публичного ключа (обновите master-панель)", "no public key (update the master panel)")
    port = _free_port()
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
           "outbounds": [client_outbound(ib, diag_uuid())]}
    path = DATA / f"selftest-{secrets.token_hex(3)}.json"
    path.write_text(json.dumps(cfg))
    proc = subprocess.Popen([XRAY_BIN, "run", "-c", str(path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        time.sleep(1.2)
        if proc.poll() is not None:
            return False, L("клиент Xray не запустился: ", "Xray client failed to start: ") + (proc.stdout.read() or "")[-300:]
        r = run(["curl", "-s", "-m", "12", "-o", "/dev/null", "-w", "%{http_code} %{time_total}",
                 "--socks5-hostname", f"127.0.0.1:{port}", "https://www.google.com/generate_204"], timeout=20)
        out = (r.stdout or "").split()
        if r.returncode == 0 and out and out[0] in ("204", "200"):
            return True, L(f"ответ за {float(out[1]):.2f} с", f"response in {float(out[1]):.2f} s")
        return False, f"curl {L('код', 'code')} {r.returncode}, HTTP {out[0] if out else '—'}"
    finally:
        proc.kill()
        path.unlink(missing_ok=True)


def diagnose(lang: str = "ru") -> dict:
    DIAG_LANG["v"] = "en" if lang == "en" else "ru"
    checks = []
    state = json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {"inbounds": [], "users": []}
    inbounds = state.get("inbounds", [])

    ver = xray_version()
    checks.append(_check(L("Xray установлен", "Xray is installed"), ver != "не установлен",
                         ver if ver != "не установлен" else L("не установлен", "not installed"),
                         L("Переустановите work-панель: hidevp → Переустановить", "Reinstall the work panel: hidevp → Reinstall")))
    running = xray_running()
    err_tail = ""
    try:
        err_tail = "\n".join(Path(ERROR_LOG).read_text(errors="ignore").splitlines()[-12:])
    except Exception:
        pass
    if not running:
        jt = run(["journalctl", "-u", XRAY_SERVICE, "-n", "6", "--no-pager", "-o", "cat"]).stdout.strip()
        err_tail = (jt or err_tail)
    checks.append(_check(L("Xray запущен", "Xray is running"), running,
                         "" if running else (err_tail[-500:] or L("служба не активна", "service is not active")),
                         L("Нажмите «Перезагрузить панель» — права на логи исправятся автоматически. "
                           "Если не помогло — пришлите лог: journalctl -u xray -n 50",
                           "Press “Reload panel” — log permissions are fixed automatically. "
                           "If it doesn't help, check the log: journalctl -u xray -n 50")))
    if XRAY_CONFIG.exists():
        t = run([XRAY_BIN, "run", "-test", "-c", str(XRAY_CONFIG)])
        checks.append(_check(L("Конфигурация Xray корректна", "Xray config is valid"), t.returncode == 0,
                             "" if t.returncode == 0 else (t.stdout + t.stderr)[-400:]))

    checks.append(_check(L("VPN-подключения на сервере", "VPN connections on the server"), bool(inbounds),
                         L(f"{len(inbounds)} шт., пользователей: {len(state.get('users', []))}",
                           f"{len(inbounds)}, users: {len(state.get('users', []))}"),
                         L("Создайте VPN во вкладке «VPN» и выберите этот сервер",
                           "Create a VPN in the “VPN” tab and select this server"), warn=True))
    if MT_STATE.exists():
        try:
            mt = json.loads(MT_STATE.read_text())
        except ValueError:
            mt = {}
        mt_ok = mt_running() and _port_owners("tcp").get(int(mt.get("port") or 0)) not in (None, "")
        checks.append(_check(L("MTProto-прокси работает", "MTProto proxy is running"), mt_ok,
                             L(f"порт {mt.get('port')}, маскировка {mt.get('domain')}", f"port {mt.get('port')}, camouflage {mt.get('domain')}"),
                             L("Посмотрите журнал: journalctl -u hidevp-mtproto -n 30", "Check the log: journalctl -u hidevp-mtproto -n 30")))

    try:
        socket.getaddrinfo("www.google.com", 443)
        dns_ok, dns_d = True, ""
    except Exception as e:
        dns_ok, dns_d = False, str(e)
    checks.append(_check(L("DNS на сервере работает", "DNS works on the server"), dns_ok, dns_d,
                         L("Проверьте /etc/resolv.conf (например, nameserver 1.1.1.1)",
                           "Check /etc/resolv.conf (e.g. nameserver 1.1.1.1)")))
    r = run(["curl", "-4", "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "https://www.google.com/generate_204"], timeout=15)
    checks.append(_check(L("Сервер выходит в интернет", "Server has internet access"), r.stdout.strip() in ("204", "200"),
                         f"HTTP {r.stdout.strip() or '—'}",
                         L("У сервера нет доступа в интернет — проверьте сеть у хостера",
                           "The server has no internet access — check the hoster's network")))

    owners = _port_owners()
    owners_udp = _port_owners("udp")
    ufw = run(["ufw", "status"])
    ufw_active = ufw.returncode == 0 and "Status: active" in ufw.stdout
    names = {"vless": "VLESS", "trojan": "Trojan", "ss": "Shadowsocks", "hy2": "Hysteria2"}
    for ib in inbounds:
        p = int(ib["port"])
        proto = ib.get("protocol") or "vless"
        desc = names[proto] + (f" {ib.get('transport') or 'tcp'}" if proto in ("vless", "trojan") else "")
        label = L(f"порт {p}", f"port {p}") + f" ({desc}{', ' + ib['sni'] if ib.get('sni') else ''})"
        if ib.get("upstream"):
            label += L(" → каскад", " → cascade")
        if proto == "hy2" and not hy2_supported():
            checks.append(_check(L(f"Hysteria2 на {label}", f"Hysteria2 on {label}"), False,
                                 L(f"нужен Xray {'.'.join(map(str, HY2_MIN_XRAY))} или новее", f"needs Xray {'.'.join(map(str, HY2_MIN_XRAY))} or newer"),
                                 L("Обновите Xray: hidevp → Xray → Переустановить", "Update Xray: hidevp → Xray → Reinstall")))
            continue
        who = (owners_udp if proto == "hy2" else owners).get(p)
        if who is None:
            checks.append(_check(L(f"Xray слушает {label}", f"Xray listens on {label}"), False,
                                 L("порт никто не слушает", "nothing listens on the port"),
                                 L("Xray не поднял этот порт — смотрите лог Xray ниже",
                                   "Xray did not open this port — see the Xray log below")))
        else:
            checks.append(_check(L(f"Xray слушает {label}", f"Xray listens on {label}"), who in ("xray", "?"),
                                 L(f"порт занят процессом «{who}»", f"port is used by process “{who}”") if who not in ("xray", "?") else "",
                                 L("Порт занят другой программой (x-ui, nginx…). Остановите её "
                                   "(для x-ui: x-ui stop; systemctl disable x-ui) или выберите другой порт для этого VPN",
                                   "The port is used by another program (x-ui, nginx…). Stop it "
                                   "(for x-ui: x-ui stop; systemctl disable x-ui) or choose another port for this VPN")))
        if ufw_active:
            for pr in port_protos(ib):
                checks.append(_check(L(f"Фаервол ufw пропускает порт {p}/{pr}", f"ufw firewall allows port {p}/{pr}"),
                                     ufw_allowed(ufw.stdout, p, pr), "",
                                     L(f"Выполните на сервере: ufw allow {p}/{pr}", f"Run on the server: ufw allow {p}/{pr}")))
        if ib.get("dest") == "self":
            ok, d = _tls_probe(ib["sni"], addr="127.0.0.1", port=STEAL_PORT)
            checks.append(_check(L(f"Свой сайт {ib['sni']} работает (сертификат Let's Encrypt)",
                                   f"Own site {ib['sni']} works (Let's Encrypt certificate)"), ok, d,
                                 L(f"Проверьте, что A-запись {ib['sni']} указывает на IP этого сервера и порт 80 открыт у хостера. "
                                   "Сертификат выпускается за 1–2 минуты после сохранения. Лог: journalctl -u hidevp-caddy -n 30",
                                   f"Check that the A record of {ib['sni']} points to this server's IP and port 80 is open at the hoster. "
                                   "The certificate is issued 1–2 minutes after saving. Log: journalctl -u hidevp-caddy -n 30")))
        elif ib.get("sni"):
            ok, d = _tls_probe(ib["sni"])
            checks.append(_check(L(f"Сайт-маскировка {ib['sni']} доступен (TLS 1.3)", f"Camouflage site {ib['sni']} is reachable (TLS 1.3)"), ok, d,
                                 L("Выберите другой сайт для маскировки (SNI) в настройках VPN",
                                   "Choose another camouflage site (SNI) in the VPN settings")))
        ok, d = _selftest(ib) if running else (False, L("Xray не запущен", "Xray is not running"))
        checks.append(_check(L(f"Самопроверка VPN на {label}: выход в интернет через туннель",
                               f"VPN self-test on {label}: internet through the tunnel"), ok, d,
                             L("Сервер не пропускает трафик через VPN — см. лог Xray ниже",
                               "The server does not pass traffic through the VPN — see the Xray log below")))
    return {"checks": checks, "time": time.time(), "error_log": err_tail, "version": VERSION}


def sysinfo() -> dict:
    info = {"version": VERSION, "xray": xray_version(), "xray_running": xray_running(), "hy2": hy2_supported(),
            "cpus": os.cpu_count(),
            "busy_ports": {str(p): who for p, who in _port_owners().items() if who not in ("xray", "?") and p not in TEMP}}
    try:
        info["load"] = [round(x, 2) for x in os.getloadavg()]
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0]) * 1024
        info["mem_total"] = mem.get("MemTotal", 0)
        info["mem_used"] = mem.get("MemTotal", 0) - mem.get("MemAvailable", 0)
        info["uptime"] = int(float(Path("/proc/uptime").read_text().split()[0]))
        import shutil
        du = shutil.disk_usage("/")
        info["disk_total"], info["disk_used"] = du.total, du.used
        def cpu():
            v = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:]]
            return sum(v), v[3] + (v[4] if len(v) > 4 else 0)
        t1, i1 = cpu(); time.sleep(0.3); t2, i2 = cpu()
        info["cpu_pct"] = round(100 * (1 - (i2 - i1) / max(1, t2 - t1)), 1)
    except Exception:
        pass
    return info


def authorized(request: Request) -> bool:
    key = request.headers.get("x-api-key", "")
    return hmac.compare_digest(key, node_conf()["api_key"])


NGINX_404 = ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
             "<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
LOCK_FILE = DATA / "api_lock.json"
LOCK_CHAIN = "HIDEVP-API"
LOCK_MUTEX = threading.RLock()


def not_found() -> HTMLResponse:
    return HTMLResponse(NGINX_404, status_code=404, headers={"server": "nginx"})


async def not_found_handler(request, exc):
    return not_found()


def lock_conf() -> dict:
    try:
        return json.loads(LOCK_FILE.read_text())
    except FileNotFoundError:
        return {"on": False, "allow": []}


def _rules(v6):
    cmd = "ip6tables" if v6 else "iptables"
    result = run([cmd, "-w", "5", "-S"], timeout=8)
    if result.returncode:
        raise RuntimeError(f"{cmd} -S failed ({result.returncode})")
    return result.stdout.splitlines()


def apply_api_lock(on: bool, allow: list[str]):
    port = int(node_conf()["port"])
    if not 1 <= port <= 65535:
        raise ValueError("invalid API port")
    jump = f"-A INPUT -p tcp -m tcp --dport {port} -j {LOCK_CHAIN}"
    for v6 in (False, True):
        # Replace just our chain and its jump in one filter-table transaction.
        cmd = "ip6tables-restore" if v6 else "iptables-restore"
        addresses = ["::1/128" if v6 else "127.0.0.0/8"]
        addresses += [ipaddress.ip_interface(a).with_prefixlen for a in allow if (":" in a) == v6]
        expected = [f"-A {LOCK_CHAIN} -s {a} -j ACCEPT" for a in dict.fromkeys(addresses)]
        expected.append(f"-A {LOCK_CHAIN} -j DROP")

        def matches(lines):
            inputs = [r for r in lines if r.startswith("-A INPUT ")]
            chain = [r for r in lines if r.startswith(f"-A {LOCK_CHAIN} ")]
            if not on:
                return jump not in inputs
            # Some iptables implementations omit the /32 or /128 host prefix.
            return (inputs[:1] == [jump] and inputs.count(jump) == 1
                    and [ovpn.normalized(r) for r in chain] == [ovpn.normalized(r) for r in expected])

        rules = _rules(v6)
        if matches(rules):
            continue
        batch = ["*filter"]
        if on:
            batch.append(f":{LOCK_CHAIN} - [0:0]")
        batch.extend([jump.replace("-A INPUT", "-D INPUT")] * rules.count(jump))
        if on:
            batch.extend(expected)
            batch.append(jump.replace("-A INPUT", "-I INPUT 1"))
        batch.append("COMMIT")
        result = subprocess.run([cmd, "--noflush", "-w", "5"], timeout=10,
                                input="\n".join(batch) + "\n", text=True, capture_output=True)
        if result.returncode or not matches(_rules(v6)):
            raise RuntimeError(f"{cmd}: API rules not verified ({result.returncode})")


HOST_NAME_RE = re.compile(r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]")


def resolve_host(host: str) -> list[str]:
    if not host or not HOST_NAME_RE.fullmatch(host):
        return []
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except OSError:
        return []


def update_api_lock(on: bool, extra: list[str], host: str = "", peer: str = ""):
    with LOCK_MUTEX:
        allow = []
        if on:
            for value in extra:
                address = ipaddress.ip_address(value)
                if address.is_unspecified or address.is_multicast or "%" in value:
                    raise ValueError("invalid master IP")
                if str(address) not in allow:
                    allow.append(str(address))
            if not allow:
                raise ValueError("missing master IP")
        state = {"on": on, "allow": allow[:32], "host": host, "peer": peer}

        def write(applied):
            tmp = LOCK_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps({**state, "applied": applied}))
            tmp.replace(LOCK_FILE)

        try:
            apply_api_lock(on, state["allow"])
        except Exception:
            # Keep the last reachable configuration for recovery after reboot.
            state = lock_conf() if LOCK_FILE.exists() else state
            write(False)
            raise
        try:
            previous = lock_conf()
        except ValueError:
            previous = {}
        if previous != {**state, "applied": True}:
            write(True)


def follow_master():
    lc = lock_conf()
    if not lc.get("on"):
        return
    host = lc.get("host", "")
    ips = resolve_host(host)
    with LOCK_MUTEX:
        if lc != lock_conf():
            return
        peer = lc.get("peer", "")
        allow = lc["allow"]
        if ips and "peer" in lc:
            allow = ([peer] if peer else []) + ips
        update_api_lock(True, allow, host, peer)


MASTER_FILE = DATA / "master.json"


def _is_public_v4(a: str) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global


def local_public_ips() -> list[str]:
    out = []
    for line in run(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=10).stdout.splitlines():
        m = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)/", line)
        if m and _is_public_v4(m.group(1)) and m.group(1) not in out:
            out.append(m.group(1))
    return out


def outside_ip() -> str:
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=8) as r:
                a = r.read().decode().strip()
            if _is_public_v4(a):
                return a
        except Exception:
            continue
    return ""


def my_public_ip(current: str) -> str:
    ips = local_public_ips()
    if current in ips:
        return current
    if len(ips) == 1:
        return ips[0]
    return outside_ip()


def announce_ip():
    conf = node_conf()
    host = str(conf.get("host") or "")
    if not _is_public_v4(host):
        return
    try:
        url = str(json.loads(MASTER_FILE.read_text()).get("url") or "")
    except (OSError, ValueError):
        return
    if not re.fullmatch(r"https://[^\s/]+", url):
        return
    new = my_public_ip(host)
    if not new or new == host:
        return
    ts = int(time.time())
    sig = hmac.new(conf["api_key"].encode(), f"{host}|{new}|{conf['port']}|{ts}".encode(), hashlib.sha256).hexdigest()
    body = json.dumps({"old": host, "host": new, "port": conf["port"], "ts": ts, "sig": sig}).encode()
    req = urllib.request.Request(url + "/api/node/ip", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl.create_default_context()) as r:
            ok = r.status == 200 and json.loads(r.read() or b"{}").get("ok")
    except Exception as e:
        print("ip change: master not reachable:", e, flush=True)
        return
    if ok:
        conf["host"] = new
        p = DATA / "node.json"
        p.write_text(json.dumps(conf, indent=2))
        os.chmod(p, 0o600)
        print("public ip changed:", host, "->", new, flush=True)


async def ip_watcher():
    await asyncio.sleep(60)
    while True:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(announce_ip)
        await asyncio.sleep(300)


async def lock_watcher():
    while True:
        await asyncio.sleep(180)
        with contextlib.suppress(Exception):
            await asyncio.to_thread(follow_master)


def guard(handler):
    async def wrapper(request: Request):
        lc = lock_conf()
        if lc.get("on"):
            peer = request.client.host if request.client else ""
            if peer not in lc["allow"] and peer not in ("127.0.0.1", "::1"):
                return not_found()
        if not authorized(request):
            await asyncio.sleep(1)
            if "x-api-key" not in request.headers:
                return not_found()
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            return await handler(request)
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
    return wrapper


@guard
async def ping(request):
    return JSONResponse({"ok": True, "version": VERSION})


@guard
async def info(request):
    return JSONResponse(await asyncio.to_thread(sysinfo))


@guard
async def put_state(request):
    state = await request.json()
    lock = state.pop("api_lock", True)
    if not isinstance(lock, bool):
        raise ValueError("invalid api_lock")
    ips = [request.client.host] if request.client else []
    ips += [a for a in state.pop("panel_ips", []) or [] if isinstance(a, str)]
    host = str(state.pop("panel_host", "") or "")
    purl = str(state.pop("panel_url", "") or "")
    if re.fullmatch(r"https?://[^\s/]+", purl):
        with contextlib.suppress(OSError):
            if not MASTER_FILE.exists() or json.loads(MASTER_FILE.read_text() or "{}").get("url") != purl:
                MASTER_FILE.write_text(json.dumps({"url": purl}))
    mt = state.pop("mtproto", None)
    # Do not let Xray failures delay revocation or persist OpenVPN private keys in state.json.
    networks = state.pop("openvpn", [])
    busy = {node_conf().get("port"), API_PORT}
    busy.update(i.get("port") for i in state.get("inbounds", []))
    busy.update(obj.get("port") for obj in (mt, state.get("socks")) if isinstance(obj, dict))
    report = await asyncio.to_thread(ovpn.sync, networks, busy)
    res = await asyncio.to_thread(apply_state, state)
    res["openvpn"] = report
    try:
        await asyncio.to_thread(ensure_mtproto, mt)
    except Exception as e:
        print("mtproto failed:", e, flush=True)
        res = {**res, "mtproto_error": str(e)[:500]}
    try:
        # Keep a separate NAT source only if it is not part of the rotating DNS set.
        peer = request.client.host if request.client else ""
        await asyncio.to_thread(update_api_lock, lock, ips, host if HOST_NAME_RE.fullmatch(host) else "",
                                peer if peer not in ips[1:] else "")
        res["api_lock_verified"] = lock
    except Exception as e:
        print("api lock failed:", e, flush=True)
        res["api_lock_error"] = True
    return JSONResponse(res)


@guard
async def stats(request):
    def work():
        collect_stats()
        scan_log()
        traffic = dict(PENDING)
        PENDING.clear()
        return {"traffic": traffic, "online": online_ips(), "version": VERSION, "net": net_counters(), **quick_health()}
    return JSONResponse(await asyncio.to_thread(work))


RELAY_HOSTS = {"api.telegram.org": "/bot", "pay.crypt.bot": "/api/", "testnet-pay.crypt.bot": "/api/"}
RELAY_HEADERS = {"crypto-pay-api-token"}


def tg_relay(path: str, body: bytes, timeout: float, host: str = "api.telegram.org", headers: dict | None = None):
    prefix = RELAY_HOSTS.get(host)
    if not prefix or not path.startswith(prefix) or ".." in path:
        raise ValueError("bad path")
    hdrs = {"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"}
    hdrs.update({k: str(v) for k, v in (headers or {}).items() if k.lower() in RELAY_HEADERS})
    req = urllib.request.Request(f"https://{host}{path}", data=body, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@guard
async def tg(request):
    d = await request.json()
    timeout = min(float(d.get("timeout") or 20), 90)
    try:
        status, raw = await asyncio.to_thread(tg_relay, str(d.get("path", "")),
                                              base64.b64decode(d.get("body") or ""), timeout,
                                              str(d.get("host") or "api.telegram.org"), d.get("headers") or {})
    except ValueError:
        raise
    except Exception as e:
        return JSONResponse({"error": f"узел не достучался до Telegram: {e}"}, status_code=502)
    return JSONResponse({"status": status, "body": base64.b64encode(raw).decode()})


@guard
async def port_listen(request):
    d = await request.json()
    return JSONResponse(await asyncio.to_thread(temp_listen, [int(p) for p in d.get("ports", [])][:12],
                                                float(d.get("seconds") or 10), bool(d.get("open_fw", True))))


@guard
async def port_release(request):
    d = await request.json()
    await asyncio.to_thread(release, [int(p) for p in d.get("ports", [])] or None)
    return JSONResponse({"ok": True})


@guard
async def port_probe(request):
    d = await request.json()
    return JSONResponse({"results": await asyncio.to_thread(probe, str(d["host"]), [int(p) for p in d.get("ports", [])],
                                                              float(d.get("timeout") or 3))})


@guard
async def diag(request):
    return JSONResponse(await asyncio.to_thread(diagnose, request.query_params.get("lang", "ru")))


@guard
async def restart(request):
    await asyncio.to_thread(ensure_log_perms)
    r = await asyncio.to_thread(run, ["systemctl", "restart", XRAY_SERVICE])
    return JSONResponse({"ok": r.returncode == 0, "error": r.stderr[-500:]})


UPDATE_LOG = "/var/log/hidevp-node-update.log"


RELEASE_PUB = BASE / "release_key.pub"


def verify_release(manifest: dict, data_sha: str):
    import tempfile
    raw = base64.b64decode(RELEASE_PUB.read_text().strip())
    if len(raw) != 32:
        raise ValueError("повреждён ключ подписи релизов")
    der = bytes.fromhex("302a300506032b6570032100") + raw
    pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n"
    body = {k: v for k, v in manifest.items() if k != "signature"}
    msg = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "k.pem").write_text(pem)
        (Path(td) / "m").write_bytes(msg)
        (Path(td) / "s").write_bytes(base64.b64decode(manifest.get("signature") or ""))
        r = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", f"{td}/k.pem", "-rawin",
                 "-in", f"{td}/m", "-sigfile", f"{td}/s"], timeout=20)
    if r.returncode != 0 or manifest.get("app") != "hidevp-panel" or manifest.get("sha256") != data_sha:
        raise ValueError("подпись пакета не прошла проверку — обновление отклонено")


def self_update(data_b64: str, sha: str, manifest: dict | None = None) -> dict:
    import shutil
    import tempfile
    import zipfile
    data = base64.b64decode(data_b64 or "")
    if not data or hashlib.sha256(data).hexdigest() != sha:
        raise ValueError("контрольная сумма пакета не совпала")
    if RELEASE_PUB.exists():
        if not isinstance(manifest, dict):
            raise ValueError("пакет без подписи релиза — work-панель принимает только подписанные версии с GitHub")
        verify_release(manifest, sha)
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="update-", dir=DATA))
    try:
        pkg = tmp / "pkg.zip"
        pkg.write_bytes(data)
        with zipfile.ZipFile(pkg) as z:
            for n in z.namelist():
                if n.startswith("/") or ".." in Path(n).parts:
                    raise ValueError("небезопасный путь в пакете")
            z.extractall(tmp / "x")
        roots = [p.parent for p in (tmp / "x").rglob("install-node.sh")]
        if not roots:
            raise ValueError("в пакете нет install-node.sh")
        src = roots[0]
        ver = (src / "VERSION").read_text().strip() if (src / "VERSION").exists() else "?"
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    lf = Path("/opt/hidevp-panel/lang")
    lang = "en" if lf.exists() and lf.read_text().strip() == "en" else "ru"
    script = (f"previous_mask=$(umask); umask 077; : > {UPDATE_LOG} && chmod 600 {UPDATE_LOG} || exit 1; "
              f'umask "$previous_mask"; cd {src} && HV_PROGRESS=1 HV_LANG={lang} bash install-node.sh </dev/null > {UPDATE_LOG} 2>&1; '
              f"echo \"__HV_DONE__ $?\" >> {UPDATE_LOG}; rm -rf {tmp}")
    r = run(["systemd-run", "--no-block", "--unit", f"hidevp-node-update-{int(time.time())}", "--collect",
             "--property=Type=oneshot", "bash", "-c", script])
    if r.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        raise ValueError(f"не удалось запустить обновление (systemd-run, код {r.returncode}): "
                         + ((r.stderr or "") + (r.stdout or "")).strip()[-300:])
    return {"ok": True, "started": True, "version": ver}


def progress_log(text: str, lines=60) -> str:
    """Only protocol records are safe to display, including logs from older installers."""
    pattern = r"@@P (?:node|master) (?:100|[0-9]{1,2})|__HV_(?:RESTORE__|RESTORED__|DONE__ [0-9]{1,3})"
    records = [line for line in (text or "").splitlines() if re.fullmatch(pattern, line)]
    return "\n".join(records[-lines:])


@guard
async def update_log(request):
    try:
        text = Path(UPDATE_LOG).read_text(errors="ignore")
    except OSError:
        text = ""
    return JSONResponse({"log": progress_log(text), "version": VERSION}, headers={"cache-control": "no-store"})


@guard
async def self_update_route(request):
    d = await request.json()
    return JSONResponse(await asyncio.to_thread(self_update, d.get("data", ""), d.get("sha256", ""), d.get("manifest")))


async def log_watcher():
    while True:
        try:
            await asyncio.to_thread(scan_log)
        except Exception:
            pass
        await asyncio.sleep(15)


async def ovpn_watch():
    while True:
        await asyncio.sleep(3)
        try:
            await asyncio.to_thread(ovpn.tick)
        except Exception as exc:
            print("OpenVPN check failed", type(exc).__name__, flush=True)


@contextlib.asynccontextmanager
async def lifespan(app):
    DATA.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(DATA, 0o700)
        for f in ("node.json", "key.pem"):
            if (DATA / f).exists():
                os.chmod(DATA / f, 0o600)
    await asyncio.to_thread(ensure_log_perms)
    if not xray_running() and XRAY_CONFIG.exists():
        await asyncio.to_thread(run, ["systemctl", "restart", XRAY_SERVICE])
    lc = lock_conf()
    if not isinstance(lc.get("on"), bool) or not LOCK_FILE.exists():
        raise RuntimeError("Missing or invalid API rules. Set MASTER_IP and run install-node.sh.")
    if lc.get("on"):
        await asyncio.to_thread(update_api_lock, True, lc["allow"], lc.get("host", ""), lc.get("peer", lc["allow"][0]))
    report = await asyncio.to_thread(ovpn.sync, [])
    if not report["ok"]:
        print("OpenVPN cleanup:", report["error"], flush=True)
    watch = asyncio.create_task(ovpn_watch())
    task = asyncio.create_task(log_watcher())
    lw = asyncio.create_task(lock_watcher())
    iw = asyncio.create_task(ip_watcher())
    with contextlib.suppress(Exception):
        await asyncio.to_thread(follow_master)
    try:
        yield
    finally:
        task.cancel()
        lw.cancel()
        iw.cancel()
        watch.cancel()
        await asyncio.to_thread(ovpn.sync, [])


app = Starlette(routes=[
    Route("/api/ping", ping),
    Route("/api/update-log", update_log),
    Route("/api/info", info),
    Route("/api/state", put_state, methods=["PUT"]),
    Route("/api/stats", stats),
    Route("/api/xray/restart", restart, methods=["POST"]),
    Route("/api/tg", tg, methods=["POST"]),
    Route("/api/diag", diag),
    Route("/api/port/listen", port_listen, methods=["POST"]),
    Route("/api/port/probe", port_probe, methods=["POST"]),
    Route("/api/port/release", port_release, methods=["POST"]),
    Route("/api/self-update", self_update_route, methods=["POST"]),
], lifespan=lifespan, exception_handlers={404: not_found_handler, 405: not_found_handler})
