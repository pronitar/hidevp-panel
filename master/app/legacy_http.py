"""Carry an existing pre-2.0 IP listener through installation, never infer it from a backup."""
import http.client
import ipaddress
import os
import re
import sqlite3
import socket
import ssl
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

from . import db

MOBILE_CONF = Path("/etc/systemd/system/hidevp-panel.service.d/80-mobile.conf")
_FIELDS = ("listen_host", "public_url", "web_port", "web_path", "admin_allow", "legacy_http", "ip_https")


def ipv4(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_reserved or addr.is_multicast or addr.packed[0] == 0)


def _url(settings):
    if settings.get("listen_host") != "0.0.0.0":
        return ""
    port = settings.get("web_port", "")
    match = re.fullmatch(r"http://([0-9.]+):([0-9]{1,5})/?", settings.get("public_url") or "")
    if (not match or not ipv4(match[1]) or port != match[2] or not 1 <= int(port) <= 65535
            or not re.fullmatch(r"[a-zA-Z0-9_-]{4,}", settings.get("web_path") or "")):
        return ""
    return f"http://{match[1]}:{port}"


def active_url():
    settings = _settings(db.conn())
    return _url(settings) if settings.get("legacy_http") == "1" else ""


def supplemental_address(port):
    """Recognize the explicit admin-only socket of the 2.0.2a site fix for info and verification."""
    try:
        conf = MOBILE_CONF.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    match = re.search(r"^Environment=HIDEVP_ADMIN_HTTP=([0-9.]+):([0-9]{1,5})$", conf, re.M)
    if match and match[2] == str(port) and ipv4(match[1]):
        return match[1], port
    return None


def _settings(c):
    return dict(c.execute("SELECT key,value FROM settings WHERE key IN (?,?,?,?,?,?,?)", _FIELDS))


def prepare(write=False):
    """Run on the old master DB before version or files are replaced, including node-first upgrades."""
    if not db.DB_PATH.is_file():
        return ""
    mode = "rw" if write else "ro"
    uri = db.DB_PATH.resolve().as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=15)) as c, c:
        if write:
            c.execute("BEGIN IMMEDIATE")
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"settings", "admins"} <= names or not c.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
            return ""
        settings = _settings(c)
        if settings.get("listen_host") != "0.0.0.0" or (settings.get("public_url") or "").startswith("https://"):
            return ""
        if "legacy_http" in settings:
            if settings["legacy_http"] != "1":
                return ""
        else:
            version_file = db.DB_PATH.parent.parent / "VERSION"
            version = version_file.read_text().strip() if version_file.is_file() else ""
            if not re.fullmatch(r"1\.\d+(?:\.\d+)?", version):
                return ""
        if not _url(settings):
            raise ValueError("Check the existing HTTP address and port before upgrading.")
        if write:
            if not (settings.get("admin_allow") or "").strip():
                policy = db.admin_source() if os.environ.get("ADMIN_IP") else "public"
                c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('admin_allow',?)", (policy,))
            c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('legacy_http','1')")
        return "legacy"


def _probe(addr, port, authority, path, restricted, tls=False):
    """Probe only a local listening socket. Never send the admin route to the advertised public IP."""
    result = subprocess.run(["ss", "-4", "-ltnH", f"sport = :{port}"], capture_output=True,
                            text=True, timeout=3, check=True)
    listeners = {row.split()[3] for row in result.stdout.splitlines() if len(row.split()) >= 4}
    if f"{addr}:{port}" not in listeners:
        return False
    local = "127.0.0.1" if addr == "0.0.0.0" else addr
    if tls:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=authority.split(":")[0]):
                pass
    with closing(http.client.HTTPConnection(local, port, timeout=3)) as c:
        c.request("GET", "/" + path + "/", headers={"Host": authority})
        r = c.getresponse()
        if tls and addr != "0.0.0.0" and r.status == 307:
            return r.getheader("Location") == f"https://{authority}/{path}/"
        if restricted and r.status == 403:
            return True
        if r.status != 200 or b'autocomplete="current-password"' not in r.read(2_000_000):
            return False
        c.request("GET", "/" + path + "/api/me", headers={"Host": authority})
        return c.getresponse().status == 401


def verify():
    expect = os.environ.get("HIDEVP_EXPECT_HTTP", "")
    if expect == "skip" or not db.DB_PATH.is_file():
        return
    with closing(sqlite3.connect(db.DB_PATH.resolve().as_uri() + "?mode=ro", uri=True)) as c:
        settings = _settings(c)
    port = int(settings["web_port"])
    if expect == "legacy":
        url = _url(settings)
        if not url or settings.get("legacy_http") != "1":
            raise ValueError("HTTP access settings did not survive the upgrade.")
        addr, authority = "0.0.0.0", url[7:]
    elif settings.get("public_url") == f"http://127.0.0.1:{port}":
        extra = supplemental_address(port)
        if not extra:
            return
        addr, authority = extra[0], f"{extra[0]}:{port}"
    else:
        return
    tls = settings.get("ip_https") == authority.split(":")[0]
    # On a cold start an expired IP certificate may need a fresh ACME challenge.
    deadline = time.monotonic() + (90 if tls else 12)
    for _ in range(180 if tls else 12):
        if time.monotonic() >= deadline:
            break
        try:
            if _probe(addr, port, authority, settings["web_path"], settings.get("admin_allow") != "public", tls):
                return
        except (OSError, http.client.HTTPException, subprocess.SubprocessError):
            pass
        time.sleep(0.5)
    raise RuntimeError("The previous HTTP login could not be verified after restart.")


if __name__ == "__main__":
    try:
        action = sys.argv[1]
        if action == "verify":
            verify()
        elif action in ("prepare", "check"):
            mode = prepare(action == "prepare")
            if mode and action == "prepare":
                print(mode)
        else:
            sys.exit(2)
    except (ValueError, KeyError, OSError, sqlite3.Error, RuntimeError) as exc:
        print(f"HTTP upgrade check failed ({type(exc).__name__}). Check the master address and listener.", file=sys.stderr)
        sys.exit(1)
