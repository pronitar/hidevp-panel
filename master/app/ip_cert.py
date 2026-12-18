"""Opt-in IP certificates. Run issue() off the event loop after consent."""
from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509

from . import db


_LOCK = threading.Lock()
# Even --config-dir does not suppress /etc/letsencrypt/cli.ini (including
# unrelated hooks). Override Certbot 5.x defaults only in the isolated child.
_CLIENT = """
from certbot._internal import constants
constants.CLI_DEFAULTS["config_files"] = []
from certbot.main import main
raise SystemExit(main())
"""


class IPError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def challenge(token: str) -> bytes | None:
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", token):
        return None
    path = db.DATA / "ip-certbot" / "webroot" / ".well-known" / "acme-challenge" / token
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as f:
            value = f.read(256)
    except OSError:
        return None
    if re.fullmatch(token.encode() + rb"\.[A-Za-z0-9_-]{43}", value):
        return value
    return None


def _run(args, timeout, failure):
    try:
        subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise IPError("timeout") from None
    except (OSError, subprocess.CalledProcessError):
        raise IPError(failure) from None


def _client(root):
    env = root / "venv"
    python = env / "bin" / "python"
    if not python.is_file() or not (env / "bin" / "certbot").is_file():
        _run([sys.executable, "-I", "-m", "venv", str(env)], 90, "install_failed")
        _run([str(python), "-I", "-m", "pip", "--isolated", "install", "--no-cache-dir",
              "--disable-pip-version-check", "--only-binary=:all:", "--index-url",
              "https://pypi.org/simple", "certbot>=5.4,<6"], 240, "install_failed")
    return [str(python), "-I", "-c", _CLIENT]


def _fresh_pair(live: Path, address):
    try:
        chain = (live / "fullchain.pem").read_bytes()
        key = (live / "privkey.pem").read_bytes()
        cert = x509.load_pem_x509_certificate(chain)
        ips = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if (key and address in ips.get_values_for_type(x509.IPAddress)
                and cert.not_valid_after_utc > datetime.now(timezone.utc) + timedelta(hours=72)):
            return chain, key
    except (FileNotFoundError, ValueError, x509.ExtensionNotFound):
        pass
    return None


def _issue(address, port):
    root = db.DATA / "ip-certbot"
    name = f"ip-{address}"
    live = root / "config" / "live" / name
    for folder in (root, root / "config", root / "work", root / "logs", root / "webroot"):
        folder.mkdir(mode=0o700, exist_ok=True)
        folder.chmod(0o700)
    pair = _fresh_pair(live, address)
    if pair:
        return pair

    if port == 80:
        auth = ["--webroot", "--webroot-path", str(root / "webroot")]
    else:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("0.0.0.0", 80))
                probe.listen(1)
        except OSError:
            raise IPError("port_80_busy") from None
        auth = ["--standalone", "--http-01-address", "0.0.0.0"]

    _run(_client(root) + [
        "certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
        "--server", "https://acme-v02.api.letsencrypt.org/directory",
        "--config-dir", str(root / "config"), "--work-dir", str(root / "work"),
        "--logs-dir", str(root / "logs"), "--no-directory-hooks",
        "--cert-name", name, "--ip-address", str(address), "--preferred-profile", "shortlived",
        "--preferred-challenges", "http-01", "--force-renewal", *auth,
    ], 240, "issue_failed")
    pair = _fresh_pair(live, address)
    if not pair:
        raise IPError("issue_failed")
    return pair


def issue(ip: str, port: int) -> tuple[bytes, bytes]:
    """Obtain or renew for a public IPv4. The caller validates and activates the pair."""
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        raise IPError("invalid_ip") from None
    if (not isinstance(ip, str) or not address.is_global or address.is_multicast
            or address.is_reserved or address in ipaddress.IPv4Network("192.0.0.0/24")):
        raise IPError("invalid_ip")
    if type(port) is not int or not 1 <= port <= 65535:
        raise IPError("invalid_port")
    if sys.version_info < (3, 10):
        raise IPError("python_version")
    try:
        with _LOCK:
            return _issue(address, port)
    except OSError:
        raise IPError("storage_error") from None
