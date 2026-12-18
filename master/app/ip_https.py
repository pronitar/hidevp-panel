"""Opt-in TLS for an existing direct IPv4 listener. No new public bindings."""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import os
import sqlite3
import ssl
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from . import db, ip_cert

log = logging.getLogger("panel")
RENEW_BEFORE = 72 * 3600
CHECK_INTERVAL = 3600


def _endpoint(state):
    if state.admin_http:
        return state.admin_http
    if state.legacy_url:
        url = urlsplit(state.legacy_url)
        return url.hostname, url.port
    return "", 0


def _public(ip):
    try:
        addr = ipaddress.IPv4Address(ip)
        return (addr.is_global and not addr.is_multicast and not addr.is_reserved
                and addr not in ipaddress.IPv4Network("192.0.0.0/24"))
    except ValueError:
        return False


def effective_url(url):
    # Keep the original bind settings for the installer, rollback and old bookmarks.
    if url.startswith("http://") and db.get_setting("ip_https") == urlsplit(url).hostname:
        return "https://" + url[7:]
    return url


def _load(path: Path, ip: str):
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if ipaddress.IPv4Address(ip) not in san.get_values_for_type(x509.IPAddress):
        raise ValueError("IP mismatch")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(path), password=b"")
    return ctx, int(cert.not_valid_after_utc.timestamp()), cert.public_bytes(Encoding.DER)


async def _handshake(ip, port, expected):
    # Only loopback sees the proposed context. OpenSSL checks the trust chain,
    # server purpose, validity and IP SAN before the public context is changed.
    _, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ssl.create_default_context(),
                                               server_hostname=ip, ssl_handshake_timeout=6)
    try:
        tls = writer.get_extra_info("ssl_object")
        if not tls or tls.getpeercert(binary_form=True) != expected:
            raise ValueError("Certificate mismatch")
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


def _set_mode(ip):
    with db.transaction():
        db.set_setting("ip_https", ip)
        # Sessions created on the old transport must not survive a protocol switch.
        db.ex("DELETE FROM sessions")


class Manager:
    def __init__(self, state):
        self.ip, self.port = _endpoint(state)
        self.root = db.DATA / "ip-https"
        self.path = self.root / "current.pem"
        self.active = bool(self.ip and db.get_setting("ip_https") == self.ip)
        self.context = self.candidate = None
        self.expires = self.retry_at = 0
        self.error = ""
        self.task = self.timer = None
        if self.active:
            try:
                self.context, self.expires, _ = _load(self.path, self.ip)
            except (OSError, ValueError, x509.ExtensionNotFound):
                # An expired or missing file is never permission to serve plaintext.
                self.error = "verify_failed"

    @property
    def busy(self):
        return self.task is not None and not self.task.done()

    def status(self, local=False):
        reason = "local" if local else "" if _public(self.ip) else "private_ip"
        return dict(supported=not reason, reason=reason, ip=self.ip, port=self.port,
                    mode="https" if self.active else "http", busy=self.busy,
                    renewing=self.active and self.busy, expires_at=self.expires,
                    error=self.error or ("expired" if self.active and self.expires <= time.time() else ""))

    async def install(self, chain, key):
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.root.chmod(0o700)
        fd, name = tempfile.mkstemp(dir=self.root)
        staged = Path(name)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(chain.rstrip() + b"\n" + key)
                stream.flush()
                os.fsync(stream.fileno())
            context, expires, der = _load(staged, self.ip)
            if expires <= time.time() + RENEW_BEFORE or (self.active and expires <= self.expires):
                raise ValueError("Insufficient certificate lifetime")
            self.candidate = context
            await asyncio.wait_for(_handshake(self.ip, self.port, der), timeout=12)
            if not self.current() or self.active != (db.get_setting("ip_https") == self.ip):
                raise ValueError("Address or mode changed")
            os.replace(staged, self.path)
            if not self.active:
                _set_mode(self.ip)
            self.active, self.context, self.expires = True, context, expires
            self.error = ""
        finally:
            self.candidate = None
            staged.unlink(missing_ok=True)

    def current(self):
        from .legacy_http import active_url
        url = active_url()
        return (db.get_setting("web_port") == str(self.port) and
                (url == f"http://{self.ip}:{self.port}" or
                 (not url and db.get_setting("public_url") == f"http://127.0.0.1:{self.port}")))

    async def _issue(self):
        try:
            chain, key = await asyncio.to_thread(ip_cert.issue, self.ip, self.port)
            await self.install(chain, key)
        except ip_cert.IPError as exc:
            self.error = exc.code
        except Exception:
            self.error = "verify_failed"
        if self.error:
            self.retry_at = time.monotonic() + (CHECK_INTERVAL if self.active else 60)
            log.warning("IP certificate operation failed (%s). Previous mode retained.", self.error)

    def begin(self):
        if self.busy or time.monotonic() < self.retry_at or not self.current() or not _public(self.ip):
            return False
        self.error = ""
        self.task = asyncio.create_task(self._issue())
        return True

    def disable(self):
        if self.busy:
            return False
        _set_mode("")
        self.active = False
        self.context = None
        self.error = ""
        self.expires = self.retry_at = 0
        return True

    async def renew(self):
        # Wait until the ASGI worker has started accepting local TLS probes.
        await asyncio.sleep(1 if self.active and self.expires <= time.time() else 10)
        while True:
            try:
                if self.active and self.expires <= time.time() + RENEW_BEFORE:
                    self.begin()
            except sqlite3.Error:
                self.error = "storage_error"
                log.warning("Database unavailable during IP certificate check. Will retry.")
            await asyncio.sleep(CHECK_INTERVAL)


_manager = None


def start(state):
    global _manager
    _manager = Manager(state)
    _manager.timer = asyncio.create_task(_manager.renew())


async def stop():
    global _manager
    if _manager:
        jobs = [job for job in (_manager.timer, _manager.task) if job]
        for job in jobs:
            job.cancel()
        await asyncio.gather(*jobs, return_exceptions=True)
        _manager = None


def get_context(probe=False):
    if _manager:
        if probe and _manager.candidate:
            return _manager.candidate
        return _manager.context


def enabled():
    return bool(_manager and _manager.active)


def manager():
    return _manager
