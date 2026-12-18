"""Exercise a real multiplexed socket locally plus the direct-IP ASGI boundary."""
import asyncio
import datetime
import ipaddress
import json
import socket
import ssl
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import db, main, ip_listener, ip_https, ip_cert
from test_regressions import DatabaseTest

HOST = "192.0.2.1"
PORT = 30737
PEER = "198.51.100.55"


def local_contexts():
    """Generate an ephemeral, locally trusted test certificate. No external CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), False)
            .sign(key, hashes.SHA256()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "local.pem"
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) +
                         key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        server.load_cert_chain(path)
        client.load_verify_locations(cadata=cert.public_bytes(serialization.Encoding.PEM).decode())
    return server, client


class SocketTest(unittest.TestCase):
    def test_one_port_and_live_context(self):
        loop = asyncio.SelectorEventLoop()
        try:
            loop.run_until_complete(asyncio.wait_for(self.exercise(), 15))
        finally:
            loop.close()

    async def exercise(self):
        seen = []

        async def app(scope, receive, send):
            seen.append((scope["scheme"], scope["client"], scope["server"], scope["path"]))
            if scope["method"] == "POST":
                while (await receive()).get("more_body"):
                    pass
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        config = uvicorn.Config(app, lifespan="off", loop="asyncio", http=ip_listener.HeaderProtocol, ws="none",
                                proxy_headers=False, access_log=False, log_config=None)
        config.load()
        server = ip_listener.IpServer(config)
        server.lifespan = config.lifespan_class(config)
        context, client = local_contexts()
        with socket.create_server(("127.0.0.1", 0)) as listener, patch.object(ip_https, "get_context") as get:
            addr = listener.getsockname()
            await server.startup([listener])

            async def request(tls):
                opts = {"ssl": client, "server_hostname": HOST} if tls else {}
                reader, writer = await asyncio.open_connection(*addr, **opts)
                try:
                    peer = writer.get_extra_info("sockname")
                    writer.write(b"GET /original HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                                 b"X-Forwarded-For: 192.0.2.2\r\n\r\n")
                    await writer.drain()
                    self.assertIn(b"200 OK", await reader.read())
                    self.assertEqual(seen[-1], ("https" if tls else "http", peer, addr, "/original"))
                finally:
                    writer.close()
                    await writer.wait_closed()

            try:
                get.return_value = None
                await request(False)
                get.return_value = context
                await request(True)
                get.assert_called_once_with(probe=True)
                await request(False)
                get.return_value = None
                with self.assertRaises((OSError, ssl.SSLError)):
                    await request(True)
                await request(False)
                with patch.object(ip_listener, "PEEK_TIMEOUT", 0.1):
                    reader, writer = await asyncio.open_connection(*addr)
                    try:
                        self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
                    finally:
                        writer.close()
                        await writer.wait_closed()
                with patch.object(ip_listener, "HEADER_TIMEOUT", 0.15):
                    reader, writer = await asyncio.open_connection(*addr)
                    try:
                        writer.write(b"GET / HTTP/1.1\r\nHo")
                        await writer.drain()
                        self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
                    finally:
                        writer.close()
                        await writer.wait_closed()
                    reader, writer = await asyncio.open_connection(*addr)
                    try:
                        writer.write(b"POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 2\r\n\r\na")
                        await writer.drain()
                        await asyncio.sleep(0.3)
                        writer.write(b"b")
                        await writer.drain()
                        self.assertIn(b"200 OK", await reader.readuntil(b"\r\n\r\n"))
                        writer.write(b"GET / HTTP/1.1\r\n")
                        await writer.drain()
                        await asyncio.wait_for(reader.read(), 2)
                    finally:
                        writer.close()
                        await writer.wait_closed()
                with patch.object(ip_listener, "MAX_CONNECTIONS", 0):
                    await request(False)  # Local recovery reserve.
                    with patch.object(ip_listener, "LOCAL_RESERVE", 0):
                        reader, writer = await asyncio.open_connection(*addr)
                        try:
                            self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
                        finally:
                            writer.close()
                            await writer.wait_closed()
            finally:
                await server.shutdown([listener])


class IpBoundaryTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        self.mobile()
        enabled = patch.object(ip_https, "enabled", return_value=True)
        self.enabled = enabled.start()
        self.addCleanup(enabled.stop)

    def mobile(self, port=PORT):
        self.port = port
        for key, value in dict(web_path="previous", web_port=port, listen_host="127.0.0.1",
                               public_url=f"http://127.0.0.1:{port}", admin_allow="public").items():
            db.set_setting(key, value)
        self.app = main.build_app(admin_http=(HOST, port), ip_listener=True)

    def call(self, path="/previous/", *, host=None, headers=(), server=None, peer=PEER,
             method="GET", tls=False, data=None, raw=None, query=b""):
        host = host or f"{HOST}:{self.port}"
        scope = {"type": "http", "method": method, "scheme": "https" if tls else "http", "path": path,
                 "raw_path": raw or path.encode(), "query_string": query, "http_version": "1.1",
                 "headers": [(b"host", host.encode()), *headers], "client": (peer, 53312),
                 "server": server or (HOST, self.port)}
        send = AsyncMock()
        receive = AsyncMock(return_value={"type": "http.request", "body": json.dumps(data).encode()})
        asyncio.run(self.app(scope, receive, send))
        first = send.await_args_list[0].args[0]
        self.headers = first["headers"]
        self.body = send.await_args_list[1].args[0].get("body", b"")
        return first["status"]

    def test_redirect_and_acl(self):
        self.assertEqual(self.call(raw=b"/prev%69ous/", query=b"next=%2F&x=1"), 307)
        self.assertEqual(dict(self.headers)[b"location"], b"https://192.0.2.1:30737/prev%69ous/?next=%2F&x=1")
        self.assertIn(b"no-store", dict(self.headers)[b"cache-control"])
        self.assertEqual(self.call("/previous/api/ip-https", method="HEAD"), 307)
        self.assertEqual(self.call("/previous/api/login", method="POST"), 403)
        self.assertEqual(self.call(host="bad.example"), 403)
        self.assertEqual(self.call(tls=True, headers=[(b"x-forwarded-proto", b"https")]), 403)
        self.assertEqual(self.call(tls=True), 200)
        self.assertNotIn(b"strict-transport-security", dict(self.headers))
        self.assertEqual(self.call("/sub/token", tls=True), 403)
        db.set_setting("admin_allow", "local")
        self.assertEqual(self.call(tls=True), 403)
        self.assertEqual(self.call(), 403)
        self.assertEqual(self.call(peer="127.0.0.1", server=("127.0.0.1", PORT)), 200)
        db.set_setting("admin_allow", "public")
        self.enabled.return_value = False
        self.assertEqual(self.call(), 200)
        self.assertEqual(self.call(tls=True), 403)

    def test_acme_before_acl(self):
        self.mobile(80)
        db.set_setting("admin_allow", "local")
        path = "/.well-known/acme-challenge/some_TOKEN-1"
        with patch.object(ip_cert, "challenge", return_value=b"response") as challenge:
            self.assertEqual(self.call(path, host=HOST), 200)
            self.assertEqual(self.body, b"response")
            self.assertEqual(self.call(path, host=HOST + ":80"), 200)
            self.assertEqual(self.call(path, host=HOST + ":9000"), 403)
            self.assertEqual(self.call(path, headers=[(b"forwarded", b"for=unknown")]), 403)
            self.assertEqual(self.call(path, method="POST"), 403)
            self.assertEqual(challenge.call_count, 2)
            challenge.return_value = None
            self.assertEqual(self.call(path), 404)

    def test_session_and_password_change(self):
        self.mobile(443)
        uid = db.ex("INSERT INTO admins(username,pass_hash) VALUES(?,?)", ("local", main.core.hash_password("old-value")))
        db.ex("INSERT INTO sessions(token,admin_id,created) VALUES(?,?,?)", (main._sess("other"), uid, time.time()))
        old = (b"cookie", b"vp_s=other; hv_u=stale")
        self.assertEqual(self.call("/previous/api/me", headers=[old], tls=True, host=HOST), 401)
        self.assertEqual(sum(k == b"set-cookie" for k, _ in self.headers), 2)
        origin = (b"origin", b"https://192.0.2.1")
        self.assertEqual(self.call("/previous/api/login", headers=[(b"origin", b"http://192.0.2.1")],
                                   method="POST", host=HOST, tls=True), 403)
        self.assertEqual(self.call("/previous/api/login", headers=[origin], host=HOST, tls=True,
                                   method="POST", data={"username": "local", "password": "old-value"}), 200)
        cookie = dict(self.headers)[b"set-cookie"]
        self.assertTrue(cookie.startswith(b"__Secure-vp_s="))
        self.assertIn(b"; Secure", cookie)
        headers = [origin, (b"cookie", cookie.split(b";")[0])]
        self.assertEqual(self.call("/previous/api/admin", headers=headers, tls=True, method="POST",
                                   data={"current": "old-value", "password": "new-value"}), 200)
        self.assertEqual(db.q1("SELECT COUNT(*) AS n FROM sessions")["n"], 1)
        self.assertEqual(self.call("/previous/api/me", tls=True, headers=headers), 200)
        self.assertEqual(self.call("/previous/api/logout", tls=True, headers=headers, method="POST"), 200)
        self.assertIn(b"Secure", dict(self.headers)[b"set-cookie"])
        self.assertEqual(self.call("/previous/api/me", tls=True, headers=headers), 401)

    def test_legacy_nat_and_cabinet(self):
        db.set_setting("legacy_http", "1")
        db.set_setting("listen_host", "0.0.0.0")
        db.set_setting("public_url", f"http://{HOST}:{PORT}")
        self.app = main.build_app(ip_listener=True)
        nat = ("10.0.0.2", PORT)
        self.assertEqual(self.call("/sub/opaque", server=nat), 307)
        self.assertEqual(self.call("/", server=nat, tls=True), 200)
        self.assertEqual(self.call("/previous/", server=nat, tls=True), 200)
        self.assertEqual(self.call("/previous/", peer="127.0.0.1", server=("127.0.0.1", PORT)), 200)
