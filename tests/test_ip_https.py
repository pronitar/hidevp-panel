"""IP certificate policy and transitions without contacting a CA."""
import asyncio
import datetime
import ipaddress
import json
import ssl
import sqlite3
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.requests import Request

from app import backup, core, db, ip_cert, ip_https, main
from test_regressions import DatabaseTest

IP = "11.12.13.14"
PORT = 30737
URL = f"http://{IP}:{PORT}"


def pair(ip=IP, hours=160):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=hours))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class PolicyTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        for key, value in dict(web_path="previous", web_port=PORT, listen_host="0.0.0.0",
                               public_url=URL, admin_allow="public", legacy_http="1").items():
            db.set_setting(key, value)
        self.app = main.build_app(ip_listener=True)
        self.m = ip_https.Manager(self.app.state)
        manager = patch.object(ip_https, "_manager", self.m)
        manager.start()
        self.addCleanup(manager.stop)
        self.token = "sample-session"
        self.admin = db.ex("INSERT INTO admins(username,pass_hash) VALUES(?,?)", ("test", core.hash_password("example")))
        self.authorize()

    def authorize(self):
        db.ex("INSERT OR REPLACE INTO sessions(token,admin_id,created) VALUES(?,?,?)",
              (main._sess(self.token), self.admin, time.time()))

    async def api(self, data=None, local=False, tls=False, auth=True, endpoint=main.ip_access, method=None):
        name = "__Secure-vp_s" if tls else "vp_s"
        headers = [(b"content-type", b"application/json")]
        if auth:
            headers.append((b"cookie", f"{name}={self.token}".encode()))
        scope = {"type": "http", "method": method or ("GET" if data is None else "POST"),
                 "headers": headers, "app": self.app, "ip_tls": tls,
                 "server": ("127.0.0.1" if local else IP, PORT), "client": ("192.0.2.9", 1234)}
        req = Request(scope, AsyncMock(return_value={"type": "http.request", "body": json.dumps(data).encode()}))
        return await main.api(endpoint)(req)

    def test_explicit_consent_and_no_publish_on_restore(self):
        with patch.object(ip_cert, "issue") as issue:
            for data, local, auth, code in [
                    ({"mode": "https"}, False, True, 400),
                    ({"mode": "https", "agree": "false"}, False, True, 400),
                    ({"mode": "https", "agree": True}, True, True, 403),
                    ({"mode": "https", "agree": True}, False, False, 401)]:
                self.assertEqual(asyncio.run(self.api(data, local, auth=auth)).status_code, code)
            issue.assert_not_called()
        self.assertFalse(ip_https.enabled())
        self.assertIsNone(ip_https.get_context())
        self.assertTrue(self.m.status()["supported"])
        for host in ("127.0.0.1", "192.168.3.4", "100.64.1.1", "224.1.1.1", "192.0.2.1"):
            self.assertFalse(ip_https._public(host))
        db.set_setting("ip_https", IP)
        z = backup.make_zip()
        db.set_setting("ip_https", "")
        backup.restore(z, "replace")
        self.assertFalse(db.get_setting("ip_https"))

    def test_issuance_requires_trusted_leaf_matching_ip_key_and_lifetime(self):
        async def test():
            for value in (pair("192.0.2.8"), pair(hours=1), (pair()[0], pair()[1]), pair()):
                with patch.object(ip_cert, "issue", return_value=value), \
                        patch.object(ip_https, "_handshake", side_effect=ssl.SSLError("test")):
                    await self.m._issue()
                self.assertEqual(self.m.error, "verify_failed")
                self.assertFalse(self.m.active)
                self.assertFalse(self.m.path.exists())
                self.assertFalse(list(self.m.root.iterdir()))
                self.assertIsNone(ip_https.get_context(probe=True))
                self.assertEqual(core.public_url(), URL)
                self.assertEqual(db.q1("SELECT count(*) n FROM sessions")["n"], 1)
        asyncio.run(test())

    def test_enable_renew_restore_and_explicit_disable(self):
        async def probe(ip, port, der):
            self.assertEqual((ip, port), (IP, PORT))
            self.assertIsNotNone(ip_https.get_context(probe=True))
            self.assertIsNot(ip_https.get_context(), ip_https.get_context(probe=True))

        async def test():
            with patch.object(ip_cert, "issue", return_value=pair()) as issue, \
                    patch.object(ip_https, "_handshake", side_effect=probe):
                resp = await self.api({"mode": "https", "agree": True, "ip": "192.0.2.1", "port": 1})
                self.assertTrue(json.loads(resp.body)["busy"])
                self.assertFalse(self.m.begin())
                await self.m.task
                issue.assert_called_once_with(IP, PORT)
            self.assertTrue(ip_https.enabled())
            self.assertIsNotNone(ip_https.get_context())
            self.assertEqual(db.q1("SELECT count(*) n FROM sessions")["n"], 0)
            self.assertEqual(core.public_url(), URL.replace("http:", "https:"))
            self.assertEqual(db.get_setting("public_url"), URL)
            self.assertEqual(ip_https.Manager(self.app.state).expires, self.m.expires)
            self.authorize()
            resp = await self.api({"public_url": core.public_url()}, tls=True, endpoint=main.settings, method="PUT")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(db.get_setting("public_url"), URL)
            resp = await self.api({"public_url": "https://example.com"}, tls=True, endpoint=main.settings, method="PUT")
            self.assertEqual(resp.status_code, 409)
            old = self.m.path.read_bytes()
            with patch.object(ip_cert, "issue", side_effect=ip_cert.IPError("port_80_busy")):
                await self.m._issue()
            self.assertEqual(self.m.error, "port_80_busy")
            self.assertTrue(ip_https.enabled())
            self.assertEqual(old, self.m.path.read_bytes())
            with patch.object(ip_https, "_handshake", side_effect=probe):
                await self.m.install(*pair(hours=170))
            self.assertNotEqual(old, self.m.path.read_bytes())
            self.assertEqual(db.q1("SELECT count(*) n FROM sessions")["n"], 1)
            args = {"mode": "http", "confirm": True}
            self.assertEqual((await self.api(args, tls=True)).status_code, 403)
            args["password"] = "example"
            self.assertEqual((await self.api(args, tls=True)).status_code, 200)
            self.assertFalse(ip_https.enabled())
            self.assertIsNone(ip_https.get_context())
            self.assertEqual(core.public_url(), URL)
            self.assertEqual(db.q1("SELECT count(*) n FROM sessions")["n"], 0)
        asyncio.run(test())

    def test_cold_start_renewal_survives_temporary_db_error(self):
        self.m.active = True
        self.m.expires = time.time() - 3

        async def run():
            with patch.object(self.m, "begin", side_effect=[sqlite3.OperationalError(), True]) as begin, \
                    patch.object(asyncio, "sleep", side_effect=[None, None, asyncio.CancelledError()]) as sleep:
                with self.assertRaises(asyncio.CancelledError):
                    await self.m.renew()
                self.assertEqual(begin.call_count, 2)
                self.assertEqual(sleep.call_args_list[0].args, (1,))
        asyncio.run(run())

    def test_no_silent_fallback_if_key_is_lost(self):
        db.set_setting("ip_https", IP)
        active = ip_https.Manager(self.app.state)
        self.assertTrue(active.active)
        self.assertIsNone(active.context)
        self.assertEqual(active.status()["error"], "verify_failed")
        other = ip_https.Manager(SimpleNamespace(admin_http=("192.0.2.5", PORT), legacy_url=""))
        self.assertFalse(other.active)
