"""Old direct HTTP, opt-in admin-only binding and trusted local listener."""
import asyncio
import json
import os
import time
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from unittest.mock import AsyncMock, patch

from app import cli, core, db, main, run
from app.legacy_http import active_url
from test_regressions import DatabaseTest

SERVER = ("192.0.2.1", 30737)
HOST = b"192.0.2.1:30737"
URL = "http://" + HOST.decode()
LOCAL = ("127.0.0.1", SERVER[1])
PEER = "198.51.100.57"


class LegacyHTTPTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        for key, value in dict(web_path="previous", web_port=SERVER[1], listen_host="0.0.0.0",
                               public_url=URL, admin_allow="public", legacy_http="1").items():
            db.set_setting(key, value)
        admin = db.ex("INSERT INTO admins(username,pass_hash) VALUES(?,?)", ("mobile", "unused"))
        db.ex("INSERT INTO sessions(token,admin_id,created) VALUES(?,?,?)",
              (main._sess("prior-session"), admin, time.time()))
        self.cookie = (b"cookie", b"vp_s=prior-session")
        self.app = main.build_app()

    def call(self, path="/previous/", headers=(), host=HOST, server=SERVER, method="GET",
             peer=PEER, scheme="http", data=None):
        scope = {"type": "http", "method": method, "scheme": scheme, "path": path,
                 "query_string": b"", "headers": [(b"host", host), *headers],
                 "client": (peer, 53312), "server": server, "http_version": "1.1"}
        send = AsyncMock()

        async def receive():
            nonlocal delivered
            if delivered:
                await asyncio.Event().wait()
            delivered = True
            return {"type": "http.request", "body": json.dumps(data).encode()}

        delivered = False
        asyncio.run(self.app(scope, receive, send))
        return send.await_args_list[0].args[0]["status"]

    def test_listener_requires_confirmation(self):
        with patch.object(run.uvicorn, "run") as serve, patch.object(run, "warn_unrecorded_orders"), \
                patch.dict(os.environ, HIDEVP_ADMIN_HTTP=""), redirect_stdout(StringIO()):
            with patch.object(run, "IpServer") as server, patch.object(run.socket, "create_server") as bind:
                run.main()
                bind.assert_called_once_with(("0.0.0.0", SERVER[1]))
                self.assertFalse(server.call_args.args[0].proxy_headers)
                server.return_value.run.assert_called_once()
            self.assertEqual(cli.panel_url(), URL + "/previous/")
            db.set_setting("legacy_http", "0")
            run.main()
            self.assertEqual(serve.call_args.kwargs["host"], "127.0.0.1")
            self.assertTrue(serve.call_args.kwargs["proxy_headers"])
            self.assertEqual(db.get_setting("public_url"), "http://127.0.0.1:30737")
            self.assertEqual(self.call(), 403)

    def test_nat_session_and_acls(self):
        self.assertEqual(self.call(server=("10.10.0.8", SERVER[1])), 200)
        self.assertEqual(self.call(server=LOCAL, peer=LOCAL[0]), 200)
        self.assertEqual(self.call("/previous/api/me"), 401)
        with patch.object(main.scan, "trust") as trust:
            self.assertEqual(self.call("/previous/api/me", [self.cookie]), 200)
            trust.assert_called_once_with(PEER)
        db.set_setting("admin_allow", PEER + "/32")
        self.assertEqual(self.call(), 200)
        self.assertEqual(self.call(peer="198.51.100.58"), 403)
        db.set_setting("admin_allow", "local")
        self.assertEqual(self.call(), 403)
        self.assertEqual(self.call("/"), 200)
        self.user(123)
        user = db.q1("SELECT * FROM users WHERE token='token-123'")
        self.assertEqual(core.sub_url(user), URL + "/sub/token-123")
        self.assertEqual(core.user_page_url(user), URL + "/u/token-123")
        self.assertEqual(self.call("/sub/token-123"), 200)
        self.assertEqual(self.call("/u/token-123"), 200)
        db.set_setting("stub_on", "1")
        db.set_setting("cabinet_path", "previous-cabinet")
        self.assertEqual(core.cabinet_url(), URL + "/previous-cabinet")
        self.assertEqual(self.call("/previous-cabinet"), 200)

    def test_request_boundaries(self):
        for key in (b"host", b"forwarded", b"x-forwarded-for", b"x-forwarded-proto", b"x-real-ip"):
            self.assertEqual(self.call(headers=[(key, HOST)]), 403)
        for host in (b"192.0.2.2:30737", b"192.0.2.1:30738", b"example.org"):
            self.assertEqual(self.call(host=host), 403)
        self.assertEqual(self.call(server=LOCAL), 403)
        self.assertEqual(self.call(server=LOCAL, peer=LOCAL[0], headers=[(b"forwarded", b"for=unknown")]), 403)
        self.assertEqual(self.call(server=("10.0.0.1", 30738)), 403)
        for origin in (b"null", b"https://" + HOST, b"http://192.0.2.1:4000"):
            self.assertEqual(self.call("/previous/api/login", [(b"origin", origin)], method="POST"), 403)
        origin = (b"origin", URL.encode())
        self.assertEqual(self.call("/previous/api/login", [origin, origin], method="POST"), 403)

    def test_http_default_port(self):
        with redirect_stdout(StringIO()):
            cli.main(["set-port", "80"])
        self.app = main.build_app()
        server = (SERVER[0], 80)
        for host in (b"192.0.2.1:80", b"192.0.2.1"):
            self.assertEqual(self.call(host=host, server=server), 200)
            self.assertEqual(self.call("/previous/api/settings", [self.cookie, (b"origin", b"http://192.0.2.1")],
                                       host=host, server=server, method="PUT", data={}), 200)
        self.assertEqual(self.call(host=HOST, server=server), 403)

    def test_settings_transition(self):
        def save(url):
            return self.call("/previous/api/settings", [self.cookie, (b"origin", URL.encode())],
                             method="PUT", data={"public_url": url, "panel_title": "Example"})
        self.assertEqual(save(URL + "/"), 200)
        self.assertEqual(active_url(), URL)
        self.assertEqual(save("http://192.0.2.9:30737"), 400)
        self.assertEqual(save("https://panel.example.org"), 200)
        self.assertEqual(db.get_setting("legacy_http"), "0")
        self.assertEqual(db.get_setting("listen_host"), "127.0.0.1")
        self.assertEqual(self.call(), 403)
        self.assertEqual(self.call(server=LOCAL, peer=LOCAL[0]), 200)

    def test_cli_transition(self):
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            cli.main(["set-url", URL])
            cli.main(["set-port", "30000"])
            self.assertEqual(active_url(), "http://192.0.2.1:30000")
            with self.assertRaises(SystemExit):
                cli.main(["set-url", URL])
            cli.main(["set-url", "https://panel.example.org"])
            self.assertFalse(active_url())
            self.assertEqual(db.get_setting("legacy_http"), "0")

    def test_supplemental_admin_only(self):
        db.set_setting("legacy_http", "0")
        db.set_setting("listen_host", "127.0.0.1")
        db.set_setting("public_url", "http://127.0.0.1:30737")
        self.app = main.build_app(admin_http=SERVER)
        self.assertEqual(self.call(), 200)
        self.assertEqual(self.call("/previous/api/me", [self.cookie]), 200)
        self.assertEqual(self.call("/assets/flags/de.svg"), 200)
        self.assertEqual(self.call("/"), 403)
        self.assertEqual(self.call("/sub/token-123"), 403)
        self.assertEqual(self.call(server=("10.10.0.8", SERVER[1])), 403)
        self.assertEqual(self.call(headers=[(b"x-forwarded-for", b"127.0.0.1")]), 403)
        with patch.object(cli, "supplemental_address", return_value=SERVER), redirect_stdout(StringIO()) as info:
            cli.main(["info"])
            self.assertIn(URL + "/previous/", info.getvalue())
            self.assertIn("http://127.0.0.1:30737/previous/", info.getvalue())
        db.set_setting("public_url", "https://panel.example.org")
        self.assertEqual(self.call(), 403)
