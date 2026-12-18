"""Exercise the actual HTTP routes and full master sync against a local node double."""
import asyncio
import json
import time
from unittest.mock import patch

from app import core, db, main, nodes, sync
from test_regressions import DatabaseTest


class OpenVPNFlowTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        db.set_setting("web_path", "lab")
        db.set_setting("admin_allow", "192.0.2.10/32")
        db.ex("INSERT INTO admins(username) VALUES('lab')")
        db.ex("INSERT INTO sessions(token,admin_id,created) VALUES(?,1,?)", (main._sess("lab-session"), time.time()))
        db.ex("""INSERT INTO nodes(name,host,port,cert_pem,status,info)
                 VALUES('Berlin','192.0.2.1',24001,'test','online','{"version":"2.0.0"}')""")
        self.person = core.create_user(name="A", months=1)
        self.other = core.create_user(name="B", months=1)
        self.app = main.build_app()
        self.sent = []
        self.failure = ""
        for ctx in (patch.object(sync.nodes, "call", side_effect=self.call),
                    patch.object(sync, "_panel_ips", return_value={"192.0.2.2"})):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.addCleanup(sync._LOCK_STATUS.pop, 1, None)
        self.addCleanup(sync._NODE_LOCKS.pop, 1, None)

    async def call(self, node, method, path, body=None, timeout=None):
        if path == "/api/info":
            return {"version": "2.0.0"}
        self.assertEqual((node["id"], method, path), (1, "PUT", "/api/state"))
        self.sent.append(body)
        if self.failure == "offline":
            raise nodes.NodeError("offline")
        networks = []
        for net in body.get("openvpn", []):
            self.assertNotIn("ca_key", net)
            networks.append({"id": net["id"], "online": [d["id"] for d in net["devices"]],
                             "sessions_known": True})
        if self.failure == "missing":
            networks = []
        if self.failure == "stale":
            db.ex("UPDATE users SET enabled=0 WHERE id=1")
        return {"api_lock_verified": self.failure != "firewall",
                "openvpn": {"ok": True, "networks": networks}}

    def request(self, method="GET", path="openvpn", data=None, expected=200, auth=True):
        url = "/lab/api/" + path
        headers = [(b"host", b"lab.test"), (b"content-type", b"application/json")]
        if auth:
            headers.append((b"cookie", b"vp_s=lab-session"))
        scope = {"type": "http", "method": method, "path": url, "query_string": b"", "scheme": "https",
                 "headers": headers, "client": ("192.0.2.10", 1234)}
        received = []

        async def send(message):
            received.append(message)

        async def receive():
            return {"type": "http.request", "body": json.dumps(data or {}).encode(), "more_body": False}

        asyncio.run(self.app(scope, receive, send))
        payload = b"".join(m.get("body", b"") for m in received)
        head = dict(received[0]["headers"])
        self.assertEqual(received[0]["status"], expected, payload[:140] if expected == 200 else "")
        if "issue" in path and expected == 200:
            self.assertIn(b"no-store", head[b"cache-control"])
            self.assertIn(b".ovpn", head[b"content-disposition"])
            self.assertIn(b"<key>", payload)
            return
        return json.loads(payload)

    def create(self, mode="mesh"):
        data = {"node_id": 1, "name": "Lab", "mode": mode, "port": 1194, "subnet": "10.80.0.0/24",
                "routes": ["10.9.0.0/16"] if mode == "office" else [], "dns": [], "members": [1], "enabled": True}
        result = self.request("POST", data=data)
        self.assertEqual(result["id"], 1)
        self.request("POST", "openvpn/1/sync")

    def test_outside_admin_allowlist(self):
        db.set_setting("admin_allow", "192.0.2.11/32")
        self.request(expected=403)
        self.request("POST", "openvpn/1/issue", {"user_id": 1, "device": "A"}, 403)
        self.assertEqual(self.sent, [])

    def test_profile_lifecycle(self):
        self.request(auth=False, expected=401)
        self.request("POST", "openvpn/1/issue", auth=False, expected=401)
        self.create()
        self.request("POST", "openvpn/1/issue", {"user_id": 2, "device": "B"}, 400)
        self.request("POST", "openvpn/1/issue", {"user_id": 1, "device": "Phone"})
        info = self.request()
        self.assertNotIn("PRIVATE KEY", json.dumps(info))
        group = info["networks"][0]
        self.assertTrue(group["synced"])
        self.assertTrue(group["profiles"][0]["online"])
        profile = group["profiles"][0]["id"]
        self.request("DELETE", "nodes/1", expected=409)
        self.request("PATCH", "nodes/1", {"key": "other"}, 409)
        self.request("POST", "openvpn/1/revoke", {"profile_id": profile})
        self.assertFalse(self.request()["networks"][0]["synced"])
        self.failure = "offline"
        self.request("POST", "openvpn/1/sync", expected=502)
        self.assertFalse(self.request()["networks"][0]["synced"])
        self.failure = ""
        self.request("POST", "openvpn/1/sync")
        self.assertEqual(self.sent[-1]["openvpn"][0]["devices"], [])
        self.request("PATCH", "openvpn/1", {"enabled": False})
        self.request("POST", "openvpn/1/sync")
        self.assertEqual(self.sent[-1]["openvpn"], [])
        self.request("DELETE", "openvpn/1")
        self.assertEqual(self.request()["networks"], [])

    def test_state_ack_and_port_reservation(self):
        self.create("office")
        with self.assertRaises(main.ApiError):
            asyncio.run(main.port_guard(1, 1194, None, True, "hy2"))
        for bad in ("missing", "firewall", "offline"):
            self.failure = bad
            self.request("POST", "openvpn/1/sync", expected=502)
            self.assertFalse(self.request()["networks"][0]["synced"])
        self.failure = ""
        self.request("POST", "openvpn/1/sync")
        self.request("POST", "openvpn/1/issue", {"user_id": 1, "device": "Laptop"})
        self.failure = "stale"
        self.request("POST", "openvpn/1/sync", expected=502)
        self.assertFalse(self.request()["networks"][0]["synced"])
        self.failure = ""
        self.request("POST", "openvpn/1/sync")
        self.assertEqual(self.sent[-1]["openvpn"][0]["devices"], [])
        self.assertEqual([u["email"] for u in self.sent[-1]["users"]], ["u2"])

    def test_legacy_node_and_malformed_status(self):
        db.ex("""UPDATE nodes SET info='{"version":"1.7.5"}'""")
        node = db.q1("SELECT * FROM nodes")
        self.assertNotIn("openvpn", sync.desired_state(node, []))
        self.assertFalse(self.request()["nodes"][0]["compatible"])
        sent = [{"id": 4, "devices": [{"id": 5}]}]
        for entry in (None, {}, {"id": 4, "sessions_known": True, "online": [6]}):
            self.assertTrue(sync.ovpn_result(sent, {"ok": True, "networks": [entry]}))
