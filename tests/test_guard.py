import asyncio
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace

from app import backup, cli, db, main, run, sync
from test_regressions import DatabaseTest

spec = importlib.util.spec_from_file_location("work_agent", Path(__file__).resolve().parents[1] / "node/agent.py")
agent = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(Path(spec.origin).parent), *sys.path]):
    spec.loader.exec_module(agent)


class GuardTest(DatabaseTest):
    def test_listener_migration(self):
        db.set_setting("web_port", "9999")
        db.set_setting("listen_host", "0.0.0.0")
        db.set_setting("public_url", "http://192.0.2.1:9999")
        self.assertEqual(run.local_listener(), 9999)
        self.assertEqual(db.get_setting("public_url"), "http://127.0.0.1:9999")
        self.assertEqual(db.get_setting("listen_host"), "127.0.0.1")
        cli.main(["set-port", "8765"])
        self.assertEqual(db.get_setting("public_url"), "http://127.0.0.1:8765")
        db.set_setting("public_url", "https://panel.example:8443")
        run.local_listener()
        self.assertEqual(db.get_setting("public_url"), "https://panel.example:8443")

    def test_admin_only(self):
        db.set_setting("web_path", "control")
        app = main.build_app()

        def get(peer, path="/control/", scheme="https"):
            scope = {"type": "http", "method": "GET", "scheme": scheme, "path": path,
                     "query_string": b"", "headers": [(b"host", b"panel.example")], "client": (peer, 8000)}
            send = AsyncMock()
            asyncio.run(app(scope, AsyncMock(), send))
            return send.await_args_list[0].args[0]["status"]

        self.assertEqual(get("192.0.2.5"), 403)
        cli.main(["admin-allow", "public"])
        self.assertEqual(get("192.0.2.5"), 200)
        self.assertEqual(get("192.0.2.5", scheme="http"), 403)
        cli.main(["admin-allow", "192.0.2.0/24", "2001:db8::1"])
        self.assertEqual(get("192.0.2.5"), 200)
        self.assertEqual(get("2001:db8::1"), 200)
        self.assertEqual(get("198.51.100.1"), 403)
        self.assertEqual(get("198.51.100.1", "/control/api/me"), 403)
        self.assertEqual(get("198.51.100.1", "/"), 200)
        cli.main(["admin-allow", "local"])
        self.assertEqual(get("192.0.2.5"), 403)
        self.assertEqual(get("127.0.0.1", scheme="http"), 200)

    def test_restore_keeps_admin_access(self):
        db.set_setting("admin_allow", "192.0.2.5/32")
        archive = backup.make_zip()
        for rule in ("local", "public", "198.51.100.1/32", "", None):
            if rule is None:
                db.ex("DELETE FROM settings WHERE key='admin_allow'")
            else:
                db.set_setting("admin_allow", rule)
            backup.restore(archive, "replace")
            self.assertEqual(db.get_setting("admin_allow"), rule or "local")

    def test_confirmation(self):
        node = {"id": 8, "status": "online"}
        self.addCleanup(sync._LOCK_STATUS.pop, 8, None)
        with patch.object(sync, "desired_state", return_value={"api_lock": True}), \
                patch.object(sync, "mark") as mark, patch.object(sync.nodes, "call") as call:
            for response in ({}, {"api_lock_error": True}, {"api_lock_verified": False}):
                call.return_value = response
                self.assertTrue(asyncio.run(sync.push_state(node, [])))
                self.assertEqual(mark.call_args.args[1], "error")
                self.assertEqual(sync.lock_status(node), "unknown")
            call.return_value = {"api_lock_verified": True}
            self.assertIsNone(asyncio.run(sync.push_state(node, [])))
            self.assertEqual(sync.lock_status(node), "verified")


class WorkRulesTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.rules = {False: [], True: []}
        for context in (patch.object(agent.ovpn, "ROOT", Path(temp.name) / "ovpn"),
                        patch.object(agent, "LOCK_FILE", Path(temp.name) / "lock.json"),
                        patch.object(agent, "node_conf", return_value={"port": 12345}),
                        patch.object(agent, "_rules", side_effect=lambda v6: self.rules[v6]),
                        patch.object(agent.subprocess, "run", side_effect=self.restore)):
            context.start()
            self.addCleanup(context.stop)

    def restore(self, cmd, **kwargs):
        self.assertIn("--noflush", cmd)
        batch = kwargs["input"].splitlines()
        self.assertEqual(batch[-1], "COMMIT")
        rules = self.rules["6" in cmd[0]]
        for op in batch:
            if op.startswith(":HIDEVP-API"):
                rules[:] = [x for x in rules if not x.startswith("-A HIDEVP-API ")]
            if op.startswith("-I INPUT 1 "):
                rules.insert(0, op.replace("-I INPUT 1 ", "-A INPUT "))
            if op.startswith("-D INPUT "):
                rules.remove(op.replace("-D INPUT ", "-A INPUT "))
            if op.startswith("-A "):
                rules.append(op)
        return subprocess.CompletedProcess(cmd, 0)

    def test_state_endpoint(self):
        agent.update_api_lock(True, ["192.0.2.1"])
        request = SimpleNamespace(client=SimpleNamespace(host="192.0.2.9"),
                                  json=AsyncMock(side_effect=lambda: {"api_lock": True}))
        with patch.object(agent, "authorized", return_value=True), patch.object(agent, "apply_state", return_value={}), \
                patch.object(agent, "ensure_mtproto"):
            self.assertEqual(asyncio.run(agent.put_state(request)).status_code, 404)
            request.client.host = "192.0.2.1"
            with patch.object(agent, "_rules", side_effect=RuntimeError("test failure")):
                self.assertTrue(json.loads(asyncio.run(agent.put_state(request)).body)["api_lock_error"])
            self.assertTrue(json.loads(asyncio.run(agent.put_state(request)).body)["api_lock_verified"])

    def test_dns_changes(self):
        agent.update_api_lock(True, ["192.0.2.1", "192.0.2.2"], "panel.example")
        with patch.object(agent, "resolve_host", return_value=["192.0.2.2"]):
            agent.follow_master()
        self.assertEqual(agent.lock_conf()["allow"], ["192.0.2.2"])

    def test_single_address_masks_are_equivalent_but_networks_are_not(self):
        ips = ["192.0.2.1", "2001:db8::1"]
        agent.update_api_lock(True, ips)
        for ipv6, rules in self.rules.items():
            rules[:] = [r.replace("/128 ", " ").replace("/32 ", " ") for r in rules]
        with patch.object(agent.subprocess, "run", side_effect=AssertionError):
            agent.update_api_lock(True, ips)
        rules = self.rules[False]
        rules[:] = [r.replace("192.0.2.1 ", "192.0.2.0/24 ") for r in rules]
        agent.update_api_lock(True, ips)
        self.assertIn("-A HIDEVP-API -s 192.0.2.1/32 -j ACCEPT", rules)
        self.assertNotIn("192.0.2.0/24", str(rules))

    def test_change_and_repair(self):
        agent.update_api_lock(True, ["192.0.2.1", "2001:db8::1"])
        agent.update_api_lock(True, ["192.0.2.2"])
        self.assertNotIn("192.0.2.1", str(self.rules))
        self.assertNotIn("2001:db8", str(self.rules))
        self.rules[False].clear()
        agent.update_api_lock(True, ["192.0.2.2"])
        self.assertIn("-A HIDEVP-API -s 192.0.2.2/32 -j ACCEPT", self.rules[False])
        self.assertIn("-A HIDEVP-API -j DROP", self.rules[True])
        agent.update_api_lock(False, [])
        self.assertNotIn("-A INPUT", str(self.rules))

    def test_no_false_success(self):
        agent.update_api_lock(True, ["192.0.2.1"])
        self.rules[True].clear()
        for code in (1, 0):
            with patch.object(agent.subprocess, "run", return_value=subprocess.CompletedProcess([], code)):
                with self.assertRaises(RuntimeError):
                    agent.update_api_lock(True, ["192.0.2.1"])
                self.assertFalse(agent.lock_conf()["applied"])
