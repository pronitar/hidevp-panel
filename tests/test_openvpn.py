import asyncio
import importlib.util
import io
import json
import re
import time
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app import backup, core, db, openvpn as vpn
from test_regressions import DatabaseTest

spec = importlib.util.spec_from_file_location("work_ovpn_validate", Path(__file__).resolve().parents[1] / "node/ovpn.py")
work = importlib.util.module_from_spec(spec)
spec.loader.exec_module(work)


class GroupTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        self.node = db.ex("""INSERT INTO nodes(host,port,info) VALUES('lab.example',12345,'{"version":"2.0.0"}')""")
        self.uid = core.create_user(name="A", months=1)["id"]
        self.other = core.create_user(name="B", months=1)["id"]
        self.base = dict(node_id=self.node, name="Lab", mode="mesh", port=1194, subnet="10.77.0.0/24", members=[self.uid])

    async def push(self, node_id):
        state = vpn.desired(node_id)
        work.validate(state, [])
        vpn.acknowledge(node_id, state, True, networks=[dict(id=n["id"], sessions_known=True, online=[]) for n in state])

    def issue(self, nid, device="Laptop", uid=None, push=None):
        return asyncio.run(vpn.issue(nid, {"user_id": uid or self.uid, "device": device}, push or self.push))

    def test_isolation_and_wire_contract(self):
        a = vpn.create(self.base)["id"]
        b = vpn.create(dict(self.base, name="Office", mode="office", port=1195, subnet="10.78.0.0/24",
                            routes=["192.168.0.0/16"], dns=["192.168.1.1"], members=[self.other]))["id"]
        vpn.create(dict(self.base, name="Full", mode="full", port=1196, subnet="10.79.0.0/24", members=[]))
        with self.assertRaises(vpn.OpenVPNError):
            self.issue(a, uid=self.other)
        profile = self.issue(a)
        self.issue(b, uid=self.other)
        self.assertIn("remote-cert-tls server", profile)
        self.assertIn("verify-x509-name hvs-", profile)
        state = vpn.desired(self.node)
        self.assertEqual(len({n["ca"] for n in state}), 3)
        self.assertEqual([len(n["devices"]) for n in state], [1, 1, 0])
        self.assertEqual(state[-1]["dns"], ["1.1.1.1"])
        self.assertNotIn("ca_key", json.dumps(state))
        def block(tag):
            return re.search(f"<{tag}>(.*?)</{tag}>", profile, re.S)[1].strip().encode()
        client = x509.load_pem_x509_certificate(block("cert"))
        client.verify_directly_issued_by(x509.load_pem_x509_certificate(block("ca")))
        key = serialization.load_pem_private_key(block("key"), password=None)
        self.assertEqual(key.public_key(), client.public_key())
        self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, client.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        device = state[0]["devices"][0]
        self.assertEqual(client.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, device["cn"])
        self.assertEqual(client.fingerprint(hashes.SHA256()).hex(), device["fingerprint"])
        self.assertEqual(format(client.serial_number, "x"), device["serial"])
        self.assertNotIn("PRIVATE KEY", json.dumps(vpn.overview()))
        self.assertNotIn(block("key").decode(), "\n".join(db.conn().iterdump()))
        with self.assertRaises(vpn.OpenVPNError):
            self.issue(a, device="laptop")
        db.ex("UPDATE users SET device_limit=1")
        with self.assertRaises(vpn.OpenVPNError):
            self.issue(a, device="Another")

    def test_access_lifecycle_and_stale_ack(self):
        nid = vpn.create(self.base)["id"]
        self.issue(nid)
        state = vpn.desired(self.node)
        db.ex("UPDATE users SET enabled=0 WHERE id=?", (self.uid,))
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        vpn.acknowledge(self.node, state, True, networks=[{"id": nid}])
        self.assertFalse(vpn.overview()["networks"][0]["synced"])
        db.ex("UPDATE users SET enabled=1,expires_at=1")
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        core.extend_user(self.uid, 10)
        self.assertTrue(vpn.desired(self.node)[0]["devices"])
        db.ex("UPDATE openvpn_profiles SET expires=1")
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        self.issue(nid)
        vpn.update(nid, {"members": []})
        vpn.update(nid, {"members": [self.uid]})
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        self.issue(nid)
        db.ex("DELETE FROM users WHERE id=?", (self.uid,))
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        self.assertFalse(db.q("SELECT * FROM openvpn_members"))
        self.assertFalse(db.q("PRAGMA foreign_key_check"))

    def test_failure_and_cancellation_revoke_pending(self):
        nid = vpn.create(self.base)["id"]
        async def unconfirmed(node):
            return None
        async def cancelled(node):
            raise asyncio.CancelledError
        with self.assertRaises(vpn.OpenVPNError):
            self.issue(nid, push=unconfirmed)
        with self.assertRaises(asyncio.CancelledError):
            self.issue(nid, push=cancelled)
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        self.assertFalse(db.q("SELECT 1 FROM openvpn_profiles WHERE revoked=0"))
        self.issue(nid)
        db.ex("UPDATE openvpn_networks SET synced_at=?", (time.time() - 181,))
        self.assertFalse(vpn.overview()["networks"][0]["synced"])
        vpn.update(nid, {"enabled": False})
        self.assertFalse(vpn.desired(self.node))
        with self.assertRaises(vpn.OpenVPNError):
            vpn.remove(nid)
        asyncio.run(self.push(self.node))
        db.ex("UPDATE openvpn_networks SET synced_at=1")
        vpn.remove(nid)
        self.assertFalse(vpn.node_busy(self.node))

    def test_conflicts_and_old_node(self):
        db.ex("INSERT INTO vpns(node_id,port) VALUES(?,4433)", (self.node,))
        cases = [dict(port=p) for p in (True, 12345, 80, 4433, 65536)]
        cases += [dict(subnet="10.0.0.1/24"), dict(subnet="8.8.8.0/24"), dict(subnet="10.0.0.0/16"),
                  dict(mode="mesh", routes=["10.0.0.0/8"]), dict(mode="full", dns=["10.0.0.1"]),
                  dict(mode="office", routes=["10.0.0.0/8"]), dict(mode="office", routes=["0.0.0.0/0"]),
                  dict(mode="office", routes=["192.168.0.0/16"], dns=["1.1.1.1"]), dict(members=[True])]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(vpn.OpenVPNError):
                vpn.create(dict(self.base, **case))
        self.assertFalse(vpn.node_busy(self.node))
        db.ex("UPDATE nodes SET info=?", ('{"version":"1.8.0"}',))
        with self.assertRaises(vpn.OpenVPNError):
            vpn.create(self.base)
        db.ex("UPDATE nodes SET info=?, host=?", ('{"version":"2.0.0"}', "example.test\nup bad"))
        with self.assertRaises(vpn.OpenVPNError):
            vpn.create(self.base)

    def test_restore_cannot_resurrect_a_profile(self):
        nid = vpn.create(self.base)["id"]
        self.issue(nid)
        full = backup.make_zip()
        partial = backup.make_zip(["users", "servers", "vpns"])
        signing_key = db.q1("SELECT ca_key FROM openvpn_networks")["ca_key"]
        with zipfile.ZipFile(io.BytesIO(partial)) as archive:
            raw = archive.read("panel.db")
            self.assertNotIn(signing_key.encode(), raw)
            self.assertNotIn(b"PRIVATE KEY", raw)
        for data, mode in ((full, "replace"), (full, "merge"), (partial, "replace"), (partial, "merge")):
            with self.assertRaises(backup.BackupError):
                backup.restore(data, mode)
        vpn.update(nid, {"enabled": False})
        with self.assertRaises(backup.BackupError):
            backup.restore(full, "replace")
        asyncio.run(self.push(self.node))
        backup.restore(full, "replace")
        self.assertFalse(vpn.desired(self.node))
        self.assertEqual(db.q1("SELECT ca_key FROM openvpn_networks")["ca_key"], signing_key)
        vpn.update(nid, {"enabled": True})
        self.assertFalse(vpn.desired(self.node)[0]["devices"])
        self.assertEqual(db.q1("SELECT revoked FROM openvpn_profiles")["revoked"], 1)
        self.assertFalse(db.q("PRAGMA foreign_key_check"))
