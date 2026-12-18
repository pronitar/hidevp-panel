"""Check the real profile, agent policy and certificate pair without changing the host network."""
import asyncio
import json
import re
import ssl
import sys
import time
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from app import core, db, openvpn
from test_regressions import DatabaseTest

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "node"), *sys.path]):
    import ovpn
    import ovpn_verify


def exchange(server, client):
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
    a = client.wrap_bio(ci, co)
    b = server.wrap_bio(si, so, server_side=True)
    for _ in range(16):
        for connection, source, dest in ((a, co, si), (b, so, ci)):
            try:
                connection.do_handshake()
            except ssl.SSLWantReadError:
                pass
            if source.pending:
                dest.write(source.read())
        if a.version() and b.version():
            return b.getpeercert(binary_form=True)
    raise AssertionError("TLS handshake did not finish")


class OpenVPNTLSTest(DatabaseTest):
    def context(self, ca, cert, key, server):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=ca)
        # Test fixture only. Production never writes a client private key to disk.
        path = db.DATA / "test-pair.pem"
        path.write_text(cert.strip() + "\n" + key.strip() + "\n", encoding="ascii")
        try:
            ctx.load_cert_chain(str(path))
        finally:
            path.unlink()
        return ctx

    def test_device_mutual_tls_and_cross_group_isolation(self):
        uid = core.create_user(name="Alice", months=1)["id"]
        db.ex("""INSERT INTO nodes(name,host,port,info,status)
                 VALUES('lab','192.0.2.1',24001,'{"version":"2.0.0"}','online')""")

        async def push(nid):
            state = openvpn.desired(nid)
            ovpn.validate(state, [24001])
            openvpn.acknowledge(nid, state, True, networks=[
                {"id": n["id"], "online": [], "sessions_known": False} for n in state])

        for i, mode in enumerate(("office", "mesh", "full"), 1):
            openvpn.create({"name": mode, "mode": mode, "node_id": 1, "members": [uid], "port": 1193+i,
                            "routes": ["10.0.1.0/24"] if mode == "office" else [],
                            "subnet": f"10.80.{i}.0/24", "dns": [], "enabled": True})
        asyncio.run(push(1))
        text = asyncio.run(openvpn.issue(1, {"user_id": uid, "device": "phone"}, push))
        def block(name):
            return re.search(f"<{name}>(.*?)</{name}>", text, re.S)[1].strip() + "\n"
        office, mesh, full = openvpn.desired(1)
        self.assertEqual(block("tls-crypt"), office["tls_crypt"])
        client = self.context(block("ca"), block("cert"), block("key"), False)
        server = self.context(office["ca"], office["cert"], office["key"], True)
        cert = x509.load_der_x509_certificate(exchange(server, client))
        peer = x509.load_pem_x509_certificate(office["cert"].encode())
        self.assertIn("verify-x509-name " + peer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value + " name", text)
        other = self.context(mesh["ca"], mesh["cert"], mesh["key"], True)
        with self.assertRaises(ssl.SSLError):
            exchange(other, client)
        # The client now trusts the other server. That server must still reject the office identity.
        foreign = self.context(mesh["ca"], block("cert"), block("key"), False)
        with self.assertRaises(ssl.SSLError):
            exchange(other, foreign)
        device = office["devices"][0]
        env = {"X509_0_CN": cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
               "tls_digest_sha256_0": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
               "tls_serial_hex_0": format(cert.serial_number, "x")}
        acl = {device["cn"]: device}
        self.assertTrue(ovpn_verify.allowed(acl, env, time.time()))
        self.assertFalse(ovpn_verify.allowed(acl, env, device["expires"]))
        self.assertFalse(ovpn_verify.allowed({}, env, time.time()))
        self.assertNotIn(block("key").splitlines()[1], json.dumps(openvpn.desired(1)))
        self.assertIn("route 10.0.1.0 255.255.255.0", ovpn.config(office, Path('/run/lab')))
        self.assertIn("client-to-client", ovpn.config(mesh, Path('/run/lab')))
        self.assertIn("redirect-gateway", ovpn.config(full, Path('/run/lab')))
