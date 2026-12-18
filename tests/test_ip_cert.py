import ipaddress
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import db, ip_cert


IP = "8.8.8.8"


class IPCertTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        self.root = self.data / "ip-certbot"
        self.live = self.root / "config/live" / ("ip-" + IP)
        for obj, attr, value in [(db, "DATA", self.data), (ip_cert.sys, "version_info", (3, 11))]:
            p = patch.object(obj, attr, value)
            p.start()
            self.addCleanup(p.stop)
        run = patch.object(ip_cert.subprocess, "run", side_effect=self.fake_client)
        self.run = run.start()
        self.addCleanup(run.stop)
        sock = patch.object(ip_cert.socket, "socket")
        self.socket = sock.start()
        self.addCleanup(sock.stop)

    def write_pair(self, hours):
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(x509.Name([]))
                .serial_number(1).public_key(key.public_key()).not_valid_before(now)
                .not_valid_after(now + timedelta(hours=hours))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(IP))]), False)
                .sign(key, hashes.SHA256()))
        chain = cert.public_bytes(serialization.Encoding.PEM)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        self.live.mkdir(parents=True, exist_ok=True)
        (self.live / "fullchain.pem").write_bytes(chain)
        (self.live / "privkey.pem").write_bytes(pem)
        return chain, pem

    def fake_client(self, args, **kwargs):
        self.assertTrue(kwargs["timeout"])
        self.assertTrue(kwargs["check"])
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        if "pip" in args:
            self.assertIn("certbot>=5.4,<6", args)
            bindir = self.root / "venv/bin"
            bindir.mkdir(parents=True)
            for name in ("python", "certbot"):
                (bindir / name).touch()
        if "certonly" in args:
            self.pair = self.write_pair(150)

    def test_isolated_install_standalone_and_cached_result(self):
        pair = ip_cert.issue(IP, 8443)
        self.assertEqual(pair, self.pair)
        self.assertEqual(self.run.call_count, 3)
        args = self.run.call_args.args[0]
        self.assertIn("--standalone", args)
        self.assertIn("--force-renewal", args)
        self.assertNotIn("--webroot", args)
        for flag, value in [("--http-01-address", "0.0.0.0"), ("--ip-address", IP),
                            ("--cert-name", "ip-" + IP), ("--preferred-profile", "shortlived"),
                            ("--config-dir", str(self.root / "config"))]:
            self.assertEqual(args[args.index(flag) + 1], value)
        if os.name == "posix":
            for folder in ("config", "work", "logs", "webroot"):
                self.assertEqual((self.root / folder).stat().st_mode & 0o777, 0o700)
        self.assertEqual(ip_cert.issue(IP, 8443), pair)
        self.assertEqual(self.run.call_count, 3)

    def test_webroot_and_renewal(self):
        ip_cert.issue(IP, 80)
        old = self.write_pair(72)
        self.run.reset_mock()
        self.assertNotEqual(ip_cert.issue(IP, 80), old)
        self.run.assert_called_once()
        self.socket.assert_not_called()
        args = self.run.call_args.args[0]
        self.assertIn("--webroot", args)
        self.assertIn("--force-renewal", args)
        self.assertNotIn("--standalone", args)
        token = "a" * 43
        path = self.root / "webroot/.well-known/acme-challenge" / token
        path.parent.mkdir(parents=True)
        content = token.encode() + b"." + b"b" * 43
        path.write_bytes(content)
        self.assertEqual(ip_cert.challenge(token), content)
        for invalid in ("../" + token, "/", ".", "x", "a" * 129, ""):
            self.assertIsNone(ip_cert.challenge(invalid))
        path.write_bytes(b"not an authorization")
        self.assertIsNone(ip_cert.challenge(token))

    def test_validation_before_install(self):
        for ip in ("127.0.0.1", "10.1.1.1", "169.254.1.1", "100.64.1.2", "224.1.2.3",
                   "240.0.0.1", "192.0.2.1", "0.0.0.0", "::1", "8.8.8.8/32", "x", 123):
            with self.subTest(ip=ip), self.assertRaisesRegex(ip_cert.IPError, "invalid_ip"):
                ip_cert.issue(ip, 443)
        for port in (0, 65536, "80", True):
            with self.assertRaisesRegex(ip_cert.IPError, "invalid_port"):
                ip_cert.issue(IP, port)
        with patch.object(ip_cert.sys, "version_info", (3, 9)), self.assertRaisesRegex(ip_cert.IPError, "python_version"):
            ip_cert.issue(IP, 443)
        self.assertFalse(self.root.exists())
        self.run.assert_not_called()

    def test_busy_port_keeps_other_services_running(self):
        self.socket.return_value.__enter__.return_value.bind.side_effect = OSError("busy")
        with self.assertRaisesRegex(ip_cert.IPError, "port_80_busy"):
            ip_cert.issue(IP, 443)
        self.run.assert_not_called()

    def test_error_codes_and_no_stale_success(self):
        self.run.side_effect = subprocess.TimeoutExpired("secret", 1)
        with self.assertRaisesRegex(ip_cert.IPError, "^timeout$"):
            ip_cert.issue(IP, 80)
        self.run.side_effect = subprocess.CalledProcessError(1, "secret")
        with self.assertRaisesRegex(ip_cert.IPError, "^install_failed$"):
            ip_cert.issue(IP, 80)
        self.run.side_effect = self.fake_client
        ip_cert.issue(IP, 80)
        old = self.write_pair(48)
        self.run.side_effect = None
        with self.assertRaisesRegex(ip_cert.IPError, "^issue_failed$"):
            ip_cert.issue(IP, 80)
        self.assertEqual((self.live / "privkey.pem").read_bytes(), old[1])
