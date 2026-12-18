import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app import openvpn

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "node"), *sys.path]):
    import ovpn
    import ovpn_verify
    import agent


def network(i=1, mode="mesh"):
    keys = openvpn._pki()
    del keys["ca_key"]
    return dict(keys, mode=mode, id=i, port=1193 + i, subnet=f"10.22.{i}.0/24",
                routes=["192.168.10.0/24"] if mode == "office" else [],
                dns={"full": ["1.1.1.1"], "office": ["192.168.10.2"], "mesh": []}[mode],
                devices=[dict(id=i, cn="hvp-" + "a"*32, ip=f"10.22.{i}.2", fingerprint="ab"*32,
                              serial="ab12", expires=int(time.time()) + 500)])


class NodeOpenVPNTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "ovpn"
        for p in (patch.object(ovpn, "ROOT", self.root), patch.object(ovpn, "running", {}),
                  patch.object(ovpn, "last_sync", 0), patch.object(ovpn, "last_check", time.monotonic()), patch.object(ovpn, "command", side_effect=AssertionError)):
            p.start()
            self.addCleanup(p.stop)
        self.net = network()

    def test_firewall_rechecks_target_and_preserves_input_order(self):
        rules = {}
        attempts = []
        def kernel(*args, stdin=None, **kw):
            family = args[0].removesuffix("-restore")
            if stdin is None:
                return "\n".join(rules.get((family, args[4]), ["-A INPUT -p tcp -m tcp --dport 8888 -j HIDEVP-API"]))
            attempts.append(stdin)
            table, chain, *ops = stdin.splitlines()
            key = family, table[1:]
            name = chain[1:].split()[0]
            current = rules.setdefault(key, ["-A INPUT -p tcp -m tcp --dport 8888 -j HIDEVP-API"])
            current[:] = [r for r in current if not (r.startswith("-A " + name + " ") or
                          r.endswith("-j " + name) or r == "-N " + name)]
            current.append("-N " + name)
            for op in ops:
                if op.startswith("-A "):
                    current.append(op)
                if op.startswith("-I "):
                    _, base, index, _, target = op.split()
                    if base == "INPUT":
                        self.assertEqual(index, "2")
                    current.append(f"-A {base} -j {target}")
            return ""
        with patch.object(ovpn, "command", side_effect=kernel):
            ovpn.firewall([self.net])
            count = len(attempts)
            ovpn.firewall([self.net])
            self.assertEqual(count, len(attempts))
            current = rules["iptables", "filter"]
            i = current.index("-A HVP-OVPN-INPUT -i hvo1 -j DROP")
            current[i] = current[i].replace("DROP", "ACCEPT")
            ovpn.firewall([self.net])
            self.assertEqual(len(attempts), count + 1)
            self.assertIn("-A HVP-OVPN-INPUT -i hvo1 -j DROP", current)
            current[current.index("-A HVP-OVPN-INPUT -i hvo1 -j DROP")] = "-A HVP-OVPN-INPUT -i hvo1 -j ACCEPT"
            with patch.object(ovpn, "command", side_effect=lambda *a, **k: "" if k.get("stdin") else kernel(*a)):
                with self.assertRaisesRegex(ValueError, "firewall not applied"):
                    ovpn.firewall([self.net])

    def test_netfilter_normalization_and_watch(self):
        self.assertEqual(ovpn.normalized("-d 10.1.1.1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
                         ovpn.normalized("-d 10.1.1.1/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"))
        self.assertNotEqual(ovpn.normalized("-d 0.0.0.0/8 -j DROP"), ovpn.normalized("-d 0.0.0.0/0 -j DROP"))
        ovpn.running[1] = self.net
        ovpn.last_sync = time.monotonic()
        ovpn.last_check -= 13
        with patch.object(ovpn, "firewall", side_effect=RuntimeError("test")), patch.object(ovpn, "cleanup") as cleanup:
            with self.assertRaises(RuntimeError):
                ovpn.tick()
            cleanup.assert_called_once()

    def test_verify_hook(self):
        device = self.net["devices"][0]
        acl = {device["cn"]: device}
        env = dict(X509_0_CN=device["cn"], tls_digest_sha256_0=":".join(["AB"]*32), tls_serial_hex_0="00:AB:12")
        self.assertTrue(ovpn_verify.allowed(acl, env, time.time()))
        for k in env:
            self.assertFalse(ovpn_verify.allowed(acl, {**env, k: "wrong"}, time.time()))
        self.assertFalse(ovpn_verify.allowed(acl, env, device["expires"]))
        self.assertFalse(ovpn_verify.allowed({}, env, time.time()))
        path = self.root.parent / "acl.json"
        path.write_text(json.dumps(acl))
        cmd = [sys.executable, "-I", str(ovpn.VERIFY), str(path), "0", "CN=sample"]
        self.assertEqual(subprocess.run(cmd, env={**os.environ, **env}).returncode, 0)
        path.write_text("{}")
        self.assertNotEqual(subprocess.run(cmd, env={**os.environ, **env}).returncode, 0)

    def test_modes(self):
        nets = [self.net, network(2, "office"), network(3, "full")]
        ovpn.validate(nets, [])
        mesh, office, full = [ovpn.config(n, self.root) for n in nets]
        for conf in (mesh, office, full):
            self.assertIn("proto udp4", conf.splitlines())
            self.assertEqual(conf.splitlines().count("multihome"), 1)
        self.assertIn("client-to-client", mesh)
        self.assertIn("disable-dco", mesh)
        self.assertIn("ccd-exclusive", mesh)
        self.assertIn("route 192.168.10.0 255.255.255.0", office)
        self.assertNotIn("redirect-gateway", office)
        self.assertIn("block-ipv6", full)
        self.assertIn("ifconfig-ipv6", full)
        self.assertIn("redirect-gateway def1 ipv6", full)
        rules = ovpn.policy(nets)
        self.assertNotIn("-i hvo1 -j ACCEPT", rules["FORWARD"])
        self.assertIn("-i hvo2 -o hvo3 -j DROP", rules["FORWARD"])
        self.assertIn("-d 10.0.0.0/8 -i hvo3 -j DROP", rules["FORWARD"])
        self.assertIn("-i hvo2 -j DROP", rules["INPUT"])
        self.assertEqual(len(rules["POSTROUTING"]), 2)
        self.assertNotIn("ACCEPT", str(ovpn.policy(nets, True)))

    def test_reject_unsafe_data(self):
        for bad in (dict(id=True), dict(port="1194"), dict(mode="custom"), dict(subnet="0.0.0.0/0"),
                    dict(ca_key="secret"), dict(routes=["0.0.0.0/0"]), dict(dns=["8.8.8.8"]),
                    dict(cert="bad"), dict(key="bad"), dict(tls_crypt="bad"),
                    dict(devices=[dict(self.net["devices"][0], cn="../example")])):
            self.assertFalse(ovpn.sync([{**self.net, **bad}])["ok"])
        self.assertFalse(ovpn.sync([self.net], [1194])["ok"])
        self.assertFalse(ovpn.sync([self.net, self.net])["ok"])
        self.assertTrue(ovpn.sync([])["ok"])
        ovpn.command.assert_not_called()

    def test_report_and_expiry(self):
        self.root.mkdir()
        (self.root / "status").write_text("CLIENT_LIST\t" + self.net["devices"][0]["cn"] + "\taddress\nEND\n")
        self.assertEqual(ovpn.sessions(self.net, self.root)["online"], [1])
        (self.root / "status").write_text("CLIENT_LIST\tunknown\nEND\n")
        self.assertFalse(ovpn.sessions(self.net, self.root)["sessions_known"])
        ovpn.running[1] = self.net
        ovpn.last_sync = time.monotonic()
        self.net["devices"][0]["expires"] = 1
        with patch.object(ovpn, "stop") as stop, patch.object(ovpn, "start") as start:
            ovpn.tick()
            stop.assert_called_once_with(self.root / "1")
            self.assertEqual(start.call_args.args[0]["devices"], [])
        ovpn.last_sync -= 601
        with patch.object(ovpn, "cleanup") as cleanup:
            ovpn.tick()
            cleanup.assert_called_once()

    def test_runtime_files_follow_grants_and_stop(self):
        # Exercise the real reconciler and file layout. Only host-level operations are replaced.
        live = set()
        def system(*args, **kwargs):
            if args[0] == "systemd-run":
                self.assertIn("--property=BindsTo=hidevp-node.service", args)
                self.assertIn("--property=UMask=0077", args)
                self.assertIn("/usr/sbin/openvpn", args)
                self.assertEqual(args[-2:], ("--config", "server.conf"))
                live.add(next(a[7:] for a in args if a.startswith("--unit=")))
                return ""
            self.assertEqual(args[0], "systemctl")
            if args[1] == "stop":
                live.remove(args[-1])
                return ""
            self.assertIn(args[1], ("show", "is-active"))
            return "active" if args[-1] in live else "inactive"
        path = self.root / "1"
        device = self.net["devices"][0]
        ccd = path / "ccd" / device["cn"]
        with patch.object(ovpn, "preflight"), patch.object(ovpn, "firewall"), \
                patch.object(ovpn, "command", side_effect=system), \
                patch.object(ovpn, "up", side_effect=lambda n: ovpn.unit(path) in live):
            self.assertTrue(ovpn.sync([self.net])["ok"])
            self.assertEqual(ccd.read_text().strip(), "ifconfig-push 10.22.1.2 255.255.255.0")
            acl = json.loads((path / "acl.json").read_text())
            self.assertEqual(acl, {device["cn"]: device})
            self.assertEqual((path / "key.pem").read_text(), self.net["key"])
            self.assertIn("tls-verify", (path / "server.conf").read_text())
            self.assertFalse((path / "ca_key.pem").exists())
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                self.assertEqual((path / "key.pem").stat().st_mode & 0o777, 0o600)
            self.assertTrue(ovpn.sync([dict(self.net, devices=[])])["ok"])
            self.assertFalse(ccd.exists())
            self.assertEqual(json.loads((path / "acl.json").read_text()), {})
            self.assertTrue(ovpn.sync([])["ok"])
            self.assertFalse(self.root.exists())
            self.assertFalse(live)

    def test_server_directives_affect_digest(self):
        current = ovpn.digest(self.net)
        old = ovpn.config(self.net, self.root / "1").replace("multihome\n", "")
        with patch.object(ovpn, "config", return_value=old):
            self.assertNotEqual(current, ovpn.digest(self.net))

    def test_restart_only_changed_network(self):
        second = network(2)
        def start(n, path, digest):
            path.mkdir()
            (path / "hash").write_text(digest)
        def stop(path):
            (path / "hash").unlink()
            path.rmdir()
        with patch.object(ovpn, "preflight"), patch.object(ovpn, "firewall") as firewall, \
                patch.object(ovpn, "active", return_value=True), patch.object(ovpn, "up", return_value=True), \
                patch.object(ovpn, "start", side_effect=start) as launch, patch.object(ovpn, "stop", side_effect=stop) as halt:
            for _ in range(2):
                self.assertTrue(ovpn.sync([self.net, second])["ok"])
            self.assertEqual(launch.call_count, 2)
            halt.assert_not_called()
            self.net["devices"] = []
            self.assertTrue(ovpn.sync([self.net, second])["ok"])
            halt.assert_called_once_with(self.root / "1")
            self.assertEqual(launch.call_count, 3)
            firewall.side_effect = RuntimeError("iptables failed")
            self.assertFalse(ovpn.sync([self.net, second])["ok"])
            self.assertEqual(ovpn.directories(), [])

    def test_state_separates_xray_and_openvpn(self):
        request = SimpleNamespace(client=SimpleNamespace(host="192.0.2.1"),
                                  json=AsyncMock(side_effect=[{"openvpn": [self.net]}, {}]))
        with patch.object(agent, "authorized", return_value=True), patch.object(agent, "node_conf", return_value={}), \
                patch.object(agent, "lock_conf", return_value={}), patch.object(agent, "update_api_lock"), \
                patch.object(agent, "ensure_mtproto"), patch.object(agent, "apply_state", return_value={}) as xray, \
                patch.object(agent.ovpn, "sync", return_value={"ok": False}) as sync:
            result = asyncio.run(agent.put_state(request))
            self.assertFalse(json.loads(result.body)["openvpn"]["ok"])
            self.assertNotIn("openvpn", xray.call_args.args[0])
            xray.side_effect = ValueError("Xray failed")
            asyncio.run(agent.put_state(request))
            self.assertEqual(sync.call_args.args[0], [])
