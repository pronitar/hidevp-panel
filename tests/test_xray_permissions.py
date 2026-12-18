import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / "node"), *sys.path]):
    import agent


class XrayPermissionsTest(unittest.TestCase):
    def test_service_group(self):
        for group, user, expected in [("custom", "svc", 29), ("", "svc", 34),
                                      ("", "", 0), ("123", "svc", 123), ("", "99", 34)]:
            def show(cmd):
                value = group if cmd[3] == "Group" else user
                return subprocess.CompletedProcess(cmd, 0, value + "\n")

            grp = SimpleNamespace(getgrnam=lambda n: SimpleNamespace(gr_gid={"custom": 29}[n]))
            pwd = SimpleNamespace(getpwnam=lambda n: SimpleNamespace(pw_gid={"root": 0, "svc": 34}[n]),
                                  getpwuid=lambda uid: SimpleNamespace(pw_gid={99: 34}[uid]))
            with self.subTest(group=group, user=user), patch.dict(sys.modules, grp=grp, pwd=pwd), \
                    patch.object(agent, "run", show):
                self.assertEqual(agent.xray_config_gid(), expected)

    def test_config_modes(self):
        for mask in (0o022, 0o077):
            for validate in (False, True):
                with self.subTest(mask=mask, validate=validate), tempfile.TemporaryDirectory() as d:
                    config = Path(d) / "config.json"
                    config.write_text("old")
                    old_mask = os.umask(mask)
                    try:
                        with patch.object(agent, "XRAY_CONFIG", config), \
                                patch.object(agent, "xray_config_gid", return_value=29), \
                                patch.object(agent.os, "chown", create=True) as owner, \
                                patch.object(agent.os, "chmod", wraps=os.chmod) as mode, \
                                patch.object(agent, "run", return_value=Mock(returncode=0)) as run:
                            agent.write_xray_config("new", validate=validate)
                    finally:
                        os.umask(old_mask)
                    tmp = owner.call_args.args[0]
                    self.assertNotEqual(tmp, config)
                    owner.assert_called_once_with(tmp, 0, 29)
                    mode.assert_called_once_with(tmp, 0o640)
                    self.assertEqual(config.read_text(), "new")
                    self.assertEqual(run.called, validate)
                    if os.name == "posix":
                        self.assertEqual(config.stat().st_mode & 0o777, 0o640)

    def test_invalid_config_keeps_previous(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d) / "config.json"
            config.write_text("old")
            with patch.object(agent, "XRAY_CONFIG", config), \
                    patch.object(agent, "xray_config_gid", return_value=29), \
                    patch.object(agent, "run", return_value=subprocess.CompletedProcess([], 1, "", "invalid")):
                with self.assertRaisesRegex(ValueError, "invalid"):
                    agent.write_xray_config("new", validate=True)
            self.assertEqual(config.read_text(), "old")
            self.assertEqual(list(Path(d).iterdir()), [config])

    def test_console_restart_preserves_permissions(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        source = (ROOT / "hidevp.sh").read_text(encoding="utf-8")
        script = source[source.index("xray_fix_perms()"):source.index("xray_restart()")]
        script = script.replace("/etc/systemd/system/xray.service.d", "./unit")
        script = script.replace("/var/log/xray", "./logs").replace("/usr/local/etc/xray", "./config")
        for failure in (0, 1):
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "config").mkdir()
                (Path(d) / "config/config.json").write_text("{}")
                mocks = f"""systemctl() {{ case "$3" in User) echo svc;; Group) echo custom;; esac; }}
chown() {{ echo "$1" >> owners; }}
chmod() {{ echo "$*" >> modes; }}
setpriv() {{ return {failure}; }}
"""
                result = subprocess.run([bash, "-c", mocks + script + "xray_fix_perms || exit 1"],
                                        cwd=d, capture_output=True)
                self.assertEqual(result.returncode, failure, result.stderr)
                self.assertEqual((Path(d) / "owners").read_text().splitlines(), ["svc:custom", "root:custom"])
                modes = (Path(d) / "modes").read_text().splitlines()
                self.assertIn("750 ./logs", modes)
                self.assertIn("640 ./logs/access.log ./logs/error.log", modes)
                self.assertIn("640 ./config/config.json", modes)
                conf = (Path(d) / "unit/hidevp-logs.conf").read_text()
                self.assertIn("LogsDirectoryMode=0750", conf)
                self.assertIn("UMask=0027", conf)

    def test_install_checks(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        source = (ROOT / "install-node.sh").read_text(encoding="utf-8")
        check = source[source.index("if ! systemctl is-active --quiet xray ||"):source.index("progress 90")]
        for service, api in [(0, 0), (1, 0), (0, 1)]:
            script = f"systemctl() {{ return {service}; }}\nxray() {{ return {api}; }}\n"
            script += check.replace("/usr/local/bin/xray", "xray")
            result = subprocess.run([bash, "-c", script], capture_output=True)
            self.assertEqual(result.returncode, int(bool(service or api)))

    def test_install_config(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        source = (ROOT / "install-node.sh").read_text(encoding="utf-8")
        block = source[source.index("XDIR=/usr/local/etc/xray"):source.index("systemctl enable xray")]
        block = block.replace("XDIR=/usr/local/etc/xray", "XDIR=./xray")
        for mask, first in [("077", 1), ("022", 1), ("077", 0), ("022", 0)]:
            with self.subTest(mask=mask, first=first), tempfile.TemporaryDirectory() as d:
                directory = Path(d) / "xray"
                directory.mkdir()
                (Path(d) / "data").mkdir()
                config = directory / "config.json"
                config.write_text("before")
                script = f"""set -eu
umask {mask}
FIRST={first}
DEST=.
XUSER=svc
XGROUP=custom
chown() {{ test "$*" = "root:custom ./xray/config.json ./xray"; }}
setpriv() {{ test "$*" = "--reuid svc --regid custom --clear-groups test -r ./xray/config.json"; }}
"""
                result = subprocess.run([bash, "-c", script + block], cwd=d, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                if first:
                    self.assertIn("10085", config.read_text())
                    backup, = (Path(d) / "data").iterdir()
                    self.assertEqual(backup.read_text(), "before")
                    if os.name == "posix":
                        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
                else:
                    self.assertEqual(config.read_text(), "before")
                if os.name == "posix":
                    self.assertEqual(config.stat().st_mode & 0o777, 0o640)
                    self.assertEqual(directory.stat().st_mode & 0o777, 0o750)
