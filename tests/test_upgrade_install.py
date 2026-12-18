import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MASTER = (ROOT / "install-master.sh").read_text(encoding="utf-8")
WORK = (ROOT / "install-node.sh").read_text(encoding="utf-8")
PORTS = (ROOT / "ports.sh").read_text(encoding="utf-8")
BASE = "/opt/hidevp-panel"


def section(script, start, end):
    return script[script.index(start):script.index(end, script.index(start))]


class UpgradeOrderTest(unittest.TestCase):
    def test_preflight_and_verification_order(self):
        for script in (MASTER, WORK):
            self.assertLess(script.index("legacy_http check"), script.index("apt-get install"))
        self.assertEqual(MASTER.count("legacy_http prepare"), 1)
        self.assertLess(MASTER.index("legacy_http prepare"), MASTER.index('rm -rf "$DEST/app"'))
        self.assertLess(MASTER.index("systemctl is-active --quiet hidevp-panel"), MASTER.index("legacy_http verify"))
        self.assertLess(MASTER.index("legacy_http verify"), MASTER.index("STORE="))
        self.assertLess(WORK.index("api statsquery"), WORK.index('rmdir "${HV_ORIG_SRC'))
        self.assertLess(WORK.index('rmdir "${HV_ORIG_SRC'), WORK.index("STORE="))


@unittest.skipUnless(shutil.which("bash"), "Bash required")
class UpgradeInstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "master/data").mkdir(parents=True)
        (self.root / "master/data/panel.db").touch()
        (self.root / "ports.sh").write_bytes(PORTS.replace(BASE, ".").encode())
        self.master = section(MASTER, '. "$SRC/ports.sh"', "progress 5")
        self.work = section(WORK, '. "$SRC/ports.sh"', 'if [ -z "${HV_STAGED:-}" ] && [ "$(id -u)"')
        self.work += section(WORK, 'if [ -f /opt/hidevp-panel/master/data/panel.db', "progress 5")
        self.finish = section(WORK, "progress 90", "mkdir -p /opt/hidevp-panel;")

    def shell(self, script, source="master/data/updates/src-test", progress=1, fail=""):
        (self.root / source).mkdir(parents=True, exist_ok=True)
        setup = f"""set -eu
SRC=.
HV_STAGED=
DEST=./master
HV_PROGRESS={progress}
HV_ORIG_SRC=./{source}
m() {{ echo "$2"; }}
progress() {{ :; }}
python3() {{
  if [ "$2" = -c ]; then return 0; fi
  echo "$4:${{HIDEVP_EXPECT_HTTP:-}}" >&2
  if [ "$4" = "{fail}" ]; then return 1; fi
  if [ "$4" = prepare ]; then echo legacy; fi
}}
"""
        return subprocess.run(["bash", "-c", setup + script.replace(BASE, ".")],
                              cwd=self.root, capture_output=True, timeout=10)

    def test_work_failure_blocks_old_launcher_until_success(self):
        for source in ("master/data/updates/src-one", "master/data/updates/src-two/hidevp-panel"):
            with self.subTest(source=source):
                self.assertEqual(self.shell(self.work, source, fail="check").returncode, 78)
                self.assertEqual(self.shell(self.master, source).returncode, 78)
                retry = source.replace("src-", "src-retry-")
                self.assertEqual(self.shell(self.work + self.finish + "exit 5", retry).returncode, 0)
                self.assertEqual(self.shell(self.master, retry).returncode, 0)

    def test_standalone_work_still_installs_sources(self):
        for source, progress in (("node/data/update-test/new", 1), ("master/data/updates/src-test", 0)):
            result = self.shell(self.work + self.finish + "echo STORE", source, progress)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"STORE", result.stdout)

    def test_http_expectation_and_errors(self):
        prepare = section(MASTER, "EXPECT_HTTP=skip", "say ")
        verify = section(MASTER, "HIDEVP_EXPECT_HTTP=", "mkdir -p /opt/hidevp-panel;")
        script = self.master + "DOMAIN=''\n" + prepare + verify
        result = self.shell(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.splitlines(), [b"check:", b"prepare:", b"verify:legacy"])
        self.assertEqual(self.shell(script, fail="prepare").returncode, 78)
        self.assertEqual(self.shell(script, fail="verify").returncode, 1)
        result = self.shell(self.master + "DOMAIN=panel.example\n" + prepare + verify)
        self.assertEqual(result.stderr.splitlines(), [b"check:", b"verify:skip"])
