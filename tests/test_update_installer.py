import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import update


@unittest.skipUnless(shutil.which("bash"), "Bash required")
class InstallerTest(unittest.TestCase):
    def install(self, node_code, master_code):
        with tempfile.TemporaryDirectory(prefix="update test ") as temp:
            path = Path(temp)
            staging = Path("extracted")
            src = staging / "new"
            (path / src).mkdir(parents=True)
            (path / "old/src").mkdir(parents=True)
            (path / "old/src/install-master.sh").write_bytes(b"echo ORIGINAL\n")
            app = path / "old/master/app"
            if node_code is not None:
                (path / "old/node").mkdir()
                (path / "old/node/agent.py").touch()
                (path / src / "install-node.sh").write_bytes(
                    f"echo NODE\necho 'echo CHANGED' > ../../old/src/install-master.sh\nexit {node_code}\n".encode())
            (path / src / "install-master.sh").write_bytes(f"echo MASTER\nexit {master_code}\n".encode())
            with patch.object(update, "APP_DIR", app), patch.object(update, "UPDATE_LOG", Path("result.log")):
                script = update._install_script(path / staging, path / src, "en")
            proc = subprocess.run(["bash", "-c", script], cwd=path, timeout=15)
            return proc.returncode, (path / "result.log").read_text().splitlines()

    def test_node_failure_aborts_master(self):
        self.assertEqual(self.install(5, 0), (5, ["NODE", "__HV_DONE__ 5"]))

    def test_preflight_refusal_needs_no_restore(self):
        self.assertEqual(self.install(None, 78), (78, ["MASTER", "__HV_DONE__ 78"]))

    def test_restore_uses_snapshot_from_before_work(self):
        self.assertEqual(self.install(0, 3), (3, [
            "NODE", "MASTER", "__HV_RESTORE__", "ORIGINAL", "__HV_RESTORED__", "__HV_DONE__ 3"]))

    def test_success(self):
        self.assertEqual(self.install(0, 0), (0, ["NODE", "MASTER", "__HV_DONE__ 0"]))
        self.assertEqual(self.install(None, 0), (0, ["MASTER", "__HV_DONE__ 0"]))
