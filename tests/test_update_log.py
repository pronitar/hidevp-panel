import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import update

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / "node"), *sys.path]):
    import agent


class UpdateLogTest(unittest.TestCase):
    def test_only_status_lines_leave_server(self):
        for module in (update, agent):
            with self.subTest(module=module.__name__):
                text = "\r\n".join(["@@P node 100", "NODE-sample", "abc", "Login: sample",
                                    "http://127.0.0.1/private", "@@P node 105", "@@P master 85 secret",
                                    "@@P master 85", "__HV_RESTORE__", "__HV_RESTORED__", "__HV_DONE__ 78"])
                self.assertEqual(module.progress_log(text),
                                 "@@P node 100\n@@P master 85\n__HV_RESTORE__\n__HV_RESTORED__\n__HV_DONE__ 78")
                self.assertEqual(module.progress_log(None), "")
                self.assertEqual(module.progress_log(text, 1), "__HV_DONE__ 78")

    def test_legacy_log(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "update.log"
            with patch.object(update, "UPDATE_LOG", path):
                self.assertEqual(update.read_log(), "")
                path.write_bytes(b"@@P node 100\n" + b"NODE-sample\n" * 100 + b"__HV_DONE__ 0\n")
                self.assertEqual(update.read_log(), "@@P node 100\n__HV_DONE__ 0")
