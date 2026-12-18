"""Exercise the actual browser update loop when Node.js is available."""
import shutil
import subprocess
import unittest
from pathlib import Path


class UpdateUiTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js not installed")
    def test_ip_https_ui(self):
        subprocess.run(["node", str(Path(__file__).with_name("test_ip_https_ui.js"))], check=True, timeout=30)

    @unittest.skipUnless(shutil.which("node"), "Node.js not installed")
    def test_master_update_ui(self):
        subprocess.run(["node", str(Path(__file__).with_suffix(".js"))], check=True, timeout=30)
