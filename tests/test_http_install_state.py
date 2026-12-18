import os
import sqlite3
import tempfile
from pathlib import Path
from unittest.mock import patch

from app import backup, db, legacy_http as legacy
from test_regressions import DatabaseTest


class HTTPInstallStateTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        # The test base keeps its DB in a temporary directory, not in an installation tree.
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.root = Path(home.name)
        self.file = self.root / "master/data/panel.db"
        self.file.parent.mkdir(parents=True)
        self.version = self.file.parents[1] / "VERSION"
        self.version.write_text("1.7.4\n")
        env = patch.dict(os.environ, ADMIN_IP="", SSH_CONNECTION="")
        env.start()
        self.addCleanup(env.stop)
        for k, v in {"listen_host": "0.0.0.0", "public_url": "http://192.0.2.1:31003",
                     "web_path": "old_path", "web_port": "31003"}.items():
            db.set_setting(k, v)
        db.ex("DELETE FROM settings WHERE key='admin_allow'")
        db.ex("INSERT INTO admins(username,pass_hash) VALUES('fixture','unused')")

    def migrate(self, write=True):
        with sqlite3.connect(self.file) as dst:
            db.conn().backup(dst)
        dst.close()
        with patch.object(db, "DB_PATH", self.file):
            result = legacy.prepare(write)
        with sqlite3.connect(self.file) as source:
            source.backup(db.conn())
        source.close()
        return result

    def test_only_confirmed_existing_public_install(self):
        self.assertEqual(self.migrate(False), "legacy")
        self.assertFalse(db.get_setting("admin_allow"))
        self.assertFalse(legacy.active_url())
        self.assertEqual(self.migrate(), "legacy")
        self.assertEqual(db.get_setting("admin_allow"), "public")
        self.assertEqual(legacy.active_url(), "http://192.0.2.1:31003")
        self.version.write_text("2.0.3")
        db.set_setting("admin_allow", "192.0.2.2/32")
        self.assertEqual(self.migrate(), "legacy")
        self.assertEqual(db.get_setting("admin_allow"), "192.0.2.2/32")
        db.set_setting("legacy_http", "0")
        self.assertEqual(self.migrate(), "")

    def test_explicit_policy_and_install_override(self):
        with patch.dict(os.environ, ADMIN_IP="192.0.2.10"):
            self.assertEqual(self.migrate(), "legacy")
            self.assertEqual(db.get_setting("admin_allow"), "192.0.2.10/32")
            db.set_setting("admin_allow", "local")
            self.assertEqual(self.migrate(), "legacy")
            self.assertEqual(db.get_setting("admin_allow"), "local")

    def test_do_not_republish(self):
        for version in ("2.0.1", "2.0.2", "2.0.3", "unknown"):
            self.version.write_text(version)
            self.assertEqual(self.migrate(), "")
            self.assertFalse(legacy.active_url())
        self.version.write_text("1.7.4")
        db.set_setting("listen_host", "127.0.0.1")
        self.assertEqual(self.migrate(), "")
        db.set_setting("listen_host", "0.0.0.0")
        db.set_setting("public_url", "https://panel.example")
        self.assertEqual(self.migrate(), "")
        db.set_setting("public_url", "http://192.0.2.1:31003")
        db.ex("DELETE FROM admins")
        self.assertEqual(self.migrate(), "")
        self.assertFalse(db.get_setting("admin_allow"))

    def test_inconsistent_old_http_fails_before_writes(self):
        for bad in ("http://192.0.2.1:1000", "http://127.0.0.1:31003", "http://0.0.0.0:31003",
                    "http://192.0.2.1:31003/login", "http://hostname:31003", "http://10.2.1.1:31003?x"):
            db.set_setting("public_url", bad)
            with self.assertRaises(ValueError):
                self.migrate()
            self.assertFalse(db.get_setting("admin_allow"))
            self.assertFalse(legacy.active_url())

    def test_restoring_a_backup_keeps_the_destination_policy(self):
        self.migrate()
        archive = backup.make_zip()
        db.set_setting("listen_host", "127.0.0.1")
        db.set_setting("public_url", "http://127.0.0.1:31003")
        db.set_setting("admin_allow", "local")
        db.ex("DELETE FROM settings WHERE key='legacy_http'")
        local = backup.make_zip()
        backup.restore(archive, "replace")
        self.assertFalse(legacy.active_url())
        self.assertEqual(db.get_setting("legacy_http"), "0")
        self.assertEqual(db.get_setting("admin_allow"), "local")
        db.set_setting("public_url", "http://192.0.2.1:31003")
        db.set_setting("listen_host", "0.0.0.0")
        db.set_setting("legacy_http", "1")
        backup.restore(local, "replace")
        self.assertEqual(legacy.active_url(), "http://192.0.2.1:31003")

    def test_verify_requires_a_real_listener(self):
        self.migrate()
        with patch.object(db, "DB_PATH", self.file), patch.dict(os.environ, HIDEVP_EXPECT_HTTP="legacy"), \
                patch.object(legacy, "_probe", return_value=False) as probe, patch.object(legacy.time, "sleep"):
            with self.assertRaises(RuntimeError):
                legacy.verify()
            args = probe.call_args.args
            self.assertEqual(args[:3], ("0.0.0.0", 31003, "192.0.2.1:31003"))

    def test_supplemental_config_is_bound_to_the_panel_port(self):
        conf = self.root / "site.conf"
        with patch.object(legacy, "MOBILE_CONF", conf):
            self.assertIsNone(legacy.supplemental_address(31003))
            conf.write_text("[Service]\nEnvironment=HIDEVP_ADMIN_HTTP=192.0.2.1:31003\n")
            self.assertEqual(legacy.supplemental_address(31003), ("192.0.2.1", 31003))
            self.assertIsNone(legacy.supplemental_address(31004))
