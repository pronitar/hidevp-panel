import os
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from app import cli, db, main, run
from test_regressions import DatabaseTest


class AdminMigrationTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, ADMIN_IP="", SSH_CONNECTION="")
        env.start()
        self.addCleanup(env.stop)
        db.set_setting("public_url", "https://panel.example")
        db.ex("DELETE FROM settings WHERE key='admin_allow'")

    def test_https_without_source_pauses_before_migration(self):
        self.assertFalse(db.admin_install_ready(False))
        self.assertIsNone(db.get_setting("admin_allow", None))
        self.assertFalse(main.admin_allowed("192.0.2.5"))
        self.assertTrue(db.admin_install_ready(True))
        out = StringIO()
        with redirect_stdout(out):
            cli.main(["admin-access"])
        self.assertIn("Admin access: local", out.getvalue())
        self.assertIn("hidevp-panel admin-allow IP", out.getvalue())
        self.assertTrue(main.admin_allowed("127.0.0.1"))
        self.assertFalse(main.admin_allowed("192.0.2.5"))

    def test_noninteractive_manual_upgrade(self):
        for explicit, expected in (("", "192.0.2.5/32"), ("2001:db8::1", "2001:db8::1/128")):
            db.set_setting("admin_allow", " ")
            os.environ.update(SSH_CONNECTION="192.0.2.5 55000 192.0.2.8 22", ADMIN_IP=explicit)
            self.assertTrue(db.admin_install_ready(False))
            with redirect_stdout(StringIO()):
                cli.main(["admin-access"])
            self.assertEqual(db.get_setting("admin_allow"), expected)
            self.assertTrue(main.admin_allowed(expected.split("/")[0]))
            self.assertFalse(main.admin_allowed("198.51.100.1"))

    def test_preserve_explicit_choices(self):
        for value in ("local", "public", "192.0.2.0/24 2001:db8::1/128"):
            db.set_setting("admin_allow", value)
            self.assertTrue(db.admin_install_ready(False))
            with patch.dict(os.environ, ADMIN_IP="198.51.100.2"), redirect_stdout(StringIO()):
                cli.main(["info"])
            db.init_db()
            self.assertEqual(db.get_setting("admin_allow"), value)

    def test_no_domain_and_service_restart(self):
        db.set_setting("public_url", "http://192.0.2.1:8080")
        self.assertTrue(db.admin_install_ready(False))
        with patch.dict(os.environ, SSH_CONNECTION="192.0.2.5 55000 192.0.2.8 22"):
            with patch.object(run.uvicorn, "run"), patch.object(run, "warn_unrecorded_orders"), \
                    redirect_stdout(StringIO()) as out:
                run.main()
        self.assertIn("hidevp-panel admin-allow IP", out.getvalue())
        self.assertEqual(db.get_setting("admin_allow"), "local")

    def test_invalid_source_cannot_open_access(self):
        for raw in ("public", "0.0.0.0/0", "::", "bad", "192.0.2.0/24"):
            with patch.dict(os.environ, ADMIN_IP=raw), self.assertRaises(ValueError):
                db.admin_install_ready(False)
            with patch.dict(os.environ, SSH_CONNECTION=raw):
                self.assertFalse(db.admin_install_ready(False))
