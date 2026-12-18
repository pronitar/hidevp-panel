import asyncio
import base64
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import backup, bot, cli, core, db, payments


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        data = Path(work.name)
        paths = patch.multiple(db, _conn=None, DATA=data, DB_PATH=data / "panel.db")
        self.addCleanup(paths.stop)
        paths.start()
        backup_paths = patch.multiple(backup, DB_PATH=db.DB_PATH, BACKUP_DIR=data / "backups")
        self.addCleanup(backup_paths.stop)
        backup_paths.start()
        db.init_db()
        self.addCleanup(db.conn().close)

    def user(self, tg_id):
        return db.ex("INSERT INTO users (tg_id, uuid, token) VALUES (?, ?, ?)",
                     (tg_id, f"uuid-{tg_id}", f"token-{tg_id}"))


class TitleCLITest(DatabaseTest):
    def test_title_preserves_unicode_and_rejects_malformed_input(self):
        title = "-Мой\\сервис 🛰️"
        with redirect_stdout(StringIO()) as success:
            self.assertIsNone(cli.main(["set-title", "--", f"  {title}  "]))
        self.assertIn(title, success.getvalue())
        self.assertEqual(db.get_setting("panel_title"), title)

        for malformed_title in ("\udcd0", "а" * 40 + "\udcd0"):
            with self.subTest(malformed_title=malformed_title), redirect_stderr(StringIO()) as error:
                self.assertEqual(cli.main(["set-title", malformed_title]), 1)
                self.assertIn("UTF-8", error.getvalue())
                self.assertEqual(db.get_setting("panel_title"), title)

        with redirect_stdout(StringIO()):
            self.assertIsNone(cli.main(["set-title", "а" * 41]))
        self.assertEqual(db.get_setting("panel_title"), "а" * 40)


class PaymentTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        self.user_id = self.user(100)
        self.manager = bot.BotManager()
        notify = patch.object(self.manager, "notify_payment", new_callable=AsyncMock)
        self.notify = notify.start()
        self.addCleanup(notify.stop)

    def external_order(self):
        db.ex("INSERT INTO ext_payments (provider, ext_id, user_id, amount, months, status, currency) "
              "VALUES ('platega','transaction-1',?,1000,1,'pending','RUB')", (self.user_id,))
        return db.q1("SELECT * FROM ext_payments")

    def test_external_payment_retries_activation_and_extends_once(self):
        order = self.external_order()
        db.ex("UPDATE users SET suspended_until=1")
        with patch.object(core, "extend_user", side_effect=sqlite3.OperationalError("temporary failure")):
            with self.assertRaises(sqlite3.OperationalError):
                asyncio.run(payments.ext_mark_paid(order, 1000, self.manager.on_ext_paid))
        self.assertEqual(db.q1("SELECT status FROM ext_payments"), {"status": "pending"})
        self.assertIsNone(db.q1("SELECT * FROM payments"))
        self.assertEqual(db.q1("SELECT suspended_until FROM users"), {"suspended_until": 1})

        self.assertTrue(asyncio.run(payments.ext_mark_paid(order, 1000, self.manager.on_ext_paid)))
        activated = db.q1("SELECT expires_at, suspended_until FROM users")
        self.assertGreater(activated["expires_at"], 0)
        self.assertEqual(activated["suspended_until"], 0)
        self.assertFalse(asyncio.run(payments.ext_mark_paid(order, 1000, self.manager.on_ext_paid)))
        self.assertEqual(db.q1("SELECT expires_at, suspended_until FROM users"), activated)
        self.assertEqual(db.q1("SELECT status FROM ext_payments"), {"status": "paid"})
        self.assertEqual(db.q1("SELECT COUNT(*) AS n FROM payments"), {"n": 1})
        self.notify.assert_awaited_once()

    def test_amount_must_be_confirmed_and_duplicate_keeps_paid_status(self):
        order = self.external_order()
        with self.assertLogs("payments", level="WARNING"):
            self.assertFalse(asyncio.run(payments.ext_mark_paid(order, 0, self.manager.on_ext_paid)))
        self.assertIsNone(db.q1("SELECT * FROM payments"))
        self.assertTrue(asyncio.run(payments.ext_mark_paid(order, 1000, self.manager.on_ext_paid)))
        with self.assertLogs("payments", level="WARNING"):
            self.assertFalse(asyncio.run(payments.ext_mark_paid(order, 500, self.manager.on_ext_paid)))
        self.assertEqual(db.q1("SELECT status FROM ext_payments"), {"status": "paid"})

    def test_manual_confirmation_rolls_back_and_retries(self):
        oid = db.ex("INSERT INTO manual_payments (user_id, months, amount, currency, status) "
                    "VALUES (?, 1, 1000, 'RUB', 'new')", (self.user_id,))
        with patch.object(core, "extend_user", side_effect=sqlite3.OperationalError("temporary failure")):
            with self.assertRaises(sqlite3.OperationalError):
                asyncio.run(self.manager.manual_decide(oid, True, "admin"))
        self.assertEqual(db.q1("SELECT status FROM manual_payments"), {"status": "new"})
        self.assertEqual(asyncio.run(self.manager.manual_decide(oid, True, "admin")), "confirmed")
        self.assertEqual(asyncio.run(self.manager.manual_decide(oid, True, "admin")), "")
        self.assertEqual(db.q1("SELECT COUNT(*) AS n FROM payments"), {"n": 1})

    def test_old_crypto_invoice_is_checked_before_expiring(self):
        db.ex("INSERT INTO crypto_invoices (invoice_id, user_id, months, amount, currency, status, created) "
              "VALUES (1, ?, 1, 1000, 'RUB', 'active', 1)", (self.user_id,))
        response = {"items": [{"invoice_id": 1, "status": "paid"}]}
        cfg = payments.load()
        cfg["crypto"]["token"] = "local"
        with patch.object(payments, "load", return_value=cfg):
            with patch.object(payments, "crypto_call", return_value=response):
                asyncio.run(payments._crypto_tick(self.manager.on_crypto_paid))
        self.assertEqual(db.q1("SELECT status FROM crypto_invoices"), {"status": "paid"})
        self.assertEqual(db.q1("SELECT tg_charge_id FROM payments"), {"tg_charge_id": "crypto:1"})

    def test_unrecorded_order_warning_does_not_credit_old_payment(self):
        self.external_order()
        db.ex("UPDATE ext_payments SET status='paid'")
        with self.assertLogs("payments", level="WARNING") as messages:
            payments.warn_unrecorded_orders()
        self.assertIn("1 confirmed orders missing", messages.output[0])
        self.assertIsNone(db.q1("SELECT * FROM payments"))
        self.assertEqual(db.q1("SELECT expires_at FROM users"), {"expires_at": 0})

    def test_platega_reads_nested_amount(self):
        response = {"status": "CONFIRMED", "paymentDetails": {"currency": "RUB", "amount": 15.25}}
        with patch.object(payments, "_http", return_value=(200, json.dumps(response).encode(), {})):
            self.assertEqual(payments._pl_status({"merchant": "test", "secret": "test"}, "test-order"), ("paid", 1525))


class BackupTest(DatabaseTest):
    def test_full_merge_remaps_and_restores_orders_devices_and_notices(self):
        uid = self.user(100)
        db.ex("INSERT INTO devices (user_id, hwid) VALUES (?, 'device-a')", (uid,))
        notice = db.ex("INSERT INTO notices (text, created) VALUES ('Maintenance', 123)")
        db.ex("INSERT INTO notice_msgs (notice_id, chat_id, message_id) VALUES (?, 100, 42)", (notice,))
        db.ex("INSERT INTO ext_payments (provider, ext_id, user_id, status) VALUES ('yookassa', 'ext-1', ?, 'pending')",
              (uid,))
        order = db.ex("INSERT INTO manual_payments (user_id, months, amount, created, status) "
                      "VALUES (?, 1, 1000, 123, 'confirmed')", (uid,))
        db.ex("INSERT INTO payments (user_id, tg_charge_id) VALUES (?, ?)", (uid, f"manual:{order}"))
        data = backup.make_zip()

        for table in ("payments", "manual_payments", "ext_payments", "notice_msgs", "notices", "users"):
            db.ex(f"DELETE FROM {table}")
        # Simulate another installation with an overlapping local ID.
        other = db.ex("INSERT INTO users(id,tg_id,uuid,token) VALUES (?,200,'uuid-200','token-200')", (uid,))
        self.assertEqual(other, uid)
        db.ex("INSERT INTO notices (text, created) VALUES ('Other notice', 124)")
        db.ex("INSERT INTO manual_payments (user_id, months, amount, created, status) "
              "VALUES (?, 1, 1000, 124, 'confirmed')", (other,))
        db.ex("INSERT INTO payments (user_id, tg_charge_id) VALUES (?, ?)", (other, f"manual:{order}"))

        for _ in range(2):
            backup.restore(data, "merge")
        dest = db.q1("SELECT id FROM users WHERE tg_id=100")["id"]
        self.assertNotEqual(dest, uid)
        self.assertEqual(db.q("SELECT user_id FROM devices"), [{"user_id": dest}])
        self.assertEqual(db.q("SELECT user_id FROM ext_payments"), [{"user_id": dest}])
        self.assertEqual(db.q("SELECT n.text FROM notice_msgs m JOIN notices n ON n.id=m.notice_id"),
                         [{"text": "Maintenance"}])
        dest_order = db.q1("SELECT id FROM manual_payments WHERE user_id=?", (dest,))["id"]
        self.assertEqual(db.q("SELECT tg_charge_id FROM payments WHERE user_id=?", (dest,)),
                         [{"tg_charge_id": f"manual:{dest_order}"}])
        self.assertEqual(db.q1("SELECT COUNT(*) AS n FROM payments"), {"n": 2})

    def test_selective_payment_merge_matches_existing_user_by_reference(self):
        uid = self.user(100)
        db.ex("INSERT INTO payments (user_id, tg_charge_id) VALUES (?, 'external:1')", (uid,))
        data = backup.make_zip(["payments"])
        db.ex("DELETE FROM payments")
        db.ex("DELETE FROM users")
        self.user(200)
        dest = self.user(100)
        backup.restore(data, "merge")
        self.assertEqual(db.q1("SELECT user_id FROM payments"), {"user_id": dest})
        self.assertEqual(db.q1("SELECT COUNT(*) AS n FROM users"), {"n": 2})


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.installer = (root / "get.sh").read_text(encoding="utf-8")
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def verifier(self, name, *args):
        pattern = rf"<<'{name}'\n(.*?)\n{name}\n"
        source = re.search(pattern, self.installer, re.S).group(1)
        return subprocess.run([sys.executable, "-B", "-c", source, *map(str, args)],
                              capture_output=True, text=True)

    def test_installer_checks_signed_manifest_and_archive(self):
        archive = self.work / "package.zip"
        archive.write_bytes(b"test package")
        manifest = {"app": "hidevp-panel", "version": "1.7.3", "file": "hidevp-panel-1.7.3.zip",
                    "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "notes": "Обновление"}
        signed = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        key = Ed25519PrivateKey.generate()
        manifest["signature"] = base64.b64encode(key.sign(signed)).decode()
        public = base64.b64encode(key.public_key().public_bytes_raw()).decode()
        path = self.work / "latest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        result = self.verifier("PY_VERIFY_MANIFEST", path, public)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), manifest["file"])
        self.assertEqual(self.verifier("PY_VERIFY_ARCHIVE", path, archive).returncode, 0)
        archive.write_bytes(b"changed package")
        self.assertNotEqual(self.verifier("PY_VERIFY_ARCHIVE", path, archive).returncode, 0)
        manifest["notes"] = "Changed notes"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assertNotEqual(self.verifier("PY_VERIFY_MANIFEST", path, public).returncode, 0)


if __name__ == "__main__":
    unittest.main()
