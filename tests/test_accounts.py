import asyncio
import json
import sqlite3
import time
from unittest.mock import AsyncMock, patch

from starlette.requests import Request

from app import backup, bot, core, db, main
from test_regressions import DatabaseTest


class AccountTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        main.CODES.clear()
        main.AUTH_HITS.clear()
        self.addCleanup(main.CODES.clear)
        self.addCleanup(main.AUTH_HITS.clear)

    def call(self, method, data=None, uid=None, handler=None):
        async def receive():
            return {"type": "http.request", "body": json.dumps(data).encode()}
        request = Request({"type": "http", "method": method, "path": "/", "headers": [],
                           "path_params": {"id": uid}, "query_string": b""}, receive)
        handler = handler or (main.user_one if uid else main.users_list)
        with patch.object(main, "current_admin", return_value={"id": 1}):
            return asyncio.run(main.api(handler)(request))

    def test_invalid_create_and_patch_are_atomic(self):
        uid = self.user(1)
        core.set_user_phone(uid, "79991112233")
        other = self.user(2)
        before = db.q("SELECT * FROM users")
        with patch.object(main, "request_sync") as sync:
            for field, value in (("device_limit", "x"), ("device_limit", 1.5), ("days", -1),
                                 ("traffic_limit_gb", 1e40), ("used_gb", float("nan")),
                                 ("expires_at", float("inf")), ("forever", "false")):
                data = {"phone": "79991112233", field: value}
                self.assertEqual(self.call("POST", data).status_code, 400)
                self.assertEqual(self.call("PATCH", data, other).status_code, 400)
            self.assertEqual(db.q("SELECT * FROM users"), before)
            sync.assert_not_called()
        with patch.object(main, "ex", side_effect=sqlite3.IntegrityError):
            for target in (None, other):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.call("PATCH" if target else "POST", {"phone": "79991112233", "name": "A"}, target)
                self.assertEqual(db.q("SELECT * FROM users"), before)
        result = self.call("POST", {"name": "A", "days": 1, "traffic_limit_gb": 0.5, "device_limit": 3})
        self.assertEqual(result.status_code, 200)
        created = json.loads(result.body)
        self.assertEqual(created["traffic_limit"], core.GB // 2)
        self.assertGreater(created["expires_at"], time.time())

    def test_closed_account_and_duplicate_confirmation(self):
        uid = self.user(1)
        db.ex("INSERT INTO ext_payments(provider,ext_id,user_id,months,amount,status,currency)"
              " VALUES('platega','old',?,1,1000,'pending','RUB')", (uid,))
        order = db.q1("SELECT * FROM ext_payments")
        self.assertEqual(self.call("DELETE", uid=uid).status_code, 200)
        other = self.user(2)
        self.assertGreater(other, uid)
        manager = bot.BotManager()
        for _ in range(2):
            self.assertFalse(asyncio.run(manager.on_ext_paid(order)))
        self.assertEqual(db.q1("SELECT status FROM ext_payments")["status"], "review")
        self.assertEqual(db.q("SELECT user_id FROM payment_reviews"), [{"user_id": uid}])
        self.assertEqual(db.q("SELECT tg_id FROM archived_users"), [{"tg_id": 1}])
        self.assertEqual(db.q("SELECT expires_at FROM users"), [{"expires_at": 0}])
        self.assertFalse(db.q("SELECT * FROM payments"))
        response = self.call("GET", handler=main.pay_settings)
        self.assertEqual(json.loads(response.body)["reviews"][0]["charge"], "platega:old")
        req = Request({"type": "http", "method": "GET", "headers": []})
        self.assertEqual(asyncio.run(main.api(main.pay_settings)(req)).status_code, 401)
        data = backup.make_zip()
        backup.restore(data, "replace")
        backup.restore(data, "merge")
        self.assertEqual(db.q("SELECT user_id FROM payment_reviews"), [{"user_id": uid}])

    def test_code_expires_on_phone_change_and_delete(self):
        db.set_setting("bot_enabled", "1")
        uid = self.user(1)
        phone = "79991112233"
        core.set_user_phone(uid, phone)
        with patch.object(main.bot, "send_login_code", new_callable=AsyncMock, return_value=True):
            for action in ("PATCH", "DELETE"):
                self.assertEqual(self.call("POST", {"phone": phone}, handler=main.auth_request).status_code, 200)
                code = main.CODES[phone]["code"]
                self.assertEqual(self.call(action, {"phone": ""}, uid).status_code, 200)
                self.assertNotIn(phone, main.CODES)
                core.set_user_phone(uid if action == "PATCH" else self.user(2), phone)
                result = self.call("POST", {"phone": phone, "code": code}, handler=main.auth_verify)
                self.assertEqual(result.status_code, 400)
                self.assertNotIn("set-cookie", result.headers)

    def test_legacy_migration_preserves_links_and_skips_orphans(self):
        c = db.conn()
        c.execute("DROP TABLE users")
        c.executescript(db.SCHEMA.replace("PRIMARY KEY AUTOINCREMENT", "PRIMARY KEY"))
        uid = self.user(1)
        db.ex("INSERT INTO devices(user_id,hwid) VALUES (?, 'abc')", (uid,))
        db.ex("INSERT INTO payments(user_id,tg_charge_id) VALUES(88, 'old')")
        for _ in range(2):
            db.init_db()
        self.assertFalse(db.q("PRAGMA foreign_key_check"))
        self.assertEqual(db.q("SELECT user_id FROM devices"), [{"user_id": uid}])
        self.assertGreater(self.user(2), 88)
        self.call("DELETE", uid=uid)
        self.assertFalse(db.q("SELECT * FROM devices"))

    def test_partial_replace_rejects_wrong_owner_and_full_restore_reserves_ids(self):
        uid = self.user(1)
        db.ex("INSERT INTO payments(user_id,tg_charge_id) VALUES(?, 'first')", (uid,))
        full = backup.make_zip()
        partial = backup.make_zip(["payments"])
        db.ex("DELETE FROM payments")
        db.ex("UPDATE users SET uuid='another', tg_id=3, used_up=12")
        high = self.user(4)
        with self.assertRaises(backup.BackupError):
            backup.restore(partial, "replace")
        self.assertFalse(db.q("SELECT * FROM payments"))
        backup.restore(full, "replace")
        self.assertGreater(self.user(5), high)
        self.assertFalse(db.q("PRAGMA foreign_key_check"))

    def test_orders_predating_account_or_mismatched_invoice_need_review(self):
        db.set_setting("bot_enabled", "1")
        db.set_setting("pay_methods", "")
        uid = self.user(4)
        db.ex("UPDATE users SET created=100")
        db.ex("INSERT INTO crypto_invoices(invoice_id,user_id,months,amount,status,currency,created)"
              " VALUES(124,?,1,1000,'active','RUB',99)", (uid,))
        manager = bot.BotManager()
        invoice = db.q1("SELECT * FROM crypto_invoices")
        self.assertFalse(asyncio.run(manager.on_crypto_paid(invoice)))
        user = db.q1("SELECT * FROM users")
        with patch.object(manager, "_offer", return_value=(100, 100, None)):
            payload = manager.invoice_params(user, 1, "stars")["payload"]
        self.assertNotIn(user["uuid"], payload)
        self.assertEqual(payload.split(":")[-1], bot.invoice_owner(user))
        db.ex("UPDATE users SET uuid='new-owner'")
        msg = {"chat": {"id": 4}, "successful_payment": {"currency": "XTR", "total_amount": 100,
               "telegram_payment_charge_id": "id1", "invoice_payload": payload}}
        asyncio.run(manager.on_paid(msg))
        self.assertEqual(len(db.q("SELECT * FROM payment_reviews")), 2)
        self.assertFalse(db.q("SELECT * FROM payments"))
        self.assertEqual(db.q1("SELECT expires_at FROM users")["expires_at"], 0)

    def test_statistic_replacement_uses_uuid(self):
        uid = self.user(12)
        data = backup.make_zip(["users"])
        db.ex("UPDATE users SET uuid='different-owner', used_up=500 WHERE id=?", (uid,))
        backup.restore(data, "replace")
        self.assertEqual(db.q1("SELECT used_up FROM users")["used_up"], 0)
