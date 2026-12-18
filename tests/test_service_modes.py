import asyncio
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app import backup, bot, core, db, main, payments, sync
from test_regressions import DatabaseTest


class ServiceModeTest(DatabaseTest):
    def request(self, handler, data=None, method=None):
        req = SimpleNamespace(method=method or ("GET" if data is None else "PUT"), headers={}, cookies={},
                              json=AsyncMock(return_value=data))
        with patch.object(main, "current_admin", return_value={"username": "admin"}):
            return asyncio.run(main.api(handler)(req))

    def test_new_install_disabled_and_token_retained(self):
        db.init_db()
        with patch.object(main, "panel_versions", return_value={"master": "test"}):
            me = json.loads(self.request(main.me).body)
        self.assertFalse(me["telegram_enabled"])
        self.assertEqual(me["payment_mode"], "off")
        self.assertEqual(me["payment_currency"], "RUB")
        db.set_setting("bot_token", "stored")
        with patch.object(bot.tg, "call") as call:
            manager = bot.BotManager()
            asyncio.run(manager.start())
            self.assertFalse(manager.status()["running"])
            self.assertEqual(manager.status()["error"], "")
            call.assert_not_called()
        for handler in (main.auth_request, main.auth_verify):
            self.assertEqual(self.request(handler, {}, "POST").status_code, 403)
        db.set_setting("support", "https://t.me/support")
        resp = main.cabinet_page(SimpleNamespace(cookies={}))
        self.assertNotIn(b"https://t.me/support", resp.body)
        self.assertIn(b'"telegram_enabled": false', resp.body)
        db.set_setting("bot_enabled", "1")
        db.ex("INSERT INTO manual_payments(status) VALUES('claimed')")
        main.CODES["test"] = {}
        self.addCleanup(main.CODES.clear)
        self.assertEqual(self.request(main.settings, {"bot_enabled": "0"}).status_code, 409)
        self.assertTrue(db.telegram_enabled())
        data = {"bot_enabled": "0", "bot_token": "", "confirm_bot_disable": True}
        result = self.request(main.settings, data)
        self.assertEqual(result.status_code, 200)
        self.assertFalse(json.loads(result.body)["bot"]["enabled"])
        self.assertEqual(db.get_setting("bot_token"), "stored")
        self.assertFalse(main.CODES)
        db.init_db()
        self.assertFalse(db.telegram_enabled())

    def test_legacy_settings_and_partial_restore(self):
        for token in ("", "existing"):
            db.ex("DELETE FROM settings WHERE key='bot_enabled'")
            db.set_setting("bot_token", token)
            db.set_setting("pay_methods", "")
            full, partial = backup.make_zip(), backup.make_zip(["settings"])
            db.init_db()
            self.assertEqual(db.telegram_enabled(), bool(token))
            self.assertEqual(payments.load()["mode"], "auto")
            for data, mode in ((full, "replace"), (partial, "replace"), (partial, "merge")):
                db.set_setting("bot_enabled", "0" if token else "1")
                db.set_setting("pay_methods", '{"mode":"off"}')
                backup.restore(data, mode)
                self.assertEqual(db.telegram_enabled(), bool(token))
                self.assertEqual(payments.load()["mode"], "auto")
        users_only = backup.make_zip(["users"])
        db.set_setting("bot_enabled", "0")
        db.set_setting("pay_methods", '{"mode":"off"}')
        backup.restore(users_only, "replace")
        self.assertFalse(db.telegram_enabled())
        self.assertEqual(payments.load()["mode"], "off")

    def test_no_purchase_commands_reminders_or_promo_without_methods(self):
        uid = self.user(11)
        db.ex("UPDATE users SET expires_at=?", (time.time() + 1800,))
        u = db.q1("SELECT * FROM users")
        db.set_setting("bot_enabled", "1")
        db.set_setting("ref_on", "1")
        manager = bot.BotManager()
        manager.bot = AsyncMock()
        manager.username = "test"
        for mode in ("off", "manual"):
            db.set_setting("pay_methods", json.dumps({"mode": mode, "manual": {"on": True, "details": ""}}))
            self.assertFalse(manager.sales_enabled())
            asyncio.run(manager.refresh_commands())
            for call in manager.bot.call.await_args_list:
                self.assertFalse({"buy", "promo"} & {x["command"] for x in call.kwargs["commands"]})
            buttons = {b.get("callback_data") for row in manager.menu_kb(u)["inline_keyboard"] for b in row}
            self.assertFalse({"buy", "promo", "ref"} & buttons)
            self.assertNotIn("выберите тариф", manager.text("welcome", u))
            with self.assertRaises(payments.PayError):
                asyncio.run(manager.invoice_link(u, 1, "stars"))
            with patch.object(manager, "send_menu", new_callable=AsyncMock) as menu:
                asyncio.run(manager.send_tariffs(11, u))
                menu.assert_awaited_once()
            with patch.object(sync, "bot", manager), patch.object(sync.monitor, "observe", new_callable=AsyncMock):
                asyncio.run(sync.sync_all())
            self.assertEqual(db.q1("SELECT notified_3d FROM users")["notified_3d"], 0)
        db.set_setting("pay_methods", "")
        self.assertTrue(manager.sales_enabled())
        with patch.object(manager, "notify", new_callable=AsyncMock) as notify, patch.object(sync, "bot", manager), \
                patch.object(sync.monitor, "observe", new_callable=AsyncMock):
            asyncio.run(sync.sync_all())
            notify.assert_awaited_once()
        self.assertEqual(db.q1("SELECT notified_3d FROM users")["notified_3d"], 1)

    def test_claim_existing_manual_order_once_while_sales_off(self):
        uid = self.user(8)
        u = db.q1("SELECT * FROM users")
        order = db.ex("INSERT INTO manual_payments(user_id,months,amount,currency,status)"
                      " VALUES(?,1,500,'RUB','new')", (uid,))
        manager = bot.BotManager()
        with patch.object(manager, "send", new_callable=AsyncMock), \
                patch.object(manager, "notify_admins", new_callable=AsyncMock) as notify:
            for _ in range(2):
                asyncio.run(manager.manual_claim(8, u, order))
            notify.assert_awaited_once()
        self.assertEqual(db.q1("SELECT status FROM manual_payments")["status"], "claimed")

    def test_external_return_does_not_disclose_account_or_cabinet(self):
        manager = bot.BotManager()
        db.set_setting("stub_on", "1")
        db.set_setting("cabinet_path", "hidden-cabinet")
        db.set_setting("public_url", "https://example.test:7443/private?secret=1")
        self.assertEqual(manager.return_url("platega"), "https://example.test:7443/payment/return")
        user = core.create_user(name="Offline")
        with patch.object(payments, "enabled", return_value=["platega"]), \
                patch.object(manager, "_offer", return_value=(1000, 1000, None)), \
                patch.object(payments, "create_ext", return_value={"url": "https://provider.test/pay"}) as provider:
            self.assertEqual(asyncio.run(manager.invoice_link(user, 1, "platega")), "https://provider.test/pay")
            self.assertEqual(provider.call_args.args[-1], "https://example.test:7443/payment/return")
        db.set_setting("public_url", "")
        self.assertEqual(manager.return_url("yoomoney"), "")
        with self.assertRaises(payments.PayError):
            manager.return_url("yookassa")
        uid = self.user(123)
        before = db.q1("SELECT * FROM users WHERE id=?", (uid,))
        response = asyncio.run(main.payment_return(SimpleNamespace(headers={})))
        self.assertEqual(response.status_code, 200)
        self.assertIn("исходную вкладку", response.body.decode())
        self.assertNotIn(before["token"], response.body.decode())
        self.assertNotIn("hidden-cabinet", response.body.decode())
        self.assertEqual(db.q1("SELECT * FROM users WHERE id=?", (uid,)), before)
