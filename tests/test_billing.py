import asyncio
import json
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app import core, db, main, payments, stats
from test_regressions import DatabaseTest


class BillingTest(DatabaseTest):
    def settings(self, data=None, authorized=True):
        request = SimpleNamespace(method="GET" if data is None else "PUT", headers={},
                                  json=AsyncMock(return_value=data))
        with patch.object(main, "current_admin", return_value=authorized):
            return asyncio.run(main.api(main.pay_settings)(request))

    def snapshot(self):
        data = json.loads(self.settings().body)
        return data["config"], data["stars_prices"]

    def test_save_and_reject_invalid_settings(self):
        self.assertEqual(self.settings({"stars_prices": {"1": 231}}, False).status_code, 401)
        body = {"mode": "auto", "stars_prices": {"1": 321}, "fiat_prices": {"1": "92,50"}, "plans": [1],
                "stars": {"on": True}}
        self.assertEqual(self.settings(body).status_code, 200)
        self.assertTrue(json.loads(self.settings().body)["warning"])
        saved = self.snapshot()
        self.assertEqual(saved[1], {"1": 321})
        self.assertEqual(saved[0]["fiat_prices"], {"1": 92.5})
        for invalid in ({"stars": {"on": False}}, {"plans": []}, {"plans": [1, 4]},
                        {"stars": {"on": "yes"}}, {"manual": {"on": True}},
                        {"stars_prices": {"1": 2.5}}, {"stars_prices": {"1": -1}},
                        {"fiat_prices": {"1": "NaN"}}, {"fiat_prices": {"1": 1.234}}):
            with self.subTest(invalid=invalid):
                request = dict(body, stars_prices={"1": 999}, plans=[3])
                request.update(invalid)
                self.assertEqual(self.settings(request).status_code, 400)
                self.assertEqual(self.snapshot(), saved)

    def test_database_failure_rolls_back_both_settings(self):
        before = self.snapshot()
        db.ex("""CREATE TRIGGER fail_config BEFORE INSERT ON settings
                 WHEN NEW.key = 'pay_methods' BEGIN SELECT RAISE(ABORT, 'fail'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            payments.save({"mode": "auto", "plans": [3], "stars_prices": {"3": 555}})
        self.assertEqual(self.snapshot(), before)

    def test_only_available_methods_are_offered(self):
        payments.save({"mode": "auto", "plans": [1, 3], "stars_prices": {"3": 55}, "fiat_prices": {"1": 50},
                       "manual": {"on": True, "details": "test"},
                       "platega": {"on": True, "merchant": "testtest", "secret": "testtest"}})

        db.set_setting("bot_enabled", "1")

        def methods(user):
            return {p["months"]: [o["method"] for o in p["options"]] for p in main.site_plans(user)}

        with patch.object(main, "bot") as bot:
            bot.bot = None
            self.assertEqual(methods({}), {1: ["platega", "manual"]})
            bot.bot = object()
            bot.status.return_value = {"running": True}
            bot.error = ""
            self.assertEqual(methods({}), {1: ["platega", "manual"], 3: ["stars"]})
            self.assertEqual(methods({"tg_id": 1}), {1: ["platega", "manual"], 3: ["stars"]})
            self.assertEqual(methods({"forever": True}), {})
            bot.error = "offline"
            self.assertEqual(methods({"tg_id": 1}), {1: ["platega", "manual"]})

    def test_unavailable_invoice_rejected_before_provider_call(self):
        request = SimpleNamespace(path_params={"token": "test"}, headers={},
                                  json=AsyncMock(return_value={"method": "stars", "months": 1}))
        with patch.object(main, "find_user_by_token", return_value={"token": "test"}), \
                patch.object(main, "_rate", return_value=True), patch.object(main, "bot") as bot:
            bot.bot = None
            response = asyncio.run(main.api(main.user_pay, auth=False)(request))
            self.assertEqual(response.status_code, 400)
            bot.invoice_link.assert_not_called()

    def invoke(self, handler, data=None, admin=False, **params):
        request = SimpleNamespace(method="POST", headers={}, path_params=params,
                                  json=AsyncMock(return_value=data or {}))
        with patch.object(main, "current_admin", return_value={"username": "operator"} if admin else None), \
                patch.object(main, "_rate", return_value=True):
            result = asyncio.run(main.api(handler, auth=handler in (main.pay_record, main.pay_manual))(request))
        return result.status_code, json.loads(result.body)

    def test_new_and_legacy_modes(self):
        self.assertEqual(payments.load()["mode"], "off")
        self.assertEqual(payments.enabled(), [])
        db.set_setting("pay_methods", "")
        self.assertEqual(payments.enabled(), ["stars"])
        db.set_setting("pay_methods", json.dumps({"manual": {"on": True, "details": "test"}}))
        self.assertEqual(payments.enabled(), ["stars", "manual"])
        db.init_db()
        self.assertEqual(payments.enabled(), ["stars", "manual"])
        db.set_setting("pay_methods", json.dumps({"manual": {"on": True, "details": "test"},
                                                   "stars": {"on": False}}))
        self.assertEqual(payments.load()["mode"], "manual")

    def test_six_combinations(self):
        with patch.object(main, "bot") as bot:
            bot.bot = object()
            bot.status.return_value = {"running": True}
            bot.error = ""
            for telegram in (False, True):
                db.set_setting("bot_enabled", int(telegram))
                for mode in ("off", "manual", "auto"):
                    cfg = payments.save({"mode": mode, "manual": {"on": False, "details": "details"},
                                         "platega": {"on": True, "merchant": "testtest", "secret": "testtest"}})
                    expected = {"off": [], "manual": ["manual"],
                                "auto": ["stars", "platega"] if telegram else ["platega"]}
                    self.assertEqual(main.site_methods({}, cfg), expected[mode])

    def test_manual_order_without_telegram_and_late_confirmation(self):
        uid = self.user(None)
        self.user(99)
        payments.save({"mode": "manual", "manual": {"details": "bank A"}})
        body = {"method": "manual", "months": 1}
        status, response = self.invoke(main.user_pay, body, token="token-None")
        self.assertEqual(status, 200, response)
        order = response["manual_order"]
        self.assertEqual(order["details"], "bank A")
        self.assertEqual(self.invoke(main.user_pay, body, token="token-None")[1], response)
        payments.save({"mode": "manual", "manual": {"details": "bank B"}})
        payments.save({"mode": "off"})
        self.assertEqual(self.invoke(main.user_pay, body, token="token-None")[0], 400)
        self.assertEqual(self.invoke(main.user_claim, id=order["id"], token="token-99")[0], 404)
        for _ in range(2):
            claimed = self.invoke(main.user_claim, id=order["id"], token="token-None")[1]["manual_order"]
            self.assertEqual(claimed["status"], "claimed")
            self.assertEqual(claimed["details"], "bank A")
        with patch.object(main.bot, "notify_payment", new_callable=AsyncMock):
            for expected in [200, 400]:
                self.assertEqual(self.invoke(main.pay_manual, admin=True, id=order["id"], action="confirm")[0], expected)
        self.assertEqual(len(db.q("SELECT * FROM payments WHERE user_id=?", (uid,))), 1)
        self.assertEqual(payments.latest_manual({"id": uid})["status"], "confirmed")

    def test_direct_payment_is_idempotent_and_counts_actual_days(self):
        uid = self.user(None)
        core.extend_user(uid, 2)
        self.assertEqual(db.q("SELECT * FROM payments"), [])
        before = db.q1("SELECT expires_at FROM users")["expires_at"]
        data = {"request_id": "test-manual-0001", "user_id": uid, "days": 17, "amount": "12,34"}
        self.assertEqual(self.invoke(main.pay_record, data, admin=True)[0], 400)
        payments.save({"mode": "manual", "plans": [], "manual": {"details": ""}})
        self.assertEqual(main.site_plans({}), [])
        self.assertEqual(self.invoke(main.pay_record, data)[0], 401)
        for invalid in [{"amount": "0"}, {"amount": "1.222"}, {"days": 0}, {"days": 1.5}]:
            self.assertEqual(self.invoke(main.pay_record, dict(data, **invalid), admin=True)[0], 400)
        for duplicate in [False, True]:
            status, reply = self.invoke(main.pay_record, data, admin=True)
            self.assertEqual(status, 200, reply)
            self.assertEqual(reply["duplicate"], duplicate)
        self.assertEqual(self.invoke(main.pay_record, dict(data, days=30), admin=True)[0], 400)
        self.assertEqual(db.q1("SELECT expires_at FROM users")["expires_at"], before + core.DAY * 17)
        report = stats.report(stats.parse({}))
        self.assertEqual(report["paid_count"], 1)
        self.assertEqual(report["by_plan"][0]["days"], 17)
        self.assertEqual(report["payments"][0]["amount"], 1234)
        self.assertIn(";17;operator", stats.export_csv(stats.parse({})))

    def test_change_plan_requires_cancelling_unclaimed_order(self):
        uid = self.user(None)
        self.user(99)
        payments.save({"mode": "manual", "manual": {"details": "bank A"}})
        def buy(months):
            return self.invoke(main.user_pay, {"method": "manual", "months": months}, token="token-None")
        oid = buy(1)[1]["manual_order"]["id"]
        self.assertEqual(buy(3)[0], 400)
        self.assertEqual(self.invoke(main.user_cancel, id=oid, token="token-99")[0], 409)
        self.assertEqual(self.invoke(main.user_cancel, id=oid, token="token-None")[0], 200)
        self.assertEqual(self.invoke(main.pay_manual, admin=True, id=oid, action="confirm")[0], 400)
        new = buy(3)[1]["manual_order"]
        self.assertEqual(new["months"], 3)
        self.invoke(main.user_claim, id=new["id"], token="token-None")
        self.assertEqual(self.invoke(main.user_cancel, id=new["id"], token="token-None")[0], 409)
        self.invoke(main.pay_manual, admin=True, id=new["id"], action="reject")
        self.assertEqual(payments.public_order(payments.latest_manual({"id": uid}))["details"], "")
        db.ex("UPDATE manual_payments SET created=1")
        self.assertIsNone(payments.latest_manual({"id": uid}))

    def test_claimed_payment_cannot_be_recorded_again(self):
        uid = self.user(None)
        payments.save({"mode": "manual", "manual": {"details": "test"}, "fiat_prices": {"1": 10}})
        _, response = self.invoke(main.user_pay, {"method": "manual", "months": 1}, token="token-None")
        self.invoke(main.user_claim, id=response["manual_order"]["id"], token="token-None")
        data = {"request_id": "test-manual-0002", "user_id": uid, "days": 30, "amount": "10"}
        status, reply = self.invoke(main.pay_record, data, admin=True)
        self.assertEqual(status, 400)
        self.assertIn("заявка", reply["error"])
        self.assertEqual(db.q("SELECT * FROM payments"), [])

    def test_external_provider_filters(self):
        uid = self.user(None)
        for provider in payments.EXT:
            db.ex("INSERT INTO payments(user_id, method, months, created, currency, amount) "
                  "VALUES(?,?,1,1,'RUB',100)", (uid, provider))
        for provider in payments.EXT:
            filters = stats.parse({"method": provider})
            self.assertEqual([p["method"] for p in stats.report(filters)["payments"]], [provider])
            self.assertEqual(len(stats.export_csv(filters).splitlines()), 2)
