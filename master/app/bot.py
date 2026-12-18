import asyncio
import contextvars
import hmac
import hashlib
import html
import json
import logging
from urllib.parse import urlsplit
import re
import time

from . import botui, core, devices, growth, payments, promo, tg
from .db import ex, ex_count, get_setting, q1, set_setting, transaction, telegram_enabled
from .events import request_sync
from .tg import TelegramError

log = logging.getLogger("bot")

def invoice_owner(user):
    # The VPN UUID is a credential and must not be sent to a payment provider.
    return hashlib.sha256(("invoice:" + user["uuid"]).encode()).hexdigest()[:32]


ORDER_CONFIRMATION = {
    "manual": "UPDATE manual_payments SET status='confirmed', decided_by=? WHERE id=? AND status IN ('new','claimed')",
    "crypto": "UPDATE crypto_invoices SET status='paid' WHERE id=? AND status IN ('active','expired')",
    "external": "UPDATE ext_payments SET status='paid' WHERE id=? AND status IN ('new','pending','expired','underpaid')",
}

MONTHS = {
    "ru": {1: "1 месяц", 2: "2 месяца", 3: "3 месяца", 6: "6 месяцев", 9: "9 месяцев", 12: "12 месяцев", 24: "24 месяца"},
    "en": {1: "1 month", 2: "2 months", 3: "3 months", 6: "6 months", 9: "9 months", 12: "12 months", 24: "24 months"},
}
RU_LANGS = ("ru", "uk", "be", "kk", "uz", "ky", "tg", "hy", "az")


def L(u) -> str:
    return core.user_lang(u)


def T(u, ru: str, en: str) -> str:
    return en if L(u) == "en" else ru


def TA(ru: str, en: str) -> str:
    return en if get_setting("lang", "ru") == "en" else ru


def mword(u, m: int) -> str:
    return MONTHS[L(u)].get(m, f"{m} " + T(u, "мес.", "mo."))


class Bot:
    def __init__(self, token: str):
        self.token = token

    async def call(self, method: str, _http_timeout: float = 20, **params):
        if not telegram_enabled():
            raise TelegramError("Telegram отключён")
        return await asyncio.to_thread(tg.call, self.token, method, params, _http_timeout)


UI_CTX: contextvars.ContextVar[dict | None] = contextvars.ContextVar("ui_ctx", default=None)


class BotManager:
    def __init__(self):
        self.promo_fails: dict[int, list[float]] = {}
        self.bot: Bot | None = None
        self.task: asyncio.Task | None = None
        self.username = ""
        self.error = ""
        self.awaiting_promo: set[int] = set()
        self.regen_at: dict[int, float] = {}

    async def start(self):
        await self.stop()
        self.error = ""
        if not telegram_enabled():
            return
        token = get_setting("bot_token").strip()
        if not token:
            self.error = "Токен бота не задан"
            return
        client = self.bot = Bot(token)
        try:
            me = await client.call("getMe")
            if self.bot is not client or not telegram_enabled():
                return
            self.username = me.get("username", "")
            await self.refresh_commands()
            self.error = ""
        except TelegramError as e:
            if self.bot is not client:
                return
            self.error = f"Telegram отклонил токен: {e}"
            self.bot = None
            return
        except Exception as e:
            if self.bot is not client:
                return
            self.error = f"Нет связи с Telegram ({tg.describe()}): {e}"
            self.bot = None
            return
        if self.bot is client and telegram_enabled():
            self.task = asyncio.create_task(self._poll())

    @staticmethod
    def sales_enabled():
        return telegram_enabled() and bool(payments.enabled())

    async def refresh_commands(self):
        if not self.bot or not telegram_enabled():
            return
        try:
            english = [
                {"command": "start", "description": "Main menu"},
                {"command": "buy", "description": "Buy / renew subscription"},
                {"command": "me", "description": "My subscription"},
                {"command": "promo", "description": "Enter a promo code"},
                {"command": "help", "description": "How to connect"},
                {"command": "phone", "description": "Link phone for website login"},
                {"command": "lang", "description": "Language / Язык"},
            ]
            russian = [
                {"command": "start", "description": "Главное меню"},
                {"command": "buy", "description": "Купить / продлить подписку"},
                {"command": "me", "description": "Моя подписка"},
                {"command": "promo", "description": "Ввести промокод"},
                {"command": "help", "description": "Как подключиться"},
                {"command": "phone", "description": "Привязать номер для входа на сайт"},
                {"command": "lang", "description": "Язык / Language"},
            ]
            sales = self.sales_enabled()
            for items, options in ((english, {}), (russian, {"language_code": "ru"})):
                commands = [c for c in items if sales or c["command"] not in ("buy", "promo")]
                await self.bot.call("setMyCommands", commands=commands, **options)
        except Exception as exc:
            log.warning("Could not update Telegram commands: %s", exc)

    async def stop(self):
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
        self.task = None
        self.bot = None
        self.username = ""

    def status(self) -> dict:
        return {"enabled": telegram_enabled(), "running": bool(telegram_enabled() and self.task and not self.task.done()),
                "username": self.username, "error": self.error, "route": tg.describe()}

    async def notify(self, chat_id, text: str, **kw) -> str:
        if not telegram_enabled() or not self.bot or not chat_id:
            return "бот не запущен" if not self.bot else "нет chat_id"
        try:
            await self.bot.call("sendMessage", chat_id=chat_id, text=text,
                                parse_mode="HTML", disable_web_page_preview=True, **kw)
            return ""
        except Exception as e:
            log.warning("notify %s: %s", chat_id, e)
            return str(e)

    @staticmethod
    def admin_ids() -> set[int]:
        return {int(x.strip()) for x in get_setting("admin_tg_ids").replace(";", ",").split(",")
                if x.strip().lstrip("-").isdigit()}

    async def notify_admins(self, text: str, kb: dict | None = None) -> dict:
        res = {}
        for aid in self.admin_ids():
            res[str(aid)] = await self.notify(aid, text, **({"reply_markup": kb} if kb else {}))
        if res:
            set_setting("admin_notify", json.dumps({"ts": time.time(), "results": res}, ensure_ascii=False))
        else:
            log.warning("admin notification not sent: no admin Telegram IDs in settings")
        return res

    async def _poll(self):
        offset = 0
        while True:
            try:
                updates = await self.bot.call("getUpdates", _http_timeout=55, timeout=40, offset=offset,
                                              allowed_updates=["message", "callback_query", "pre_checkout_query"])
                for upd in updates:
                    try:
                        await self.handle(upd)
                    except Exception:
                        if upd.get("message", {}).get("successful_payment"):
                            raise
                        log.exception("handle update")
                    offset = upd["update_id"] + 1
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.error = f"Ошибка связи с Telegram ({tg.describe()}): {e}"
                await asyncio.sleep(5)
            else:
                self.error = ""

    @staticmethod
    def clean_mode() -> bool:
        return bool(botui.load().get("clean_chat"))

    @staticmethod
    def _ui_ids(chat) -> list[int]:
        r = q1("SELECT ui_msgs FROM users WHERE tg_id=?", (chat,))
        try:
            return [int(x) for x in json.loads((r or {}).get("ui_msgs") or "[]")]
        except (ValueError, TypeError):
            return []

    @staticmethod
    def _ui_save(chat, ids: list[int]):
        ex("UPDATE users SET ui_msgs=? WHERE tg_id=?", (json.dumps(ids[-20:]), chat))

    def track(self, chat, res):
        if self.clean_mode() and isinstance(res, dict) and res.get("message_id"):
            self._ui_save(chat, self._ui_ids(chat) + [int(res["message_id"])])

    async def _delete(self, chat, mid):
        try:
            await self.bot.call("deleteMessage", chat_id=chat, message_id=mid)
        except Exception:
            pass

    async def cleanup(self, chat, keep: int | None = None):
        ids = self._ui_ids(chat)
        for mid in ids:
            if mid != keep:
                await self._delete(chat, mid)
        self._ui_save(chat, [keep] if keep else [])

    async def handle(self, upd: dict):
        token = UI_CTX.set(None)
        try:
            await self._handle(upd)
        finally:
            UI_CTX.reset(token)

    async def _handle(self, upd: dict):
        if "pre_checkout_query" in upd:
            return await self.on_pre_checkout(upd["pre_checkout_query"])
        clean = self.clean_mode()
        if "callback_query" in upd:
            cq = upd["callback_query"]
            await self.bot.call("answerCallbackQuery", callback_query_id=cq["id"])
            m = cq.get("message") or {}
            data = cq.get("data") or ""
            if clean and m.get("chat", {}).get("type") == "private" and not data.startswith(("mpa:", "noop")):
                UI_CTX.set({"chat": m["chat"]["id"], "edit": m.get("message_id")})
                await self.cleanup(m["chat"]["id"], keep=m.get("message_id"))
            return await self.on_callback(cq)
        msg = upd.get("message")
        if not msg or msg.get("chat", {}).get("type") != "private":
            return
        if clean:
            await self._delete(msg["chat"]["id"], msg.get("message_id"))
            await self.cleanup(msg["chat"]["id"])
        if "successful_payment" in msg:
            return await self.on_paid(msg)
        text = (msg.get("text") or "").strip()
        user = self.ensure_user(msg["from"])
        chat = msg["chat"]["id"]
        if "contact" in msg:
            return await self.on_contact(msg, user)
        start_arg = text[7:].strip() if text.startswith("/start ") else ""
        if start_arg.startswith("admin_"):
            return await self.link_admin(chat, user, start_arg[6:])
        if text.startswith("/admin "):
            return await self.link_admin(chat, user, text[7:].strip())
        kind, value = growth.parse_start(start_arg)
        if user.get("_new"):
            if kind:
                growth.attach(user, kind, value)
            await self.send_welcome(chat, user)
            if start_arg and start_arg != "site" and not kind:
                await self.apply_promo(chat, user, start_arg)
            return
        if text.startswith("/"):
            self.awaiting_promo.discard(user["id"])
        if kind:
            await self.send_menu(chat, user)
        elif start_arg and start_arg != "site":
            await self.apply_promo(chat, user, start_arg)
        elif text.startswith("/promo"):
            code = text[6:].strip()
            if code:
                await self.apply_promo(chat, user, code)
            else:
                await self.ask_promo(chat, user)
        elif text.startswith("/lang"):
            await self.send_lang(chat, user)
        elif text.startswith("/phone"):
            await self.ask_phone(chat, user)
        elif text.startswith("/buy"):
            await self.send_tariffs(chat, user)
        elif text.startswith("/me"):
            await self.send_status(chat, user)
        elif text.startswith("/help"):
            await self.send_help(chat, user)
        elif user["id"] in self.awaiting_promo and text and not text.startswith("/"):
            self.awaiting_promo.discard(user["id"])
            await self.apply_promo(chat, user, text)
        else:
            await self.send_menu(chat, user)

    def ensure_user(self, frm: dict) -> dict:
        u = q1("SELECT * FROM users WHERE tg_id=?", (frm["id"],))
        name = " ".join(x for x in (frm.get("first_name"), frm.get("last_name")) if x)
        if u is None:
            lc = (frm.get("language_code") or "").lower()
            lang = "ru" if lc.split("-")[0] in RU_LANGS else ("en" if lc else get_setting("lang", "ru"))
            u = core.create_user(tg_id=frm["id"], tg_username=frm.get("username", ""), name=name)
            ex("UPDATE users SET lang=? WHERE id=?", (lang, u["id"]))
            u["lang"] = lang
            u["_new"] = True
            asyncio.create_task(self.notify_admins(
                TA("🆕 Новый пользователь: ", "🆕 New user: ") + f"<b>{html.escape(name)}</b> "
                f"(@{html.escape(frm.get('username') or '—')}), id {u['id']}"))
        elif frm.get("username", "") != u["tg_username"]:
            ex("UPDATE users SET tg_username=? WHERE id=?", (frm.get("username", ""), u["id"]))
        return u

    def reload(self, u) -> dict:
        return q1("SELECT * FROM users WHERE id=?", (u["id"],))

    def menu_kb(self, u: dict | None = None):
        cfg = botui.load()
        lang = L(u)

        sales = self.sales_enabled() and not (u and u.get("forever"))

        def visible(b):
            text = botui.label(b, lang)
            bid = b["id"]
            if bid in ("buy", "promo", "ref") and not sales:
                return None
            if bid == "page":
                return {"text": text, "url": core.user_page_url(u)} if u and core.public_url() else None
            if bid == "phone":
                return {"text": text, "callback_data": "phone"} if u and not u.get("phone") else None
            if bid == "support":
                url = self.support_url()
                return {"text": text, "url": url} if url else None
            if bid == "lang":
                return {"text": text, "callback_data": "lang:" + ("ru" if lang == "en" else "en")}
            if bid == "ref":
                return {"text": text, "callback_data": "ref"} if u and self.username and get_setting("ref_on", "0") == "1" else None
            if bid == "devices":
                return {"text": text, "callback_data": "dev"} if u and devices.hwid_on() else None
            if bid == "mtproxy":
                return {"text": text, "callback_data": "mtp"} if u and core.user_status(u) == "active" and core.mt_nodes() else None
            if bid in botui.BUILTIN:
                return {"text": text, "callback_data": bid}
            if b.get("type") == "url":
                return {"text": text, "url": b["url"]}
            return {"text": text, "callback_data": bid}
        return botui.keyboard(cfg, lang, visible)

    @staticmethod
    def support_url() -> str:
        sup = (get_setting("support") or "").strip()
        if sup.startswith("@"):
            return "https://t.me/" + sup[1:]
        return sup if re.match(r"^(https?|tg)://", sup) else ""

    def values(self, u) -> dict:
        lang = L(u)
        return {"title": html.escape(get_setting("panel_title", "VPN")),
                "name": html.escape((u or {}).get("name") or ""),
                "status": core.status_text(u, lang) if u else "",
                "expires": core.expires_text(u, lang) if u and (u.get("expires_at") or u.get("forever")) else "",
                "page": html.escape(core.user_page_url(u)) if u and core.public_url() else "",
                "support": html.escape((get_setting("support") or "").strip())}

    def text(self, key: str, u) -> str:
        cfg = botui.load()
        text = cfg["texts"][f"{key}_{L(u)}"]
        if key == "welcome" and not self.sales_enabled():
            text = text.replace("Чтобы начать — выберите тариф.", "").replace("To start, choose a plan.", "").rstrip()
        return botui.render(text, self.values(u))

    async def send(self, chat, text, kb=None):
        ctx = UI_CTX.get()
        if ctx and ctx.get("chat") == chat and ctx.get("edit"):
            mid = ctx.pop("edit")
            try:
                await self.bot.call("editMessageText", chat_id=chat, message_id=mid, text=text, parse_mode="HTML",
                                    disable_web_page_preview=True, reply_markup=kb or {"inline_keyboard": []})
                return
            except TelegramError as e:
                if "not modified" in str(e).lower():
                    return
                await self._delete(chat, mid)
                self._ui_save(chat, [x for x in self._ui_ids(chat) if x != mid])
        self.track(chat, await self._send(chat, text, kb))

    async def _send(self, chat, text, kb=None):
        try:
            return await self.bot.call("sendMessage", chat_id=chat, text=text, parse_mode="HTML",
                                       disable_web_page_preview=True, reply_markup=kb or {"inline_keyboard": []})
        except TelegramError as e:
            s = str(e).lower()
            if "parse entities" in s or "can't parse" in s:
                return await self.bot.call("sendMessage", chat_id=chat, text=botui.strip_html(text),
                                           disable_web_page_preview=True, reply_markup=kb or {"inline_keyboard": []})
            if kb and ("url" in s or "button" in s):
                rows = [[b for b in row if "url" not in b] for row in (kb or {}).get("inline_keyboard", [])]
                return await self.bot.call("sendMessage", chat_id=chat, text=text, parse_mode="HTML",
                                           disable_web_page_preview=True,
                                           reply_markup={"inline_keyboard": [r for r in rows if r]})
            else:
                raise

    async def send_menu(self, chat, u):
        u = self.reload(u)
        text = self.text("menu", u)
        from . import notices
        act = [notices.tg_text(n, L(u)) for n in notices.active(u)]
        if act:
            text = "\n".join(act) + "\n\n" + text
        p = promo.get(u.get("promo_id") or 0)
        if p and self.sales_enabled():
            text += T(u, f"\n🎟 Промокод <b>{html.escape(p['code'])}</b>: скидка {p['discount']}%",
                         f"\n🎟 Promo code <b>{html.escape(p['code'])}</b>: {p['discount']}% off")
        await self.send(chat, text, self.menu_kb(u))

    async def send_welcome(self, chat, u):
        days = 0 if growth.trial_needs_phone() else growth.grant_trial(u)
        if days:
            request_sync()
            u = self.reload(u)
        await self.send(chat, self.text("welcome", u), self.menu_kb(u))
        if days:
            await self.send(chat, T(u, f"🎁 Вам начислен бесплатный пробный период — {days} дн. Подписка уже работает.",
                                    f"🎁 You got a free trial — {days} days. The subscription is already active."))
        elif growth.trial_days() and growth.trial_needs_phone():
            self.track(chat, await self.bot.call(
                "sendMessage", chat_id=chat, parse_mode="HTML",
                text=T(u, f"🎁 Поделитесь номером телефона — и получите {growth.trial_days()} дн. бесплатно.",
                       f"🎁 Share your phone number to get {growth.trial_days()} days free."),
                reply_markup={"keyboard": [[{"text": T(u, "📱 Поделиться номером", "📱 Share phone number"),
                                             "request_contact": True}]], "resize_keyboard": True, "one_time_keyboard": True}))
            return
        if botui.load().get("ask_phone", True):
            await self.ask_phone(chat, u)

    async def send_lang(self, chat, u):
        await self.send(chat, "🌐 Language / Язык", {"inline_keyboard": [[
            {"text": "English", "callback_data": "lang:en"}, {"text": "Русский", "callback_data": "lang:ru"}]]})

    async def ask_phone(self, chat, u):
        site = core.cabinet_url() if core.public_url() else ""
        text = T(u, "☎️ Поделитесь номером телефона кнопкой ниже — по нему можно входить на сайт"
                    + (f" {html.escape(site)}" if site else "") + ". Код для входа будет приходить сюда, в этот чат.",
                    "☎️ Share your phone number with the button below — you can use it to sign in on the website"
                    + (f" {html.escape(site)}" if site else "") + ". Login codes will be sent to this chat.")
        self.track(chat, await self.bot.call(
            "sendMessage", chat_id=chat, text=text, parse_mode="HTML", disable_web_page_preview=True,
            reply_markup={"keyboard": [[{"text": T(u, "📱 Поделиться номером", "📱 Share phone number"),
                                         "request_contact": True}]], "resize_keyboard": True, "one_time_keyboard": True}))

    async def on_contact(self, msg, u):
        c = msg["contact"]
        chat = msg["chat"]["id"]
        if c.get("user_id") != msg["from"]["id"]:
            return await self.send(chat, T(u, "Отправьте, пожалуйста, <b>свой</b> номер — кнопкой «📱 Поделиться номером».",
                                           "Please send <b>your own</b> number with the “📱 Share phone number” button."))
        phone = core.normalize_phone(c.get("phone_number", ""))
        if not phone:
            return await self.send(chat, T(u, "Не удалось распознать номер.", "Could not recognize the number."))
        core.set_user_phone(u["id"], phone)
        self.track(chat, await self.bot.call("sendMessage", chat_id=chat, parse_mode="HTML", reply_markup={"remove_keyboard": True},
                            text=T(u, f"✅ Номер {core.fmt_phone(phone)} привязан. Теперь можно входить на сайт по нему.",
                                   f"✅ Number {core.fmt_phone(phone)} linked. You can now sign in on the website with it.")))
        if growth.trial_needs_phone():
            days = growth.grant_trial(self.reload(u), phone)
            if days:
                request_sync()
                await self.send(chat, T(u, f"🎁 Вам начислен бесплатный пробный период — {days} дн. Подписка уже работает.",
                                        f"🎁 You got a free trial — {days} days. The subscription is already active."))
        await self.send_menu(chat, u)

    async def send_login_code(self, chat_id, code: str, lang: str = "ru") -> bool:
        if not self.bot:
            return False
        u = {"lang": lang}
        try:
            res = await self.bot.call("sendMessage", chat_id=chat_id, parse_mode="HTML",
                                text=T(u, f"🔐 Код для входа на сайт: <code>{code}</code>\n\nДействует 5 минут. "
                                          "Никому его не сообщайте. Если вы не запрашивали код — просто проигнорируйте это сообщение.",
                                          f"🔐 Website login code: <code>{code}</code>\n\nValid for 5 minutes. "
                                          "Do not share it with anyone. If you did not request it, just ignore this message."))
            self.track(chat_id, res)
            return True
        except Exception as e:
            log.warning("login code %s: %s", chat_id, e)
            return False

    async def ask_promo(self, chat, u):
        if not self.sales_enabled() or (u and u.get("forever")):
            return await self.send_menu(chat, u)
        self.awaiting_promo.add(u["id"])
        await self.send(chat, T(u, "🎟 Отправьте промокод одним сообщением.", "🎟 Send the promo code in one message."),
                        {"inline_keyboard": [[{"text": T(u, "« Назад", "« Back"), "callback_data": "menu"}]]})

    async def apply_promo(self, chat, u, code: str):
        if not self.sales_enabled() or (u and u.get("forever")):
            return await self.send_menu(chat, u)
        code = code.strip()[:40]
        now = time.time()
        fails = [t for t in self.promo_fails.get(u["id"], []) if now - t < 3600]
        self.promo_fails[u["id"]] = fails
        if len(fails) >= 10:
            return await self.send(chat, T(u, "❌ Слишком много попыток. Попробуйте через час.",
                                           "❌ Too many attempts. Try again in an hour."))
        p = promo.find(code) if re.fullmatch(r"[\w\-]+", code) else None
        err = promo.check(p, u)
        if err:
            if err == "not_found":
                fails.append(now)
            ru, en = promo.ERR[err]
            return await self.send(chat, "❌ " + T(u, ru, en),
                                   {"inline_keyboard": [[{"text": T(u, "🎟 Другой промокод", "🎟 Another code"), "callback_data": "promo"},
                                                         {"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}]]})
        ex("UPDATE users SET promo_id=? WHERE id=?", (p["id"], u["id"]))
        plans = promo.plan_list(p)
        where = (", ".join(mword(u, m) for m in plans) if plans else T(u, "все тарифы", "all plans"))
        text = T(u, f"✅ Промокод <b>{html.escape(p['code'])}</b> применён: скидка <b>{p['discount']}%</b> ({where}).",
                    f"✅ Promo code <b>{html.escape(p['code'])}</b> applied: <b>{p['discount']}% off</b> ({where}).")
        if p["expires_at"]:
            text += T(u, f"\nДействует до {core.fmt_date(p['expires_at'])}.", f"\nValid until {core.fmt_date(p['expires_at'])}.")
        await self.send(chat, text)
        await self.send_tariffs(chat, self.reload(u))

    def active_promo(self, u) -> dict | None:
        p = promo.get(u.get("promo_id") or 0)
        if p and promo.check(p, u):
            ex("UPDATE users SET promo_id=0 WHERE id=?", (u["id"],))
            return None
        return p

    async def send_tariffs(self, chat, u=None):
        if not self.sales_enabled() or (u and u.get("forever")):
            return await self.send_menu(chat, u)
        u = self.reload(u)
        if u.get("forever"):
            return await self.send(chat, T(u, "♾ У вас бессрочная подписка — продлевать ничего не нужно.",
                                           "♾ You have a lifetime subscription — nothing to renew."), self.menu_kb(u))
        cfg = payments.load()
        methods = payments.enabled(cfg)
        p = self.active_promo(u)
        rows = []
        for m in payments.plan_months(cfg):
            parts, disc = [], False
            for meth in methods:
                base, cost = payments.quote(meth, m, p, cfg)
                if not base:
                    continue
                disc = disc or cost != base
                parts.append(T(u, "бесплатно", "free") if cost == 0 else payments.fmt(cost, payments.currency(meth, cfg)))
            label = f"{mword(u, m)} — " + " / ".join(dict.fromkeys(parts))
            if disc:
                label += f" (−{p['discount']}%)"
            rows.append([{"text": label, "callback_data": f"plan:{m}"}])
        if p:
            rows.append([{"text": T(u, f"✖ Убрать промокод {p['code']}", f"✖ Remove promo {p['code']}"), "callback_data": "unpromo"}])
        else:
            rows.append([{"text": T(u, "🎟 Ввести промокод", "🎟 Enter a promo code"), "callback_data": "promo"}])
        rows.append([{"text": T(u, "« Назад", "« Back"), "callback_data": "menu"}])
        names = ", ".join(T(u, *payments.METHOD_NAMES[m]) for m in methods) or "—"
        await self.send(chat, T(u, f"Выберите тариф.\nСпособы оплаты: {names}", f"Choose a plan.\nPayment methods: {names}"),
                        {"inline_keyboard": rows})

    def _offer(self, u, months: int, method: str):
        p = self.active_promo(u)
        if p and not promo.applies_to(p, months):
            p = None
        base, amount = payments.quote(method, months, p)
        return base, amount, p

    async def buy(self, chat, u, months: int):
        if not self.sales_enabled() or (u and u.get("forever")):
            return await self.send_menu(chat, u)
        u = self.reload(u)
        cfg = payments.load()
        methods = [m for m in payments.enabled(cfg) if payments.base_price(m, months, cfg)]
        if not methods:
            return await self.send(chat, T(u, "Тариф недоступен.", "This plan is not available."))
        base, amount, p = self._offer(u, months, methods[0])
        if base and amount == 0:
            return await self.activate_free(chat, u, months, p, methods[0])
        if len(methods) == 1:
            return await self.pay(chat, u, months, methods[0])
        rows = []
        for m in methods:
            _, a, _ = self._offer(u, months, m)
            rows.append([{"text": f"{T(u, *payments.METHOD_NAMES[m])} — {payments.fmt(a, payments.currency(m, cfg))}",
                          "callback_data": f"pay:{m}:{months}"}])
        rows.append([{"text": T(u, "« Назад", "« Back"), "callback_data": "buy"}])
        await self.send(chat, T(u, f"<b>{mword(u, months)}</b>. Выберите способ оплаты:",
                                f"<b>{mword(u, months)}</b>. Choose a payment method:"), {"inline_keyboard": rows})

    async def activate_free(self, chat, u, months, p, method="stars"):
        if method not in payments.enabled() or u.get("forever"):
            raise payments.PayError("Тариф недоступен.")
        cur = payments.currency(method)
        base = payments.base_price(method, months)
        await self.record_payment(chat, u["id"], months, 0, p["id"], "promo", cur,
                                  f"promo:{p['id']}:{u['id']}:{int(time.time())}", full_amount=base)

    def invoice_params(self, u, months: int, method: str) -> dict:
        cfg = payments.load()
        if not telegram_enabled() or method not in payments.enabled(cfg) or u.get("forever"):
            raise payments.PayError("Тариф недоступен.")
        base, amount, p = self._offer(u, months, method)
        if not base:
            raise payments.PayError("Тариф недоступен.")
        title = get_setting("panel_title", "VPN")
        desc = T(u, f"Подписка на {mword(u, months)}. Без лимита трафика, все серверы.",
                    f"{mword(u, months)} subscription. Unlimited traffic, all servers.")
        if p:
            desc += T(u, f" Промокод {p['code']}: −{p['discount']}%.", f" Promo {p['code']}: −{p['discount']}%.")
        prefix = "plan" if method == "stars" else "card"
        params = {"title": f"{title}: {mword(u, months)}"[:32], "description": desc[:255],
                  "payload": f"{prefix}:{months}:{u['id']}:{amount}:{p['id'] if p else 0}:{invoice_owner(u)}",
                  "currency": payments.currency(method, cfg), "prices": [{"label": mword(u, months), "amount": amount}]}
        if method == "card":
            c = cfg["card"]
            params["provider_token"] = c["token"]
            if c.get("receipt"):
                params.update(need_email=True, send_email_to_provider=True, provider_data=json.dumps({"receipt": {"items": [{
                    "description": params["title"], "quantity": "1.00",
                    "amount": {"value": f"{amount / 100:.2f}", "currency": params["currency"]}, "vat_code": 1}]}}))
        return params

    async def pay(self, chat, u, months: int, method: str):
        u = self.reload(u)
        if not telegram_enabled() or method not in payments.enabled() or u.get("forever"):
            return await self.send_menu(chat, u)
        base, amount, p = self._offer(u, months, method)
        if base and amount == 0:
            return await self.activate_free(chat, u, months, p, method)
        try:
            if method == "manual":
                return await self.send_manual(chat, u, payments.create_manual(u, months, amount, base, p))
            if method in payments.EXT:
                order = await asyncio.to_thread(payments.create_ext, method, u, months, amount, base, p,
                                                f"{get_setting('panel_title', 'VPN')}: {mword(u, months)}", chat,
                                                self.return_url(method))
                return await self.send(chat, T(u, f"💳 Счёт на <b>{payments.fmt(amount, 'RUB')}</b> ({mword(u, months)}) создан.\n"
                                                  "Оплатите по кнопке ниже — подписка продлится автоматически.",
                                                  f"💳 Invoice for <b>{payments.fmt(amount, 'RUB')}</b> ({mword(u, months)}) created.\n"
                                                  "Pay with the button below — the subscription renews automatically."),
                                       {"inline_keyboard": [[{"text": T(u, "💳 Оплатить", "💳 Pay"), "url": order["url"]}],
                                                            [{"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}]]})
            if method == "crypto":
                inv = await asyncio.to_thread(payments.create_crypto_invoice, u, months, amount, base, p,
                                              f"{get_setting('panel_title', 'VPN')}: {mword(u, months)}", self.username, chat)
                cur = payments.currency("crypto")
                return await self.send(chat, T(u, f"💎 Счёт на <b>{payments.fmt(amount, cur)}</b> ({mword(u, months)}) создан.\n"
                                                  "Оплатите в @CryptoBot в течение часа — подписка продлится автоматически.",
                                                  f"💎 Invoice for <b>{payments.fmt(amount, cur)}</b> ({mword(u, months)}) created.\n"
                                                  "Pay in @CryptoBot within an hour — the subscription renews automatically."),
                                       {"inline_keyboard": [[{"text": T(u, "💎 Оплатить", "💎 Pay"), "url": inv["url"]}],
                                                            [{"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}]]})
            ctx = UI_CTX.get()
            if ctx and ctx.get("edit"):
                await self._delete(chat, ctx.pop("edit"))
            self.track(chat, await self.bot.call("sendInvoice", chat_id=chat, **self.invoice_params(u, months, method)))
        except (payments.PayError, TelegramError, tg.TransportError) as e:
            log.warning("payment %s: %s", method, e)
            text = T(u, "❌ Не удалось создать счёт. Попробуйте другой способ оплаты или позже.",
                     "❌ Could not create the invoice. Try another payment method or later.")
            if u.get("tg_id") in self.admin_ids():
                text += "\n\n<i>" + T(u, "Причина (видна только администратору): ", "Reason (admins only): ") + html.escape(str(e)) + "</i>"
            await self.send(chat, text)
            await self.notify_admins(TA("⚠️ Ошибка оплаты ", "⚠️ Payment error ") + f"({method}): {html.escape(str(e))}")

    async def link_admin(self, chat, u, code: str):
        try:
            want = json.loads(get_setting("admin_link") or "{}")
        except ValueError:
            want = {}
        if want.get("code") and not hmac.compare_digest((code or "").upper(), str(want["code"])):
            want["fails"] = int(want.get("fails", 0)) + 1
            set_setting("admin_link", "" if want["fails"] >= 5 else json.dumps(want))
        if not code or not want.get("code") or time.time() > want.get("until", 0) \
                or not hmac.compare_digest(code.upper(), str(want["code"])):
            return await self.send(chat, T(u, "Код не подошёл или устарел. Получите новый в админке: Telegram-бот → «Подключить мой Telegram».",
                                           "The code is wrong or expired. Get a new one in the admin panel: Telegram bot → “Link my Telegram”."))
        ids = self.admin_ids() | {int(chat)}
        set_setting("admin_tg_ids", ", ".join(str(i) for i in sorted(ids)))
        set_setting("admin_link", "")
        await self.send(chat, T(u, "✅ Этот Telegram подключён к уведомлениям администратора: оплаты, переводы, новые пользователи, ошибки.",
                                "✅ This Telegram now receives admin notifications: payments, transfers, new users, errors."))

    async def send_manual(self, chat, u, order: dict):
        await self.send(chat, payments.manual_text(order, L(u)), {"inline_keyboard": [
            [{"text": T(u, "✅ Я оплатил", "✅ I have paid"), "callback_data": f"mp:{order['id']}"}],
            [{"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}]]})

    async def manual_claim(self, chat, u, oid: int):
        o = q1("SELECT * FROM manual_payments WHERE id=? AND user_id=?", (oid, u["id"]))
        if not o or not ex_count("UPDATE manual_payments SET status='claimed', claimed=? "
                                 "WHERE id=? AND user_id=? AND status='new'", (time.time(), oid, u["id"])):
            return await self.send(chat, T(u, "Эта заявка уже обработана.", "This request has already been processed."))
        await self.send(chat, T(u, "⏳ Спасибо! Заявка отправлена администратору — подписка продлится после проверки оплаты.",
                                "⏳ Thank you! Your request was sent to the administrator — the subscription renews once the payment is checked."),
                        self.menu_kb(u))
        who = html.escape(u["name"] or "") + (f" @{html.escape(u['tg_username'])}" if u.get("tg_username") else "")
        code_line = (TA("\n🔑 Код в комментарии к переводу: ", "\n🔑 Code in the payment comment: ") + f"<code>{o['code']}</code>") \
            if o.get("code") else (TA("\nВ комментарии — номер заказа: ", "\nThe comment holds the order number: ") + f"<code>{oid}</code>")
        await self.notify_admins(
            TA("🏦 Перевод: заказ №", "🏦 Transfer: order #") + f"{oid} — {who}, {mword(None, o['months'])}, "
            f"<b>{payments.fmt(o['amount'], o['currency'])}</b>" + code_line + "\n"
            + TA("Сверьте поступление в банке.", "Check the incoming payment in your bank."),
            {"inline_keyboard": [[{"text": TA("✅ Подтвердить", "✅ Confirm"), "callback_data": f"mpa:ok:{oid}"},
                                  {"text": TA("❌ Отклонить", "❌ Reject"), "callback_data": f"mpa:no:{oid}"}]]})

    async def manual_decide(self, oid: int, approve: bool, by: str) -> str:
        o = q1("SELECT * FROM manual_payments WHERE id=?", (oid,))
        if not o or o["status"] not in ("new", "claimed"):
            return ""
        u = q1("SELECT * FROM users WHERE id=?", (o["user_id"],))
        if approve:
            recorded = await self.record_payment((u or {}).get("tg_id"), o["user_id"], o["months"], o["amount"],
                                                 o["promo_id"], "manual", o["currency"], f"manual:{oid}",
                                                 source="manual", source_args=(by[:60], oid), full_amount=o["full_amount"])
            return "confirmed" if recorded else ""
        if not ex_count("UPDATE manual_payments SET status='rejected', decided_by=? WHERE id=? AND status IN ('new','claimed')",
                        (by[:60], oid)):
            return ""
        if u and u.get("tg_id"):
            sup = (get_setting("support") or "").strip()
            await self.notify(u["tg_id"], (T(u, f"❌ Перевод с кодом {o['code']} не найден.", f"❌ The transfer with code {o['code']} was not found.") if o.get("code")
                               else T(u, f"❌ Оплата по заказу №{oid} не найдена.", f"❌ Payment for order #{oid} was not found."))
                              + (T(u, " Напишите в поддержку: ", " Contact support: ") + html.escape(sup) if sup else ""))
        return "rejected"

    def return_url(self, provider: str) -> str:
        # Never disclose a subscription token or a private cabinet path to a provider.
        try:
            url = urlsplit(core.public_url())
            if (url.scheme == "https" and url.hostname and url.username is None
                    and not re.search(r"[\\\s]", url.netloc)):
                host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
                port = f":{url.port}" if url.port else ""
                return f"https://{host}{port}/payment/return"
        except ValueError:
            pass
        if telegram_enabled() and self.username:
            return f"https://t.me/{self.username}"
        if provider == "yoomoney":
            return ""
        raise payments.PayError("Укажите публичный HTTPS-адрес панели для возврата после оплаты.")

    async def invoice_link(self, u, months: int, method: str) -> str:
        u = self.reload(u)
        if method not in payments.enabled() or u.get("forever"):
            raise payments.PayError("Тариф недоступен.")
        if (not telegram_enabled() or not self.bot) and method not in payments.EXT:
            raise payments.PayError("Бот не запущен")
        base, amount, p = self._offer(u, months, method)
        if not base:
            raise payments.PayError("Тариф недоступен.")
        if amount == 0:
            raise payments.PayError("free")
        if method == "crypto":
            inv = await asyncio.to_thread(payments.create_crypto_invoice, u, months, amount, base, p,
                                          f"{get_setting('panel_title', 'VPN')}: {mword(u, months)}", self.username, u.get("tg_id"))
            return inv["url"]
        if method in payments.EXT:
            order = await asyncio.to_thread(payments.create_ext, method, u, months, amount, base, p,
                                            f"{get_setting('panel_title', 'VPN')}: {mword(u, months)}", u.get("tg_id"),
                                            self.return_url(method))
            return order["url"]
        if method == "manual":
            if not u.get("tg_id"):
                raise payments.PayError("Бот не запущен")
            await self.send_manual(u["tg_id"], u, payments.create_manual(u, months, amount, base, p))
            return f"https://t.me/{self.username}"
        return await self.bot.call("createInvoiceLink", **self.invoice_params(u, months, method))

    async def send_status(self, chat, u, note: str = ""):
        u = self.reload(u)
        used = core.fmt_bytes(u["used_up"] + u["used_down"])
        limit = core.fmt_bytes(u["traffic_limit"]) if u["traffic_limit"] else T(u, "без ограничений", "unlimited")
        text = T(u, f"<b>Моя подписка</b>\n\nСтатус: <b>{core.status_text(u, 'ru')}</b>\n"
                    f"Действует до: <b>{core.expires_text(u, 'ru')}</b>\nТрафик: <b>{used}</b> (лимит: {limit})\n",
                    f"<b>My subscription</b>\n\nStatus: <b>{core.status_text(u, 'en')}</b>\n"
                    f"Valid until: <b>{core.expires_text(u, 'en')}</b>\nTraffic: <b>{used}</b> (limit: {limit})\n")
        if core.public_url():
            text += (T(u, "\nСтраница подписки:\n", "\nSubscription page:\n") + html.escape(core.user_page_url(u)) +
                     T(u, "\n\nСсылка подписки (Happ, INCY):\n", "\n\nSubscription link (Happ, INCY):\n") + f"<code>{html.escape(core.sub_url(u))}</code>")
        text = note + text
        kb = self.menu_kb(u)
        if not any(b.get("callback_data") == "regen" for row in kb["inline_keyboard"] for b in row):
            kb["inline_keyboard"].insert(0, [{"text": botui.label({"id": "regen"}, L(u)), "callback_data": "regen"}])
        await self.send(chat, text, kb)

    async def ask_regen(self, chat, u):
        text = T(u, "🔄 <b>Перевыпустить ссылки?</b>\n\nБудут выпущены новая ссылка подписки и новая личная страница. "
                    "Старые перестанут работать — используйте это, если ссылка попала к посторонним.\n\n"
                    "После перевыпуска добавьте подписку в Happ или INCY заново.",
                 "🔄 <b>Reissue links?</b>\n\nA new subscription link and a new personal page will be issued. "
                    "The old ones will stop working — use this if your link has leaked.\n\n"
                    "After reissuing, add the subscription to Happ or INCY again.")
        await self.send(chat, text, {"inline_keyboard": [
            [{"text": T(u, "✅ Перевыпустить", "✅ Reissue"), "callback_data": "regen:ok"}],
            [{"text": T(u, "◀️ Отмена", "◀️ Cancel"), "callback_data": "menu"}]]})

    async def do_regen(self, chat, u):
        now = time.time()
        last = self.regen_at.get(u["id"], 0)
        if now - last < 300:
            wait = int((300 - (now - last)) // 60) + 1
            return await self.send(chat, T(u, f"⏳ Ссылки уже перевыпускались. Повторить можно через {wait} мин.",
                                           f"⏳ Links were just reissued. Try again in {wait} min."), self.menu_kb(u))
        self.regen_at[u["id"]] = now
        core.regen_user(u["id"])
        request_sync()
        log.info("user %s reissued links via bot", u["id"])
        await self.send_status(chat, u, T(u, "✅ Ссылки перевыпущены. Старые больше не работают — добавьте подписку в приложение заново.\n\n",
                                          "✅ Links reissued. The old ones no longer work — add the subscription to the app again.\n\n"))

    async def send_help(self, chat, u):
        await self.send(chat, self.text("help", u), self.menu_kb(u))

    async def send_custom(self, chat, u, bid: str):
        b = next((x for x in botui.load()["buttons"] if x["id"] == bid and x.get("type") == "text"), None)
        if not b:
            return await self.send_menu(chat, u)
        raw = b.get("text_en" if L(u) == "en" else "text_ru") or b.get("text_ru") or b.get("text_en")
        await self.send(chat, botui.render(raw, self.values(u)), self.menu_kb(u))

    async def on_callback(self, cq):
        u = self.ensure_user(cq["from"])
        chat = cq["message"]["chat"]["id"]
        data = cq.get("data", "")
        if data != "promo":
            self.awaiting_promo.discard(u["id"])
        if data == "buy":
            await self.send_tariffs(chat, u)
        elif data == "me":
            await self.send_status(chat, u)
        elif data == "regen":
            await self.ask_regen(chat, u)
        elif data == "regen:ok":
            await self.do_regen(chat, u)
        elif data == "help":
            await self.send_help(chat, u)
        elif data == "phone":
            await self.ask_phone(chat, u)
        elif data == "promo":
            await self.ask_promo(chat, u)
        elif data == "unpromo":
            ex("UPDATE users SET promo_id=0 WHERE id=?", (u["id"],))
            await self.send_tariffs(chat, u)
        elif data.startswith("lang:"):
            lang = "en" if data.endswith("en") else "ru"
            ex("UPDATE users SET lang=? WHERE id=?", (lang, u["id"]))
            await self.send_menu(chat, u)
        elif data == "menu":
            await self.send_menu(chat, u)
        elif data.startswith("c_"):
            await self.send_custom(chat, u, data)
        elif data.startswith("plan:"):
            await self.buy(chat, u, int(data.split(":")[1]))
        elif data.startswith("mp:"):
            await self.manual_claim(chat, u, int(data[3:]))
        elif data.startswith("mpa:"):
            _, act, oid = data.split(":")
            if cq["from"]["id"] not in self.admin_ids():
                return
            st = await self.manual_decide(int(oid), act == "ok", "tg:" + str(cq["from"]["id"]))
            res = {"confirmed": TA("✅ Подтверждено", "✅ Confirmed"), "rejected": TA("❌ Отклонено", "❌ Rejected")}.get(
                st, TA("Заявка уже обработана", "Already processed"))
            try:
                await self.bot.call("editMessageReplyMarkup", chat_id=chat, message_id=cq["message"]["message_id"],
                                    reply_markup={"inline_keyboard": [[{"text": res, "callback_data": "noop"}]]})
            except Exception:
                await self.notify(chat, res)
        elif data.startswith("pay:"):
            _, method, m = data.split(":")
            if method in payments.enabled():
                await self.pay(chat, u, int(m), method)
        elif data == "ref":
            await self.send_ref(chat, u)
        elif data == "dev":
            await self.send_devices(chat, u)
        elif data.startswith("devdel:"):
            devices.remove(u["id"], int(data[7:]))
            await self.send_devices(chat, u, T(u, "✅ Устройство отвязано.\n\n", "✅ Device unlinked.\n\n"))
        elif data == "mtp":
            await self.send_mtproxy(chat, u)
        elif data.startswith("churn:"):
            if growth.save_churn(u, data[6:]):
                await self.send(chat, T(u, "Спасибо за ответ! Будем рады видеть вас снова.",
                                        "Thanks for your answer! We'd be glad to see you again."), self.menu_kb(u))

    async def send_ref(self, chat, u):
        if not self.sales_enabled():
            return await self.send_menu(chat, u)
        link = growth.ref_link(self.username, u)
        st = growth.ref_stats(u["id"])
        days = growth._int("ref_days", 7)
        extra = growth._int("ref_new_days", 0)
        text = T(u, f"👥 <b>Пригласите друга</b>\n\nОтправьте ему ссылку. Когда друг оплатит подписку, вы получите <b>+{days} дн.</b>"
                    + (f", а он — <b>+{extra} дн.</b>" if extra else "") + f"\n\n{html.escape(link)}\n\n"
                    f"Приглашено: {st['invited']}, оплатили: {st['paid']}, начислено: {st['days']} дн.",
                 f"👥 <b>Invite a friend</b>\n\nSend them the link. When your friend pays, you get <b>+{days} days</b>"
                    + (f" and they get <b>+{extra} days</b>" if extra else "") + f".\n\n{html.escape(link)}\n\n"
                    f"Invited: {st['invited']}, paid: {st['paid']}, earned: {st['days']} days.")
        share = "https://t.me/share/url?url=" + __import__("urllib.parse").parse.quote(link, safe="")
        await self.send(chat, text, {"inline_keyboard": [[{"text": T(u, "📤 Поделиться", "📤 Share"), "url": share}],
                                                         [{"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}]]})

    async def send_devices(self, chat, u, note: str = ""):
        lst = devices.list_for(u["id"])
        lim = devices.limit_for(u)
        head = T(u, f"📱 <b>Мои устройства</b>: {len(lst)}" + (f" из {lim}" if lim else ""),
                 f"📱 <b>My devices</b>: {len(lst)}" + (f" of {lim}" if lim else ""))
        rows, lines = [], []
        for i, d in enumerate(lst, 1):
            name = " ".join(x for x in (d["model"], d["os"]) if x).strip() or T(u, "Устройство", "Device")
            lines.append(f"{i}. {html.escape(name)} — {core.fmt_date(d['last_seen'])}")
            rows.append([{"text": T(u, f"✖ Отвязать №{i}", f"✖ Unlink #{i}"), "callback_data": f"devdel:{d['id']}"}])
        body = "\n".join(lines) if lines else T(u, "Пока нет привязанных устройств. Устройство привязывается при обновлении подписки в Happ.",
                                                 "No linked devices yet. A device is linked when it updates the subscription in Happ.")
        hint = T(u, "\n\nОтвяжите старое устройство, чтобы подключить новое.", "\n\nUnlink an old device to connect a new one.") if lst else ""
        rows.append([{"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}])
        await self.send(chat, note + head + "\n\n" + body + hint, {"inline_keyboard": rows})

    async def send_mtproxy(self, chat, u):
        links = core.mt_links(self.reload(u))
        if not links:
            return await self.send(chat, T(u, "Прокси доступен при активной подписке.", "The proxy is available with an active subscription."),
                                   self.menu_kb(u))
        text = T(u, "📨 <b>Прокси для Telegram</b>\n\nНажмите кнопку — Telegram сам добавит прокси. VPN для этого не нужен.",
                 "📨 <b>Telegram proxy</b>\n\nTap a button — Telegram adds the proxy itself. No VPN needed.")
        rows = [[{"text": f"{x['flag']} {x['name']}", "url": x["url"]}] for x in links]
        rows.append([{"text": T(u, "« Меню", "« Menu"), "callback_data": "menu"}])
        await self.send(chat, text, {"inline_keyboard": rows})

    @staticmethod
    def parse_payload(payload: str):
        parts = payload.split(":")
        method = {"plan": "stars", "card": "card", "cr": "crypto"}[parts[0]]
        months, uid, amount = int(parts[1]), int(parts[2]), int(parts[3])
        pid = int(parts[4]) if len(parts) > 4 else 0
        return method, months, uid, amount, pid

    async def on_pre_checkout(self, pq):
        ok, err = True, None
        try:
            method, months, uid, amount, pid = self.parse_payload(pq["invoice_payload"])
            u = q1("SELECT * FROM users WHERE id=?", (uid,))
            base = payments.base_price(method, months)
            p = promo.get(pid) if pid else None
            identity = pq["invoice_payload"].split(":")[5:]
            if not u or (identity != [invoice_owner(u)] if identity else u["tg_id"] != pq["from"]["id"]):
                ok, err = False, "User not found, press /start / Пользователь не найден, нажмите /start."
            elif method not in payments.enabled() or pq.get("currency") != payments.currency(method):
                ok, err = False, T(u, "Этот способ оплаты отключён — откройте тарифы заново.",
                                   "This payment method is disabled — open the plans again.")
            elif pid and (not p or promo.check(p, u, months)):
                ok, err = False, T(u, "Промокод больше не действует — откройте тарифы заново.",
                                   "The promo code is no longer valid — open the plans again.")
            elif not base or promo.price(base, p, months) != amount or pq["total_amount"] != amount:
                ok, err = False, T(u, "Цена изменилась, откройте тарифы заново.", "The price has changed, open the plans again.")
        except Exception:
            ok, err = False, "Invalid invoice / Некорректный счёт."
        params = {"pre_checkout_query_id": pq["id"], "ok": ok}
        if err:
            params["error_message"] = err
        await self.bot.call("answerPreCheckoutQuery", **params)

    async def on_paid(self, msg):
        sp = msg["successful_payment"]
        method, months, uid, _, pid = self.parse_payload(sp["invoice_payload"])
        cur = sp.get("currency")
        if method == "crypto" or cur != ("XTR" if method == "stars" else payments.currency(method)):
            log.warning("payment ignored: method %s currency %s", method, cur)
            return
        charge = sp.get("telegram_payment_charge_id", "")
        await self.record_payment(msg["chat"]["id"], uid, months, sp["total_amount"], pid, method, cur, charge,
                                  identity=sp["invoice_payload"].split(":")[5:])

    async def record_payment(self, chat, uid, months, total, pid, method, cur, charge, *,
                             source=None, source_args=(), full_amount=None, identity=None) -> bool:
        if not charge:
            return False
        with transaction():
            user = q1("SELECT * FROM users WHERE id=?", (uid,))
            if (q1("SELECT id FROM payments WHERE tg_charge_id=?", (charge,))
                    or q1("SELECT id FROM payment_reviews WHERE charge=?", (charge,))):
                return False
            uncertain = not user
            if user and identity is not None:
                uncertain = identity != [invoice_owner(user)] if identity else user["tg_id"] != chat
            if source:
                table = {"manual": "manual_payments", "crypto": "crypto_invoices", "external": "ext_payments"}[source]
                order = q1(f"SELECT user_id,created FROM {table} WHERE id=?", (source_args[-1],))
                if not order or order["user_id"] != uid:
                    return False
                if user and order["created"] and order["created"] < (user["created"] or 0):
                    uncertain = True
            if uncertain:
                if method == "promo":
                    return False
                if source:
                    if not ex_count(ORDER_CONFIRMATION[source], source_args):
                        return False
                    ex(f"UPDATE {table} SET status='review' WHERE id=?", (source_args[-1],))
                ex("INSERT INTO payment_reviews(user_id,charge,amount,currency,method,created) VALUES(?,?,?,?,?,?)",
                   (uid, charge, total, cur, method, time.time()))
                log.warning("Payment requires manual review for user %s (%s)", uid, method)
                return False
            if method == "promo" and promo.check(promo.get(pid), user, months):
                return False
            if source and not ex_count(ORDER_CONFIRMATION[source], source_args):
                return False
            base = full_amount or payments.base_price(method, months) or total
            pay_id = ex("INSERT INTO payments(user_id,tg_charge_id,months,amount,created,promo_id,full_amount,method,currency)"
                        " VALUES(?,?,?,?,?,?,?,?,?)", (uid, charge, months, total, time.time(), pid, base, method, cur))
            p = promo.get(pid) if pid else None
            if p:
                promo.record_use(p, uid, pay_id, months, total, base, cur)
            core.extend_user(uid, months * 30)
            ex("UPDATE users SET suspended_until=0 WHERE id=?", (uid,))
            referral_messages = growth.payment_bonus(user, total)
        request_sync()
        for recipient, message in referral_messages:
            await self.notify(recipient, message)
        await self.notify_payment(chat, uid, months, total, p, cur)
        return True

    async def on_ext_paid(self, row: dict) -> bool:
        u = q1("SELECT tg_id FROM users WHERE id=?", (row["user_id"],))
        return await self.record_payment(row["chat_id"] or (u or {}).get("tg_id"), row["user_id"], row["months"],
                                         row["amount"], row["promo_id"], row["provider"], row["currency"],
                                         f"{row['provider']}:{row['ext_id'] or row['id']}",
                                         source="external", source_args=(row["id"],), full_amount=row["full_amount"])

    async def on_crypto_paid(self, row: dict) -> bool:
        u = q1("SELECT tg_id FROM users WHERE id=?", (row["user_id"],))
        return await self.record_payment(row["chat_id"] or (u or {}).get("tg_id"), row["user_id"], row["months"],
                                         row["amount"], row["promo_id"], "crypto", row["currency"],
                                         f"crypto:{row['invoice_id']}",
                                         source="crypto", source_args=(row["id"],), full_amount=row["full_amount"])

    async def notify_payment(self, chat, uid: int, months: int, amount: int, p, cur: str):
        u = q1("SELECT * FROM users WHERE id=?", (uid,))
        if not u:
            return
        if chat:
            head = T(u, "✅ Оплата получена!", "✅ Payment received!") if amount else T(u, "✅ Подписка активирована по промокоду!", "✅ Subscription activated with a promo code!")
            try:
                await self._send(chat, f"{head} " + T(u, "Подписка активна до ", "Subscription active until ") +
                                 f"<b>{core.expires_text(u, L(u))}</b>.")
                await self.send_status(chat, u)
            except Exception as e:
                log.warning("notify payer: %s", e)
        promo_txt = f" ({TA('промокод', 'promo')} {p['code']}, −{p['discount']}%)" if p else ""
        await self.notify_admins(
            TA("💰 Оплата: ", "💰 Payment: ") + f"{html.escape(u['name'] or str(u['tg_id']))} — "
            f"{MONTHS[get_setting('lang', 'ru') if get_setting('lang', 'ru') in MONTHS else 'ru'].get(months, months)} "
            + TA("за", "for") + f" {payments.fmt(amount, cur)}{promo_txt}")


manager = BotManager()
