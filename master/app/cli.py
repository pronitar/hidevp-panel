import argparse
import secrets
import string
import sys

from . import core
from .db import ex, get_setting, init_db, q1, set_setting

ALPH = string.ascii_letters + string.digits


def rnd(n: int, alphabet=ALPH) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def panel_url() -> str:
    pub = get_setting("public_url").rstrip("/")
    return f"{pub}/{get_setting('web_path')}/"


def new_admin():
    login = "admin_" + rnd(6, string.ascii_lowercase + string.digits)
    pw = rnd(16)
    ex("DELETE FROM admins")
    ex("DELETE FROM sessions")
    ex("INSERT INTO admins(username, pass_hash) VALUES(?,?)", (login, core.hash_password(pw)))
    return login, pw


def T(ru, en):
    return en if get_setting("lang", "ru") == "en" else ru


def print_creds(login, pw):
    line = "=" * 64
    print(line)
    print(T("  Панель управления: ", "  Control panel: ") + panel_url())
    print(T("  Логин:  ", "  Login:    ") + login)
    print(T("  Пароль: ", "  Password: ") + pw)
    print(line)
    print(T("  Сохраните эти данные! Пароль больше нигде не показывается.", "  Save these credentials! The password is not shown anywhere else."))
    print(T("  Забыли: hidevp → Изменить данные → Сгенерировать новые", "  Forgot: hidevp → Change credentials → Generate new"))
    print(line)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hidevp-panel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--port", type=int, required=True)
    i.add_argument("--listen", default="0.0.0.0")
    i.add_argument("--public-url", required=True)
    i.add_argument("--lang", default="")
    sl = sub.add_parser("set-lang")
    sl.add_argument("lang", choices=["ru", "en"])
    sub.add_parser("info")
    sub.add_parser("reset-admin")
    sp = sub.add_parser("set-port")
    sp.add_argument("port", type=int)
    pp = sub.add_parser("set-path")
    pp.add_argument("path", nargs="?", default="")
    sa = sub.add_parser("set-admin")
    sa.add_argument("--login", default="")
    sa.add_argument("--password", default="")
    st = sub.add_parser("set-title")
    st.add_argument("title")
    sub.add_parser("get")
    ss = sub.add_parser("set-stub")
    ss.add_argument("state", choices=["on", "off"])
    ss.add_argument("--kind", default="")
    pu = sub.add_parser("set-url")
    pu.add_argument("url")
    a = ap.parse_args(argv)

    init_db()
    if a.cmd == "init":
        set_setting("web_port", a.port)
        set_setting("listen_host", a.listen)
        set_setting("public_url", a.public_url.rstrip("/"))
        if a.lang in ("ru", "en"):
            set_setting("lang", a.lang)
        if not get_setting("web_path"):
            set_setting("web_path", rnd(14))
        if q1("SELECT id FROM admins"):
            print(T("Панель уже инициализирована. Адрес: ", "Panel already initialized. URL: ") + panel_url())
            return
        print_creds(*new_admin())
    elif a.cmd == "info":
        a1 = q1("SELECT username FROM admins")
        print(T("Панель управления: ", "Control panel: ") + panel_url())
        print(T("Логин: ", "Login: ") + (a1["username"] if a1 else "—"))
        print(T("Порт (внутренний): ", "Port (internal): ") + get_setting("web_port"))
    elif a.cmd == "reset-admin":
        print_creds(*new_admin())
    elif a.cmd == "set-port":
        if not 1 <= a.port <= 65535:
            print("Порт должен быть от 1 до 65535"); return 1
        old = get_setting("web_port")
        set_setting("web_port", a.port)
        pub = get_setting("public_url")
        if get_setting("listen_host", "0.0.0.0") != "127.0.0.1" and pub.endswith(":" + old):
            set_setting("public_url", pub[: -len(old)] + str(a.port))
        print(T("Порт изменён. Адрес панели: ", "Port changed. Panel URL: ") + panel_url())
    elif a.cmd == "set-path":
        path = a.path.strip("/ ") or rnd(14)
        if not all(c in ALPH + "-_" for c in path) or len(path) < 4:
            print("Путь: латинские буквы, цифры, - и _, не короче 4 символов"); return 1
        set_setting("web_path", path)
        print(T("Новый адрес панели: ", "New panel URL: ") + panel_url())
    elif a.cmd == "set-admin":
        adm = q1("SELECT * FROM admins")
        if not adm:
            print("Администратор не создан. Выполните: hidevp-panel reset-admin"); return 1
        login = a.login.strip() or adm["username"]
        if a.password and len(a.password) < 8:
            print("Пароль должен быть не короче 8 символов"); return 1
        ex("UPDATE admins SET username=?, pass_hash=? WHERE id=?",
           (login, core.hash_password(a.password) if a.password else adm["pass_hash"], adm["id"]))
        if a.password:
            ex("DELETE FROM sessions")
        print(T("Логин: ", "Login: ") + login + (T("\nПароль изменён", "\nPassword changed") if a.password else ""))
    elif a.cmd == "set-stub":
        set_setting("stub_on", "1" if a.state == "on" else "0")
        if a.kind in ("personal", "construction", "studio"):
            set_setting("stub_kind", a.kind)
        if a.state == "on" and not get_setting("cabinet_path"):
            set_setting("cabinet_path", "c-" + rnd(8).lower())
        pub = get_setting("public_url")
        if a.state == "on":
            print(T("Главная страница — сайт-заглушка. Личный кабинет пользователей: ",
                    "The home page is now a stub site. User cabinet: ") + f"{pub}/{get_setting('cabinet_path')}")
        else:
            print(T("Сайт-заглушка выключен", "Stub site disabled"))
    elif a.cmd == "set-lang":
        set_setting("lang", a.lang)
        print("Language: " + a.lang)
    elif a.cmd == "set-title":
        title = a.title.strip()
        try:
            title.encode("utf-8")
        except UnicodeEncodeError:
            print(T("Название должно быть в кодировке UTF-8. Проверьте настройки терминала и повторите ввод.",
                    "The name must be encoded in UTF-8. Check your terminal settings and try again."), file=sys.stderr)
            return 1
        title = title[:40]
        set_setting("panel_title", title)
        print(T("Название сервиса: ", "Service name: ") + title)
    elif a.cmd == "get":
        a1 = q1("SELECT username FROM admins")
        for k, v in (("url", panel_url()), ("public_url", get_setting("public_url")),
                     ("login", a1["username"] if a1 else ""), ("port", get_setting("web_port")),
                     ("listen", get_setting("listen_host", "0.0.0.0")), ("path", get_setting("web_path")),
                     ("title", get_setting("panel_title")), ("lang", get_setting("lang", "ru"))):
            print(f"{k}={v}")
    elif a.cmd == "set-url":
        set_setting("public_url", a.url.rstrip("/"))
        print("Публичный адрес: " + a.url)


if __name__ == "__main__":
    sys.exit(main())
