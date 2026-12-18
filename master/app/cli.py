import argparse
import secrets
import string
import sys

from . import core
from .legacy_http import active_url, supplemental_address
from .db import admin_source, ex, get_setting, init_db, q1, set_setting, transaction

ALPH = string.ascii_letters + string.digits


def rnd(n: int, alphabet=ALPH) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def panel_url() -> str:
    pub = core.public_url()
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
    i.add_argument("--listen", default="127.0.0.1", choices=["127.0.0.1"])
    i.add_argument("--public-url", required=True)
    i.add_argument("--lang", default="")
    sl = sub.add_parser("set-lang")
    sl.add_argument("lang", choices=["ru", "en"])
    sub.add_parser("info")
    sub.add_parser("ip-http").add_argument("--confirm", action="store_true", required=True)
    sub.add_parser("admin-access")
    sub.add_parser("admin-allow").add_argument("networks", nargs="+")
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

    try:
        source = admin_source() if a.cmd != "admin-allow" else "local"
    except ValueError as exc:
        ap.error(str(exc))
    init_db(source)
    if a.cmd in ("init", "set-url"):
        url = (a.public_url if a.cmd == "init" else a.url).rstrip("/")
        port = a.port if a.cmd == "init" else get_setting("web_port")
        unchanged = a.cmd == "set-url" and url and url == active_url()
        if not unchanged and not url.startswith("https://") and url != f"http://127.0.0.1:{port}":
            ap.error("HTTPS required for public URLs")
    if a.cmd == "init":
        with transaction():
            set_setting("legacy_http", "0")
            set_setting("ip_https", "")
            set_setting("web_port", a.port)
            set_setting("listen_host", a.listen)
            set_setting("public_url", url)
        if a.lang in ("ru", "en"):
            set_setting("lang", a.lang)
        if not get_setting("web_path"):
            set_setting("web_path", rnd(14))
        if q1("SELECT id FROM admins"):
            print(T("Панель уже инициализирована. Адрес: ", "Panel already initialized. URL: ") + panel_url())
            return
        print_creds(*new_admin())
    elif a.cmd == "ip-http":
        if not get_setting("ip_https"):
            ap.error("IP HTTPS is not active")
        from .ip_https import _set_mode
        _set_mode("")
        print(T("Выбран HTTP без шифрования. Выполните systemctl restart hidevp-panel",
                "Unencrypted HTTP selected. Run systemctl restart hidevp-panel"))
    elif a.cmd == "admin-allow":
        import ipaddress
        if a.networks in (["local"], ["public"]):
            value = a.networks[0]
        else:
            try:
                value = " ".join(str(ipaddress.ip_network(x)) for x in a.networks)
            except ValueError as exc:
                ap.error(str(exc))
        set_setting("admin_allow", value)
        print("Admin access: " + value)
    elif a.cmd in ("info", "admin-access"):
        print("Admin access: " + get_setting("admin_allow", "local"))
        print(T("Изменить доверенные адреса через SSH: ", "Change trusted addresses over SSH: ")
              + "hidevp-panel admin-allow IP [CIDR ...]")
        if a.cmd == "admin-access":
            return
        if panel_url().startswith("http://127.0.0.1:"):
            port = get_setting("web_port")
            extra = supplemental_address(int(port))
            if extra:
                scheme = "https" if extra[0] == get_setting("ip_https") else "http"
                print(T("Дополнительный адрес из конфигурации: ", "Additional configured address: ")
                      + f"{scheme}://{extra[0]}:{port}/{get_setting('web_path')}/")
            print(f"SSH: ssh -N -L {port}:127.0.0.1:{port} user@server")
        a1 = q1("SELECT username FROM admins")
        print(T("Панель управления: ", "Control panel: ") + panel_url())
        print(T("Логин: ", "Login: ") + (a1["username"] if a1 else "—"))
        print(T("Порт (внутренний): ", "Port (internal): ") + get_setting("web_port"))
    elif a.cmd == "reset-admin":
        print_creds(*new_admin())
    elif a.cmd == "set-port":
        if not 1 <= a.port <= 65535:
            print("Порт должен быть от 1 до 65535"); return 1
        with transaction():
            old = get_setting("web_port")
            pub = get_setting("public_url")
            if active_url() or pub == f"http://127.0.0.1:{old}":
                set_setting("public_url", pub.rsplit(":", 1)[0] + ":" + str(a.port))
            set_setting("web_port", a.port)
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
                     ("listen", get_setting("listen_host", "127.0.0.1")), ("path", get_setting("web_path")),
                     ("title", get_setting("panel_title")), ("lang", get_setting("lang", "ru"))):
            print(f"{k}={v}")
    elif a.cmd == "set-url":
        with transaction():
            if not unchanged:
                set_setting("ip_https", "")
            if not unchanged and get_setting("legacy_http") == "1":
                set_setting("legacy_http", "0")
                set_setting("listen_host", "127.0.0.1")
            set_setting("public_url", url)
        print("Публичный адрес: " + a.url)


if __name__ == "__main__":
    sys.exit(main())
