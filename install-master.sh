#!/usr/bin/env bash
set -euo pipefail
HV_LANG="${HV_LANG:-$(cat /opt/hidevp-panel/lang 2>/dev/null || echo ru)}"
m() { [ "$HV_LANG" = en ] && printf '%s' "$2" || printf '%s' "$1"; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${HV_STAGED:-}" ] && [ "$(id -u)" -eq 0 ]; then
  HV_STAGED=$(mktemp -d /var/tmp/hidevp-inst.XXXXXX)
  cp -r "$SRC/." "$HV_STAGED/"
  export HV_STAGED HV_ORIG_SRC="$SRC"
  exec bash "$HV_STAGED/$(basename "${BASH_SOURCE[0]}")" "$@"
fi
[ -n "${HV_STAGED:-}" ] && trap 'rm -rf "$HV_STAGED"' EXIT
DEST=/opt/hidevp-panel/master
NGINX_SITE=hidevp-panel
DOMAIN="${DOMAIN:-}"

[ "$(id -u)" -eq 0 ] || { echo "$(m "Запустите от root: sudo bash $0" "Run as root: sudo bash $0")"; exit 1; }
command -v apt-get >/dev/null || { echo "$(m "Нужна Ubuntu 22.04+/Debian 11+" "Ubuntu 22.04+/Debian 11+ required")"; exit 1; }

say()  { echo -e "\n>>> $*"; }
die()  { echo -e "\n!!! $*" >&2; exit 1; }
port_busy() { ss -ltnH "( sport = :$1 )" | grep -q .; }
free_port() { local p; while :; do p=$(shuf -i 20000-60000 -n 1); port_busy "$p" || { echo "$p"; return; }; done; }

progress() { if [ -n "${HV_PROGRESS:-}" ]; then echo "@@P master $1"; fi; }
need_pkgs() { local p; for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || return 0; done; return 1; }

# Upgrade logs created by older releases may contain connection details.
for update_log in /var/log/hidevp-update.log /var/log/hidevp-node-update.log; do
  if [ -f "$update_log" ] && [ ! -L "$update_log" ]; then chmod 600 "$update_log"; fi
done
. "$SRC/ports.sh"
if master_web_update && [ -d "${HV_ORIG_SRC:-$SRC}/.work-pending" ]; then
  echo "$(m "Обновление work не завершилось. Установка master остановлена." "Work update incomplete. Master installation stopped.")" >&2
  exit 78
fi
if [ -f "$DEST/data/panel.db" ]; then
  check_master_access || exit $?
  legacy_http check || exit 78
fi

progress 5
say "$(m "Установка пакетов" "Installing packages")"
export DEBIAN_FRONTEND=noninteractive
PKGS=(python3 python3-venv python3-pip curl openssl iproute2)
# Existing web installs use the saved address. Only domain setup needs DNS tools.
if { [ -t 0 ] || [ -n "$DOMAIN" ]; } && ! command -v dig >/dev/null; then PKGS+=(dnsutils); fi
if need_pkgs "${PKGS[@]}"; then
  apt-get update -qq || echo "!!! $(m "apt-get update завершился с ошибкой (сломанный сторонний репозиторий?) — продолжаю" "apt-get update failed (broken third-party repo?) — continuing")"
  apt-get install -y -qq "${PKGS[@]}" >/dev/null
else
  echo "    $(m "Нужные пакеты уже установлены" "Required packages are already installed")"
fi
progress 20

NODE_STATE=/opt/hidevp-panel/node/data/state.json
vpn_uses_port() { [ -f "$NODE_STATE" ] && grep -q "\"port\": *$1[,}]" "$NODE_STATE"; }
port_busy_or_vpn() { port_busy "$1" || vpn_uses_port "$1"; }

PUBLIC_IP=""
if [ -z "${HV_PROGRESS:-}" ] || [ -n "$DOMAIN" ] || [ -t 0 ]; then
  PUBLIC_IP=$(curl -4 -s --max-time 8 https://api.ipify.org || true)
  [ -n "$PUBLIC_IP" ] || PUBLIC_IP=$(hostname -I | awk '{print $1}')
fi

if [ ! -f "$DEST/data/panel.db" ]; then
  check_master_access || exit $?
fi

setting() {
  python3 -c "import sqlite3,sys
try:
    r=sqlite3.connect('$DEST/data/panel.db').execute('SELECT value FROM settings WHERE key=?',(sys.argv[1],)).fetchone()
    print(r[0] if r else '')
except Exception: print('')" "$1"
}
ADMINS=0
if [ -f "$DEST/data/panel.db" ]; then
  ADMINS=$(python3 -c "import sqlite3;print(sqlite3.connect('$DEST/data/panel.db').execute('SELECT COUNT(*) FROM admins').fetchone()[0])" 2>/dev/null || echo 0)
fi
FIRST=1; [ "$ADMINS" != "0" ] && FIRST=0

if [ -z "$DOMAIN" ] && [ -t 0 ]; then
  echo
  if [ "$FIRST" = 1 ]; then
    echo "$(m "Укажите домен для панели (например, hidevp.ru)." "Enter a domain for the panel (e.g. example.com).")"
    echo "$(m "A-запись домена должна указывать на этот сервер:" "The domain's A record must point to this server:") $PUBLIC_IP"
    read -rp "$(m "Домен (Enter — без домена, доступ через SSH): " "Domain (Enter — no domain, access via SSH): ")" DOMAIN
  else
    echo "$(m "Текущий адрес:" "Current URL:") $(setting public_url)"
    read -rp "$(m "Новый домен (Enter — оставить как есть): " "New domain (Enter — keep as is): ")" DOMAIN
  fi
fi
DOMAIN=$(echo "${DOMAIN}" | tr 'A-Z' 'a-z' | sed -e 's#^https\?://##' -e 's#/.*##' -e 's/[[:space:]]//g')
[ "$DOMAIN" = "none" ] && DOMAIN=""

if [ -n "$DOMAIN" ]; then
  echo "$DOMAIN" | grep -qE '^([a-z0-9-]+\.)+[a-z]{2,}$' || die "$(m "Некорректный домен:" "Invalid domain:") $DOMAIN"
  RESOLVED=$(dig +short A "$DOMAIN" | tail -1)
  if [ "$RESOLVED" != "$PUBLIC_IP" ]; then
    die "$(m "Домен $DOMAIN указывает на '${RESOLVED:-ничего}', а IP этого сервера — $PUBLIC_IP.
    Создайте A-запись $DOMAIN → $PUBLIC_IP, подождите 5–15 минут и запустите установку снова." "Domain $DOMAIN points to '${RESOLVED:-nothing}', but this server's IP is $PUBLIC_IP.
    Create an A record $DOMAIN → $PUBLIC_IP, wait 5–15 minutes and run the installer again.")"
  fi
  WWW=""
  [ "$(dig +short A "www.$DOMAIN" | tail -1)" = "$PUBLIC_IP" ] && WWW="www.$DOMAIN"
fi

EXPECT_HTTP=skip
if [ -z "$DOMAIN" ]; then
  EXPECT_HTTP=$(legacy_http prepare) || exit 78
fi

say "$(m "Копирование файлов в" "Copying files to") $DEST"
mkdir -p "$DEST"
RELKEY=""; [ -f "$DEST/app/release_key.pub" ] && RELKEY=$(cat "$DEST/app/release_key.pub")
rm -rf "$DEST/app" "$DEST/static"
cp -r "$SRC/master/app" "$SRC/master/static" "$SRC/master/requirements.txt" "$DEST/"
[ -n "$RELKEY" ] && [ ! -f "$DEST/app/release_key.pub" ] && echo "$RELKEY" > "$DEST/app/release_key.pub"
cp "$SRC/VERSION" "$DEST/VERSION" 2>/dev/null || true
progress 35
REQ_SUM=$(sha256sum "$DEST/requirements.txt" | cut -c1-64)
if [ ! -x "$DEST/venv/bin/python" ]; then
  python3 -m venv "$DEST/venv"
  "$DEST/venv/bin/pip" install -q --upgrade pip
fi
if [ "$(cat "$DEST/venv/.hidevp-req" 2>/dev/null)" != "$REQ_SUM" ]; then
  say "$(m "Установка зависимостей Python" "Installing Python dependencies")"
  "$DEST/venv/bin/pip" install -q -r "$DEST/requirements.txt"
  echo "$REQ_SUM" > "$DEST/venv/.hidevp-req"
fi
progress 55

cat > /usr/local/bin/hidevp-panel <<EOF
#!/bin/bash
cd $DEST && PANEL_HOME=$DEST exec $DEST/venv/bin/python -m app.cli "\$@"
EOF
chmod +x /usr/local/bin/hidevp-panel

cat > /etc/systemd/system/hidevp-panel.service <<EOF
[Unit]
Description=HideVP Panel (master)
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$DEST
Environment=PANEL_HOME=$DEST
ExecStart=$DEST/venv/bin/python -m app.run
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable hidevp-panel >/dev/null 2>&1

open_port() { if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then ufw allow "$1"/tcp >/dev/null; fi; }

setup_nginx() {
  local internal=$1 names="$DOMAIN${WWW:+ $WWW}" re conflicts
  re=$(echo "$DOMAIN" | sed 's/\./\\./g')
  conflicts=$(grep -RPl "^\s*server_name\s[^;]*(?<![\w.-])(www\.)?$re(?![\w.-])" /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null \
              | grep -v "/$NGINX_SITE" || true)
  if [ -n "$conflicts" ]; then
    echo "!!! $(m "Домен $DOMAIN уже используется в других сайтах nginx:" "Domain $DOMAIN is already used by other nginx sites:")"
    for f in $conflicts; do echo "      $(readlink -f "$f")"; grep -nP "server_name\s[^;]*$re" "$f" | sed "s/^/         $(m строка line) /"; done
    die "$(m "Удалите (или закомментируйте) блоки server { ... } с server_name $DOMAIN в этих файлах,
    проверьте 'nginx -t && systemctl reload nginx' и запустите установку снова." "Remove (or comment out) the server { ... } blocks with server_name $DOMAIN in these files,
    check 'nginx -t && systemctl reload nginx' and run the installer again.")"
  fi
  say "$(m "Настройка nginx для" "Configuring nginx for") $names"
  command -v certbot >/dev/null || apt-get install -y -qq certbot python3-certbot-nginx >/dev/null
  dpkg -s python3-certbot-nginx >/dev/null 2>&1 || apt-get install -y -qq python3-certbot-nginx >/dev/null
  local avail=/etc/nginx/sites-available enabled=/etc/nginx/sites-enabled
  [ -d "$avail" ] || { avail=/etc/nginx/conf.d; enabled=""; }
  cat > "$avail/$NGINX_SITE.conf" <<EOF
# HideVP Panel — создано install-master.sh
server {
    listen 80;
    listen [::]:80;
    server_name $names;
    access_log off;
    error_log /dev/null;
    if (\$scheme = http) { return 404; }
    client_max_body_size 100m;   # загрузка резервной копии

    location / {
        proxy_pass http://127.0.0.1:$internal;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 120s;
    }
}
EOF
  [ -n "$enabled" ] && ln -sf "$avail/$NGINX_SITE.conf" "$enabled/$NGINX_SITE.conf"
  local test; test=$(nginx -t 2>&1) || { echo "$test"; die "$(m "nginx -t завершился с ошибкой" "nginx -t failed")"; }
  if echo "$test" | grep -qi "conflicting server name"; then
    echo "$test" | grep -i "conflicting"
    die "$(m "Домен $DOMAIN объявлен в nginx несколько раз. Удалите старые блоки server с этим server_name и запустите установку снова." "Domain $DOMAIN is declared in nginx several times. Remove the old server blocks with this server_name and run again.")"
  fi
  systemctl reload nginx
  say "$(m "Выпуск сертификата Let's Encrypt" "Issuing a Let's Encrypt certificate")"
  local dargs=(-d "$DOMAIN"); [ -n "$WWW" ] && dargs+=(-d "$WWW")
  certbot --nginx "${dargs[@]}" --non-interactive --agree-tos --register-unsafely-without-email \
          --redirect --keep-until-expiring \
    || die "$(m "certbot не смог выпустить сертификат. Проверьте, что порт 80 открыт и $DOMAIN указывает на $PUBLIC_IP." "certbot could not issue a certificate. Check that port 80 is open and $DOMAIN points to $PUBLIC_IP.")"
  systemctl reload nginx
  open_port 80; open_port 443
}

setup_caddy() {
  local internal=$1 pub=$2 site
  say "$(m "Установка Caddy (HTTPS для $DOMAIN)" "Installing Caddy (HTTPS for $DOMAIN)")"
  if ! command -v caddy >/dev/null; then
    apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https gnupg >/dev/null
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq && apt-get install -y -qq caddy >/dev/null
  fi
  site="$DOMAIN"; [ -n "$WWW" ] && site="$DOMAIN, $WWW"
  [ "$pub" != 443 ] && site="$DOMAIN:$pub"
  cat > /etc/caddy/hidevp-panel.caddy <<EOF
$site {
    reverse_proxy 127.0.0.1:$internal
    header -Server
}
EOF
  if [ ! -f /etc/caddy/Caddyfile ] || grep -q "/usr/share/caddy" /etc/caddy/Caddyfile; then
    echo "import /etc/caddy/hidevp-panel.caddy" > /etc/caddy/Caddyfile
  elif ! grep -q "hidevp-panel.caddy" /etc/caddy/Caddyfile; then
    echo "import /etc/caddy/hidevp-panel.caddy" >> /etc/caddy/Caddyfile
  fi
  systemctl enable caddy >/dev/null 2>&1
  systemctl restart caddy
  open_port 80; open_port "$pub"
}

# Initialize access before enabling a proxy, even if the existing URL is unchanged.
if [ -n "${HV_PROGRESS:-}" ]; then
  hidevp-panel admin-access >/dev/null
else
  hidevp-panel admin-access
fi
INIT_ARGS=()
if [ -n "$DOMAIN" ]; then
  INTERNAL=$(setting web_port); [ -n "$INTERNAL" ] || INTERNAL=$(free_port)
  OWN443=$(port_owner 443)
  if systemctl is-active --quiet nginx; then
    if { [ -n "$OWN443" ] && [ "$OWN443" != "nginx" ]; } || { [ -z "$OWN443" ] && vpn_uses_port 443; }; then
      die "$(m "Порт 443 на этом сервере занят (${OWN443:-VPN этой панели}), а сайту панели через nginx нужен 443.
    Перенесите VPN этого сервера на другой порт (админка → VPN, например 2053) или остановите программу, затем повторите." "Port 443 on this server is taken (${OWN443:-the VPN of this panel}), but the panel site via nginx needs 443.
    Move this server's VPN to another port (admin → VPN, e.g. 2053) or stop that program, then run again.")"
    fi
    setup_nginx "$INTERNAL"
    PUBLIC_URL="https://$DOMAIN"
  elif ! port_busy 80 && ! port_busy_or_vpn 443; then
    setup_caddy "$INTERNAL" 443
    PUBLIC_URL="https://$DOMAIN"
  elif ! port_busy 80; then
    PUB=$(free_port)
    echo "!!! $(m "Порт 443 занят (${OWN443:-VPN этой панели}). Сайт будет на" "Port 443 is busy (${OWN443:-the VPN of this panel}). The site will be at") https://$DOMAIN:$PUB"
    setup_caddy "$INTERNAL" "$PUB"
    PUBLIC_URL="https://$DOMAIN:$PUB"
  else
    die "$(m "Порты 80 и 443 заняты не nginx'ом — не могу получить сертификат. Освободите порт 80 или установите без домена." "Ports 80 and 443 are used by something other than nginx — cannot get a certificate. Free port 80 or install without a domain.")"
  fi
  INIT_ARGS=(--port "$INTERNAL" --listen 127.0.0.1 --public-url "$PUBLIC_URL")
  [[ "$PUBLIC_URL" == *":"[0-9]* ]] || SITE_ON_443=1
elif [ "$FIRST" = 1 ]; then
  PUB=$(free_port)
  INIT_ARGS=(--port "$PUB" --listen 127.0.0.1 --public-url "http://127.0.0.1:$PUB")
fi

echo
if [ ${#INIT_ARGS[@]} -gt 0 ]; then
  hidevp-panel init "${INIT_ARGS[@]}" --lang "$HV_LANG"
fi
harden_nginx() {
  command -v nginx >/dev/null || return 0
  [ -e /etc/nginx/sites-available/hidevp-panel.conf ] || [ -e /etc/nginx/conf.d/hidevp-panel.conf ] || return 0
  [ -d /etc/nginx/conf.d ] || return 0
  local f
  for f in /etc/nginx/sites-available/hidevp-panel.conf /etc/nginx/conf.d/hidevp-panel.conf; do
    if [ -f "$f" ] && grep -q '^# HideVP Panel' "$f" && ! grep -q 'access_log off;' "$f"; then
      sed -i '/^server {/a\    access_log off;\n    error_log /dev/null;' "$f"
    fi
  done
  f=/etc/nginx/conf.d/hidevp-hardening.conf
  if ! grep -rqsE "^[[:space:]]*server_tokens" /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled 2>/dev/null || [ -f "$f" ]; then
    echo "server_tokens off;" > "$f"
    nginx -t >/dev/null 2>&1 || rm -f "$f"
  fi
  local d=/etc/nginx/conf.d/hidevp-default.conf
  if [ ! -f "$d" ] && ! grep -rqs "default_server" /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null; then
    cat > "$d" <<'EOF2'
server {
    listen 80 default_server;
    listen 443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
    return 444;
}
EOF2
    nginx -t >/dev/null 2>&1 || rm -f "$d"
  fi
  systemctl reload nginx 2>/dev/null || true
}
harden_nginx

if [ -t 0 ] && [ ! -f "$DEST/data/.stub-asked" ]; then
  echo
  echo "$(m "Сайт-заглушка: на главной странице домена будет обычный сайт (личная страница),
а вход для пользователей переедет на секретный адрес. Так сервер не выдаёт себя как VPN-сервис." "Stub site: the domain's home page shows an ordinary website (a personal page),
and the user sign-in moves to a secret address. The server then doesn't look like a VPN service.")"
  read -rp "$(m "Включить сайт-заглушку? [Y/n]: " "Enable the stub site? [Y/n]: ")" STUB_ANS
  case "${STUB_ANS:-y}" in [nNнН]*) hidevp-panel set-stub off ;; *) hidevp-panel set-stub on ;; esac
  touch "$DEST/data/.stub-asked"
fi
chmod 700 "$DEST/data" 2>/dev/null || true
chmod 600 "$DEST"/data/panel.db* 2>/dev/null || true
[ -d "$DEST/data/backups" ] && chmod -R go-rwx "$DEST/data/backups"
progress 70
systemctl restart hidevp-panel
sleep 2
progress 85
systemctl is-active --quiet hidevp-panel || { journalctl -u hidevp-panel -n 30 --no-pager; die "$(m "Панель не запустилась (лог выше)." "The panel failed to start (log above).")"; }

HIDEVP_EXPECT_HTTP="$EXPECT_HTTP" legacy_http verify || exit 1

mkdir -p /opt/hidevp-panel; echo "$HV_LANG" > /opt/hidevp-panel/lang
STORE=/opt/hidevp-panel/src
if [ "$(readlink -f "${HV_ORIG_SRC:-$SRC}")" != "$STORE" ]; then
  OLDV=$(cat "$STORE/VERSION" 2>/dev/null || true); NEWV=$(cat "$SRC/VERSION" 2>/dev/null || true)
  if [ -n "$OLDV" ] && [ "$OLDV" != "$NEWV" ] && [ -f "$STORE/install-master.sh" ]; then
    mkdir -p /opt/hidevp-panel/rollback && chmod 700 /opt/hidevp-panel/rollback
    tar -czf "/opt/hidevp-panel/rollback/hidevp-panel-$OLDV.tar.gz" -C /opt/hidevp-panel --exclude=__pycache__ \
      --transform 's,^src,hidevp-panel,' src 2>/dev/null || true
    ls -1t /opt/hidevp-panel/rollback/hidevp-panel-*.tar.gz 2>/dev/null | tail -n +4 | xargs -r rm -f
  fi
  exec 9>/run/hidevp-store.lock; flock -w 600 9 || true
  NEWSTORE=$(mktemp -d /opt/hidevp-panel/.src-new.XXXXXX)
  cp -r "$SRC/install-master.sh" "$SRC/install-node.sh" "$SRC/hidevp.sh" "$SRC/ports.sh" "$SRC/master" "$SRC/node" "$NEWSTORE/"
  cp "$SRC/get.sh" "$SRC/verify_release.py" "$NEWSTORE/" 2>/dev/null || true
  cp "$SRC/VERSION" "$SRC/README.md" "$NEWSTORE/" 2>/dev/null || true
  find "$NEWSTORE" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
  chmod 755 "$NEWSTORE"
  rm -rf "$STORE.old"; [ -e "$STORE" ] && mv "$STORE" "$STORE.old"
  mv "$NEWSTORE" "$STORE"; rm -rf "$STORE.old" /opt/hidevp-panel/.src-new.*
  flock -u 9 || true
fi
chmod +x "$STORE/hidevp.sh"
ln -sf "$STORE/hidevp.sh" /usr/local/bin/hidevp
progress 100
# Only a direct console installation should print connection details.
if [ -n "${HV_PROGRESS:-}" ]; then exit 0; fi

echo
if [ "$FIRST" = 1 ]; then
  echo "  $(m "Master-панель установлена. Откройте ссылку выше и войдите." "Master panel installed. Open the link above and sign in.")"
else
  echo "  $(m "Master-панель обновлена. Данные сохранены." "Master panel updated. Data preserved.")"
  hidevp-panel info
fi
if [[ "$(setting public_url)" == https://* ]]; then
  echo "  $(m "Сайт для пользователей (вход по номеру):" "User website (phone login):") $(setting public_url)/"
elif [ "$EXPECT_HTTP" = legacy ]; then
  echo "$(m "Сохранён прежний HTTP-адрес. Соединение не зашифровано. Для защиты данных подключите HTTPS." "The previous HTTP address was preserved. Traffic is unencrypted. Configure HTTPS to protect your data.")"
else
  PORT=$(setting web_port)
  echo "$(m "Для входа через SSH запустите на своём компьютере и оставьте окно открытым" "For SSH access, run on your computer and leave the terminal open")"
  echo "ssh -N -L $PORT:127.0.0.1:$PORT root@$PUBLIC_IP"
  echo "$(m "Затем откройте локальный адрес панели, указанный выше." "Then open the local panel URL shown above.")"
fi
if [ "${SITE_ON_443:-}" = 1 ] || port_owner 443 | grep -qE "nginx|caddy"; then
  echo
  echo "  $(m "Порт 443 на этом сервере занят сайтом панели." "Port 443 on this server is used by the panel website.")"
  echo "  $(m "Если поставите сюда work-панель, VPN создавайте на портах:" "If you install a work panel here, create VPNs on ports:") $(free_vpn_ports)"
fi
echo
echo -e "  $(m "Меню управления:" "Management menu:") \033[1mhidevp\033[0m"
