#!/usr/bin/env bash
set -euo pipefail
HV_LANG="${HV_LANG:-$(cat /opt/hidevp-panel/lang 2>/dev/null || echo ru)}"
m() { [ "$HV_LANG" = en ] && printf '%s' "$2" || printf '%s' "$1"; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SRC/ports.sh"
# Older web launchers run master even when the work installer exits with an error.
if [ -z "${HV_STAGED:-}" ] && master_web_update; then
  mkdir "${HV_ORIG_SRC:-$SRC}/.work-pending"
fi
if [ -z "${HV_STAGED:-}" ] && [ "$(id -u)" -eq 0 ]; then
  HV_STAGED=$(mktemp -d /var/tmp/hidevp-inst.XXXXXX)
  cp -r "$SRC/." "$HV_STAGED/"
  export HV_STAGED HV_ORIG_SRC="$SRC"
  exec bash "$HV_STAGED/$(basename "${BASH_SOURCE[0]}")" "$@"
fi
[ -n "${HV_STAGED:-}" ] && trap 'rm -rf "$HV_STAGED"' EXIT
DEST=/opt/hidevp-panel/node

[ "$(id -u)" -eq 0 ] || { echo "$(m "Запустите от root: sudo bash $0" "Run as root: sudo bash $0")"; exit 1; }
command -v apt-get >/dev/null || { echo "$(m "Нужна Ubuntu 22.04+/Debian 11+" "Ubuntu 22.04+/Debian 11+ required")"; exit 1; }

progress() { if [ -n "${HV_PROGRESS:-}" ]; then echo "@@P node $1"; fi; }
need_pkgs() { local p; for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || return 0; done; return 1; }

# Upgrade logs created by older releases may contain connection details.
for update_log in /var/log/hidevp-update.log /var/log/hidevp-node-update.log; do
  if [ -f "$update_log" ] && [ ! -L "$update_log" ]; then chmod 600 "$update_log"; fi
done
if [ -f /opt/hidevp-panel/master/data/panel.db ]; then
  check_master_access || exit $?
  legacy_http check || exit 78
fi

progress 5
echo ">>> $(m "Установка пакетов" "Installing packages")"
export DEBIAN_FRONTEND=noninteractive
PKGS=(python3 python3-venv python3-pip curl openssl iproute2 unzip iptables)
if need_pkgs "${PKGS[@]}"; then
  apt-get update -qq || echo "!!! $(m "apt-get update завершился с ошибкой (сломанный сторонний репозиторий?) — продолжаю" "apt-get update failed (broken third-party repo?) — continuing")"
  apt-get install -y -qq "${PKGS[@]}" >/dev/null
else
  echo "    $(m "Нужные пакеты уже установлены" "Required packages are already installed")"
fi
if ! [ -x /usr/sbin/openvpn ]; then
  apt-get install -y -qq openvpn >/dev/null || {
    apt-get update -qq && apt-get install -y -qq openvpn >/dev/null ||
      echo "!!! $(m "Не удалось установить OpenVPN. Xray остаётся доступен, повторите apt-get install openvpn." "Could not install OpenVPN. Xray is unaffected. Retry apt-get install openvpn.")"
  }
fi
progress 20

check_other_vpn

# Restrict the very first connection before starting the API.
MASTER_IP="${MASTER_IP:-}"
if [ ! -s "$DEST/data/api_lock.json" ]; then
  if [ -z "$MASTER_IP" ] && [ -f /opt/hidevp-panel/master/data/panel.db ]; then
    MASTER_IP=$(curl -4 -fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
  fi
  if [ -z "$MASTER_IP" ] && [ -t 0 ]; then
    read -rp "$(m "Исходящий IPv4 адрес master-панели: " "Master outbound IPv4 address: ")" MASTER_IP
  fi
  if [ -z "$MASTER_IP" ]; then
    echo "$(m "Задайте IPv4 адрес master через MASTER_IP и повторите установку." "Set MASTER_IP to the master IPv4 address and retry.")" >&2
    exit 1
  fi
fi
if [ -n "$MASTER_IP" ]; then
  python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$MASTER_IP"
fi

if [ -x /usr/local/bin/xray ] && [ "${XRAY_REINSTALL:-0}" != 1 ]; then
  echo ">>> $(m "Xray-core уже установлен:" "Xray-core is already installed:") $(/usr/local/bin/xray version 2>/dev/null | head -1 | awk '{print $2}')"
else
  echo ">>> $(m "Установка Xray-core (официальный скрипт XTLS)" "Installing Xray-core (official XTLS script)")"
  script=$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)
  [ -n "$script" ] || { echo "Empty Xray installer" >&2; exit 1; }
  (umask 022; bash -c "$script" @ install >/dev/null)
fi
mkdir -p /etc/systemd/system/xray.service.d
printf '[Service]\nLogsDirectory=xray\nLogsDirectoryMode=0750\nUMask=0027\n' > /etc/systemd/system/xray.service.d/hidevp-logs.conf
systemctl daemon-reload
XUSER=$(systemctl show -p User --value xray)
XUSER=${XUSER:-root}
XGROUP=$(systemctl show -p Group --value xray)
if [ -z "$XGROUP" ]; then XGROUP=$(id -g "$XUSER"); fi
mkdir -p /var/log/xray
touch /var/log/xray/access.log /var/log/xray/error.log
chown "$XUSER:$XGROUP" /var/log/xray /var/log/xray/{access,error}.log
chmod 750 /var/log/xray; chmod 640 /var/log/xray/{access,error}.log

progress 35
echo ">>> $(m "Включение BBR" "Enabling BBR")"
if [ ! -f /etc/sysctl.conf ] || ! grep -q "tcp_congestion_control=bbr" /etc/sysctl.conf; then
  echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
  echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
fi
sysctl -p >/dev/null 2>&1 || true

PUBLIC_IP=$(curl -4 -s --max-time 8 https://api.ipify.org || true)
[ -n "$PUBLIC_IP" ] || PUBLIC_IP=$(hostname -I | awk '{print $1}')

mkdir -p "$DEST/data"
cp "$SRC/node/agent.py" "$SRC/node/ovpn.py" "$SRC/node/ovpn_verify.py" "$SRC/node/nodectl.py" "$SRC/node/requirements.txt" "$DEST/"
if [ -d "$SRC/node/mtproto" ]; then
  rm -rf "$DEST/mtproto.new" && cp -r "$SRC/node/mtproto" "$DEST/mtproto.new" && rm -rf "$DEST/mtproto" && mv "$DEST/mtproto.new" "$DEST/mtproto"
  systemctl try-restart hidevp-mtproto >/dev/null 2>&1 || true
fi
[ -s "$SRC/master/app/release_key.pub" ] && cp "$SRC/master/app/release_key.pub" "$DEST/release_key.pub"
progress 45
REQ_SUM=$(sha256sum "$DEST/requirements.txt" | cut -c1-64)
if [ ! -x "$DEST/venv/bin/python" ]; then
  python3 -m venv "$DEST/venv"
  "$DEST/venv/bin/pip" install -q --upgrade pip
fi
if [ "$(cat "$DEST/venv/.hidevp-req" 2>/dev/null)" != "$REQ_SUM" ]; then
  echo ">>> $(m "Установка зависимостей Python" "Installing Python dependencies")"
  "$DEST/venv/bin/pip" install -q -r "$DEST/requirements.txt"
  echo "$REQ_SUM" > "$DEST/venv/.hidevp-req"
fi
progress 65

if [ -f "$DEST/data/node.json" ]; then
  PORT=$("$DEST/venv/bin/python" -c "import json;print(json.load(open('$DEST/data/node.json'))['port'])")
  FIRST=0
else
  while :; do
    PORT=$(shuf -i 20000-60000 -n 1)
    ss -ltnH "( sport = :$PORT )" | grep -q . || break
  done
  FIRST=1
fi

if [ ! -f "$DEST/data/cert.pem" ]; then
  echo ">>> $(m "Генерация TLS-сертификата для API" "Generating TLS certificate for the API")"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -keyout "$DEST/data/key.pem" -out "$DEST/data/cert.pem" -subj "/CN=$PUBLIC_IP" \
    -addext "subjectAltName=IP:$PUBLIC_IP" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyCertSign" 2>/dev/null
  chmod 600 "$DEST/data/key.pem"
fi

cd "$DEST" && NODE_HOME=$DEST "$DEST/venv/bin/python" nodectl.py init --host "$PUBLIC_IP" --port "$PORT" > /dev/null

if [ -n "$MASTER_IP" ]; then
  NODE_HOME="$DEST" "$DEST/venv/bin/python" -c 'import agent,sys; agent.update_api_lock(True,[sys.argv[1]])' "$MASTER_IP"
fi

XDIR=/usr/local/etc/xray
XCONF=$XDIR/config.json
mkdir -p "$XDIR"
if [ "$FIRST" = 1 ]; then
  if [ -s "$XCONF" ]; then
    backup=$(mktemp "$DEST/data/xray-before-install.XXXXXXXX")
    cat "$XCONF" > "$backup"
    echo "Xray backup: $backup"
  fi
  install -m 600 /dev/null "$XCONF"
  cat > "$XCONF" <<'EOF'
{"log":{"loglevel":"warning"},"api":{"tag":"api","services":["StatsService"]},"stats":{},
 "inbounds":[{"tag":"api","listen":"127.0.0.1","port":10085,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],
 "outbounds":[{"protocol":"freedom","tag":"direct"}],
 "routing":{"rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}}
EOF
fi
chmod 600 "$XCONF"
chown "root:$XGROUP" "$XCONF" "$XDIR"
chmod 750 "$XDIR"
chmod 640 "$XCONF"
setpriv --reuid "$XUSER" --regid "$XGROUP" --clear-groups test -r "$XCONF" || {
  echo "Xray ($XUSER:$XGROUP) cannot read $XCONF" >&2
  exit 1
}
systemctl enable xray >/dev/null 2>&1
systemctl daemon-reload
if [ "$FIRST" = 1 ] || ! systemctl is-active --quiet xray; then systemctl restart xray; fi

cat > /etc/systemd/system/hidevp-node.service <<EOF
[Unit]
Description=HideVP Panel (work node agent)
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$DEST
Environment=NODE_HOME=$DEST
ExecStart=$DEST/venv/bin/python -m uvicorn agent:app --host 0.0.0.0 --port $PORT --ssl-keyfile $DEST/data/key.pem --ssl-certfile $DEST/data/cert.pem --log-level warning --no-server-header --no-proxy-headers
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/hidevp-node <<EOF
#!/bin/bash
cd $DEST && NODE_HOME=$DEST exec $DEST/venv/bin/python nodectl.py "\${@:-key}"
EOF
chmod +x /usr/local/bin/hidevp-node

if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  if "$DEST/venv/bin/python" -c 'import json,sys; sys.exit(not json.load(open("data/api_lock.json"))["on"])'; then
    ufw --force delete allow "$PORT"/tcp >/dev/null 2>&1 || true
  fi
  echo "!!! $(m "ufw включён: не забудьте открыть порты VPN, которые создадите в панели (например: ufw allow 443/tcp)" "ufw is active: remember to open the VPN ports you create in the panel (e.g. ufw allow 443/tcp)")"
fi

systemctl daemon-reload
systemctl enable hidevp-node >/dev/null 2>&1
chmod 700 "$DEST/data"; chmod 600 "$DEST/data/node.json" "$DEST/data/key.pem" 2>/dev/null || true
progress 80
systemctl restart hidevp-node
sleep 2
systemctl is-active --quiet hidevp-node || { echo "Check journalctl -u hidevp-node"; exit 1; }
if ! systemctl is-active --quiet xray ||
   ! /usr/local/bin/xray api statsquery --server=127.0.0.1:10085 -t 5 >/dev/null; then
  echo "Xray API unavailable. Check journalctl -u xray" >&2
  exit 1
fi
progress 90

# Leave the rollback source intact until master has verified the new listener.
if master_web_update; then
  rmdir "${HV_ORIG_SRC:-$SRC}/.work-pending"
  progress 100
  exit 0
fi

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
report_vpn_ports
check_existing_vpn_ports "$DEST/data/state.json"

echo
echo "================================================================"
echo "  $(m "Work-панель установлена. IP: $PUBLIC_IP, порт API: $PORT" "Work panel installed. IP: $PUBLIC_IP, API port: $PORT")"
echo "  $(m "Ключ для подключения в master-панели (Серверы → Подключить):" "Key to connect in the master panel (Servers → Connect):")"
echo
hidevp-node key
echo
echo "================================================================"
echo -e "  $(m "Меню управления:" "Management menu:")      \033[1mhidevp\033[0m"
echo "  $(m "Показать ключ снова:" "Show the key again:")  hidevp-node key"
echo "  $(m "Перевыпустить ключ:" "Reissue the key:")   hidevp-node rotate"
echo "  $(m "Логи:" "Logs:")                 journalctl -u hidevp-node -f ; journalctl -u xray -f"
