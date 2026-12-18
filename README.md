<p align="center">
  <img src="docs/logo.svg" height="80" alt="HideVP">
</p>

<p align="center"><b>VPN service management panel on Xray and OpenVPN</b></p>

<p align="center">
  <b>English</b> · <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="https://github.com/pronitar/hidevp-panel/releases/latest"><img src="https://img.shields.io/github/v/release/pronitar/hidevp-panel?label=version" alt="Version"></a>
  <img src="https://img.shields.io/badge/Xray-VLESS%20%2B%20Reality-6d28d9" alt="Xray VLESS + Reality">
  <img src="https://img.shields.io/badge/Ubuntu%20%7C%20Debian-supported-2563eb" alt="Ubuntu | Debian">
</p>

**HideVP Panel** is an open-source, self-hosted VPN service management platform powered by Xray and OpenVPN. Manage a single server or a network of nodes, users, subscriptions and payments from one web dashboard on your own infrastructure.

[Quick start](#quick-start) · [Screenshots](#screenshots) · [Features](#features) · [Releases](https://github.com/pronitar/hidevp-panel/releases) · [Feedback](https://github.com/pronitar/hidevp-panel/issues/2)

![Overview with subscription counts, server status and recent payments](docs/screenshots/overview-en.png)

*Admin panel with demonstration data.*

| Capability | What you get |
| --- | --- |
| Multi-node management | Central dashboard, monitoring and diagnostics |
| VPN protocols | VLESS, Trojan, Reality, Shadowsocks-2022, Hysteria2, OpenVPN |
| Users and subscriptions | Plans, device and traffic limits, personal pages |
| Telegram and payments | Built-in bot, registration, renewals, promo codes and payments |
| Operations | Backups, signed updates and rollback |

## Quick start

> The command below downloads the published release. For a local build, run “bash ./hidevp.sh” from the extracted hidevp-panel folder and check the version before confirming.

On a supported Ubuntu or Debian server, launch the installation menu:

```bash
bash <(curl -fsSL https://github.com/pronitar/hidevp-panel/releases/latest/download/install.sh)
```

Read the [requirements](#requirements) and [installation guide](#installation) before running the installer. You can inspect the [bootstrap script](get.sh) in this repository.

## Architecture

The master panel manages nodes, users and subscriptions. Happ and INCY clients connect through a subscription link or personal page.

```
            ┌──────────────────── master ────────────────────┐
 Admin ───► │ Admin panel · Telegram bot · personal pages /u/ │ ◄─── Users
            │ subscriptions /sub/… · SQLite · sync           │      (Happ / INCY)
            └───────┬──────────────────────────┬─────────────┘
           HTTPS + API key              HTTPS + API key
                    ▼                          ▼
          ┌──── work ────┐             ┌──── work ────┐
          │ agent + Xray │             │ agent + Xray │ ◄── VPN traffic
          └──────────────┘             └──────────────┘
```

## Screenshots

![Server cards with CPU, memory, disk and traffic usage](docs/screenshots/nodes-en.png)

![Payment statistics with period filters and a daily revenue chart](docs/screenshots/stats-en.png)

## Features

### Servers and VPN
- **Nodes.** Connect a server with a `NODE-…` key: country flag, panel versions, CPU/memory/disk load, the "Check" diagnostics (Xray, ports, firewall, camouflage site, internet access, clock).
- **VPN connections.** VLESS, Trojan, Shadowsocks-2022 and Hysteria2, several per server. A free port is picked automatically and checked from outside. Users are added and removed on the fly without restarting Xray.
- **Auto server selection.** "⚡ Auto" in Happ and INCY connects to the fastest working server and switches when one stops responding.
- **Cascade and own site.** Forward traffic through a server in Russia; disguise Reality as your own domain with an automatic Let's Encrypt certificate.
- **SOCKS5 for the administrator.** A `socks5://` link, an app import link and a Telegram proxy link for any server. Never given to users.
- **MTProto proxy for users.** A Telegram proxy with Fake TLS on any server; every active user gets a personal secret in the bot and on their page.
- **Server monitoring.** Telegram alerts when a server is down or back, Xray stops, disk or memory is full.
- **Hoster traffic limits.** Monthly or daily volume per server; a server that used up its limit leaves subscriptions until the new period. Offline servers can be hidden automatically.

### OpenVPN for a group of devices

Upgrade the master and the selected work node to 2.0.1. Active OpenVPN networks restart once when upgrading from 2.0.0. On nodes with multiple IP addresses, the server replies from the address the client contacted. In OpenVPN, create a network, select a node, an unused UDP port from 1024 to 65535 and a dedicated private IPv4 /24 subnet. Avoid overlap with the node, office, clients and other tunnels. Select members explicitly. Telegram and payments are optional.

- Company resources. Select private office networks reachable from the node and optionally a DNS server within them. For example, use 192.168.10.3 for 192.168.10.0/24. Internet access stays direct. The node needs an existing route to the office. Office hosts see the node’s outgoing address because of NAT.
- Shared network. Members of one group reach each other by tunnel IP. Review the firewall on each device before sharing services.
- Full tunnel. The node uses NAT for public IPv4 internet traffic and blocks private destinations and other clients. DNS defaults to 1.1.1.1. IPv6 is redirected for blocking at the node. Check actual DNS, IPv6 and local routes on each client against your policy.

Work requires systemd, OpenVPN with data-ciphers support, TUN, iptables and ip6tables. Check the UDP port with your provider. Office and full tunnel modes require IPv4 forwarding. After reviewing FORWARD rules, enable it via hidevp → Xray → 6 if needed. This host-wide setting persists across reboots and network deletion.

Wait for node confirmation, then issue one .ovpn file per device. It contains a private key and can be downloaded only once. Deliver it securely and import it into an OpenVPN client. If lost, revoke it, wait for synchronization and issue a new one. The Xray subscription link remains separate.

Certificate and access expiry are independent. Each network has up to 253 device addresses. Profile limits are counted separately from Xray connections. Xray usage counters exclude OpenVPN traffic. User suspension also affects OpenVPN after synchronization.

A change to the authorized profile list restarts that network and can interrupt sessions. Wait for work to confirm revocation. After 10 minutes without successful synchronization, or on firewall recovery failure, work stops managed OpenVPN networks on that node.

The master database and full backups contain private network keys. Restrict access and encrypt backups at rest. Before restoring, disable the networks and wait for confirmation. Use a full replacement. Restored networks are disabled and their profiles revoked. Enable the required networks and issue new profiles. Remove disabled networks before downgrading to a version without OpenVPN.

### Users and payments

On a new installation, Telegram and payments are off. Upgrades keep existing settings. Switching modes preserves payment history. Telegram is optional. Give users a private link when the bot is off. Phone sign-in requires the bot.

- Off. Set an expiry date or grant unlimited access in the user card. Extending access alone creates no payment.
- Manual. Record the amount received and the number of days in the user card. Add bank details to let customers report transfers from their personal page. Verify the transfer with your bank and approve the request once. Do not enter the same transfer again in the user card.
- Automatic. YooKassa, YooMoney and Platega work without the bot. Telegram Stars, Telegram card payments and CryptoBot require the bot. Reconcile outstanding invoices before disabling an integration and retain provider access.

- **Users.** Fixed-term or lifetime subscriptions, traffic and device limits, torrent blocking, traffic reset, link reissue, Telegram messages, payment history.
- **Devices by HWID.** Device limits by IP, by app (HWID from Happ and INCY) or both; users unlink old devices themselves.
- **Plans.** Terms from 1 to 24 months, prices in Telegram Stars and in ₽, $, €, ₸, ₴, Br.
- **Payment methods.** Telegram Stars, bank card (Telegram payment provider), YooKassa, Platega and YooMoney (cards and SBP with automatic confirmation), CryptoBot, bank transfer with unique payment codes confirmed by the administrator.
- **Growth.** Free trial, referral links with bonus days, traffic source tags, win-back discounts and a churn survey.
- **Promo codes.** 1–100 % discount, plans, validity, usage limits, single- or multi-use, new users only.
- **Notices.** Maintenance and news with dates and an audience; shown on the personal page, in the bot and in the apps.
- **Statistics.** Revenue, payments and users for any period, charts, CSV export.

### Telegram bot and website
- **Bot for users.** Sign-up, payment, renewal, promo codes, link reissue. Buttons, texts and their order are configurable; "Clean chat" mode. Works from Russia via a foreign server or a proxy.
- **Bot for administrators.** Notifications about payments, new users, transfers to confirm and new panel versions.
- **Website.** Phone sign-in with a code from the bot, a personal page with a QR code, renewal and "Add to Happ / INCY" buttons.

### Happ and INCY
- Subscription name, announcement with emoji, captions under servers, variables in server names (`{days}`, `{left}`…), support and website buttons, auto-update interval, ping method, sorting, auto-connect, pinning, expiry warning, Happ Provider ID.

### Administration
- **Updates.** Versions of all panels on one page, one-click update with a progress bar, rollback. Packages are signed with Ed25519.
- **Backups.** Automatic or manual, full or selective, restore by merging or replacing.
- **Documentation.** A searchable "Documentation" tab right in the admin panel.
- Admin panel, bot and website in English and Russian; four admin themes.

## Protocols and encryption

All protocols work in Happ and INCY. Keys and certificates are generated automatically.

| Protocol | Disguise | Port | When to choose |
|---|---|---|---|
| VLESS + Reality (TCP + Vision, XHTTP, gRPC) | as a real website, no own domain or certificate | TCP | the main option |
| Trojan + Reality (TCP, XHTTP, gRPC) | same as VLESS | TCP | a fallback with the same disguise |
| Shadowsocks-2022 | none, traffic looks like random data | TCP and UDP | simple and fast, for countries without strict blocking |
| Hysteria2 | as an HTTP/3 website; optional Salamander obfuscation | UDP | high speed on poor and mobile networks |

Hysteria2 needs Xray 26.3.27 or newer on the node — the installer sets up the latest version.

## Camouflage methods

The most reliable setup is several different connections in one subscription plus **Auto server selection**: when the carrier blocks one, the app moves to another by itself.

| Method | Protects against | How to enable |
|---|---|---|
| **Reality** | DPI: traffic looks like a visit to a real website (microsoft.com, apple.com…) | VLESS or Trojan, pick a camouflage site (SNI) |
| **Own site (self-steal)** | Checks that the site matches the server IP | SNI "Own site on this server" + a domain with an A record; Caddy and the certificate are set up automatically |
| **Russian camouflage sites** | Blocking of foreign SNI, whitelists | SNI from the "Russian sites" group, for servers in Russia |
| **Cascade** | Blocking by foreign hosting IP, mobile whitelists | A VPN on a Russian server with "Internet exit → Via …" a foreign one |
| **TLS fragmentation** | Blocking by site name (SNI) in the first packet | Checkbox on the VPN page (Happ and INCY) |
| **XHTTP / gRPC** | Detection by traffic behaviour | Transport in the VPN settings |
| **Hysteria2 + Salamander** | TCP throttling, poor mobile networks | Hysteria2 protocol, "Salamander obfuscation" checkbox |
| **Stub site** | Probing the panel's domain | Settings → "Server camouflage": the home page shows an ordinary website, user sign-in moves to a secret address, unknown addresses answer like plain nginx |
| **Scanner detection** | Probing the panel's domain | IPs requesting many non-existent paths are logged and can be blocked for 7 days |
| **Hidden node API** | Scanning servers for the panel | The management port is open only to the master panel's IP (on by default) |

**Recommended setups:**

| Situation | Connections in the subscription |
|---|---|
| One foreign server with a domain | VLESS + XHTTP + own site; VLESS + TCP + another site; Hysteria2 + Salamander |
| One foreign server, no domain | VLESS + XHTTP + a site of the same hoster; Trojan + TCP + another site; Hysteria2 |
| Foreign + Russian server | All of the above + cascade: VLESS + XHTTP on the Russian server, SNI ya.ru or vk.com, exit via the foreign one |
| Mobile whitelists | Cascade via the Russian server; direct connections for Wi-Fi |

Step-by-step instructions are in the admin panel: "Documentation" → "Camouflage against blocking".

## Requirements

- A VPS with **Ubuntu 22.04/24.04** or **Debian 11/12** and root SSH access:
  - one server for the master panel (it can also be a VPN node);
  - node servers in the countries you need.
- Nodes need access to github.com: Xray-core is installed from there.
- A Telegram bot (created with @BotFather).
- New installations can use a domain for public subscriptions and user pages. Existing direct IPv4 installations also support HTTPS on their original port.

## Installation

### 1. Start the menu

One command on each server:

```bash
bash <(curl -fsSL https://github.com/pronitar/hidevp-panel/releases/latest/download/install.sh)
```

The one-command installer verifies the signed release manifest against its built-in Ed25519 public key before downloading and checking the ZIP. Use the official GitHub release for the installer itself.

Manually: download `hidevp-panel-<version>.zip` from [Releases](https://github.com/pronitar/hidevp-panel/releases), upload it to `/root` and run:

```bash
cd /root && unzip -o hidevp-panel-*.zip && bash hidevp-panel/hidevp.sh
```

On first start the menu asks for a language: 1 — English, 2 — Русский.

### 2. Master panel

Choose **"Install the master panel"** in the menu (or "Install both on this server" if the server will also be a VPN node). The menu asks for a domain:

- **you have a domain** — enter it (the A record must already point to the server). If nginx is running on the server, a separate site and a certbot certificate are added; other sites are not touched. Without nginx, Caddy is installed;
- Press Enter to skip the domain. Use the SSH port forwarding command printed by the installer. You can add a domain later in the hidevp menu.

At the end the admin panel address, login and password are shown — save them.

**Upgrading an existing IP address and port.** Upgrade directly from 1.7.4 or 2.0.3 to 2.0.4. If the panel already opens at a direct HTTP address, keep your bookmark. The update preserves the IPv4 address, port, path and access mode. The update itself does not request a certificate or require a VPN.

#### Enable HTTPS for an IP address

1. Open the panel at its current public IPv4 address. Go to **Settings → Panel access by IP** and choose **Enable HTTPS**. This requires Python 3.10 or later with venv and outbound access to PyPI and Let’s Encrypt.
2. Allow inbound TCP port 80 from the internet for both issuance and renewal. If the panel runs on port 80 it serves the challenge directly. Otherwise Certbot needs port 80 free during validation. No other services are stopped and no firewall rules are changed for this check.
3. Review the [Let’s Encrypt terms](https://letsencrypt.org/repository/) and confirm that the IP can be recorded in public certificate transparency logs. Choose **Get certificate**. The panel installs Certbot in a separate environment and tests the certificate on the original port. If issuance or verification fails, HTTP stays available.
4. Follow the HTTPS link and sign in again. The old bookmark redirects to HTTPS on the same port and path. Bookmark the new URL so the first request also uses an encrypted connection. HTTP exposes passwords and session data in transit.

The master service checks hourly and renews the certificate when 72 hours or less remain. If renewal fails, the current certificate stays in place and the panel retries. Expiry never triggers a silent downgrade. Check port 80 and the status in Settings over a local connection. Switching back to HTTP requires confirmation and your current password. For emergency recovery over SSH, `hidevp-panel ip-http --confirm && systemctl restart hidevp-panel` disables encryption, retains access rules and ends administrator sessions.

New installations without a domain and existing local-only installations stay local. Run `hidevp-panel info` for SSH tunnel instructions. An additional `HIDEVP_ADMIN_HTTP` listener remains admin-only. Existing domain certificates are still managed by the web server.

For HTTPS without an allowlist, upgrade over SSH. The installer uses ADMIN_IP or the SSH client address. If neither is available, unattended upgrades stop before replacing files. Existing access rules are preserved. Run hidevp-panel admin-access to check them. Use hidevp-panel admin-allow 192.0.2.10 with your own IP or hidevp-panel admin-allow local for local access only. Check access before ending your SSH session.

### 3. Work panels (nodes)

On each VPN server choose **"Install the work panel"**. Xray-core and the agent are installed and BBR is enabled. At the end you get a table of free VPN ports and a **`NODE-…` key** to connect the node to the master.

When installing a separate node, provide the outbound IPv4 address of the master (MASTER_IP). Allow only the master to reach the management port at your hosting provider. Check API protection after pairing. If the address changes, update the provider rule and the master address in the node’s hidevp menu.

If the master is installed with a domain and the same server will run a VPN, port 443 is taken by the website — use another port for the VPN (for example, 8443).

### 4. First setup

1. **Servers → Connect server** — paste the `NODE-…` key of each node.
2. **VPN → Create** — choose a server, a protocol and a transport; the port is filled in automatically.
3. Telegram is optional. Give users a private link when the bot is off. Phone sign-in requires the bot.
4. If needed, enable manual or automatic payments.
5. **Settings** — service name, public address, support contact, default limits.
6. **"Reload panel"** at the top, then **"Check"** on each server — every item should be green.
7. **Backups** — turn on automatic backups.

### 5. Ports

| Server | Port | Purpose |
|---|---|---|
| master | 80 and 443 | with a domain: website, admin panel, subscriptions |
| master | 127.0.0.1 | local port, keep closed to the Internet |
| node | from installation | work API, master only with key |
| node | your VPN ports (443, 8443…) | VPN traffic: TCP; UDP for Hysteria2, TCP and UDP for Shadowsocks |

Open only required ports. Check both the host firewall and the provider rules.

## The `hidevp` menu

The `hidevp` command opens the menu from anywhere. The items depend on what is installed on the server.

| Item | What it does |
|---|---|
| Admin login details | Admin panel address and login |
| Change admin credentials/settings | Login, password, secret path, port, name |
| Domain & certificate | Add or change a domain, reissue the certificate, switch to local access |
| Show / Reissue node key | The `NODE-…` key for the master panel |
| Xray: restart / reinstall | Restart, update Xray-core, fix log permissions |
| Restart services / Logs | Restart the panels and view logs |
| Update the panel | Version check and update (see below) |
| Roll back to an older version | Install an older version |
| Reinstall / Remove the panel | Keeping data or from scratch; the database is copied to `/root` before removal |
| Language / Язык | English or Russian |

Commands without the menu:

```
hidevp-panel info                     # admin panel address and login
hidevp-panel reset-admin              # new login and password
hidevp-panel set-admin --login L --password P
hidevp-node key | rotate              # show or reissue the node key
journalctl -u hidevp-panel -f         # master panel log
journalctl -u hidevp-node -f          # work panel log
journalctl -u xray -f                 # Xray log
```

## Updates and rollback

The master panel version is shown at the top right of the admin panel. When a new version is released, a green ↑ badge appears next to it and administrators get a Telegram message. The master and work panels are versioned independently.

New versions are published only in [GitHub releases](https://github.com/pronitar/hidevp-panel/releases); panels check for them every 6 hours. The server needs access to github.com — if it has none, upload the release archive to `/root` and choose `hidevp` → "Update the panel".

**Admin panel → "Updates":**
- **Master panel** — the "Update master panel to …" button. The panel restarts in about a minute; a work panel on the same server is updated together with it.
- **Servers** — the work panel version on each server and an "Update to …" button. VPN clients stay connected.
- **Installation progress** is shown step by step with a log in a separate window; the rest of the admin panel is locked while it runs. If a master panel update fails, the previous version is restored automatically.
- **Rollback** — "Roll back…" for the master panel and "Other version…" for a server. Rollback is at your own risk: an older version may not support data from a newer one. The database is backed up automatically before a master panel rollback.

**Console:** `hidevp` → "Update the panel". The menu shows the versions on the server and finds an available one: an archive in `/root`, otherwise the latest from GitHub. If it is newer, the menu offers to update. If it is the same, it says "You have the latest version". If it is older, it warns about the risks and asks you to type the word `rollback`.

`hidevp` → "Roll back to an older version" lists copies of previous versions on the server (the installer saves them before each update in `/opt/hidevp-panel/rollback/`, last 3) and GitHub releases.

Only packages with the author's signature and a matching checksum are installed.

## Backups

The **"Backups"** section of the admin panel.

- **Automatic:** off, daily, weekly or monthly; the number of copies to keep is configurable.
- **Manual:** "Full backup" or "Selective" with checkboxes: users, servers, VPN connections, traffic statistics, payments, promo codes, notices, settings. A backup can be downloaded or saved on the server.
- **Restore:**
  - "Update data" — merge with current data: matching records are updated, new ones are added;
  - "Replace" — current data is replaced with data from the backup. For a selective backup only the data it contains is replaced.
- The administrator login, address, port and secret path of the admin panel do not change on restore. The current database is backed up automatically before a restore and can be returned with the "Roll back" button.
- Backups are stored in `/opt/hidevp-panel/master/data/backups/`. A full backup contains the node connection keys — keep it in a safe place.

## Security

- The admin panel runs on a random path and port. The password is stored as a scrypt hash. After 5 failed attempts, login from that IP is blocked for 10 minutes; a mass attempt from many IPs temporarily closes login for everyone.
- Only hashes of session tokens are stored in the database.
- Session cookie is `HttpOnly`, `SameSite=Strict`, and `Secure` over HTTPS. Origin check for state-changing requests, CSP, `X-Frame-Options` and HSTS headers.
- Website phone login: a 6-digit code valid for 5 minutes, 5 attempts, request limits per number, IP and server. The response is the same for any number, so it can't reveal whether a number is registered.
- Price, currency and promo code are checked before payment; a repeated payment is not counted twice.
- The node certificate fingerprint is checked at pairing. Check API protection separately from connection status.
- Nodes verify the Ed25519 signature of an update package and refuse unsigned packages.
- Domains, paths and service names in VPN settings are validated, request size is limited, and a backup archive is checked before restore.
- The nginx response to unknown domains depends on existing virtual hosts.
- The database, backups, node keys and Xray logs are accessible to root only.

## Project structure

```
hidevp-panel/
├── hidevp.sh              install and management menu
├── install-master.sh      master panel installer
├── install-node.sh        work panel installer
├── ports.sh               port checks
├── get.sh                 one-command installer
├── verify_release.py      release signature check
├── VERSION                master panel version
├── tools/release.py       release build and signing
├── .github/workflows/     release publishing on GitHub
├── docs/logo.svg          logo
├── master/
│   ├── app/main.py        web server: admin API, website, subscriptions
│   ├── app/bot.py         Telegram bot
│   ├── app/botui.py       bot buttons and texts
│   ├── app/payments.py    payment methods
│   ├── app/promo.py       promo codes
│   ├── app/growth.py      trial, referrals, sources, win-back
│   ├── app/devices.py     device limits by HWID
│   ├── app/monitor.py     server monitoring and traffic limits
│   ├── app/scan.py        scanner detection
│   ├── app/notices.py     notices
│   ├── app/stats.py       statistics and CSV export
│   ├── app/backup.py      backups
│   ├── app/update.py      updates and rollback
│   ├── app/sync.py        node sync, limits
│   ├── app/nodes.py       work panel client
│   ├── app/tg.py          Telegram connection (direct, via a node, via a proxy)
│   ├── app/core.py        users, Reality keys, VLESS links
│   ├── app/db.py          SQLite database
│   ├── app/i18n.py        message translation
│   ├── app/qr.py          QR code
│   ├── app/cli.py         the hidevp-panel command
│   └── static/            admin panel, personal page, login page, documentation, flags
└── node/
    ├── agent.py           node API: Xray config, statistics, online users
    ├── nodectl.py         the hidevp-node command
    └── mtproto/           MTProto proxy (mtprotoproxy, MIT)
```

Dependencies: Python 3.10+, Starlette, Uvicorn, cryptography; Xray-core (XTLS) on nodes. Country flags — [flag-icons](https://github.com/lipis/flag-icons) (MIT, license in `master/static/flags/LICENSE.txt`). MTProto proxy — [mtprotoproxy](https://github.com/alexbers/mtprotoproxy) (MIT, license in `node/mtproto/LICENSE`).

## Troubleshooting

Start with **Servers → Check**: it shows the cause of most VPN problems.

| Problem | What to do |
|---|---|
| 502 in the browser | `journalctl -u hidevp-panel -n 30 --no-pager` |
| Server is "Offline" | On the node: `systemctl status hidevp-node`; check that the API port is open at the hosting provider. Cards open instantly; each server's data loads separately |
| A server's IP changed | Work panel 1.7.2 reports the new IP to the master panel within 5 minutes. On older versions: update the server (`hidevp` → "Update the panel") — the new version reports the IP itself |
| "Port is used by another program" | Usually an old x-ui: `x-ui stop && systemctl disable x-ui`, then "Reload panel". Or choose another port |
| Xray does not start | The error is shown on the server card; `hidevp` → Xray → fix permissions or reinstall |
| Master IP changed | When installing a separate node, provide the outbound IPv4 address of the master (MASTER_IP). Allow only the master to reach the management port at your hosting provider. Check API protection after pairing. If the address changes, update the provider rule and the master address in the node’s hidevp menu. |
| "Own site" doesn't work | In "Check", look at "Own site … works". Check the domain's A record (no Cloudflare orange cloud) and that port 80 is open at the hoster. Log: `journalctl -u hidevp-caddy -n 30` |
| After a while the connection to all servers is lost | If "Check" is green and another network (Wi-Fi ↔ mobile) works, it's blocking on the provider side: try XHTTP, Hysteria2, another port, camouflage site or IP. If everyone drops at once, run `journalctl -u xray -u hidevp-node --since "1 hour ago"`, `df -h`, `free -m` on the node. Turn on "Auto server selection" so the app moves to a working server by itself |
| The app connects but there is no internet | "Check" on the server; refresh the subscription in the app, try XHTTP, another protocol (e.g. Hysteria2), another port or camouflage site |
| The bot is silent, `timed out` when saving the token | Telegram is unreachable from the master: Telegram bot → "Via a connected server" or a proxy |
| CryptoBot: error 403 or "invalid token" | Bot route "Via a connected server"; a @CryptoBot token — without the "Testnet" checkbox, a @CryptoTestnetBot token — with it |
| An invoice is not created | Press pay in the bot yourself: the administrator sees the reason in the message |
| The website login code does not arrive | The user must press /start in the bot and not block it; the phone number must be linked |
| 🌐 instead of a country flag | Servers → Refresh, or set the country code manually (Edit) |
| Forgot the admin password | `hidevp-panel reset-admin` on the master |
| "Reload panel" | Re-sends settings to all servers and restarts Xray and the bot. Helps when something gets stuck |

## Author

**pronitar** — [github.com/pronitar](https://github.com/pronitar)

Questions and suggestions — via [Issues](https://github.com/pronitar/hidevp-panel/issues).

See the [contribution guide](CONTRIBUTING.md) for reporting bugs and submitting changes.

### Support the project

If the panel is useful to you, you can support its development:

- **Boosty:** https://boosty.to/pronitar/donate
- **TON:** `UQCEpLG3CGuwFGlfwy2UkTEkYbr5sy4TUIlBi33HA0MgoFZH`
- **ETH:** `0x116414f271E19A2ccEdf8F9069206b97603e048F`
- **BTC:** `bc1q8cqyc7mp7yw98kxyr2qt4m3zxghsdz5jp0nny2`

The "❤ Donate" button in the admin panel opens the same details.
