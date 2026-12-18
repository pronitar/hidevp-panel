"""Ephemeral OpenVPN instances. No keys or startup configuration survive reboot."""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path("/run/hidevp-ovpn")
VERIFY = Path(__file__).with_name("ovpn_verify.py").resolve()
LOCK = threading.RLock()
LEASE = 600
last_sync = 0.0
last_check = 0.0
running = {}
PRIVATE = [ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
DENY = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")


def check(ok, msg="invalid OpenVPN network"):
    if not ok:
        raise ValueError(msg)


def number(n, low=1, high=2147483647):
    return type(n) is int and low <= n <= high


def private(cidr):
    check(type(cidr) is str)
    net = ipaddress.IPv4Network(cidr)
    check(str(net) == cidr and any(net.subnet_of(p) for p in PRIVATE))
    return net


def validate(networks, busy):
    check(isinstance(networks, list) and len(networks) <= 64)
    ids, ports, nets, cas = set(), set(busy), [], set()
    for n in networks:
        check(isinstance(n, dict) and set(n) == set("id mode port subnet routes dns ca cert key tls_crypt devices".split()))
        check(number(n["id"]) and n["id"] not in ids)
        ids.add(n["id"])
        check(number(n["port"], 1024, 65535) and n["port"] not in ports, "OpenVPN UDP port conflict")
        ports.add(n["port"])
        net = private(n["subnet"])
        check(net.prefixlen == 24 and net not in nets, "OpenVPN subnet conflict")
        nets.append(net)
        mode = n["mode"]
        check(mode in ("mesh", "office", "full"))
        check(type(n["routes"]) is list and len(n["routes"]) <= 64)
        routes = [private(x) for x in n["routes"]]
        check(bool(routes) == (mode == "office"))
        check(type(n["dns"]) is list and len(n["dns"]) <= 3)
        check(mode != "mesh" or not n["dns"])
        check(mode != "full" or n["dns"])
        for value in n["dns"]:
            ip = ipaddress.IPv4Address(value)
            check(str(ip) == value and (any(ip in route for route in routes) if mode == "office"
                                        else not any(ip in ipaddress.IPv4Network(x) for x in DENY)))
        check(re.fullmatch(r"-----BEGIN OpenVPN Static key V1-----\n(?:[a-f0-9]{32}\n){16}-----END OpenVPN Static key V1-----\n", n["tls_crypt"]))
        ca, cert = [x509.load_pem_x509_certificate(n[k].encode()) for k in ("ca", "cert")]
        key = serialization.load_pem_private_key(n["key"].encode(), password=None)
        check(ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) not in cas)
        cas.add(ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        check(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        check(ExtendedKeyUsageOID.SERVER_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        check(re.fullmatch("hvs-[a-f0-9]{32}", cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value))
        cert.verify_directly_issued_by(ca)
        check(key.public_key() == cert.public_key())
        now = datetime.now(timezone.utc)
        check(all(c.not_valid_before_utc <= now < c.not_valid_after_utc for c in (ca, cert)))
        check(type(n["devices"]) is list and len(n["devices"]) <= 253)
        seen = set()
        for d in n["devices"]:
            check(type(d) is dict and set(d) == set("id cn ip serial fingerprint expires".split()))
            check(number(d["id"]) and number(d["expires"], 0, 2**63 - 1))
            check(re.fullmatch("hvp-[a-f0-9]{32}", d["cn"]))
            check(re.fullmatch("[a-f0-9]{64}", d["fingerprint"]) and re.fullmatch("[1-9a-f][a-f0-9]{0,39}", d["serial"]))
            ip = ipaddress.IPv4Address(d["ip"])
            check(str(ip) == d["ip"] and net[1] < ip < net.broadcast_address)
            for k in ("id", "cn", "ip", "serial", "fingerprint"):
                check((k, d[k]) not in seen)
                seen.add((k, d[k]))
    for n in networks:
        for i, route in enumerate(n["routes"]):
            check(not any(private(route).overlaps(private(other)) for other in n["routes"][:i]))
            check(not any(private(route).overlaps(net) for net in nets), "OpenVPN route overlaps a tunnel")


def interface(n):
    return f"hvo{n['id']}"


def config(n, path):
    net = private(n["subnet"])
    lines = ["ignore-unknown-option disable-dco", "disable-dco", "proto udp4", "multihome", f"port {n['port']}", "dev-type tun", f"dev {interface(n)}",
             "topology subnet", f"server {net.network_address} {net.netmask} nopool",
             "tls-version-min 1.2", "dh none", "data-ciphers AES-256-GCM:AES-128-GCM",
             "remote-cert-tls client", "verify-client-cert require", "ccd-exclusive", "client-config-dir ccd",
             "ca ca.pem", "cert cert.pem", "key key.pem", "tls-crypt tls.key", "script-security 2",
             f'tls-verify "/usr/bin/python3 -I {VERIFY} {path}/acl.json"', "x509-track CN",
             "keepalive 10 60", "max-routes-per-client 1", "status-version 3", "status status 2", "verb 3"]
    if n["mode"] == "full":
        lines.extend(['push "redirect-gateway def1 ipv6 block-local"', "block-ipv6",
                      'push "ifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1"'])
    if n["mode"] == "mesh":
        lines.append("client-to-client")
    for route in n["routes"]:
        dst = private(route)
        lines.append(f'push "route {dst.network_address} {dst.netmask}"')
    for dns in n["dns"]:
        lines.append(f'push "dhcp-option DNS {dns}"')
    return "\n".join(lines) + "\n"


def command(*args, stdin=None, ok=(0,)):
    result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=12)
    if result.returncode not in ok:
        raise RuntimeError(f"{args[0]} failed ({result.returncode})")
    return result.stdout.strip()


def policy(networks, ipv6=False):
    rules = {"INPUT": [], "FORWARD": []}
    if not ipv6:
        rules["POSTROUTING"] = []
    for n in networks:
        dev, subnet = interface(n), n["subnet"]
        rules["INPUT"].append(f"-i {dev} -j DROP")
        fwd = rules["FORWARD"]
        if not ipv6 and n["mode"] != "mesh":
            fwd.append(f"! -s {subnet} -i {dev} -j DROP")
            for other in networks:
                fwd.append(f"-i {dev} -o {interface(other)} -j DROP")
            if n["mode"] == "office":
                for route in n["routes"]:
                    fwd.append(f"-d {route} -i {dev} -j ACCEPT")
            else:
                for dst in DENY:
                    fwd.append(f"-d {dst} -i {dev} -j DROP")
                fwd.append(f"-i {dev} -j ACCEPT")
            fwd.append(f"-d {subnet} -o {dev} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
            rules["POSTROUTING"].append(f"-s {subnet} -j MASQUERADE")
        fwd.extend([f"-i {dev} -j DROP", f"-o {dev} -j DROP"])
    if not ipv6:
        rules["INPUT"].extend(f"-p udp -m udp --dport {n['port']} -j ACCEPT" for n in networks)
    return rules


def normalized(rule):
    # Compare canonical networks and unordered connection states, keeping all other tokens and rule order.
    words = rule.split()
    for i, token in enumerate(words[:-1]):
        if token in ("-s", "-d"):
            words[i + 1] = str(ipaddress.ip_network(words[i + 1], strict=False))
        elif token == "--ctstate":
            words[i + 1] = ",".join(sorted(words[i + 1].split(",")))
    return tuple(words)


def firewall(networks):
    for ipv6 in (False, True):
        tool = "ip6tables" if ipv6 else "iptables"
        for base, rules in policy(networks, ipv6).items():
            table = "nat" if base == "POSTROUTING" else "filter"
            name = "HVP-OVPN-" + base
            jump = f"-A {base} -j {name}"

            def inspect():
                rows = command(tool, "-w", "5", "-t", table, "-S").splitlines()
                base_rules = [r for r in rows if r.startswith(f"-A {base} ")]
                managed = [normalized(r) for r in rows if r.startswith(f"-A {name} ")]
                index = int(base == "INPUT" and bool(base_rules) and base_rules[0].endswith(" -j HIDEVP-API"))
                return base_rules, managed, index, f"-N {name}" in rows

            existing, old, pos, found = inspect()
            statements = [f"-A {name} {r}" for r in rules]
            expected = [normalized(r) for r in statements]
            if not networks and not found and jump not in existing:
                continue
            if networks and existing[pos:pos+1] == [jump] and existing.count(jump) == 1 and old == expected:
                continue
            batch = ["*" + table]
            if networks:
                batch.append(f":{name} - [0:0]")
            batch.extend([f"-D {base} -j {name}"] * existing.count(jump))
            if networks:
                batch += statements + [f"-I {base} {pos+1} -j {name}"]
            elif found:
                batch += [f"-F {name}", f"-X {name}"]
            command(tool + "-restore", "--noflush", "-w", "5", stdin="\n".join(batch + ["COMMIT", ""]))
            after, actual, pos, found = inspect()
            if networks:
                check(after[pos:pos+1] == [jump] and after.count(jump) == 1 and actual == expected,
                      "OpenVPN firewall not applied")
            else:
                check(not found and jump not in after, "OpenVPN firewall cleanup failed")


def unit(path):
    return f"hidevp-ovpn-{path.name}.service"


def active(path):
    return command("systemctl", "is-active", unit(path), ok=(0, 3, 4)) == "active"


def stop(path):
    state = command("systemctl", "show", "-p", "ActiveState", "--value", unit(path), ok=(0, 1, 4))
    if state not in ("inactive", "failed", ""):
        command("systemctl", "stop", unit(path))
    check(not active(path), "OpenVPN stop failed")
    shutil.rmtree(path)


def up(n):
    return Path("/sys/class/net", interface(n)).exists()


def start(n, path, digest):
    check(not Path("/sys/class/net", interface(n)).exists(), "OpenVPN interface conflict")
    path.mkdir(mode=0o700)
    (path / "ccd").mkdir(mode=0o700)
    files = {"ca.pem": n["ca"], "cert.pem": n["cert"], "key.pem": n["key"], "tls.key": n["tls_crypt"],
             "acl.json": json.dumps({d["cn"]: d for d in n["devices"]}), "server.conf": config(n, path)}
    for d in n["devices"]:
        files["ccd/" + d["cn"]] = f"ifconfig-push {d['ip']} 255.255.255.0\n"
    for name, value in files.items():
        (path / name).write_text(value)
        (path / name).chmod(0o600)
    command("systemd-run", "--collect", "--unit=" + unit(path), "--service-type=exec",
            "--property=BindsTo=hidevp-node.service", "--property=After=hidevp-node.service",
            "--property=UMask=0077", "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes",
            "--property=ProtectHome=yes", "--property=ProtectSystem=strict", "--property=ReadWritePaths=" + str(path),
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
            "/usr/sbin/openvpn", "--cd", str(path), "--config", "server.conf")
    for _ in range(40):
        if up(n) and active(path):
            (path / "hash").write_text(digest)
            return
        time.sleep(0.1)
    raise RuntimeError(f"{unit(path)} failed to start")


def sessions(n, path):
    result = {"id": n["id"], "online": [], "sessions_known": False}
    try:
        status = path / "status"
        rows = status.read_text().splitlines()
        if not rows or rows[-1] != "END" or time.time() - status.stat().st_mtime > 12:
            return result
        ids = {d["cn"]: d["id"] for d in n["devices"]}
        online = [ids[r.split("\t")[1]] for r in rows if r.startswith("CLIENT_LIST\t")]
        result.update(online=sorted(set(online)), sessions_known=True)
    except (OSError, KeyError, IndexError, UnicodeError):
        pass
    return result


def directories():
    return [p for p in ROOT.iterdir() if p.name.isdecimal() and p.is_dir()] if ROOT.exists() else []


def cleanup():
    failures = []
    for path in directories():
        try:
            stop(path)
        except Exception:
            failures.append(path.name)
    check(not failures, "OpenVPN stop unconfirmed")
    if ROOT.exists():
        firewall([])
        ROOT.rmdir()
    running.clear()


def preflight(networks):
    check(Path("/usr/sbin/openvpn").is_file(), "OpenVPN package missing")
    check(Path("/dev/net/tun").exists(), "TUN missing")
    if any(n["mode"] != "mesh" for n in networks):
        check(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1", "IPv4 forwarding off: hidevp → Xray → 6")
    routes = json.loads(command("ip", "-j", "-4", "route", "show", "table", "all"))
    for n in networks:
        if not (ROOT / str(n["id"])).exists():
            check(not Path("/sys/class/net", interface(n)).exists(), "OpenVPN interface conflict")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                try:
                    probe.bind(("0.0.0.0", n["port"]))
                except OSError:
                    raise ValueError("OpenVPN UDP port conflict") from None
        for route in routes:
            dst = route.get("dst", "default")
            if dst != "default" and route.get("dev") != interface(n):
                check(not private(n["subnet"]).overlaps(ipaddress.IPv4Network(dst)), "OpenVPN subnet overlaps host route")


def digest(n):
    # Include server directives so upgrades also refresh unchanged networks.
    rendered = config(n, ROOT / str(n["id"]))
    return hashlib.sha256(json.dumps([n, rendered], sort_keys=True).encode()).hexdigest()


def reconcile(networks):
    if not networks:
        cleanup()
        return []
    ROOT.mkdir(mode=0o700, exist_ok=True)
    desired = {str(n["id"]): digest(n) for n in networks}
    for path in directories():
        if (path.name not in desired or not (path / "hash").exists()
                or (path / "hash").read_text() != desired[path.name] or not active(path)
                or not up({"id": int(path.name)})):
            stop(path)
    preflight(networks)
    firewall(networks)
    results = []
    for n in networks:
        path = ROOT / str(n["id"])
        if not path.exists():
            start(n, path, desired[path.name])
        results.append(sessions(n, path))
    running.clear()
    running.update({n["id"]: n for n in networks})
    return results


def sync(networks, busy=()):
    global last_sync, last_check
    with LOCK:
        try:
            validate(networks, busy)
            now = time.time()
            ready = [dict(n, devices=[d for d in n["devices"] if not d["expires"] or d["expires"] > now])
                     for n in networks]
            result = reconcile(ready)
            last_check = last_sync = time.monotonic()
            return {"ok": True, "networks": result, "error": ""}
        except Exception as exc:
            error = str(exc) if isinstance(exc, (ValueError, RuntimeError)) and str(exc).startswith(("OpenVPN", "IPv4", "TUN", "hidevp-ovpn", "systemctl", "systemd-run", "iptables", "ip6tables")) else type(exc).__name__
            try:
                cleanup()
            except Exception:
                error += "; cleanup unconfirmed"
            return {"ok": False, "networks": [], "error": error[:200]}


def tick():
    global last_check
    with LOCK:
        if not running:
            if ROOT.exists():
                cleanup()
            return
        if time.monotonic() - last_sync >= LEASE:
            cleanup()
            return
        if time.monotonic() - last_check >= 12:
            try:
                firewall(list(running.values()))
                last_check = time.monotonic()
            except Exception:
                cleanup()
                raise
        now = time.time()
        for nid, n in list(running.items()):
            if any(d["expires"] and d["expires"] <= now for d in n["devices"]):
                stop(ROOT / str(nid))
                del running[nid]
                updated = dict(n, devices=[d for d in n["devices"] if not d["expires"] or d["expires"] > now])
                start(updated, ROOT / str(nid), digest(updated))
                running[nid] = updated


if __name__ == "__main__":
    cleanup()
