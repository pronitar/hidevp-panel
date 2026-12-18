import ipaddress
import os
import socket

import uvicorn

from .db import get_setting, init_db, set_setting
from .payments import warn_unrecorded_orders
from .legacy_http import active_url
from .ip_listener import HeaderProtocol, IpServer


def local_listener():
    port = int(get_setting("web_port", "8080"))
    if get_setting("listen_host") != "127.0.0.1":
        set_setting("listen_host", "127.0.0.1")
    url = get_setting("public_url")
    local = f"http://127.0.0.1:{port}"
    if not url.startswith("https://") and url != local:
        set_setting("public_url", local)
        print(f"Public HTTP disabled. Use ssh -N -L {port}:127.0.0.1:{port} user@server and hidevp-panel info", flush=True)
    return port


def admin_http_address(port):
    value = os.environ.get("HIDEVP_ADMIN_HTTP", "")
    if not value:
        return None
    try:
        host, number = value.split(":")
        ip = ipaddress.IPv4Address(host)
        if (number == str(port) and 0 < port <= 65535 and not ip.is_loopback
                and not ip.is_multicast and not ip.is_reserved and ip.packed[0] != 0):
            return host, port
    except ValueError:
        pass
    print("Invalid HIDEVP_ADMIN_HTTP. Keeping local access only.", flush=True)
    return None


def main():
    init_db()
    if get_setting("admin_allow") == "local":
        print("Local admin access only. To allow your IP over HTTPS, run "
              "hidevp-panel admin-allow IP from the server console.", flush=True)
    warn_unrecorded_orders()
    legacy = active_url()
    port = int(get_setting("web_port")) if legacy else local_listener()
    address = None if legacy or get_setting("public_url").startswith("https://") else admin_http_address(port)
    options = dict(factory=True, host="127.0.0.1", port=port, access_log=False,
                   proxy_headers=True, forwarded_allow_ips="127.0.0.1", log_level="warning",
                   server_header=False)
    if not legacy and not address:
        return uvicorn.run("app.main:build_app", **options)

    from .main import build_app
    options.update(loop="asyncio", http=HeaderProtocol, ws="none", proxy_headers=False)
    if legacy:
        options.update(host="0.0.0.0")
        config = uvicorn.Config(lambda: build_app(ip_listener=True), **options)
        with socket.create_server(("0.0.0.0", port)) as listener:
            return IpServer(config).run(sockets=[listener])

    with socket.create_server(("127.0.0.1", port)) as local:
        try:
            external = socket.create_server(address)
        except OSError:
            print("Cannot bind HIDEVP_ADMIN_HTTP. Keeping local access only.", flush=True)
            config = uvicorn.Config(build_app, **options)
            return uvicorn.Server(config).run(sockets=[local])
        with external:
            config = uvicorn.Config(lambda: build_app(admin_http=address, ip_listener=True), **options)
            return IpServer(config).run(sockets=[local, external])


if __name__ == "__main__":
    main()
