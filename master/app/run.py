import uvicorn

from .db import get_setting, init_db, set_setting
from .payments import warn_unrecorded_orders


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


def main():
    init_db()
    if get_setting("admin_allow") == "local":
        print("Local admin access only. To allow your IP over HTTPS, run "
              "hidevp-panel admin-allow IP from the server console.", flush=True)
    warn_unrecorded_orders()
    uvicorn.run("app.main:build_app", factory=True,
                host="127.0.0.1", port=local_listener(), access_log=False,
                proxy_headers=True, forwarded_allow_ips="127.0.0.1", log_level="warning",
                server_header=False)


if __name__ == "__main__":
    main()
