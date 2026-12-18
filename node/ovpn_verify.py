"""OpenVPN tls-verify hook. Never interpolate certificate fields into a command."""
import json
import os
import sys
import time
from pathlib import Path


def allowed(devices, env, now):
    cn = env.get("X509_0_CN", "")
    device = devices.get(cn)
    if not device or (device["expires"] and device["expires"] <= now):
        return False
    fingerprint = env.get("tls_digest_sha256_0", "").replace(":", "").lower()
    serial = env.get("tls_serial_hex_0", "").replace(":", "").lower().lstrip("0")
    return device["fingerprint"] == fingerprint and device["serial"] == serial


if __name__ == "__main__":
    if int(sys.argv[2]) == 0:
        sys.exit(0 if allowed(json.loads(Path(sys.argv[1]).read_text()), os.environ, time.time()) else 1)
