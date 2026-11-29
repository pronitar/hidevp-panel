#!/bin/bash
set -e
URL="https://github.com/pronitar/hidevp-panel/releases/latest/download/latest.json"
RELEASE_PUBLIC_KEY="1LAtdGkSxujq5P4Er4tQduBTSeXq+8SJdf3HU7ILl5A="

[ "$(id -u)" -eq 0 ] || { echo "Run as root / Запустите от root: sudo -i"; exit 1; }
command -v apt-get >/dev/null || { echo "Ubuntu 22.04+ / Debian 11+ required"; exit 1; }
need=()
for c in curl unzip python3; do command -v "$c" >/dev/null || need+=("$c"); done
if ! /usr/bin/python3 -c 'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey' 2>/dev/null; then
  need+=(python3-cryptography)
fi
if [ ${#need[@]} -gt 0 ]; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" >/dev/null
fi

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL --max-time 20 "$URL" -o "$tmp/latest.json"
file=$(/usr/bin/python3 - "$tmp/latest.json" "$RELEASE_PUBLIC_KEY" <<'PY_VERIFY_MANIFEST'
import base64
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
signature = base64.b64decode(manifest.pop("signature"), validate=True)
signed = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
key = Ed25519PublicKey.from_public_bytes(base64.b64decode(sys.argv[2], validate=True))
key.verify(signature, signed)
version = manifest["version"]
if (manifest["app"] != "hidevp-panel" or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}", version)
        or manifest["file"] != f"hidevp-panel-{version}.zip"):
    sys.exit("Invalid HideVP release manifest")
print(manifest["file"])
PY_VERIFY_MANIFEST
) || { echo "!!! bad release signature or manifest / подпись или манифест релиза не прошли проверку"; exit 1; }

echo ">>> $file"
curl -fSL --progress-bar --max-time 300 "${URL%/*}/$file" -o "$tmp/p.zip"
/usr/bin/python3 - "$tmp/latest.json" "$tmp/p.zip" <<'PY_VERIFY_ARCHIVE'
import hashlib
import json
import sys
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
digest = hashlib.sha256()
with open(sys.argv[2], "rb") as archive:
    for chunk in iter(lambda: archive.read(1024 * 1024), b""):
        digest.update(chunk)
if digest.hexdigest() != manifest["sha256"]:
    sys.exit("Checksum mismatch / Контрольная сумма не совпала")
PY_VERIFY_ARCHIVE

unzip -q -o "$tmp/p.zip" -d "$tmp/x"
[ -f "$tmp/x/hidevp-panel/hidevp.sh" ]
rm -rf /root/hidevp-panel; mv "$tmp/x/hidevp-panel" /root/hidevp-panel
cp "$tmp/p.zip" /root/hidevp-panel.zip
cd /root/hidevp-panel
if [ -t 0 ]; then exec bash hidevp.sh; else exec bash hidevp.sh </dev/tty; fi
