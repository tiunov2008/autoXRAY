#!/usr/bin/env bash
# Runs offline in a disposable Linux container. No systemd, firewall or external DNS.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export XRAY_LOCATION_CERT=$tmp
export XRAY_LOCATION_ASSET=/opt/test
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=eu.example.org \
    -addext 'subjectAltName=DNS:eu.example.org' -keyout "$tmp/privkey.pem" \
    -out "$tmp/fullchain.pem" 2>/dev/null
python3 -B config.py eu eu.example.org "$tmp"
python3 -B - "$tmp" <<'PY'
from config import build_ru
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
bridge = (p/'link.txt').read_text().strip()
ru, phone = build_ru("ru.example.org", bridge, "/opt/test/xray", "example.net")
(p/'ru.json').write_text(json.dumps(ru))
(p/'phone.txt').write_text(phone)
PY
for config in "$tmp/config.json" "$tmp/ru.json"; do
    /opt/test/xray run -test -c "$config"
done
python3 -B tests/loopback.py "$tmp"
