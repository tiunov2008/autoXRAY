#!/usr/bin/env bash
# No network or installation. Run in the same container as validate.sh.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
python3 bundle.py --check
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for role in eu ru; do
    file=standalone/$role.sh
    bash -n "$file"
    shellcheck "$file"
    mkdir -p "$tmp/$role/state"
    # Replace host operations and certificate issuance, keeping the real CLI and embedded Python.
    # shellcheck disable=SC2016
    sed '/^case /i\
prepare() { PATH=/usr/local/bin:$PATH; stage=$PWD; ln -s /opt/test "$stage/core"; }\
ss() { :; }\
certbot() { [[ $* == *"--email mail@eu.example.org"* ]]; exit 0; }\
activate() { :; }\
manage() { :; }
s/^ *check_tls(parse_bridge.*$/            pass/
s|^certdir=/etc/letsencrypt/live/.*|certdir=$PWD/test-cert|' "$file" > "$tmp/$role/run.sh"
done
(cd "$tmp/eu" && bash run.sh install eu.example.org)
(cd "$tmp/ru" && bash run.sh install ru.example.org < "$tmp/eu/state/link.txt")
grep -q '@ru.example.org:4443?' "$tmp/ru/state/link.txt"
grep -q '#Cascade-RU$' "$tmp/ru/state/link.txt"
for role in eu ru; do
    grep -q '&fp=firefox&' "$tmp/$role/state/link.txt"
done
echo 'OK: standalone EU -> hidden RU input -> phone link'
