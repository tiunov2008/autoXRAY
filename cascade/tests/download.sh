#!/usr/bin/env bash
# Simulate an interrupted GitHub response without network access.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
sed "s|local cache=/var/cache/autoxray-cascade|local cache=$tmp/cache|" lib.bash > "$tmp/lib"
# shellcheck source=lib.bash
source "$tmp/lib"
sleep() { :; }
curl() {
    [[ " $* " == *' --continue-at - '* ]] || exit 1
    while [[ $1 != --output ]]; do shift; done
    if [[ ! -s $2 ]]; then
        printf abc > "$2"
        return 28
    fi
    [[ $(<"$2") == abc ]] || exit 1
    printf def >> "$2"
}
hash=$(printf abcdef | sha256sum | cut -d' ' -f1)
download_xray 64 "$hash" "$tmp/archive"
[[ $(<"$tmp/archive") == abcdef ]]
curl() { exit 1; }
download_xray 64 "$hash" "$tmp/reused"
cmp "$tmp/archive" "$tmp/reused"
echo 'OK: timeout, resume, digest and reuse'
