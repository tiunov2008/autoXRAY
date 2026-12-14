#!/usr/bin/env bash
# shellcheck source=lib.bash
source "$(dirname -- "$0")/lib.bash" || exit 1
case "${1:-}" in
    check|show) manage "$1" ru; exit ;;
    install) [[ $# == 2 || $# == 3 ]] || die "Укажите публичный IPv4 или домен RU." ;;
    *) die "bash ru.sh install RU_ADDRESS [REALITY_SNI] | check | show" ;;
esac
prepare ru 4443
read -r -s -p 'Вставьте секретную ссылку из eu.sh и нажмите Enter: ' bridge
echo
printf '%s\n' "$bridge" | python3 -IB "$here/config.py" ru "$2" "$stage/state" \
    "$stage/core/xray" "${3:-ozon.ru}"
unset bridge
activate /
manage show ru
