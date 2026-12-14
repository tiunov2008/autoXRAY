#!/usr/bin/env bash
# shellcheck source=lib.bash
source "$(dirname -- "$0")/lib.bash" || exit 1
case "${1:-}" in
    check|show) manage "$1" eu; exit ;;
    install) [[ $# == 3 ]] || die "Укажите домен EU и e-mail для Let's Encrypt." ;;
    *) die "bash eu.sh install EU_DOMAIN EMAIL | check | show" ;;
esac
domain=$2
[[ $domain =~ ^[a-z0-9][a-z0-9.-]*\.[a-z]+$ && $3 == ?*@?*.* ]] || die "Проверьте домен и e-mail."
prepare eu 443
python3 -IB "$here/config.py" eu "$domain" "$stage/state"
certdir=/etc/letsencrypt/live/$domain
if [[ ! -s $certdir/fullchain.pem ]]; then
    [[ -z $(ss -H -ltn 'sport = :80') ]] || die "TCP 80 нужен для выпуска сертификата."
    certbot certonly --standalone --cert-name "$domain" --email "$3" -d "$domain"
fi
openssl x509 -in "$certdir/fullchain.pem" -noout -checkend 3600
openssl verify -verify_hostname "$domain" -untrusted "$certdir/chain.pem" "$certdir/cert.pem"
systemctl enable --now certbot.timer
activate "$certdir"
manage show eu
