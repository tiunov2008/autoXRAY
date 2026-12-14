# shellcheck shell=bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset XRAY_LOCATION_ASSET XRAY_LOCATION_CERT
root=/etc/autoxray-cascade
bin=/opt/autoxray-cascade
unit=autoxray-cascade.service
service=/etc/systemd/system/$unit
hook=/etc/letsencrypt/renewal-hooks/deploy/80-autoxray-cascade
# Both entry scripts resolve config.py relative to this library.
# shellcheck disable=SC2034
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
version=26.11.9
rollback=no
hook_created=no
die() { echo "$*" >&2; exit 1; }

require_host() {
    ((EUID == 0)) || die "Запустите от root."
    [[ -d /run/systemd/system ]] || die "Нужен сервер с systemd."
    if ! grep -Eq '^VERSION_ID="?(12|13)"?$' /etc/os-release || ! grep -qx 'ID=debian' /etc/os-release; then
        die "Поддерживается Debian 12 или 13."
    fi
    exec 9>/run/autoxray-cascade.lock
    flock -n 9 || die "Установка уже выполняется."
}

check_config() {
    local certdir=$1 cfg=$2
    XRAY_LOCATION_CERT="$certdir" "$bin/xray" run -test -c "$cfg"
}

manage() {
    local action=$1 role=$2
    require_host
    [[ -s $root/role && $(<"$root/role") == "$role" ]] || die "Сначала выполните установку $role."
    case "$action" in
        show)
            [[ -t 1 ]] || die "Показываю секрет только в личном терминале."
            if [[ $role == ru ]]; then
                echo "Профиль телефона. Не публикуйте QR и ссылку."
                qrencode -t ANSIUTF8 < <(tr -d '\n' < "$root/link.txt")
            else
                echo "Секрет для ru.sh. Не передавайте эту ссылку на телефон."
            fi
            cat "$root/link.txt" ;;
        check)
            check_config "$(<"$root/certdir")" "$root/config.json"
            systemctl is-active "$unit"
            local port listeners
            port=$(<"$root/port")
            listeners=$(ss -H -lntp "sport = :$port")
            [[ -n $listeners ]] || die "TCP $port не слушает."
            echo "$listeners" ;;
        *) die "Неизвестная команда." ;;
    esac
}

download_xray() {
    local arch=$1 digest=$2 dest=$3 attempt rc
    local url="https://github.com/XTLS/Xray-core/releases/download/v$version/Xray-linux-$arch.zip"
    local cache=/var/cache/autoxray-cascade
    install -d -m 700 "$cache"
    local part="$cache/$digest.part"
    for attempt in 1 2 3 4; do
        if [[ -f $part ]] && echo "$digest  $part" | sha256sum --status -c -; then
            cp "$part" "$dest"
            return 0
        fi
        echo "Загрузка Xray, попытка $attempt/4. Неполный архив сохраняется для докачки."
        rc=0
        curl -fL --progress-bar --proto '=https' --proto-redir '=https' \
            --connect-timeout 30 --max-time 1800 --speed-limit 512 --speed-time 90 \
            --continue-at - --output "$part" "$url" || rc=$?
        if [[ -f $part ]] && echo "$digest  $part" | sha256sum --status -c -; then
            cp "$part" "$dest"
            return 0
        fi
        if (( rc == 0 || rc == 33 )); then
            echo "Архив повреждён или сервер не поддерживает докачку. Сбрасываю кэш." >&2
            rm -f -- "$part"
        elif (( rc == 23 )); then
            die "Не удалось записать архив в $cache. Проверьте свободное место."
        fi
        if (( attempt < 4 )); then sleep "$((attempt * 3))"; fi
    done
    die "Не удалось получить проверенный архив Xray. Повторите запуск установщика."
}

prepare() {
    local role=$1 port=$2 pkg arch digest
    require_host
    [[ ! -e $root && ! -e $bin && ! -e $service && ! -e $hook ]] ||
        die "Уже есть файлы Cascade. Используйте check или show. Перезапись отключена."
    [[ -t 0 && -t 1 ]] || die "Нужен личный интерактивный терминал."
    case "$(dpkg --print-architecture)" in
        amd64) arch=64; digest=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
        arm64) arch=arm64-v8a; digest=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
        *) die "Нужен amd64 или arm64." ;;
    esac
    pkg=qrencode
    if [[ $role == eu ]]; then pkg=certbot; fi
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl unzip python3 iproute2 openssl "$pkg"
    local listeners
    listeners=$(ss -H -ltn "sport = :$port")
    [[ -z $listeners ]] || die "TCP $port уже занят. Действующие службы не остановлены."
    stage=$(mktemp -d /etc/.autoxray.XXXXXXXX)
    trap cleanup EXIT
    mkdir "$stage/state" "$stage/core"
    download_xray "$arch" "$digest" "$stage/xray.zip"
    echo "$digest  $stage/xray.zip" | sha256sum -c -
    unzip -q "$stage/xray.zip" xray geoip.dat geosite.dat -d "$stage/core"
    chmod 755 "$stage/core" "$stage/core/xray"
    chmod 644 "$stage"/core/*.dat
    echo "$role" > "$stage/state/role"
    echo "$port" > "$stage/state/port"
}

cleanup() {
    if [[ $rollback == yes ]]; then
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
        rm -f -- "$service"
        if [[ $hook_created == yes ]]; then rm -f -- "$hook"; fi
        systemctl daemon-reload || true
        rm -rf -- "$root" "$bin"
    fi
    [[ $stage == /etc/.autoxray.???????? ]] && rm -rf -- "$stage"
}

activate() {
    local certdir=$1
    echo "$certdir" > "$stage/state/certdir"
    XRAY_LOCATION_CERT="$certdir" "$stage/core/xray" run -test -c "$stage/state/config.json"
    cat > "$stage/unit" <<EOF
[Unit]
Description=autoXRAY Cascade
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
LoadCredential=config.json:$root/config.json
Environment=XRAY_LOCATION_CERT=%d
Environment=XRAY_LOCATION_ASSET=$bin
ExecStartPre=$bin/xray run -test -c %d/config.json
ExecStart=$bin/xray run -c %d/config.json
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitCORE=0
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
EOF
    if [[ $certdir != / ]]; then
        printf 'LoadCredential=%s:%s/%s\n' fullchain.pem "$certdir" fullchain.pem \
            privkey.pem "$certdir" privkey.pem >> "$stage/unit"
    fi
    printf '\n[Install]\nWantedBy=multi-user.target\n' >> "$stage/unit"
    rollback=yes
    install -d -m 755 "$bin"
    install -m 755 "$stage/core/xray" "$bin/"
    install -m 644 "$stage"/core/*.dat "$bin/"
    mv -T "$stage/state" "$root"
    install -m 644 "$stage/unit" "$service"
    if [[ $certdir != / ]]; then
        install -d -m 755 "$(dirname "$hook")"
        hook_created=yes
        cat > "$hook" <<EOF
#!/bin/sh
set -eu
[ "\$RENEWED_LINEAGE" = "$certdir" ] || exit 0
XRAY_LOCATION_CERT="$certdir" $bin/xray run -test -c $root/config.json
systemctl try-restart $unit
EOF
        chmod 700 "$hook"
    fi
    systemctl daemon-reload
    systemctl enable --now "$unit"
    sleep 2
    systemctl is-active --quiet "$unit"
    [[ -n $(ss -H -ltn "sport = :$(<"$root/port")") ]] ||
        die "Xray не открыл порт. См. journalctl -u $unit"
    rollback=no
    echo "Служба $unit запущена."
}
