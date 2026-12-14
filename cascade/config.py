"""Build private Xray configs locally. Only the two shell entry points install services."""
import ipaddress
import json
from pathlib import Path
import re
import secrets
import ssl
import socket
import subprocess
import sys
import urllib.parse as url
import uuid


def require(condition, message):
    if not condition:
        raise ValueError(message)


def hostname(value):
    labels = value.split(".")
    require(len(value) <= 253 and len(labels) >= 2 and not labels[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels),
            "Нужен домен в ASCII без схемы и порта.")
    return value


def endpoint(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return hostname(value)
    require(ip.is_global and not ip.is_multicast, "Нужен публичный IPv4 RU.")
    return str(ip)


def base(ru):
    exits = [] if ru else [{"tag": "DIRECT", "protocol": "freedom"}]
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [],
        "outbounds": exits + [{"tag": "BLOCK", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"domain": ["geosite:category-ads"], "outboundTag": "BLOCK"},
        ]},
    }


def inbound(tag, port, user, stream):
    return {"tag": tag, "port": port, "listen": "0.0.0.0", "protocol": "vless",
            "settings": {"clients": [{"id": user}], "decryption": "none"},
            "sniffing": {"enabled": True, "routeOnly": True, "destOverride": ["http", "tls", "quic"]},
            "streamSettings": stream}


def link(user, addr, port, name, **options):
    query = url.urlencode(dict(encryption="none", **options))
    return f"vless://{user}@{addr}:{port}?{query}#{name}"


def build_eu(domain):
    domain = hostname(domain)
    user = str(uuid.uuid4())
    path = "/" + secrets.token_hex(12) + "/"
    cfg = base(False)
    cfg["inbounds"].append(inbound("VLESS_XHTTP", 443, user, {
        "network": "xhttp", "security": "tls",
        "tlsSettings": {"alpn": ["h2", "http/1.1"], "minVersion": "1.2",
                        "certificates": [{"certificateFile": "fullchain.pem", "keyFile": "privkey.pem"}]},
        "xhttpSettings": {"mode": "stream-up", "path": path},
    }))
    return cfg, link(user, domain, 443, "Cascade-EU", security="tls", type="xhttp",
                     sni=domain, alpn="h2", fp="firefox", path=path, mode="stream-up")


def parse_bridge(uri):
    require(len(uri) < 2048 and not any(c.isspace() for c in uri), "Проверьте ссылку EU.")
    parts = url.urlsplit(uri)
    require(parts.scheme == "vless" and parts.hostname and parts.port == 443
            and parts.username and parts.password is None, "Нужна ссылка из eu.sh.")
    domain = hostname(parts.hostname)
    user = str(uuid.UUID(parts.username))
    params = url.parse_qs(parts.query, strict_parsing=True, keep_blank_values=True)
    path = params.pop("path", [""])
    require(params == dict(encryption=["none"], security=["tls"], type=["xhttp"],
                           sni=[domain], alpn=["h2"], fp=["firefox"], mode=["stream-up"])
            and len(path) == 1 and re.fullmatch(r"/[0-9a-f]{24}/", path[0]),
            "Параметры ссылки EU повреждены.")
    return domain, user, path[0]


def check_tls(domain):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection((domain, 443), timeout=10) as conn:
        with ctx.wrap_socket(conn, server_hostname=domain) as tls:
            require(tls.selected_alpn_protocol() == "h2", "На EU отсутствует HTTP/2.")


def build_ru(address, bridge, xray, target):
    address = endpoint(address)
    target = hostname(target)
    domain, inter_id, path = parse_bridge(bridge)
    require(address != domain and target not in (domain, address), "Проверьте домены RU, EU и SNI.")
    keys = subprocess.check_output([xray, "x25519"], text=True).splitlines()
    fields = dict(line.split(": ", 1) for line in keys if ": " in line)
    private, public = fields["PrivateKey"], fields["Password (PublicKey)"]
    require(all(re.fullmatch(r"[\w-]{43}", k, re.ASCII) for k in (private, public)),
            "Не удалось создать ключи REALITY.")
    phone, sid = str(uuid.uuid4()), secrets.token_hex(8)
    cfg = base(True)
    cfg["inbounds"].append(inbound("RU_VLESS_REALITY", 4443, phone, {
        "network": "raw", "security": "reality",
        "realitySettings": {"show": False, "xver": 0, "target": target + ":443",
                            "serverNames": [target], "privateKey": private, "shortIds": [sid]},
    }))
    cfg["outbounds"].insert(0, {
        "tag": "TO_EU", "protocol": "vless",
        "settings": {"address": domain, "port": 443, "id": inter_id, "encryption": "none"},
        "streamSettings": {"network": "xhttp", "security": "tls",
                           "tlsSettings": {"alpn": ["h2"], "serverName": domain, "fingerprint": "firefox"},
                           "xhttpSettings": {"mode": "stream-up", "path": path}},
    })
    return cfg, link(phone, address, 4443, "Cascade-RU", type="tcp", security="reality",
                     sni=target, fp="firefox", pbk=public, sid=sid, headerType="none")


def ads_only(previous, role):
    require(role in ("ru", "eu"), "Неизвестная роль")
    ru = role == "ru"
    expected = "RU_VLESS_REALITY" if ru else "VLESS_XHTTP"
    require([i["tag"] for i in previous["inbounds"]] == [expected], "Неизвестный вход")
    tags = [o["tag"] for o in previous["outbounds"]]
    allowed = ["TO_EU", "DIRECT", "BLOCK", "DNS_OUT"] if ru else ["DIRECT", "BLOCK", "DNS_OUT"]
    require(tags in (allowed, [allowed[0], "BLOCK"]), "Нестандартные выходы")
    result = base(ru)
    if ru:
        result["outbounds"].insert(0, previous["outbounds"][0])
    result["inbounds"] = [dict(i, sniffing=dict(i["sniffing"], routeOnly=True))
                          for i in previous["inbounds"]]
    return result


def update_installed():
    import fcntl
    import os
    import tempfile
    import time
    os.umask(0o077)
    folder = Path("/etc/autoxray-cascade")
    path = folder / "config.json"
    unit = "autoxray-cascade.service"
    lock = open("/run/autoxray-cascade.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    role = (folder / "role").read_text().strip()
    old = json.loads(path.read_bytes())
    new = ads_only(old, role)
    if old == new:
        print(role, "Правила уже обновлены.")
        return
    env = dict(os.environ, XRAY_LOCATION_CERT=(folder / "certdir").read_text().strip(),
               XRAY_LOCATION_ASSET="/opt/autoxray-cascade")
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        candidate = Path(temp) / "config.json"
        candidate.write_text(json.dumps(new, indent=2) + "\n")
        subprocess.run(["/opt/autoxray-cascade/xray", "run", "-test", "-c", candidate],
                       env=env, check=True)
        subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
        backup = folder / f"config.before-ads-{time.time_ns()}.json"
        backup.write_bytes(path.read_bytes())
        print("Резервная копия", backup, flush=True)
        os.replace(candidate, path)
        try:
            subprocess.run(["systemctl", "restart", unit], check=True)
            time.sleep(2)
            subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
        except BaseException:
            candidate.write_bytes(backup.read_bytes())
            os.replace(candidate, path)
            subprocess.run(["systemctl", "restart", unit], check=True)
            raise
    print(role, "Обновлено. В правилах осталась только блокировка рекламы.")


def main():
    if sys.argv[1:] == ["ads-only"]:
        update_installed()
        return
    role, address, directory, *extra = sys.argv[1:]
    if role == "eu":
        cfg, uri = build_eu(address)
    elif role == "ru":
        bridge = sys.stdin.readline(2049).strip()
        cfg, uri = build_ru(address, bridge, *extra)
        try:
            check_tls(parse_bridge(bridge)[0])
        except (OSError, ValueError) as err:
            sys.exit("Нет соединения с EU по TLS/h2. Проверьте DNS, сертификат и порт 443. "
                     + type(err).__name__)
    else:
        raise ValueError("Неизвестная роль.")
    for name, value in (("config.json", json.dumps(cfg, indent=2)), ("link.txt", uri)):
        with (Path(directory) / name).open("x", encoding="utf-8") as file:
            file.write(value + "\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as err:
        # Never echo credential-bearing input, even on a malformed URI.
        if sys.argv[1:] == ["ads-only"]:
            sys.exit("Ошибка обновления. Проверьте конфигурацию и состояние службы. " + type(err).__name__)
        sys.exit("Ошибка сборки. Проверьте адреса, ссылку EU, Xray и TLS/h2. " + type(err).__name__)
