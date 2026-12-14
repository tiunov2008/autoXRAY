"""Exercise REALITY -> XHTTP/TLS -> local HTTP on an isolated Linux test host."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import ads_only, parse_bridge

root = Path(sys.argv[1])
xray = "/opt/test/xray"
eu = json.loads((root / "config.json").read_text())
ru = json.loads((root / "ru.json").read_text())
bridge = (root / "link.txt").read_text().strip()
phone = urlsplit((root / "phone.txt").read_text().strip())
q = {k: v[0] for k, v in parse_qs(phone.query).items()}
for invalid in ("", bridge.replace("h2", "http"), bridge.replace("mode=", "mode=auto&mode="),
                bridge.replace("443?", "443?allowInsecure=1&"), bridge.replace("stream-up", "auto")):
    try:
        parse_bridge(invalid)
    except ValueError:
        continue
    raise AssertionError("Invalid link accepted")

exit_node = ru["outbounds"][0]
assert exit_node["tag"] == "TO_EU"
assert phone.port == 4443 and q["security"] == "reality" and phone.hostname == "ru.example.org"
assert phone.username != exit_node["settings"]["id"]
assert exit_node["settings"]["id"] == eu["inbounds"][0]["settings"]["clients"][0]["id"]
assert [o["tag"] for o in ru["outbounds"]] == ["TO_EU", "BLOCK"]
for role, conf in (("eu", eu), ("ru", ru)):
    assert conf["routing"]["rules"] == [
        {"domain": ["geosite:category-ads"], "outboundTag": "BLOCK"}]
    legacy = json.loads(json.dumps(conf))
    legacy["inbounds"][0]["sniffing"].pop("routeOnly")
    legacy["outbounds"].append({"tag": "DNS_OUT", "protocol": "dns"})
    if role == "ru":
        legacy["outbounds"].insert(1, {"tag": "DIRECT", "protocol": "freedom"})
    legacy["routing"] = {"rules": [{"port": "53", "outboundTag": "DNS_OUT"}]}
    assert ads_only(legacy, role) == conf
    assert ads_only(conf, role) == conf
    conf["inbounds"][0]["listen"] = "127.0.0.1"
ru["inbounds"][0]["streamSettings"]["realitySettings"]["target"] = "127.0.0.1:9443"
exit_node["settings"]["address"] = "127.0.0.1"
exit_node["streamSettings"]["tlsSettings"]["certificates"] = [
    {"usage": "verify", "certificateFile": "fullchain.pem"}]
eu["outbounds"][0]["settings"] = {"finalRules": [
        {"action": "allow", "ip": ["127.0.0.1"], "port": "8081"},
        {"action": "block", "ip": ["0.0.0.0/0", "::/0"], "delay": "0"}]}
client = {
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                  "settings": {"auth": "noauth"}}],
    "outbounds": [{"protocol": "vless", "settings": {"address": "127.0.0.1", "port": phone.port,
                    "id": phone.username, "encryption": q["encryption"]},
                   "streamSettings": {"security": q["security"], "network": q["type"],
                                      "realitySettings": {"serverName": q["sni"], "password": q["pbk"],
                                                          "shortId": q["sid"], "fingerprint": q["fp"]}}}],
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"cascade-ok")


def launch(stack, port, args):
    proc = sp.Popen(args, stdout=sys.stderr, stderr=sys.stderr)
    stack.callback(proc.wait, 4)
    stack.callback(proc.terminate)
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError(f"Exited before listening on {port}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return proc
        except OSError:
            time.sleep(.05)
    raise RuntimeError(f"Timeout waiting for {port}")


def request(host="example.ru"):
    return sp.run(["curl", "-qsSf", "--max-time", "15", "--noproxy", "",
                   "-H", "Host: " + host, "--socks5-hostname", "127.0.0.1:10808", "http://127.0.0.1:8081/"],
                  stdout=sp.PIPE, check=False)


os.environ["SSL_CERT_FILE"] = str(root / "fullchain.pem")
with contextlib.ExitStack() as stack:
    server = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 8081), Handler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 9443), Handler))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "fullchain.pem", root / "privkey.pem")
    tls.set_alpn_protocols(["h2", "http/1.1"])
    target.socket = tls.wrap_socket(target.socket, server_side=True)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    for conf, port in ((eu, 443), (ru, 4443), (client, 10808)):
        path = root / f"lab-{port}.json"
        path.write_text(json.dumps(conf))
        process = launch(stack, port, [xray, "run", "-c", str(path)])
        if port == 443:
            eu_proc = process
        if port == 4443:
            ru_proc = process
    assert request().stdout == b"cascade-ok", "end-to-end request failed"
    print("OK: client -> RU REALITY -> EU XHTTP/TLS -> HTTP")
    assert request("doubleclick.net").returncode != 0, "ad domain passed"
    assert request("example.org").stdout == b"cascade-ok"
    print("OK: ads blocked, .ru and .org passed")
    eu_proc.terminate()
    eu_proc.wait(3)
    assert request().returncode != 0, "unexpected direct fallback"
    assert all(p.poll() is None for p in (ru_proc, process)), "client or RU stopped"
    print("OK: no direct fallback with EU offline")
