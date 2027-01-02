# SPDX-License-Identifier: Apache-2.0
"""A measurement (blockedexplained), never committed: what Chromium does with
Extended DNS Errors. A resolver of the probe's own on 127.0.0.1:53 in a
network namespace answers each name with a chosen EDE; Chromium is asked
each name with and without its structured-dns-errors feature, and what
its error page says, and what the resolver was asked, are printed."""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import json

asked = []

SDE = json.dumps({"c": ["mailto:admin@club.example"], "j": "malware", "s": 1, "o": "atomos club router"})

ANSWERS = {
    "blocked.example": (3, 15, "listed by URLhaus: malware download (atomos dns why blocked.example)"),
    "filtered.example": (3, 17, "filtered"),
    "sde.example": (3, 15, SDE),
    "bogus.example": (2, 6, "signature expired"),
    "plain.example": (3, None, None),
}


def name_at(data, at):
    labels = []
    while data[at]:
        n = data[at]
        labels.append(data[at + 1:at + 1 + n].decode())
        at += 1 + n
    return ".".join(labels), at + 1


def answer(query, client):
    ident, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", query[:12])
    name, at = name_at(query, 12)
    qtype, qclass = struct.unpack(">HH", query[at:at + 4])
    question = query[12:at + 4]
    rest = query[at + 4:]
    opt = ar > 0 and len(rest) >= 11 and rest[0] == 0 and struct.unpack(">H", rest[1:3])[0] == 41
    options = []
    if opt:
        rdlen = struct.unpack(">H", rest[9:11])[0]
        rdata = rest[11:11 + rdlen]
        i = 0
        while i + 4 <= len(rdata):
            code, length = struct.unpack(">HH", rdata[i:i + 4])
            options.append((code, rdata[i + 4:i + 4 + length].hex()))
            i += 4 + length
    asked.append(f"asked {client} {name} type={qtype} edns={opt} options={options}")
    rcode, ede, text = ANSWERS.get(name.lower().rstrip("."), (0, None, None))
    answers = b""
    count = 0
    if rcode == 0 and qtype == 1:
        answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + bytes([127, 0, 0, 1])
        count = 1
    additional = b""
    arcount = 0
    if opt:
        body = b""
        if ede is not None:
            payload = struct.pack(">H", ede) + text.encode()
            body = struct.pack(">HH", 15, len(payload)) + payload
        additional = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, len(body)) + body
        arcount = 1
    rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode
    header = struct.pack(">HHHHHH", ident, rflags, 1, count, 0, arcount)
    return header + question + answers + additional


def udp(sock):
    while True:
        data, peer = sock.recvfrom(4096)
        try:
            sock.sendto(answer(data, "udp"), peer)
        except Exception as error:  # a measurement: say it and go on
            asked.append(f"error {error}")


def tcp(sock):
    while True:
        conn, _ = sock.accept()
        try:
            while True:
                head = conn.recv(2)
                if len(head) < 2:
                    break
                length = struct.unpack(">H", head)[0]
                data = b""
                while len(data) < length:
                    data += conn.recv(length - len(data))
                reply = answer(data, "tcp")
                conn.sendall(struct.pack(">H", len(reply)) + reply)
        except Exception as error:
            asked.append(f"error {error}")
        conn.close()


def devtools(home, env, extra, name):
    import time
    r_ours, w_theirs = os.pipe()   # chromium reads fd 3
    r_theirs, w_ours = os.pipe()   # chromium writes fd 4
    def child():
        os.dup2(w_theirs and r_ours, 3)
        os.dup2(w_ours and w_ours, 4)
    # fd 3: what Chromium reads; fd 4: what it writes.
    to_chrome_r, to_chrome_w = r_ours, w_theirs
    from_chrome_r, from_chrome_w = r_theirs, w_ours
    def setup():
        os.dup2(to_chrome_r, 3)
        os.dup2(from_chrome_w, 4)
    proc = subprocess.Popen(
        ["chromium", "--headless=new", "--no-sandbox", f"--user-data-dir={home}/p",
         "--disable-background-networking", "--disable-breakpad", "--disable-crash-reporter",
         "--no-first-run", "--disable-gpu", "--remote-debugging-pipe", *extra, f"http://{name}/"],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        preexec_fn=setup, pass_fds=(3, 4))
    os.close(to_chrome_r)
    os.close(from_chrome_w)
    time.sleep(float(os.environ.get('ATOMOS_PROBE_WAIT', '30')))
    buffer = b""
    def send(message):
        os.write(to_chrome_w, json.dumps(message).encode() + b"\0")
    def receive(ident):
        nonlocal buffer
        deadline = time.time() + 10
        while time.time() < deadline:
            while b"\0" in buffer:
                raw, buffer = buffer.split(b"\0", 1)
                message = json.loads(raw)
                if message.get("id") == ident:
                    return message
            chunk = os.read(from_chrome_r, 65536)
            if not chunk:
                break
            buffer += chunk
        return {}
    try:
        send({"id": 1, "method": "Target.getTargets"})
        targets = receive(1).get("result", {}).get("targetInfos", [])
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            return f"no page: {targets}"
        send({"id": 2, "method": "Target.attachToTarget", "params": {"targetId": pages[0]["targetId"], "flatten": True}})
        session = receive(2).get("result", {}).get("sessionId")
        send({"id": 3, "sessionId": session, "method": "Runtime.evaluate",
              "params": {"expression": "location.href + ' :: ' + document.body.innerText + ' :: ' + document.documentElement.outerHTML"}})
        result = receive(3)
        return str(result.get("result", {}).get("result", {}).get("value", result))
    finally:
        proc.kill()
        proc.wait()
        os.close(to_chrome_w)
        os.close(from_chrome_r)


def doh(scratch):
    import ssl
    import http.server
    import base64
    key = os.path.join(scratch, "key.pem")
    cert = os.path.join(scratch, "cert.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=resolver.test",
                    "-addext", "subjectAltName=IP:127.0.0.1,DNS:resolver.test"], check=True,
                   capture_output=True)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def reply(self, query):
            body = answer(query, "doh")
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query).get("dns", [""])[0]
            self.reply(base64.urlsafe_b64decode(q + "=" * (-len(q) % 4)))

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.reply(self.rfile.read(length))

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["http/1.1"])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # Chromium's policy: secure DNS to the probe's resolver alone.
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/etc/chromium"], check=True)
    os.makedirs("/etc/chromium/policies/managed", exist_ok=True)
    with open("/etc/chromium/policies/managed/probe.json", "w") as f:
        json.dump({"DnsOverHttpsMode": "secure",
                   "DnsOverHttpsTemplates": "https://127.0.0.1:8443/dns-query{?dns}"}, f)


OUT = os.path.join(os.getcwd(), "target", "probe-ede")


def main():
    os.makedirs(OUT, exist_ok=True)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for command in (["ip", "link", "add", "uplink", "type", "dummy"], ["ip", "link", "set", "uplink", "up"], ["ip", "address", "add", "10.9.0.2/24", "dev", "uplink"], ["ip", "route", "add", "default", "via", "10.9.0.1"]):
        subprocess.run(command, check=True)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 53))
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(("127.0.0.1", 53))
    t.listen(8)
    threading.Thread(target=udp, args=(u,), daemon=True).start()
    threading.Thread(target=tcp, args=(t,), daemon=True).start()
    scratch = tempfile.mkdtemp()
    resolv = os.path.join(scratch, "resolv.conf")
    with open(resolv, "w") as f:
        f.write("nameserver 127.0.0.1\n")
    subprocess.run(["mount", "--bind", resolv, "/etc/resolv.conf"], check=True)
    nss = os.path.join(scratch, "nsswitch.conf")
    with open(nss, "w") as f:
        f.write("passwd: files\ngroup: files\nhosts: files dns\n")
    if sys.argv[1] == "plain-nsswitch":
        subprocess.run(["mount", "--bind", nss, "/etc/nsswitch.conf"], check=True)
    if "doh" in sys.argv[1:]:
        doh(scratch)
    variants = {
        "default": ["--ignore-certificate-errors"],
        "feature": ["--ignore-certificate-errors", "--enable-features=UseStructuredDnsErrors"],
    }
    for label, extra in variants.items():
        for name in ["blocked.example", "sde.example", "plain.example"]:
            del asked[:]
            home = tempfile.mkdtemp()
            env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=home + "/c", XDG_CACHE_HOME=home + "/k")
            text = devtools(home, env, extra, name)
            print(f"=== {sys.argv[1]} {label} {name}")
            for line in asked:
                if name in line:
                    print("  " + line)
            visible, _, html = text.partition(" :: ")[2].partition(" :: ")
            print("  page: " + visible.replace("\n", " | "))
            with open(os.path.join(OUT, f"{label}-{name}.html"), "w") as f:
                f.write(html)
            for key in ["URLhaus", "malware", "Blocked", "blocked by", "Extended", "EDE", "mailto", "atomos club", "Filtered", "filtered"]:
                at = html.find(key)
                if at != -1:
                    print(f"  found {key}: " + html[max(0, at - 200):at + 200].replace("\n", " "))


main()
