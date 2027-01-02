# SPDX-License-Identifier: Apache-2.0
"""A measurement (blockedexplained fix round 1), never committed: does the
pinned Unbound, forwarding every name as atomos's does, send a DNS error
report (RFC 9567) to the agent an upstream's answer names, with
dns-error-reporting yes and no; and does it pass an upstream's Extended
DNS Error on to its own client. Run in a user and network namespace; the
pinned packages' tree (ATOMOS_ORACLES) is chrooted into for Unbound and dig."""

import os
import socket
import struct
import subprocess
import sys
import threading
import time

LAID = os.environ["ATOMOS_ORACLES"]
asked = []


def name_at(data, at):
    labels = []
    while data[at]:
        n = data[at]
        labels.append(data[at + 1:at + 1 + n].decode())
        at += 1 + n
    return ".".join(labels), at + 1


def wire(name):
    out = b""
    for label in name.strip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def answer(query):
    ident, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", query[:12])
    name, at = name_at(query, 12)
    qtype, _ = struct.unpack(">HH", query[at:at + 4])
    question = query[12:at + 4]
    opt = ar > 0
    asked.append(f"{name} type={qtype} edns={opt}")
    lower = name.lower()
    options = b""
    if lower.startswith("_er."):
        rcode, count, records = 3, 0, b""
    elif lower.endswith("signed.example"):
        # A zone the resolver holds a key for, answered unsigned: bogus,
        # with the error-reporting agent named.
        rcode, count = 0, 1 if qtype == 1 else 0
        records = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + bytes([192, 0, 2, 8])) if count else b""
        agent = wire("agent.example")
        options += struct.pack(">HH", 18, len(agent)) + agent
    elif lower == "broken.example":
        # Refused by the upstream, naming its error-reporting agent.
        rcode, count, records = 2, 0, b""
        agent = wire("agent.example")
        options += struct.pack(">HH", 18, len(agent)) + agent
    elif lower == "explained.example":
        # NXDOMAIN with a reason of the upstream's own: EDE 15 and a text.
        rcode, count, records = 3, 0, b""
        payload = struct.pack(">H", 15) + b"listed by URLhaus"
        options += struct.pack(">HH", 15, len(payload)) + payload
    else:
        rcode, count = 0, 1 if qtype == 1 else 0
        records = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + bytes([192, 0, 2, 7])) if count else b""
    additional, arcount = b"", 0
    if opt:
        additional = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, len(options)) + options
        arcount = 1
    header = struct.pack(">HHHHHH", ident, 0x8000 | (flags & 0x0100) | 0x0080 | rcode, 1, count, 0, arcount)
    return header + question + records + additional


def serve(sock):
    while True:
        data, peer = sock.recvfrom(4096)
        sock.sendto(answer(data), peer)


def main():
    for command in (["ip", "link", "set", "lo", "up"], ["ip", "address", "add", "127.0.0.2/8", "dev", "lo"]):
        subprocess.run(command, check=False)
    subprocess.run(["mount", "--rbind", "/dev", os.path.join(LAID, "dev")], check=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.2", 53))
    threading.Thread(target=serve, args=(s,), daemon=True).start()
    for reporting in ["no", "yes"]:
        conf = os.path.join(LAID, "tmp", f"probe-{reporting}.conf")
        with open(conf, "w") as f:
            f.write(f"""server:
    interface: 127.0.0.1
    do-ip6: no
    username: ""
    chroot: ""
    pidfile: ""
    use-syslog: no
    logfile: ""
    verbosity: 1
    module-config: "validator iterator"
    trust-anchor: "signed.example. DS 12345 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE5A5B2AEEC2F5D3D9F3D7B6A1"
    do-not-query-localhost: no
    qname-minimisation: no
    ede: yes
    dns-error-reporting: {reporting}
remote-control:
    control-enable: no
forward-zone:
    name: "."
    forward-addr: 127.0.0.2
""")
        unbound = subprocess.Popen(["/usr/sbin/chroot", LAID, "/usr/sbin/unbound", "-d", "-c", f"/tmp/probe-{reporting}.conf"],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(1.5)
        del asked[:]
        said = {}
        for name in ["broken.example", "explained.example", "fine.example", "www.signed.example"]:
            ran = subprocess.run(["dig", "+time=2", "+tries=1", "@127.0.0.1", name],
                                 capture_output=True, text=True)
            out = ran.stdout + ran.stderr
            said[name] = [line for line in out.splitlines() if "status:" in line or "EDE" in line] or [out[-300:]]
        time.sleep(3)
        unbound.kill()
        log = unbound.communicate()[0]
        print(f"=== dns-error-reporting: {reporting}")
        for name, lines in said.items():
            print(f"  client {name}: {lines}")
        for line in asked:
            print(f"  upstream asked {line}")
        print("  unbound said: " + " | ".join(log.splitlines()[-15:]))


main()
