# SPDX-License-Identifier: Apache-2.0
"""Deterministic reproducers of the SYN proxy's two failures, run as root in
the lab's guest (guest.py, lab_mode=repro). Each scenario builds two
network namespaces of its own (r: the server behind nftables' synproxy, as
the nftables wiki gives it, every SYN to 8080 proxied; c: the client), runs,
and prints the proxy's counters (/proc/net/stat/synproxy of r, summed over
CPUs) and the client's outcome.

  lost-1460  the server's SYN lost once (lo's ingress drops it); the client,
             offering MSS 1460, has data to send
  lost-1400  the same, the client offering MSS 1400
  reuse      a client connecting twice from one port; the server greets and
             closes first, so the client keeps no TIME_WAIT and may reuse
             its port while the router's entry of the first is in TIME_WAIT
  reuse-mended  the same, with the proxy's SYN-ACK kept from the tracker
             (output raw: a window-0 SYN-ACK from the proxied port, notrack)
"""

import os
import socket
import subprocess
import sys
import threading
import time

os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"

RULESET = """
flush ruleset
table ip proxy {
    chain pre {
        type filter hook prerouting priority raw; policy accept;
        iifname "veth-r" tcp dport 8080 tcp flags & (fin|syn|rst|ack) == syn notrack
    }
    chain in {
        type filter hook input priority filter; policy accept;
        iifname "veth-r" tcp dport 8080 ct state { invalid, untracked } synproxy mss 1460 wscale 7 timestamp sack-perm
        ct state invalid drop
    }
%s
}
"""
MENDED = """
    chain out {
        type filter hook output priority raw; policy accept;
        tcp sport 8080 tcp flags & (fin|syn|rst|ack) == syn|ack tcp window 0 notrack
    }
"""
LOST = """
table netdev lost {
    chain lo_in {
        type filter hook ingress device "lo" priority 0; policy accept;
        ip saddr 5.9.0.2 tcp dport 8080 tcp flags & (syn|ack) == syn limit rate 1/hour burst 1 packets counter drop
    }
}
"""


def sh(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(argv)}: {done.returncode} {done.stderr}")
    return done.stdout


def ns(name, *argv, check=True):
    return sh("ip", "netns", "exec", name, *argv, check=check)


def counters():
    lines = ns("r", "cat", "/proc/net/stat/synproxy").splitlines()
    names = lines[0].split()
    sums = [0] * len(names)
    for line in lines[1:]:
        for i, v in enumerate(line.split()):
            sums[i] += int(v, 16)
    return {n: v for n, v in zip(names, sums) if n != "entries"}


def setup(mended, lost):
    for name in ("r", "c"):
        sh("ip", "netns", "del", name, check=False)
        sh("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")
    sh("ip", "link", "add", "veth-r", "netns", "r", "type", "veth", "peer", "name", "veth-c", "netns", "c")
    ns("r", "ip", "addr", "add", "5.9.0.1/24", "dev", "veth-r")
    ns("c", "ip", "addr", "add", "5.9.0.2/24", "dev", "veth-c")
    ns("r", "ip", "link", "set", "veth-r", "up")
    ns("c", "ip", "link", "set", "veth-c", "up")
    ruleset = RULESET % (MENDED if mended else "") + (LOST if lost else "")
    subprocess.run(["ip", "netns", "exec", "r", "nft", "-f", "-"], input=ruleset, text=True, check=True)
    ns("r", "sh", "-c", "echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose")


SERVER = r"""
import socket, sys
mode = sys.argv[1]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("5.9.0.1", 8080)); s.listen(16)
print("listening", flush=True)
while True:
    c, peer = s.accept()
    mss = c.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    if mode == "greet":
        c.sendall(b"hello"); c.close()
    else:
        c.settimeout(20)
        try:
            data = c.recv(100)
            c.sendall(b"answer to " + data[:3])
        except OSError:
            pass
        c.close()
    print(f"accepted {peer} its MSS {mss}", flush=True)
"""

CLIENT = r"""
import socket, sys, time
mode, mss, port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def one():
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if mss:
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, mss)
    if port:
        c.bind(("5.9.0.2", port))
    c.settimeout(5)
    c.connect(("5.9.0.1", 8080))
    c.settimeout(10)
    if mode == "data":
        c.sendall(b"GET")
    try:
        got = c.recv(100)
    except OSError as why:
        got = repr(why)
    if mode == "greet":
        try:
            c.recv(100)
        except OSError:
            pass
    c.close()
    return got
print("first:", one(), flush=True)
if mode == "greet":
    time.sleep(0.2)
    print("second, same port:", one(), flush=True)
"""


def scenario(name, mended=False, lost=False, client_mode="data", mss=0, port=0):
    print(f"\n== {name}", flush=True)
    setup(mended, lost)
    server = subprocess.Popen(["ip", "netns", "exec", "r", sys.executable, "-I", "-c", SERVER,
                               "greet" if client_mode == "greet" else "data"],
                              stdout=subprocess.PIPE, text=True)
    assert server.stdout.readline().strip() == "listening"
    began = time.monotonic()
    done = subprocess.run(["ip", "netns", "exec", "c", sys.executable, "-I", "-c", CLIENT,
                           client_mode, str(mss), str(port)],
                          capture_output=True, text=True, timeout=60)
    print(done.stdout.strip() + (f"\nclient stderr: {done.stderr.strip()}" if done.stderr else ""))
    print(f"client took {time.monotonic() - began:.1f} s")
    print("proxy counters:", counters())
    if lost:
        print("lost:", " ".join(ns("r", "nft", "list", "chain", "netdev", "lost", "lo_in").split())[-80:])
    server.terminate()
    out, _ = server.communicate(timeout=10)
    print("server:", out.strip().replace("\n", "; "))


def main():
    scenario("lost-1460", lost=True)
    scenario("lost-1400", lost=True, mss=1400)
    scenario("reuse", client_mode="greet", port=40404)
    scenario("reuse-mended", mended=True, client_mode="greet", port=40404)
    scenario("lost-1460, no loss (control)")


if __name__ == "__main__":
    main()
