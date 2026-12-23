# SPDX-License-Identifier: Apache-2.0
#
# A server for the behaviour oracle: `listen.py tcp|held|udp <address> <port>
# <seconds>` -- over TCP every connection taken, greeted and closed, or with
# `held` greeted and kept open until the end; over UDP every datagram
# answered, and its length said as `heard: <n> bytes`.
import socket
import sys

kind, address, port, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
held = []
if kind in ("tcp", "held"):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((address, port))
    s.listen(4096)
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    # As much of a flood as the kernel lets one socket hold (rmem_max,
    # doubled), so that what the oracle counts is what the ruleset let
    # through, not what a full buffer lost.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    s.bind((address, port))
s.settimeout(seconds)
try:
    while True:
        if kind in ("tcp", "held"):
            c, _ = s.accept()
            c.sendall(b"hello")
            if kind == "held":
                held.append(c)
            else:
                c.close()
        else:
            d, a = s.recvfrom(65535)
            print("heard: %d bytes at %s:%d" % (len(d), address, port), flush=True)
            if a[0] != "0.0.0.0":
                s.sendto(b"answer", a)
except OSError:
    pass
