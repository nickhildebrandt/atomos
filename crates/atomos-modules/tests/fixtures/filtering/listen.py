# SPDX-License-Identifier: Apache-2.0
#
# A server for the behaviour oracle: `listen.py tcp|held|answers|udp <address>
# <port> <seconds> [<told>]` -- over TCP every connection taken, greeted and
# closed, or with `held` greeted and kept open until the end, or with
# `answers` greeted once the client's request is whole, the
# 517 bytes of a client that speaks first (packets.py, `lost`); over UDP every
# datagram answered, and its length said as `heard: <n> bytes`. Ends once
# nothing came for <seconds>. `listening` is written to the file <told>
# once it listens: before, a connection to it is refused and a datagram to
# it dropped.
import socket
import sys

kind, address, port, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
told = sys.argv[5] if len(sys.argv) > 5 else None
held = []
REQUEST = 517
if kind in ("tcp", "held", "answers"):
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
if told:
    with open(told, "w") as said:
        said.write("listening\n")
try:
    while True:
        if kind in ("tcp", "held", "answers"):
            c, _ = s.accept()
            if kind == "answers":
                c.settimeout(seconds)
                heard = b""
                while len(heard) < REQUEST:
                    more = c.recv(REQUEST - len(heard))
                    if not more:
                        break
                    heard += more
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
