# SPDX-License-Identifier: Apache-2.0
#
# The flood the limits oracle sends, from one source, as fast as the socket
# takes it -- and how long that took, which the test bounds the refill by:
#
#   udp <source> <target> <port> <count>      datagrams from <source>
#   tcp <source> <target> <port> <count>      connections begun at once from
#                                             <source>; those a server took
#                                             within 0.8 s, before any SYN
#                                             is sent again
#   dhcp <device> <count>                     DHCP discovers from 0.0.0.0, as
#                                             frames from <device>'s hardware
#                                             address
#   echo <source> <target> <count>            echo requests from <source>; the
#                                             replies within a second
#   wireguard <source> <target> <port> <count> [<seconds>]
#                                             WireGuard handshake initiations
#                                             from <source> (message type 1,
#                                             148 bytes), spread evenly over
#                                             <seconds> where given
#
# Each prints `sent: <count> in <seconds>` and, where it can tell,
# `answered: <n>`.
import errno
import os
import select
import socket
import struct
import sys
import time


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


what = sys.argv[1]
if what == "udp":
    source, target, port, count = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((source, 0))
    began = time.monotonic()
    for _ in range(count):
        s.sendto(b"flood", (target, port))
    print("sent: %d in %.4f" % (count, time.monotonic() - began))
elif what == "tcp":
    source, target, port, count = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    pending = []
    began = time.monotonic()
    for _ in range(count):
        c = socket.socket()
        c.setblocking(False)
        c.bind((source, 0))
        code = c.connect_ex((target, port))
        if code not in (0, errno.EINPROGRESS):
            raise SystemExit("connect: %s" % errno.errorcode.get(code, code))
        pending.append(c)
    took = time.monotonic() - began
    connected = 0
    deadline = began + 0.8
    while pending and time.monotonic() < deadline:
        _, ready, _ = select.select([], pending, [], max(0.0, deadline - time.monotonic()))
        for c in ready:
            if c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                connected += 1
            pending.remove(c)
            c.close()
    print("sent: %d in %.4f" % (count, took))
    print("answered: %d" % connected)
elif what == "dhcp":
    device, count = sys.argv[2], int(sys.argv[3])
    frames = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    frames.bind((device, 0))
    own = frames.getsockname()[4]
    payload = b"discover"
    datagram = struct.pack("!HHHH", 68, 67, 8 + len(payload), 0) + payload
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram), 0, 0, 64, 17, 0,
                         bytes(4), b"\xff" * 4)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    frame = b"\xff" * 6 + own + b"\x08\x00" + header + datagram
    began = time.monotonic()
    for _ in range(count):
        frames.send(frame)
    print("sent: %d in %.4f" % (count, time.monotonic() - began))
elif what == "echo":
    source, target, count = sys.argv[2], sys.argv[3], int(sys.argv[4])
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((source, 0))
    began = time.monotonic()
    for sequence in range(count):
        body = struct.pack("!BBHHH", 8, 0, 0, 0x4154, sequence) + b"flood"
        body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
        s.sendto(body, (target, 0))
    took = time.monotonic() - began
    replies = 0
    deadline = began + 1.0
    while time.monotonic() < deadline:
        ready, _, _ = select.select([s], [], [], max(0.0, deadline - time.monotonic()))
        if not ready:
            break
        packet = s.recv(2048)
        offset = (packet[0] & 0x0F) * 4
        if packet[offset] == 0 and packet[offset + 4:offset + 6] == b"\x41\x54":
            replies += 1
    print("sent: %d in %.4f" % (count, took))
    print("answered: %d" % replies)
elif what == "wireguard":
    source, target, port, count = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    spread = float(sys.argv[6]) if len(sys.argv) > 6 else 0.0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((source, 0))
    began = time.monotonic()
    for sent in range(count):
        if spread:
            wait = began + spread * sent / count - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        s.sendto(b"\x01\x00\x00\x00" + os.urandom(144), (target, port))
    print("sent: %d in %.4f" % (count, time.monotonic() - began))
else:
    raise SystemExit("flood.py: what is %r?" % what)
