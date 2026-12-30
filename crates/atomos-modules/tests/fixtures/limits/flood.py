# SPDX-License-Identifier: Apache-2.0
#
# The flood the limits oracle sends, from one source, as fast as the socket
# takes it -- and how long that took, which the test bounds the refill by:
#
#   udp <source> <target> <port> <count>      datagrams from <source>
#   tcp <source> <target> <port> <count>      connections begun at once from
#                                             <source>; those the server
#                                             greeted within 0.8 s, before
#                                             any SYN is sent again -- a
#                                             connection whose last packet of
#                                             the handshake the ruleset
#                                             dropped waits on, never greeted
#                                             within it
#   syn <source> <target> <port> <count> <at once> <seconds> <told>
#                                             bare SYNs from <source>, none a
#                                             socket's: <at once> of them at
#                                             once, `flooding` said in the
#                                             file <told>, and the rest
#                                             spread evenly over <seconds>
#   stand <source> <target> <port> <told>     one connection, greeted, then
#                                             `standing` said in <told>; once
#                                             signalled (SIGUSR1), `again`
#                                             sent on it and `standing: kept`
#                                             printed if the machine
#                                             acknowledged it within two
#                                             seconds, else `standing: lost`
#   dhcp <device> <count>                     DHCP discovers from 0.0.0.0, as
#                                             frames from <device>'s hardware
#                                             address
#   echo <source> <target> <count>            echo requests from <source>; the
#                                             replies within a second
#   wireguard <source> <target> <port> <count> [<seconds> [<told>]]
#                                             WireGuard handshake initiations
#                                             from <source> (message type 1,
#                                             148 bytes), spread evenly over
#                                             <seconds> where given; once the
#                                             first is sent, `flooding` said
#                                             in the file <told>
#
# Each prints `sent: <count> in <seconds>` and, where it can tell,
# `answered: <n>`.
#
# With FLOOD_FORGED set, a tcp or wireguard flood is sent from <source>
# though it is another's address (IP_TRANSPARENT, which the namespace's
# root may set; the oracle also lets the namespace bind addresses it does
# not have): a forger's, whose answers go to the address's holder.
#
# With FLOOD_HELD set, a tcp flood takes the file <told> as its last
# argument: once its counts are printed it says `counted` in it and holds
# every connection not greeted until it is signalled (SIGUSR1), so that
# what the machine keeps of them can be asked meanwhile.
#
# With FLOOD_MARKED set, a udp, dhcp or wireguard flood is sent from one
# processor alone and followed by its mark: one datagram more, `marked`, as
# the flood's own -- from its socket, to its port -- told apart by its
# length alone, so that whatever spreads packets over processors by their
# addresses and ports sends it the flood's way. A processor's queue of
# packets taken in is handled in order, one packet whole before the next,
# so once the machine has taken the mark in, it has judged every packet of
# the flood.
import errno
import fcntl
import os
import select
import signal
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
marked = "FLOOD_MARKED" in os.environ
MARK = b"marked"
if marked:
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
forged = "FLOOD_FORGED" in os.environ
# IP_TRANSPARENT, which Python's socket module does not name.
TRANSPARENT = 19
held = "FLOOD_HELD" in os.environ
# Blocked from the start, so that a signal sent once this says it is under
# way waits for it to be asked for, never ends it before.
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})


def told(path, word):
    """`word` said in the file `path`, a line."""
    with open(path, "w") as said:
        said.write(word + "\n")


def signalled():
    """Returns once SIGUSR1 came, within 30 s; else ends the run."""
    if signal.sigtimedwait({signal.SIGUSR1}, 30) is None:
        raise SystemExit("flood.py: not signalled within 30 s")


def socket_from(source, kind, protocol=0):
    """A socket of `kind` bound to `source`, another's address where forged."""
    s = socket.socket(socket.AF_INET, kind, protocol)
    if forged:
        s.setsockopt(socket.SOL_IP, TRANSPARENT, 1)
    s.bind((source, 0))
    return s


def discover(own, payload):
    """`payload` from 0.0.0.0's port 68 to the broadcast address's port 67,
    DHCP's, as a frame from the hardware address `own`."""
    datagram = struct.pack("!HHHH", 68, 67, 8 + len(payload), 0) + payload
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram), 0, 0, 64, 17, 0,
                         bytes(4), b"\xff" * 4)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return b"\xff" * 6 + own + b"\x08\x00" + header + datagram


if what == "udp":
    source, target, port, count = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((source, 0))
    began = time.monotonic()
    for _ in range(count):
        s.sendto(b"flood", (target, port))
    took = time.monotonic() - began
    if marked:
        s.sendto(MARK, (target, port))
    print("sent: %d in %.4f" % (count, took))
elif what == "tcp":
    source, target, port, count = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    pending = []
    began = time.monotonic()
    for _ in range(count):
        c = socket_from(source, socket.SOCK_STREAM)
        c.setblocking(False)
        code = c.connect_ex((target, port))
        if code not in (0, errno.EINPROGRESS):
            raise SystemExit("connect: %s" % errno.errorcode.get(code, code))
        pending.append(c)
    took = time.monotonic() - began
    # Greeted: the server's `hello` read. A connection whose acknowledgement
    # the ruleset dropped has connected, and its server waits a second for
    # the acknowledgement again.
    greeted = 0
    deadline = began + 0.8
    while pending and time.monotonic() < deadline:
        ready, _, _ = select.select(pending, [], [], max(0.0, deadline - time.monotonic()))
        for c in ready:
            try:
                if c.recv(5) == b"hello":
                    greeted += 1
            except OSError:
                pass
            pending.remove(c)
            c.close()
    print("sent: %d in %.4f" % (count, took))
    print("answered: %d" % greeted, flush=True)
    if held:
        told(sys.argv[6], "counted")
        signalled()
elif what == "syn":
    source, target, port, count = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    at_once, spread, told_to = int(sys.argv[6]), float(sys.argv[7]), sys.argv[8]
    s = socket_from(source, socket.SOCK_RAW, socket.IPPROTO_TCP)
    pseudo = socket.inet_aton(source) + socket.inet_aton(target) + struct.pack("!BBH", 0, 6, 20)
    began = time.monotonic()
    for sent in range(count):
        if sent == at_once:
            told(told_to, "flooding")
            began_spread = time.monotonic()
        if sent > at_once:
            wait = began_spread + spread * (sent - at_once) / (count - at_once) - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        # A port of its own for each, so that each is a connection begun.
        header = struct.pack("!HHIIBBHHH", 1024 + sent % 64000, port, sent, 0, 5 << 4, 0x02,
                             64240, 0, 0)
        header = header[:16] + struct.pack("!H", checksum(pseudo + header)) + header[18:]
        s.sendto(header, (target, 0))
    took = time.monotonic() - began
    print("sent: %d in %.4f" % (count, took))
elif what == "stand":
    source, target, port, told_to = sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
    c = socket.create_connection((target, port), timeout=2, source_address=(source, 0))
    greeting = c.recv(5)
    if greeting != b"hello":
        raise SystemExit("flood.py: greeted %r" % greeting)
    told(told_to, "standing")
    signalled()
    c.sendall(b"again")
    # What the socket holds that the machine has not acknowledged
    # (SIOCOUTQ), until none or two seconds have passed.
    deadline = time.monotonic() + 2.0
    unacknowledged = 5
    while unacknowledged and time.monotonic() < deadline:
        time.sleep(0.01)
        unacknowledged = struct.unpack("i", fcntl.ioctl(c, 0x5411, b"\0" * 4))[0]
    print("standing: %s" % ("lost" if unacknowledged else "kept"))
elif what == "dhcp":
    device, count = sys.argv[2], int(sys.argv[3])
    frames = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    frames.bind((device, 0))
    own = frames.getsockname()[4]
    frame = discover(own, b"discover")
    began = time.monotonic()
    for _ in range(count):
        frames.send(frame)
    took = time.monotonic() - began
    if marked:
        frames.send(discover(own, MARK))
    print("sent: %d in %.4f" % (count, took))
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
    told_to = sys.argv[7] if len(sys.argv) > 7 else None
    s = socket_from(source, socket.SOCK_DGRAM)
    began = time.monotonic()
    for sent in range(count):
        if spread:
            wait = began + spread * sent / count - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        s.sendto(b"\x01\x00\x00\x00" + os.urandom(144), (target, port))
        if told_to and sent == 0:
            told(told_to, "flooding")
    took = time.monotonic() - began
    if marked:
        s.sendto(MARK, (target, port))
    print("sent: %d in %.4f" % (count, took))
else:
    raise SystemExit("flood.py: what is %r?" % what)
