# SPDX-License-Identifier: Apache-2.0
#
# The packets the behaviour oracle sends, made by hand where a socket would
# not send them -- a forged source, flags no stack sends:
#
#   synack <source> <target> <port> [sport]  one SYN; the answer's flags, window and scale
#   flood <target> <port> <count> <ready> [<source> <sport> <answered>]
#                                        SYNs from forged sources, at least <count>
#                                        and on until SIGTERM; `flooding` written
#                                        to <ready> once a thousand are out --
#                                        and then, where a source is named, one
#                                        SYN from it, whose answer is written to
#                                        <answered> as `synack` says it
#   connect <target> <port> <times>      a client connecting, 0.3 s apart
#   options <target> <port>              one connection; the options it agreed
#   connect-from <source> <target> <port> one connection from that address
#   udp <source> <sport> <target> <port> one datagram, from whatever source
#   asking <device>                      a DHCP discover from 0.0.0.0, as a frame:
#                                        the kernel fills an unspecified source in
#   await udp <address> <port> <seconds> whether a datagram arrives there
#   long <target> <port>                 a datagram of 3000 bytes
#   flags <target> <port> <flags>        one segment with those flags
import random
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


def ip(source, target, protocol, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), random.getrandbits(16),
                         0, 64, protocol, 0, source, target)
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def tcp(source, target, sport, dport, flags, options=b""):
    words = (20 + len(options)) // 4
    segment = struct.pack("!HHIIBBHHH", sport, dport, random.getrandbits(32), 0,
                          words << 4, flags, 64240, 0, 0) + options
    pseudo = source + target + struct.pack("!BBH", 0, 6, len(segment))
    segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
    return ip(source, target, 6, segment)


def udp(source, target, sport, dport, payload):
    datagram = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = source + target + struct.pack("!BBH", 0, 17, len(datagram))
    datagram = datagram[:6] + struct.pack("!H", checksum(pseudo + datagram) or 0xFFFF) + datagram[8:]
    return ip(source, target, 17, datagram)


# What Linux offers in a SYN: a segment size, selective acknowledgements,
# timestamps -- in which the proxy encodes the rest -- and a window scale.
LINUX_SYN_OPTIONS = struct.pack("!BBHBBBBIIBBBB", 2, 4, 1460, 4, 2, 8, 10, 1, 0, 1, 3, 3, 7)


def raw():
    sending = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sending.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    return sending


a = lambda text: socket.inet_aton(text)
what = sys.argv[1]

def answer(packet, port, sport):
    """The answer `packet` is from <port> to <sport>, as `synack` says it,
    or None where it is another's."""
    segment = packet[(packet[0] & 15) * 4:]
    source, destination, _, _, offset, flags, window = struct.unpack("!HHIIBBH", segment[:16])
    if (source, destination) != (port, sport):
        return None
    options, scale, at = segment[20:(offset >> 4) * 4], "-", 0
    while at < len(options):
        kind = options[at]
        if kind == 0:
            break
        if kind == 1:
            at += 1
            continue
        if kind == 3:
            scale = options[at + 2]
        at += options[at + 1]
    return "synack: flags %#x window %d scale %s" % (flags, window, scale)


if what == "synack":
    source, target, port = sys.argv[2], sys.argv[3], int(sys.argv[4])
    sport = int(sys.argv[5]) if len(sys.argv) > 5 else 40000
    listening = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    listening.settimeout(3)
    raw().sendto(tcp(a(source), a(target), sport, port, 0x02, LINUX_SYN_OPTIONS),
                 (target, 0))
    try:
        while True:
            said = answer(listening.recv(2048), port, sport)
            if said is not None:
                print(said)
                break
    except socket.timeout:
        print("synack: none")
elif what == "flood":
    # A count alone ends whenever the machine is done sending it -- a fifth
    # of a second for 30,000 on a fast one -- and what is asked "under the
    # flood" may then be asked after it (stage 3 at 758cedc9). So the flood
    # says when it is past any threshold, and lasts until it is stopped:
    # whatever is asked between the two meets it, however slow the machine.
    #
    # A SYN asked "under the flood" is sent by the flood itself, right
    # after the thousandth: the threshold is a token bucket, which a pause
    # of the flood's of 15 ms fills again, and a SYN sent by another
    # process meets the flood only where the scheduler ran both together --
    # on a loaded machine the listener answered it itself, as below any
    # threshold (the flake hunt, 2026-12-21: 12 of 24 runs, eight at once
    # on four processors). Its answer is heard between the flood's SYNs.
    # What is left is narrower, not gone: this process taken off its
    # processor for more than 15 ms between the thousandth SYN and the
    # probe refills the bucket all the same, and the probe is answered as
    # below the threshold. No run of the hunt met it (0 of 80, eight at
    # once on four processors); a failure of that kind names it.
    target, port, count, ready = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    probe = sys.argv[6:9]
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(True))
    sending, destination = raw(), a(target)
    hearing = None
    if probe:
        hearing = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        hearing.setblocking(False)
    asked, said_it = None, False
    sent, deadline = 0, time.monotonic() + 60
    while (sent < count or not stopped or (probe and not said_it)) and time.monotonic() < deadline:
        # Globally reachable sources only, so that it is the proxy that
        # stands between them and the table, not the filters before it.
        source = struct.pack("!I", random.randrange(0x0B000000, 0x64000000))
        sending.sendto(tcp(source, destination, random.randrange(1024, 65535), port, 0x02),
                       (target, 0))
        sent += 1
        if sent == 1000:
            if probe:
                sending.sendto(tcp(a(probe[0]), destination, int(probe[1]), port, 0x02,
                                   LINUX_SYN_OPTIONS), (target, 0))
                asked = time.monotonic()
            with open(ready, "w") as said:
                said.write("flooding\n")
        if asked is not None and not said_it:
            heard = None
            try:
                while heard is None:
                    heard = answer(hearing.recv(2048), port, int(probe[1]))
            except BlockingIOError:
                pass
            if heard is None and time.monotonic() - asked > 3:
                heard = "synack: none"
            if heard is not None:
                with open(probe[2], "w") as said:
                    said.write(heard + "\n")
                said_it = True
elif what == "connect":
    target, port, times = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    made = 0
    for _ in range(times):
        try:
            with socket.create_connection((target, port), timeout=3) as connection:
                made += connection.recv(5) == b"hello"
        except OSError:
            pass
        time.sleep(0.3)
    print("connected: %d of %d" % (made, times))
elif what == "hold":
    # A connection made and kept, idle, for the seconds asked.
    target, port, seconds = sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            connection.recv(5)
            time.sleep(seconds)
    except OSError as error:
        print("hold: none, %s" % error)
elif what == "options":
    # What the connection agreed, as the kernel's TCP_INFO says it: its
    # options byte, of which timestamps are 1, SACK 2 and window scaling 4.
    target, port = sys.argv[2], int(sys.argv[3])
    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            options = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)[5]
            connection.recv(5)
            print("options: timestamps %d sack %d wscale %d"
                  % (options & 1, options >> 1 & 1, options >> 2 & 1))
    except OSError as error:
        print("options: none, %s" % error)
elif what == "connect-from":
    source, target, port = sys.argv[2], sys.argv[3], int(sys.argv[4])
    try:
        with socket.create_connection((target, port), timeout=3, source_address=(source, 0)) as c:
            print("from %s: %s" % (source, "connected" if c.recv(5) == b"hello" else "silent"))
    except OSError:
        print("from %s: refused" % source)
elif what == "udp":
    source, sport, target, port = sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
    raw().sendto(udp(a(source), a(target), sport, port, b"question"), (target, 0))
elif what == "asking":
    device = sys.argv[2]
    frames = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    frames.bind((device, 0))
    own = frames.getsockname()[4]
    packet = udp(a("0.0.0.0"), a("255.255.255.255"), 68, 67, b"question")
    frames.send(b"\xff" * 6 + own + b"\x08\x00" + packet)
elif what == "await":
    address, port, seconds = sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, port))
    s.settimeout(seconds)
    try:
        print("answer heard: %r" % s.recv(100))
    except socket.timeout:
        print("answer heard: none")
elif what == "long":
    target, port = sys.argv[2], int(sys.argv[3])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"x" * 3000, (target, port))
elif what == "flags":
    target, port, flags = sys.argv[2], int(sys.argv[3]), int(sys.argv[4], 16)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((target, port))
    source = a(s.getsockname()[0])
    raw().sendto(tcp(source, a(target), 41000, port, flags), (target, 0))
