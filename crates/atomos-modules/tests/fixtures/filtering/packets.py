# SPDX-License-Identifier: Apache-2.0
#
# The packets the behaviour oracle sends, made by hand where a socket would
# not send them -- a forged source, flags no stack sends:
#
#   synack <source> <target> <port> [sport]  one SYN; the answer's flags, window and scale
#   flood <target> <port> <count> <ready> [<probe> <rate> <burst> ...]
#                                        SYNs from forged sources, at least <count>
#                                        and on until SIGTERM; `flooding` written
#                                        to <ready> once a thousand are out -- and
#                                        then the probe, where one is named, sent
#                                        under the flood of a threshold of <rate>
#                                        a second and <burst>: `synack <rate>
#                                        <burst> <source> <sport> <answered>`, a
#                                        SYN from <source>, `options <rate>
#                                        <burst> <answered>`, a connection, or
#                                        `connect <rate> <burst> <address>
#                                        <answered>`, a connection to <address>,
#                                        whose answer is written to <answered> as
#                                        `synack`, `options` or `connect` says
#                                        it; once stopped, how many it sent in
#                                        how long
#   connect <target> <port> <times>      a client connecting, 0.3 s apart
#   options <target> <port>              one connection; the options it agreed
#   connect-from <source> <target> <port> one connection from that address
#   hold <target> <port> <seconds> <told> a connection made and kept idle; `held`
#                                        written to <told> once it is greeted
#   udp <source> <sport> <target> <port> one datagram, from whatever source
#   asking <device>                      a DHCP discover from 0.0.0.0, as a frame:
#                                        the kernel fills an unspecified source in
#   await udp <address> <port> <seconds> <told>
#                                        whether a datagram arrives there;
#                                        `listening` written to <told> once bound
#   long <target> <port>                 a datagram of 3000 bytes
#   flags <target> <port> <flags>        one segment with those flags
import collections
import random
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

def answered(packet, port, sport):
    """The answer `packet` is from <port> to <sport>: its flags, window and
    window scale, or None where it is another's."""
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
    return flags, window, scale


def synack_said(flags, window, scale):
    return "synack: flags %#x window %d scale %s" % (flags, window, scale)


def answer(packet, port, sport):
    """The answer `packet` is from <port> to <sport>, as `synack` says it,
    or None where it is another's."""
    heard = answered(packet, port, sport)
    return None if heard is None else synack_said(*heard)


def agreed(connection):
    """What `connection` agreed, as the kernel's TCP_INFO says it: its
    options byte, of which timestamps are 1, SACK 2 and window scaling 4;
    and the server's greeting read."""
    options = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)[5]
    connection.recv(5)
    return "options: timestamps %d sack %d wscale %d" % (
        options & 1, options >> 1 & 1, options >> 2 & 1)


class SynackProbe:
    """`synack <rate> <burst> <source> <sport> <answered>`: a SYN from
    <source>, from <sport> on, a port more each time it is sent; its answer
    as `synack` says it."""

    def __init__(self, source, sport, written):
        self.source, self.first, self.written = a(source), int(sport), written

    def send(self, sending, destination, target, port, times):
        sport = self.first + times
        sending.sendto(tcp(self.source, destination, sport, port, 0x02, LINUX_SYN_OPTIONS),
                       (target, 0))
        return sport

    def said(self, heard):
        return synack_said(*heard)

    def unanswered(self):
        return "synack: none"

    def unmet(self):
        return "synack: none, the flood never outran its threshold"

    def dropped(self):
        pass


class OptionsProbe:
    """`options <rate> <burst> <answered>`: a connection made by the
    kernel, as a client makes one; the options it agreed, as `options` says
    them."""

    def __init__(self, written):
        self.written, self.connection = written, None

    def send(self, sending, destination, target, port, times):
        self.connection = socket.socket()
        self.connection.setblocking(False)
        self.connection.connect_ex((target, port))
        return self.connection.getsockname()[1]

    def said(self, heard):
        connection = self.connection
        try:
            # Made once the client has the answer the flood heard.
            if not select.select([], [connection], [], 3)[1]:
                return "options: none, not made within 3 s"
            connection.setblocking(True)
            connection.settimeout(3)
            return agreed(connection)
        except OSError as error:
            return "options: none, %s" % error
        finally:
            connection.close()

    def unanswered(self):
        self.dropped()
        return "options: none, unanswered"

    def unmet(self):
        return "options: none, the flood never outran its threshold"

    def dropped(self):
        self.connection.close()


class ConnectProbe(OptionsProbe):
    """`connect <rate> <burst> <address> <answered>`: a connection made by
    the kernel to <address>, at the flood's port, as a client makes one;
    whether it was made and greeted, as `connect` says it once."""

    def __init__(self, address, written):
        super().__init__(written)
        self.address = address

    def send(self, sending, destination, target, port, times):
        return super().send(sending, destination, self.address, port, times)

    def said(self, heard):
        connection = self.connection
        try:
            if not select.select([], [connection], [], 3)[1]:
                return "connected: 0 of 1"
            connection.setblocking(True)
            connection.settimeout(3)
            return "connected: %d of 1" % (connection.recv(5) == b"hello")
        except OSError:
            return "connected: 0 of 1"
        finally:
            connection.close()

    def unanswered(self):
        self.dropped()
        return "connected: 0 of 1"

    def unmet(self):
        return "connected: none, the flood never outran its threshold"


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
    # What was left of it: this process taken off its processor for more
    # than 15 ms between a SYN of its own and the probe refills the bucket
    # all the same, and the probe is answered as below the threshold (the
    # gate machines, 2026-12-21/22, under the load of their other lanes:
    # "flooded options: timestamps 0 sack 1 wscale 1" in 6 runs of 4 lanes,
    # a probe of another process then). So the flood times itself, and a
    # probe is under it only where it can be nothing else: the probe and
    # the <burst> + 1 SYNs before it all sent within the time the bucket
    # takes to gain one token, 1 / <rate> s. The bucket, holding <burst> at
    # the most, gained less than one token over them, and the SYNs took
    # every token it had: no token is left for the probe. A probe the
    # scheduler stopped between the two is not under the flood; it is sent
    # again once the flood is. Its answer is never asked which it is: the
    # proxy's or the listener's, it is said as it is.
    target, port, count, ready = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    probe, kind = None, sys.argv[6:7]
    if kind:
        rate, burst = float(sys.argv[7]), int(sys.argv[8])
        if kind == ["synack"]:
            probe = SynackProbe(*sys.argv[9:12])
        elif kind == ["options"]:
            probe = OptionsProbe(sys.argv[9])
        elif kind == ["connect"]:
            probe = ConnectProbe(*sys.argv[9:11])
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(True))
    sending, destination = raw(), a(target)
    hearing, recent = None, None
    if probe:
        hearing = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        hearing.setblocking(False)
        # When each of the last <burst> + 1 SYNs was begun.
        recent = collections.deque(maxlen=burst + 1)
    asked, sport, probes, said_it = None, None, 0, False
    began = time.monotonic()
    sent, deadline = 0, began + 60
    while (sent < count or not stopped or (probe and not said_it)) and time.monotonic() < deadline:
        # Globally reachable sources only, so that it is the proxy that
        # stands between them and the table, not the filters before it.
        source = struct.pack("!I", random.randrange(0x0B000000, 0x64000000))
        begun = time.monotonic()
        sending.sendto(tcp(source, destination, random.randrange(1024, 65535), port, 0x02),
                       (target, 0))
        sent += 1
        if recent is not None:
            recent.append(begun)
        if sent == 1000:
            with open(ready, "w") as said:
                said.write("flooding\n")
        if (probe and sent >= 1000 and asked is None and not said_it
                and len(recent) == recent.maxlen and time.monotonic() - recent[0] < 1 / rate):
            sport = probe.send(sending, destination, target, port, probes)
            probes += 1
            if time.monotonic() - recent[0] < 1 / rate:
                asked = time.monotonic()
            else:
                # Stopped between them: the bucket may have gained a token.
                probe.dropped()
        if asked is not None:
            heard = None
            try:
                while heard is None:
                    heard = answered(hearing.recv(2048), port, sport)
                    # A SYN-ACK alone answers a SYN.
                    if heard is not None and heard[0] & 0x12 != 0x12:
                        heard = None
            except BlockingIOError:
                pass
            said = None
            if heard is not None:
                said = probe.said(heard)
            elif time.monotonic() - asked > 3:
                said = probe.unanswered()
            if said is not None:
                with open(probe.written, "w") as written:
                    written.write(said + "\n")
                said_it, asked = True, None
    if probe and not said_it:
        with open(probe.written, "w") as written:
            written.write(probe.unmet() + "\n")
    print("flood: %d SYNs in %.3f s, its probe sent %d times"
          % (sent, time.monotonic() - began, probes), flush=True)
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
    target, port, seconds, told = sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), sys.argv[5]
    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            connection.recv(5)
            with open(told, "w") as said:
                said.write("held\n")
            time.sleep(seconds)
    except OSError as error:
        print("hold: none, %s" % error)
elif what == "options":
    # What the connection agreed, as the kernel's TCP_INFO says it: its
    # options byte, of which timestamps are 1, SACK 2 and window scaling 4.
    target, port = sys.argv[2], int(sys.argv[3])
    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            print(agreed(connection))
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
    address, port, seconds, told = sys.argv[3], int(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, port))
    s.settimeout(seconds)
    with open(told, "w") as said:
        said.write("listening\n")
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
