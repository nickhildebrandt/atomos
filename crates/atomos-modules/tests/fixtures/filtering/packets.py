# SPDX-License-Identifier: Apache-2.0
#
# The packets the behaviour oracle sends, made by hand where a socket would
# not send them -- a forged source, flags no stack sends:
#
#   synack <source> <target> <port> [sport]  one SYN; the answer's flags, window and scale
#   flood <target> <port> <count> <ready> [<threshold> <tracker> <nft> <probe> ...]
#                                        SYNs from forged sources, at least <count>
#                                        and on until SIGTERM; `flooding` written
#                                        to <ready> once a thousand are out -- and
#                                        then the probe, where one is named, sent
#                                        under the flood: `synack <source>
#                                        <answered>`, a SYN from <source>,
#                                        `options <answered>`, a connection, or
#                                        `connect <address> <answered>`, a
#                                        connection to <address>; what the router's
#                                        tracker did with its SYN looked up by the
#                                        program <nft> in the network namespace
#                                        <tracker>; with <threshold> `exceeded`,
#                                        probes sent until the tracker says one's
#                                        SYN came over the port's threshold, with
#                                        `absent` the first alone; that probe's
#                                        answer written to
#                                        <answered> as `synack`, `options` or
#                                        `connect` says it; once stopped, each
#                                        probe, and how many SYNs it sent in how
#                                        long
#   connect <target> <port> <times>      a client connecting, 0.3 s apart
#   options <target> <port>              one connection; the options it agreed
#   connect-from <source> <target> <port> one connection from that address
#   again <target> <port> <sport>         a connection from <sport>, greeted and
#                                        closed by the server first -- so that
#                                        the client keeps no TIME_WAIT --, and
#                                        another from <sport> once the first is
#                                        closed: `again: first <answer>, second
#                                        <answer>`, each `greeted`, `connected,
#                                        not greeted` (the handshake answered,
#                                        nothing read after it), or `not
#                                        connected: <error>`
#   lost <target> <port> <kind> <deadline>
#                                        a client that speaks first: its request,
#                                        517 bytes -- a TLS ClientHello's size --,
#                                        written at once (<kind> `speaks`), or its
#                                        first byte alone and then the rest
#                                        (`first`); how long from its connect to
#                                        the server's greeting, which comes once
#                                        the request is whole: `lost: answered in
#                                        <s> s`, `lost: unanswered in <deadline>
#                                        s`, `lost: closed unanswered`, `lost:
#                                        reset: <error>`, or `lost: not
#                                        connected: <error>`
#   counters                             the SYN proxy's counters here, summed
#                                        over the processors:
#                                        `synproxy: cookie_invalid <n>
#                                        cookie_valid <n> cookie_retrans <n>`
#   observed <nft>                       the flood's record, each set's ports:
#                                        `observed <set>: <port> ...` for
#                                        `untracked`, `tracked` and `handed`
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
#   crowd <target> <port> <count> <deadline>
#                                        <count> clients of one address that
#                                        wait for the server to speak first,
#                                        their connects all begun at once:
#                                        `crowd: <g> greeted, <r> refused, <x>
#                                        reset, <s> silent of <count>` -- greeted
#                                        within <deadline> s, refused at their
#                                        SYN, reset after their handshake, or
#                                        neither by then
import errno
import json
import random
import select
import signal
import socket
import struct
import subprocess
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


# The source ports of the flood's probes, one more for each: below the
# ports the kernel picks for a connection of its own (32768 on), so that the
# tracker's record of a probe is that probe's alone.
PROBE_PORTS = 20000


class SynackProbe:
    """`synack <source> <answered>`: a SYN from <source>; its answer as
    `synack` says it."""

    def __init__(self, source, written):
        self.source, self.written = a(source), written

    def send(self, sending, destination, target, port, sport):
        sending.sendto(tcp(self.source, destination, sport, port, 0x02, LINUX_SYN_OPTIONS),
                       (target, 0))

    def said(self, heard):
        return synack_said(*heard)

    def unanswered(self):
        return "synack: none"

    def unmet(self):
        return "synack: none, no probe's SYN came over the threshold"


class OptionsProbe:
    """`options <answered>`: a connection made by the kernel, as a client
    makes one; the options it agreed, as `options` says them."""

    def __init__(self, written):
        self.written, self.connection = written, None

    def send(self, sending, destination, target, port, sport):
        self.connection = socket.socket()
        self.connection.setblocking(False)
        self.connection.bind(("0.0.0.0", sport))
        self.connection.connect_ex((target, port))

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
        self.connection.close()
        return "options: none, unanswered"

    def unmet(self):
        return "options: none, no probe's SYN came over the threshold"


class ConnectProbe(OptionsProbe):
    """`connect <address> <answered>`: a connection made by the kernel to
    <address>, at the flood's port, as a client makes one; whether it was
    made and greeted, as `connect` says it once."""

    def __init__(self, address, written):
        super().__init__(written)
        self.address = address

    def send(self, sending, destination, target, port, sport):
        super().send(sending, destination, self.address, port, sport)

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
        self.connection.close()
        return "connected: 0 of 1"

    def unmet(self):
        return "connected: none, no probe's SYN came over the threshold"


PROBES = {"synack": SynackProbe, "options": OptionsProbe, "connect": ConnectProbe}


def met(tracker, nft, sport):
    """What the router's tracker did with the SYNs from <sport>, as the
    table `observed` in the network namespace <tracker> recorded them after
    it, read by the program <nft>: `tracked`, `untracked` -- kept from it by the port's threshold,
    exceeded --, both where the kernel sent the SYN again, or `unseen`. What
    nft says of a failure is left to the run's own output."""
    listed = subprocess.run(["nsenter", "--net=" + tracker, nft, "-j", "list",
                             "table", "ip", "observed"],
                            check=True, stdout=subprocess.PIPE, text=True).stdout
    sets = {item["set"]["name"]: item["set"].get("elem", [])
            for item in json.loads(listed)["nftables"] if "set" in item}
    return ",".join(name for name in ("tracked", "untracked") if sport in sets[name]) or "unseen"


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
    # The port's threshold is a token bucket, an nftables `limit` the router
    # judges each SYN by as it takes it in: a SYN that finds a token is the
    # tracker's, and the listener answers it as below the threshold; one
    # that comes over the threshold is kept from the tracker, and the proxy
    # answers it. When the router judges a SYN is no time the flood can
    # know: the kernel takes in what the flood sent after the wire's
    # softirq, which a loaded machine defers, and a pause there longer than
    # a token's time gives the bucket tokens back for whatever comes next
    # (measurement 0354: four gates' captures of the sender's own clock,
    # which had said the probe was under the flood, and 0212's before them).
    # So the flood never decides it. The router records, after its tracker,
    # what became of each probe's SYN (`observed`, behaviour.sh), and the
    # flood asks it once the probe is answered, or 3 s passed: a probe whose
    # one SYN came over the threshold is the flood's answer. Any other is
    # said as it is, and another sent a thousand SYNs later, which empty the
    # bucket a pause filled: one whose SYN the tracker took was below the
    # threshold; one the kernel sent again, each SYN judged apart, cannot say
    # which of them was answered; one the router never took in (`unseen`)
    # was not judged. No answer decides anything: each is said, and the test
    # judges it by what the tracker did with its SYN. Where no threshold
    # stands in the probe's way (<threshold> `absent`: a ruleset without it,
    # or an address it does not judge), the first probe's answer is the
    # flood's.
    target, port, count, ready = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    probe = None
    if len(sys.argv) > 6:
        if len(sys.argv) < 11 or sys.argv[9] not in PROBES:
            raise SystemExit("packets.py: flood ... <threshold> <tracker> <nft>"
                             " synack|options|connect <probe's arguments>, not %r" % sys.argv[6:])
        threshold, tracker, nft = sys.argv[6], sys.argv[7], sys.argv[8]
        if threshold not in ("exceeded", "absent"):
            raise SystemExit("packets.py: a threshold is exceeded or absent, not %r" % threshold)
        probe = PROBES[sys.argv[9]](*sys.argv[10:])
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(True))
    sending, destination = raw(), a(target)
    hearing = None
    if probe:
        hearing = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        hearing.setblocking(False)
    asked, sport, probes, said_it, judged = None, None, 0, False, []
    # The count the next probe waits for.
    after = 1000
    # Shorter than behaviour.sh's own wait for the answer (`heard`, 60 s), so
    # that a threshold never exceeded is said as such.
    began = time.monotonic()
    sent, deadline = 0, began + 50
    while (sent < count or not stopped or (probe and not said_it)) and time.monotonic() < deadline:
        # Globally reachable sources only, so that it is the proxy that
        # stands between them and the table, not the filters before it.
        source = struct.pack("!I", random.randrange(0x0B000000, 0x64000000))
        sending.sendto(tcp(source, destination, random.randrange(1024, 65535), port, 0x02),
                       (target, 0))
        sent += 1
        if sent == 1000:
            with open(ready, "w") as said:
                said.write("flooding\n")
        if probe and not said_it and asked is None and sent >= after:
            probes += 1
            sport = PROBE_PORTS + probes
            probe.send(sending, destination, target, port, sport)
            asked = time.monotonic()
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
                found = met(tracker, nft, sport)
                judged.append("probe %d %s: %s" % (probes, found, said))
                if threshold == "absent" or found == "untracked":
                    with open(probe.written, "w") as written:
                        written.write(said + "\n")
                    said_it = True
                asked, after = None, sent + 1000
    if probe and not said_it:
        with open(probe.written, "w") as written:
            written.write(probe.unmet() + "\n")
    for line in judged:
        print(line)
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
elif what == "again":
    target, port, sport = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

    def greeted():
        connection = socket.socket()
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # A close that returns once the server acknowledged it: the client's
        # end of the first connection is gone, not in LAST_ACK, before the
        # second is made from its port.
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 3))
        connection.settimeout(3)
        try:
            connection.bind(("0.0.0.0", sport))
            connection.connect((target, port))
        except OSError as why:
            connection.close()
            return "not connected: %s" % (errno.errorcode.get(why.errno) or type(why).__name__)
        try:
            said = connection.recv(5) == b"hello"
            # The server's end, which it closes first.
            connection.recv(5)
            return "greeted" if said else "connected, not greeted"
        except OSError:
            return "connected, not greeted"
        finally:
            connection.close()

    first = greeted()
    print("again: first %s, second %s" % (first, greeted()))
elif what == "lost":
    target, port, kind, deadline = sys.argv[2], int(sys.argv[3]), sys.argv[4], float(sys.argv[5])
    if kind not in ("speaks", "first"):
        sys.exit("lost: %s is no kind of client: speaks or first" % kind)
    request = b"Q" * 517
    began = time.monotonic()
    try:
        connection = socket.create_connection((target, port), timeout=deadline)
    except OSError as why:
        print("lost: not connected: %s" % (errno.errorcode.get(why.errno) or type(why).__name__))
    else:
        with connection:
            if kind == "first":
                connection.sendall(request[:1])
                connection.sendall(request[1:])
            else:
                connection.sendall(request)
            # Waited for as the kernel says it comes, to the deadline: no
            # look at a clock between. A deadline already passed is no wait.
            remaining = deadline - (time.monotonic() - began)
            heard = b""
            greeted = None
            if remaining > 0:
                connection.settimeout(remaining)
                try:
                    while len(heard) < 5:
                        more = connection.recv(5 - len(heard))
                        if not more:
                            break
                        heard += more
                    greeted = heard == b"hello"
                except socket.timeout:
                    greeted = None
                except OSError as why:
                    print("lost: reset: %s" % (errno.errorcode.get(why.errno) or type(why).__name__))
                    sys.exit(0)
            if greeted:
                print("lost: answered in %.3f s" % (time.monotonic() - began))
            elif greeted is None:
                print("lost: unanswered in %g s" % deadline)
            else:
                print("lost: closed unanswered")
elif what == "counters":
    with open("/proc/net/stat/synproxy") as stat:
        names, *processors = [line.split() for line in stat]
    summed = {name: sum(int(row[i], 16) for row in processors) for i, name in enumerate(names)}
    print("synproxy: " + " ".join("%s %d" % (name, summed[name])
                                  for name in ("cookie_invalid", "cookie_valid", "cookie_retrans")))
elif what == "observed":
    listed = subprocess.run([sys.argv[2], "-j", "list", "table", "ip", "observed"],
                            check=True, stdout=subprocess.PIPE, text=True).stdout
    sets = {item["set"]["name"]: sorted(item["set"].get("elem", []))
            for item in json.loads(listed)["nftables"] if "set" in item}
    for name in ("untracked", "tracked", "handed"):
        print("observed %s: %s" % (name, " ".join(str(port) for port in sets[name])))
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
elif what == "crowd":
    target, port, count, deadline = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
    began = time.monotonic()
    waiting = {}
    for _ in range(count):
        c = socket.socket()
        c.setblocking(False)
        c.connect_ex((target, port))
        waiting[c.fileno()] = (c, "connecting")
    said = {"greeted": 0, "refused": 0, "reset": 0, "silent": 0}
    poller = select.poll()
    for fd in waiting:
        poller.register(fd, select.POLLOUT | select.POLLIN)
    while waiting:
        left = deadline - (time.monotonic() - began)
        if left <= 0:
            break
        for fd, _ in poller.poll(left * 1000):
            c, state = waiting[fd]
            error = c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if state == "connecting":
                if error:
                    said["refused" if error == errno.ECONNREFUSED else "reset"] += 1
                    poller.unregister(fd)
                    del waiting[fd]
                    c.close()
                    continue
                waiting[fd] = (c, "connected")
                poller.modify(fd, select.POLLIN)
                continue
            try:
                heard = c.recv(5)
                said["greeted" if heard == b"hello" else "reset"] += 1
            except OSError:
                said["reset"] += 1
            poller.unregister(fd)
            del waiting[fd]
            c.close()
    said["silent"] = len(waiting)
    for c, _ in waiting.values():
        c.close()
    print("crowd: %(greeted)d greeted, %(refused)d refused, %(reset)d reset, %(silent)d silent"
          % said + " of %d" % count)
