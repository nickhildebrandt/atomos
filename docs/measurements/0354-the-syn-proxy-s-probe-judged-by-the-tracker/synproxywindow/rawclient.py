# SPDX-License-Identifier: Apache-2.0
"""synproxywindow lab: a TCP client on a raw socket that sends by RFC 1122
4.2.3.4's sender rule (the rule Windows' stack follows), run in the client
namespace as root:

  rawclient.py <source> <server> <port> <count> <at once> <deadline s> <out.json> [flags]

flags, comma-separated: `trace` (below), `w` (the variant rfc1122w, below),
`gap=<us>` (the application writes that long after the handshake ACK is
sent, not at once: the kinds rfc1122@<us> and rfc1122w@<us>).

It does the handshake itself: a SYN as Linux writes it (MSS 1460, SACK
permitted, timestamps, NOP, window scale 7; window 64240). Its kernel's own
RSTs to the port are dropped by the lab's output chain in the client
namespace (`ip saddr <source> tcp flags rst meta mark != MARK drop`); this
client's own segments carry MARK (SO_MARK).

After the handshake its application writes the 517-byte request at once
(pushed, TCP_NODELAY as browsers set it: no Nagle bracket). The sender then
sends min(D, U, Eff.snd.MSS) whenever
  (1) min(D, U) >= Eff.snd.MSS,
  (2) the data is pushed and D <= U (all queued data can be sent now), or
  (3) min(D, U) >= Fs * max(SND.WND seen), Fs = 1/2,
D the data queued and unsent, U the usable window SND.UNA + SND.WND -
SND.NXT. Into a window of one byte rule (3) sends one byte at once.

One timer a connection, RFC 6298 (RTO 1 s initial and least, doubled on each
expiry, reset to 1 s by an ACK of new data):
  - SYN_SENT: the SYN sent again;
  - data unacknowledged: go back to SND.UNA and send again by the rule, at
    least one octet (a data segment the proxy consumed as a handshake is
    sent again here);
  - a closed window with data queued and nothing in flight (the persist
    timer, RFC 1122 4.2.2.17, RFC 9293 3.8.6.1): one octet of new data, the
    probe RFC 793 names; Linux instead probes with an old sequence number and
    no data.
The variant rfc1122w adds two things a current Windows stack is documented
to have, as a model, not checked against Windows itself: the RTO computed
from the handshake's RTT sample by RFC 6298 (SRTT + 4 RTTVAR) with a floor of
300 ms (Windows' MinRto) instead of 1 s, and RACK-style loss detection
(RFC 8985): an unacknowledged segment sent before a segment the receiver
SACKs is sent again a reordering window (min RTT / 4) later, without
waiting for the RTO.
Every received data segment is acknowledged at once (no delayed ACK). The
client reads the server's 100-byte answer, then ends the connection with an
RST. The time to the first byte runs from the first SYN sent to the first
byte of the answer received.

Output: {"took": s, "results": [{"outcome", "t", "connect", ...}]}, as
peers.py's clients write it; with `trace`, every segment out and in, its
time from the SYN, flags, sequence and acknowledgement numbers relative to
the two initial sequence numbers, length and window.
"""

import json
import os
import random
import select
import socket
import struct
import sys
import time

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MARK = 0x4C41
REQUEST = 517
ANSWER = 100
WSCALE = 7
SYN_WINDOW = 64240
WINDOW = 64256 >> WSCALE
MSS = 1460
RTO_MIN = 1.0
RTO_MAX = 60.0
FS = 0.5
M32 = 0xFFFFFFFF


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def flagnames(f):
    return "".join(n for bit, n in ((SYN, "S"), (FIN, "F"), (RST, "R"), (PSH, "P"), (ACK, ".")) if f & bit)


def options(raw):
    found = {}
    i = 0
    while i < len(raw):
        kind = raw[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(raw):
            break
        size = raw[i + 1]
        if size < 2:
            break
        body = raw[i + 2:i + size]
        if kind == 2 and len(body) == 2:
            found["mss"] = struct.unpack("!H", body)[0]
        elif kind == 3 and len(body) == 1:
            found["ws"] = body[0]
        elif kind == 4:
            found["sackok"] = True
        elif kind == 8 and len(body) == 8:
            found["ts"] = struct.unpack("!II", body)
        elif kind == 5 and len(body) % 8 == 0:
            found["sack"] = [struct.unpack("!II", body[j:j + 8]) for j in range(0, len(body), 8)]
        i += size
    return found


class Conn:
    def __init__(self, client, i, sport, trace):
        self.c, self.i, self.sport, self.trace = client, i, sport, [] if trace else None
        self.isn = random.getrandbits(32)
        self.tsoff = random.getrandbits(32)
        self.state = "SYN_SENT"
        # sequence numbers relative to our ISN: the SYN is 0, the request's
        # bytes are 1..REQUEST
        self.snd_una = self.snd_nxt = self.snd_max = 0
        self.irs = None
        self.rcv_nxt = 0
        self.snd_wnd = 0
        self.max_sndwnd = 0
        self.peer_ws = 0
        self.peer_mss = 536
        self.ts_ok = False
        self.ts_recent = 0
        self.queued = 0          # bytes the application has written (relative end: queued + 1)
        self.rto = RTO_MIN          # RFC 6298 2.1: 1 s until an RTT is measured
        self.base_rto = RTO_MIN
        self.min_rtt = None
        self.sent = []              # data segments sent: (start, end, time)
        self.rack_at = None
        self.app_at = None
        self.timer = None
        self.timer_kind = None
        self.received = 0
        self.t0 = time.monotonic()
        self.connected = None
        self.first = None
        self.out = {"segments_out": 0, "segments_in": 0, "data_segments_out": 0, "timeouts": 0,
                    "probes": 0, "syn_sent": 0, "dupacks_in": 0}
        self.result = None

    # -- the wire --------------------------------------------------------------

    def now_ms(self):
        return (int(time.monotonic() * 1000) + self.tsoff) & M32

    def send(self, flags, seq, data=b"", syn=False):
        if syn:
            opts = struct.pack("!BBH", 2, 4, MSS) + bytes((4, 2)) + struct.pack("!BBII", 8, 10, self.now_ms(), 0) \
                + bytes((1, 3, 3, WSCALE))
            window = SYN_WINDOW
        elif self.ts_ok:
            opts = bytes((1, 1)) + struct.pack("!BBII", 8, 10, self.now_ms(), self.ts_recent)
            window = WINDOW
        else:
            opts = b""
            window = WINDOW
        ack = ((self.irs + self.rcv_nxt) & M32) if (flags & ACK) else 0
        offset = (20 + len(opts)) // 4
        head = struct.pack("!HHIIBBHHH", self.sport, self.c.port, (self.isn + seq) & M32, ack, offset << 4,
                           flags, window, 0, 0)
        segment = head + opts + data
        pseudo = self.c.src_raw + self.c.dst_raw + struct.pack("!BBH", 0, 6, len(segment))
        sum_ = checksum(pseudo + segment)
        segment = segment[:16] + struct.pack("!H", sum_) + segment[18:]
        try:
            self.c.sock.sendto(segment, (self.c.dst, 0))
        except OSError as why:  # a full queue: the segment is lost, as on a wire
            self.out["send_errors"] = self.out.get("send_errors", 0) + 1
            self.out["send_error"] = type(why).__name__
        self.out["segments_out"] += 1
        if data:
            self.out["data_segments_out"] += 1
        if self.trace is not None:
            self.trace.append([round((time.monotonic() - self.t0) * 1000, 3), "out", flagnames(flags), seq,
                               self.rcv_nxt if flags & ACK else None, len(data), window])

    def arm(self, kind, after=None):
        self.timer = time.monotonic() + (self.rto if after is None else after)
        self.timer_kind = kind

    # -- the sender: RFC 1122 4.2.3.4 ----------------------------------------------

    def eff_mss(self):
        # Eff.snd.MSS = min(SendMSS + 20, MMS_S) - TCPhdrsize - IPoptionsize
        return min(self.peer_mss + 20, 1480) - (32 if self.ts_ok else 20)

    def push(self, force=False):
        end = self.queued + 1
        while True:
            d = end - self.snd_nxt
            if d <= 0:
                break
            u = self.snd_una + self.snd_wnd - self.snd_nxt
            mss = self.eff_mss()
            ok = u > 0 and (min(d, u) >= mss or d <= u or min(d, u) >= FS * self.max_sndwnd)
            if not ok and not force:
                break
            n = min(d, max(u, 1) if force else u, mss)
            if force:
                n = max(n, 1)
                if u <= 0:
                    self.out["probes"] += 1
            force = False
            payload = b"Q" * n
            last = self.snd_nxt + n == end
            self.send(ACK | (PSH if last else 0), self.snd_nxt, payload)
            self.sent.append((self.snd_nxt, self.snd_nxt + n, time.monotonic()))
            self.snd_nxt += n
            self.snd_max = max(self.snd_max, self.snd_nxt)
            if self.timer_kind != "rto":
                self.arm("rto")
        if self.snd_una == self.snd_nxt and self.snd_nxt < end and self.timer_kind != "rto":
            # closed window, data queued, nothing in flight: the persist timer
            if self.timer_kind != "persist":
                self.arm("persist")

    def write(self):
        self.app_at = None
        self.queued = REQUEST             # the application's one write
        self.wrote = time.monotonic()
        self.push()

    # -- RACK (variant w) ------------------------------------------------------------

    def last_sent(self, seq):
        for start, end, when in reversed(self.sent):
            if start <= seq < end:
                return when
        return None

    def rack_check(self, blocks):
        lefts = [((l - self.isn) & M32) for l, r in blocks]
        lefts = [x for x in lefts if self.snd_una < x <= self.snd_max]
        if not lefts:
            return
        hole_sent = self.last_sent(self.snd_una)
        sacked_sent = max((self.last_sent(x) or 0) for x in lefts)
        if hole_sent is not None and sacked_sent > hole_sent:
            self.rack_hole = min(lefts)
            self.rack_at = time.monotonic() + max((self.min_rtt or 0.02) / 4, 0.001)

    def rack_fire(self):
        self.rack_at = None
        n = max(1, min(self.rack_hole - self.snd_una, self.eff_mss()))
        self.send(ACK | PSH, self.snd_una, b"Q" * n)
        self.sent.append((self.snd_una, self.snd_una + n, time.monotonic()))
        self.out["rack_retrans"] = self.out.get("rack_retrans", 0) + 1

    # -- events ------------------------------------------------------------------

    def start(self):
        self.send(SYN, 0, syn=True)
        self.out["syn_sent"] += 1
        self.arm("syn")

    def finish(self, outcome, **more):
        if self.result is not None:
            return
        if self.irs is not None and outcome != "reset":
            self.send(RST, self.snd_nxt)
        self.result = {"outcome": outcome, "t": (self.first or time.monotonic()) - self.t0,
                       **({"connect": self.connected - self.t0} if self.connected else {}),
                       "peer_mss": self.peer_mss, "peer_ws": self.peer_ws, "base_rto": round(self.base_rto, 3),
                       **({"write_after_connect_ms": round((self.wrote - self.connected) * 1000, 3)}
                          if getattr(self, "wrote", None) and self.connected else {}),
                       "counts": self.out, **more}
        if self.trace is not None:
            self.result["trace"] = self.trace
        self.timer = None
        self.timer_kind = None

    def expire(self):
        kind, self.timer, self.timer_kind = self.timer_kind, None, None
        self.out["timeouts"] += 1
        if kind == "syn":
            self.rto = min(self.rto * 2, RTO_MAX)
            self.send(SYN, 0, syn=True)
            self.out["syn_sent"] += 1
            self.arm("syn")
            return
        if kind == "rto":
            self.rto = min(self.rto * 2, RTO_MAX)
        else:  # persist: backs off as the RTO does
            self.rto = min(self.rto * 2, RTO_MAX)
        self.snd_nxt = self.snd_una
        self.push(force=True)

    def receive(self, flags, seq, ack, window, opts, payload):
        self.out["segments_in"] += 1
        if self.trace is not None:
            rseq = (seq - self.irs) & M32 if self.irs is not None else 0
            rack = (ack - self.isn) & M32 if flags & ACK else None
            self.trace.append([round((time.monotonic() - self.t0) * 1000, 3), "in", flagnames(flags), rseq, rack,
                               len(payload), window, opts.get("mss"), opts.get("ws")])
        if self.result is not None:
            return
        rack = (ack - self.isn) & M32
        if self.state == "SYN_SENT":
            if flags & RST:
                if flags & ACK and rack == 1:
                    self.finish("reset")
                return
            if flags & SYN and flags & ACK and rack == 1:
                self.irs = seq
                self.rcv_nxt = 1
                self.snd_una = self.snd_nxt = self.snd_max = 1
                self.peer_ws = opts.get("ws", 0) if "ws" in opts else 0
                self.peer_mss = opts.get("mss", 536)
                self.ts_ok = "ts" in opts
                if self.ts_ok:
                    self.ts_recent = opts["ts"][0]
                self.snd_wnd = window  # a SYN-ACK's window is never scaled
                self.max_sndwnd = self.snd_wnd
                self.state = "ESTABLISHED"
                self.connected = time.monotonic()
                if self.out["syn_sent"] == 1:  # Karn: an RTT from an unrepeated SYN only
                    r = self.connected - self.t0
                    self.min_rtt = r
                    self.base_rto = max(self.c.floor, r + 4 * (r / 2))
                self.rto = self.base_rto
                self.timer = None
                self.timer_kind = None
                self.send(ACK, 1)                 # the handshake ACK
                if self.c.gap > 0:
                    self.app_at = time.monotonic() + self.c.gap
                else:
                    self.write()
            return
        rseq = (seq - self.irs) & M32
        if flags & RST:
            if self.rcv_nxt <= rseq < self.rcv_nxt + (WINDOW << WSCALE):
                self.finish("reset")
            return
        if flags & SYN:
            self.send(ACK, self.snd_nxt)  # a SYN-ACK again: acknowledged again
            return
        if self.ts_ok and "ts" in opts and rseq <= self.rcv_nxt:
            self.ts_recent = opts["ts"][0]
        if flags & ACK and self.snd_una <= rack <= self.snd_max:
            if rack > self.snd_una:
                self.snd_una = rack
                if self.snd_nxt < self.snd_una:
                    self.snd_nxt = self.snd_una
                self.rto = self.base_rto
                self.timer = None
                self.timer_kind = None
                self.rack_at = None
                if self.snd_una < self.snd_max:
                    self.arm("rto")
            elif not payload and window << self.peer_ws == self.snd_wnd and self.snd_una < self.snd_max:
                self.out["dupacks_in"] += 1
            self.snd_wnd = window << self.peer_ws
            self.max_sndwnd = max(self.max_sndwnd, self.snd_wnd)
            if self.c.rack and "sack" in opts and self.snd_una < self.snd_max and self.rack_at is None:
                self.rack_check(opts["sack"])
            if self.timer_kind == "persist" and self.snd_wnd > 0:
                self.timer = None
                self.timer_kind = None
        if payload:
            if rseq == self.rcv_nxt:
                self.rcv_nxt += len(payload)
                self.received += len(payload)
                if self.first is None:
                    self.first = time.monotonic()
            self.send(ACK, self.snd_nxt)
            if self.received >= ANSWER:
                self.finish("ok")
                return
        if flags & FIN and rseq + len(payload) == self.rcv_nxt:
            self.rcv_nxt += 1
            self.send(ACK, self.snd_nxt)
            self.finish("ok" if self.first else "closed")
            return
        self.push()


class Client:
    def __init__(self, src, dst, port, variant=False, gap=0.0):
        self.src, self.dst, self.port = src, dst, port
        self.gap = gap
        self.floor = 0.3 if variant else 1.0
        self.rack = variant
        self.src_raw, self.dst_raw = socket.inet_aton(src), socket.inet_aton(dst)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.sock.bind((src, 0))
        self.sock.setblocking(False)

    def run(self, count, at_once, deadline, trace):
        conns = {}
        results = [None] * count
        started = 0
        active = {}
        began = time.monotonic()
        while started < count or active:
            while started < count and len(active) < at_once:
                sport = 20000 + started % 40000
                conn = Conn(self, started, sport, trace)
                conns[sport] = conn
                active[sport] = conn
                conn.start()
                started += 1
            now = time.monotonic()
            nearest = now + 0.05
            for conn in active.values():
                if conn.timer is not None:
                    nearest = min(nearest, conn.timer)
                if conn.rack_at is not None:
                    nearest = min(nearest, conn.rack_at)
                if conn.app_at is not None:
                    nearest = min(nearest, conn.app_at)
                nearest = min(nearest, conn.t0 + deadline)
            ready, _, _ = select.select([self.sock], [], [], max(0.0, nearest - now))
            if ready:
                for _ in range(256):
                    try:
                        packet = self.sock.recv(65535)
                    except BlockingIOError:
                        break
                    self.dispatch(packet, active)
            now = time.monotonic()
            for sport, conn in list(active.items()):
                if conn.result is None and conn.app_at is not None and now >= conn.app_at:
                    conn.write()
                if conn.result is None and conn.rack_at is not None and now >= conn.rack_at:
                    conn.rack_fire()
                if conn.result is None and conn.timer is not None and now >= conn.timer:
                    conn.expire()
                if conn.result is None and now - conn.t0 >= deadline:
                    conn.finish(f"hung_{'connected' if conn.state == 'ESTABLISHED' else 'connecting'}")
                if conn.result is not None:
                    results[conn.i] = conn.result
                    del active[sport]
        return {"took": time.monotonic() - began, "results": results}

    def dispatch(self, packet, active):
        if len(packet) < 40 or packet[9] != 6 or packet[12:16] != self.dst_raw or packet[16:20] != self.src_raw:
            return
        ihl = (packet[0] & 0x0F) * 4
        total = struct.unpack("!H", packet[2:4])[0]
        tcp = packet[ihl:total]
        sport, dport, seq, ack, off, flags, window = struct.unpack("!HHIIBBH", tcp[:16])
        if sport != self.port:
            return
        conn = active.get(dport)
        if conn is None:
            return
        doff = (off >> 4) * 4
        conn.receive(flags, seq, ack, window, options(tcp[20:doff]), tcp[doff:])


def main():
    src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    count, at_once, deadline, out = int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6]), sys.argv[7]
    flags = sys.argv[8].split(",") if len(sys.argv) > 8 else []
    gap = sum(float(f[4:]) / 1e6 for f in flags if f.startswith("gap="))
    data = Client(src, dst, port, variant="w" in flags, gap=gap).run(count, at_once, deadline, "trace" in flags)
    data["variant"] = {"rto_floor_s": 0.3 if "w" in flags else 1.0, "rack": "w" in flags, "gap_s": gap}
    with open(out, "w") as f:
        json.dump(data, f)


if __name__ == "__main__":
    main()
