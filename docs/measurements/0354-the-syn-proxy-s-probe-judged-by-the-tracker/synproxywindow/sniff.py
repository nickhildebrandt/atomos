# SPDX-License-Identifier: Apache-2.0
"""synproxywindow lab: a capture of one device's TCP segments of one port,
run in the device's namespace (no tcpdump needed):

  sniff.py <device> <port> <out.txt>

An AF_PACKET socket on the device, every frame both ways (on lo each segment
shows twice: as sent, `out`, and as received, `in`). One line a segment:
time in ms from the start, way, source > destination, flags, the sequence
and acknowledgement numbers relative to the first SYN seen of each
direction of the flow (absolute where none was seen), payload length,
window field, and the options (mss, ws, sackok, ts). Prints `ready` once the
socket is bound; ends at SIGTERM and writes the file.
"""

import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
M32 = 0xFFFFFFFF
FLAGS = ((0x02, "S"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x10, "."))


def options(raw):
    found = []
    i = 0
    while i < len(raw):
        kind = raw[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(raw) or raw[i + 1] < 2:
            break
        size = raw[i + 1]
        body = raw[i + 2:i + size]
        if kind == 2 and len(body) == 2:
            found.append(f"mss {struct.unpack('!H', body)[0]}")
        elif kind == 3 and len(body) == 1:
            found.append(f"ws {body[0]}")
        elif kind == 4:
            found.append("sackok")
        elif kind == 5:
            found.append("sack")
        elif kind == 8 and len(body) == 8:
            found.append("ts %d %d" % struct.unpack("!II", body))
        else:
            found.append(f"opt{kind}")
        i += size
    return ",".join(found)


def main():
    device, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind((device, 0))
    sock.settimeout(0.1)
    print("ready", flush=True)
    t0 = time.monotonic()
    base = {}
    lines = []
    while not stop:
        try:
            frame, addr = sock.recvfrom(65535)
        except TimeoutError:
            continue
        except InterruptedError:
            continue
        t = (time.monotonic() - t0) * 1000
        if len(frame) < 14 + 40 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        tcp = ip[ihl:total]
        sport, dport, seq, ack, off, flags, window = struct.unpack("!HHIIBBH", tcp[:16])
        if port not in (sport, dport):
            continue
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        here, there = (src, sport), (dst, dport)
        if flags & 0x02 and (here, there) not in base:
            base[(here, there)] = seq
        rseq = (seq - base[(here, there)]) & M32 if (here, there) in base else seq
        back = base.get((there, here))
        rack = ((ack - back) & M32 if back is not None else ack) if flags & 0x10 else "-"
        doff = (off >> 4) * 4
        names = "".join(n for bit, n in FLAGS if flags & bit)
        way = "out" if addr[2] == socket.PACKET_OUTGOING else "in"
        lines.append(f"{t:10.3f} {way:3} {src}:{sport} > {dst}:{dport} [{names}] seq {rseq} ack {rack} "
                     f"len {len(tcp) - doff} win {window} <{options(tcp[20:doff])}>")
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
