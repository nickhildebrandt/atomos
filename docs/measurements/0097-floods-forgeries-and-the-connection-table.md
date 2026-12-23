# 0097 — Floods, forgeries and the connection table

**Date:** 2026-12-14
**Question:** What does nftables' SYN proxy keep out of the connection
table under a flood of forged SYNs, and does a real client still connect?
What does an entry of the table cost in kernel memory, forwarded and
translated, so that the table can be sized from the memory? And does the
filtering before the connection tracker cost a forwarded flow anything that
can be seen?
**Answer:** **100,000 forged SYNs left no entry with the proxy, 100,000
without it,** and a real client made 10 of 10 connections in both cases.
Without the proxy the flood took 25 MiB of unreclaimable kernel memory, about
266 bytes an entry for a connection to the machine; a forwarded connection
translated on its way out takes 379 bytes, so atomos counts 384 bytes an
entry. The early filters cost forwarded traffic nothing above this host's
noise; the decisive throughput measurement on the reference router's EPYC
3151 is G7's.

---

## Input

**The rules.** The ruleset `atomos-modules` writes for
`crates/atomos-modules/tests/filtering.rs`'s `PUBLIC` configuration (a
router with an uplink the internet reaches into at `5.1.0.20/24`, a private
network `192.168.10.1/24` and a page at `tcp/8080` reachable from the
uplink), saved as `public.nft`; the same ruleset without the `notrack` rule
and with the `synproxy` rule replaced by `accept`, as `plain.nft`; for the
throughput, `public.nft` against `before.nft`, the ruleset of `develop` at
`88c6e7ca` for the same configuration; for the cost of a forwarded entry,
`nat.nft`, a ruleset that only counts and translates:

```text
flush ruleset
table inet measured {
	chain forward { type filter hook forward priority filter; policy accept; ct state new counter; }
	chain translation { type nat hook postrouting priority srcnat; policy accept; oifname "uplink" masquerade; }
}
```

**The packets.** `crates/atomos-modules/tests/fixtures/filtering/packets.py`
(`flood`: SYNs from sources counted up from `11.0.0.0`, each to the port,
one raw socket; `connect`: ten connections of the kernel's own client) and
`listen.py`; `flows.py` below, 100,000 UDP flows from the private network
through the router, each a new source port.

**The settings.** `nf_conntrack_tcp_loose = 0`: with it at 1, the kernel's
default, the tracker takes up a connection whose start it never saw, and the
proxy's checked ACK is then answered with a reset (0 of 10 connections in
the first prototype).

## Hardware

An AMD Ryzen 7 PRO 8700G (16 threads) with 60 GB of memory, the load
average between 11 and 28 from other work during the runs; Debian 13's
kernel 6.12.121+deb13-amd64, nftables 1.1.3, iproute2 6.15.0, iperf3 3.18,
Python 3.13.5.

## Method

Each run in a user and network namespace of its own, with two more for the
internet and the private client:

```text
nice -n 19 timeout 120 unshare --map-root-user --net sh measure.sh <ruleset> <flood|forward|small|entries>
```

`measure.sh`:

```sh
# Measurement 0097: run inside `unshare --map-root-user --net`.
# $1: the ruleset; $2: what (entries|flood|forward|small)
set -e
P=/usr/sbin
$P/ip link set lo up
echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose
echo 1 > /proc/sys/net/ipv4/ip_forward
for side in world client; do unshare --net sleep 120 & eval "$side=$!"; done
sleep 0.5
$P/ip link add uplink type veth peer name wire0
$P/ip link add private type veth peer name wire1
$P/ip link set wire0 netns "$world"; $P/ip link set wire1 netns "$client"
$P/ip addr add 5.1.0.20/24 dev uplink; $P/ip addr add 192.168.10.1/24 dev private
$P/ip link set uplink up; $P/ip link set private up
$P/ip route add default via 5.1.0.1
W="nsenter --net=/proc/$world/ns/net"; C="nsenter --net=/proc/$client/ns/net"
$W sh -c "$P/ip link set lo up; $P/ip addr add 5.1.0.1/24 dev wire0; $P/ip link set wire0 up; $P/ip route add default via 5.1.0.20"
$C sh -c "$P/ip link set lo up; $P/ip addr add 192.168.10.7/24 dev wire1; $P/ip link set wire1 up; $P/ip route add default via 192.168.10.1"
$P/nft -f "$1"
H=crates/atomos-modules/tests/fixtures/filtering
unrec() { sed -n 's/^SUnreclaim: *\([0-9]*\) kB$/\1/p' /proc/meminfo; }
case "$2" in
flood)
  python3 $H/listen.py tcp 5.1.0.20 8080 60 & l=$!
  sleep 0.3
  before=$(unrec); s=$(date +%s.%N)
  $W python3 $H/packets.py flood 5.1.0.20 8080 100000
  e=$(date +%s.%N); after=$(unrec)
  echo "flood: 100000 SYNs in $(echo "$e - $s" | bc) s; tracked $(cat /proc/sys/net/netfilter/nf_conntrack_count); SUnreclaim +$((after - before)) kB"
  kill $l ;;
forward)
  $W iperf3 -s -1 -D -B 5.1.0.1 >/dev/null; sleep 0.5
  $C iperf3 -c 5.1.0.1 -t 10 -J | python3 -c "import json,sys; d=json.load(sys.stdin); print('forward tcp: %.0f Mbit/s, sender cpu %.1f %%, receiver cpu %.1f %%' % (d['end']['sum_received']['bits_per_second']/1e6, d['end']['cpu_utilization_percent']['host_total'], d['end']['cpu_utilization_percent']['remote_total']))" ;;
small)
  $W iperf3 -s -1 -D -B 5.1.0.1 >/dev/null; sleep 0.5
  $C iperf3 -c 5.1.0.1 -u -l 64 -b 0 -t 10 -J | python3 -c "import json,sys; d=json.load(sys.stdin); s=d['end']['sum']; print('forward udp 64 B: %.0f kpps received, lost %.1f %%' % (s['packets']*(100-s['lost_percent'])/100/s['seconds']/1e3, s['lost_percent']))" ;;
entries)
  before=$(unrec)
  $C python3 flows.py
  sleep 1
  after=$(unrec)
  n=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
  echo "forwarded flows: tracked $n; SUnreclaim +$((after - before)) kB, $(( (after - before) * 1024 / n )) bytes an entry" ;;
esac
kill "$world" "$client" 2>/dev/null || :
```

`flows.py`:

```python
import socket, struct
def checksum(data):
    if len(data) % 2: data += b"\0"
    t = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while t >> 16: t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF
r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
src, dst = socket.inet_aton("192.168.10.7"), socket.inet_aton("5.1.0.1")
for dport in (9, 10):
    for sport in range(1024, 51024):
        u = struct.pack("!HHHH", sport, dport, 9, 0) + b"x"
        u = u[:6] + struct.pack("!H", checksum(src + dst + struct.pack("!BBH", 0, 17, 9) + u) or 0xFFFF) + u[8:]
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 29, 0, 0, 64, 17, 0, src, dst)
        r.sendto(h + u, ("5.1.0.1", 0))
```

The behaviour itself -- window 0, scale 7, ten of ten connections, the
forged source, the bogon and the fragment dropped -- is asserted by the
oracle tests of `crates/atomos-modules/tests/filtering.rs`, each against a
broken ruleset as well.

## Results

**A flood of 100,000 forged SYNs** (`flood`), two runs each:

| Ruleset | Entries tracked after | `SUnreclaim` grown | Sent in |
|---|---|---|---|
| `public.nft`, with the proxy | 0, 0 | +508 kB, +456 kB | 0.92 s, 0.88 s |
| `plain.nft`, without | 100,000, 100,000 | +25,772 kB, +26,120 kB | 0.97 s, 0.89 s |

The first prototype, 60,000 SYNs: 10 entries with the proxy (the client's
own connections), 59,727 without; the client made 10 of 10 connections in
both.

**The cost of an entry** (`entries`), 100,000 forwarded UDP flows:

| Ruleset | Entries tracked | `SUnreclaim` grown | An entry |
|---|---|---|---|
| `nat.nft` | 100,000 ×3 | +37,104, +37,064, +37,156 kB | 379, 379, 380 B |
| `public.nft` | 1,157 ×2 | +224, +244 kB | 198, 215 B |

With atomos's ruleset the flows are cut at 1,157 by the per-client ceiling
of new connections (256 a second, a burst of 1,024): one client cannot fill
the table either. A connection to the machine, without translation, cost
about 266 bytes in the flood above.

**Forwarded throughput** (`forward`, `small`), client to internet through
the router:

| Ruleset | TCP, Mbit/s | UDP of 64 bytes, kpps |
|---|---|---|
| `public.nft` | 30,679, 36,285, 23,584 | 88, 228, 239, 204, 225 (middle 225) |
| `before.nft` | 38,173, 31,878, 26,136 | 153, 231, 258, 116, 284 (middle 231) |

The spread within each ruleset is larger than the difference between them.

## Conclusion

- The SYN proxy keeps a flood of forged SYNs out of the table entirely and
  real clients in: the claim `firewall:synproxy` asks the same on a booted
  machine. The runs above proxied every SYN; the ruleset as built proxies
  only above a threshold per port, as the proxy takes window scaling and
  SACK from a client that sends no timestamp. The threshold is a sixteenth
  of the table over 120 s over the proxied ports -- 68 SYNs a second for one
  port on the least table, 349 on a router of 4 GiB -- which atomos-init
  writes at every start for the table it sizes (**amended 2026-12-23:**
  `atomos-connection-table` does since, with the same arithmetic). The oracle repeated with
  the threshold: 30,000 forged SYNs left 39 entries, what passed below it,
  and a client without timestamps agreed both options under no flood and
  neither under the flood. The proxy announces a segment size of 1,380, as
  it answers before it knows the path. The booted test counts the table
  before and after a flood and holds the rise to the sixteenth.
- An idle connection is kept the kernel's five days, but one this machine
  translates: a timeout object of the ruleset's, set on its first SYN,
  forgets that one after 7,440 seconds (RFC 5382). A global 7,440 would
  end an idle routed connection without keepalive where the proxy keeps
  the tracker from taking it up again (second review of this block).
- A WireGuard port on a network the internet reaches into is kept from the
  tracker both ways: a forged datagram would be an entry each, unreplied.
- An entry costs at most 384 bytes on this kernel, translated and
  forwarded. atomos-init sizes the table to 6 % of the memory at that cost
  (**amended 2026-12-23:** `atomos-connection-table`, a unit's program,
  does since; the numbers are unchanged),
  between 131,072 and 4,194,304 entries, unrounded -- the kernel spreads
  entries over its buckets by `reciprocal_scale`, so no power of two is
  needed, and rounding down would have halved the share on a machine of
  3 GiB: a machine with 1 GiB takes 167,772 entries (61 MiB were every one
  used), one with 4 GiB 671,088, the reference router with 16 GiB 2,684,354
  (983 MiB), and one with 25 GiB or more the most. A machine that carries
  nobody else's connections keeps 131,072. The buckets are not
  unrounded: `nf_ct_alloc_hashtable` rounds the number asked for up to a
  whole page of 8-byte bucket heads, 512 on `x86_64`, so atomos-init writes
  them rounded so (671,232 for 671,088; `atomos-connection-table` since
  2026-12-23) and the claim expects that. The first boot of the unrounded
  size failed `firewall:connection_table` on exactly this.
- What the filters before the tracker cost a packet was not measured: the
  host's load of 11 to 28 spread the throughput runs over 88 to 239 kpps,
  which would hide any difference the filters make. G7 decides it on the
  EPYC 3151 with its Intel cards. The kernel's own reverse-path filter,
  which looked every forwarded packet's route up a second time, is off
  since; the firewall's does the lookup once.
- The bogon filter stands after the tracker, in `input`, and not before it
  as the research proposed: it refuses only new conversations, the
  tracker's verdict, so that replies from a provider's private addresses
  pass, and a flood of forged bogons is a flood of SYNs, which the proxy
  keeps out of the table above the threshold.
