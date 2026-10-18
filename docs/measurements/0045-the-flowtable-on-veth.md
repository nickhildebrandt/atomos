# 0045 — The flowtable fast path, forwarding between namespaces

**Date:** 2026-10-18
**Question:** What does nftables' flowtable save a router whose forward chain
has atomos's shape (Q-195)? Measured on the build machine, in namespaces of
their own, since there is no hardware with spare ports to measure on.
**Answer:** **about 8 % more for one TCP stream, about 10 % for eight, and 44 %
more 64-byte UDP packets a second** — what skipping routing, connection
tracking and the forward chain is worth per packet when the processor is the
bottleneck. On veth pairs the processor always is; on real cards at the
speeds atomos's routers forward, it rarely is (Q-233).

---

## Input

Three network namespaces — a client, a router and a server — joined by two
veth pairs, IPv4, the router forwarding. Its forward chain: `policy drop`,
established and related accepted first, 64 rules a new connection walks past,
then an accept from the client's side to the server's. With the flowtable,
`ip protocol { tcp, udp } flow add @ft` first in the chain, the flowtable on
both of the router's veth ends.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB, Debian 13's kernel
6.12.107, `iperf3` 3.18; the owner's desktop running beside it (load about
1.8).

## Method

Rootless, so that nothing touches the machine's own network: `unshare --user
--map-root-user --mount --net --pid --fork --kill-child --mount-proc`, a tmpfs
over `/run` for `ip netns`, and the script below. Each run is eight seconds of
`iperf3`; three rounds of the six runs.

```sh
for n in client router server; do ip netns add $n; done
ip link add c0 netns client type veth peer name r0 netns router
ip link add s0 netns server type veth peer name r1 netns router
# addresses 10.1.0.0/24 and 10.2.0.0/24, the router .1 on both, forwarding on
iperf3 -c 10.2.0.2 -t 8 -J            # one TCP stream
iperf3 -c 10.2.0.2 -t 8 -J -P 8       # eight
iperf3 -c 10.2.0.2 -t 8 -J -u -l 64 -b 0   # 64-byte UDP, as fast as it goes
```

## Raw numbers

| Run | Without | With the flowtable |
| --- | --- | --- |
| TCP, one stream (Gbit/s) | 39.69, 40.48, 39.72 | 43.13, 42.84, 43.58 |
| TCP, eight streams (Gbit/s) | 311.34, 353.65, 356.50 | 376.65, 381.57, 393.45 |
| UDP, 64 bytes (thousand packets a second received) | 283, 281, 280 | 405, 405, 407 |

The sending side is at 100 % of a processor in every TCP run: on veth the
forwarding happens in the sender's soft interrupt, so its processor time is
the router's work too.

## What it means

The fast path takes about 30 % off the cost of forwarding a packet once its
connection is established, which shows most with small packets. It says
nothing about real cards: there the wire is usually the limit first — at
3.2 Gbit/s, [measurement 0043](0043-firewall.md) found a tenth of the router's
processors busy. The decision is Q-233's.
