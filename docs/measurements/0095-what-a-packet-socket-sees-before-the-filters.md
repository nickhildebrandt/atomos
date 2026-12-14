# 0095 — What a packet socket sees before tc and nftables

**Date:** 2026-12-14
**Question:** Kea 2.6 answers a client without an address over a raw packet
socket ([Q-408](../QUESTIONS.md)). Can a drop or a policer at the device's
ingress -- `tc` or nftables' `netdev` family -- keep a frame from that
socket, so that a per-client DHCP limit could live there? And can Kea's
replies be stopped on the way out?
**Answer:** **No on the way in, yes on the way out.** Kea binds its socket
to every protocol (`ETH_P_ALL`), which the kernel hands each frame as a
packet tap, before `tc` and nftables are asked: a drop at the ingress, by
either, leaves all 20 of 20 frames to such a socket, and none to one bound
to `ETH_P_IP`. Only XDP runs before the taps. Kea's replies leave through
the device's queue, where `tc` and nftables' `egress` hook each stopped 20
of 20.

---

## Input

**The source.** Kea 2.6.3's `src/lib/dhcp/pkt_filter_lpf.cc` (tag
`Kea-2.6.3`): `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))`, a classic BPF
filter for UDP to the server's port, and `bind` with the interface's index
and `sll_protocol` left 0; replies by `sendto` with `ETH_P_IP`, and no
`PACKET_QDISC_BYPASS`. Linux v6.12's `net/packet/af_packet.c`:
`packet_do_bind` keeps the socket's protocol where the bind gives 0, so the
hook's type is `ETH_P_ALL`; `net/core/dev.c`'s `ptype_head` puts an
`ETH_P_ALL` hook bound to a device on that device's `ptype_all` list, and
any other protocol on `ptype_specific` or `ptype_base`.
`__netif_receive_skb_core` runs, in this order: generic XDP, the
`ptype_all` taps (global, then the device's), `sch_handle_ingress` (which
first delivers the last pending tap), `nf_ingress`, VLAN and `rx_handler`,
then `ptype_base` and `ptype_specific`. The function is the same in
v6.12.60. `packet_xmit` sends through `dev_queue_xmit` unless the bypass is
set, which runs nftables' `egress` hook and `tc`'s `egress`.

**The probe.** `probe.py` below, as root of a user and network namespace of
its own: a veth pair, a socket bound as Kea binds one and one bound to
`ETH_P_IP` on the receiving end, 20 UDP broadcasts to port 67 per case; then
20 frames sent the way Kea replies, through a packet socket on the sending
end.

## Hardware

An AMD Ryzen 7 PRO 8700G with 60 GB of memory; Debian 13's kernel
6.12.121+deb13-amd64, iproute2 6.15.0, nftables 1.1.3, Python 3.13.5.

## Method

```
PATH=/usr/sbin:/sbin:$PATH timeout 60 unshare -rn python3 -I probe.py
```

Three runs. `probe.py`:

```python
"""Does a drop at a device's ingress (tc, nftables netdev) keep a frame from
an AF_PACKET socket bound as Kea 2.6's LPF filter binds one (ETH_P_ALL,
to an interface), and from one bound to ETH_P_IP? Run as root of a user and
network namespace of its own."""
import socket, struct, subprocess, time

def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)

def frames(sock):
    sock.setblocking(False)
    n = 0
    while True:
        try:
            data = sock.recv(2048)
        except BlockingIOError:
            return n
        # UDP to port 67 only (IPv4, protocol 17).
        if len(data) > 37 and data[12:14] == b"\x08\x00" and data[23] == 17 \
                and struct.unpack("!H", data[36:38])[0] == 67:
            n += 1

def run(case, setup, teardown):
    ETH_P_ALL, ETH_P_IP = 0x0003, 0x0800
    every = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    every.bind(("vb", 0))  # protocol 0: kept from socket(), as Kea's bind does
    ip = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    ip.bind(("vb", ETH_P_IP))
    if setup:
        sh(setup)
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    out.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    out.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"va")
    for _ in range(20):
        out.sendto(b"x" * 300, ("255.255.255.255", 67))
    time.sleep(0.3)
    print(f"{case}: sent 20, ETH_P_ALL socket {frames(every)}, ETH_P_IP socket {frames(ip)}")
    if teardown:
        sh(teardown)
    every.close(); ip.close(); out.close()

def egress(case, setup, teardown):
    # A reply as Kea 2.6 sends one: a whole frame through a packet socket,
    # sendto() with ETH_P_IP, no PACKET_QDISC_BYPASS.
    seen = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    seen.bind(("vb", 0))
    if setup:
        sh(setup)
    reply = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    ip = bytes.fromhex("4500011c00000000401100000a090001ffffffff")
    udp = bytes.fromhex("004300440108") + b"\0\0" + b"y" * 256
    frame = b"\xff" * 6 + b"\x02\0\0\0\0\x01" + b"\x08\x00" + ip + udp
    refused = 0
    for _ in range(20):
        try:
            reply.sendto(frame, ("va", 0x0800))
        except OSError:  # ENOBUFS: the drop, said to the sender
            refused += 1
    time.sleep(0.3)
    n = 0
    seen.setblocking(False)
    while True:
        try:
            data = seen.recv(2048)
        except BlockingIOError:
            break
        n += data[34:36] == b"\x00\x43"
    print(f"{case}: sent 20 through a packet socket, refused {refused}, arrived {n}")
    if teardown:
        sh(teardown)
    seen.close(); reply.close()

sh("ip link set lo up && ip link add name va type veth peer name vb && ip addr add 10.9.0.1/24 dev va "
   "&& ip link set va up && ip link set vb up")
time.sleep(0.5)
run("no filter", None, None)
run("tc ingress drop", "tc qdisc add dev vb clsact && tc filter add dev vb ingress matchall action drop",
    "tc qdisc del dev vb clsact")
run("tc ingress police 1/s", "tc qdisc add dev vb clsact && tc filter add dev vb ingress matchall "
    "action police rate 8bit burst 1 conform-exceed drop",
    "tc qdisc del dev vb clsact")
run("nft netdev ingress drop", "nft 'add table netdev t; add chain netdev t c { type filter hook ingress "
    "device vb priority 0; policy drop; }'", "nft delete table netdev t")
egress("reply, no filter", None, None)
egress("reply, nft netdev egress drop", "nft 'add table netdev t; add chain netdev t c { type filter hook egress "
       "device va priority 0; policy drop; }'", "nft delete table netdev t")
egress("reply, tc egress drop", "tc qdisc add dev va clsact && tc filter add dev va egress matchall action drop",
       "tc qdisc del dev va clsact")
```

## Raw numbers

The same lines in each of the three runs:

```
no filter: sent 20, ETH_P_ALL socket 20, ETH_P_IP socket 20
tc ingress drop: sent 20, ETH_P_ALL socket 20, ETH_P_IP socket 0
tc ingress police 1/s: sent 20, ETH_P_ALL socket 20, ETH_P_IP socket 0
nft netdev ingress drop: sent 20, ETH_P_ALL socket 20, ETH_P_IP socket 0
reply, no filter: sent 20 through a packet socket, refused 0, arrived 20
reply, nft netdev egress drop: sent 20 through a packet socket, refused 20, arrived 0
reply, tc egress drop: sent 20 through a packet socket, refused 20, arrived 0
```

## What the numbers say

**The ingress is too late for Kea.** The drops work -- the `ETH_P_IP`
socket, delivered after them, got nothing -- and the socket bound as Kea's
got every frame all the same, as the source's order says. A policer on the
ingress, per source address or otherwise, limits nothing Kea reads.

**Only XDP is earlier.** Native XDP runs in the driver before a socket
buffer exists; generic XDP is the first thing `__netif_receive_skb_core`
does, before the taps. Neither was measured here: loading a BPF program
needs capabilities a user namespace does not give, so the order is the
source's alone.

**The way out is reachable, and limits the wrong thing.** Kea's replies pass
`tc` and nftables' `egress` hook: a limit there stops answers, not the work
or the leases behind them, and a broadcast reply names its client only in
the DHCP payload (`chaddr`).

## Conclusion

- [Q-408](../QUESTIONS.md)'s option of a `tc` policer at the ingress is
  withdrawn: it would not see what it limits. A per-client limit Kea cannot
  pass is an XDP program's, which [Q-341](../QUESTIONS.md#settled) admits ("XDP only
  to drop early, stricter than the firewall") and M5.28 plans.
- The [`kea`](../modules/kea.md#declared-ports) page says the order as
  measured.
