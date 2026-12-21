---
type: explanation
---

# How Linux receives a packet

A frame that arrives on a network card passes through a dozen stages of the
Linux kernel before a program reads its data, and at each stage something
can inspect it, change it, count it or drop it. Where a check sits decides
what it costs, what it can see and what it can still prevent. This page
follows one frame from the wire to a program's socket, names each stage in
order, and explains why the order matters for performance and for
security.

This page builds on [Hosts, interfaces and layers](hosts-interfaces-and-layers.md),
[Ethernet, MAC addresses and ARP](ethernet-and-arp.md) and
[Packet filtering and nftables](packet-filtering.md).

## The path in one picture

{{#diagram how-linux-receives-a-packet}}

The stages, in the order Linux 6.12 runs them:

1. The **network card** receives the frame.
2. The **driver** takes it from the card, and **native XDP** may decide on
   it.
3. The kernel builds a **socket buffer** around the frame; **generic XDP**
   runs here where the driver has no native XDP.
4. **Packet taps**: every packet socket listening on all protocols gets a
   copy.
5. **tc ingress**, the traffic-control hook, and nftables' **ingress**
   hook.
6. **VLAN, bond and bridge** handling: the tag is taken off, a bond's
   member hands the frame to the bond, a bridge forwards it.
7. The **IP layer**: netfilter's prerouting hook, the connection tracker,
   and the **routing decision**.
8. For this machine, netfilter's **input** hook, then the **socket** of
   the program that listens, and its receive queue.
9. For another network, netfilter's **forward** and **postrouting** hooks,
   then the outgoing device's queue.

The sections below explain each stage.

## The card and the driver

The card checks the frame's checksum and its destination hardware address,
and drops what is not for it unless it is in *promiscuous* mode. It writes
the frame by *direct memory access* into a *ring*, a circle of buffers the
driver prepared in memory, and raises an interrupt. A card with several
*queues* spreads frames over several rings, each served by its own
processor core, by a hash of the addresses and ports (*receive-side
scaling*), so that one connection stays on one core and many connections
use many cores.

Interrupts per frame would swamp a processor at line rate, so Linux uses
*NAPI*: the first interrupt switches the queue to polling, and the driver
takes up to a budget of frames at a time, 64 per poll and 300 per round by
default, before it lets other work run. A ring that fills faster than it is
emptied drops frames in the card, where only the driver's statistics,
`ethtool -S`, count them.

## XDP, before anything is built

The *eXpress Data Path* is a hook in the driver, before the kernel has
allocated anything for the frame. A small program attached there, checked
by the kernel's verifier before it may run, reads the raw frame and returns
a verdict: pass it on, drop it, send it back out of the same card, or
redirect it. A drop here costs a few dozen nanoseconds, which is why XDP
can discard millions of frames a second on one core. A driver without its
own XDP support still runs the program as *generic XDP* in stage 3, after
the socket buffer exists: slower, but still before everything that
follows.

## The socket buffer and the taps

From stage 3 on, the frame lives in a *socket buffer*, Linux's structure
that carries a packet and what the kernel learns about it through the
stack. The kernel may also merge several consecutive TCP segments of one
connection into one large buffer (*generic receive offload*), so that the
stack handles them once.

Then come the *packet taps*. A program can open a *packet socket*
(`AF_PACKET`) bound to all protocols and receive a copy of every frame the
device gets, before any filter has judged it. `tcpdump` captures this way,
and so does a DHCP server, which has to read requests from clients that
have no address yet.

## The tc and nftables ingress hooks

The *traffic control* subsystem, `tc`, has an ingress hook where filters,
including eBPF programs, can classify, police and drop. nftables' `netdev`
family offers its own ingress hook at almost the same place. Both run after
the taps: a frame they drop has already been copied to every packet socket.

## VLANs, bonds and bridges

A frame with an IEEE 802.1Q tag is handed to the VLAN device of its tag,
and goes through the following stages again as that device's frame. A
frame on a bond's member is passed to the bond. A frame on a bridge's port
is handed to the bridge, which either delivers it up the stack or forwards
it to another port without IP ever seeing it.

## The IP layer and netfilter

For an IPv4 packet, the IP layer checks the header, then runs netfilter's
*prerouting* hook: first the rules at the `raw` priority, then the
connection tracker, then destination NAT and the filters at later
priorities. The *routing decision* follows and settles whether the packet
is for this machine or goes on. A packet for this machine passes the
*input* hook and reaches the socket of the program listening on its port.
A packet that goes on passes *forward*, then *postrouting*, where source NAT
happens, and is queued on the outgoing device.

## Into the program

The socket's *receive buffer* holds the data until the program reads it.
A full buffer makes TCP announce a smaller window, so the sender slows
down, and makes UDP drop the datagram, which the counters in `nstat` show
as a receive buffer error. A program reading too slowly is therefore a
common cause of lost UDP packets that no firewall dropped.

## Why the order matters

Every stage costs more than the one before it: a frame dropped by XDP cost
the machine almost nothing, a packet dropped in the input hook has cost a
socket buffer, a lookup in the connection table and the routing decision.
Under a flood the difference decides whether the machine keeps up. The
order also decides what each stage can protect: a check placed after the
taps cannot keep a frame from a program that reads raw frames, and a check
placed after the connection tracker cannot keep a forged packet out of the
connection table.

## Caveats

- **A capture shows what arrived, not what was accepted.** `tcpdump` reads
  at the taps, before every filter, so a packet in a capture may have been
  dropped a moment later. For outgoing packets it shows what the machine
  sent after the filters.
- **Offloads change what is seen.** With receive offload, a capture shows
  merged segments larger than the link's MTU, and checksums the card has
  not yet filled in look wrong.
- **Drops happen in many places, counted in many places**: the card's
  statistics, the per-core counters in `/proc/net/softnet_stat`, the
  firewall's own counters, the protocol counters of `nstat`. A loss counted
  in none of them is a loss before the card, on the line.
- **Generic XDP is only a little cheaper than the filters.** Its value is
  that it runs before the taps, not its speed.
- **XDP and tc programs are kernel code.** The verifier keeps them from
  crashing the kernel, but a program that decides wrongly decides wrongly
  for every frame, and loading one needs a privilege that has to be guarded.

## Where atomos uses it

- Every atomos machine on a network runs an XDP program on each interface,
  which drops what the firewall would drop anyway and holds DHCP to budgets
  per client, per port and in total, before the taps a DHCP server reads
  from, as [XDP before the network stack](../../concepts/xdp-before-the-stack.md)
  explains.
- The firewall drops forged and impossible packets at the `raw` priority,
  before the connection tracker, and keeps a flood of handshakes out of the
  table, as [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains.
- What reaches the input hook meets a ceiling per client, as
  [Rate limits and floods](../../concepts/rate-limits-and-floods.md)
  explains.

## Specifications

- [Linux networking documentation](https://docs.kernel.org/networking/index.html),
  the kernel's own description of its network stack
- [Scaling in the Linux networking stack](https://docs.kernel.org/networking/scaling.html),
  receive-side scaling, packet steering and the queues
- [NAPI](https://docs.kernel.org/networking/napi.html), how drivers poll
- [eXpress Data Path, the kernel's BPF documentation](https://docs.kernel.org/bpf/index.html)
  and [T. Hoiland-Jorgensen and others, *The eXpress Data Path*, CoNEXT
  2018](https://dl.acm.org/doi/10.1145/3281411.3281443)
- [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html), packet
  sockets and what they receive
- [The nftables wiki on netfilter's hooks](https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks)

## Related

- [Packet filtering and nftables](packet-filtering.md), the hooks of stage
  7 to 9 in detail
- [NAT and connection tracking](nat-and-connection-tracking.md), the table
  of stage 7
- [VLANs, tags and trunks](vlans.md), [Bonding and LACP](bonding.md) and
  [Bridges and the spanning tree](bridges-and-stp.md), the devices of stage
  6
- [Routing and gateways](routing.md), the decision of stage 7
