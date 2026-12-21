---
type: explanation
---

# Bridges and the spanning tree

A machine with several network sockets can act as a switch: it can join
those sockets into one local network, so that devices plugged into
different sockets reach each other as if they shared one switch. Linux
calls such a software switch a **bridge**. As soon as switches and bridges
are joined by more than one path, frames can circle among them for ever;
the spanning tree protocol prevents that. This page explains how a bridge
forwards, why a loop brings a network down within seconds, how the
spanning tree finds and blocks redundant paths, and how a switch protects
itself against the devices plugged into it.

This page builds on [Ethernet, MAC addresses and ARP](ethernet-and-arp.md)
and [VLANs, tags and trunks](vlans.md).

## A bridge is a switch

The words *bridge* and *switch* name the same thing. The IEEE's standards
say *bridge*, from the time when a bridge joined two cable segments;
*switch* is the product name for a bridge with many ports and hardware
that forwards at line speed. A Linux bridge does in software what a
switch does in its chips:

- It learns, for every frame that arrives, which port the source address
  is behind, in its **forwarding database**.
- It forwards each frame to the port behind which its destination is, and
  floods frames for unknown destinations, broadcasts and unhandled
  multicast to every other port.
- It ages entries out after 300 seconds by default.

A bridge can be **VLAN-aware**: each port then has a list of the VLANs it
carries, which of them it sends tagged, and which VLAN untagged frames
belong to. One bridge then serves several VLANs at once, as a VLAN-aware
switch does, and forwards a frame only to ports of its VLAN.

A machine that bridges can also take part in the network itself: the
bridge has an interface of its own, with an address, through which the
machine's own services and its router are reached. Frames that cross the
bridge from port to port can be filtered by a firewall of the bridge
family, before any router sees them.

## Why loops are fatal

Ethernet has no field that counts hops. An IP packet carries a *time to
live* that each router lowers until the packet dies; an Ethernet frame can
be forwarded for ever.

Suppose two switches are joined by two cables, for redundancy. A host
sends a broadcast. Each switch floods it out of every port but the one it
came in on, so each sends it to the other over the second cable, and each
floods it again. The copies multiply with every turn, at the speed of the
links. This is a **broadcast storm**: within seconds the links are full,
every host spends its processor on the flood, and the network stops. The
switches' forwarding tables break too, as they see the same source address
arrive on different ports in turn and move it back and forth, which is
called *MAC flapping*.

A loop does not need two cables between switches. One cable plugged into
two sockets of the same switch, or a desk switch connected twice, is
enough.

## The spanning tree

{{#diagram bridges-and-stp}}

The **spanning tree protocol**, STP, devised by Radia Perlman in 1985 and
standardised as IEEE 802.1D, keeps redundant cables plugged in and uses
only as many of them as form a tree: one path between any two switches,
no loop. The others wait, blocked, and take over when a path of the tree
fails.

The switches build the tree among themselves, by exchanging small frames
called **bridge protocol data units**, BPDUs:

1. **They elect a root.** Each switch has a *bridge identifier*: a priority
   it is configured with, followed by its MAC address. The switch with the
   lowest identifier becomes the **root bridge**, the trunk of the tree.
2. **Each other switch finds its way to the root.** Every link has a
   *path cost*, lower for faster links: 4 for 1 Gbit/s and 2 for 10 Gbit/s
   in the original tables, 20,000 and 2000 in the current ones. The port
   by which a switch reaches the root most cheaply is its **root port**.
3. **Each link gets one designated port.** On each link, the port of the
   switch nearest the root forwards towards the link's other devices; it is
   the link's **designated port**.
4. **Every other port is blocked.** It forwards no frames and only keeps
   listening to BPDUs, ready to take over.

Edge ports, those with hosts behind them rather than switches, stay
forwarding. When a link fails, the BPDUs stop arriving over it, the
switches compute the tree again and unblock a waiting port.

### Rapid spanning tree

The original STP is slow. A port passes through *listening* and *learning*
before it forwards, 15 seconds each with the default timers, and noticing
a lost path can take another 20: between 30 and 50 seconds without
connection. A new device plugged in waits 30 seconds before its first
frame passes, longer than many DHCP clients wait for an address.

The **rapid spanning tree protocol**, RSTP, first IEEE 802.1w in 2001 and
part of 802.1D since 2004, fixes this. Neighbouring switches agree with
each other directly by a handshake, instead of waiting for timers. A port
known to have a host behind it, an **edge port**, forwards at once, and a
port that starts receiving BPDUs stops being an edge port. Failover takes a
few seconds or less. The **multiple spanning tree protocol**, MSTP, part
of IEEE 802.1Q, builds a separate tree per group of VLANs, so that a link
blocked for one VLAN can carry another.

## Protecting the tree

A switch has to trust the BPDUs its neighbours send, which makes the tree
an attack surface. Switches therefore guard their ports:

- **BPDU guard** turns a port off when a BPDU arrives on it. It is set on
  ports where only hosts belong; a switch or a loop plugged in there is cut
  off instead of joining the tree.
- **Root guard** refuses a better root offered through a port. It is set on
  ports facing downstream, so that no device plugged in there can make
  itself the root and draw the network's traffic through itself.
- **Topology-change guard** ignores the topology changes announced through
  a port, so that a device below cannot make the switches flush their
  tables over and over.

## Other things a switch does

A bridge that serves hosts does more than forward and avoid loops:

- **IGMP snooping** reads the hosts' multicast memberships and sends
  multicast only to the ports that asked for it, instead of flooding it.
- **DHCP snooping** lets DHCP answers in only through the port the real
  server is behind, records which address each port's device was given,
  and checks ARP against those bindings.
- **Port isolation** keeps the ports of one VLAN from reaching each other,
  so that hosts meet only through the router.
- **A limit of MAC addresses per port** stops one port from filling the
  forwarding database.
- **Storm control** limits broadcast and multicast per port.

## Caveats

- **The kernel's own spanning tree is the slow one.** Linux's bridge speaks
  only the original STP, with its 30-second wait; RSTP and MSTP need a
  program in user space, such as mstpd.
- **A bridge with STP turned off forwards other switches' BPDUs.** A loop
  through it then goes unseen by everybody's spanning tree.
- **A switch that speaks no STP breaks the tree.** A small desk switch that
  forwards BPDUs without taking part can hide a loop behind it.
- **The tree is chosen, not found.** Without set priorities, the switch with
  the lowest MAC address becomes the root, often the oldest and slowest
  device of the network, and all traffic between branches runs through it.
- **Blocked links carry nothing.** The redundant cables of a spanning tree
  add availability, not capacity; bonding adds capacity on parallel links.
- **A software bridge costs processor time.** Every frame that crosses a
  Linux bridge passes the processor, which a hardware switch does not
  need.

## Where atomos uses it

- atomos is to make a network that is on two or more sockets of a machine
  a VLAN-aware bridge, one per machine, its ports' VLANs derived from the
  project's `vlan` and `tagged` facts, with nobody writing *bridge*. This
  is decided and not built yet; the guide [Define networks and VLANs](../../guides/networking/define-networks-and-vlans.md)
  is to describe it.
- Every bridge atomos makes is to run RSTP by mstpd, built from pinned
  source in the build sandbox as long as Debian 13 does not carry it, the
  providing machine the root, edge ports found automatically, root guard
  and topology-change guard on every downstream port and BPDU guard on the
  ports of isolated networks; decided and not built yet.
- Wherever atomos bridges ports, it is to snoop DHCP and check ARP against
  the bindings, snoop IGMP for IPv4 alone, limit the MAC addresses per port
  and keep a floor of storm control in the firewall's bridge family; and the
  bridge has no IPv6 address, not even a link-local one. All of it is
  decided and not built yet.
- The clients of a network are kept apart by default, and on a bridge that
  isolation is the kernel's port isolation, so that they meet only through
  the router, whose firewall sees them, as [Closed by default](../../concepts/closed-by-default.md)
  is to explain.

## Specifications

- [IEEE 802.1D](https://1.ieee802.org/), *MAC Bridges*, the spanning tree
  and, since its 2004 edition, the rapid spanning tree, by the IEEE 802.1
  working group
- [IEEE 802.1Q](https://standards.ieee.org/ieee/802.1Q/10323/), *Bridges
  and Bridged Networks*, which now holds the bridge's forwarding, VLANs,
  RSTP and MSTP
- [RFC 4541](https://www.rfc-editor.org/rfc/rfc4541), *Considerations for
  Internet Group Management Protocol (IGMP) and Multicast Listener
  Discovery (MLD) Snooping Switches*
- [Ethernet Bridging](https://www.kernel.org/doc/html/latest/networking/bridge.html),
  the Linux kernel's documentation of its bridge
- [Perlman 1985](https://doi.org/10.1145/319056.319004), *An Algorithm
  for Distributed Computation of a Spanning Tree in an Extended LAN*, ACM
  SIGCOMM Computer Communication Review 15 (4)

## Related

- [Ethernet, MAC addresses and ARP](ethernet-and-arp.md), how a switch
  learns and floods
- [VLANs, tags and trunks](vlans.md), what a VLAN-aware bridge carries
- [Bonding and LACP](bonding.md), parallel cables used together rather than
  blocked
- [DHCP](../services/dhcp.md), what DHCP snooping protects
