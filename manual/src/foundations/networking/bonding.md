---
type: explanation
---

# Bonding and LACP

A single cable is a single point of failure: a broken cable, a dead port or
a switch restarting cuts the host off. Bonding joins two or more network
cards of a host into one logical interface, so that the host keeps its
connection when one of them fails, and in some modes carries more traffic
than one card could. This page explains how a bond works, the modes it can
run in, the Link Aggregation Control Protocol by which a host and a switch
agree on a bond, how traffic is spread over the members, and the limits
of what a bond can do.

This page builds on [Ethernet, MAC addresses and ARP](ethernet-and-arp.md)
and [VLANs, tags and trunks](vlans.md).

## One interface made of several

A **bond** is a virtual interface with cards beneath it, its *members* or
*ports*. The host's addresses, its VLANs and its routes sit on the bond,
never on a member. To everything that uses it, the bond is one interface with
one MAC address; beneath it, the bonding driver decides which member sends
each frame and watches whether each member works.

Linux has a bonding driver of its own. The IEEE standardised the part
that needs the switch's cooperation in 2000 as IEEE 802.3ad, *link
aggregation*, and moved it in 2008 to its own standard, IEEE 802.1AX. The
mode is therefore still called `802.3ad` in the kernel. Other systems call
the same thing a *team*, a *port channel*, an *EtherChannel* or a *LAG*.

{{#diagram bonding}}

## The modes

A bond runs in one mode, and the right mode depends on what the switch
behind it does. Linux knows these:

| Mode | How it sends | What the switch has to do |
| --- | --- | --- |
| `802.3ad` (LACP) | every member carries traffic, flows spread by a hash | speak LACP on the matching ports |
| `active-backup` | one member carries everything; another takes over when it fails | nothing; any switch, even two separate switches |
| `balance-rr` | each member in turn, frame by frame | bundle the ports statically |
| `balance-xor` | a member chosen by a hash of the addresses | bundle the ports statically |
| `balance-tlb` | outgoing traffic shared by load, incoming on one member | nothing |
| `balance-alb` | both directions shared by load, by rewriting ARP answers | nothing |
| `broadcast` | every frame on every member | special cases only |

A switch that bundles ports *statically* treats them as one link without
asking: if one side bundles and the other does not, frames loop or vanish.
LACP replaces that guesswork with a protocol.

## LACP

With the **Link Aggregation Control Protocol**, both ends of each cable
send small frames, *LACPDUs*, to a reserved multicast address that no
switch forwards. Each LACPDU says who the sender is -- its *system
identifier*, a MAC address and a priority -- which bundle the port belongs
to, its *key*, and the state of the port. A port joins the bond only when
both ends agree that it belongs to the same bundle between the same two
systems. So a cable plugged into the wrong port, or a switch set up
differently, is never used, instead of silently losing traffic.

LACPDUs are sent at one of two rates: every 30 seconds (*slow*) or every
second (*fast*). A port whose partner stays silent for three intervals
leaves the bundle: after 90 seconds at the slow rate, after 3 seconds at
the fast one. Either end can be *active*, sending without being asked, or
*passive*, answering only; two passive ends never form a bundle.

## Watching the members

A bond has to notice a broken member to stop using it. It has two ways:

- **The link state**, *MII monitoring*: the driver asks each card whether
  it sees a carrier on its cable, every `miimon` milliseconds. A pulled
  cable or a dead switch port is noticed at the next check.
- **ARP monitoring**: the driver sends ARP requests to an address beyond
  the switch and counts the answers. It catches faults further away, such
  as a switch whose uplink failed while its ports stay up, at the cost of
  traffic and a target that has to answer.

LACP adds a third: a member whose partner stops sending LACPDUs leaves the
bundle even when its link is up, which catches a switch port that is up
and passes nothing.

## How traffic is spread

A bond in an aggregating mode does not split one stream across its
members. It puts each **flow**, a conversation between two ends, on one
member, chosen by a **hash** of the frame's headers, so that the frames of
one conversation arrive in order. Which headers go into the hash is the
*transmit hash policy*:

- **Layer 2**, the default: the source and destination MAC addresses. All
  traffic between two hosts takes one member, and all traffic to the
  router takes one member.
- **Layer 2 and 3**: the MAC and IP addresses.
- **Layer 3 and 4**: the IP addresses and the ports, so that different
  connections between the same two hosts can take different members.

The switch chooses by its own hash for the frames it sends to the host.
The two directions of one conversation may therefore travel on different
members.

## Caveats

- **One flow, one cable.** A bond of two 1 Gbit/s cards carries 2 Gbit/s
  in total, but a single file copy between two hosts still runs at 1
  Gbit/s, because its flow takes one member. More members help many
  conversations, never a single one.
- **The hash can be unlucky.** With few peers, most traffic can land on one
  member. Layer 2 hashing on a router, whose traffic mostly goes to one
  gateway, may use only one member at all.
- **Both ends must agree.** LACP on one side and a static bundle or nothing
  on the other leaves a bond that never comes up, or one that loses frames.
  The mode is a fact about the switch, never a guess.
- **Two switches need a special arrangement.** LACP bundles ports of one
  system. Spreading a bond over two switches, so that it survives the loss
  of one, needs switches that act as one system towards the host
  (*multi-chassis link aggregation*, a vendor's feature), or the
  `active-backup` mode, which needs nothing.
- **Failover takes time.** With slow LACP, a port that stays up but passes
  nothing is used for up to 90 seconds; with MII monitoring alone, a fault
  beyond the switch is never noticed.
- **A bond is not a backup line.** It protects against a broken cable,
  card or port. It does nothing for a failed switch with all members on
  it, or for a failed internet line; several uplinks are a separate
  matter, which [Routing and gateways](routing.md) explains.

## Where atomos uses it

- A machine's settings name a bond, the sockets it bundles and its mode,
  and a network names the bond as its socket; the bond then carries one
  untagged network and any number of tagged ones, as
  [Bond interfaces](../../guides/networking/bond-interfaces.md) describes.
- atomos requires the mode to be written, since only whoever set up the
  switch knows it, and a wrong guess leaves a bond that never comes up. It
  names the modes by what they do: `lacp`, `active-backup`, `balance-rr`,
  `balance-xor`, `balance-tlb` and `balance-alb`.
- Every bond atomos makes checks its members' links every 100 ms, and an
  LACP bond asks its partner for a message every second, so that a member
  whose partner has gone quiet leaves the bond after three seconds; the
  hash is the kernel's default, layer 2, which every switch that speaks
  LACP accepts.
- atomos's earliest filter is attached to each card of a bond rather than
  to the bond, so that it judges every frame on the card it arrives on, as
  [XDP before the network stack](../../concepts/xdp-before-the-stack.md)
  explains.

## Specifications

- [IEEE 802.1AX](https://1.ieee802.org/), *Link Aggregation*, the
  standard LACP is defined in, by the IEEE 802.1 working group
- [Linux Ethernet Bonding Driver](https://www.kernel.org/doc/html/latest/networking/bonding.html),
  the kernel's documentation of the modes, the monitoring and the hash
  policies

## Related

- [VLANs, tags and trunks](vlans.md), which a bond carries as one trunk
- [Bridges and the spanning tree](bridges-and-stp.md), the other way to join
  interfaces, and the loops a wrong bond can make
- [Availability and failure domains](../availability/availability-and-failure-domains.md),
  what redundancy protects against
- [Routing and gateways](routing.md), redundancy of uplinks rather than of
  cables
