---
type: explanation
---

# VLANs, tags and trunks

A site usually wants several networks -- one for the office, one for
guests, one for cameras -- that must not reach each other except through
a router and its firewall. Building each of them with switches and cables
of its own is expensive and rigid. A virtual LAN, a VLAN, lets one switch
and one cable carry several separate networks at once, each marked by a
number in its frames. This page explains the VLAN tag, the difference
between tagged and untagged ports, trunks, a tag within a tag, and what a
VLAN does and does not separate.

This page builds on [Ethernet, MAC addresses and ARP](ethernet-and-arp.md)
and [Subnets, prefixes and CIDR](subnets-and-cidr.md).

## One switch, several networks

Without VLANs, a switch is one broadcast domain: every port can reach every
other, and a broadcast reaches them all. A VLAN-aware switch divides its
ports into groups, one per VLAN, and forwards a frame only to ports of the
VLAN the frame belongs to. A broadcast in VLAN 10 never reaches a port of
VLAN 20, and a host in VLAN 10 cannot send a frame to a host in VLAN 20 at
all. To get from one VLAN to the other, traffic has to go through a
router, which can apply a firewall on the way.

So each VLAN behaves as a switch of its own, and usually carries one IP
subnet, such as `192.168.10.0/24` in VLAN 10 and `192.168.20.0/24` in
VLAN 20. The
two are separate at the link layer and at the internet layer alike.

## The tag

A frame that crosses a cable shared by several VLANs has to say which
one it belongs to. IEEE 802.1Q, first published in 1998, adds a **tag** of
four bytes to the frame, between the source address and the EtherType:

| Field | Size in bits | What it holds |
| --- | --- | --- |
| Tag protocol identifier | 16 | `0x8100`, which says that a tag follows, where the EtherType would otherwise stand |
| Priority | 3 | the frame's class of service, 0 to 7 (IEEE 802.1p) |
| Drop eligible | 1 | whether the frame may be dropped first under congestion |
| VLAN identifier | 12 | the VLAN, 1 to 4094 |

Twelve bits give 4096 values. Two are reserved: 0 means that the frame
has a priority but no VLAN, and 4095 is kept for implementations. So a
network can have up to 4094 VLANs. The tag makes the largest frame four
bytes longer, 1522 bytes instead of 1518; the payload keeps its 1500
bytes.

## Tagged and untagged

{{#diagram vlans}}

A port of a VLAN-aware switch takes part in VLANs in one of two ways.

- **Untagged**, or *access*. The port belongs to one VLAN, and the device
  behind it knows nothing of VLANs. The switch takes every frame that
  arrives untagged on the port into the port's VLAN -- the *port VLAN
  identifier*, PVID -- and removes the tag from every frame of that VLAN
  before it sends it out of the port. A printer or a laptop is plugged
  into such a port.
- **Tagged**, or *trunk*. The port carries several VLANs at once, each
  frame with its tag. The device behind it has to understand tags: another
  switch, a router or a server that serves several networks.

A cable between two switches, or between a switch and a router, is
usually a **trunk** that carries every VLAN both sides know. A trunk port
can still carry one VLAN untagged beside the tagged ones, its *native
VLAN*, and both ends have to agree on which.

A router on a trunk has one interface per VLAN, each with an address in
that VLAN's subnet. In Linux such an interface is made on top of the card:
an interface for VLAN 20 on `enp3s0` receives the frames tagged 20, without
their tag, and every frame sent through it gets the tag 20. The router
routes between the VLAN interfaces like between separate cards. A router
built so, with a single cable to a switch that fans the VLANs out, is
called a *router on a stick*.

## A tag within a tag

IEEE 802.1ad, now part of 802.1Q, lets a provider carry a customer's
tagged frames through its own network by adding a second, outer tag, with
the protocol identifier `0x88A8`. The customer's VLAN numbers then stay the
customer's, and the provider's 4094 VLANs each carry up to 4094 of the
customer's. The scheme is known as *Q-in-Q* or *provider bridging*.

Some providers also tag the customer's internet line: the router has to
send its frames on the line with a VLAN tag the provider names, such as
VLAN 7, or the provider's equipment ignores them.

## Why VLANs

- **Separation without cabling.** Guests, staff, servers and devices of
  doubtful security, such as cameras, get networks of their own on the same
  switches.
- **Smaller broadcast domains.** Each VLAN's broadcasts stay inside it.
- **A firewall between them.** Since traffic between VLANs passes a router,
  the router's firewall decides which VLAN may reach which service in
  another.
- **Flexibility.** A port is moved to another network by a setting, not by
  a cable.

## Caveats

- **A VLAN is separation, not protection.** It keeps honest devices apart.
  It authenticates nobody, encrypts nothing, and is only as good as the
  switches that enforce it.
- **VLAN hopping by double tagging.** A host on a port whose untagged VLAN
  is also the trunk's native VLAN can send a frame with two tags. The first
  switch removes the outer tag, as it belongs to the native VLAN, and
  passes the frame on the trunk with the inner tag, into a VLAN the host
  should never reach. The answers do not come back, but one-way attacks
  work. The cure is to carry no hosts' VLAN untagged on a trunk.
- **A router's uplink untagged on its trunk.** A router on one cable may
  take its uplink untagged on the same trunk that carries its own networks
  tagged. The provider's side of the line, its modem and whatever else is
  plugged in there, is then the trunk's native VLAN. Any device on it --
  one on another port of the provider's modem where the modem bridges its
  ports, a neighbour on Ethernet a building shares -- reaches the router's
  networks one way by double tagging. Behind a switch that is not
  VLAN-aware, which passes every frame with its tags, one tag is enough,
  and that device stands in those networks both ways. Turned round, with
  the uplink tagged beside an untagged network of hosts, a host there
  sends into the uplink's VLAN one way by two tags, enough to pose to the
  router as the provider's router. The cure is a cable of its own for the
  uplink or, behind a VLAN-aware switch, the uplink tagged on the trunk
  too, the provider's equipment on an untagged port of the uplink's VLAN
  and no device on the trunk's native VLAN.
- **Switch spoofing.** Some switches negotiate a trunk with whatever is
  plugged in, by a vendor protocol. A host that pretends to be a switch
  then receives every VLAN. Ports for hosts have to be set to untagged,
  with negotiation off.
- **One wrong port joins two networks.** A port set to the wrong VLAN, or
  a device that bridges two of its ports, connects networks that were meant
  to be apart, and nothing at the link layer notices.
- **A tag is only a number.** Two sites that both use VLAN 10 for different
  purposes, joined by one trunk, merge their networks.
- **Clients within one VLAN still reach each other directly.** A VLAN does
  not separate the hosts inside it; that takes isolation on the switch or
  the access point.

## Where atomos uses it

- A network of an atomos project has its VLAN identifier, from 1 to 4094,
  written once in the project, and every machine on a shared socket says
  whether the network arrives there tagged or untagged, as
  [Define networks and VLANs](../../guides/networking/define-networks-and-vlans.md)
  describes.
- atomos accepts a router's uplink untagged on a socket that carries the
  router's own networks tagged, and an uplink tagged beside an untagged
  network of the router's, and warns of neither today. It requires one
  network untagged on every socket that carries anything but PPPoE
  sessions, so a trunk with every network tagged is refused. The second
  cure of the caveat on a router's uplink then leaves another of the
  router's networks untagged on the trunk, the form turned round wherever
  hosts are on that network. Give the uplink a socket of its own, as the
  router of [Define networks and
  VLANs](../../guides/networking/define-networks-and-vlans.md#bind-the-networks-to-the-sockets)
  has.
- A provider's internet line that needs a VLAN tag, as some fibre lines do,
  is a network with that VLAN identifier, tagged on the router's socket.
- A frame with VLAN tags is judged by atomos's earliest filter as the
  network it reaches, and a tag within a tag is judged too, never passed
  on, as [XDP before the network stack](../../concepts/xdp-before-the-stack.md)
  explains.
- Where a network spans two or more sockets of a machine, atomos is to make
  one VLAN-aware bridge, its ports' VLANs derived from the same `vlan` and
  `tagged` facts; that is decided and not built yet, as
  [Bridges and the spanning tree](bridges-and-stp.md) describes.
- Clients of a network atomos provides are kept apart from each other by
  default, never written, and reach each other only through the router,
  where its firewall sees them, and only on what a machine of the project
  there opens to the network -- wherever what one sends another passes the
  router. A frame the switch carries from one client straight to another
  never reaches the router, so on a wire isolation depends on a switch that
  keeps its client ports apart: protected ports, or an isolated port of a
  private VLAN, the router's port promiscuous. The router would then answer
  for every address of the network (RFC 3069's proxy ARP), so that a
  client's traffic for a peer comes to it; it is to do so only once an
  administrator states, signed, that the switch keeps its ports apart -- a
  statement the watch below revokes when it finds a leak -- as behind any
  other switch the answer would send a client's traffic one way through the
  router and the reply back past it, and connections would hang. Until then
  every build says so, `clients-isolated-on-a-wire`. `isolation: none` lets
  the clients reach each other, a weakening acknowledged.
- Every machine of the project that is a client of such a network watches
  for the opposite: a device that reaches it directly. Its kernel learns a
  neighbour's hardware address from the neighbour's own frames; on a network
  kept apart that address is always the provider's -- it answers for its
  clients, or nobody answers but for itself -- and the build tells the
  machine which one that is where the provider's socket is named by its
  card's hardware address. A neighbour the kernel confirmed under any other
  hardware address proves a frame that came past the provider -- a switch or
  access point that does not keep its ports apart. The machine says so in
  its journal, `isolation-leak` with the network, the neighbour's address
  and its hardware address, once for the network while any such neighbour is
  left, and `isolation-leak-cleared` once none is -- each run of the
  observer anew; it changes nothing on the network. What this cannot show is
  as important: two foreign devices that reach each other past the provider
  leave no trace on any atomos machine, a network with no atomos machine
  among its clients is watched by nobody, and no leak seen is no proof of a
  switch that keeps its ports apart -- a device that never spoke to an
  atomos machine left nothing to see. An observer without privilege proves a
  leak, never the isolation of a switch it does not manage.
- The same switch holds the link's control plane: who answers DHCP, who
  advertises a router, whose ARP replies stand. Such frames go from one of
  its ports to another and never pass the router, so a rogue DHCP server,
  a forged ARP reply or a device announcing itself as an IPv6 router is
  stopped there or nowhere -- and as atomos serves IPv4 alone, the IPv6
  router and DHCPv6 server of every network it serves are roles any device
  can take, becoming the router and resolver of every client that keeps
  IPv6 on. Every build of a router says once which networks it serves on a
  wire and what to switch on there, `control-plane-at-the-switch`: DHCP
  snooping with dynamic ARP inspection, RA guard and DHCPv6-Shield, the
  router's port the one trusted. The router's intrusion detection, once it
  runs on the image (roadmap M5.269), says what its port hears of such a
  server, `rogue-ipv6-router` and
  `rogue-dhcp-server`, with the network, the router's socket and the
  sender's addresses, holds each at least an hour after the sender's last
  frame, whatever lifetime it wrote, and blocks nothing. What goes to one
  client alone never reaches its port, and only the switch's guards stop
  it: a router advertisement sent to one client, a DHCPv6 server's
  answers, and a DHCPv4 server's answers that no client's request names
  it in -- a Rapid Commit acknowledgement without the broadcast flag, the
  acknowledgement of a client rebinding, or rebooting without the
  broadcast flag, a renewal, and a refusal sent to the client's card.

## Specifications

- [IEEE 802.1Q](https://standards.ieee.org/ieee/802.1Q/10323/), *Bridges
  and Bridged Networks*, which defines the VLAN tag, tagged and untagged
  ports and, since its 2011 edition, the provider's outer tag of 802.1ad
- [RFC 5517](https://www.rfc-editor.org/rfc/rfc5517), *Cisco Systems'
  Private VLANs*, the isolation of hosts within one VLAN
- [RFC 3069](https://www.rfc-editor.org/rfc/rfc3069), *VLAN Aggregation
  for Efficient IP Address Allocation*, the router's proxy ARP between the
  hosts a switch keeps apart, which Linux's `proxy_arp_pvlan` implements
- [RFC 6105](https://www.rfc-editor.org/rfc/rfc6105), *IPv6 Router
  Advertisement Guard*, the switch's drop of router advertisements from
  ports no router is on
- [RFC 7610](https://www.rfc-editor.org/rfc/rfc7610), *DHCPv6-Shield*, the
  switch's drop of DHCPv6 servers' messages from ports no server is on
- [Ethernet Bridging](https://www.kernel.org/doc/html/latest/networking/bridge.html),
  the Linux kernel's documentation of its bridge and its VLAN filtering

## Related

- [Ethernet, MAC addresses and ARP](ethernet-and-arp.md), the frame the tag
  goes into
- [Bonding and LACP](bonding.md), several cables acting as one trunk
- [Bridges and the spanning tree](bridges-and-stp.md), a machine acting as
  a switch
- [Packet filtering and nftables](packet-filtering.md), the firewall
  between VLANs
