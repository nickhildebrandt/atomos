---
type: explanation
---

# Virtual addresses and VRRP

A client is told one address for its router, and it keeps sending to that
address whatever happens to the machine behind it. If that router fails,
every client on the network is cut off, even when a second router stands
ready beside it. A *virtual address* solves this: an address that belongs
to no machine in particular and moves to whichever machine is serving. The
Virtual Router Redundancy Protocol, VRRP, is the standard way for routers
to agree which of them holds it. This page explains how the address moves,
how the routers elect the one that holds it, how quickly a takeover
happens, and what VRRP does not do.

This page builds on [Ethernet, MAC addresses and ARP](../networking/ethernet-and-arp.md),
[Routing and gateways](../networking/routing.md) and
[Availability and failure domains](availability-and-failure-domains.md).

## Why clients cannot switch by themselves

A host learns its default gateway once, from its own configuration or from
DHCP, and sends everything for other networks to that address. It has no
way of noticing that the gateway died and no list of others to try. Routing
protocols could tell it, but ordinary hosts do not speak them, and nobody
wants every printer and phone on the network to run one.

So the routers make the change invisible instead. The address the clients
were given is not any router's own address. It is held by one router at a
time, and when that router fails, another takes the address over. The
clients keep sending to the same address and never learn that the machine
behind it changed.

Two things have to move for that to work. The **IP address** has to be
answered by the new router. And the **MAC address** that the clients and
the switches associate with it has to lead to the new router's port. VRRP
moves both.

## The virtual router

VRRP groups the routers that share an address into a *virtual router*,
named by a number from 1 to 255, the *virtual router identifier* (VRID),
unique on the network. A virtual router has:

- one or more **virtual IP addresses**, the ones clients use;
- a **virtual MAC address** derived from the VRID: `00-00-5E-00-01-{VRID}`
  for IPv4. Because the MAC address belongs to the virtual router rather
  than to a network card, the clients' ARP caches stay correct when the
  router behind it changes;
- a **priority** for each router, from 1 to 254. The highest priority
  holds the address. Priority 255 is reserved for a router that owns the
  address as its real one, and priority 0 is how a router announces that
  it is giving the address up.

One router is the **master** and holds the addresses. The others are
**backups** and listen.

## Advertisements and the election

The master proves it is alive by sending an **advertisement** at a fixed
interval, one second by default. An advertisement is a small IP packet of
protocol number 112, sent to the multicast group `224.0.0.18`, which every
VRRP router on the network listens to. It carries the VRID, the master's
priority, the interval and the virtual addresses. It is sent with an IP
time to live of 255, and a receiver discards any advertisement that arrives
with less: a packet that has crossed a router has lost at least one, so
only a sender on the same network can have sent it.

A backup that hears advertisements does nothing but reset its timer. When
it hears none for the **master down interval**, it decides the master is
gone:

```text
Skew_Time            = ((256 - Priority) x Advertisement_Interval) / 256
Master_Down_Interval = 3 x Advertisement_Interval + Skew_Time
```

With the default interval of one second, a backup of priority 100 waits
three seconds plus about 0.6 seconds of skew. The skew is shorter for a
higher priority, so where several backups wait, the one of highest priority
times out first, becomes master and sends its own advertisement, which
silences the others before their own timers run out. Without the skew,
every backup would declare itself master at the same instant.

A master that shuts down on purpose does not make the backups wait. It
sends an advertisement of priority 0, and the backups take over after the
skew time alone.

### Pre-emption

A router of higher priority that comes back, or comes up later, takes the
address from a master of lower priority by default, which VRRP calls
*pre-emption*. It puts the address back on the preferred router, at the
price of a second, short interruption. Pre-emption can be turned off, so
that the address stays where it moved until that router fails in turn.

## The takeover on the wire

{{#diagram virtual-addresses-and-vrrp-takeover}}

When a backup becomes master, it adds the virtual addresses to its
interface and starts answering ARP for them with the virtual MAC address.
At once, it also sends a **gratuitous ARP** for each virtual address: an
ARP announcement that nobody asked for, saying which MAC address holds the
IP address. The MAC address in it has not changed, so the clients' caches
were already right. The announcement is for the switches: a switch learns
which port leads to a MAC address from the frames it sees coming from it,
and the gratuitous ARP is the first frame from the virtual MAC address on
the new router's port. From that frame on, the switches send the clients'
traffic to the new master.

From the failure to the first forwarded packet, a takeover with the default
timers takes between three and four seconds. Connections that were open
through the old master see a pause in that time, and TCP retransmits what
was lost in it. Whether the connections then survive depends on whether the
new master knows them, which is not VRRP's business (see *Caveats*).

### The states of a VRRP router

{{#diagram virtual-addresses-and-vrrp}}

A router starts in the state RFC 9568 names `Initialize`. A router that owns the address
becomes master at once; every other becomes backup. A backup becomes
master when its master down timer runs out, and a master becomes backup
when it hears an advertisement of higher priority, or of equal priority
from a router with a higher address. That is the whole state machine:
three states and a timer.

## History

Cisco's Hot Standby Router Protocol, HSRP, solved the same problem first
and is described in RFC 2281 (1998). VRRP, an open standard, followed in
RFC 2338 the same year. Version 2 (RFC 3768) had a simple authentication
field, which proved useless, since the password travelled in the clear,
and version 3 dropped it. Version 3 added IPv6 and intervals in hundredths
of a second, first in RFC 5798 (2010), and RFC 9568 (2024) is its current
text. OpenBSD's CARP is a similar protocol, written to avoid Cisco's patents
on VRRP.

## Caveats

- **VRRP has no authentication.** Any host on the network can send an
  advertisement of priority 254 and take the address, and with it every
  client's traffic. The protection has to come from elsewhere: only the
  routers' own ports may send protocol 112, and a router accepts
  advertisements only from its partners' addresses.
- **Split brain.** If the backups stop hearing the master while it is
  alive -- a switch between them fails, a filter drops protocol 112 -- both
  become master and both answer for the address. The switches then send
  each client's traffic to whichever router spoke last. The two routers
  have to be connected by more than one path, and the failure of
  advertisements must be watched.
- **Only the address moves.** VRRP does not move what the router knows:
  its table of tracked connections, its DHCP leases, its NAT mappings, its
  firewall's counters. A connection that the new master's firewall has no
  record of is dropped. Each of these needs a replication of its own, and
  a pair is only as good as the weakest of them.
- **One network only.** Advertisements are multicast on one link, so VRRP
  works within one broadcast domain. Two sites need routing, not VRRP.
- **The router, not the path.** VRRP detects a dead router, not a router
  whose uplink is down. A master whose uplinks are all down still holds the address
  unless something lowers its priority when its uplink fails.
- **Three seconds is a floor in practice.** Shorter intervals are allowed,
  down to a hundredth of a second, but a busy router that misses a few
  advertisements then causes a takeover that nobody wanted.

## Where atomos uses it

- An atomos router pair shares one virtual address per network, which
  clients are given as their router, resolver and clock, as
  [Router pairs](../../concepts/router-pairs.md) explains.
- atomos keeps VRRP version 3's state machine and timers, in a crate of
  its own rather than keepalived, but sends no advertisement on any
  network: the two members tell each other their state through tunnels of
  their own, so that nobody else on a network can speak for either. It
  moves all of a pair's virtual addresses together, each from its virtual
  MAC address. The state machine is built; what carries the members' word
  to it is not yet, and until it is, atomos refuses to build a pair, as
  [Router pairs](../../concepts/router-pairs.md) says.
- The network subsystem that is to carry the engine is described in
  [The network manager](../../concepts/the-network-manager.md).

## Specifications

- [RFC 9568](https://www.rfc-editor.org/rfc/rfc9568), *Virtual Router
  Redundancy Protocol (VRRP) Version 3 for IPv4 and IPv6*
- [RFC 5798](https://www.rfc-editor.org/rfc/rfc5798), the version 3 it
  replaces
- [RFC 3768](https://www.rfc-editor.org/rfc/rfc3768), *Virtual Router
  Redundancy Protocol (VRRP)*, version 2
- [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227), *IPv4 Address
  Conflict Detection*, which defines ARP announcements
- [RFC 2281](https://www.rfc-editor.org/rfc/rfc2281), *Cisco Hot Standby
  Router Protocol (HSRP)*

## Related

- [Availability and failure domains](availability-and-failure-domains.md),
  why a second router helps
- [Quorum, consensus and split brain](quorum-and-consensus.md), the problem
  of two masters in general
- [DHCP](../services/dhcp.md), whose leases a pair has to share as well
- [NAT and connection tracking](../networking/nat-and-connection-tracking.md),
  the state VRRP does not move
