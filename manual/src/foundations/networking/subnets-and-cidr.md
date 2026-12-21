---
type: explanation
---

# Subnets, prefixes and CIDR

A host that sends a packet has one question to answer first: is the
receiver on the sender's own network, where the sender reaches it
directly, or elsewhere, so that the packet goes to a router? The answer depends on where
the network part of an address ends. This page explains prefixes and the
notation `192.168.10.0/24`, how to work out a network's addresses from it,
how a network is split into subnets and joined into larger blocks, and the
mistakes the arithmetic invites.

This page builds on [IPv4 and IPv6 addresses](ip-addresses.md).

## The prefix

Every interface's address comes with a **prefix length**: the number of
leading bits that make up the network part. The rest are the host part.
Two addresses are on the same network exactly when their first *prefix
length* bits are equal.

The prefix is written after the address, with a slash. This is **CIDR
notation**, from *classless inter-domain routing*, which RFC 4632 defines:

```text
192.168.10.5/24     the address 192.168.10.5 on a network whose first 24 bits are its prefix
192.168.10.0/24     the network itself: its first address and its prefix length
```

The older way to write the same thing is a **netmask**: 32 bits with a one
for each bit of the prefix, in dotted decimal. A `/24` is the netmask
`255.255.255.0`, a `/16` is `255.255.0.0`, a `/26` is `255.255.255.192`.
Both say the same; CIDR is shorter and harder to get wrong.

### Why classless

Until 1993 the prefix was not written at all: it followed from the first
bits of the address. Class A networks had a `/8`, about 16 million
addresses; class B a `/16`, 65,536; class C a `/24`, 256. An organisation
that needed 2000 addresses got a class B and left 63,000 unused, while
routers on the internet had to know every class C network by itself.
CIDR made the prefix length free, so a network could have the size it
needs, and adjacent networks could be announced as one. The words *class
A*, *B* and *C* survive in speech, but no router uses them.

## The addresses of a network

{{#diagram subnets-and-cidr}}

From the range alone, all of a network's addresses follow. For
`192.168.10.0/24`, 8 bits are left for hosts, so the network has 2 to the
power of 8, 256, addresses:

| Address | Its role |
| --- | --- |
| `192.168.10.0` | the **network address**, all host bits zero; names the network, given to no interface |
| `192.168.10.1` to `192.168.10.254` | the 254 addresses for interfaces |
| `192.168.10.255` | the **broadcast address** of the network, all host bits one |

So an IPv4 network with *h* host bits has 2 to the power of *h* addresses
and 2 to the power of *h*, minus two, for interfaces. The common sizes:

| Prefix | Netmask | Addresses | For interfaces |
| --- | --- | --- | --- |
| `/8` | `255.0.0.0` | 16,777,216 | 16,777,214 |
| `/16` | `255.255.0.0` | 65,536 | 65,534 |
| `/22` | `255.255.252.0` | 1024 | 1022 |
| `/24` | `255.255.255.0` | 256 | 254 |
| `/26` | `255.255.255.192` | 64 | 62 |
| `/29` | `255.255.255.248` | 8 | 6 |
| `/30` | `255.255.255.252` | 4 | 2 |
| `/31` | `255.255.255.254` | 2 | 2, on a link between two routers only (RFC 3021) |
| `/32` | `255.255.255.255` | 1 | one address, a single host |

A prefix need not end on a dot. In `192.168.10.64/26` the network part ends
two bits into the last byte: the network runs from `192.168.10.64` to
`192.168.10.127`, its broadcast address is `.127`, and its interfaces are
`.65` to `.126`. The rule that makes such ranges easy: a network of size
2 to the power of *h* always starts at a multiple of its size. A `/26`
starts at `.0`, `.64`, `.128` or `.192`, never at `.100`.

In IPv6 the arithmetic is the same, with 128 bits. A local network is a
`/64`, with no network or broadcast address set apart, and a site is
usually given a `/48` or a `/56` to divide.

## Deciding direct or through a router

With the prefix known, a host decides for every packet:

1. It takes the destination address and its own address and compares their
   first *prefix length* bits.
2. Equal: the destination is on its own network. The host asks ARP for the
   destination's MAC address and sends the frame to it directly.
3. Different: the destination is elsewhere. The host sends the frame to its
   **gateway**, the router of its network, which forwards the packet.

Real hosts look the destination up in a routing table that holds this rule
as one of its entries, which [Routing and gateways](routing.md) explains.
The effect is the same: a wrong prefix sends packets to the wrong place.

## Subnets and aggregation

A range can be cut into smaller ones, **subnets**, by making the prefix
longer. Each extra bit halves the size and doubles the count:
`192.168.0.0/16` holds 256 networks of `/24`, from `192.168.0.0/24` to
`192.168.255.0/24`. A site gives its offices, its guests and its servers a
subnet each, so that each is its own broadcast domain and a router, with
its firewall, stands between them.

The opposite, **aggregation** or *summarisation*, joins adjacent ranges by
making the prefix shorter: `192.168.10.0/24` and `192.168.11.0/24` are
together `192.168.10.0/23`. On the internet a provider announces one short
prefix for all its customers' networks, which keeps the routing tables of
the world small enough to hold. Aggregation only works for ranges that
line up: `192.168.11.0/24` and `192.168.12.0/24` are adjacent and still
cannot be joined into one prefix.

## Ranges of addresses handed out

A network's range says which addresses exist on it. Which of them are
handed out automatically is a separate choice: a DHCP server usually hands
out a **run** of addresses, such as `.100` to `.200`, and keeps the rest
for interfaces whose address is written by hand, such as the router's,
which by custom is the first or the last address of the range.

## Caveats

- **A wrong prefix is a quiet fault.** A host that believes its network is
  a `/16` when it is a `/24` tries to reach a quarter of a million
  addresses directly, by ARP, and never through its gateway. Traffic to
  part of the world fails, and nothing says why.
- **Overlapping ranges cannot be routed.** Two networks whose ranges
  overlap -- `10.0.0.0/16` here and `10.0.5.0/24` at a partner -- cannot be
  joined without one of them renumbering or translating addresses. The
  private ranges are small enough that collisions between companies are
  common.
- **A range must start at a multiple of its size.** `192.168.10.100/26`
  names the address `.100` on the network `.64/26`, not a network that
  begins at `.100`. Tools disagree on whether to refuse such a range or
  quietly round it down.
- **The broadcast address is an address too.** A packet to a network's
  broadcast address from elsewhere, a *directed broadcast*, reached every
  host of the network in the past and was used for amplification attacks.
  Routers no longer forward it by default (RFC 2644).
- **A network has a finite size.** A `/24` has 254 places. A guest network
  of a large building, with phones that each take an address per visit,
  can run out of them before its leases end.

## Where atomos uses it

- Every network of an atomos project is written with its range in CIDR
  notation, its first address and its prefix length, and a machine's
  address on it as the address and the network's prefix length; a range
  with a host bit set is refused, as [Define networks and VLANs](../../guides/networking/define-networks-and-vlans.md)
  describes.
- A network's DHCP run is written as its first and last address, inside
  the range, and a machine that provides the network takes the range's
  first host address unless another is written, as
  [Add a network and a service](../../get-started/network-and-service.md)
  shows.
- atomos's firewall accepts the inward services of a network the internet
  is behind from that network's own subnet alone, as
  [Closed by default](../../concepts/closed-by-default.md) describes.

## Specifications

- [RFC 4632](https://www.rfc-editor.org/rfc/rfc4632), *Classless
  Inter-domain Routing (CIDR) -- the Internet Address Assignment and
  Aggregation Plan*
- [RFC 950](https://www.rfc-editor.org/rfc/rfc950), *Internet Standard
  Subnetting Procedure*
- [RFC 3021](https://www.rfc-editor.org/rfc/rfc3021), *Using 31-Bit
  Prefixes on IPv4 Point-to-Point Links*
- [RFC 2644](https://www.rfc-editor.org/rfc/rfc2644), *Changing the Default
  for Directed Broadcasts in Routers*
- [RFC 6177](https://www.rfc-editor.org/rfc/rfc6177), *IPv6 Address
  Assignment to End Sites*

## Related

- [IPv4 and IPv6 addresses](ip-addresses.md), the addresses the prefix
  divides
- [Routing and gateways](routing.md), what a host does with a destination
  outside its prefix
- [VLANs, tags and trunks](vlans.md), how each subnet gets a broadcast
  domain of its own
- [DHCP](../services/dhcp.md), which hands out a run of a range
