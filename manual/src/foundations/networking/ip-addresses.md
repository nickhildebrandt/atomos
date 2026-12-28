---
type: explanation
---

# IPv4 and IPv6 addresses

A packet has to cross many networks, and on each of them a router has to
decide where it goes next. A hardware address cannot tell it, because it
names one card and says nothing of where that card is. The Internet
Protocol gives every interface an address that also says which network it
is on. This page explains what an IPv4 address is and how it is written,
the addresses with special meanings, why the internet ran out of them,
what IPv6 changes, and why the networks atomos provides carry IPv4
alone.

This page builds on [Hosts, interfaces and layers](hosts-interfaces-and-layers.md)
and [Ethernet, MAC addresses and ARP](ethernet-and-arp.md).

## What an IP address is

The Internet Protocol, IP, is the internet layer of the model: it carries
packets from one host to another, across any number of networks, without
any promise that they arrive. Version 4, IPv4, was defined in RFC 791 in
1981 and still carries most of the internet's traffic. Version 6, IPv6,
was defined in 1998 and is today RFC 8200.

An IP address belongs to an **interface**, not to a host: a router with
three interfaces has three addresses, and a server can have several on one
card. Each address has two parts:

- The **network part**, the leading bits, which every interface on the
  same network shares. Routers forward by it.
- The **host part**, the remaining bits, which tell the interfaces on that
  network apart.

Where the network part ends is not written in the address itself. It is
the **prefix length**, said beside it, and [Subnets, prefixes and CIDR](subnets-and-cidr.md)
explains it.

## IPv4 addresses

An IPv4 address is 32 bits long, so there are 2 to the power of 32 of
them, about 4.3 billion. It is written in **dotted decimal**: the four
bytes, each as a number from 0 to 255, separated by dots.

```text
192.168.10.5
11000000 10101000 00001010 00000101    the same 32 bits
```

Every IPv4 packet starts with a header of at least 20 bytes. The fields a
reader meets again and again:

| Field | Size in bits | What it holds |
| --- | --- | --- |
| Version | 4 | 4 |
| Header length | 4 | in units of 4 bytes, 5 without options |
| Type of service | 8 | priority and congestion marks (DSCP and ECN) |
| Total length | 16 | the packet with its header, at most 65535 bytes |
| Identification, flags, fragment offset | 32 | how a packet split into fragments is put together again |
| Time to live | 8 | a count each router lowers by one; at 0 the packet is dropped, so no packet circles forever |
| Protocol | 8 | what the payload is: 1 ICMP, 6 TCP, 17 UDP |
| Header checksum | 16 | over the header alone |
| Source address | 32 | the sending interface |
| Destination address | 32 | the receiving interface |

The source address is written by the sender, and nothing in IP checks it.
A host can send packets that claim to come from any address at all.

### Addresses with special meanings

Not every IPv4 address may appear on the internet. IANA keeps a registry
of the *special-purpose* ranges, which RFC 6890 describes. The ones a
reader of this manual meets:

| Range | Meaning | Defined in |
| --- | --- | --- |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | private networks, free for anyone to use inside a site, never routed on the internet | RFC 1918 |
| `100.64.0.0/10` | shared address space, used by providers between their carrier-grade NAT and their customers | RFC 6598 |
| `127.0.0.0/8` | loopback, a host's own | RFC 1122 |
| `169.254.0.0/16` | link-local, which a host picks itself when nobody gives it an address | RFC 3927 |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | documentation, for examples | RFC 5737 |
| `224.0.0.0/4` | multicast groups | RFC 5771 |
| `0.0.0.0` | the host itself, before it has an address | RFC 1122 |
| `255.255.255.255` | broadcast to the whole local network | RFC 919 |

The slash after a range is its prefix length, explained on the next page.
An address outside these ranges is **public**: it is assigned through the
regional internet registries to one organisation and is reachable from
the whole internet.

### Running out

IPv4's 4.3 billion addresses were not enough for every device in the
world. IANA handed its last blocks to the regional registries in 2011, and
the registries for Europe and the Americas have since run out of free
addresses. The internet kept working through three measures:

- **Private addresses** inside homes and companies, with one public
  address shared by many hosts through translation, which
  [NAT and connection tracking](nat-and-connection-tracking.md) explains.
- **Carrier-grade NAT**, the same again at the provider: a customer gets
  an address from `100.64.0.0/10` and shares a public address with other
  customers.
- **IPv6**, a new protocol with addresses enough for everybody.

## IPv6 addresses

An IPv6 address is 128 bits long, about 3.4 times 10 to the power of 38
addresses. It is written as eight groups of four hexadecimal digits,
separated by colons. Leading zeros in a group may be left out, and one run
of groups that are all zero may be written as `::`:

```text
2001:0db8:0000:0000:0000:0000:0000:0001
2001:db8::1                                 the same address
```

IPv6 changes more than the size:

- **A network has a fixed size.** A local network is almost always a
  `/64`: 64 bits of network part and 64 of host part, more host addresses
  per network than IPv4 has in all.
- **An interface has several addresses at once**: a *link-local* address
  in `fe80::/10`, which it gives itself and which reaches only its own
  link, and one or more global addresses.
- **Hosts configure themselves.** A router announces the network's prefix
  in *router advertisements*, and a host forms its own address from it
  (*stateless address autoconfiguration*, SLAAC). DHCPv6 exists beside
  it. A host that does not want to be recognised across networks makes
  its host part random and changes it over time (*temporary addresses*,
  RFC 8981).
- **No broadcast and no ARP.** Neighbours find each other by ICMPv6
  messages, the neighbour discovery protocol, and multicast replaces
  broadcast.
- **No translation needed.** Every host can have a public address, so a
  firewall, not the scarcity of addresses, decides what reaches it.

IPv4 and IPv6 are separate protocols. A host that speaks both, *dual
stack*, has two addresses, two sets of routes and two sets of firewall rules to keep,
and a rule written for one does not protect the other.

{{#diagram ip-addresses}}

## Caveats

- **An address is not an identity.** The source address of a packet is
  whatever the sender wrote; only the replies go to it. A filter that
  trusts a source address trusts the sender's word, as
  [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains.
- **Private addresses are not a firewall.** A private address cannot be
  reached from the internet only as long as the router in front of it does
  not forward to it. What protects a host is a firewall that drops what
  it was not asked for.
- **Private ranges collide.** Two sites that both use `192.168.1.0/24`
  cannot be joined by a tunnel without renumbering one of them. Choose a
  less common range from `10.0.0.0/8` for a site that may ever be joined to
  another.
- **IPv6 left on by accident is a way around an IPv4 firewall.** A host
  with an IPv6 link-local address can be reached by its neighbours over
  IPv6 even where every IPv4 rule is right. Turning IPv6 off, or filtering
  it as carefully as IPv4, are the only safe states.
- **Shared addresses mislead.** Behind carrier-grade NAT, one public
  address stands for many customers, so blocking it blocks them all, and
  nobody behind it can be reached from outside.

## Where atomos uses it

- Every network an atomos project provides, switches or routes carries
  IPv4 and nothing else. This is the owner's decision *IPv4 only, inside
  and outside*: no IPv6 address on any interface atomos provides a network
  on, not even a link-local address on a bridge, and multicast on a bridge
  followed for IPv4 alone.
- A network that carries one family of addresses has one set of firewall
  rules to hold and to prove, and no second protocol can pass where the
  first is held; a dual-stack network has to get every rule right twice.
  On those networks atomos derives an IPv4 firewall, which drops new
  conversations from addresses that never appear on the internet, as
  [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains.
- The decision has a limit, stated openly. An internet line that gives the
  machine no public IPv4 address -- DS-Lite, which carries the customer's
  IPv4 through the provider's tunnel over IPv6 -- cannot be reached from
  the internet, so a service the internet reaches, or a WireGuard access
  from outside, needs a line with a public IPv4 address.
  [Internet uplinks](internet-uplinks.md) explains DS-Lite.
- A machine that joins a network atomos does not manage, such as a laptop
  in a hotel, is to speak IPv6 there, with temporary addresses, and its
  firewall is to cover IPv6 as it covers IPv4. That is planned for version
  1.0 and not built yet.
- The lists of known bad senders and the narrowing of a service to
  countries are kept for IPv4, as [IP reputation and countries](../../concepts/ip-reputation-and-countries.md)
  describes.
- Each network of a project has a range of IPv4 addresses, and a machine
  that provides it takes the range's first host address unless another is
  written, as [Define networks and VLANs](../../guides/networking/define-networks-and-vlans.md)
  describes.

## Specifications

- [RFC 791](https://www.rfc-editor.org/rfc/rfc791), *Internet Protocol*
- [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200), *Internet Protocol,
  Version 6 (IPv6) Specification*
- [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291), *IP Version 6
  Addressing Architecture*
- [RFC 5952](https://www.rfc-editor.org/rfc/rfc5952), *A Recommendation for
  IPv6 Address Text Representation*
- [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890), *Special-Purpose IP
  Address Registries*
- [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), *Address Allocation
  for Private Internets*
- [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598), *IANA-Reserved IPv4
  Prefix for Shared Address Space*
- [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862), *IPv6 Stateless
  Address Autoconfiguration*
- [RFC 8981](https://www.rfc-editor.org/rfc/rfc8981), *Temporary Address
  Extensions for Stateless Address Autoconfiguration in IPv6*

## Related

- [Subnets, prefixes and CIDR](subnets-and-cidr.md), where the network part
  ends
- [Routing and gateways](routing.md), how routers use the network part
- [NAT and connection tracking](nat-and-connection-tracking.md), how many
  private addresses share one public one
- [Internet uplinks](internet-uplinks.md), the lines that give a router its
  public address
