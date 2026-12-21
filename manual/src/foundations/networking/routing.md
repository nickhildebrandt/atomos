---
type: explanation
---

# Routing and gateways

Every packet a machine sends has to leave by some interface, towards some
next machine, and nothing in the packet says which. Routing is the decision
a host or a router makes for each packet: deliver it directly to a neighbour
on the same link, hand it to a gateway that is closer to the destination, or
drop it because no way leads there. This page explains the routing table,
how the most specific route wins, how a router differs from a host, how
Linux chooses among several tables, and what it takes to use more than one
internet line.

This page builds on [Hosts, interfaces and layers](hosts-interfaces-and-layers.md),
[IPv4 and IPv6 addresses](ip-addresses.md) and
[Subnets, prefixes and CIDR](subnets-and-cidr.md).

## On the link, or through a gateway

A host on a network knows its own address and its prefix, say `192.168.1.20/24`.
The prefix tells it which addresses share its link: every address from
`192.168.1.0` to `192.168.1.255`. For a destination in that range the host
needs no help. It finds the destination's hardware address by ARP and sends
the frame straight to it.

For any other destination the host sends the packet to a *gateway*, also
called the *next hop*: a router on its own link that has a way onwards. The
packet keeps its destination address unchanged. Only the frame around it is
addressed to the gateway's hardware address. The gateway receives it, makes
the same decision with its own table, and hands it on. A packet crosses the
internet as a chain of such independent decisions, one per router, and no
router knows the whole path. This is *hop-by-hop* forwarding, and it is why
the internet keeps working when parts of it fail: each router only needs to
know a next step.

## The routing table

{{#diagram routing-decision}}

The rules a machine decides by are its *routing table*. Each entry, a
*route*, names:

- a **destination prefix**, a network written with its length, such as
  `10.20.0.0/16`;
- a **gateway**, or none where the destination is on the link itself;
- the **interface** to send by;
- a **metric**, a cost that ranks two routes to the same prefix, the lower
  first.

A small router's table might read as follows, written as Linux's `ip route`
prints it:

```text
default via 203.0.113.1 dev uplink metric 100
10.20.0.0/16 via 192.168.1.254 dev lan
192.168.1.0/24 dev lan proto kernel scope link src 192.168.1.1
203.0.113.0/24 dev uplink proto kernel scope link src 203.0.113.17
```

The two entries with `scope link` are *connected routes*: the kernel adds
one for every address an interface is given, because a prefix on an
interface is a network that interface reaches directly. The `default`
route, short for `0.0.0.0/0`, matches every destination at all.

### The most specific route wins

Several routes may match one destination. A packet for `10.20.5.9` matches
both `10.20.0.0/16` and the default route `0.0.0.0/0`. The router takes the
route with the **longest prefix**, the one that matches the most leading
bits of the address, because it says the most about where that address is.
The default route, with no bits at all, is chosen only when nothing else
matches. Among routes of equal length, the lowest metric wins.

*Longest-prefix match* is the one rule every IP router follows, from a home
router to the routers of the internet's core, which hold about a million
IPv4 prefixes. It also has a consequence that matters for security: a more
specific route always beats a broader one, whoever added it. A VPN that
sends "everything" through its tunnel by a default route loses every
destination for which some other source adds a narrower route.

## Hosts and routers

Every machine with an IP stack has a routing table, but a host and a router
treat a packet that is not addressed to them differently. A host drops it.
A router forwards it: it looks up the destination, decreases the packet's
*time to live* (TTL) by one, and sends it on. A packet whose TTL reaches zero
is dropped, and the router tells the sender with an ICMP *time exceeded*
message. The TTL stops a packet from circling forever where two routers
point at each other, which is called a *routing loop*. The tool
`traceroute` uses the same mechanism on purpose: it sends packets with a TTL
of 1, 2, 3 and so on, and each router on the path answers in turn.

On Linux the difference is one switch, `net.ipv4.ip_forward`. RFC 1812
lists what else a router has to do: send ICMP errors, never forward a packet
from an address that cannot be a source, and the like.

## Where routes come from

- **Connected routes**, made by the kernel for every address on an
  interface.
- **Static routes**, written into the configuration.
- **Routes learnt from DHCP or PPPoE**: the default route through the
  gateway a provider names, and with DHCP option 121 routes to particular
  networks as well.
- **Routing protocols**, such as OSPF inside an organisation and BGP between
  the networks of the internet, by which routers tell each other what they
  reach. Small and medium networks rarely need one: their routes follow
  from their own layout.

## Several tables, and rules to choose among them

A single table decides by destination alone. Some decisions need more: an
answer has to leave by the line its question arrived on, or traffic from
one network has to take another line than the rest. Linux therefore keeps
several routing tables, numbered, and a list of *rules* that says which
table to ask. This is *policy routing*.

{{#diagram routing-several-uplinks}}

The rules are tried in order of their priority, a number, from the lowest.
Each rule has a condition and a table: a source address, a mark the
firewall put on the packet, the interface it arrived on. The first rule
whose table has a matching route decides. A rule may also say to ignore a
match that is too broad: with `suppress_prefixlength 0` a table's default
route is passed over, so that only its specific routes count. Linux begins
with three rules: `local` (priority 0, the machine's own addresses),
`main` (32766, the table `ip route` shows), and `default` (32767, empty).

### Several internet lines

A router with two internet lines, fibre and a mobile line for instance,
has two default routes and has to pick one. The simple way is one table
with two default routes at different metrics: the lower is used while its
interface is up. That breaks in two ways:

- **Answers leave by the wrong line.** A connection that arrived on the
  mobile line from outside is answered through the fibre, from the fibre's
  address. The sender sees an answer from an address it never spoke to and
  drops it. Each line therefore needs its own table and a rule that sends
  what comes *from* that line's address, or what arrived *by* it, back out
  by the same line.
- **Connections do not move.** When the first line fails and traffic
  switches to the second, every connection the router translated keeps the
  first line's address, which no longer reaches anything. Those
  connections break and have to start again. Failover can move new
  connections, never the old ones.

### Checking where a packet came from

A packet's source address is written by its sender, who can write any
address. A router can at least check that the source is plausible for the
interface the packet arrived on: it asks its own table how it would reach
that source. If the answer is another interface, the packet is forged or
lost. This is *reverse-path filtering*, recommended by RFC 3704. *Strict*
mode asks for the same interface; *loose* mode only for some route at all.
With several lines and several tables, a strict check has to ask the table
of the line the packet came by, or it drops every legitimate packet that
arrives on the second line.

## Caveats

- **A route is not a permission.** A routing table says how to reach a
  network, never whether a packet may. Whether traffic may cross from one
  network to another is the firewall's decision; see
  [Packet filtering and nftables](packet-filtering.md).
- **More specific routes win, from any source.** A route pushed by a DHCP
  server or written by another program overrides a broader one. This is how
  a rogue DHCP server draws traffic out of a VPN.
- **Asymmetric paths.** Where a packet goes out one way and its answer comes
  back another, a stateful firewall or a translator on either path sees
  only half of the conversation and drops the rest.
- **Failover is not seamless.** Switching lines changes the address the
  internet sees; existing connections end, and anything that has to be
  reachable from outside needs its name updated, see
  [Internet uplinks](internet-uplinks.md).
- **A routing loop costs bandwidth until the TTL runs out**, 64 hops on
  Linux by default, and the traffic that was meant to arrive does not.

## Where atomos uses it

- A machine with several internet lines gives each its own routing table,
  1000 and its place, with the line's default route at a metric derived
  from the place, and rules that keep a line's neighbours on that line,
  send answers back by the line their question came by, and take the first
  line that is up. [Use several uplinks](../../guides/networking/use-several-uplinks.md)
  covers the configuration.
- The firewall of every atomos machine drops a packet whose source its
  routing tables would not reach by the interface it came on, strictly,
  and asks the table of the line it came by where there are several, as
  [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains for forged senders.
- The atomos Network Manager, which is being built to replace
  NetworkManager, writes the machine's routes and rules itself. Its page,
  [The network manager](../../concepts/the-network-manager.md), is
  planned.
- The two members of a router pair share one gateway address on each
  network, so that clients keep their default route when one fails, as
  [Router pairs](../../concepts/router-pairs.md) explains.

## Specifications

- [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812), *Requirements for IP
  Version 4 Routers*
- [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122), *Requirements for
  Internet Hosts -- Communication Layers*, section 3.3.1 on the routing of
  outbound datagrams
- [RFC 4632](https://www.rfc-editor.org/rfc/rfc4632), *Classless
  Inter-domain Routing (CIDR)*, on prefixes and the longest match
- [RFC 3704](https://www.rfc-editor.org/rfc/rfc3704), *Ingress Filtering
  for Multihomed Networks*, on reverse-path checks
- [ip-rule(8)](https://man7.org/linux/man-pages/man8/ip-rule.8.html) and
  [ip-route(8)](https://man7.org/linux/man-pages/man8/ip-route.8.html),
  Linux's routing policy database and tables

## Related

- [NAT and connection tracking](nat-and-connection-tracking.md), what a
  router does to the addresses of what it forwards to the internet
- [Internet uplinks](internet-uplinks.md), where the default route comes
  from
- [How Linux receives a packet](how-linux-receives-a-packet.md), where the
  routing decision is made in the kernel
- [DHCP](../services/dhcp.md), which hands a host its gateway and, with
  option 121, routes of its own
