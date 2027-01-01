---
type: explanation
area: security
---

# Floods and forged senders

Every atomos machine filters some packets before the kernel keeps any
record of them. This page explains why: what a flood of connection
requests does to a machine, how a SYN proxy answers one, and how atomos
recognises a sender that lies about its address. None of it has a setting.
atomos derives all of it from what the configuration says, and `atomos
validate` lists what it derived among its decisions.

atomos speaks IPv4 inside and outside: the networks it provides, switches
or routes carry no IPv6, not even a link-local address on a bridge, and
neither does a router's line to its provider. This has one limit. An
internet line that gives the machine no public IPv4 address -- DS-Lite,
which carries IPv4 through the provider's own tunnel over IPv6 -- cannot
be reached from the internet at all. A WireGuard access or a public
service needs a line with a public IPv4 address. Where a machine joins, as
a client, a network atomos does not provide, such as a hotel's or a
home's, IPv6 is to be supported in full. The ruleset covers it as it
covers IPv4 on such a network the configuration names; one joined on the
move, a hotel's, is to be added to it while the machine is on it. The
switch that turns IPv6 on for such a link is not built yet, so IPv6 stays
off everywhere until it is.
[IPv6 on a network the machine joins](#ipv6-on-a-network-the-machine-joins)
explains how.

## The connection table

Linux's firewall remembers every conversation that passes through the
machine or ends at it, in the connection table. A reply is let in because
the table holds the request it answers. That memory is what makes a
firewall stateful, and it is also what an attacker can fill.

A TCP connection starts with a handshake of three packets: the client's
SYN, the server's SYN-ACK and the client's ACK. A server keeps a little
state for every SYN until the ACK arrives. A SYN flood sends SYNs and never
the ACK, usually from forged addresses, so that nothing ever answers. On a
plain firewall every one of those SYNs becomes an entry in the connection
table. Once the table is full, the kernel drops every new connection of
every client, the forwarded ones of a router's whole network included.

The kernel's SYN cookies protect the listening socket: it can answer
without keeping state. They do not protect the connection table, which
records the SYN before the socket sees it.

## The SYN proxy

Under a flood, atomos answers the handshake itself, in the firewall, before
anything records it. For every TCP port a network the internet reaches
into can reach, the ruleset does two things:

1. A rule that runs before the connection tracker, in the `raw` priority,
   marks a bare SYN as `notrack` once SYNs to that port come faster than
   its threshold. The table never sees such a SYN. Only a SYN for an
   address of the network it arrived on is marked. One for the machine's
   address on another network is tracked and dropped as it arrives, flood
   or not: the proxy hands a connection to the service over the loopback,
   past the check of where a packet came in.
2. The kernel's SYN proxy answers it with a SYN-ACK whose sequence number
   is a cookie: a value computed from the connection's addresses, its ports
   and a secret, which the proxy can check later without having stored
   anything.

One port is the exception: the backup's endpoint, which the firewall
accepts from the one address of the machine that pulls the backup
(see [Backups](backups.md)). A SYN forged from any other address is
dropped before the tracker records it, and one forged from that address is
held to its sender's ceiling, so a flood fills no table there either; a
proxy would only answer forgers with cookies that nothing after it lets
through.

A real client answers the cookie with an ACK. The proxy checks the cookie,
and only then opens the connection to the service, over the loopback, and
joins the two halves. A forged sender never sees the SYN-ACK, so it never
answers, and its SYN leaves no trace.

{{#diagram the-syn-proxy}}

The proxy's SYN-ACK offers a window of 0: it cannot take data before the
service has accepted the connection. That is the mark the claim
`firewall:synproxy` looks for from outside, under a flood of its own; the
test then counts the machine's connection table before and after another
flood, and holds the rise to what the thresholds below allow. The proxy
also announces a segment size, 1380 bytes, and the window scale the service
itself announces, 7. It has to announce the segment size before it knows
the path, and a segment too large for the path is lost until path MTU
discovery finds out, which a firewall in the way may never let it. 1380
bytes fit a path through a WireGuard tunnel of its default MTU, the
narrowest a client commonly comes over, and so a PPPoE session (1452),
DS-Lite's tunnel (1420) and a cloud's overlay network (1410) as well; the
few per cent it costs are paid under a flood alone.

Measured in network namespaces on Debian 13's kernel, 100,000 forged SYNs
left no entry in the table and 25 MiB less memory taken; without the proxy,
each of them was an entry.

### Only under pressure, and why

A cookie has room for little. The proxy keeps the client's window scale,
selective acknowledgements (SACK) and ECN in the timestamp it sends back,
so a client that sends no TCP timestamp loses all three. Windows sends none
by default. Without window scaling, a connection's window stops at 64 KiB,
which caps one connection at about 17 Mbit/s over a path of 30 ms, whatever
the line.

So the proxy answers only while a port is under pressure. Each public port
has a threshold of SYNs a second. Below it, a SYN is tracked like any
other, the service answers it itself, and the client keeps every option it
offered. Past it, the proxy answers, and a client without timestamps pays
that cost for as long as the flood lasts. An oracle shows both: a
client with timestamps switched off agrees window scaling and SACK under
no flood, and neither under one.

The threshold is derived, not chosen. A SYN that is tracked and never
completed keeps its entry for at most two minutes, the tracker's
`syn_sent` timeout. atomos lets the SYNs below every threshold of a machine
together hold at most a sixteenth of its connection table, as much as one
client's forwarded connections may hold of it. The table's size is the
machine's own (below), so `atomos-connection-table`, a unit's program,
works the thresholds out at every start, as it works out the table, and
writes them to a file the ruleset includes:

```text
threshold = table / 16 / 120 s / public TCP ports, never below 1
          = 68 SYNs a second for one port on the least table, 131,072
            entries; 34 for two
          = 349 for one port on a router of 4 GiB, 671,088 entries
```

**The ceiling.** A public service that takes more new connections a second
than its threshold, honestly and all the time, is answered by the proxy all
the time: its clients that send no timestamp lose window scaling and SACK
whether a flood comes or not. It is never refused. The ceiling grows with
the machine's memory; a service that needs more is one to put on a machine
with more of it, and the risk analysis names a port the internet reaches.

### What the proxy needs of the machine

- **No connection taken up in its middle.** The tracker normally adopts a
  connection whose start it did not see. It would adopt the client's answer
  to a cookie too, and the proxy would never see it. Where a port is
  proxied, atomos sets `nf_conntrack_tcp_loose` to 0. The cost: a
  connection the tracker has forgotten is not picked up again. So nothing
  global shortens how long the tracker remembers an idle connection: a
  connection the machine routes between its networks or over a link, or
  one to the machine itself, keeps the kernel's five days. Only a
  connection the machine translates, out of an uplink, is given a shorter
  timeout as it is first translated: two hours and four minutes, the least RFC 5382
  allows a translator and longer than TCP's keepalive. Such a connection,
  idle without keepalive for longer, ends, as it would behind any
  translator. Elsewhere the kernel keeps adopting connections.
- **The service's own window scale.** The proxy announces a scale and does
  not rewrite the one the service then uses, so the two have to agree.
  Linux derives a listening socket's scale from the larger of the most
  receive buffer TCP may use (`tcp_rmem`) and the most a program may ask
  for (`rmem_max`). atomos writes both, as Linux's own defaults, on a
  machine with a proxied port, and derives the proxy's scale from the same
  numbers: 6 MiB, scale 7. A service that sets its own receive buffer with
  `SO_RCVBUF` announces a lower scale; its clients would then send more
  than it has room for. The claim `firewall:window_scale` asks the running
  machine: a SYN under no flood is answered by the service itself, with the
  proxy's scale.

## Tunnel ports kept from the tracker

A WireGuard port on a network the internet reaches into is a UDP port,
and the tracker would make an entry for every forged datagram sent to it,
each unreplied. atomos keeps such a port from the tracker altogether, both
ways. WireGuard guards itself: once the device is under load, a handshake
costs the sender a cookie that proves its address, and each sender's
handshakes are limited. The ruleset's own ceiling for each address reads the
type of WireGuard's message instead of the connection. It counts the
handshakes an address begins until WireGuard has answered it, and from then
on the answers WireGuard sends it. The cookies WireGuard sends to an address
are counted apart from both, at the same ceiling, so that a forger who has
them sent to a peer is held to it and uses up none of the peer's answers.

Four things remain. Under load, a forger who knows the machine's public key
can use up the cookies due to a peer's address, and the peer may wait for
one while the forging lasts. Where the list of addresses counted for cookies
is full, which takes 65,535 addresses within ten minutes, the cookies to a
new address go uncounted. Somebody who holds one peer's key, behind an
address several peers share, can use up the answers of the others there. And
on the services over TCP, where the list of addresses counted for the
handshakes they begin is full, a new address passes that guard uncounted.

## Counting only real senders

atomos limits how many connections one sender may open to a service each
second. A limit counted per sender is the right shape, but on a network the
internet reaches into, the sender's address can be forged: a flood from a
million forged addresses fills the set that counts them.

Behind the SYN proxy, atomos counts a sender where the checked handshake
reaches the service, on the loopback. Only senders that answered the cookie
are counted, so forged addresses never enter the set and never use up a
real client's allowance.

## Reverse-path filtering

A packet's source address says where it came from, and the interface it
arrived on says where it came from too. Reverse-path filtering compares the
two: the firewall asks the routing table which interface it would use to
answer the source. When the answer is not the interface the packet arrived
on, the packet is forged, and the firewall drops it before the connection
tracker sees it.

This keeps a client on one network from making the machine answer into
another, and an internet sender from passing as an inside one. The rule
uses the kernel's own route lookup (`fib`). On a WireGuard tunnel the check
is loose: a tunnel's peers are routed asymmetrically by its nature, so
there the firewall only asks whether any route leads to the source.

### Several uplinks

A machine that goes out by fibre first and by LTE when the fibre fails has
one default route at a time, and a plain lookup of an internet sender
answers "fibre" whichever uplink the packet came by. Strict filtering
would then drop everything that arrives by LTE from the internet while the
fibre is up, and an answer to what did arrive would leave by the fibre,
from LTE's address, where the fibre's provider drops it.

So each uplink of several keeps its routes in a routing table of its own,
and the firewall marks what belongs to one with that table's number:

```text
  arrives by lte ------> marked 1002 --> lookup asks table 1002: lte
                                            (checked, mark taken off)
  sent from lte's address --> marked 1002 --> routed by table 1002:
                                                 leaves by lte
  anything else --------> main (the networks it serves), then the
                          uplinks' tables in their order: fibre while
                          its link is up, lte when it is not
```

A packet that arrives by an uplink is marked for the reverse-path check
alone. What the machine sends from its address on an uplink is marked as
it leaves, whatever sends it: a service's answer, the SYN proxy's, the
kernel's own. The address is learnt from what arrives asking for it, as a
uplink that is handed an address may be handed another.

## Bogons

Some addresses never send anything on the internet: the private ranges, the
shared address space of carrier-grade NAT, the loopback, the documentation
ranges and the others IANA's special-purpose registries list as not
globally reachable (RFC 6890). A packet from one of them that arrives
from the internet is a forgery, or a leak from a network that should not
reach it. These addresses are bogons.

On a network the internet reaches into, atomos refuses a new conversation
from a bogon. The list is fixed and comes from the registries themselves,
not from a feed: a feed that stops updating comes to block address space
that has since been allocated. A test holds the list to a dated copy of
each registry, which is refreshed when IANA updates it.

The filter stands in the `input` chain, after the connection tracker, and
not before it. That is deliberate: its second limit below needs the
tracker's verdict that a conversation is new, and a flood of forged bogons is a
flood of SYNs, whose entries the SYN proxy already keeps out of the table.

The filter has two limits, both on purpose:

- **It refuses only new conversations.** A reply passes, because the
  machine asked for it: a bridged modem answering from 192.168.100.1, a
  provider's gateway that has a private address renewing a lease, a router
  inside a provider's network reporting an error from a private address
  (RFC 6752).
- **It steps aside where the machine's own address is a bogon.** A machine
  whose address on that network is itself special-purpose stands in a
  private realm, such as a provider's own access network or a laboratory,
  and the other addresses there are its neighbours.

## IPv6 on a network the machine joins

A laptop in a hotel or at a friend's home joins a network somebody else
runs, and many such networks hand out IPv6 addresses. atomos is to take
part in IPv6 there, once the switch that turns it on for such a link is
built. Its firewall is ready for it, and treats IPv6 exactly as it treats
IPv4: nothing new comes in, an opening on that network is the same opening
over both families, narrowed alike -- to the network's own addresses over
IPv4 and to its link's neighbours over IPv6 -- and nothing crosses between
networks. One rule of
the configuration decides where this is: a network somebody else runs
(`role: consumer`) and no other machine of the project either, which no
route of the machine leads from or to, which the internet does not reach
into, and which is no PPPoE session. Everywhere else the ruleset drops
IPv6 before the kernel reassembles its fragments, and so before the
connection tracker sees it, whatever an interface's own switch says. A
machine where no link can ever take IPv6 -- a router, a server of
networks, a switch -- carries that one drop and no other rule of IPv6's.

IPv6 needs a few messages that IPv4 does without, and RFC 4890 lists the
ones a host must not drop. atomos accepts those a host acts on, each only
from the link itself, which the message proves by the hop limit it
arrives with: a router never forwards a packet with the hop limit 255 it
was sent with.

| Message | Accepted | Why |
| --- | --- | --- |
| Router Advertisement | From a link-local address, hop limit 255 | The network's router, its prefix and its resolvers (RFC 4861 6.1.2) |
| Neighbor Solicitation and Advertisement | Hop limit 255 | How a neighbour's hardware address is found, and how a taken address is detected (RFC 4861 7.1) |
| Multicast Listener Query | From a link-local address, hop limit 1 | Switches deliver the groups SLAAC needs only to hosts that report them (RFC 3810) |
| Destination Unreachable, Packet Too Big, Time Exceeded, Parameter Problem | As part of a conversation the machine has | Path MTU discovery and error reporting; an error about no conversation is a forgery |
| Echo Request | No | RFC 4890 recommends answering it. atomos answers no echo on a network it does not serve, over IPv4 or IPv6, so that the two families behave alike |
| Redirect | No | A redirect is a route any neighbour could forge. No conversation begins with one, so the connection tracker already drops it as invalid |
| Everything else | No, counted | What a host does not act on |

The bogon filter has an IPv6 twin: a new conversation to the machine's
global address from a unique-local, link-local or other address that no
internet sender has is refused. Its list comes from IANA's IPv6
special-purpose registry, held to a dated copy, plus all address space
outside the global unicast block `2000::/3`.

Two rules of IPv4's are not repeated, because the kernel already does what
they do. Linux drops an IPv6 packet from the loopback address or from a
multicast address as soon as it arrives on a network card, before any
firewall rule sees it, and counts it as a header error.

The links IPv6 is taken on are one set in the ruleset, written with the
networks the configuration names. A hotel Wi-Fi joined on the move is to
be added to that set while the machine is on it, by the one program that
owns the ruleset, once atomos has learnt that the network is foreign;
until then it works over IPv4 alone. A DHCPv6 server's answer waits for
atomos's own DHCPv6 client, which opens for it.

## The order of the filters

The diagram shows where each filter stands on the way of a packet through
an atomos machine. Everything before the connection tracker costs a flood
nothing it can fill.

```text
   a packet arrives on an interface
                 |
                 v
 +-------------------------------------------------+
 | fragments (priority -450, before reassembly)    |
 |   a fragment for this machine on a network      |
 |   where nothing it runs or translates needs one |
 |   (none where the internet reaches a TCP port)  |
 +-------------------------------------------------+
                 |
                 v   the kernel reassembles fragments (-400)
 +-------------------------------------------------+
 | early (priority raw, -300)                      |
 |   sources no packet has: loopback, multicast    |
 |   TCP flags no stack sends                      |
 |   reverse path: strict, loose on a tunnel,      |
 |   by the way out it arrived by                  |
 |   a SYN to a public port above its threshold,   |
 |   and WireGuard: kept from the tracker          |
 +-------------------------------------------------+
                 |
                 v   the connection tracker (-200)
 +-------------------------------------------------+
 | input (priority filter, 0)                      |
 |   a new conversation from a bogon               |
 |   the SYN proxy: cookie sent, answer checked    |
 |   each sender's ceiling, real senders only      |
 |   established and related accepted, rest by     |
 |   what the configuration opens                  |
 +-------------------------------------------------+
                 |
                 v
          the service
```

The kernel's own reverse-path setting, `rp_filter`, is off. The early
chain makes the same check, by the same route lookup, before the
connection tracker; the kernel's would look every forwarded packet's route
up a second time. The CIS benchmark asks for `rp_filter`; the check it
stands for is the firewall's, and the claims `firewall:unspoofed` show it
from outside with nothing else left to drop the forged packet.

A fragment the machine cannot need is dropped before reassembly. A network
where the internet reaches a TCP port is never such a network: a client
whose path clears the don't-fragment bit sends fragments, and dropping them
would cut it off without a word.

## What no filter can do

A flood larger than the line fills the line before it reaches the machine.
At 500 Mbit/s, the smallest frames arrive at about 740,000 a second, and
nothing a router does on its side of the line takes a larger flood away.
Only the provider, or a scrubbing service in front of it, can. atomos
filters what fits through the line, and filters it cheaply enough that the
line stays the limit.

atomos does not ban senders automatically, whether for port scans or from
its logs. A ban triggered by packets can be triggered with forged senders,
and would then lock out a partner's address. A closed port already tells a
scanner nothing.

## Related

- [Closed by default](closed-by-default.md)
- [Security model and hardening](security-model.md)
- [Expectations and claims](expectations-and-claims.md)
