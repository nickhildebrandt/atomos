---
type: explanation
---

# DHCP

A computer that joins a network needs an address before it can say
anything on it, and it needs to know the network's prefix, its router, its
resolver and its clock. The Dynamic Host Configuration Protocol, DHCP, hands
all of that out from one server, for a limited time, to every client that
asks. This page explains how a client and a server agree on an address, how
a lease lives and ends, what the options carry, and why a network has to
protect itself from its own DHCP.

This page builds on [IPv4 and IPv6 addresses](../networking/ip-addresses.md),
[Subnets, prefixes and CIDR](../networking/subnets-and-cidr.md) and
[Ethernet, MAC addresses and ARP](../networking/ethernet-and-arp.md).

## The problem it solves

An address written into each machine by hand works until two machines are
given the same one, a laptop moves to another network, or the resolver
changes and every machine has to be visited again. DHCP moves that
knowledge into one place: the server holds a *pool* of addresses for each
network and a list of what every client is told, and a client holds nothing
but the wish to be configured.

DHCP grew out of BOOTP, a protocol of 1985 that let a diskless workstation
learn its address and where to load its system from. It keeps BOOTP's
message format and its UDP ports -- a server listens on port 67, a client
on port 68 -- and adds leases and a field of options that carries
everything else. What follows is DHCP for IPv4, RFC 2131. IPv6 configures
hosts in another way, by router advertisements and DHCPv6, and is not
described here.

## The four messages

{{#diagram dhcp-exchange}}

A client without an address cannot send to a server it does not know, and
the server cannot answer an address the client does not have yet. So the
exchange begins with broadcasts: frames every host on the link receives.

1. **DISCOVER.** The client sends from `0.0.0.0` to the broadcast address
   `255.255.255.255`. It names itself by its hardware address and,
   optionally, by a *client identifier*, and lists the options it wants.
2. **OFFER.** Every server that has an address for this client reserves one
   and offers it, with the options and the length of the lease. Several
   servers may answer; the client picks one, usually the first.
3. **REQUEST.** The client broadcasts again, now naming the server it chose
   by the *server identifier* option. Every other server sees that it lost
   and puts its offered address back into its pool. Broadcasting the
   choice is what keeps two servers from both believing they handed the
   address out.
4. **ACK.** The chosen server commits the lease and confirms it. From this
   moment the client may use the address.

A server that cannot grant what was requested, or refuses to, answers **NAK**
instead, and the client starts over. Each exchange carries a random
*transaction identifier*, `xid`, which ties the answers to their request,
since all of them are broadcasts that every client on the link sees.

Three more messages complete the protocol. A client that finds its new
address already in use sends **DECLINE**, and the server marks the address
as taken. A client that leaves sends **RELEASE**. A host with an address of
its own that wants only the options sends **INFORM**.

### Checking the address before using it

A server can hand out an address that some machine uses without asking for
it: a printer configured by hand, a device that kept its address after its
lease ran out. A careful client therefore checks before it uses the
address. It asks on the link, by ARP, whether anybody holds the address,
from the address `0.0.0.0`, so that it does not yet claim it. If anyone
answers, the client declines the lease. RFC 5227 calls this *address
conflict detection* and says how many probes to send and how long to wait.

## The life of a lease

{{#diagram dhcp-lease}}

An address is lent, never given. The lease has a length, from minutes on a
guest network to days in an office, and the client counts it from the
moment it sent the request. Two timers divide it:

- At **T1**, half the lease by default, the client *renews*: it asks the
  server that granted the lease, directly, by unicast, to extend it. A
  server that is up answers with a new ACK, and the lease starts again.
- At **T2**, seven eighths of the lease by default, the client has heard
  nothing from its own server and *rebinds*: it broadcasts the request to
  any server on the link. A second server that knows the lease may extend
  it.
- When the lease **expires** without an answer, the client stops using the
  address at once and begins again with a DISCOVER.

A client that restarts with a lease still running does not discover anew.
It asks for its old address by a REQUEST in the state *INIT-REBOOT*, and
the server confirms the address or answers NAK if the client has moved to
another network.

The timers make DHCP tolerant of a short outage: a server that is away for
less than half a lease costs its clients nothing. They also explain why a
server must keep its leases across a restart (RFC 2131, section 4.2). A
server that forgot them would hand a running client's address to another.

## Options

Everything beyond the address travels as *options*: a code, a length and a
value, one after another, after a fixed field called the magic cookie.
RFC 2132 defines most of them. The ones a network depends on:

| Code | Option | What it tells the client |
| --- | --- | --- |
| 1 | Subnet mask | the prefix of the network, so which addresses are on the link |
| 3 | Router | the gateway to send everything else to |
| 6 | Domain name server | the resolvers to ask |
| 15 | Domain name | the domain a short name is completed with |
| 42 | NTP servers | the clocks to set its own by |
| 51 | Lease time | how long the address is lent |
| 53 | Message type | DISCOVER, OFFER and the rest |
| 54 | Server identifier | which server is speaking, or was chosen |
| 55 | Parameter request list | the options the client asks for |
| 61 | Client identifier | the client's name for itself, in place of its hardware address |
| 12, 81 | Host name, client FQDN | the name the client wants to be known by |
| 121 | Classless static routes | routes to particular networks, beside the router |

A client only uses what it asked for and understands; a server only sends
what it was configured to give.

## Relays: one server for many networks

A broadcast ends at the router of its link, so a DHCP server can only hear
clients on networks it has an interface in. A *relay agent* on the router
of a network with no server of its own forwards each request to a server
elsewhere by unicast and writes its own address on that network into the
message's `giaddr` field. The server reads from `giaddr` which network the
client is on and picks the pool. RFC 3046 lets the relay add more, such as
the switch port the request came in on.

## Caveats

DHCP was designed for networks where everybody is trusted, and a network
that is not has to make up for it.

- **No authentication.** Any host on the link can answer a DISCOVER. A
  *rogue server* that answers first can name itself as the router and the
  resolver and so see, and change, everything the client sends. RFC 3118
  defines authentication for DHCP, and almost nothing implements it. The
  protection is on the network: only the router's port may send server
  messages, which a managed switch enforces as *DHCP snooping*.
- **Routes as an attack.** Option 121 puts routes into the client that win
  over its default route because they are more specific. A rogue server
  can use it to draw traffic out of a VPN tunnel in the clear (TunnelVision,
  CVE-2024-3661). A client that takes option 121 from a network it does not
  trust is exposed to it.
- **Starvation.** A server answers clients it has never seen, so a single
  host that sends DISCOVERs under thousands of invented hardware addresses
  can take every address of the pool, and the real clients get none. Only a
  limit on requests per port and per hardware address stops it, and it has
  to apply before the server reads the frame.
- **Privacy.** A client that sends its host name, its fixed hardware address
  and its last address to every network tells each of them who it is.
  RFC 7844 describes a profile for clients that do not want to be
  recognised: a random hardware address per network, no name, and only the
  options needed.
- **The lease database is state.** A server that loses it, or two servers
  that serve one pool without sharing it, hand one address to two
  clients. A pair of servers has to replicate every lease before it
  confirms it.
- **Clocks.** Lease times are durations, not dates, so a client and server
  need not agree on the time of day. A client that sleeps must still count
  the time it slept, or it uses an address that has long run out.

## Where atomos uses it

- Every network an atomos router provides has a DHCP server, ISC's Kea, and
  the names its clients ask for are taken into the network's resolver under
  rules nobody can abuse. [Add a network and a service](../../get-started/network-and-service.md)
  sets one up.
- A DHCP server answers clients before any firewall can see their frames,
  so atomos limits DHCP per port and per hardware address in XDP, before
  the network stack, as [XDP before the network stack](../../concepts/xdp-before-the-stack.md)
  and [Rate limits and floods](../../concepts/rate-limits-and-floods.md) explain.
- The two members of a router pair replicate every lease to each other, so
  that a client keeps its address when one member fails, as
  [Router pairs](../../concepts/router-pairs.md) explains.
- On a network the project does not prove to be its own, atomos's own DHCP
  client keeps to RFC 7844's anonymity profile and takes no routes from the
  server, as [The network manager](../../concepts/the-network-manager.md)
  describes.

## Specifications

- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131), *Dynamic Host
  Configuration Protocol*
- [RFC 2132](https://www.rfc-editor.org/rfc/rfc2132), *DHCP Options and
  BOOTP Vendor Extensions*
- [RFC 3046](https://www.rfc-editor.org/rfc/rfc3046), *DHCP Relay Agent
  Information Option*
- [RFC 3442](https://www.rfc-editor.org/rfc/rfc3442), *The Classless Static
  Route Option for DHCPv4*
- [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227), *IPv4 Address Conflict
  Detection*
- [RFC 7844](https://www.rfc-editor.org/rfc/rfc7844), *Anonymity Profiles
  for DHCP Clients*
- [CVE-2024-3661](https://www.cve.org/CVERecord?id=CVE-2024-3661), routes
  pushed by DHCP option 121 that lead traffic out of a VPN

## Related

- [DNS: names, resolvers and zones](dns.md), which the names of the leases
  go into
- [Time, NTP and NTS](time.md), the clocks option 42 names
- [Ethernet, MAC addresses and ARP](../networking/ethernet-and-arp.md), the
  broadcasts and probes DHCP is made of
- [Virtual addresses and VRRP](../availability/virtual-addresses-and-vrrp.md),
  how two routers share the address DHCP names as the router
