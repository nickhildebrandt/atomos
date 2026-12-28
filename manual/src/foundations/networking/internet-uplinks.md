---
type: explanation
---

# Internet uplinks

A network reaches the internet through a line bought from a provider, and
what that line hands over differs from one provider to the next: an
address by DHCP, a session that has to log in, a private address shared
with other customers, or IPv4 carried inside IPv6. Each of these decides
whether the network can be reached from outside, how large its packets may
be and how often its address changes. This page explains what a provider's
line delivers, how PPPoE logs in, what carrier-grade NAT and DS-Lite are,
how a changing address is kept under a fixed name, and what to expect of
several lines.

This page builds on [Routing and gateways](routing.md),
[NAT and connection tracking](nat-and-connection-tracking.md) and
[TCP, UDP and ports](tcp-and-udp.md).

## What a line delivers

Whatever the medium, DSL over a telephone pair, DOCSIS over a cable
television network, fibre, or a mobile network, a box at the customer's
end turns it into Ethernet: a modem, or on fibre an *optical network
terminal*. Behind that box the line is a network like any other, and the
provider decides four things about it:

- **How the router gets its address.** On cable and many fibre lines by
  DHCP; on most DSL and many fibre lines in Europe by a PPPoE session that
  logs in with a user name and a password; on business lines sometimes as
  a static address written into the router.
- **What kind of address it is.** A *public* IPv4 address that the
  internet can reach; a *shared* one behind the provider's own translator;
  or none at all, with IPv4 tunnelled over IPv6.
- **Whether the address stays.** A static address stays; a dynamic one
  changes when the session or the lease ends, on some lines every day.
- **Which VLAN carries it.** Many providers send their service tagged
  with a VLAN identifier the router has to use; a well-known example is
  tag 7 on Deutsche Telekom's DSL and fibre lines.

## A session that logs in, PPPoE

{{#diagram internet-uplinks-pppoe}}

The *Point-to-Point Protocol*, PPP, was made for dial-up lines: two ends
agree on a link, one proves who it is, and the other hands it an address.
*PPP over Ethernet*, RFC 2516, carries the same over an Ethernet link to
the provider's *access concentrator*, so that a provider can bill and
configure each customer by login. It has two stages:

1. **Discovery.** The router broadcasts a **PADI**, an initiation, and
   every concentrator willing to serve it answers with a **PADO**, an offer.
   The router asks the one it chose with a **PADR**, a request, and the
   concentrator confirms with a **PADS**, which carries a *session
   identifier*. A **PADT** ends the session from either side.
2. **The session.** Inside it, PPP runs its own protocols. LCP agrees the
   link and its size, an authentication protocol proves the account, and
   IPCP hands the router its IPv4 address and the provider's resolvers.

The *authentication* is usually PAP or CHAP. PAP sends the password itself
to the concentrator. CHAP sends only an answer to a random challenge,
computed with MD5 over the password, so the password does not cross the
line; MD5 is weak by today's standards, but the answer protects the
password better than PAP's plain text. Older methods such as MS-CHAPv1 and
EAP-MD5 are broken.

PPPoE's header and PPP's take 8 bytes of every frame, so the session's MTU
is 1492 bytes instead of 1500. Some providers end every session after a
fixed time, often 24 hours, and the router has to log in again; the
address usually changes, and every connection that ran over the old one
breaks.

## Carrier-grade NAT

Providers without enough IPv4 addresses for all their customers translate
a second time, in their own network: each customer's router gets an
address from `100.64.0.0/10`, the range RFC 6598 sets apart for this, and
the provider's translator shares a few public addresses among many
customers. This is *carrier-grade NAT*, CGNAT. Everything from inside still
works as a client. Nothing from outside can reach the customer, because the
provider's translator has no forward for it, and the customer cannot make
one.

## IPv4 carried over IPv6, DS-Lite

{{#diagram internet-uplinks-ds-lite}}

*Dual-Stack Lite*, RFC 6333, is how many cable and fibre providers offer
IPv4 on a network that is IPv6 inside. The customer's line has IPv6 alone.
A part of the customer's router, the *B4* (basic bridging broadband
element), puts every IPv4 packet inside an IPv6 packet and sends it to the
provider's *AFTR* (address family transition router), which takes the
IPv4 packet out and translates it to a shared public address, as a
carrier-grade translator does. The customer's own router does not
translate IPv4 at all; the AFTR does it once for everybody.

The consequences: the customer's IPv4 has no public address, so nothing on
the internet can open an IPv4 connection to it, and the IPv6 header costs
40 bytes of every packet, which leaves an MTU of 1460 inside the tunnel.
What the network offers to the internet, it can offer only over IPv6, or
through a service outside that relays to it.

## A changing address, a fixed name

A network that offers a service needs a name that leads to its current
address. *Dynamic DNS* updates a record whenever the address changes. Two
protocols do it:

- **RFC 2136**, the DNS `UPDATE` message, sent to the zone's primary server
  and authenticated with a key the two share (TSIG, RFC 8945). TSIG proves
  who sent an update but hides nothing of it; carried over DNS over TLS (RFC
  7858), as atomos sends it, the update and the question that finds the zone
  are private too, and the server proves its name by its certificate.
- **dyndns2**, a plain HTTPS request with an account and a password, which
  DynDNS introduced and most providers of dynamic names took up. It has no
  RFC.

Between the change and the update, and for as long as resolvers keep the
old record cached, the name leads to an address the network no longer has.
A short time to live on the record keeps that window small.

## Several lines

A router with two lines, fibre and mobile for instance, can use the
second when the first fails, as [Routing and gateways](routing.md)
explains. Each line has its own address, so a change of lines is a change
of address: translated connections end, and a name has to be updated.
Clients notice a short interruption, never nothing.

## Caveats

- **A shared or tunnelled IPv4 address cannot be reached.** Behind
  carrier-grade NAT or DS-Lite, a service, a VPN endpoint or a remote
  administration on IPv4 needs another line, a public address the provider
  sells, or a relay outside.
- **A provider's router in front translates too.** A router behind the
  provider's own router is behind two translators; ports have to be
  forwarded on both, and the provider's box is a firewall nobody here
  controls.
- **Forced reconnections break connections.** A session ended by the
  provider takes the address with it; long downloads, calls and VPN
  tunnels have to start again.
- **A line that drops leaves a resolver doubting.** A resolver whose
  servers did not answer while the line was down learns that they are
  gone, and may go on believing it once the line is back. By default
  Unbound asks them nothing for up to fifteen minutes and fails every
  name meanwhile. A modem that keeps its link while the line behind it is
  dead says nothing of either moment.
- **The MTU of the line is smaller than Ethernet's** on PPPoE and DS-Lite.
  Where path MTU discovery fails, large packets disappear, see
  [TCP, UDP and ports](tcp-and-udp.md).
- **Credentials cross the line.** PAP shows the password to the
  concentrator and to anything between; CHAP depends on MD5.
- **Dynamic names lag.** Updates can be rate-limited by the provider of the
  name, and cached records outlive the address.

## Where atomos uses it

- A network says what the internet is to it: not behind it, behind it and
  not reaching in (somebody else's router translates), or reaching in, such
  as a PPPoE session or a public address. atomos derives its firewall and
  its routes from that.
- A network with a `pppoe` block dials its address with the account the
  vault holds, and proves it by CHAP alone. PAP is admitted beside it only
  where the network writes `authentication: pap` and the configuration
  acknowledges the warning `pppoe-password-in-the-clear` for it.
  MS-CHAPv1, EAP-MD5 and MS-CHAPv2 are refused always. A PPPoE
  client of atomos's own, which renews a session at the best moment
  instead of waiting for the provider's disconnection, is planned.
- With PAP admitted, the two PPPoE clients answer a concentrator that asks
  for PAP first differently. NetworkManager's pppd, which dials every
  session today, agrees to PAP at once. atomos's own client declines PAP
  once and suggests CHAP, and agrees to PAP only when the concentrator asks
  for it again, so that a concentrator that takes either gets CHAP. The
  difference ends when atomos's own client replaces pppd.
- atomos speaks IPv4 alone, inside and outside: on the networks it
  provides and on its uplinks. A DS-Lite tunnel runs over IPv6, so an
  atomos machine cannot be the tunnel's end itself; on such a line it is
  behind a router that is, and an uplink without a public IPv4 address
  cannot be reached from the internet at all, as [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  states.
- Several lines are ordered by their priority, each with a table of its
  own, and the machine fails over and back by itself.
  [Use several uplinks](../../guides/networking/use-several-uplinks.md), a
  guide still planned, is to show how.
- A line that drops and returns leaves the machine's resolver answering
  within seconds, as Unbound keeps asking a server it counts out of
  reach, one question every 13 seconds at most. Measured, the first right
  answer came within a second of a minute's outage, and within 16 seconds
  where the resolvers themselves had refused every connection all along.
  atomos's
  own Network Manager, once it runs the machine's uplinks, is to tell
  Unbound the moment one is up again, or is handed another network's
  address, to forget what it learnt while it was gone; NetworkManager, which runs them today, tells it nothing.
- `atomos-dyndns` keeps the project's domain pointing at the line's
  address, by dyndns2 or RFC 2136 with TSIG, never more than once a minute.
  [Keep a dynamic DNS name](../../guides/networking/keep-a-dynamic-dns-name.md),
  a guide still planned, is to show how.

## Specifications

- [RFC 2516](https://www.rfc-editor.org/rfc/rfc2516), *A Method for
  Transmitting PPP Over Ethernet (PPPoE)*
- [RFC 1661](https://www.rfc-editor.org/rfc/rfc1661), *The Point-to-Point
  Protocol (PPP)*, and [RFC 1332](https://www.rfc-editor.org/rfc/rfc1332),
  *The PPP Internet Protocol Control Protocol (IPCP)*
- [RFC 1994](https://www.rfc-editor.org/rfc/rfc1994), *PPP Challenge
  Handshake Authentication Protocol (CHAP)*
- [RFC 4638](https://www.rfc-editor.org/rfc/rfc4638), *Accommodating a
  Maximum Transit Unit/Maximum Receive Unit (MTU/MRU) Greater Than 1492 in
  PPPoE*
- [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598), *IANA-Reserved IPv4
  Prefix for Shared Address Space*
- [RFC 6333](https://www.rfc-editor.org/rfc/rfc6333), *Dual-Stack Lite
  Broadband Deployments Following IPv4 Exhaustion*
- [RFC 2136](https://www.rfc-editor.org/rfc/rfc2136), *Dynamic Updates in
  the Domain Name System (DNS UPDATE)*, and
  [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945), *Secret Key
  Transaction Authentication for DNS (TSIG)*
- [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858), *Specification for
  DNS over Transport Layer Security (TLS)*

## Related

- [Routing and gateways](routing.md), how a router chooses among its lines
- [NAT and connection tracking](nat-and-connection-tracking.md), the
  translation a router and a provider do
- [VLANs, tags and trunks](vlans.md), the tag a provider may require
- [DNS: names, resolvers and zones](../services/dns.md), what a dynamic
  name is kept in
- [Tunnels and WireGuard](tunnels-and-wireguard.md), which needs a line
  the internet can reach
