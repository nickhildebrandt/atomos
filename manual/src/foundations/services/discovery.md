---
type: explanation
---

# Discovery across networks: mDNS and SSDP

A printer, a scanner, a media server or a screen to cast to is rarely typed
in by its address: a laptop asks the network who is there, and the device
answers. Two protocols do this on almost every local network, multicast DNS
with DNS-SD, and SSDP. Both are built for one link and stop at the first
router. This page explains how they work, why they do not cross from one
network to another, and how a reflector on the router lets them cross --
everywhere, as the common reflectors do, or exactly as far as a device may
reach what is announced.

This page builds on [DNS: names, resolvers and zones](dns.md), [TCP, UDP
and ports](../networking/tcp-and-udp.md) and [Packet filtering and
nftables](../networking/packet-filtering.md).

## Multicast DNS and DNS-SD

Multicast DNS (RFC 6762) is DNS without a server. A question is sent to
the group address `224.0.0.251`, port 5353, which every device on the link
listens to, and whoever owns the name answers to the same group, so that
every device's cache learns it at once. Names end in `.local`.

DNS-SD (RFC 6763) describes services with four ordinary records:

| Record | Owner | Says |
| --- | --- | --- |
| PTR | `_ipp._tcp.local` | there is an instance `Laser._ipp._tcp.local` of the service "IPP over TCP" |
| SRV | `Laser._ipp._tcp.local` | it is at the host `laser.local`, port 631 |
| TXT | `Laser._ipp._tcp.local` | its details, such as the model and the paper sizes |
| A | `laser.local` | the host's address, `10.0.2.5` |

A browsing laptop asks for the PTR records of `_ipp._tcp.local` and reads
the rest from the answer. A device also announces its records unasked when
it starts, and says goodbye when it leaves: the same records with a time to
live of 0. A record whose class has its top bit set -- the cache-flush
bit -- replaces whatever the listener held for that name and type. A question
from an ordinary resolver's own port, a *legacy* query, is answered by
unicast to that port, with its identifier echoed and short times to live.

## SSDP

SSDP, the discovery part of UPnP Device Architecture 2.0, sends HTTP-shaped
messages over UDP to the group `239.255.255.250`, port 1900. A device
announces itself with `NOTIFY` (`ssdp:alive`, later `ssdp:byebye`), naming
in `LOCATION` the URL of its description, for example
`http://10.0.2.7:8200/rootDesc.xml`. A control point searches with
`M-SEARCH`, and each matching device answers it by unicast with the same
`LOCATION`. Everything after discovery goes to that URL.

## Why neither crosses a router

Both groups are link-local: a router forwards no packet sent to them, and
mDNS packets carry a hop limit meant for one link. A device on one network
is therefore never found from another, even where a firewall lets the
other network use it. The same holds within one network whose clients are
kept apart -- each reaches the router and no other client: a laptop's
question reaches the router and no printer beside it.

## Reflection

A *reflector* on the router listens on several networks and re-sends what
it hears on one into the others, from its own address there. The common
reflectors copy everything everywhere. That makes every device of every
network visible on all of them, including what nobody there may reach: a
camera's web interface announced into a guest network, a laptop's file
sharing announced into the printers' network. An announcement is an
invitation, and a list of what to attack.

The stricter rule is that **a device sees an announcement only where it
may reach what is announced**. A reflector that follows it needs, for each
pair of an announcing network and a listening one, what the listener may
reach of the announcer -- the same allowances the firewall is written from:

- a route that lets `office` reach `printers` on TCP port 631 lets `office`
  see what the printers announce at port 631, and nothing else of them;
- within a network whose clients are kept apart, its clients see the
  services of the servers they may reach, and no other client's;
- nothing is reflected the other way unless the other way is allowed too.

{{#diagram discovery-reflection}}

For multicast DNS the rule is applied record by record. An SRV record
passes where its host's address and its port are allowed; the PTR and TXT
of its instance pass with it; an A record passes only for such a host.
Records keep their time to live and their cache-flush bit, so that the
listener's cache behaves as it would beside the announcer, and a goodbye
passes where its record passed, from the device that said it. One
exception guards the listener's own names: multicast DNS settles two
devices wanting one name by probing (RFC 6762 section 8), and a probe is
never reflected, so a name a responder on the listener has claimed is
never passed into it from another network -- else a device elsewhere could
flush the listener's caches and take the name over. Where an allowance
names one machine, only what that machine says of itself passes: another
device cannot announce on its behalf. Questions go the other way, re-sent
as the router's own plain queries, so that the answers come to the
router's group and are judged like an announcement. A legacy query is
answered by the reflector itself, by unicast, from what it passed. Within
a network whose clients are kept apart, a question is never sent back to
the group, where every other client would hear it: the router asks the
network's machines by unicast and hands their answers to the asker alone.

For SSDP the rule is applied to `LOCATION`: an announcement passes where
its address and TCP port are allowed, and the answers to a search come
back to the asker under the same condition; within a network kept apart, a
search is asked of its machines by unicast, never of the group.

## Caveats

- **What a reflector re-sends, it vouches for.** Its packets come from the
  router's address, and a listener cannot tell them from the router's own.
  A reflector that copies everything hands every device the map of every
  network.
- **Loops.** Two reflectors on one link, or one that hears its own packets,
  pass an announcement back and forth until something limits them. A
  reflector has to recognise every reflector's address on the link and
  never re-send what came from one.
- **Floods.** Multicast reaches every device, and a reflector multiplies a
  sender's packets by the networks it re-sends into. A reflector without a
  budget per sender and per network turns one chatty or hostile device
  into a flood on every network, and one without a bound on what it
  remembers runs out of memory.
- **Port mapping.** An Internet Gateway Device announces, over SSDP, a
  service that lets any device ask the router to open its firewall. Passed
  into another network -- by any of its announcements, its root device's
  included -- it invites that network's devices to do so.
- **Addresses known later.** An SRV record names a host, and the host's
  address may come in a later message. A reflector that judges by address
  holds the service back until it has heard the address.
- **IPv6.** Both protocols have IPv6 groups as well, `ff02::fb` and
  `ff02::c`, which a reflector serves separately or not at all.

## Where atomos uses it

- An atomos router reflects multicast DNS and SSDP by the stricter rule,
  computed when the image is built from the same allowances as its
  firewall, by a program of its own with no capabilities. It passes no
  Internet Gateway Device and no IPv6, and holds each sender to a budget,
  as [Rate limits and floods](../../concepts/rate-limits-and-floods.md)
  explains for every service. What a network's clients may reach is
  described in [Closed by default](../../concepts/closed-by-default.md)
  (planned).
- The two members of a router pair each reflect, and each knows the other's
  addresses, so that nothing loops between them; [Router
  pairs](../../concepts/router-pairs.md) describes the pair.

## Specifications

### IETF

- [RFC 6762](https://www.rfc-editor.org/rfc/rfc6762), *Multicast DNS*
- [RFC 6763](https://www.rfc-editor.org/rfc/rfc6763), *DNS-Based Service
  Discovery*

### OCF

- [UPnP Device Architecture 2.0](https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf),
  *UPnP Device Architecture 2.0*
- [InternetGatewayDevice:2](https://openconnectivity.org/upnp-specs/UPnP-gw-InternetGatewayDevice-v2-Device.pdf),
  *InternetGatewayDevice:2 Device Template Version 1.01*

## Related

- [DNS: names, resolvers and zones](dns.md), the records multicast DNS is
  made of
- [DHCP](dhcp.md), the other service a client finds by broadcast on its
  link
- [Packet filtering and nftables](../networking/packet-filtering.md), where
  the allowances a reflector follows are written
