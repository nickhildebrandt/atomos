---
type: explanation
area: networking
---

# Rate limits and floods

Every service atomos opens to a network answers each client only so often.
A client that asks faster, by mistake or on purpose, is dropped before it
takes the service's time from everyone else. Nobody has to switch this on:
the limits are on from the first build. This page explains where a packet
meets those limits on its way in, why the order matters, and what no
setting on a machine can stop.

## The way in

Linux hands a packet that arrives to several places in a fixed order, and a
filter can only drop what has not yet been handed on. The diagram follows a
packet from the network interface to the service's socket, in the order
Linux 6.12 runs each step.

{{#diagram rate-limits-and-floods}}

## A ceiling per client

The firewall, nftables, counts each client by its address, and for DHCP by
its MAC address, and drops what goes over a ceiling. Each service atomos opens
has one:

| Service | Ceiling per client |
| --- | --- |
| DNS | 200 queries a second, bursts of 100 |
| DHCP | 60 requests a minute, by MAC address |
| NTP | 60 a minute, bursts of 8 |
| SSH | 30 new connections a minute |
| WireGuard | 30 new flows a minute |

A client may keep 8192 connections through a router at once, and open 256 new
ones a second. The firewall checks the ceilings before it lets an established
connection through, so a client cannot get past a ceiling by keeping a
connection open.

Connection tracking drops a packet that belongs to no connection it knows,
and the kernel answers a flood of TCP connection requests with SYN cookies:
it keeps no state for a request until the client proves, with the cookie,
that it can receive at the address it claims.

## Why the order matters

A packet socket, which a DHCP server opens to see clients that have no
address yet, receives a copy of each frame before tc and nftables ingress
filters run. atomos measured this on Linux 6.12: a frame those filters drop
still reaches the DHCP server. The firewall's DHCP ceiling therefore does
not limit the requests the server reads.

The only filter that runs before the packet sockets is XDP, a program the
network driver runs on each frame as it arrives. atomos is to load one on
every interface its DHCP server listens on, with a ceiling per port, per MAC
address and in total, and only ever stricter than the firewall. It is planned;
until it is built, no ceiling limits the requests a DHCP server reads.

## What no setting stops

- **A flood larger than the line** fills the link before a single filter on
  the machine sees it. Only the provider upstream can drop it.
- **A filter costs work too.** Dropping a packet in the firewall is cheaper
  than answering it, not free; XDP in a driver that lacks it runs at about the
  cost of nftables.
- **Forged sources fill the counters.** Where the list of clients counted
  from the internet is full, the firewall stops counting new ones rather than
  refusing them, so that forged addresses cannot shut a public service for
  everyone.

## Related

- [Closed by default](closed-by-default.md)
- [Security model and hardening](security-model.md)
- [Define networks and VLANs](../guides/networking/define-networks-and-vlans.md)
- [Expose a service](../guides/services/expose-a-service.md)
