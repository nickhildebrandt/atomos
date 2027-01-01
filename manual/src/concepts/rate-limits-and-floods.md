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
has one, and no service can be opened without one: the limit is part of what
an opening is. WireGuard keeps one of its own beside it, in the kernel. The
table is generated from the code the firewall writes its rules from:

| Service | Ports | Counted per | Ceiling per source | Why this number |
| --- | --- | --- | --- | --- |
| DNS, the resolver | `udp/53` | address, every packet | 200 a second, 100 at once | several times a browser opening a page of fifty hosts, two orders of magnitude below what a reflection attack needs |
| DNS over TCP | `tcp/53` | address, every connection, once its handshake completed | 200 a second, 100 at once | the resolver's own ceiling, counted by connection: a question over TCP is a handshake and several packets |
| DNS over TLS | `tcp/853` | address, every connection, once its handshake completed | 200 a second, 100 at once | the resolver's own ceiling, counted by connection: a client keeps one open and asks over it, and a new one costs the resolver a handshake |
| DHCP | `udp/67` | hardware address, every request | 60 a minute, 5 at once | a machine rebooting in a loop is still served, and nowhere near what exhausting a pool takes |
| NTP, the clock | `udp/123` | address, every packet | 60 a minute, 8 at once | sixty times a client's most eager poll, with the burst of a client starting up (iburst) |
| NTS key exchange | `tcp/4460` | address, every connection, once its handshake completed | 600 a minute, 32 at once | the clients of an address many share, all starting at once, still served; each exchange is a TLS handshake a flood pays for |
| SSH | `tcp/22` | address, every connection, once its handshake completed | 600 a minute, 32 at once | twenty people behind one address, starting at once, untouched; a guessing run still held far below anything it could use |
| Pushed versions | `tcp/7443` | address, every connection, once its handshake completed | 600 a minute, 32 at once | a report every quarter of a minute while a push waits, never a flood |
| Backup endpoint | `tcp/2022` | address, every connection, once its handshake completed | 30 a minute, 5 at once | a pull is a connection, a dataset and a few listings, from the one address the endpoint admits |
| DHCP failover of a router pair | `tcp/8001` | address, every connection, once its handshake completed | 120 a minute, 30 at once | twice the partner's heartbeats while this member's server is down, and every thread's connection at once when it is back (measurement 0114) |
| WireGuard access | `udp/<port>`: the access's `port`, else 51820 | address, every handshake, begun by an unanswered sender or answered to an answered one | 60 a second, 256 at once | a hub's 256 peers behind one translated address, each trying again every five seconds when the hub is back, all at once when the line returns; counted on what WireGuard answers an address it has answered, so that nobody spends a peer's ceiling in its name; the tunnel's own data is never counted, and WireGuard's own limiter stays behind it |
| WireGuard link between sites | `udp/<port>`: the link's `port`, else the one of 62000 to 65535 its name leads to | address, every handshake, begun by an unanswered sender or answered to an answered one | 60 a second, 256 at once | a hub's 256 peers behind one translated address, each trying again every five seconds when the hub is back, all at once when the line returns; counted on what WireGuard answers an address it has answered, so that nobody spends a peer's ceiling in its name; the tunnel's own data is never counted, and WireGuard's own limiter stays behind it |
| An operator's service over TCP | `tcp/<port>`: each of the service's `speaks` | address, every connection, once its handshake completed | 300 a second, 50 at once | far beyond a browser's six connections to a host, or a page of a hundred files |
| An operator's service over UDP | `udp/<port>`: each of the service's `speaks` | address, every packet | 300 a second, 50 at once | the operator's service is not known to atomos: the ceiling of one that ordinary use cannot reach |
| The reflector of multicast DNS and SSDP | `udp/5353` (the reflector's multicast DNS), `udp/1900` (the reflector's SSDP), `udp/61900` (the answers to the SSDP searches the reflector sends) | address, every packet | 100 a second, 100 at once | five times the reflector's own budget for one sender, so that the reflector's budget is what a chatty device meets and this one a flood |
| Another member of the cluster over TCP | `tcp/6443` (the API server), `tcp/2379` (etcd's clients), `tcp/2380` (etcd's peers), `tcp/10250` (the kubelet) | address, every connection, once its handshake completed | 600 a minute, 200 at once | a member that started again connects anew at once many times over, and one taken over is held to a rate no flood is |
| The pods' tunnel from another member | `udp/51820` | address, every flow, at its first packet | 600 a minute, 200 at once | a member that started again connects anew at once many times over, and one taken over is held to a rate no flood is |
| Echo (ping) | ICMP and ICMPv6 echo requests | address, every packet | 10 a second, 20 at once | ping's one a second and a monitor's few untouched; no use as a reflector |

A client may keep 8192 connections through a router at once, and open 256 new
ones a second. The firewall checks the ceilings before it lets an established
connection through, so a client cannot get past a ceiling by keeping a
connection open.

Connection tracking drops a packet that belongs to no connection it knows,
and the kernel answers a flood of TCP connection requests with SYN cookies:
it keeps no state for a request until the client proves, with the cookie,
that it can receive at the address it claims.

## What a person meets past a ceiling

Over TCP, a connection past the ceiling is refused at once. For SSH, with
five connections at once and one more every two seconds, `ssh` says that the
connection was reset; it works again two seconds later. People behind one
translated address share one ceiling.

## Why the order matters

A packet socket, which a DHCP server opens to see clients that have no
address yet, receives a copy of each frame before tc and nftables ingress
filters run. atomos measured this on Linux 6.12: a frame those filters drop
still reaches the DHCP server. The firewall's DHCP ceiling therefore does
not limit the requests the server reads.

The only filter that runs before the packet sockets is XDP, a program the
network driver runs on each frame as it arrives. atomos loads one on every
interface: where its DHCP server listens, with a ceiling per port, per MAC
address and in total, and only ever stricter than the firewall. [XDP before
the network stack](xdp-before-the-stack.md) explains it.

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
