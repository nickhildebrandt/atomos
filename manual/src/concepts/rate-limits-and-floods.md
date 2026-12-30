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
an opening is. WireGuard keeps a limit of its own in the kernel as well, but
only once it is under load. The table is generated from the code the
firewall writes its rules from:

| Service | Counted per | Ceiling per source | Why this number |
| --- | --- | --- | --- |
| DNS, the resolver | address, every packet | 200 a second, 100 at once | several times a browser opening a page of fifty hosts, two orders of magnitude below what a reflection attack needs |
| DNS over TCP | address, every connection, once its handshake completed | 200 a second, 100 at once | the resolver's own ceiling, counted by connection: a question over TCP is a handshake and several packets |
| DHCP | hardware address, every request | 60 a minute, 5 at once | a machine rebooting in a loop is still served, and nowhere near what exhausting a pool takes |
| NTP, the clock | address, every packet | 60 a minute, 8 at once | sixty times a client's most eager poll, with the burst of a client starting up (iburst) |
| NTS key exchange | address, every connection, once its handshake completed | 30 a minute, 10 at once | a machine restarting its clock in a loop is still served, and the eight connections an audit of the exchange opens at once; each exchange is a TLS handshake a flood pays for |
| SSH | address, every connection, once its handshake completed | 30 a minute, 5 at once | a person's few terminals untouched, a guessing run pointless |
| Pushed versions | address, every connection, once its handshake completed | 30 a minute, 5 at once | a report every quarter of a minute while a push waits, never a flood |
| Backup endpoint | address, every connection, once its handshake completed | 30 a minute, 5 at once | a pull is a connection, a dataset and a few listings |
| DHCP failover of a router pair | address, every connection, once its handshake completed | 120 a minute, 30 at once | twice the partner's heartbeats while this member's server is down, and every thread's connection at once when it is back (measurement 0114) |
| WireGuard access | address, every handshake, begun by an unanswered sender or answered to an answered one | 60 a second, 256 at once | a hub's 256 peers behind one translated address, each trying again every five seconds when the hub is back, all at once when the line returns; counted on what WireGuard answers an address it has answered, so that nobody spends a peer's ceiling in its name; the tunnel's own data is never counted, and WireGuard's own limiter stays behind it |
| WireGuard link between sites | address, every handshake, begun by an unanswered sender or answered to an answered one | 60 a second, 256 at once | a hub's 256 peers behind one translated address, each trying again every five seconds when the hub is back, all at once when the line returns; counted on what WireGuard answers an address it has answered, so that nobody spends a peer's ceiling in its name; the tunnel's own data is never counted, and WireGuard's own limiter stays behind it |
| An operator's service over TCP | address, every connection, once its handshake completed | 300 a second, 50 at once | far beyond a browser's six connections to a host, or a page of a hundred files |
| An operator's service over UDP | address, every packet | 300 a second, 50 at once | the operator's service is not known to atomos: the ceiling of one that ordinary use cannot reach |
| The reflector of multicast DNS and SSDP | address, every packet | 100 a second, 100 at once | five times the reflector's own budget for one sender, so that the reflector's budget is what a chatty device meets and this one a flood |
| Another member of the cluster over TCP | address, every connection, once its handshake completed | 600 a minute, 200 at once | a member that started again connects anew at once many times over, and one taken over is held to a rate no flood is |
| The pods' tunnel from another member | address, every flow, at its first packet | 600 a minute, 200 at once | a member that started again connects anew at once many times over, and one taken over is held to a rate no flood is |
| Echo (ping) | address, every packet | 10 a second, 20 at once | ping's one a second and a monitor's few untouched; no use as a reflector |

A client may keep 8192 connections through a router at once, and open 256 new
ones a second. The firewall checks the ceilings before it lets an established
connection through, so a client cannot get past a ceiling by keeping a
connection open.

Connection tracking drops a packet that belongs to no connection it knows,
and the kernel answers a flood of TCP connection requests with SYN cookies:
it keeps no state for a request until the client proves, with the cookie,
that it can receive at the address it claims.

## Counted on what an address has proven

Anybody can write somebody else's address as the source of a packet. If the
firewall counted every packet that claims an address, a stranger could spend
your laptop's allowance by sending in its name, and your laptop would be
refused. So where a protocol lets a sender prove its address, the firewall
counts only what the address has proven:

- **TCP.** A connection counts once, when its handshake has completed,
  whatever the handshake's last packet carries -- the request and the end
  of the connection with it included. The
  server's answer to the first packet goes to the address the packet claims,
  so only the real holder of that address can complete the handshake. A
  connection over the ceiling is refused with a reset, and the connection
  table forgets it within ten seconds.
- **WireGuard.** An address WireGuard has never answered counts by the
  handshakes it begins. Once WireGuard has answered an address, or dialled
  it, that address counts by the answers WireGuard sends it, and only a
  holder of a peer's key can make WireGuard answer. An answered address stays
  answered for a week after the last answer, but not across a restart:
  each boot, and each time the firewall's rules are loaded again, starts
  with no address answered. The address a site link's
  other end is reached at counts as answered from the start, where it is
  fixed.

What this cannot stop:

- **Plain datagrams** prove nothing. DNS, NTP and an operator's own UDP
  service are counted by the address a packet claims; only the service's own
  protocol, such as a cookie or a retry, can prove a datagram's sender.
- **A guessed answer.** The connection tracker takes the last packet of a
  handshake as completing it if it acknowledges any of the 66,001 numbers
  up to the server's own, of the 4,294,967,296 there are. A stranger who
  sends one handshake in the name of an address that does not answer the
  server -- one nobody holds, or one behind a firewall that drops what it
  did not ask for -- and then sprays guesses completes one handshake for
  about every 65,000 packets, and spends one connection of that address's
  allowance each time; a reset from the address's holder ends the
  handshake before. Where the SYN proxy answers, a guess at its cookie
  succeeds about once in 500 million.
- **Handshakes begun in another's name.** Beside its connections, each
  address may begin 68 TCP handshakes a second at an opening, 1,024 at
  once -- 8,192 at once where an opening lets in one partner alone, the
  backup's hub or the DHCP failover's other router. Each handshake begun
  holds an entry of the connection table until it completes, is reset, or
  two minutes pass, and no one address may fill the table. Somebody who
  begins more than that in an address's name keeps the address from
  beginning new connections there for as long as the forging lasts: the
  hub's new pulls or the partner's new failover connections are refused
  meanwhile. Connections that already stand are untouched. Each handshake
  past the limit is counted, and written to the kernel's log with the
  address (`atomos-forged`), as an attack: no client begins so many. Where
  the SYN proxy answers a flood, it takes those handshakes instead, and
  holds no entry for them.
- **A WireGuard peer never yet answered**, such as a new road warrior, a
  link's end whose address WireGuard has not answered for a week, or any
  peer after a reboot (an update's among them) or a new load of the
  firewall's rules until WireGuard answers it again, can be silenced by a
  stranger who knows its address for as long as the stranger keeps
  sending in its name.
- **A holder of a peer's key** can make WireGuard answer, and so fill the
  list of answered addresses. After WireGuard restarts, an old initiation
  replayed from another address is answered once, as WireGuard itself takes
  it.
- **On a network this machine serves**, a device can also take a
  neighbour's hardware address. What TCP and WireGuard prove still holds
  there, and plain datagrams prove nothing.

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
- **A flood of forged WireGuard handshakes at line rate** fills WireGuard's
  queue of handshakes, whatever the firewall counts. Handshakes in the name
  of an address WireGuard has answered are not counted by the firewall at
  all: one made with this machine's public key, which every peer's file
  holds, costs WireGuard a key agreement, until WireGuard, under load,
  answers each with a cookie and holds every address to a small rate of its
  own -- the peer whose address was borrowed among them.

## Related

- [Closed by default](closed-by-default.md)
- [Security model and hardening](security-model.md)
- [Define networks and VLANs](../guides/networking/define-networks-and-vlans.md)
- [Expose a service](../guides/services/expose-a-service.md)
