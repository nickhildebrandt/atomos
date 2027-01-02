# firewall

## Summary

Closed, on every machine, and then opened in single places. The firewall is
**always on**: there is no field that turns it off and no way to ask for no
firewall, because a switch is a thing somebody sets once at three in the
morning and nobody sees again ([§12](../../CONTRIBUTING.md#12-the-hardening-maxim)).

The module makes three build steps on every image, whatever the
configuration says. It installs `nftables` through [apt](apt.md), whose tools
read the kernel's ruleset; it lays the firewall's owner, `atomos-firewall`,
its socket and its unit, enabled for `sysinit.target` and started before
`network-pre.target`, with the connection table it counts on; and, as a file
step after every step that runs a program, it writes the build's declaration
-- the whole ruleset as a value, and who may write which set -- to
`/etc/atomos-firewall/declaration.json`, which the owner loads at every start
as one transaction of nf_tables, in a table its socket owns (roadmap M21.57).
The owner's unit is of its own account, with `CAP_NET_ADMIN` alone, ambient
and bounding; it keeps the socket that owns the table in systemd's store
across a stop and a restart (`FileDescriptorStoreMax=1`,
`FileDescriptorStorePreserve=yes`), and its socket unit hands it
`de.ts13.atomos.Firewall`'s socket by the name `varlink`. One table, `inet atomos`, with three chains — a fourth,
`translation`, when a route leads to a network the internet is behind:

- **input** — `policy drop`. Replies to what this machine started come back,
  the machine may talk to itself, and the openings below are accepted. Nothing
  else.
- **forward** — `policy drop`. Nothing crosses between networks until a route
  in the configuration says so, and then only that route, in one direction.
- **output** — `policy accept`. What this machine says is its own business; what
  reaches it is not.

Every opening is written with the reason it exists beside it, so somebody
reading a running machine's ruleset finds out *why* a port is open rather than
only that it is. And every opening has a per-client ceiling above it that
nobody had to switch on, and every client a ceiling on the connections it has
forwarded, in a connection table the image sizes itself. A client counted by
its address is counted by its IPv4 address, and, on a network IPv6 is on
([below](#ipv6-where-the-machine-joins-a-network)), over IPv6 by its address:
every client of a network it joins shares one /64, and counting by it would
let one client use up every other's allowance. The receiver of pushed
versions counts an IPv6 sender by its /64, as one host may take any number
of addresses of it. A ceiling's set holds 65535 senders. On a network of one's own an opening
is accepted by recording its sender in a plain set of the same size beside
the ceiling's -- a lookup in the ceiling's own set, whose elements carry a
limit, matches nothing -- and a full set fails the record, so it refuses the
senders it has no room for until the ones it holds have been quiet for ten
minutes, and never lets one through uncounted. From the internet it does
not: a sender is counted from its first packet, before any handshake, and
one who forges source addresses fills a set in under a second -- a set that
refused would then take every public service away for as long as the
forging went on. There a full set stops counting, and the service goes on. On a network the
machine joins the same is bounded rather than prevented: a client that takes
address after address in the network's /64 -- or hardware address after
hardware address, which nothing on the wire verifies -- fills an opening's
IPv6 set, and new IPv6 senders to that opening are refused for ten minutes.
It is one client of the link, its hardware address is in the machine's
neighbour table, and the IPv4 sets are its own: keyed by hardware address
instead, the count would be of devices that do not lie about themselves,
and the same bound would hold.

The ruleset is one file with one writer
([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)), so the
openings are derived from the whole configuration rather than declared by
each module -- in `atomos_config::openings`, the one list of what the machine
answers on, on each network: the ruleset is written from it, each opening with
the ceiling of what it is for, and the claim `firewall:answers` holds the
running machine to it.

## Parameters

The `firewall` block ([the schema](../schema/README.md#the-firewall-permits-nothing-denies)):
`routes` saying what may cross from one network to another. Every entry is a
**permission** and nothing anywhere denies, so there is no precedence to get
wrong: an entry naming `ports` or `rate` permits less than one that does
not, and cannot permit more.

**A route is from a network to a network, and that is the whole unit of
segmentation** (the owner's decision of 2026-12-16). Nothing inside a network
is told apart: an address or a hardware address there is no boundary a
firewall can hold, since any client on the network may take it, and a second
way of segmenting beside the networks would be one more place to get wrong. A
device is on the network its 802.1X certificate or the port it is plugged
into puts it on, at run time; a class of devices that needs other rules --
printers, cameras, a building's controllers -- is a network of its own, with
its own routes. The example below gives the printers theirs.

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `firewall.routes` | list | empty | no | What may cross between networks. Everything else is denied |
| `routes[].from` | network name | — | yes | Where the traffic starts; never a network the internet reaches into (`internet: exposed`): the internet reaches services, named one by one, never a whole network |
| `routes[].to` | network name | — | yes | Where it may go — a different network |
| `routes[].ports` | list of `tcp/<n>` or `udp/<n>` | any TCP or UDP port | no | Narrows the route to these ports |
| `routes[].rate` | rate | none | no | A limit on what this entry permits — its ports — counted together across all of its rules, both ways alike |
| `routes[].upload`, `routes[].download` | rate | none | no | The same, each way its own: what the source network sends, and what comes back to it |

A **rate** is a count, `/` and a unit of time in packets — `100/min` — or a
size in bytes: `10MiB/s` ([the rules](../schema/rules.md#values)). Sizes are
binary, as nftables counts them — `1024KiB/s` is listed as `1 mbytes`; the
units of time are `s`, `min` and `h`, and a byte rate is per second or per
minute only, because nftables counts no further. A limit never widens
anything: it can only drop.

**A rate holds each way on its own** (Q-124): `upload`, what the source
network sends, and `download`, what comes back to it. `rate: 1MiB/s` is the
same limit each way, the way a line is sold; `upload: 1MiB/s` and `download:
10MiB/s` hold each its own, and a way left out is not held at all; `rate`
beside either is two answers to one question, and refused. The example below
holds its guests' way out apart from their way back.

Until this, a rate counted the route's own direction only, and the replies came
back by the state check uncounted: `rate: 1MiB/s` on the guests' way out
held their uploads and let their downloads run at the line's speed. The way back
is told by what conntrack recorded when the conversation began — who began it,
and to which port — because a reply carries neither as its own.

**Every client has a ceiling on what it has forwarded** (Q-156, Q-196): each
address that starts connections through this machine may have 8192 of them at
once — a sixteenth of the least connection table — and start 256 new ones a
second, 1024 at once. Past that its new connections are dropped, and nobody
else's. Without it, one client — a download manager, a device gone wrong —
fills the kernel's connection table, and once the table is full the kernel
drops every new connection of everyone. The image sizes the table itself rather
than leaving it to the kernel, which makes it 8192 on a machine of 1 GiB — one
client's worth ([measurement
0051](../measurements/0051-the-connection-table.md)): never below 131072
entries, and on a machine that carries other machines' connections 6 % of its
memory at 384 bytes an entry, at most 4194304, worked out at every start
([below](#hardening)) — so that on a larger machine a client's 8192 are a
smaller share of it. The ceilings are the same for every client but where its
network says another share for all of its clients -- a terminal server's
network, a build host's, or less for the guests: `connections` on the network
in the project file, `concurrent` from 1 to the least table's 131072 and `new`
from `1/s` to `65535/s`, four seconds' worth at once (roadmap M5.64, Q-156's
successor).
Its clients are counted in sets of the network's own,
`network.<network>.concurrent` and `network.<network>.new`, told apart by
the interfaces they arrive on -- the network's own and the tunnel beside
it -- and everyone's ceilings leave those interfaces out. A client is told
apart from another by nothing the firewall can hold, so no client inside a
network is given more than another.

**A network's rate holds what its clients start, together** (roadmap
M5.64, Q-124's successor): `rate`, or `upload` and `download` apart, on the
network in the project file, is one named limit each way,
`network.<network>.<way>`, which every rule of every route from the network
drops through -- whichever route the traffic takes, its way out by the
route's own match and the replies by what conntrack recorded. It counts what
the routes carry and nothing else, as a route's rate does, and beside each
route's own: each counts on its own, and the strictest bites first. The
guests together held to fifty megabytes a second down, and their web traffic
to ten of it, are the two levels.

Fields elsewhere in the configuration reach the ruleset too:

| Field | What it opens or decides |
| --- | --- |
| `networks[].name` | The interface name every rule matches on. A settings file, a `socket:` or the installer binds it to a device ([Q-034](../QUESTIONS.md), Q-119) |
| `networks[].role: provider` | The resolver and the clock are reachable from that network |
| `networks[].dhcp` | DHCP is reachable from that network as well — only where there is a pool to hand out |
| `networks[].internet` | `outbound` or `exposed`: a route *to* this network masquerades on the way out. `outbound`: every opening on it is accepted from the network's own subnet -- its `range`, or a fixed address's -- and, where IPv6 is on, IPv6 link-local alone (Q-330). `exposed`: IPv6 is never on there (F06) |
| `networks[].role: consumer`, no route from or to it, `internet` not `exposed` | IPv6 is taken on it, as IPv4 is (A-6, [below](#ipv6-where-the-machine-joins-a-network)); on every other interface it is dropped |
| `networks[].range` | The subnet an opening on a network whose `internet` is `outbound` is accepted from, where the machine takes its address by DHCP |
| `networks[].rate`, `networks[].upload`, `networks[].download` | A named limit each way, `network.<network>.<way>`, on what every route from the network carries taken together, on its provider (roadmap M5.64) |
| `networks[].connections` | Each of the network's clients' own ceilings, `concurrent` and `new`, in place of everyone's, on its provider (roadmap M5.64) |
| `domain`, with a vault that opens at boot | The keys of the clock over NTS, 4460/tcp, from each `provider` network ([`time`](time.md)) |
| `ssh.reachable_from` | Port 22, from each network named |
| `wireguard[].network`, `wireguard[].port` | That UDP port, from the exposed network. Beside a wire, the joined network is on two interfaces — its own and `<network>-wg` — and every rule about it is written for both: its openings but DHCP, its routes from it and to it, in the same sets and named limits; and the two are let through to each other. The input chain's check that a packet is for an address this machine has where it arrived asks the two together, since the kernel keeps the network's one address local to one of them alone: on either, a packet for any address of this machine's but the network's is dropped ([`wireguard`](wireguard.md)) |

## Prerequisites

It declares [apt](apt.md) and [systemd-unit](systemd-unit.md), the conventions
it writes through; where its steps run among the others is worked out from what
each reads and writes (Q-106). It needs
nothing from the configuration — a file with only a `name` gets a
firewall.

Every reference in the block is checked before anything is built: a route
naming a network nobody declared is refused, naming the line and the networks
there are.

## Declared ports

What a machine answers on, and from where: every opening the ruleset can
write, made from the one list it is written from
(`atomos_config::openings`), whose ports the scans of every network hold a
running machine to (`firewall:answers/<network>`). Nothing else answers
from a network. The table is generated from that list, with each kind's
ports where atomos fixes them and the field that writes them where the
project chooses:

| Opening | Ports | From | Ceiling per source | Counted per |
| --- | --- | --- | --- | --- |
| DNS, the resolver | `udp/53` | each `provider` network | 200 a second, 100 at once | address, every packet |
| DNS over TCP | `tcp/53` | each `provider` network | 200 a second, 100 at once | address, every connection, once its handshake completed |
| DNS over TLS | `tcp/853` | each `provider` network | 200 a second, 100 at once | address, every connection, once its handshake completed |
| DHCP | `udp/67` | each `provider` network with a `dhcp` range | 60 a minute, 5 at once | hardware address, every request |
| NTP, the clock | `udp/123` | each `provider` network | 60 a minute, 8 at once | address, every packet |
| NTS key exchange | `tcp/4460` | each `provider` network | 600 a minute, 32 at once | address, every connection, once its handshake completed |
| SSH | `tcp/22` | each network in `ssh.reachable_from` | 30 a minute, 5 at once | address, every connection, once its handshake completed |
| Pushed versions | `tcp/7443` | each network `updates.reachable_from` names or derives, where the machine receives pushed versions | 30 a minute, 5 at once | address, every connection, once its handshake completed |
| Backup endpoint | `tcp/2022` | the network of its hub, or of each machine it holds backups of, **from that one address alone** | 30 a minute, 5 at once | address, every connection, once its handshake completed |
| DHCP failover of a router pair | `tcp/8001` | each network a router pair hands addresses out on, **from the partner's own address there alone** | 120 a minute, 30 at once | address, every connection, once its handshake completed |
| WireGuard access | `udp/<port>`: the access's `port`, else 51820 | each network the internet reaches into | 60 a second, 256 at once | address, every handshake, begun by an unanswered sender or answered to an answered one |
| WireGuard link between sites | `udp/<port>`: the link's `port`, else the one of 62000 to 65535 its name leads to | each network the internet reaches into | 60 a second, 256 at once | address, every handshake, begun by an unanswered sender or answered to an answered one |
| An operator's service over TCP | `tcp/<port>`: each of the service's `speaks` | each network in its entry's `services.reachable_from` | 300 a second, 50 at once | address, every connection, once its handshake completed |
| An operator's service over UDP | `udp/<port>`: each of the service's `speaks` | each network in its entry's `services.reachable_from` | 300 a second, 50 at once | address, every packet |
| The reflector of multicast DNS and SSDP | `udp/5353` (the reflector's multicast DNS), `udp/1900` (the reflector's SSDP), `udp/61900` (the answers to the SSDP searches the reflector sends) | each network of a reflected pair; the search port on each one whose announcements are reflected | 100 a second, 100 at once | address, every packet |
| Another member of the cluster over TCP | `tcp/6443` (the API server), `tcp/2379` (etcd's clients), `tcp/2380` (etcd's peers), `tcp/10250` (the kubelet) | the cluster's network, **from each other member's own address alone** | 600 a minute, 200 at once | address, every connection, once its handshake completed |
| The pods' tunnel from another member | `udp/51820` | the cluster's network, **from each other member's own address alone** | 600 a minute, 200 at once | address, every flow, at its first packet |
| Echo (ping) | ICMP and ICMPv6 echo requests | each `provider` network | 10 a second, 20 at once | address, every packet |

Why each number is what it is, as the module records it:

- **The resolver**: a machine at work makes a handful of queries a second, and a
  browser opening a page with fifty hosts on it a burst of perhaps a hundred —
  an address of each family for every host. Two hundred is several times that
  and still two orders of magnitude below what a reflection attack needs. The
  burst is said because nftables' own is five packets, which drops most of a
  page's questions and leaves the browser asking again five seconds later; a
  declared service's fifty and the clock's eight are the same reasoning — a
  browser's parallel connections, an NTP client's burst at its start.
- **DHCP** is counted by hardware address because a client asks before it has an
  address: a discover comes from `0.0.0.0`, and counting by address would put
  every client into one bucket. Sixty a minute is a machine rebooting in a loop
  and still being served.
- **The clock**: a client polls every sixty-four seconds at its most eager.
- **The keys of the clock**: a client agrees them when it starts, and again
  when it has used up the eight cookies they gave it -- and one address is
  many clients, an office's machines or a carrier's subscribers starting at
  once after a power cut
  ([decision 0465](../decisions/0465-a-ceiling-per-address-is-sized-for-an-address-many-share.md)):
  six hundred a minute and 32 at once, numbers of its own. What bounds one
  address's share of the server is the server's: `atomos-time` runs at
  most four key exchanges of one address at once, of 32 in all, and closes
  one more at once.
- **SSH**: a person opens one connection, or a few. Thirty a minute leaves that
  untouched and makes a password-guessing run pointless as well as slow — it
  cannot succeed anyway, since there are no passwords. Where the SYN proxy
  answers, the ceiling is kept where the checked handshake reaches `sshd`,
  and SSH is the administrators' way in, which no set the machine fills
  itself may cut (A-8 (a)): past it each handshake is dropped alone, nobody
  remembered. An address many people share still meets a person's ceiling
  here: one sized for it waits with a bound of `sshd`'s per address, asked
  of the owner (question sshd-1, decision 0465).
- **A WireGuard access or link** ([`wireguard`](wireguard.md)): its port,
  where the internet reaches it, is kept from the connection tracker, so no
  new conversation can be told of it; the ruleset counts what the datagram
  carries instead -- a handshake's initiation begins with message type 1 and
  three reserved zeros (`@th,64,32 0x1000000`) -- and never the tunnel's
  data. The ceiling is a hub's: 256 peers behind one translated address, as a
  branch office's site-to-site peers are, each beginning a handshake every two
  minutes in steady state (about two a second together), every five seconds
  while the hub is away (51 a second) and all at once when the line returns
  -- so 60 a second and a burst of 256. WireGuard's own limiter in the kernel
  (`ratelimiter.c`, 20 a second, 5 at once) stays behind it, counting while
  handshakes queue; a source without the server's public key cannot make a
  handshake's first MAC and is dropped unanswered. Under load WireGuard
  answers an initiation with a cookie (message type 3), sent to whatever
  address the initiation claims: the cookies to each address are counted at
  the same ceiling in a set of their own, `<set>.cookies`, so that they spend
  none of its answers, and never record the address as answered.
- **A router pair's DHCP failover** ([kea](kea.md#a-router-pair),
  [decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)):
  the partner's Kea keeps a connection open for each of its threads that
  asks -- four, `kea::FAILOVER_THREADS` -- and sends its heartbeat every two
  seconds and its leases over them. While this member's Kea is down --
  stopped, restarted, or between renewals of its certificate -- each
  heartbeat begins a connection anew, thirty a minute, which SSH's ceiling
  would spend whole. So the port has a ceiling of its own,
  `openings::FAILOVER`, `120/minute burst 30 packets`: twice that, and a burst
  that lets every thread's connection through with its SYN sent again a
  few times, once the Kea is back and its partner syncs with it. Measured
  with each member's own ruleset loaded: 2 connections begun each way to
  reach hot standby, 6 and 7 in all through a storm of 24 clients and the
  primary's Kea killed and started again, none refused
  ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md#run-11-the-firewalls-ceiling-on-the-failovers-port)).
  Accepted from one address, as the backup's endpoint is, so
  a SYN forged from any other is dropped before the tracker and the SYN
  proxy never answers it; TLS with a certificate of the pair's own authority
  decides the rest. The scanner of `firewall:answers` is not answered there,
  as it is not the partner. The address is what keeps a third holder of a
  pair certificate out: Kea answers such a holder the failover's own
  commands, and the third address reached no handshake with the ruleset
  loaded. A pair is refused where it would be built until the network
  subsystem's VRRP engine holds its virtual addresses (roadmap M21.11),
  whose own rule for VRRP comes with it, and the failover is gated on it
  (roadmap M5.5).
- **The reflector** ([reflect](reflect.md)): it holds each sender to its own
  budget, 20 packets a second and 50 at once, and drops and counts what is
  over it, where its journal names the sender. The kernel's ceiling,
  `REFLECTOR_RATE`, `100/second burst 100 packets`, is deliberately above
  it -- five times the rate, twice the burst -- so that the program's budget
  is what a chatty device meets, and this one a flood that should never
  reach the program. The search port, `REFLECTOR_SEARCH_PORT`, 61900, is
  above Linux's ephemeral range (32768 to 60999), so nothing else on the
  router is handed it. None of the three answers the scanner of
  `firewall:answers`: the sockets are bound to the groups' addresses,
  `224.0.0.251:5353` and `239.255.255.250:1900`, and hear nothing sent to
  the machine's own, and the search port answers nothing it did not ask
  first.

Every limit is part of the opening it guards (`atomos_config::openings::Limit`,
no `Option`): the module writes what the opening carries, and the claim
`firewall:limit/<network>/<protocol>/<port>` holds each on the running
ruleset. The manual's [rate limits and
floods](../../manual/src/concepts/rate-limits-and-floods.md) lists them all,
generated from the same table.

Each ceiling counts into a set keyed by the client — up to 65535 clients, an
entry forgotten after ten idle minutes — so a client that shouts takes the
service away from nobody else
([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)).
An expired entry matches nothing at once; the kernel collects it every tenth
of the set's timeout (`gc-interval`), a minute here. Its own interval is a
second for every set whatever its timeout, which on a router of two dozen
such sets was two dozen collections a second, idle: power spent, and an
emulated machine slowed to a fifth of its pace (the long run at ea0d39c0).
Collected a tenth later at most, an expired entry holds its place that much
longer, which a set already filled by live senders, the flood it is there
for, does not notice: it refuses as it did.
The ceilings sit **above** the state check: below it, the second query of a
client that reused its source port is already "established", and the limit would
count first packets while calling itself a limit on requests.

What a provider network opens is not optional: a served network whose clients
cannot reach the server is a network that was configured and does not work.

## Clients kept apart

Every network a machine provides keeps its clients apart (Q-492, the owner's
decision of 2026-12-16): no device needs to talk to another directly, so one
reaches another only through the provider, where this ruleset, the counters
and the inspection see it -- wherever what one client sends another passes
the provider. A WireGuard network's peers, and those beside a wire, are its
clients like any other, and every packet of theirs passes it. The forward
chain holds, for each such network, after the ceilings:

```
# private's clients are kept apart.
# nas at 192.168.10.20: service files (smb), which this file asked for.
iifname "private" oifname "private" ip daddr 192.168.10.20 tcp dport 445 accept
# Anything else from one client to another: dropped, its sender counted.
iifname "private" oifname "private" update @network.private.peer_attempts { ip saddr counter } drop
```

- **What is let through is derived, never written.** The one expression of
  reachability is an opening's `reachable_from` -- a service, SSH, the
  receiver of pushed versions, a backup's endpoint -- read across the project:
  for every machine of the project on the network with an opening there, the
  provider lets the network's clients through to that machine's address on
  that port, and an opening narrowed to one sender (a backup's endpoint, which
  answers its hub alone) to that sender alone; a member of the provider's own
  router pair answers the clients as the provider does, and nothing is let
  through to it (`atomos_config::openings::hairpins`,
  the one list the ruleset and its claims are written from). A machine that
  opens something to such a network with no address of its own there -- a
  class's devices, a machine on DHCP -- is refused: the provider could not
  name it, and the opening would answer nobody.
- **The rest is dropped and counted.** Each client that sends a peer what
  nothing lets through is kept in `network.<network>.peer_attempts`, with a
  counter, for ten minutes after its last attempt: a lateral-movement signal
  of the grade of a counted drop, for the monitoring to read.
- **On a wire, isolation is the switch's until atomos knows the wiring**
  (the coordinator's decision of 2026-12-22). A frame from one client to
  another passes the provider only where the switch keeps its ports apart --
  protected ports, an isolated private VLAN, the provider's port the
  promiscuous one. On any other switch the clients reach each other directly,
  past this machine. The provider does not answer on a wire for its clients'
  addresses (`proxy_arp_pvlan`, RFC 3069's VLAN aggregation) until run-time
  detection knows the switch keeps the ports apart (roadmap M5.74), or atomos
  manages the switch itself (M5.71): behind a switch that does not, a peer
  answers for itself at once and the provider's proxy answer comes later, and
  a client that takes the later one -- Windows and macOS do, where Linux keeps
  the first -- sends to the peer through this machine while the peer answers
  it directly; this machine's connection tracking, seeing one direction only,
  drops the client's next packets as invalid, and the connection hangs, while
  a Linux client skips the provider and is kept apart from nobody. Until then
  each machine that provides wired networks kept apart says so once, naming
  them, an operational finding
  ([`clients-isolated-on-a-wire`](../warnings/clients-isolated-on-a-wire.md)):
  isolation on them depends on a switch that keeps its ports apart, and atomos
  enforces it once an administrator states, signed, that the switch keeps
  its ports apart -- a statement the
  [isolation-leak finding](networks.md#isolation-leaks-found-at-run-time)
  watches, and a leak it finds revokes (roadmap M5.74). Behind such a switch a client
  meanwhile reaches no peer at all, what a machine opens there included, as
  nobody answers it for the peer's address.
- **Over the air, the access point's isolation and the provider's answer.**
  A wireless network keeps its clients apart by the access point's client
  isolation, every frame passing the access point, and the provider
  answering for every address there (`proxy_arp_pvlan`). No machine of
  atomos's provides one: an atomos router never hosts Wi-Fi (Q-348), and
  atomos's access point comes after 1.0 (Q-573); a foreign access point
  bridged onto a wire is that wire to the provider.
- **No redirect betrays the path.** The kernel sends no ICMP redirect:
  `send_redirects` is 0 on every interface, which
  [hardening](hardening.md) writes and claims on every interface
  (`hardening:redirects/send/everywhere`), its breaker turning one back on.
- **`isolation: none`** puts back the accept of the network's clients
  together -- `iifname "<network>" oifname "<network>" accept`, and the
  tunnel's beside it -- and is a weakening held until it is acknowledged
  ([`clients-not-isolated`](../warnings/clients-not-isolated.md)).

Direct paths between clients narrowed to single services, routes from a
network to itself and port ranges (Q-492's second half, roadmap M5.67) are
not built yet; neither is isolation on atomos's own switches (M5.71).

## Hardening

The baseline, and why each line is in it:

| Rule | Why |
| --- | --- |
| `policy drop` on input and forward | The default is closed, and opening something is an explicit act |
| `ip daddr { <prefixes> } oifname != "<tunnel>" counter drop`, first in `output` and in `forward`, for each tunnel of the project that carries prefixes | What a tunnel carries -- a link's other site, an access's network, a peer's address beside a wire -- leaves by the tunnel alone (attack-r7-1, TunnelVision). Its routes are asked before `main` and every lease while it is up ([networks](networks.md#hardening)); while it is down they are gone, and a route a DHCP server named by option 121, 249 or 33 would answer. First, before the tracker's own accept, so that a conversation begun through the tunnel does not go on by the way out once the tunnel is gone. The proof's intent holds the same: no crossing to another interface reaches those prefixes. In `output`, `lo` too: a network of the machine's own holds its own address |
| `ip daddr { 10.42.0.0/16 } oifname != { "cni0", "flannel-wg" } oifname != "veth*" counter drop`, first in `output` (with `lo`) and in `forward`, on a member of a cluster | The pods' range leaves by flannel's tunnel, the pods' bridge and the pods' own interfaces alone. Flannel routes the range in `main` itself, where a lease's narrower route would take a pod's traffic out in the clear: the firewall turns that leak into a refusal (the coordinator's ruling of 2026-12-30 on attack-r7-1's flannel finding, form (c)), claimed as `k3s:sealed`. `veth*` is a term of its own, as nftables matches no name's start in a set |
| `ct state established,related accept` | A reply to something this machine asked for. nftables has to be told this; a system that does it invisibly is one where nobody knows it is happening |
| `ct state invalid drop` | A packet that belongs to no conversation and claims to belong to one |
| `iif lo accept` | The machine talking to itself, which is most of what a service does |
| `ip saddr { 127.0.0.0/8, 224.0.0.0/3 } drop`, in `early`, after its own `iif lo accept` | The loopback's addresses come from the loopback and from nowhere else — CIS's anti-spoofing rule — and multicast, the reserved block and the limited broadcast are never a source. Linux drops such a packet by itself only while nothing has set `route_localnet`, as kube-proxy once did (CVE-2020-8558), and only after the connection tracker looked it up. Before the tracker, it holds for what crosses the machine as for what reaches it |
| No ICMP rule | ICMP from outside is not accepted. What an existing conversation needs — a fragmentation notice — is already `related`, which is why this is an absence rather than a rule. One exception, on an end of a project's link between sites (Q-274): the other end's echo through the link, from its address there to this end's, which is how either asks whether the link carries |
| The scan service's browse, where the machine runs the service (a desktop, once the Desktop root takes it, roadmap M22.130) | Its answers let in, and nothing else of multicast DNS ([decision 0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md)). The service asks the groups `224.0.0.251` and `ff02::fb` from a port of its own, and each responder answers by unicast from its own address to that port (RFC 6762 section 6.7) -- an answer the connection tracker ties to no question, since the question went to a group, and which the input chain's policy would drop. So the output chain keeps the address and port a question of the service's account went out from -- `meta skuid "atomos-scand" ip daddr 224.0.0.251 udp dport 5353 update @scans.asked { ip saddr . udp sport }`, the account by its name, which nftables reads as a uid from the image's account database as the ruleset loads -- for the browse's window, 1.5 s, and the input chain lets in what comes to them from port 5353 of the local networks alone: `udp sport 5353 ip saddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } ip daddr . udp dport @scans.asked accept`, and the same over IPv6 from `fc00::/7` and `fe80::/10`. The networks and the groups are the service's own lists, the port and the window multicast DNS's crate's. Not by the socket's control group (`socket cgroupv2`): nftables resolves the group's path to its number as the ruleset loads, when the service its socket starts has no group yet -- `cgroupv2 path fails`, and the whole ruleset with it (nftables 1.1.3, 2026-12-23) -- and a group made again at the next start is another number. Each set holds 240 elements, twice the addresses and ports a process's browses can ask from before the kernel collects what expired, every ten seconds -- one at most for each datagram of queries, of which they send ten a second at most |
| The resolver's way out in the clear, on a machine that runs its own resolver and has a way out | In `output`: `meta skuid "unbound"` to port 53 by TCP and UDP by a way out reaches the servers the configuration names for the resolver in the clear -- `dns.upstream` where `dns.tls_name: none` says so, never the project's resolvers, which it asks over TLS alone (M5.132) -- and nobody else: anything else is logged as `atomos-in-the-clear unbound.service:`, ten a second at most, counted in `clear.unbound` and dropped. A second wall behind the resolver's configuration, whose holes beneath its zones of a policy's once sent names to the root's servers in the clear (roadmap M4.214, M4.215). By the account's name, which nftables reads as a uid from the image's account database as the ruleset loads, not by the service's control group, which a restart makes again with another number: no other program's packets, and nothing inside the house, are held. The claim `firewall:resolver_walled` holds it on the booted machine |
| The scan service's browse, where the machine runs the service (a desktop, once the Desktop root takes it, roadmap M22.130) | Its answers let in, and nothing else of multicast DNS ([decision 0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md)). The service asks the groups `224.0.0.251` and `ff02::fb` from a port of its own, and each responder answers by unicast from its own address to that port (RFC 6762 section 6.7) -- an answer the connection tracker ties to no question, since the question went to a group, and which the input chain's policy would drop. So the output chain keeps the address and port a question of the service's account went out from -- `meta skuid "atomos-scand" ip daddr 224.0.0.251 udp dport 5353 update @scans.asked { ip saddr . udp sport }`, the account by its name, which nftables reads as a uid from the image's account database as the ruleset loads -- for the browse's window, 1.5 s, and the input chain lets in what comes to them from port 5353 of the local networks alone: `udp sport 5353 ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } ip daddr . udp dport @scans.asked accept`, and the same over IPv6 from `fc00::/7` and `fe80::/10`. The networks and the groups are the service's own lists, the port and the window multicast DNS's crate's. Not by the socket's control group (`socket cgroupv2`): nftables resolves the group's path to its number as the ruleset loads, when the service its socket starts has no group yet -- `cgroupv2 path fails`, and the whole ruleset with it (nftables 1.1.3, 2026-12-23) -- and a group made again at the next start is another number. Each set holds 240 elements, twice the addresses and ports a process's browses can ask from before the kernel collects what expired, every ten seconds -- one at most for each datagram of queries, of which they send ten a second at most |
| `oifname "lo" tcp sport 8853 meta skuid != "unbound" drop` and its `udp` twin, then `oifname "lo" meta l4proto { tcp, udp } th dport 8853 meta skuid "atomos-resolver-tls" accept`, then the same port's connections' first packets' (`tcp flags & (syn|ack) == syn`) `reject with tcp reset`, and its datagrams' of every other account the way their exchange began (`meta skuid != "atomos-resolver-tls" ct direction original`) `drop`, in `output`, on a machine that serves DNS over TLS | Unbound's port of the resolver's front ([unbound](unbound.md#the-front-atomos-resolver-tls)) believes the PROXY header every connection and every datagram to it begins with, of whoever sends it (measured on Unbound 1.26.3, 2026-12-28 and 2026-12-29; it listens there over UDP too, which no option of an interface's turns off): the front's account alone reaches it, by its name, which nftables reads as a uid from the image's account database as the ruleset loads -- not by the unit's control group, whose path it resolves then too. Every other account's connection is reset at once and its datagram dropped, root's among them; over IPv4 and IPv6 alike. What the machine sends there on a connection it did not open -- sshd's answer to an administrator whose own port is 8853 -- an answer to a client of its own whose port is 8853, and a datagram no socket sent pass. What leaves the port is Unbound's alone: another account bound to it while Unbound is down has its handshake's SYN-ACK -- which the kernel gives the listening socket's account -- and every byte it writes dropped, so the front connects to nobody; what no socket of an account's sends, the kernel's reset for the port closed and a SYN cookie's SYN-ACK, passes (measured on Linux 6.12, 2026-12-29). Where the kernel answers with SYN cookies -- as under a flood of SYNs -- the other account's handshake completes, and what it wrote leaves once it closes its socket, which then has no account (measured the same day: an answer 3.5 s late); the front sends no byte on a connection whose other end the kernel does not say is Unbound's account's ([unbound](unbound.md#the-front-atomos-resolver-tls)), so the wall is the second layer, and what is left is a process of Unbound's own account. What passes no output hook passes the wall: a frame written by a packet socket, which root and an account holding `CAP_NET_RAW` can open -- Kea's, `_kea`, today (its unit's `AmbientCapabilities=CAP_NET_RAW`). Addressed to `127.0.0.1`, such a frame is a martian, dropped before input, while `accept_local` and `route_localnet` are 0 on every interface -- the guarantee, claimed by `dns:proxied_frames_martian/<setting>` -- and reaches the port only where both are 1 (measured the same day). The ruleset is loaded before Unbound opens the port: `nftables.service` before NetworkManager, which `Requires=` and is `After=` it and is `Before=network.target`, and Unbound `After=network.target`. Root can still take the rules away, or read Unbound's memory |
| A link between sites | Its port on the exposed network, as an access's; between each network the link's `networks` names of this end and the link, what is addressed to each network it names of the other end out, and what comes from it in -- `iifname "<own>" oifname "<link>" ip daddr <theirs> accept` and `iifname "<link>" oifname "<own>" ip saddr <theirs> accept`, a connection opened either way on every port, its answers by the connection table, and no rule for a network it does not name, which so crosses in neither direction (realuse-r12-1); nothing is translated on the way, so each site sees the other's addresses; the link's tunnel asked together with the network whose address it has, as a tunnel beside a wire is |

And what the rest of the ruleset holds to:

- **No rule names a public address of this machine.** A rule that named one
  would be stale the moment the address moved. Rules name interfaces; the
  fixed address a network has on this machine is written down where a tunnel
  shares it -- one
  beside the network's wire, or a link between sites, whose other end's echo
  is let in from its address there to this end's.
- **A route carries TCP and UDP, and nothing else.** With no ports named it is
  `meta l4proto { tcp, udp }`; there is no field for another protocol.
- **The operator's limits sit above the state check too**, so they count every
  forwarded packet rather than the first of each conversation — the way out by
  the route's own match, the way back as `ct direction reply`, by
  `ct original ip saddr` and `ct original proto-dst`.
- **The connection ceilings sit above the state check too**, on a
  connection's first packet: `ct count` in a set keyed by the client's address,
  `atomos_concurrent`, and a limit in another, `atomos_new`, forgotten a minute
  after the client last started one -- the same for every client but a
  network's that says its own, whose sets `network.<network>.concurrent` and
  `network.<network>.new` count its clients by `iifname`, which everyone's
  rules leave out with `iifname !=`.
- **The connection table is the image's to size**
  ([measurement 0097](../measurements/0097-floods-forgeries-and-the-connection-table.md)).
  On a machine that carries other machines' connections -- it serves a
  network, or the internet reaches something of its -- the image carries
  `/etc/atomos/connection-share`, 6 %, and `atomos-connection-table.service`
  works the size out of it and the memory the kernel counts at every start,
  before `systemd-sysctl` applies it, as root holding no capability and
  writing two files under `/run` and nothing else -- nothing of the
  image's, as no start writes beside `/var` what the state model does not
  declare ([decision 0094](../decisions/0094-one-state-model.md),
  STD-STRUCT-27) -- each whole or not at all, by the one replacement
  (`atomos_syscall_process::replacement`), in directories of root's that
  systemd makes it (`RuntimeDirectory=`; the unit module's
  `Root::KernelParameters`): the share over 384 bytes an entry,
  between 131,072 and 4,194,304 -- 671,088 on a router of 4 GiB; any size
  will do, as the kernel spreads entries over its buckets by
  `reciprocal_scale`, so none is rounded -- written as `nf_conntrack_max`
  to `/run/sysctl.d/81-atomos-connection-table.conf`, beside as many buckets
  rounded up to a whole 4 KiB page of bucket heads, 512 of them, which is
  what the kernel allocates whatever it is asked (671,232 for 671,088).
  `systemd-sysctl` reads it after the image's
  `/etc/sysctl.d/80-atomos-connections.conf`, which holds the least table,
  131,072 -- of two files that set one key, the later name's wins
  (sysctl.d(5)) -- so that the machine keeps the least where the unit
  fails. The SYN proxy's thresholds are not the unit's: the ruleset
  declares each port's limit at the least table's threshold, marked sized,
  and `atomos-firewall` puts in its place the threshold of the table the
  kernel holds as it loads the ruleset, by the one function that works a
  threshold out (`atomos_ruleset::rules::threshold`, roadmap M21.57); each
  port's rule names its limit (`limit name "handshakes.<network>.tcp<port>"`).
  The size's file is written whole or not at all (CONTRIBUTING.md 5d rule
  52). It is held under the ceiling of the units that give the kernel a
  parameter only the running machine knows,
  `hardening:confined/atomos-connection-table.service`, and stays active
  once it wrote its files, `hardening:running/atomos-connection-table.service`.
  Nothing of it is PID 1's
  ([atomos-init](../boot/atomos-init.md#what-pid-1-does)). Elsewhere
  `/etc/sysctl.d/80-atomos-connections.conf` sets both to
  131,072, the size every client's ceiling is a sixteenth of, and nothing
  sizes it again. That file also
  says what the tracker is told beside the size, where it matters and
  nowhere else. Where a port is proxied
  ([below](#before-the-connection-tracker)), no connection is taken up in
  its middle (`nf_conntrack_tcp_loose = 0`, which the SYN proxy needs), TCP
  timestamps are on, which carry what the proxy's cookie encodes, and the
  receive buffers its window scale is derived from are written, as Linux's
  own defaults: `tcp_rmem` `4096 131072 6291456` and `rmem_max` 212,992.
  Where the machine dials a PPPoE session, the tracker counts each
  connection's packets and bytes both ways and stamps when it began
  (`nf_conntrack_acct = 1`, `nf_conntrack_timestamp = 1`): the Network
  Manager reads them every minute to learn when the line is quiet, and
  renews the session then rather than when the provider cuts it (roadmap
  M21.33). Each reaches only a connection made once it is set, so the
  image sets them before anything is connected; elsewhere the kernel
  counts nothing.
  **How long an idle connection is kept** is the kernel's five days, which
  nothing global changes: a connection this machine routes between its
  networks or over a link, or one to the machine itself, is never
  forgotten while either end keeps it. A connection it translates -- one
  that leaves by a way out a route leads to, another machine's or its own
  -- is given a timeout object of the ruleset's as it is first translated
  (`ct timeout set "translated"`, in the `translation` chain before each
  `masquerade`), which forgets it idle after 7,440 seconds: RFC 5382's least for a translator,
  longer than TCP's two hours of keepalive. Where a port is proxied, a
  forgotten connection is not taken up again by its next packet; only a
  translated one without keepalive is forgotten, as a translator would
  forget it anyway.
  `/etc/modules-load.d/atomos-conntrack.conf` loads
  `nf_conntrack` at boot, before `systemd-sysctl` applies them: a setting of
  a module that is not loaded yet is not there to be set.
- **Every rate is a named limit each way**: `route.<from>.<to>.<way>` and
  `network.<network>.<way>`, declared once in the table and counted through
  by every rule that applies it.
- **Routing to a network the internet is behind translates, and nothing else
  does.** A route to a network whose `internet` is `outbound` or `exposed`
  gets a `masquerade` rule that names the interface, never an address: the
  router beyond it knows nothing of the networks behind this machine. Between
  two networks this machine runs itself,
  nothing is translated: hiding one side behind the other would only cost the
  operator the ability to see which machine asked.
- **A connection forwarded out over a PPPoE session has its segment size
  clamped** to what the line carries (Q-112): the session takes eight bytes of
  every frame for itself, and a first segment sized for Ethernet would stall
  behind any path that drops the message saying it is too large. One rule per
  session a route leads to, on the session's device — which has the network's
  name, so every rule here names it and none names the socket or the VLAN
  device it runs over, which the default drop leaves with nothing.
- **The ruleset is a value, not a template.** The module builds it of typed
  parts ([decision 0309](../decisions/0309-the-ruleset-proved-from-its-text.md)
  as amended 2026-12-30 and 2027-01-01): there is no text with slots to fill,
  and what the build cannot say as a part of the value it cannot write. What
  stands between a wrong ruleset and a machine is the proof's refusal at the
  build and the owner's load at the start, which the kernel reads back.

**The networks wait for the firewall, and do not come up without it.** On a
machine with a network, a drop-in of this module's,
`NetworkManager.service.d/20-atomos-firewall.conf`, makes NetworkManager
require `atomos-firewall.service` and start after it: a ruleset that fails to load
leaves the machine on no network at all — the console says `Dependency failed
for NetworkManager.service` — rather than on every network with nothing in
front of it, which is what it did before
([measurement 0043](../measurements/0043-firewall.md)). Every other unit
that brings a card up must say the same two lines, and nothing outside a
unit may bring one up: the build refuses an image in which a unit that
does lacks either, NetworkManager's among them once the drop-in is lost,
or a bus's file or a udev rule does ([the image's audit](../build/modules.md)).

## Before the connection tracker

What is dropped before the kernel's connection tracker looks at a packet
costs a flood nothing it can fill: the gateway-security research's first
block ([`atomos_config::filtering`](../../crates/atomos-config/src/filtering.rs),
[the manual's explanation](../../manual/src/concepts/floods-and-forgeries.md)).
All of it is derived; there is no field.

| Where | What | Why |
| --- | --- | --- |
| `chain early`, `prerouting` at `raw` (-300), every machine | The loopback accepted; martian sources dropped; `0.0.0.0/8` but to the limited broadcast or local multicast; seven TCP flag combinations no stack sends -- none at all, SYN with FIN or RST, FIN with RST, and FIN, PSH or URG without ACK | The tracker would look each one up only to call it invalid |
| `chain early`, every machine | `fib saddr . mark . iif oif missing drop`: strict reverse-path filtering; on a `WireGuard` tunnel loose, `fib saddr oif missing`. The unspecified source the kernel's lookup lets by itself. Where there are several ways out, what arrives by one is first marked with that one's routing table, `meta mark set iifname map { ... }`, and the mark taken off after the check: the lookup of a sender on the internet asks the table of the way out the packet came by, not the first's | A client cannot make this machine answer into another network, nor an internet sender pass as an inside one, nor a sender on the internet be refused by the second way out while the first is up. The kernel's own `rp_filter` is off ([`hardening`](hardening.md#hardening)): it would look every forwarded packet's route up a second time |
| `chain early`, a network the internet reaches into | A SYN, `tcp flags & (fin\|syn\|rst\|ack) == syn`, to each TCP opening there, for an address of the network it came in on (`fib daddr . iif type local`), `limit name "handshakes.<network>.tcp<port>" notrack` -- a limit of its own per opening | The SYN proxy's first half, under pressure alone. The ruleset declares each limit at the least table's threshold, and `atomos-firewall` sizes it to the table the kernel holds as it loads the ruleset (`atomos_ruleset::rules::threshold`, the one place it is worked out): a sixteenth of the table over 120 s over the machine's proxied openings -- 68 a second for one on the least table, 349 on a router of 4 GiB -- so that a flood below every threshold holds no more of it than one client's forwarded connections may, for `syn_sent`'s two minutes at the longest. Below it a SYN is tracked, the service answers it itself, and the client keeps every option it offered -- where the proxy would drop window scaling, SACK and ECN from a client that sends no timestamp, Windows' default. **The ceiling:** a public service that takes more SYNs a second than its threshold honestly is answered by the proxy for as long as it does, its clients without timestamps without window scaling and SACK |
| `chain early_output`, a network the internet reaches into | `meta nfproto ipv4 tcp sport <port> tcp flags & (fin\|syn\|rst\|ack) == syn\|ack tcp window 0 notrack tcp window set 1` on each TCP opening the SYN proxy answers | The proxy's own answer, kept from the tracker as the SYN it answers was. The kernel sends it with no entry -- the SYN was untracked -- so the tracker would look it up afresh, and a client connecting again from the port of a connection it remembers, closed, finds that entry: its sequence number and timestamp shifted by the earlier connection's offsets, the cookie the client answers is no longer the proxy's, and the client is never handed on (measurement 0354, section 5). The window tells it apart: a listener's SYN-ACK announces one, the proxy's none (`synproxy_send_client_synack`), so the service's own answers below the threshold stay tracked. **Then given a window of one byte**, which the match has read as none before: under a flood, a client the proxy answered that speaks first -- a browser's TLS, an SSH client, a mail client over implicit TLS on 465, 993 or 995 -- and loses one packet after its cookie, its handshake ACK on the way or the proxy's SYN to the server, has room to send one byte at the cookie's own sequence number, its probe or its first byte; the proxy checks it, and hands the client on within the client's retransmission timeout -- but for 2 of 20,000 clients of the lab writing their first byte alone, reset instead, about a round trip after they connected, as the race below resets a client; that cause was not traced. At none it probes one below, which the kernel refuses for as long as the client lives -- in synproxytrace's lab, which lost 0.5 % of the packets on each of the proxy's two legs, 104 of 10,000 answered clients hung (measurement 0354, section 6). One byte, not a segment: a client that may send its whole request at once races its own hand-on, and is reset. The price, during a flood and for a client's first write alone: Linux's is cut into small segments, a few milliseconds when many connect at once; a sender of RFC 1122's strict rule sends its first byte right behind its ACK, which the proxy, still waiting for the server, takes for the handshake again and drops, and waits its retransmission timeout for it, up to a second (measurement 0354, section 6). **Open:** that sender is a model built from RFC 1122, and a real Windows client was never measured; whether Windows waits so, as the model does, is roadmap row M4.239's question. **What no ruleset can mend:** a client that waits for the server to speak first -- SMTP, IMAP, POP3, FTP -- sends nothing after its handshake ACK. Where that ACK is lost, nothing can carry its cookie again: it hangs until it gives up, as on every system that answers with SYN cookies (RFC 4987, section 3.6). Where the proxy's SYN to the server is lost, the proxy, which sends it once, waits as the client does, and it hangs the same. A kernel could mend the second with a timer of its own on that SYN, and the first only for a client that sends keep-alives, after two hours by Linux's default; no ruleset can mend either. The proxy answers only during a flood, above the port's threshold |
| `chain early`, a network the internet reaches into | `udp dport <port> fib daddr . iif type local notrack` on each `WireGuard` port there, an access's or a link's; and in `early_output`, `oifname "<network>" udp sport <port> notrack` | A forged datagram is no entry of the table, where each would be one, unreplied. Its guard is `WireGuard`'s own: a handshake costs a sender a cookie once the device is under load, and every sender's handshakes are limited (`wg_ratelimiter`); the ruleset's ceiling counts them by the datagram's message type, as an untracked packet is no new connection ([the ceilings](#declared-ports)) |
| `chain translation`, `postrouting` at `srcnat`, a machine that translates | `oifname { <ways out> } ct timeout set "translated"`, before each `masquerade` | The idle timeout of a translated connection, [above](#hardening). After the tracker, not in `early`: a timeout object binds only to an entry the tracker has made and not yet confirmed, and a rule before it matches and sets nothing -- the oracle `only_a_translated_connection_is_forgotten_idle_in_hours` found it so. A `nat` chain sees each new connection once, forwarded or the machine's own |
| `chain ways_out`, `output` at `mangle`, `type route`, several ways out | `ip saddr @own.<way out> meta mark set <table>`, the set learnt in `input` from what arrives by the way out asking for an address of the machine's (`update @own.<way out> { ip daddr }`, kept five days) | What this machine sends from its address on one way out leaves by that one, whichever is first: an answer by the way its question came -- the SYN proxy's, the kernel's own and an untracked one alike, as each carries the address. The mark is the way out's table, whose rules ask it ([networks](networks.md)); the address is learnt rather than written, as a way out handed one may be handed another |
| `chain input`, first, a network the internet reaches into | `ct state { new, untracked } ip saddr @bogons ip daddr != @bogons drop` | A new conversation from an address no internet sender has (RFC 6890), to one of this machine's the internet routes to, is a forgery. A reply is never new: an answer from a bridged modem's 192.168.100.1, a provider's private gateway renewing a lease, an ICMP error from a router of private addresses (RFC 6752) all pass. Where this machine's own address there is itself special-purpose -- a provider's access network, a laboratory -- the filter steps aside |
| `chain input`, a network the internet reaches into | `meta nfproto ipv4 tcp dport <port> fib daddr . iif type local ct state { invalid, untracked } synproxy mss 1380 wscale 7 timestamp sack-perm` on each TCP opening, its reason beside it | The SYN proxy's second half, for the network's own addresses alone: the proxied handshake reaches the service over the loopback, past the check of where a packet arrived, so a SYN for an address of another network is left to be tracked and dropped there, flood or not. The handshake is answered with a cookie, the sender's answer checked, and only then the connection made to the service over the loopback. `mss` is 1,380, what a path through a `WireGuard` tunnel of its default MTU holds: the proxy answers before it knows the path, and a segment too large for it is lost until path MTU discovery finds out, which a firewall in the way may never let it -- 1,380 is below a PPPoE session's 1,452, DS-Lite's 1,420 and a cloud overlay's 1,410, and costs a few per cent, under a flood alone. The scale is the server's own, derived from the `tcp_rmem` and `rmem_max` the image writes (`atomos_config::filtering::WINDOW_SCALE`): the proxy does not rewrite the server's, and a server announcing more would be sent more than it has room for. A service that sets `SO_RCVBUF` announces less; `firewall:window_scale` finds it |
| `chain input`, a network the internet reaches into | Its ceiling twice: on the wire as on any network the internet reaches into, for what comes below the threshold; and, once for the port whatever way it is opened on, `iif lo tcp dport <port> meta nfproto ipv4 ct state new fib saddr type != local ct mark set ct mark \| 0x40000000 counter update @proven.tcp<port> { ip saddr limit rate over <rate> } update @refused.tcp<port> { ip saddr } counter`, then the same `update @proven.tcp<port>.flight { ip saddr limit rate over <rate> burst <256, or the port's own burst where more> } counter drop`; and before the SYN proxy, on each network it answers on, `... tcp dport <port> <a SYN alone> ... ct state { new, untracked } ip saddr @refused.tcp<port> counter reject with tcp reset` | Above the threshold, counted where the checked handshake reaches the service: only senders that answered the cookie, so a forged flood neither fills the set nor uses up a real client's allowance. The connection is marked counted there, and its packets on the wire after the proxy handed it on, of the same entry, count nothing more (attack-r9-1). One rule and one set for the port: on the loopback no rule can tell the way a handshake came by, and a rule for each way's opening drew a token in every way's set for each handshake, one way's handshakes spending the other's allowance ([decision 0465](../decisions/0465-a-ceiling-per-address-is-sized-for-an-address-many-share.md)). Past the ceiling the handshake is still handed on -- a drop would leave a client that has its handshake from the proxy hearing nothing, and a reset of it never reaches the client, whose window waits for the proxy's sequence -- and its address goes into the refused set for as long as the ceiling takes to give its burst back, at least a second (the clock's key exchange's: four seconds; an operator's service's: one): its next SYNs are refused with a reset before the proxy answers them, where its client sees it, and a connection already made is never touched. Only past 256 handshakes in flight from one address at once -- a flood of real handshakes, no crowd of people -- is one dropped, silently. On a port that is an administrators' way in on any network the proxy answers it on -- SSH, a `WireGuard` access into a network SSH is reached from -- nobody is remembered, as no set the machine fills itself may cut that way (A-8 (a)): the one rule `iif lo tcp dport <port> ... counter update @proven.tcp<port> { ip saddr limit rate over <rate> } counter drop`, each handshake past the ceiling dropped alone, and neither the refused set nor the rule on the wire. Its counters say what it took in, what was past the ceiling, what was refused and what dropped, in the ruleset `atomos test` keeps after each flood's claim |
| `chain fragments`, `prerouting` at -450, before reassembly | A fragment addressed to this machine on a network where nothing it runs or translates needs one: no UDP service of the operator's, no `WireGuard`, no link's port, no TCP port the internet reaches, nothing translated out of it. Over IPv6 one with a fragment header (`exthdr frag exists`), on the same networks, whether IPv6 is on there or not | Reassembly holds every fragment for half a minute waiting for the rest; the resolver's, the clock's and DHCP's questions each fit a packet many times over. A TCP client whose path clears the don't-fragment bit sends fragments, which a public port has to take. The IPv6 boundary in `early` comes after reassembly; this keeps a served network's IPv6 fragments out of it too, where the network is among these -- one with an operator's UDP service is not, and there the image's `disable_ipv6` drops them first |

**Why not `netdev ingress`.** The research proposed a chain on each
device's ingress, earlier still. On Debian 13's Linux 6.12 a `netdev` chain
names its devices, and a ruleset naming a device that is not there yet --
a PPPoE session, a VLAN, a bond NetworkManager makes later -- does not load
at all ([measurement 0043](../measurements/0043-firewall.md)): the machine
would then be on no network. `prerouting` at `raw` is before the tracker
just the same, for every device whenever it comes. Kernels from 6.16 hook a
named device as it appears; atomos moves when Debian's kernel does.

**Bogons after the tracker, on purpose.** The research placed the bogon
filter before the tracker. It stands in `input`, after it: it refuses only
a new conversation, which is the tracker's verdict, so that a reply from a
bridged modem or a provider's private gateway passes; and a flood of forged
bogons is a flood of SYNs, which the SYN proxy keeps out of the table above
the threshold anyway.

**Bridged frames, ahead of k3s and KubeVirt.** k3s turns on
`br_netfilter`, which shows frames a bridge forwards to `inet` prerouting
with the bridge's port as their interface; the strict reverse-path rule
would then drop a guest's traffic on a subnet the host does not route.
Exempting them by `meta ibrname` is not to be had: Linux 6.12 refuses it in
an `inet` table (`Operation not supported`, tried in a network namespace).
The exemption is due with the block that brings bridges (roadmap M4.55).
On a member of a site's cluster (decision 0148) the pods' frames arrive on
their `veth` ports: the strict rule of the member's own networks passes
over `iifname "veth*"`, and in its place a frame from a `veth` whose source
is outside the member's own subnet of the pods' range is dropped -- so
that no pod sends as an address of the machine's networks, nor as another
member's pod. The subnet is flannel's to give at k3s's start and never
known to the build: the ruleset declares the set `pods_own` and includes
`/run/atomos-k3s-pods/*.nft` after its table, which k3s's unit writes once
flannel has said the subnet and loads at once; until k3s's first start
the set is empty, and no pod exists to send. What a pod sends up through
the bridge arrives on `cni0` and is held by the strict check: another
member's subnet routes by the pods' tunnel. A pod reaches its own API
server on 6443 from the pods' range on `cni0`, and its member's resolver
on 53 there, where the member runs one (roadmap M5.245), and pod to pod is
forwarded -- from the pods' range to it, in and out by the pods'
interfaces alone: their bridge `cni0`, their own `veth` ports and the
pods' tunnel `flannel-wg`, so that the proof before the version holds
every such crossing to the plan (decision 0309, amended 2026-12-24); anything
else a pod sends waits for NetworkPolicies (M5.13).
A pod sending as another pod of the same member still passes; each pod's
interface held to its pod's own address is roadmap M5.157. The restricted
standard takes `NET_RAW` from every container, and WireGuard's allowed
addresses refuse such a frame between members. kube-proxy and flannel
write tables of their own beside `atomos`; a `flush ruleset` takes them
away, and both write them again within
their own periods (kube-proxy's check, flannel's), as they do after any
other loss of them. A claim's breaker saves and puts back atomos's table
alone, never the whole ruleset: nft lists the tables kube-proxy writes
through iptables-nft in words it cannot load again, and a ruleset put back
whole failed on a member and left it with none (the QEMU test of a
cluster, 2026-12-21).

**What it cannot do.** A flood larger than the line fills the line before
it reaches the machine: only the provider can take it away. Below that,
the SYN proxy holds what a listening socket and the tracker would not
([measurement 0097](../measurements/0097-floods-forgeries-and-the-connection-table.md)).
What these rules cost a packet has not been measured: the namespaces the
measurement ran in were too loaded to show it, and G7 decides.

## IPv6 where the machine joins a network

atomos serves, switches and routes IPv4 alone, inside and outside (F06,
[Q-570](../QUESTIONS.md)) -- a router's uplink to its provider among them.
Where a machine joins, as a client, a network atomos does not manage, IPv6
is to be supported in full, and the firewall covers it there as it covers
IPv4 (A-6).
One derivation says where, [`atomos_config::ipv6`](../../crates/atomos-config/src/ipv6.rs):
a network somebody else runs (`role: consumer`) and no other machine of
the project either, which no route of the machine's leads from or to,
which the internet does not reach into, and which is no PPPoE session.
Whether IPv6 *is* on there is decided at run time, by whose network the
link is on: the atomos Network Manager is to turn it on for the link alone
where the network is foreign (roadmap M21.28, not built yet -- until then
every profile it writes keeps IPv6 disabled, and these rules wait); the
image keeps `disable_ipv6` at 1 everywhere else ([hardening](hardening.md)).
The ruleset holds the boundary on its own, beside that switch, in one set
of links (below).

| Where | What | Why |
| --- | --- | --- |
| `chain boundary`, prerouting at -500, after the loopback; `set ipv6.links` | `meta nfproto ipv6 iifname != @ipv6.links counter drop`; the set's elements those of the networks IPv6 may be on, none on a machine that joins none | IPv6 on any link outside the set -- a network the machine serves or routes, an uplink, a tunnel, one the configuration does not name -- is dropped before the kernel reassembles fragments, at -400, and so before the tracker looks at it: a fragment from such a link is never held for the rest (the oracle `a_fragment_from_a_link_outside_the_set_is_never_held` sends one and finds it dropped at once; a security invariant: the oracle `ipv6_on_a_served_network_s_interface_is_dropped_whatever_its_switch_says` turns IPv6 on for a served network's interface and finds nothing answered) |
| `chain early` | `ip6 saddr :: ip6 daddr != ff02::/16 counter drop`; `meta nfproto ipv6 fib saddr . mark . iif oif missing counter drop` | The unspecified source but for duplicate address detection and listener reports on the link (RFC 4861 7.1.1, RFC 3810 5.2.13); strict reverse-path filtering, as no tunnel carries IPv6. The loopback's address and multicast as sources need no rule: Linux drops them as it takes a packet in, before any hook (RFC 4291 2.5.3, `ip6_rcv_core`) -- measured by the kernel's own count of such packets, `Ip6InHdrErrors` |
| `chain input`, first | `ct state new ip6 saddr @bogons.6 ip6 daddr != @bogons.6 counter drop` | A new conversation from an address no internet sender has to one of the machine's the internet routes to: the IANA IPv6 special-purpose registry's blocks that are not globally reachable, and all but the global unicast space `2000::/3` (RFC 6890, RFC 4291 2.4), less the NAT64 prefix, Teredo and the anycast blocks the registry marks reachable -- a table held to a dated copy of the registry, never a feed |
| `chain input`, after the state check | `icmpv6 type nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 accept`, `icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept`, `icmpv6 type mld-listener-query ip6 hoplimit 1 ip6 saddr fe80::/10 accept`, then `meta l4proto icmpv6 counter drop` | What a host needs of ICMPv6 (RFC 4890 4.4.1), each from the link alone, which its hop limit proves (RFC 4861 6.1.2, 7.1.1, 7.1.2; RFC 3810 5). The errors of its own conversations -- Packet Too Big among them, path MTU discovery (RFC 8201) -- are `related`. Everything else is dropped. The connection tracker finds most of it invalid, as no conversation begins with it, and the state check drops it uncounted: a Redirect (4.4.4), an echo reply nobody asked for, and what Linux does not speak. What it does not find invalid the catch-all drops and counts: a Router Solicitation a host discards (RFC 4861 6.2.6), another host's report, a node information query, and **an echo request**: RFC 4890 4.4.1 lists it among what a node should not drop, and atomos answers none on a network it does not serve, over IPv4 (Q-255) as over IPv6 -- A-6's "v4 = v6" decides |
| `chain input`, an opening | `iifname "<network>" ip6 saddr fe80::/10 <protocol> dport <port> update @<set>.6.seen { ip6 saddr } accept`, beside the IPv4 one | Every opening on a network IPv6 is on is the same opening over IPv6, with the same narrowing: where the IPv4 one is narrowed to the network's range (`internet: outbound`, Q-330), the IPv6 one to the link's neighbours; elsewhere neither is |

**The network's own prefix.** Over IPv4 an opening narrowed to its network
takes its whole `range`; over IPv6 it takes the link-local addresses alone,
as the prefix a foreign network hands out is learnt only from its router's
advertisement, at run time. A neighbour that speaks to the machine's global
address from its own is refused until the advertisement engine (roadmap
M21.28) hands the prefix to a set the ruleset narrows by.

**One set, written twice.** The links IPv6 is taken on are the named set
`ipv6.links` (`atomos_config::ipv6::LINKS`): the image writes its elements
from the configuration, and a link joined at run time on a network nobody
named -- a hotel's Wi-Fi a person joins on the move (layer U, decision
0245) -- is to be added to it while the machine is on it, by the standing
the Network Manager's switch follows, through the firewall owner's socket
(roadmap M21.19, M21.31): the tables are the owner's, so nothing else can
write it. Only a machine with a desktop joins a link so; on every other
the set is declared constant, the kernel refusing any change to it, which
is what the proof takes it to hold. One mechanism from the start, with the same closed floor -- an
empty set, or a link missing from it, has its IPv6 dropped -- and the rest
of IPv6's rules (the unspecified source, the reverse path, the bogons, the
essentials of ICMPv6) written wherever a link may take IPv6 -- a network
IPv6 may be on, or a desktop's link joined at run time
(`atomos_config::ipv6::taken_anywhere`) -- so that a link added finds them
there. A machine whose set is constant and empty -- a router, a server of
networks, a switch -- carries the boundary alone: no rule of IPv6's past
it, no opening and no counting path (REQ-FIREWALL-159). The oracle
`a_link_added_to_the_set_at_run_time_takes_ipv6_and_one_taken_away_drops_it`
adds a link to the empty set of a router with a desktop and takes it away
again, and finds the constant set of a router without one refusing the
link. The owner's writer is bound to add no interface but one the
configuration does not name, never the loopback: what the proof holds the
set to. Until the
owner's element writer exists, a network the configuration does not name
has its IPv6 dropped, IPv4 alone working there. And an answer of a DHCPv6 server (from port 547 to
546) is no reply the connection tracker knows, as the client's question
went to a multicast group: it is dropped, and with it a managed address on
a network that hands out none by SLAAC; the DHCPv6 client that asks
(roadmap M21.28, part 2) brings its opening.

## Threat feeds and countries

A machine one of whose routes crosses it declares an IPv4 interval set for
each threat feed it drops by -- `blocked.feodo`, `blocked.drop` -- and drops
by it in the forward chain, after what is tracked already: a new connection
to a listed address, logged ten a second at most (`atomos-blocked <feed>:`)
and counted (`dropped.<feed>`); one from a listed address, counted
(`refused.<feed>`); and, beside the bogons, a new conversation from one to
the machine itself, counted apart (`repelled.<feed>`) -- but on the
administrators' way in, SSH on a network `ssh.reachable_from` names and the
WireGuard access into one, which no set the machine fills itself may cut
([the proof before the version](#the-proof-before-the-version)). A connection tracked
before a list named one of its ends is forgotten once the sets are loaded,
so that it is cut too. A public service with `countries` has a set
`countries.<codes>` and a rule in the early chain that drops what reaches
its ports over the network the internet reaches into from outside them,
counted as `narrowed.<service>`. Over IPv6, of which no country is known,
nothing reaches them: a network the internet reaches into is IPv4's alone,
and the early chain drops IPv6 there first. Being before the
tracker, the narrowing is asked of answers too: no service is narrowed on
a port the machine's own WireGuard sends from, which the configuration
refuses. The sets are declared empty and filled by
[`threats`](threats.md#the-firewalls-sets)' loader in one transaction at
the ruleset's every load and reload; the countries' are filled first in
the ruleset's own transaction, from the image's floor of DB-IP's
database, by `/usr/share/atomos-feeds/countries.nft`, which the ruleset
includes after its table -- so that a narrowed service is never reached
from the whole internet, not even before the loader runs
([decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)).

## What leaves the networks it serves

Beyond what a route permits, four things are decided of what a client of a
network the machine serves sends out -- each once, in
`atomos_config::egress` and `atomos_config::filtering`, which the ruleset,
the proof and the claims read:

- **What no router forwards** (norms-r6). On a machine that forwards, the
  forward chain drops a new conversation to or from an address of the IANA
  special-purpose registry's blocks that are not forwardable -- the most
  specific block deciding, as the registry's Forwardable column says it
  (RFC 6890; RFC 3927 section 7 for the link-local block) -- counted as
  `dropped.unforwarded`, after the state check. The set `unforwarded` is
  constant: 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, the protocol
  assignments' blocks of 192.0.0.0/24 the registry does not forward, and
  240.0.0.0/4 with the limited broadcast. **A departure:** the three
  documentation blocks -- 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 --
  are not forwardable by the registry, and are forwarded here, because a
  test plays the internet there: the examples and the tests number what
  lies beyond the house in them, and a router that dropped them would
  leave the internet's side untestable. No real
  network is numbered in them (RFC 5737), so the departure costs nothing
  but what a misconfigured client sends there, which crosses as anything
  else does. The kernel's `log_martians` logs what its routing finds
  impossible before the forward hook -- a destination in 0.0.0.0/8 or the
  loopback's -- and sees none of what the early chain drops before it
  ([hardening](hardening.md)).
- **The DNS bypass closed** (roadmap M5.61). On every network whose names
  the machine serves, a client's question to port 53 of any address but the
  machine's own, a broadcast or a group is redirected to the machine's
  resolver, by a chain `redirection` of type nat on prerouting, and the
  client counted in a set of the network's own, `dns.redirected.<network>`,
  its element's counter what was redirected of it. The resolver answers it
  in the network's view -- its filtering, its names, the names it answers
  absent -- whatever resolver the client was told or chose. DNS over TLS
  and over QUIC, port 853, crosses to nobody, counted: the machine alone
  answers there. In the network's view the resolver answers absent Firefox's
  canary `use-application-dns.net` -- which turns Firefox's own DNS over
  HTTPS off -- and `wpad` and `isatap`, alone and beneath every domain its
  clients search, as a client devolves (REQ-NET-609); a network that
  declares a proxy (roadmap M5.130, not built yet) will answer `wpad` with
  it. Kea tells a client of no proxy: its leases carry the router, the
  resolver, the clock and the domain alone, never option 252. Where a
  network's names are left out (`without: [dns, ntp]`, the clock being
  asked by name) the bypass is left open with them: its clients ask a
  resolver that is not this machine's. A route from a network whose
  bypass is closed that names 53 or 853 is refused, as it would say what
  the firewall does not do; one of every port to a network where a machine
  of the project speaks DNS is held as `dns-server-answered-here`, which
  names `without: [dns, ntp]` as the way for its clients to ask that server
  (REQ-FIREWALL-237).
  `atomos dns why`, run on a computer that is a client of such a network,
  says when the answer it was given upstream was the machine's own -- a
  question redirected -- by a question to 240.0.0.53, where nothing
  answers and to which no router forwards, being answered too: the
  redirect takes it before the forward chain drops it, whoever the
  upstream is (REQ-NET-610).
- **The egress default** (roadmap M5.124, Q-561). A route of every port
  from a network to a way out carries every port but a short denylist: the
  registered ports of the protocol catalogue's families `mail_transfer` and
  `legacy_lan` (`atomos_config::protocols::DENIED_OUTWARD`) -- 25, 23, 135
  to 139, 445, 161 and 162, over TCP and UDP. **An exception is a route:**
  a route that names its ports carries those, a port of the denylist among
  them. Each drop is said in the
  kernel's log, `atomos-egress-denied <network>: `, ten a second at most,
  and counted, `egress.denied.<network>`.
- **An egress attempt from a network without an internet route** -- one
  the machine serves that no route takes to a way out -- is said,
  `atomos-egress-unrouted <network>: `, ten a second at most, and counted,
  `egress.unrouted.<network>`, last in the forward chain, before the policy
  drops it.

The two last are **containment signals** (decision 0161,
REQ-OBSERVE-240): the containment engine (roadmap M5.127) reads them, by
the log's prefix and the counter's name. What the input and forward
chains' policies drop is logged by M21.57's policy-drop log, not here.
The proof before the version knows all four: a crossing of the intent
withholds what they drop and redirect, and V1 proves the ruleset drops
exactly that ([below](#the-proof-before-the-version)).

## The proof before the version

Before a plan with the firewall's step exists, the ruleset the step writes
is read as the kernel will load it and proved against what the
configuration means ([decision
0309](../decisions/0309-the-ruleset-proved-from-its-text.md), roadmap
M21.24): `atomos validate` and a build refuse alike where it breaks a
property, each finding said whole. V1 is proved of both families, a
crossing of the configuration being IPv4's alone; V2 of IPv4, the
administrators' ways in being IPv4's; V6 of IPv6 (roadmap M21.29, M4.181).

- **V1, the isolation matrix.** A new conversation crossing the machine,
  between two of its networks or any interface the configuration does not
  name, is accepted only where a crossing permits it -- a route by what it
  carries, a network's clients among themselves unless it keeps them
  apart, a link between sites between the networks it names at its two
  ends (realuse-r12-1) -- whatever the
  threat feeds and the countries hold and however loaded the limits are;
  and what a crossing permits is accepted, below the limits, in some state
  of them.
- **V2, the administrators' way in.** SSH on each interface of a network
  `ssh.reachable_from` names, and the WireGuard access into one, is
  accepted from every address an administrator may come from there --
  anything but a bogon where the internet reaches in, the network's subnet
  otherwise -- below the limits and **whatever every set the machine fills
  itself holds**; and the answer to its first packet, sent by sshd's
  account, leaves by the interface it came in on, whatever the output and
  postrouting hooks hold. A network `ssh.reachable_from` names where no
  way in arrives is refused too: there would be nothing to prove.
- **V6, the IPv6 boundary.** Every IPv6 packet that arrives on an interface
  the configuration does not let IPv6 be on is dropped on the prerouting
  hook before the kernel reassembles fragments -- whatever the sets hold
  and however loaded the limits are -- so that no fragment of it is held,
  no input or forward chain meets it and a flood of it costs no entry in
  the tracker's table. IPv6 may be on the
  networks a machine joins as a client and somebody else runs
  (`atomos_config::ipv6::networks`, A-6); on a router, a server of
  networks or a switch none, and there every interface but the loopback is
  held. The set `ipv6.links` the boundary drops by is judged by what may
  enter it: the networks the image writes into it, and -- only on a
  machine with a desktop session, where a person joins networks nobody
  named -- a link joined at run time, which is to be added by the
  firewall's owner alone (roadmap M21.19, M21.31); never as a set that may
  hold anything. On every other machine the set is declared constant, so
  the kernel holds it to what the image writes. A link too many in it, its
  drop left out or its comparison turned round is refused with the
  interfaces it lets IPv6 in on. And where IPv6 is on, it is held to
  IPv4's default deny: a new IPv6 conversation to the machine is accepted
  only as one of `ICMPv6`'s essentials from the link (RFC 4890 4.4), or on
  a protocol and port a new IPv4 conversation on the same interface is
  accepted on -- from the link's neighbours (`fe80::/10`) alone where IPv4
  takes it only from a site's private, shared or link-local addresses
  (RFC 1918, RFC 6598, RFC 3927), as `internet: outbound` narrows it. Not
  yet held: that such a conversation's source is no IPv6 bogon -- a
  ruleset without the rule over `bogons.6` still proves (roadmap M4.181).

What V2 costs, plainly: the feeds' screen, and a narrowing by country, let
the administrators' way in through. Where `ssh.reachable_from` names a
network the internet reaches into, an address on a drop list reaches sshd
there as any other does -- held by keys alone and by the per-client limit
of new connections -- and `atomos validate` says so in its
[`reached-from-the-internet`](../warnings/reached-from-the-internet.md)
finding for SSH, held until acknowledged. A WireGuard access keeps SSH off
the internet, and the screen whole.

A set is taken as holding only what the ruleset gives it where it is
declared `flags constant`, which the kernel holds to; the sets of bogons,
over either family, are. Every other set, elements given or not, is one
some program may fill -- with anything, unless the one program that writes
it is bounded in what it may add, as the IPv6 boundary's set is. A set of
interfaces' names (`type ifname`) is read on the interfaces' atoms, as an
interface's name in a rule is; a pattern among its elements is refused.

What the machine sends is followed as the kernel runs it (decision 0309,
amended 2026-12-26): the output chains, then the postrouting chains, the
way out chosen before them, and after a route chain that sets a mark every
way out, as the kernel routes such a packet again. `meta skuid` is read by
the account's name: a packet a process's socket sends is its account's,
and one the kernel sends itself -- a reset, an ICMP error, the SYN proxy's
answer, WireGuard's -- is nobody's, which neither `meta skuid "x"` nor
`meta skuid != "x"` matches. The resolver's way out in the clear
(above) is proved so.

The proof reads only what it models where it stands, and refuses the rest
with its line: a ruleset that does not begin with `flush ruleset`, a table
declared twice, an interface name with `*`, `oifname` before the routing
decision, the routing table asked of the interface a packet came in on
(`fib ... iif`, the reverse-path check) on a hook it leaves by, a fragment's offset after the kernel
reassembles fragments (at -400) or a port before, a drop in a translation
chain, a translation of destinations but a `redirect` to the machine
itself on the prerouting hook -- which the proof models: a new packet
translated and addressed to the machine, an established or related one
followed both ways, as its connection may be one the tracker kept from
before the ruleset, an invalid or untracked one going on as it came; a
translation to another
address or port the block that forwards a service the internet reaches
will model --, a socket's owner by its number
rather than its account's name, the SYN proxy outside the input hook, a
`reject` other than `reject with tcp reset` or a reset outside the input,
forward and output hooks or in a translation chain, and a set looked up on
the output or the postrouting hook that a rule of the output hook writes.
On an arriving packet's way a set a rule writes is asked as one filled at
run time -- what the output hook learnt, which that way never meets, and
what a rule on that way writes alike -- holding on the packet's own way
what a write put into it from there on (decision 0465: the set of the
refused a port's guard writes on the loopback, which the wire's rule looks
up). The
module writes none of these; a change of the value that
did would stop the build until the proof models it. The scan service's browse is
one: its sets hold an address and a port (`type ipv4_addr . inet_service`),
and the output hook writes what the input hook looks up. It is written
only where the machine runs the service, which none does before roadmap
M22.130 teaches the proof both (decision 0224).

A refusal names the property, what breaks it, one packet that does, the
rule that decided its fate -- its line in the ruleset as a person is shown it, its text
and its comment -- and what the proof assumed of the sets and the limits on
the way:

```text
V2, the administrators' way in: its first packet of ssh on private is not
accepted -- tcp from 192.168.10.0 port 1 to 192.168.10.1 port 22 (new,
flags syn), in on private, dropped at line 142 of the ruleset (`ct state {
new, untracked } ip saddr @blocked.feodo counter name "repelled.feodo"
drop`), when the set blocked.feodo, filled at run time, holds its ip saddr
```

The proof reads only the part of nftables' language this module writes; a
construct outside it is refused at its line rather than passed over. Every
interface name matched (V3), no route from the internet (V4) and marks and
route tables agreeing (V5) are roadmap M21.42 to M21.44.

### Who reaches what, before the build

The same ruleset answers each claim the image makes of a conversation from
one of its networks to it, at a port or with an echo, or across it -- each
route and its ports, each pair of networks it keeps closed, each echo, each
service from the networks it is reached from and those it is not, the
resolver, the clock and DHCP, the administrators' way in, and the
operator's own tests of a port, a route or an echo from a network -- before
anything is built (the owner, 2026-12-24, D-20261224-1434-19; roadmap M21.55). Each is a
question asked of the evaluation the proof runs, never of a second account
of the configuration: whether a new conversation from a client of one
network reaches the machine's address on another, or a host beyond it, with
a TCP connection or a UDP datagram to a port, an echo, or any of them. The
answer covers every address the network's clients may have, below the
limits and in every state of the sets the machine fills itself:

| Answer | What it means |
| --- | --- |
| reached | every packet of it is accepted, whatever the sets hold |
| depends | every packet of it is accepted on some path, and some of it is dropped on another: while a set the machine fills at run time -- a country's addresses, a threat feed -- holds or does not hold its source, past a limit, or by what it carries; some of it may be accepted on every path |
| partly | some of it is accepted on some path, and the rest on none: an opening narrowed to some sources |
| unreached | none of it is accepted, on any path |

A claim the ruleset already answers otherwise is refused as the proof
refuses, held to what it says of every address a client of its network may
have: a claim that something is reached where none of it is, or that
nothing is reached -- a port that does not answer from a network, nothing
crossing from one network to another -- where some of it is accepted
from a sender no set the machine fills lists, from one of the network's
addresses as from all. That is the state of every ordinary sender, the one
a threat feed that names nobody leaves: a feed's screen in front of an
opening hides nothing.
The refusal says the claim, a packet of it and the rule that decides:

```text
the ruleset this configuration makes answers 1 of the image's claims of who
reaches what otherwise, before the build (D-20261224-1434-19):
firewall:closed/guests->private, which says that nothing of it is reached:
<a packet of it>, in on guests, out on private -- accepted at line <n> of
the ruleset (`iifname "guests" oifname "private" accept`)
```

What depends on a set holding the sender -- a narrowing to countries --
refutes no claim: the run answers it. The proof and these questions are
one evaluation of the ruleset, and the answers are kept with the plan, so
that what shows them -- `atomos diff`, the documentation's figures -- asks
nothing again. A
step of an operator's test of steps is asked in the test's own world, after
its acts, and is the run's alone. [`atomos diff`](../build/diff.md) says the same
answers, each with the rule that decides, where a change makes one another.

## Cut to atomos

**Checked:** 2026-10-19

What was read:

- nftables' and the kernel's behaviour on the machine itself, measured
  ([0043](../measurements/0043-firewall.md)): a ruleset that fails to load, and
  forwarding through a router of three machines;
- the CIS Debian Linux Benchmark's nftables loopback control, as
  [Tenable publishes it for Debian 11](https://www.tenable.com/audits/items/CIS_Debian_Linux_11_v1.0.0_L1_Server.audit:ad0ea2b84c1fc5840a9d9882a3b1e6d2)
  — the Debian 13 benchmark's own tooling,
  [ansible-lockdown's DEBIAN13-CIS](https://github.com/ansible-lockdown/DEBIAN13-CIS),
  implements only `ufw` and leaves nftables to be done by hand;
- `systemd.unit(5)` on `Requires=`, as systemd 257 ships it;
- [CVE-2020-8558](https://github.com/kubernetes/kubernetes/issues/92315):
  kube-proxy setting `route_localnet=1`, which let neighbours reach services
  bound to the loopback;
- the kernel's connection tracking, its entry as the kernel's type information
  describes it and how `nf_conntrack_init_start` sizes the table
  ([0051](../measurements/0051-the-connection-table.md)).

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | NetworkManager requires the firewall's unit (`atomos-firewall.service` since roadmap M21.57) and starts after it | Before, a ruleset that failed to load left the router on every network, serving and routing with no firewall; now it is on none until somebody looks. §12: the firewall is always on |
| Security | `ip saddr 127.0.0.0/8 drop` after `iif lo accept` | CIS's anti-spoofing rule, which holds whatever a package sets `route_localnet` to |
| Speed | Nothing to change, yet | 3.2 Gbit/s across a router took a tenth of its processors; the fast path is asked, Q-155 |
| Security | Every client 8192 forwarded connections at once and 256 new a second; the connection table at least 131072, and 6 % of the memory at 384 bytes an entry, at most 4194304, where the machine carries others' connections | One client filling the table took every new connection from everyone; the kernel's own size is one client's worth on a small machine (Q-156, Q-196) |

What was left, and why:

- **The SYN proxy and the untracked `WireGuard` ports over IPv6**: they
  stand on a network the internet reaches into, which IPv6 never is (F06).
- **`::1` from outside** (CIS's IPv6 half of the loopback rule): Linux drops
  it, and a multicast source, as it takes an IPv6 packet in, before any hook
  of the firewall's (RFC 4291 2.5.3) -- measured in the IPv6 oracle by the
  kernel's own count of them, `Ip6InHdrErrors`.
- **A default-deny policy on output** — the Debian 12 benchmark's 4.3.8,
  "Ensure nftables default deny firewall policy", known here by its title:
  what this machine sends is its own business, as this module has said from
  the start, and turning that round would need every program's outgoing
  traffic named first.
- **A flowtable** (Q-233) — the fast path that hands an established
  connection to the kernel's flowtable, past the chains. Its packets would
  pass every limit, counter and log line of the forward chain by, and TCP
  tracking would be loosened for them; equal security is not to be had in
  principle. What it would have saved, measured on veth pairs where the
  processor is the bottleneck, is [measurement
  0045](../measurements/0045-the-flowtable-on-veth.md): about a tenth.

The claim `firewall:before_the_network` asks systemd on the running machine
what NetworkManager requires and starts after.

## Tests

`crates/atomos-modules/tests/firewall.rs` plans and runs whole configurations
against a sandbox that records what it is asked, and reads the ruleset — level
one, and organised by what can go wrong quietly:

| Group | Tests prove |
| --- | --- |
| Always | A configuration that never mentions a firewall gets one; `nftables` is installed and the owner's `atomos-firewall.service` enabled; the step exists for every configuration; a build that cannot install `nftables` fails rather than writing rules nothing reads; NetworkManager requires the firewall and starts after it on a machine with a network, and nothing is written for it on one without |
| Closed | Both filtering chains drop by default; replies come back in both; `ct state invalid drop` and `iif lo accept`, and the loopback's addresses dropped from anywhere else before the tracker; no `icmp` but an echo on a network the machine serves, counted per client, and through a route that names no port; no rule names this machine's address; a machine that serves and offers nothing has no `iifname` rule at all |
| Opened | A provider network opens 53 and 123, and 67 where it has a pool, each with its reason; two orderings of one configuration give the same ruleset |
| Crossing | Nothing crosses that no route named; a route is one direction; named ports and nothing else, or TCP and UDP and nothing else; a route names its two networks' interfaces and nothing inside them |
| Limits | Every opening has a per-client ceiling, DHCP's by hardware, one by address by the IPv4 address, and where IPv6 is on by the IPv6 address -- the receiver's by its /64; ceilings and the operator's limits sit above the state check; TCP counts new connections and UDP every packet; a route's rate is one named limit each way, which every rule of its entry shares; a network's rate is one named limit each way over every route from it, its tunnel's peers in it too, beside the route's own; a route with no rate gets none invented; byte rates are written as nftables writes them; `hour` is a window; every client's forwarded connections have the same ceilings, in one table, but a network's that says its own, counted in its own sets by the interfaces it arrives on and left out of everyone's; the connection table is sized at boot |
| Translation | A route to a network the internet is behind masquerades on that interface only, reaching in or not; a route between two provided networks translates nothing; a route out over a PPPoE session clamps the segment size on the session's device, and nothing names what it runs over |
| Browse | Where the machine runs the scan service, its browse asked by its account in the output chain and its answers let in from port 5353 of the local networks in the input chain, after the tracker's own; nothing of port 5353 on a machine without a desktop; each set holding twice every address and port a process's browses can ask from until it is collected; and, through the desktop machine's ruleset between two network namespaces (`tests/fixtures/firewall/browse.sh`), over IPv4 from a private address and over IPv6 from a link-local one, a responder's unicast answer reaching the port the account asked from and a datagram from port 5353 to a port nothing asked from dropped -- and the answer dropped too where another account asked |
| Refusals | A step that is no part of the module's, or a ruleset step without its declaration, is refused, said; so is one that does not say what brings the networks up, or how the connection table is sized; a directory where the declaration goes is refused naming the file |

`nftables_accepts_every_ruleset_this_module_writes` is the
[§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)
oracle: fourteen rulesets — a machine that serves nothing, one that serves a
network, one reached over SSH from the network it serves, a gateway with a
WireGuard network of its own, a router whose private network WireGuard peers
join, a router with ports, a limit and translation, the same with its way out
a PPPoE session, with byte rates held each way apart, with a rate held one way
and the other left out, with a route that names no port, with a network's
rate and ceilings of its own, the same beside a wire WireGuard peers join,
an end of a link between sites, and a desktop machine — each put
through `nft --check` in a user and network namespace of its own. The
`mechanism` stage runs it, together with the claims oracle below, and
the module's own `the_scan_service_s_browse_is_answered_through_the_ruleset`,
which loads a desktop's ruleset with the scan service's browse in it --
as the plan writes it where the machine runs the service -- and its
account read from a database bound over the host's `/etc/passwd` in a
mount namespace of its own.

`crates/atomos-modules/tests/filtering.rs` holds what is decided before
the connection tracker: the proxied ports with their segment sizes, their
ceilings counted over the loopback, bogons only where the internet reaches
in, reverse paths strict on wires and loose on tunnels, fragments where
nothing needs one, the flags, and the table fixed or a share. And what a
packet meets, asked of nftables and the kernel themselves between
network namespaces of a user namespace of the test's own
(`tests/fixtures/filtering/behaviour.sh`), each answer shown to depend on
its rules by the same run without them: a SYN under no flood is answered
by the listener itself, at the scale the proxy announces; 30,000 SYNs from
forged sources leave fewer than a thousand entries in the table -- what
passes below the threshold -- while a client connects ten times in ten,
every connection the proxy alone answered reaches the server over the
loopback and no answer to a cookie is refused, and the proxy's SYN-ACK
offers its one byte of window at the server's own scale -- without the
proxy, every forged SYN is an entry; a client that connects again from its port, its
earlier connection still remembered, is handed on both times, and not once
the proxy's answer is tracked (measurement 0354, section 5); a client that
speaks first, its handshake ACK or the proxy's SYN to the server lost once,
writing its request at once or its first byte alone, is handed on with no
cookie refused, and never without the proxy's window, its probes refused
(section 6); a client that
sends no timestamp agrees window scaling and SACK under no flood and
neither under one, and under no flood too where the proxy answers always; a
client's question as another network's address is never answered there; a
bogon's connection is refused at a public address and taken where the
router's own address is special-purpose; a fragment for the router is
dropped and one through it is not, and flags no stack sends are counted; a
client without an address still asks for one; and a connection from afar,
by a second way out whose provider's router forwards it, is answered while
the first way out is up, and not without either mark.

The router's namespace runs under the per-interface settings the image
applies at its start -- its `/etc/sysctl.d`, the ARP filter of
[`hardening`](hardening.md) among them -- and every other namespace under
the kernel's own: a new network namespace copies the host's IPv4
settings (`net.core.devconf_inherit_init_net`), and a host's strict
reverse-path filter or ARP filter decided, on the test laptop, what the
image was to be seen deciding (stage 3 at 758cedc9 and at c4329a0a). With
the image's ARP filter, the router answers no ARP request from an address
its routes lead elsewhere, which is why the sender from afar sits beyond
its provider's router, as every one does: a sender on the provider's wire
asking from an address of another network is answered by nobody.

On a booted machine, the acceptance test of the office gateway example waits for
`Started atomos-firewall.service` — the owner ready once the kernel took the
build's declaration and read it back as declared, the kernel the oracle that
decides. The claims derived from the
configuration:

| Claim | Level | What it asks |
| --- | --- | --- |
| `firewall:hairpin/<network>/<machine>/<protocol>/<port>[/from/<sender>]` | L2 | Where the network's clients are kept apart: `nft -t list ruleset` holds the rule that lets a client through to the machine of the project at its address there, on the port it opens to the network -- `oifname "<network>" [ip saddr <sender> ]ip daddr <address> <protocol> dport <port> accept` (Q-492); an opening narrowed to one sender, as a backup's endpoint is to each machine its hub pulls, claimed once per sender. Said of the machine's entry in the project file; broken by the ruleset taken away |
| `firewall:routes/<from>-><to>` | L4 | Traffic crosses where a route permits it, sent by a host on the source network |
| `firewall:closed/<from>-><to>` | L4 | Traffic does **not** cross, for every ordered pair of networks no route permits — the claims that catch a ruleset that grew a hole |

Both for every ordered pair but two of the machine's several ways out
(Q-272), which the internet joins whatever the machine forwards -- a host on
one reaches the other without it, as the prober's world joins them; the
prober asks a pair it stands on both of.
| `firewall:answers/<network>` | L4 | What answers at the machine's address on the network, asked from it, is what the ruleset opens there, and nothing else — every TCP port scanned, and of UDP the ports a scanner can tell answering: the resolver and the clock, never a `WireGuard` access's, which answers nothing it is not asked in its own protocol. A port opened to one peer's address alone -- the backup's endpoint, a router pair's failover -- is closed to the scanner, and a router pair's standby is not asked for DHCP, as it answers nobody while its partner serves (hot standby, [decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)). DHCP's `udp/67` is asked as a client asks -- whether the prober was handed an address -- since a server answers at the client's port, never at a scanner's (RFC 2131, 4.1). Round 14's security scan by default: a port nobody declared is found, whatever opened it. One list decides both, `atomos_config::openings`, which the ruleset is written from (§11c); broken by a listener of the breaker's own on one port more, opened on the network |
| `firewall:port/<pair>/<port>` | L4 | A host on the route's destination network answers at the named port from its source network, through this machine ([`forwards-port`](../boot/testd.md#the-file-it-reads)) |
| `firewall:echo/<network>`, `firewall:no_echo/<network>` | L4 | An echo sent from the network to the machine's address on it is answered on a network it serves, and on no other (Q-255) — the claim of one the internet is behind points at its `internet` line. Broken by the echo dropped on its way in, or let in where it is not |
| `firewall:within/<network>/<protocol>/<port>`, `firewall:within_link/…` | L2 | On a network whose `internet` is `outbound`: `nft -t list ruleset` holds the opening accepted from the network's IPv4 subnet, `iifname "<network>" ip saddr <subnet> <protocol> dport <port> accept`, and, where IPv6 may be on there, from IPv6 link-local, `… ip6 saddr fe80::/10 …` (Q-330, A-6). Broken by flushing the ruleset |
| `firewall:within/<network>/<protocol>/<port>/<peer>` | L2 | The same of an opening made for one other machine of the project -- the backup's endpoint for its hub or for a machine the hub pulls (Q-454), a cluster's ports for each other member (decision 0148) -- which the ruleset accepts from that machine's address alone, within the subnet: `iifname "<network>" ip saddr <peer> <protocol> dport <port> …`, a claim for each peer, and nothing of IPv6. Broken by flushing the ruleset |
| `firewall:not_beyond/<network>/<protocol>/<port>` | L2 | And no rule accepts it from every source on the interface, `iifname "<network>" <protocol> dport <port> accept`: one claim of a port, however many peers it is opened for. Broken by adding that rule |
| `firewall:echoes/<from>-><to>`, `firewall:no_echoes/<from>-><to>` | L4 | An echo crosses a route that names no port, sent as a host on the source network pings one on the other; and does not cross one that names its ports |
| `services:dhcp/<net>`, `services:resolver/<net>`, `services:ntp/<net>` | L4 | Each provider network reaches what it is served — DHCP only where it has a pool; the keys of its clock over NTS on 4460/tcp, where the machine serves NTS, are [`time`](time.md)'s to claim |
| `services:dhcp_closed/<net>` | L4 | A provider network without a pool is not answered on `udp/67` |
| `services:resolver_closed/<network>/from/<other>`, and the same for `ntp` | L4 | The resolver and the clock on one network's address do not answer from another network, whatever the routes: a route forwards between networks, and the baseline drops a packet for one of this machine's addresses that arrives on another network's interface |
| `ssh:reachable/<net>`, `ssh:unreachable/<net>` | L4 | SSH answers from the networks named, and from no other |
| `firewall:before_the_network` | L2 | `systemctl show` says NetworkManager requires `atomos-firewall.service` and starts after it. Only on a machine with a network |
| `firewall:rate/<pair>/<way>` | L2 | The entry's named limit that way, as `nft list limit` prints it: an entry's ceiling counts what it permits (Q-095), each way on its own (Q-124). Only the ways the rate holds |
| `firewall:rate_counts/<pair>/<way>` | L2 | The entry's rules drop through that limit |
| `firewall:network_rate/<network>/<way>` | L2 | The network's named limit that way, as `nft list limit` prints it: one for what every route from it carries (roadmap M5.64). Only the ways its rate holds |
| `firewall:network_rate_counts/<network>/<way>` | L2 | The routes' rules drop through it |
| `firewall:connection_table` | L3 | The kernel holds the connection table, entries and buckets, at the size the image gave it -- on a machine that carries other machines' connections worked out on the machine from `MemTotal` as `atomos-connection-table` works it out, its buckets rounded up to a whole page of them as the kernel rounds them. Broken by a smaller one |
| `firewall:tracking/whole` | L3 | Where a port is proxied, the tracker takes up no connection in its middle, as `net.netfilter.nf_conntrack_tcp_loose` under `/proc/sys` says (`kernel-setting`) |
| `firewall:tracking/accounted` | L3 | Where the machine dials a PPPoE session, the tracker counts each connection's packets and bytes both ways and stamps when it began, `nf_conntrack_acct` and `nf_conntrack_timestamp` 1 as their files under `/proc/sys` say (roadmap M21.33). Broken by both turned off, each written to its file |
| `firewall:handshake_thresholds` | L3 | Where a port is proxied, each port's limit is the rate `atomos-connection-table` derives from the table it sized, worked out on the machine as it works it out: a sixteenth of the table over 120 s over the proxied ports, at least one. Broken by every limit at one a second, the ruleset loaded again |
| `firewall:tracking/routed` | L3 | Where the machine carries other machines' connections, an idle established one it routes is kept the kernel's five days, as `net.netfilter.nf_conntrack_tcp_timeout_established` under `/proc/sys` says (`kernel-setting`): nothing global lowers it. Broken as its kind is, by another value written there |
| `firewall:tracking/translated` | L3 | Where the machine translates, the timeout object holds 7,440 seconds of an idle established connection, and the `translation` chain sets it on each connection it translates. Broken by the rule taken out of `translation` |
| `firewall:synproxy/<network>/<port>` | L4 | On a network the internet reaches into, while SYNs from forged sources flood the port, the SYN proxy answers them -- its SYN-ACKs, seen where the machine sends them, offer the one byte of window the firewall writes and the scale it announces -- and a client of the prober's own connects ten times in ten, while another, which speaks first and never sends its handshake's last ACK, is handed on by its first byte ([`synproxied`](../boot/testd.md#the-file-it-reads)); and the flood, asked once more between two counts of the machine's table (`tracked` on its daemon's line), leaves no more in it than a sixteenth of it. Broken by keeping the SYN from the tracker no longer |
| `firewall:window_scale/<network>/<port>` | L4 | Under no flood, a SYN to the port is answered by the listening socket itself -- its SYN-ACK offers a window -- at the scale the proxy announces in its stead ([`window-scaled`](../boot/testd.md#the-file-it-reads)). Broken by a larger `rmem_max`, which grows the listener's scale |
| `firewall:unspoofed/<network>` | L4 | On a network this machine serves, a SYN to its resolver over TCP whose source is the prober's address on another network is dropped: nothing reaches that network, where an honest SYN is answered ([`unspoofed`](../boot/testd.md#the-file-it-reads)). Broken by the ruleset's `fib saddr` rules taken out: the kernel's own filter is off, so nothing else drops it. And on a network the internet reaches into, a SYN to its first proxied port whose source is the prober's address on the first network this machine serves -- a client's of its own, which nothing from the internet carries -- is dropped the same; broken there by the `fib saddr` rules and the `@bogons` rules taken out, as an address of a private range is a bogon as well |
| `firewall:reverse_path/<tunnel>` | L2 | Each `WireGuard` tunnel's interface, an access's or a link's, is filtered loosely: the early chain's loose rule names it and the strict one leaves it out. Broken by the loose rules taken out |
| `firewall:bogons/<network>` | L4 | On a network the internet reaches into at a written address it routes to, a handshake from 192.0.2.66 to the first proxied port is refused, where the prober's own is answered ([`bogon-refused`](../boot/testd.md#the-file-it-reads)). Broken by the `@bogons` rules taken out |
| `firewall:resolver_walled` | L4 | On a machine that runs its own resolver and has a way out, the wall's counted drop stands in `output`, and its counter `clear.unbound`, which counts the resolver's own questions alone, does not grow while the resolver is asked a name beneath each zone it holds and a name of the world's; a rule or counter missing fails it. Read as it stands: nothing is told the resolver, started again or flushed (D-20261224-1421). Broken by the wall's counted drop taken out |
| `firewall:limit/<network>/<protocol>/<port>` | L2 | `nft -t list ruleset` on the machine holds each opening's limit per source, at the ceiling the opening carries, as nft lists it back |
| `firewall:ceiling/concurrent`, `firewall:ceiling/new` | L2 | `nft -t list ruleset` on the machine holds every client's ceilings, the same for each |
| `firewall:ceiling/<network>/concurrent`, `firewall:ceiling/<network>/new` | L2 | And a network's own, for each it says, of its line in the project file |

The ceilings are claimed as rules and not driven: reaching one from a network
takes 8193 connections of one client held open, and what `ct count over` does
with them is nftables' to test. That each rule holds every client alike, the
module's tests pin.

The L4 claims are approached from the networks, not asked of the machine, so the
daemon in the image reports them as **elsewhere**
([what it can answer](../boot/testd.md#what-it-can-answer-and-what-it-cannot)),
and [the prober](../boot/testd.md#as-the-prober) at the other end of every wire
answers them, from each network in turn.

Every L2 claim looks for a needle in what `nft` says on the machine, and a
needle can be wrong in two ways: too loose, so that it passes on something every
ruleset has, or spelled differently from nftables, so that it can never pass.
`every_claim_about_the_ruleset_is_answered_by_nftables_itself` loads each
fixture's ruleset into nftables, runs every claim's own command against it, and
requires each to come out as it would on a machine that did what the
configuration says. That is why the ruleset is written in the form nftables
lists — a packet limit with its burst, a byte limit in the largest unit that
divides it, a set's addresses in ascending order.

An opening made for one other machine of the project is accepted from that
machine's address alone, on a network the internet is behind as on any other,
and its claim asks that rule, the peer in its name: the claim once asked the
subnet's, which the ruleset never writes for it, and failed on every backed-up
machine and hub of an office behind its router (realuse-r26-1). The claims of
the endpoint, of a hub pulling two machines and of each machine it pulls
(`a_hub_and_the_machines_it_pulls_hold_their_claims_of_the_endpoint_on_the_loaded_ruleset`),
and of a cluster's ports on a member of three
(`a_member_holds_its_claims_of_each_other_member_s_accept_on_the_loaded_ruleset`)
are each asked of nftables' listing of the ruleset the image loads: held,
failed once broken by their own breaker, held again once mended. Booted, the
backed-up site behind a router, the prober standing at it
(`a_hub_and_its_machine_behind_a_router_each_hold_the_endpoint_s_accept_from_the_other_alone`):
in its one run so far both endpoint claims and `firewall:not_beyond` held on
both machines; the test's green waits for `backup:headroom` on a pool of 1 GiB,
which failed it (open-reds row 177, poolkeepsroom's). A pair's failover is made
on the networks the pair runs, where nothing is narrowed to a subnet (Q-330).

## Pitfalls

- **Nothing is reachable that was not named — and ping is named for you.**
  The machine answers an echo on each network it serves, ten a second from
  one client, and on no other — never on one the internet is behind (Q-255); a route that
  names no port carries an echo beside TCP and UDP, and a route that names
  its ports carries none. Any other ICMP from outside has no rule and no
  field.
- **A ruleset that does not load takes the network with it**, on purpose: the
  machine is then reachable on no network and says why on its console. A
  restart of the owner would restart NetworkManager too; it is refused by
  hand as a stop is (below).
- **Nobody switches the firewall off while the machine runs**
  ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md#kept-on-while-the-machine-runs-2026-12-24),
  D-20261224-1421), not to look for a fault either: `systemctl stop
  atomos-firewall` and `systemctl restart atomos-firewall` are refused,
  root's too -- systemd says the unit "may be requested by dependency only"
  and points at `systemctl status atomos-firewall`, which lists the drop-in
  `10-atomos-kept-on.conf` among its files and as its `Docs:`; the
  drop-in's header says why and names the Manual's section "A protection
  stays on while the machine runs" -- and `systemctl rescue` leaves it
  loaded. A firewall is changed in the project, tested, then rolled out as
  a new version. The machine's shutdown, reboot and an update's restart
  stop it as before. Root can still take its service away beside systemd
  -- the drop-in lifted, the unit masked (`systemctl mask --runtime` and
  `systemctl daemon-reload`) and stopped -- which is a departure from the
  plan: the claims `firewall:kept_on/atomos-firewall.service`, which reads
  `CanStop=no`, and `firewall:answers/...` fail when the state is next
  read, not at once, and the machine's next start brings the plan back.
  The table stays loaded through such a stop, owned by the socket systemd
  keeps, and no other socket changes it: `nft flush ruleset` leaves it, the
  kernel refusing another socket's change of an owned table (decision
  0450); a change that does get in -- a table another socket adopted while
  none owned it -- the owner says as drift as it finds it.
- **A route is one direction.** `from: private, to: external` lets `private`
  start conversations; `external` starting one towards `private` is a second
  route.
- **A route out by one of several ways out is a route out by each.** A
  machine that goes out by several networks in the order their `priority`
  says (Q-272) takes whichever is up, and what a network behind it sends
  leaves by that one: a network routed to the first and not to the next would
  be cut off the moment the next is taken, and is refused at the route's
  `to`, naming the way out it lacks. Each way out masquerades what leaves by
  it, and each that the internet reaches into answers a WireGuard access's or
  a link's port.
- **Networks are the unit, and nothing inside one is told apart** (the
  owner's decision of 2026-12-16). There is no field for a set of clients
  inside a network, a client's address or its hardware address: any client
  on the network may take either, so a rule about one holds nothing, and it
  would be a second way of segmenting beside the networks. A device is on the
  network its 802.1X certificate or its port puts it on; a class of devices
  that needs other rules is a network of its own, as the printers are below.
  A fixed address or a reservation for a device that runs no atomos image is
  the device directory's, at run time, and not this file's: `atomos device`
  assigns it ([roadmap M18.33](../planning/roadmap.md)), which is not built
  yet. Until it is, such a device takes an address outside the network's pool
  by hand, and nothing here gives it one.
- **The same permission twice is refused**: a port twice in one entry, and
  two entries for the same pair -- where one carrying every port of the other
  adds nothing, and otherwise one entry with the ports of both says the same.
- **A route from a network to itself is refused**, with the reason that
  holds of the network. Where the machine keeps its clients apart (Q-492),
  what one client sends another passes through the machine and is dropped,
  but for what a machine of the project opens on the network; a route within
  one network is not built (Q-492's second half, roadmap M5.67). Where the
  machine provides the network with `isolation: none`, its clients reach
  each other already. On a network the machine does not provide, their
  traffic never passes through it.
- **A route's rate counts its entry.** An entry with a rate is a named limit
  of its own each way, `route.<from>.<to>.<way>`, and every rule the entry
  becomes -- TCP and UDP, an echo -- drops through it, so one ceiling stays
  one (Q-095).
- **A network's rate needs a route from it, and its ceilings something its
  clients start here.** The rate counts what the routes from the network
  carry; on a network no route leaves it would hold nothing, and is
  refused. The ceilings hold what its clients start through this machine --
  through a route from it, to each other -- all of them where it says
  `isolation: none`, and where it keeps them apart to what a machine of the
  project there opens (Q-492) -- or across a link between sites that names
  the network to cross (Q-274, realuse-r12-1);
  where none does, they are refused, once the project is assembled. Both are the network's provider's: written on a network nobody of
  the project provides, they are refused at their line (§11b).
- **A machine that runs no network cannot route.** A route on a machine whose
  networks are all `consumer` is refused.
- **A port number is just a number.** Routing to `udp/53` on another network is
  permitted — you may run your own resolver there. What is protected is this
  machine's own resolver, DHCP server and clock, and their reachability follows
  from the roles and the routes.
- **`internet: exposed` named in `reachable_from` makes a service public**
  (Q-336), and its opening on that network accepts any sender, counted per
  sender; where the service has no business there, the build warns
  ([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)).
- **The rules match interface names**, which are the networks' names. Until a
  network is bound to a device — by a settings file, a `socket:` or the installer
  — nothing arrives on an interface of that name.
- **A change to the network by hand is said, never undone; the protections
  are the exceptions.** Under atomos's own Network Manager, links,
  addresses, routes and rules an administrator changes with `ip` stay as
  changed until it or the machine starts again, and are said in the
  journal at `warning` ([`networks`](networks.md#pitfalls),
  D-20261223-0659-5). Images run NetworkManager until atomos's own ships
  (roadmap M21); on them this is not yet how the network behaves. The
  ruleset is not changed by hand at all once `atomos-firewall` owns its
  tables (A-9, roadmap M21.19). One known departure from the rule stays
  open until roadmap M21.20: a plain stop by hand of a network's ingress
  protection is undone by the per-network units' own `Upholds=` and
  udev's restart. M21.20 ends it, when the Network Manager attaches the
  program itself: a stop then stands, is said, and lasts until a restart.
  It is never refused -- `RefuseManualStop=` would block a full
  administrator (D-20261224-1452) -- and the units are not changed before,
  as work on what M21.20 removes (roadmap M5.49).
- **A changed ruleset remakes whole chains, and resets their counters.**
  The owner's load is one transaction of nf_tables, so a packet meets
  either the ruleset before or the one after, never a chain half made. Its
  unit of change is the chain, not the rule: a chain whose rules differ in
  any one is emptied and filled again, and where a set, a named object
  (a limit, a counter, a timeout policy) or a chain itself is made again --
  its declaration changed -- every chain's rules are, as a rule may refer
  to it and the kernel takes nothing away under a rule. What a remade rule
  held is reset with it: its own counters (the packets and bytes `nft list
  ruleset` shows), its own rate limits' buckets -- the limit of the logged
  drops at the end of `input` and `forward` (R25-6) among them, which so
  logs its burst again at once.
  What stays: the sets' elements, which rules and callers wrote, each
  client's `ct count` and rate among them (a set is made again only where
  its declaration changed); the named objects whose declaration is the
  same; the chains whose rules are the same; the connection tracker's
  entries. A ruleset changes only with a new version or the owner's start
  after one, so a reset comes with an update, never between two. Replacing single rules
  would take each rule's place and handle: the held rules compared with
  the value's in order, the ones that differ deleted by their handles and
  the new ones placed after a kept neighbour's handle (or after a rule
  added in the same transaction, by its position's id); and for a set or
  an object made again, only the rules that refer to it -- which the
  owner would have to find in each rule's expressions -- taken out and put
  back around it (decision 0450, as amended 2027-01-01; the coordinator's
  ruling of 2026-12-24 that only the rules that differ are replaced stays
  the aim).
- **A copy under `files` to `/etc/atomos-firewall/declaration.json` is refused.** The ruleset is the
  firewall's file, and two writers for it would leave the machine with whichever
  ran last.
- **A byte rate per hour is refused** rather than quietly turned into another
  number.

## Example

### Minimal

No `firewall` block, and still a firewall: input and forward drop everything,
output is open, and a machine that serves nothing opens nothing.

```yaml
# appliance.atomos.yaml
```

### Realistic

A router with three networks of its own and an uplink. Each provider network
is served its resolver, DHCP and clock, the clock's keys over NTS since the
machine has a domain and a vault that opens at boot; `private` reaches SSH.
The printers are a network of their own, `printers`, which their port or
their certificate puts them on: `private` may reach their print port, held to
a thousand packets a minute, and they reach nothing themselves -- no route
leaves their network. Guests may browse, slowed to ten megabytes a
second down and two up; and everything leaving through `external` leaves as
this machine:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: guests
    socket: pci-0000:00:11.0
    tagged: false
    role: provider
  - network: printers
    socket: pci-0000:00:12.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:13.0
    tagged: false

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: ada
    service: false

ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop

vault:
  unlock: passphrase

firewall:
  routes:
    - from: private
      to: external
    - from: guests
      to: external
      ports: [tcp/80, tcp/443, udp/443]
      download: 10MiB/s
      upload: 2MiB/s
    - from: private
      to: printers
      ports: [tcp/631]
      rate: 1000/min

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

### Refused

nftables counts bytes per second or per minute, and no further:

```yaml refused firewall.routes.rate
# gw01.atomos.yaml
networks:
  - network: guests
    role: provider
  - network: external

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: guests
      to: external
      rate: 100MiB/h
```

## See also

- [networks](networks.md) — the roles and names every rule is built from
- [ssh](ssh.md) — the other opening a configuration asks for
- [unbound](unbound.md), [kea](kea.md) and [time](time.md) — what a provider network is served
- [hardening](hardening.md) — the kernel's half of the network hardening
- [apt](apt.md) — installs `nftables`
- [systemd-unit](systemd-unit.md) — enables the unit that loads the ruleset
