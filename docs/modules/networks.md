# networks

## Summary

What this machine is on each network. A network has two halves: what is served
*on* it, which this module builds, and which socket it *is*, which comes from
outside the configuration ([Q-034](../QUESTIONS.md#settled)) — from the
machine's [settings](../settings.md), which the installer writes, or which
`atomos build --settings` is given for a machine whose wiring is known when it
is built. With them, this module writes the profiles that bind each network to
its socket.

What it builds, from the machine's `networks` and `dns` blocks and what the
project says of each network and of the domain:

- **The backend, once per machine.** If any network is declared,
  [`networkmanager`](networkmanager.md) is installed and settled.
- **Who the machine itself asks about names** ([Q-053](../QUESTIONS.md#settled)),
  one derived answer -- `Config::resolution` in `atomos-config` -- that the
  resolver file, the resolver, NetworkManager's settings and profiles, the
  decision `atomos validate` prints and the claims all read, so that no two
  of them can disagree:

  | The machine | It asks | What follows |
  | --- | --- | --- |
  | Provides a network, a `WireGuard` network of its own among them | Its own resolver | `/etc/resolv.conf` says `nameserver 127.0.0.1`, [`unbound`](unbound.md) also listens on the loopback, NetworkManager is told the file is not its to write |
  | Provides none, and its `dns` block names its resolvers -- a server behind somebody else's router, or a machine on any network at all | Its own resolver, as well | The same: Unbound asks the block's resolvers over TLS and checks every answer, as the block says, which a resolver named to NetworkManager would be asked in the clear and unchecked (the coordinator's decision of 2026-12-22 on item 11.8, which the owner's answer to cp-1 confirmed (D-20261231-1858-2), amending Q-053). On a network the project's machine runs, the project's names -- the instance's domain, and the network's reverse zones -- are asked of that machine's resolver, which alone knows them, over TLS under its name there ([`unbound`](unbound.md#dns-over-tls-for-the-projects-machines), M5.132) |
  | Provides none and has no `dns` block, but is on a network the project's machine runs -- at a fixed address or by DHCP -- and every network that tells it a resolver is the project's | Its own resolver, as well | The same, and Unbound asks every name of the project's resolvers over TLS under their names there, and of nobody else (`Forwarding::Project`; D-20261224-0545, M3.196's first sentence); its profiles name no resolver |
  | Has no `dns` block and joins a network nobody here runs by DHCP or PPPoE -- alone, or beside a network the project's machine runs | What its networks name | `/etc/resolv.conf` is a link to the file NetworkManager writes under `/run`, so that NetworkManager, confined, never writes into `/etc`. No resolver of its own runs: a resolver a foreign network hands out, learned and authenticated, is M3.196's |
  | Holds fixed addresses on networks nobody here runs, none its way out, and has no `dns` block | Nobody | The same link, and nothing in the file it points at |
- **Where the resolver forwards to** — the `dns` block, written by `unbound`.
- **Every `provider` network served**, by default with everything atomos
  serves on a network and each service left out on its own
  ([below](#the-services-of-a-network-one-by-one)): its names by
  [`unbound`](unbound.md), its subdomain answered here, its time by
  [`time`](time.md), and where it has a pool, addresses by [`kea`](kea.md),
  with a router, and the resolver and the clock that are served there. A
  `consumer` network gets nothing, and that is the claim worth making: a DHCP
  server on somebody else's uplink breaks their network and is invisible
  from ours.
- **On a client of a network kept apart** -- a network a machine of the
  project provides and keeps its clients apart on, the standard (Q-492) --
  the agent observes it for a device that reaches this machine directly,
  past the provider: `atomos-node observe-isolation`, its settings and its
  unit ([below](#isolation-leaks-found-at-run-time), roadmap M5.74). It
  reads the kernel's neighbour table and says what it finds; it changes
  nothing on the network.
- **On a machine whose way out a DHCP lease numbers, beside a tunnel that
  carries anything** -- a link between sites, a WireGuard network --, the
  agent observes the way out for a network that overlaps what a tunnel
  carries: `atomos-node observe-overlap`, its settings and its unit
  ([below](#a-way-out-numbered-into-what-a-tunnel-carries), attack-r7-1).
  It reads the kernel's addresses and says what it finds; it changes
  nothing on the network.
- **On a member of a router pair** (`instances: pair`, Q-378,
  [decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)):
  on each network the pair provides, the address the project gives the
  provider -- written, or the range's first host -- is the pair's virtual
  address, which one member at a time is to hold through VRRP, the network
  subsystem's engine (roadmap M21.11); each member has an address of its own
  there, derived from its member's name (`<pair>-a`, `<pair>-b`) as a single
  machine's is, and that is the address its profile sets -- so a pair
  provides only a network with a `range`. The virtual address counts as
  held: it lies outside the network's `dhcp` run, and no other machine may
  write it. The clients are told the virtual address as their router,
  resolver and clock; Unbound answers on it too, and on each network with
  `dhcp` the network's Kea shares its leases with the partner's
  ([`kea`](kea.md#a-router-pair)). The two members are one
  provider of each network, by the pair's name, and neither is told of the
  other as a neighbour it provides for. Until that engine is built and
  the failover is gated on it (roadmap M5.5), `atomos validate` and
  `atomos build` refuse a member at `machines.instances`, naming M21.11
  and M5.5; what is described here is read,
  assembled and tested, and built into no image.

The build log shows it as these steps, in this order:

| Step | When | Why it is a step of its own |
| --- | --- | --- |
| `Install NetworkManager to manage the interfaces` | `networks` is not empty | One for the machine: a second network does not install the backend again |
| `Configure DNS forwarding (Unbound): <a>, <b>`, or `… over TLS: …` | A `dns` block exists: the machine asks its own resolver | Where the machine asks is one fact about the machine |
| `Configure DNS for this machine's own names alone (Unbound): it has no way out` | The machine provides a network and has no way out (Q-268) | The same fact, with nobody to ask |
| `Configure DHCP (Kea) on: <a>, <b>` | A `provider` network has `dhcp` | Kea is one server for every network it hands addresses out on; on a member of a router pair the step also says each network's failover, a line each |
| `Configure DHCP and DNS for network <name>`, `Configure DNS for …` without a pool, or `Configure DHCP for …` where `without` leaves its DNS out | Once per `provider` network that serves its names or hands addresses out | Adding a second network does not redo the first, because each has its own cache key |
| `Order the ways out: <first>, then <next>` | The machine goes out by several networks (Q-272, multi-WAN) | One file for the machine, `/etc/sysctl.d/70-atomos-ways-out.conf`: a way out whose link is down is left off the routes (`ignore_routes_with_linkdown`), each by name |
| `Observe <network>, <network> for a device that reaches this machine directly` | The machine is a client of a network a machine of its project provides and keeps apart | One file for the machine, `/etc/atomos/isolation` -- each such network and its provider's address there -- and the observer's unit |
| `Observe <way out>, <way out> for a network that overlaps what a tunnel carries` | A way out takes its address by DHCP and a tunnel of the machine carries anything (attack-r7-1) | One file for the machine, `/etc/atomos/overlap` -- each such way out and each tunnel's prefixes -- and the observer's unit |
| `Bind networks to the interfaces of <machine>` | Built with `--settings`, or a network names its `socket:` | Every profile is in the step, so a changed binding is a changed key and nothing else runs again. A WireGuard network of its own is on no socket, and its profile is bound whichever networks the settings put where; a network with a wire that an access joins gets the tunnel's profile beside the wire's |

## Parameters

A network has two halves in a project ([projects](../planning/projects.md#networks)):
what is the network's own, said once in `atomos.project.yaml`, and what each
machine on it is there, said in the machine's file. "Bound" is a field the
profiles carry: read when the image is built for one machine with
`--settings` or for a network that names its `socket:`, and by the installer when
there is one ([the network phase](../planning/the-network-phase.md)).

**The network's**, in `atomos.project.yaml` under `networks`:

| Field | Type | Default | Required | Meaning | Read here |
| --- | --- | --- | --- | --- | --- |
| `name` | [a name](../schema/rules.md#names): lowercase letters, digits and hyphens, at most 15 | — | yes | The logical name — `private`, never `eth0`. It becomes the interface name, the name in the ruleset and the resolver's and the DHCP server's files, which is why it is short; names are unique among the project's networks and links | Yes |
| `range` | IPv4 network, `192.168.10.0/24` | none | for a network a machine of the project provides | Its addresses. A provider's address is its first host unless the provider writes another, and an address a machine writes on it is the address alone, the prefix being the range's. Absent for a network somebody else runs and hands an address on. No two of the project's networks' ranges share an address: a route, or a link between two sites, would carry it to one of them | Yes |
| `vlan` | integer, 1–4094 | none | on a network a machine of the project provides with a wire | The VLAN id the network is carried under, which every machine on it and the switch agree on. A provided network without one is refused unless it is a [WireGuard](wireguard.md) network of its own. It belongs to the network, not to a machine's wiring; whether a machine's socket carries it tagged or untagged is the settings' question. Unique among the networks the machines of one site are on -- a site's switches carry one id as one broadcast domain; two sites' wires are apart, and each may use an id the other does, as two lines of a provider that asks for VLAN 7 | Bound |
| `internet` | `none` \| `outbound` \| `exposed` | `none` | no | What the internet is to the network (Q-330). `none`: it is not behind it. `outbound`: it is behind it and does not reach in -- a router of somebody else's translates the addresses; every machine on it takes its default route there, and it is an inward network, whose inward services -- SSH, and everything `reachable_from` names -- are accepted from its own `range` (or a machine's fixed address's subnet) and IPv6 link-local alone. `exposed`: the internet reaches in -- PPPoE, a public address; nothing inward answers there. A machine on two that are `exposed` says which it goes out by first, each's `priority` (Q-272): which one an opening, a certificate or a peer's endpoint means is never the order of the file. Only a network the machines join: one a machine of the project provides is behind it, never the internet. A machine's way out is derived from it (Q-272). On a network with `none`, a DHCP lease answers for the private ranges and the network's `range` alone, by routes wholly inside one, after the machine's own routes ([below](#a-lease-on-a-network-that-is-no-way-out)) | Bound |
| `subdomain` | one DNS label, `a-z`, `0-9`, `-`, at most 63 | none | no | The name this network answers under, below the project's `domain`, by its provider. Only with a `domain`, and one network's among the project's. A network with a pool and no `subdomain` answers under its `name`: its clients name themselves, and a client's name is never directly under the `domain`, where it could shadow a public name ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)) | Yes |
| `dhcp` | `first-last`, two IPv4 addresses | none | no | The addresses its provider hands out. Inside the `range`, and only beside one; not containing the provider's address, the network's own or its broadcast address, nor any machine's fixed address or WireGuard peer's on the network | Yes |
| `isolation` | `none` | its clients kept apart, never written | no | What the network's provider keeps apart: its clients from each other, the standard (Q-492; `isolation: clients` written is refused, atomos's standard being written only to depart from it, [decision 0100](../decisions/0100-no-implicit-choices.md)) -- WireGuard's peers among them. A client reaches another only through the provider, and only on what a machine of the project on the network opens to it (`reachable_from`), at that machine's address: [the firewall](firewall.md#clients-kept-apart). `none`: they reach each other unfiltered, a weakening held until it is acknowledged, [`clients-not-isolated`](../warnings/clients-not-isolated.md). On a wire what one client sends another reaches the provider only where the switch keeps its ports apart: until atomos detects the wiring (M5.74) the provider answers there for no address but its own, and says once for the machine that isolation on its wired networks depends on the switch, [`clients-isolated-on-a-wire`](../warnings/clients-isolated-on-a-wire.md) | Yes |
| `rate`, `upload`, `download` | [a rate](../schema/rules.md#values), `20MiB/s` | none | no | What the network's clients start through its provider, every route from it taken together: `rate` both ways alike, or `upload` and `download` each its own, a way left out not held. One named limit each way beside each route's own; refused on a network no route leaves, and on one nobody of the project provides (roadmap M5.64, [firewall](firewall.md)) | Yes |
| `connections.concurrent`, `connections.new` | 1 to 131072; `1/s` to `65535/s` | what every client may: 8192 and `256/s` | no | What each of the network's clients may have forwarded through its provider, raised or lowered from the image's own, either or both; refused where its clients start nothing through its provider, and on a network nobody of the project provides (roadmap M5.64, [firewall](firewall.md)) | Yes |
| `wifi.ssid` | string, 1–32 bytes, no control characters | — | with `wifi` | The wireless network machines join, as it is broadcast. Joined, never provided: being the access point is refused | Bound |
| `wifi.passphrase` | `vault:<entry>` | — | with `wifi` | Where the passphrase comes from. A literal is refused by the field's type; the profile says an agent holds it, and the keyring gives it to NetworkManager ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)). At least 12 characters of text (SAE's floor, the cryptography standard of 2026-12-13): `validate` cannot see the secret, so the build of a project's machine and `atomos test` refuse a shorter one as they read the vault, naming the entry and never the secret | Bound: the entry's name, for the keyring, never the secret |
| `vpn` | block | none | no | The devices that reach the network through a WireGuard tunnel, its provider their end ([wireguard](wireguard.md)) | Yes |
| `without` | list of `dns`, `ntp` | nothing left out | no | What its provider does not serve on it of all atomos serves on a network ([below](#the-services-of-a-network-one-by-one)): `[ntp]`, its time; `[dns, ntp]`, its names and its time -- `dns` alone is refused, as the clock is asked for by the name the resolver answers. DHCP is left out by leaving out `dhcp`, and `dhcp` here is refused; so are an empty list, a service twice, a `subdomain` beside `dns`, the field on a network nobody of the project provides, and `[ntp]` where the instance has a domain and its provider serves the time of no other network: its DNS over TLS would have no intermediate to be issued from ([below](#the-services-of-a-network-one-by-one)) | Yes |

**The machine's**, in its file under `networks`:

| Field | Type | Default | Required | Meaning | Read here |
| --- | --- | --- | --- | --- | --- |
| `networks` | list | empty | no | The networks this machine is on. Empty means no backend at all | Yes |
| `networks.network` | a name | — | yes | A network the project declares, by its name | Yes |
| `networks.role` | `consumer` \| `provider` | `consumer` | no | `consumer`: somebody else runs this network and the machine is on it. `provider`: the machine runs it — addresses it, serves DHCP, answers DNS. One provider per network in the project; a class never provides | Yes |
| `networks.address` | `dhcp` or an IPv4 address | with a `pppoe` block: the session's; a provider's: the range's first host; a single machine's on a network with a `range` that a machine of the project provides: derived from its name; any other: `dhcp` | no | How this machine gets its address. A network with a `pppoe` block dials it, and an `address` beside the block is refused. A provider's is the range's first host unless written. A single machine's (`instances: one`) on a network with a `range` that a machine of the project provides is derived from its name unless written: the first eight bytes of the name's SHA-256, modulo the number of the range's hosts outside the `dhcp` run, pick one of them, counted in order (as an account's id is, Q-125); where that host is held -- the provider's, a fixed address another machine writes, a WireGuard peer's, or one derived from a name that sorts first -- it takes the next free one, round to the first again. The names are taken in their order, never the files', so the address moves only when another takes its host, and a range with no free host left is refused. The machine sets it itself, its provider's resolver answers its name with it, and the build says it among its decisions (`address`), with the host its name leads to and whose that is where it took the next. A member of a router pair takes its own the same way, from its member's name, on the networks the pair provides too, where what is written or derived for the provider is the pair's virtual address; a fixed address on a network the pair does not provide is refused, as one address cannot be both members' ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)). A class is handed its addresses by DHCP; on a network nobody in the project provides, a machine that writes none takes one by DHCP, which is what a machine on somebody else's network does. A fixed one is a host's: not the network's own or broadcast address (a `/31` has neither), not loopback, multicast or reserved. On a network with a `range` it is the address alone; on one without, with its prefix length. One host's on the network, across the project: not another machine's, not its provider's -- the range's first host unless written -- and not a WireGuard peer's; and outside the run its provider hands out | Yes, for a `provider` |
| `networks.gateway` | IPv4 address | — | beside a fixed address on a network whose `internet` is `outbound` or `exposed` | The router the internet is behind, which a provider that hands out a fixed address names with it (Q-275): an address of the network's, a host's, not this machine's own. The profile's `gateway=`, and `networks:way_out` asks that the way out leads through it. Refused anywhere else: an address taken by DHCP or a session dialled comes with its router | Bound |
| `networks.priority` | a count, from 1 | — | on each of several networks the internet is behind; refused on a machine's one way out, on a network that is no way out, and at 0 | Its place among the machine's ways out (Q-272, multi-WAN): 1 the one it goes out by while it can, 2 the next, and so on -- fibre before DSL before LTE. Each way out keeps its routes in a routing table of its own, 1000 and its place (the profile's `route-table=`), its default at a metric a hundred apart per place, 100 for the first (`route-metric=`); `main` then holds no default. Three rules of the profile's ask the table, each at a priority of its own after `main`'s: 33000 and its place, its subnets without its default (`suppress_prefixlength 0`), so that its neighbours are reached on it whichever is first; 34000 and its place, what the firewall marked with its table -- what arrived by it, for the reverse-path check, and what the machine sends from its address there, so that an answer leaves by the way its question came ([firewall](firewall.md#before-the-connection-tracker)); and 35000 and its place, the table whole, so that the kernel takes the first while it is up, the next when the first is gone, and the first again when it is back. Another way out's rules, the firewall's marks and an address that may be handed out stay consistent without a program that watches: the rules match a mark, never an address. Two at one place are refused, naming both: one default route is taken, and which would be whichever came up first. A route `firewall.routes` writes to one of them it writes to each, or is refused at its `to` ([firewall](firewall.md)) | Bound, and the sysctl file |
| `networks.range` | IPv4 network, `192.168.1.0/24` | none | where an inward service answers on a network the internet is behind, taken by DHCP; where a network that is no way out, taken by DHCP, is numbered from public space | Its addresses, as the project's `range` says them (Q-330), on a network somebody else runs and hands this machine an address on. Two uses: on a network the internet is behind, what the firewall accepts an inward service from; on a network that is no way out, the subnet its lease's table answers for beside the private ranges -- its neighbours and its DHCP server, which a lease numbered from public space reaches only so ([below](#a-lease-on-a-network-that-is-no-way-out)). Beside `address: dhcp` alone: a fixed address says its network with its prefix length, a PPPoE session has none, and a network this machine runs is its own address. In a project, a machine handed an address on a network with a `range` has it. It shares no address with another network of the machine -- the way out's subnet and router above all --, refused naming both lines; on a network that is no way out it is no wider than a /8, the widest route a lease may name | Yes |
| `networks.way_out` | `true` | — | where the machine is on several networks a provider routes out | The network that is this machine's way out (Q-272), and only there: where it is derived, saying it is refused. `networks:way_out` is said of its line | Bound |
| `networks.pppoe.username` | 1–255 printable characters, no spaces, quotes or backslashes | — | with `pppoe` | The account the provider issued. A network with the block dials its address: the session that logs in gives it | Bound |
| `networks.pppoe.password` | `vault:<entry>` | — | with `pppoe` | Never the password itself: the keyring gives it to NetworkManager ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)). At least 12 characters of text (SAE's floor, the cryptography standard of 2026-12-13): `validate` cannot see the secret, so the build of a project's machine and `atomos test` refuse a shorter one as they read the vault, naming the entry and never the secret | Bound: the entry's name, for the keyring, never the secret |
| `networks.pppoe.authentication` | `pap` | CHAP alone | no | Left out, the session proves itself by CHAP with MD5 alone, the standard (A-7), and `chap` written is refused as the standard written. `pap` admits PAP beside CHAP where the provider's concentrator takes nothing else: the password in the clear, held until the configuration acknowledges `pppoe-password-in-the-clear` for the network. MS-CHAPv1, EAP and MS-CHAPv2 are refused always, and `ms_chap`, `ms_chap_v1`, `eap`, `eap_md5` and `ms_chap_v2` are refused at their line, saying why (the cryptography standard of 2026-12-13; Q-547's answer) | Bound |
| `networks.pppoe.renewal` | `never` or a span of the day, `HH:MM-HH:MM` | learnt | no | When the session is renewed before its provider's deadline, where one was learnt (Q-588): left out, in the span of the day the machine learnt to be its quietest, the standard, and `learnt` written is refused at its line. `never` leaves the session to the provider's own cut; a span of the day, `03:00-05:00` in the machine's timezone and across midnight where it ends before it begins, is when the line is known to be idle. Deferred while a call, a sustained transfer, or a backup or an update the machine runs (the plan's vetoes) is running, up to 30 minutes before the deadline, when the session is renewed whatever runs; a line whose provider ends no session is never renewed | Bound: the network plan's session |
| `networks.socket` | a hardware address, `a4:bb:6d:00:1f:01`; a PCI slot as udev writes it, `pci-0000:03:00.0`; or the name of a bond under `bonds` | none | no | The socket the network arrives on, where every machine of the entry has the same one: the build then binds it, as a settings file would ([naming the socket](../schema/README.md#naming-the-socket-when-every-machine-has-the-same-one)). A WLAN's is its radio, by address or slot, and never a bond. A hardware address on a network a machine of the project provides, where this one takes its address by DHCP, is also what its name is bound to there: the provider gives the name to that card's lease alone, and with a slot or a bond -- no card the project knows -- to no client ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)) | Bound |
| `networks.tagged` | boolean | — | with `socket`, but on a WLAN | Whether the network arrives on that socket tagged with its `vlan`; one network on a socket arrives untagged. A radio joins one network and carries it untagged, so a WLAN leaves it out — `tagged: true` there is refused | Bound |
| `dns.upstream` | list of IPv4 addresses | — | with a `provider` | Where the resolver forwards what it cannot answer, in the order asked. At least two, all different, none of `127.x`, `0.x` or `224.0.0.0` upwards. Required when the machine provides a network, refused when it does not | Yes |

The project's `domain` is the one name the instance answers to; a subdomain
sits under it. Every network with a pool has one: the `subdomain` it
declares, or its `name` -- `office.example.com` for a network `office` under
`example.com` -- and no two networks share one.

No client of a network is written down here, nor anywhere else: which
network a device is on comes from its 802.1X certificate or its port, at
runtime, and its address from the pool. A class of devices that needs rules of
its own -- printers, cameras -- is a network of its own, which the
[firewall](firewall.md) routes.

What this module derives and does not let anybody set: who writes
`/etc/resolv.conf` (from the roles), that a `consumer` network is never served,
and everything [`unbound`](unbound.md#parameters) and
[`kea`](kea.md#parameters) decide about a served network. The schema's own account is in
[networks say what this machine is, not which socket](../schema/README.md#networks-say-what-this-machine-is-not-which-socket).

## The services of a network, one by one

A network a machine of the project provides is served everything atomos
serves on a network: addresses (DHCP, where its `dhcp` run is written), its
names (DNS) and its time (NTP) -- the best by default, nobody has to choose
(the owner, 2026-12-22 20:21). Each is left out on its own (20:19; roadmap
M3.172), DNS and NTP by naming them in the network's `without`, DHCP by
leaving out its run. A part left out is the person's own business: atomos
neither configures nor connects what takes its place. What follows from one
left out is said once, by the one set every reader asks
(`Network::served` in `atomos-config`):

| Left out | What goes with it |
| --- | --- |
| DHCP | Kea for the network, its opening on 67/udp, and what names its leases |
| DNS | the resolver's file of the network, its openings on 53, its subdomain and the names of its leases ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)), the project's DNS allowances there -- and, once it is built, the DNS bypass closure (M5.61); the network's DHCP tells its clients the project's own resolvers instead -- each machine of the project on it whose service speaks `dns` there, at its address -- or none; the project's machines there are told no resolver of the provider's, and the provider asks its own resolver only for its `dns` block's sake |
| NTP | the time server there, its opening on 123/udp and NTS's, the clock the network's DHCP names, and the clock the project's machines there ask first |

The time service needs the resolver on its network: its clients ask for the
clock by the name its certificate is for (NTS, Q-263), which the resolver
answers -- so `without: [dns]` alone is refused, and `[dns, ntp]` leaves both
out, until a network can name the resolver its machines ask instead
(roadmap M3.361). No other variant exists ("nicht auf die Spitze treiben").

The resolver's DNS over TLS takes its certificate from the issuing
intermediate the machine carries for its clock: it is that intermediate's
second user, and only on a machine that carries it for the time it serves
already, never the reason one is carried ([decision
0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)
point 2, as amended 2027-01-01). So where the instance has a domain, a
provider that serves the names of a network and the time of none -- each of
its networks leaving `ntp` out -- is refused at that network's `without`
(REQ-VAULT-365): serve the clock there too, or leave its names out as well,
`[dns, ntp]`. A provider that serves the time of another network may leave
one network's time out alone.

**Each network's services are one machine's, across the project**
([decision 0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md)
point 1, the owner's CD-F6 (a)). What serves a network takes a control of
it: `control:dhcpv4@<network>`, `dns@`, `ntp@` for what its provider serves,
`mdns-reflection@` where a router reflects there, and `dhcpv4@` or `dhcpv6@`
for a service of the person's that speaks DHCP or DHCPv6 there -- the
protocols whose clients find a server by a broadcast every server answers.
Every machine's claims are judged together once the project is assembled,
and two holders of one control are refused, naming both where each is
written: two DHCP servers on one network both answer its clients, and which
answers first decides what a client is told. Atomos's part of a router pair
is the pair's, one holder; a service on a member is that member's. The way out is to leave
atomos's part out -- its `dhcp`, or its `without` -- or to keep the other
from the network. A service that speaks DNS or NTP takes no control: a
client asks it only where it is told to.

## Prerequisites

- **Needs** [`networkmanager`](networkmanager.md) on its machine (Q-464): it
  is the backend of every network, so it comes with the first one, runs
  first, and `atomos validate` lists it under **Pulled in**, `networks needs
  networkmanager on its machine` ([`atomos module show
  networks`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)).
- **Runs after** [`unbound`](unbound.md), [`kea`](kea.md),
  [`apt`](apt.md) and [`packages`](packages.md) — after the packages the
  configuration asked for, because serving a network means installing the thing
  that serves it.
- **Calls** `networkmanager` for the backend, `unbound` for the loopback, the
  upstream and each served network's names, `kea` for the networks with a pool,
  and [`system-file`](system-file.md) for `/etc/resolv.conf`. It does not write
  a configuration file of any of them itself ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).
- **The device**, where the network is bound: a `.link` file,
  `/etc/systemd/network/10-atomos-<name>.link`, gives the socket the network's
  name before anything looks -- its port's, `<name>_port`, where the socket
  carries a tagged network as well, and the network is then a link of its
  own above it (below, *a network untagged beside VLANs*).
  The same file turns the card's VLAN offload off
  (`ReceiveVLANCTAGHardwareAcceleration=false`): udev applies the first
  link file that matches a card and no other, so the drop-in the
  [ingress program](ingress.md) has beside udev's default never reaches a
  bound socket, and a tag the card took off is one the program cannot read.
  Where it is not bound, nothing does. See [Pitfalls](#pitfalls).

## Declared ports

This module opens nothing itself. [`firewall`](firewall.md) reads the same
block and opens, on the interface of each `provider` network and nowhere
else, what is served there: 53/udp and 53/tcp for the resolver (see
[`unbound`](unbound.md#declared-ports)), 67/udp for DHCP (see
[`kea`](kea.md#declared-ports), which Kea's packet socket does not pass
through), and 123/udp for the clock (see [`time`](time.md#declared-ports)) --
none of what the network's `without` leaves out. A `consumer` network gets no opening.
On a member of a router pair, each network the pair hands addresses out on
-- provided, with `dhcp` -- also opens 8001/tcp from the partner's address
alone, for the DHCP failover
([`firewall`](firewall.md#declared-ports)).
Each is rate limited per client without anybody asking.

The same roles decide forwarding: a machine that provides a network routes, one
that only joins does not ([`hardening`](hardening.md)).

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-kea@berlin-office`](../rights/atomos-kea@berlin-office.md),
[`atomos-kea@guests`](../rights/atomos-kea@guests.md),
[`atomos-kea@lan`](../rights/atomos-kea@lan.md),
[`atomos-kea@private`](../rights/atomos-kea@private.md),
[`atomos-kea@staff`](../rights/atomos-kea@staff.md),
[`atomos-kea@vienna-office`](../rights/atomos-kea@vienna-office.md),
[`atomos-kea@zurich-office`](../rights/atomos-kea@zurich-office.md),
[`atomos-lease-names`](../rights/atomos-lease-names.md),
[`atomos-node-isolation`](../rights/atomos-node-isolation.md),
[`atomos-node-overlap`](../rights/atomos-node-overlap.md),
[`unbound`](../rights/unbound.md).

- **A network we only joined is never served.** No resolver's file, no DHCP, no opening,
  and a claim that nothing listens there.
- **A network we run says which VLAN it is** — but a WireGuard network of its
  own, which is on no wire and whose profile is a tunnel
  ([`wireguard`](wireguard.md)) — two networks of one site never share one,
  and no two networks overlap: one id is one broadcast domain on a site's
  switches, and one address must belong to one network. Across the project,
  each fixed address is one host's, and none is in a run handed out
  ([projects](../planning/projects.md#addresses)).
- **The ingress program has room for every network it protects.** The XDP
  program ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md))
  judges a network's frames at each place they arrive -- its port, or each
  card of a bond, with its VLAN -- by an entry of a table of 256 that no flood
  can grow; a PPPoE session and a tunnel take none. A machine whose networks
  would take more is refused by `atomos validate`, and by the build once a
  settings file's bonds are known, naming the places, the limit, the first
  network past it and the last within it -- never left to the kernel's
  refusal at boot.
- **Secrets are references.** A WLAN passphrase and a PPPoE password can only
  be written as `vault:<entry>`; that is the field's type, not a check that
  could be forgotten on the next secret-bearing field.
- **A WLAN is joined by WPA3-Personal alone** (the cryptography standard of
  2026-12-13): SAE, whose handshake an eavesdropper cannot attack offline as
  WPA2's, and protected management frames, required — the profile's
  `key-mgmt=sae` and `pmf=3`. There is no WPA2 and no transition mode: an
  access point that offers WPA2 alone is not joined. Hash-to-element, SAE's
  side-channel-free derivation (IEEE 802.11-2020, after Dragonblood), is used
  wherever the access point offers it, as NetworkManager tells
  `wpa_supplicant` (`SaePwe=2`, since NetworkManager 1.36). **Requiring it is
  not possible yet**: NetworkManager 1.52 has no setting for `sae_pwe=1` and
  sets the supplicant's value itself, so the machine follows an access point
  that offers hunting-and-pecking alone, whose side channels Debian 13's
  `wpa_supplicant` 2.10 has the published fixes for. H2E becomes required on
  the client once NetworkManager can say so; an atomos access point (Q-348)
  takes H2E alone from the start, and the access point the tests stand for
  is configured for it alone (`sae_pwe=1`) -- that `wpa_supplicant`'s
  access-point mode carries the setting through is shown on a booted machine
  in stage 3. Beacon protection and operating channel validation, which
  atomos asks wherever frames are protected and the card can (decision
  0355), are not asked by NetworkManager: 1.52 has no setting for either,
  so a machine whose Wi-Fi is NetworkManager's joins without them until the
  atomos Network Manager takes its place (M21.27). The access point the
  tests stand for, `wpa_supplicant`'s access-point mode, can give neither;
  it gets both with hostapd.
- **A PPPoE session proves itself by CHAP, and never by MS-CHAPv1, EAP or
  MS-CHAPv2** (A-7; the cryptography standard of 2026-12-13; Q-547's
  answer). MS-CHAPv1's response falls to single DES keys (RFC 2433), and
  EAP-MD5 — the method a provider asks for over EAP — authenticates nobody to
  the machine and hands an eavesdropper what an offline dictionary attack
  needs (RFC 3748, 5.4); MS-CHAPv2's response rests on DES keys of 56 bits,
  which one key search breaks whatever the password. NetworkManager's pppd
  agrees to every method it is not told to refuse, so every session's
  profile refuses all three (`refuse-eap`, `refuse-mschap`,
  `refuse-mschapv2`), and PAP (`refuse-pap`) unless the network writes
  `authentication: pap` and the configuration acknowledges
  `pppoe-password-in-the-clear` for it; EAP is refused whole, as
  NetworkManager has no setting for one of its methods. The methods are one
  type, `atomos_network_plan::Authentication`, which the configuration reads,
  the profile writer and the plan write and atomos's own client keeps.
- **A provider's quirks are adapted to, never written.** atomos's own client
  asks a concentrator that rejected its name servers again without them
  (Q-8), and stops sending Echo to one that answers none while traffic flows (Q-9);
  no setting of the `pppoe` block turns either off, since one could only
  turn the right behaviour off ([decision 0145](../decisions/0145-the-pppoe-client.md),
  item 7, 2026-12-30).
- **IPv4 only.** An address is an IPv4 address with a prefix length. IPv6 is
  off as a stack rather than partly supported.
- **The observer of a network kept apart reads, and holds no privilege.**
  `atomos-node-isolation.service` runs as a user systemd makes up for it,
  in the machine's own network namespace with netlink and local sockets its
  only address families, no address of IP's and no capability: the
  neighbour table and its announcements are any process's to read.
  `systemd-analyze security` scores it 1.2; it is held under the ceiling
  its unit says (`X-AtomosExposure=`,
  `hardening:confined/atomos-node-isolation.service`).
- **The internet is behind a network we join.** A network whose `internet` is
  `outbound` or `exposed` is a `consumer`. Several are ordered by their
  `priority`, each its own place (Q-272), and two that are `exposed` are
  refused without one: which address the internet reaches the machine at is
  the first's, never the file's order. A route to one of them is a route to
  each, or is refused: one routing table takes whichever is up.
- **What a tunnel carries leaves by the tunnel alone, whatever a lease
  says** (attack-r7-1, TunnelVision, CVE-2024-3661). A DHCP server may name
  routes (options 121, 249 and 33) as narrow and as cheap as it likes, and
  within one routing table the longest prefix answers, then the lowest
  metric -- so a route in `main` would lose to the server's. Each tunnel of
  the project -- a site link, a WireGuard network of its own, an access
  beside a wire -- therefore keeps the prefixes it carries in a routing
  table of its own, 3000 and its place among the machine's tunnels in the
  order of their names, asked by a rule at 31000 and the same place, before
  `main` (32766), every lease's table (from 32800) and every way out's
  (from 33000): the kernel asks the rules in order and the first table
  that has a route answers, so no lease route, however narrow, is ever
  asked for a tunnel's prefix while the tunnel is up. The prefixes are the
  configuration's -- an access's network, each peer's address beside a
  wire, a link's `carries` -- never what a peer's `AllowedIPs` names
  (`peer-routes=false`); a tunnel's own datagrams to its peer, outside
  what it carries, go by the way out. The profile writes it
  (`route-table=`, `routing-rule1=`, a `routeN=` per prefix) and the
  atomos Network Manager's plan the same table, routes and rule. While a
  tunnel is down its table and rule are gone with it, and a lease's route
  would answer: the firewall's `output` and `forward` chains drop, first
  of all, what is sent or forwarded to a tunnel's prefixes by any other
  interface ([firewall](firewall.md)), so they go nowhere else. Held by
  the claims `links:routed`, `links:tabled` (the link's prefixes answered by
  its own table, broken by develop's form: its rule taken away and its
  prefixes in `main`), `links:sealed`, `links:allowed` (the other end let
  in from exactly the networks it provides), `wireguard:routed` and
  `wireguard:sealed`, each asked of the kernel by `atomos-testd`, and by
  the `routes` disturbance of `atomos test`, whose DHCP server names such
  routes by all three options: under each the lease's routes are shown on
  the machine and develop's form is laid -- the link's route fails under
  options 121 and 249 and holds under option 33, whose classful routes
  reach no further than a `/24`, and under the plain lease --; the tunnel is
  taken down and up again, and the other end is let in from more through
  its profile, routing nothing of it into the tunnel. A way out whose own
  network overlaps what a tunnel carries -- a provider's router at
  `192.168.178.0/24` where the other site's network is the same -- has that
  part of it reached through the tunnel, and dropped while the tunnel is
  down, its router and its DNS server among them: the tunnel's prefixes
  come first, as the attack asks. Number a site's networks apart from what
  a provider hands out on its ways out. Where a lease numbers the way out,
  the network is known only at run time, and the machine says it: the
  journal catalogue's `tunnel-overlap`, once for each overlap, naming the
  way out and its network, the tunnel and the prefix, and what to change
  ([below](#a-way-out-numbered-into-what-a-tunnel-carries)). The tables and rules are clear of
  a cluster member's: measured on a member of three (2026-12-30), k3s, its
  kube-router and flannel keep their routes in `main` and write no table
  or rule of their own -- only `local`, `main` and `default` at 0, 32766
  and 32767. Flannel's own tunnel (`wireguard-native`, `flannel-wg`)
  writes `10.42.0.0/16 dev flannel-wg` into `main` itself, and a lease's
  narrower route into the pods' range took a member's pods out by the way
  out in that measurement. The pods' range is therefore one more of what
  the firewall holds to its tunnel (the coordinator's ruling of
  2026-12-30, form (c)): it leaves a member by `flannel-wg`, the pods'
  bridge `cni0` and the pods' own `veth*` interfaces alone, sent or
  forwarded, claimed as `k3s:sealed` -- the leak becomes a refusal. The
  routing itself is restored where the atomos Network Manager takes the
  links over (12-netswitch's block, with flannel's routes in a table of
  their own or a lease's asked after `main`, 0137 §6).
- **An inward service behind somebody else's router knows its subnet.** On a
  network whose `internet` is `outbound`, an inward service is accepted from
  the network's own subnet alone: behind a router that translates addresses,
  IPv4 is shielded and IPv6 often is not, and a machine never relies on
  somebody else's firewall alone. Where the machine takes its address by DHCP
  and the network says no `range`, its subnet is not known when the image is
  built, and the check refuses the service and asks for the range, e.g.
  `range: 192.168.1.0/24`.

## Isolation leaks found at run time

On a network whose provider keeps its clients apart (Q-492), what one
client sends another is to pass the provider. Over a wire, that holds only
where the switch keeps its ports apart, and over the air only where the
access point keeps its clients apart -- a fact of the wiring, which no line
of the configuration states. So every machine of the project that is a
client of such a network watches it, without privilege, for the evidence
that it does not hold (research network-isolation §6.1, roadmap M5.74):

- **The evidence is the kernel's neighbour table.** On a network kept
  apart, every neighbour this machine has there resolves to a hardware
  address the provider answers with: a client asking for a peer's address is
  answered by the provider, where it answers for its clients
  (`proxy_arp_pvlan`), or by nobody, never by the peer. A neighbour in a
  state the kernel confirmed by a frame that came for it -- reachable,
  stale, delay or probe -- under any other hardware address proves that the
  frame came directly, past the provider. One being resolved or one that
  failed proves nothing, and neither does an entry written by hand
  (permanent) or one of a card without neighbours (noarp). An access point
  that answers for its stations with their own hardware addresses (the
  proxy ARP of Hotspot 2.0) makes such an entry without a frame of the
  station's: on a network kept apart that is the provider's to answer, and
  the access point's answering is to be off.
- **What the provider answers with** is what the build knows it answers
  with: the hardware address its socket on the network is named by (Q-119),
  which the project tells the client (`/etc/atomos/isolation`, `answers`).
  Where the build knows it, every neighbour is judged by it alone, so an
  entry for the provider's own address under any other hardware address is
  a leak too: a device answering for the provider. Where the build knows
  none -- the provider's socket named by a bus path or by nothing, or a
  network a pair provides, whose clients are told the pair's virtual
  address alone (roadmap M21.11) -- it is learned at run time: the hardware
  address the kernel holds for the provider's address on the network.
  Where that is not resolved -- the moment after the card comes up, before
  the machine first reached its router or resolver, or while the provider
  is away -- nothing is judged, and a finding open stays open: nothing
  proves the leak ended.
- **One finding for each network and run of the observer**, raised while
  any neighbour proves it and cleared once a round finds none, as the
  journal catalogue's
  [`isolation-leak` and `isolation-leak-cleared`](journal.md#the-catalogue-of-messages):
  the network, the first such neighbour's address and hardware address,
  and the provider's hardware addresses, each a field; the message counts
  the others that prove it as well.
  `journalctl -x MESSAGE_ID=ddde7bb8294af65ab4d6ee38578b1b48` explains it.
  A run of the unit starts with none open and reads the table anew: a leak
  that lasts is said again by the next run, and one that ended while no run
  was there is cleared by none -- what is open is what the present run
  (its main process, `_PID`) raised and did not clear.
- **It never acts on the network** (research §6.2): the finding is said,
  and nothing is shut. The entry that proves it stays as long as the
  kernel keeps it, which on a machine that holds fewer than 128
  neighbours of the family (`gc_thresh1`) is until the card goes down: once
  the switch keeps its ports apart, `ip neigh flush dev <network>` lets the
  kernel learn the network's neighbours anew, and the finding clears at the
  first round after the machine reached its provider again.

**The observer** is `atomos-node observe-isolation`, a unit of its own,
`atomos-node-isolation.service`: a user of the moment, the machine's own
network namespace with netlink and local sockets its only address families
-- the kernel's table read, systemd and the journal told -- no address of
IP's and no capability. It joins the kernel's announcements of the
neighbour table before it first reads it, and reads it again after each
change announced, at most once a second.

**What this cannot see.** The evidence is a client's own: where no machine
of the project is a client of the network, nothing watches it, and two
foreign devices that reach each other directly past the provider leave no
trace in any atomos machine's table. Nor does the absence of a leak prove
that a switch keeps its ports apart: a device that never spoke to an atomos
machine left no entry. And where the build knows no hardware address of
the provider's, the measure is what the kernel last heard for the
provider's address: a device that answers for that address itself -- ARP
spoofing, which only a switch that does not keep its ports apart lets reach
the machine -- becomes the measure, and is no leak of its own; naming the
provider's socket by its card's hardware address closes that. That is why
the provider still answers on a wire for no address but its own, and says
so as [`clients-isolated-on-a-wire`](../warnings/clients-isolated-on-a-wire.md):
an observer without privilege can prove a leak, never the isolation of
every port of a switch it does not manage. What lets it answer for its
clients there (`proxy_arp_pvlan`) is an administrator's signed statement
that the switch keeps its ports apart, watched by this finding and revoked
by a leak it finds (roadmap M5.74), built with the acknowledgement of
findings at run time.

The same wiring leaves the link's control plane to the switch: a DHCP
server's answer, a router advertisement and an ARP reply go from one of
its ports to another past the provider, and only its ports can drop a
rogue one. A provider says so once for the machine at every build,
naming each network it serves on a wire and what to switch on there --
DHCP snooping with dynamic ARP inspection, RA guard (RFC 6105) and
DHCPv6-Shield (RFC 7610) -- as
[`control-plane-at-the-switch`](../warnings/control-plane-at-the-switch.md),
an operational finding (REQ-NET-56; roadmap M5.285). IPv4 being all atomos
serves (Q-570), the IPv6 router and DHCPv6 server of each such network
are roles any device can take; the provider's intrusion detection, once
it runs on the image (roadmap M5.269), says a router advertisement or a DHCPv4 server its port hears that is
not its own, and blocks nothing.

## A lease on a network that is no way out

A network the machine joins and takes its address on by DHCP, the internet
not behind it (`internet: none`, the default: a lab, a storage or management
network, a second port on a building's shared Ethernet), is never the
machine's way out, whatever its DHCP server sends (Q-330; finding acts-r5-1,
the study leasewayout). A server there -- a rogue one, or the network's own
once it is somebody else's -- can send routes by option 121, 249 or 33: a
`0.0.0.0/1` and a `128.0.0.0/1` beat the way out's default for every
address, and a route narrower than the way out's own network
(`192.168.1.0/25` against `192.168.1.0/24`) takes part of it, the way out's
router and so the resolver's upstream included. `never-default` keeps the
lease's own default off and nothing else. Ignoring what the server sends is
no answer: its routes to the site behind it are legitimate (the ruling
attack-r7-1).

So such a lease answers for the **private ranges** (RFC 1918's three and
RFC 6598's `100.64.0.0/10`, the one list `atomos_ip_address::private_blocks`)
**and the network's own `range`** alone, **by routes wholly inside one**, and
**never before the machine's own routes**:

- **On NetworkManager's path**, its profile keeps `never-default=true` and
  puts every route of its lease, and the link's own prefix, in a table of its
  own, 2000 and its place among the networks the machine learns by DHCP in
  the order of their names (`route-table=`). Its rules
  (`routing-ruleN=`, from `atomos_network_plan::learnt_routing`), six for
  each learnt network from 32500 on a machine whose one way out has no place:
  `main` asked first with its default passed over
  (`table 254 suppress_prefixlength 0`), so that the way out's network and
  router, a served network's prefix and every other route the machine
  itself has answer before any of the lease's; then, per private block K,
  `to K table <T> suppress_prefixlength <len(K)-1>`; then the network's
  `range` the same way, where it says one. On a machine with places
  (Q-272), five for each from 34500 -- after every place's marked rule and
  before every place's table whole -- and no rule for `main`, which holds
  no default there and is asked first anyway. A machine of more than
  forty-four networks learnt by DHCP is refused, naming the first past them.
- **In the atomos Network Manager**, the DHCP client's own policy keeps no
  route wider than a /8 and, on a network that is no way out, none outside
  the private ranges (`atomos_dhcp::lease`; [decision
  0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) §5); the
  network's table, 2000 and its place, is asked whole after `main` from
  32800, and a machine's one way out without a place after every such
  network's, from 32844, whatever their names.

The kernel's facts it rests on: rules are asked in their order and the first
table with a matching route answers; `suppress_prefixlength N` passes over a
route of N bits or fewer, so that for an address in K the table answers only
by a route at least as long as K, which then lies inside K; `main` holds the
one way out's default and its own network. What the two paths answer alike,
and the few places they differ, none of which makes a way out, are in
decision 0137's note of 2026-12-31.

**What the rules do not keep.** R0 lets `main` answer first only by a route
narrower than its default. A private or shared-space address the way out
reaches by its default alone -- a resolver an LTE or carrier-grade NAT
provider's lease names at `10.x` or in `100.64.0.0/10`, a router of a double
NAT beyond the way out's own network -- is answered by a lease route of a
network that is no way out lying inside that block, where its server sends
one: what the machine sends there, its queries to that resolver among them,
then leaves by that network. It makes no way out (every global address
stays the way out's), but it is acts-r5-1's harm to the resolver's upstream
in private space, accepted as the rule stands (Q-330's private ranges,
decision 0137 §5 and its note of 2026-12-31; the coordinator's ruling of
review 2's decision 3, 2026-12-31). The claim `networks:no_way_out` looks
up each resolver the way out's lease names, so that such a collision fails
on the running machine, naming the resolver and the network that answered
it, rather than staying silent.

**A network numbered from public space** has its own subnet, its DHCP
server's included, in its table too: without `range`, its neighbours are
answered by the way out, and a server that answers a renewal by unicast (RFC
2131 4.1), as servers do, is not heard -- the lease is lost at its end (the
study's G1, measured). Write the network's `range` in the project: `atomos
validate` refuses one that shares an address with another network of the
machine, or one wider than a /8, and on a running machine
`networks:no_way_out` fails naming the field where the lease's address lies
outside the private ranges and no `range` holds it, or where the written
`range` is wider than the lease's own subnet (detect and warn, never a
guess).

## A way out numbered into what a tunnel carries

A tunnel's prefixes are asked before every route a lease brings, and the
firewall lets them leave by the tunnel alone (attack-r7-1, above). Where the
network a DHCP lease numbers a way out into overlaps such a prefix -- a
provider's router at `192.168.178.0/24` at both sites of a link -- that
part of the way out's network is reached through the tunnel while it is up,
and nowhere while it is down: the precedence is right, and the machine says
so rather than staying silent (the coordinator's ruling of the routeleak
review's finding 7, 2026-12-30; detect and warn, never repair). The build
cannot refuse it: the lease's network is known only once it is taken.

- **The evidence is the kernel's IPv4 addresses, read without privilege**:
  each address a leased way out holds, its network compared with every
  prefix each tunnel carries (`Config::carried`, the one list the tunnel's
  routes and the firewall's refusal are written from). Two networks overlap
  where one covers the other.
- **One finding per pair**: the catalogue's
  [`tunnel-overlap`](../warnings/journal/README.md#tunnel-overlap), a
  warning, once while the way out's network overlaps the tunnel's prefix --
  a renewed lease says nothing more -- and
  [`tunnel-overlap-cleared`](../warnings/journal/README.md#tunnel-overlap-cleared)
  once it does not. Each names the way out (`ATOMOS_WAY_OUT`), its network
  (`ATOMOS_WAY_OUT_NETWORK`), the tunnel (`ATOMOS_TUNNEL`) and the prefix
  (`ATOMOS_CARRIED`), and the warning says what to change: number the
  project's network apart from what the provider hands out on that way out.
  Nothing on the network is changed; the tunnel keeps its prefixes first.
- **The observer** is `atomos-node observe-overlap`, a unit of its own,
  `atomos-node-overlap.service`, with the observer of isolation's walls: a
  user of the moment, the machine's own network namespace with netlink and
  local sockets its only address families, no address of IP's and no
  capability -- and, a unit that came after the rule that a new unit brings
  its own profile (D-20261230-0038-3), under its own `AppArmor` profile,
  enforced, compiled from its manifest and loaded before it starts. Its
  settings, `/etc/atomos/overlap`, which it cannot start without, name the
  leased ways out
  and each tunnel's prefixes; the build writes them only where there are
  both. It joins the kernel's announcements of the IPv4 addresses
  (`RTNLGRP_IPV4_IFADDR`) before it first reads them, and reads them again
  after each change announced, at most once a second.
- **What it does not see.** A way out at a fixed address is numbered by the
  configuration, which says what it overlaps; a session (PPPoE) is handed
  a single address of the provider's. Neither is observed.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/networks.rs` runs the planner
and the modules against an in-memory image, with a stand-in for the build
sandbox. Besides the served-network assertions listed on the
[`unbound`](unbound.md#tests) and [`kea`](kea.md#tests) pages:

| Assertion | Why it is there |
| --- | --- |
| Two `provider` networks, one with a pool, plan as the backend step, the upstream step, the DHCP step and one step per network, in that order | Something owns the interfaces before anything is served, and a second network does not redo the first |
| A step with no network, and a backend step with no resolution, are refused | A machine whose resolver file was picked by a default asks somewhere nobody chose |
| Over the kinds of machine Q-053 tells apart -- a provider, a tunnel's end, a fixed address with a `dns` block, DHCP, PPPoE, a fixed address on a network the project runs, a fixed address alone -- the resolver file, Unbound there or not, NetworkManager's `dns=`, each profile's resolver, the `resolver` decision and the claims give one answer, the one the table above writes out | Six places once decided it, and a server with a fixed address ran a TLS-forwarding Unbound nobody asked while it asked its upstream in the clear (archreview-r5) |
| A providing machine gets `rc-manager=unmanaged`, one that only joins `rc-manager=symlink`, and no DHCP server answers on the loopback | NetworkManager keeps its hands off the file it does not write, and writes the other only under `/run` |
| A machine that serves nothing writes no upstream file | The check refuses resolvers there; this is the same rule from the other side |
| Of several ways out, each is left off the routes while its link is down, in `/etc/sysctl.d/70-atomos-ways-out.conf`; a machine with one has no such file | A fixed address keeps its route while its cable is out (`ignore-carrier`), and the kernel would go on sending by it |

**Derived claims** from `networks`, asked on the running machine
([§7](../../CONTRIBUTING.md#expectations-derived-from-the-configuration)). The
level is the one the code assigns:

| Claim | Level | What is asked |
| --- | --- | --- |
| `networks:backend` | L3 | its manager says `NetworkManager.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) |
| `networks:root_only` | L3 | Asked as `nobody` (`setpriv`), `nmcli -t general permissions` prints its permissions, every one a plain `no`: `auth-polkit=root-only` in force, which no polkit rule can turn into an `auth` or a `yes` |
| `networks:not_shipped/NetworkManager-dispatcher.service` | L3 | `systemctl show --property=LoadState NetworkManager-dispatcher.service` says `LoadState=not-found`: NetworkManager's script runner is not in the image, and systemd finds no file of it anywhere it reads units. Broken by a unit of the name written to `/etc/systemd/system` and systemd reloaded |
| `networks:unknown_to_the_bus/org.freedesktop.nm_dispatcher` | L3 | A message to `org.freedesktop.nm_dispatcher` that lets the bus start its owner, as NetworkManager's call does (`busctl --system --timeout=5 call org.freedesktop.nm_dispatcher / org.freedesktop.DBus.Peer Ping`), is refused by the bus itself within five seconds: `Call failed: The name org.freedesktop.nm_dispatcher was not provided by any .service files`, on its standard error. Broken by a file of the bus's for the name in `/run/atomos-broken-services`, added to the bus's directories by a policy in `/etc/dbus-1/system.d` that lets root call the name, and the bus reloaded: the bus then asks systemd, and the answer is systemd's that no unit of the name is there |
| `networks:configured/<network>` | L2 | `nmcli` knows a connection by exactly that name |
| `networks:address/<network>` | L2 | `nmcli` shows the method `manual` and the address, each a whole line so that `10.0.0.1/2` cannot pass on `10.0.0.1/24` — or `auto` for `dhcp`, or the type `pppoe`: what the profile holds, not yet what the interface answers on |
| `networks:asks_again/<network>` | L2 | A wired network with `address: dhcp`: `nmcli -g connection.autoconnect-retries` prints `0`, compared whole — its address asked for again however long its DHCP server is gone. NetworkManager gives up after four tries of 45 seconds otherwise, and waits five minutes: a router whose provider's server was gone for five and a half minutes took nearly three more to be back on the internet ([measurement 0059](../measurements/0059-dhcp-gone.md)). That the machine then takes an address again is what `atomos test` asks after [taking DHCP away](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine). Not for a WLAN, whose tries are its radio's |
| `networks:up/<network>` | L3 | `ip -o link show dev <network>` says `LOWER_UP`, a carrier, and `ip -4 -o address show dev <network>` shows `inet <address> ` as the kernel writes it — or for `dhcp` an address of global scope, which only a server's answer gives it: not a link-local one, and not by the `dynamic` flag, which an infinite lease lacks. What the profile came to. Not for `pppoe`, whose session has claims of its own |
| `networks:on_port/<network>` | L3 | A network whose socket the configuration names, untagged — a WLAN's radio among them, which says nothing of tags: `/sys/class/net/<network>/address` is that hardware address, or `readlink -f /sys/class/net/<network>/device` ends in that PCI slot — the device of the network's name is the socket the file says (Q-119). Where the socket carries a tagged network as well, the same of `<network>_port`, the socket under the network's link |
| `networks:tagged/<network>` | L3 | The same, tagged: `/proc/net/vlan/config` lists a VLAN device of the network's name with its id — the kernel's own table, the name padded as it pads it so that 2 cannot pass on 20 |
| `networks:served/<network>` | L1 | A `provider` network's address is bound in `/etc/unbound/atomos.d/10-<network>.conf`: `interface: <address>` |
| `networks:serves_nothing/<network>` | L3 | Where this machine hands addresses out: no packet socket of the running Kea's is on a `consumer` network's interface (`ss -0 -p`) — the negative that matters, asked of the server and not of its configuration. Asked only where the interface is there and Kea serves on another: with neither, no socket is no evidence, and the breaker could make none, so the claim fails rather than holding unasked. Broken by adding the network to Kea's interfaces and restarting it |
| `networks:dhcp_range/<network>` | L1 | The pool is in `/etc/kea/subnets/<network>.json` |
| `networks:lease_name_in_its_subdomain/<network>`, `networks:lease_name_never_given/<network>`, `networks:lease_name_reserved/<network>/<machine>`, `networks:lease_name_held/<network>` | L3 | A `provider` network with a pool under the instance's domain: a client of the prober's own asks DHCP for `mail`, whose name under the instance's domain stays the public one's, for `wpad`, for the first project machine's name on DHCP there, and for a name another of its clients asked for first -- none given, each broken through the network's names file -- the subdomain's with Kea's qualifying suffix too ([`kea`](kea.md#tests)) |
| `networks:lease_names_reloaded/<network>` | L3 | The same network: a name a client of the prober's keeps is answered still once the resolver was reloaded and systemd's reload of the service that names the leases is done -- asked of both machines in turn, broken by that service ignoring the reload ([`kea`](kea.md#tests)) |
| `networks:isolation/<network>` | L2 | For a `provider`: `nft -t list ruleset` holds the network's accept back into itself, `iifname "<network>" oifname "<network>" accept`, where it isolates nothing, and holds none where it keeps them apart, the standard -- broken there by inserting that accept at the head of the forward chain, ahead of the drop, where it takes effect |
| `networks:peers_counted/<network>` | L2 | Where its clients are kept apart: `nft -t list ruleset` holds the drop of what one client sends another, its sender counted in the set `network.<network>.peer_attempts` -- `update @network.<network>.peer_attempts { ip saddr counter` -- each sender kept ten minutes after its last attempt, for the monitoring to read (Q-492) |
| `networks:reached_apart/<network>/tcp/<port>` | L4 | On a machine a network's provider keeps apart from the network's other clients (Q-492), with an address of its own there: each TCP port it opens to the network -- but one narrowed to one sender -- reached by [the prober](../planning/the-prober.md) as a client that takes the latest answer for a neighbour, as Windows and macOS do, and what it sends acknowledged. Asked with the provider beside, it finds a provider that answers on the wire for the machine's address, whose path would carry the client one way and drop the rest of its connection (the coordinator's decision of 2026-12-22). Broken by the machine's input dropping the port |
| `isolation:leak/<network>` | L3 | On a client of a network its provider keeps apart, which therefore observes it: with the observer running, `atomos-testd` makes a neighbour of a hardware address not the provider's stale on the network -- after one empty datagram to the provider's address, which says nothing in the clear, so that the kernel holds the provider's -- and finds `isolation-leak` with the network's name in the journal of the observer's current run, explained by `journalctl --catalog` with the catalogue's subject -- of that neighbour, or of any other that proves the leak, as one finding stands for a network (Q-338): on a test's switch, which keeps no ports apart, the prober's own frames may have raised it first; then takes the neighbour away. Broken by the observer stopped and masked: no one says it |
| `networks:subdomain/<network>` | L1 | The resolver's file says `local-zone: "<the full subdomain>." static` -- the declared one, or the network's name where it has a pool and declares none |
| `networks:vlan/<network>` | L2 | `nmcli` shows `vlan.id:<id>` — the whole field, so that 10 cannot pass on 110 |
| `networks:bonded/<network>` | L3 | For a machine whose settings put the network on a bond (Q-116): `/proc/net/bonding/<network>` -- `<network>_port` where the bond carries a tagged network as well or a PPPoE session runs over it -- says the mode and lists every socket, each with its link up |
| `networks:aggregated/<network>` | L4 | A bond in LACP: its active aggregator holds every socket and names a partner — which a bond whose switch never answered does not have, each socket then being an aggregator of its own. The switch's answer as much as the machine's |
| `networks:no_way_out/<network>` | L3 | For a network that is no way out with `address: dhcp` (finding acts-r5-1): the address its lease gave the machine lies in the private ranges or its `range`, and that `range` is no wider than the lease's own subnet, else it fails naming `networks.range`; and the kernel's lookups (`routed`'s) of the first of RFC 5737's documentation addresses no declared network holds, and of the router the answer leads through, and of each resolver the way out's lease names (DHCP option 6, as `nmcli -t -f DHCP4 device show` says it), leave by the machine's first way out -- on a machine with none, the first is answered by no route ([`lease-aside`](../boot/testd.md#the-file-it-reads)); and an address of the lease's own subnet, its server's among it, is answered by the network itself, or by another of the machine's networks that are no way out, which the claim names (G3, accepted until 12-netswitch), never by a way out or any other link; and a packet to that first address arriving on each network the machine serves is forwarded alike, by the first way out or by no route. In the test world the network's DHCP server sends the study's hostile routes (option 121: `0.0.0.0/1`, `128.0.0.0/1`, `0.0.0.0/0`, `10.0.0.0/7`, `172.0.0.0/8`, a `/25` of the way out's network, and the site's two `/25`s). Broken by develop's form laid live: the profile's table and rules kept in `/run/atomos-unruled-<network>`, the profile changed in memory alone (`nmcli connection modify --temporary`) to `ipv4.route-table 0` and `ipv4.routing-rules ''`, with the route `128.0.0.0/1` onto the network's own link added at the metric 65535 -- after any route of the lease's as long or longer, for a server that sends none but a default, which `never-default` keeps off: there the added one answers -- and brought up again -- `nmcli` returns once its lease is taken, the lease's routes in `main` beside the way out's (a live `nmcli device modify` moved them there only later, so that the claim was asked between); the profile itself, as an agent hands a WLAN's passphrase to it alone --; mended by the kept table and rules set again and the added route taken away, in memory, and the profile brought up again. Said of the `range`'s line, else the `address`'s |
| `networks:way_out/<network>` | L3 | For a network whose `internet` is `outbound` or `exposed` -- of several, the first (Q-272): the kernel's lookup (`routed`) — the route the kernel takes, not a list of routes — of the first of RFC 5737's documentation addresses no declared network holds leaves by the network's link, through its `gateway` where it names one. Said of the `gateway`'s line, else the `priority`'s, the `way_out`'s or the `internet`'s |
| `networks:priority/<network>` | L3 | Each of several ways out (Q-272): the kernel's lookup (`routed`) of an address of nobody's, marked for its table as the answers from its address are, is answered by its default route in its own table at the metric its place derives, and leaves by the network's link. Broken by NetworkManager told for the while that the way out leads nowhere by default (`nmcli device modify <network> ipv4.never-default yes`) -- a route deleted under it is put back at the next renewal of its lease, a minute's on the prober's, and stage 3 at ff821508 saw the claim hold while broken -- mended by bringing the profile up again |
| `networks:way_back/<network>` | L4 | Each of several ways out with a TCP port the SYN proxy answers there (Q-272): the prober, standing for the provider and the internet behind it, holds `5.1.255.66` -- an address of the internet's beyond the provider -- on its wire for the while and sends a SYN from it to the port; it is answered there, by that way out, whichever is first ([`answered-afar`](../boot/testd.md#the-file-it-reads)). Broken by what arrives by it marked as arriving by the next way out -- a rule after the firewall's own marking, the next's table as its mark -- so that the reverse-path check asks the next's table, which leads out by the next, and drops it: the first way out as much as any, where the mark taken off would leave the first's check to the tables asked of what bears no mark, whose default route is the first's |
| `networks:linkdown_ignored/<network>` | L2 | Each of several ways out: `/proc/sys/net/ipv4/conf/<network>/ignore_routes_with_linkdown` is `1` -- a way out whose cable is out is left aside, and the next taken |
| `networks:wifi/<network>` | L2 | The SSID `nmcli` shows is the declared one, compared whole, with the backslashes and colons `nmcli -g` escapes escaped alike |
| `networks:wifi_sae/<network>` | L2 | The profile joins by SAE with protected management frames required — `sae`, `3` for `802-11-wireless-security.key-mgmt` and `.pmf` after the profile's name, as `nmcli -g` prints them, compared whole. Broken by writing `wpa-psk` in its place |
| `networks:wifi_sae_agreed/<network>` | L3 | What the radio agreed: `wpa_supplicant`, asked over the bus for the network's interface (`GetInterface`), names `SAE`, `FT-SAE`, or either over SAE's group-dependent hash (`SAE-EXT-KEY`, `FT-SAE-EXT-KEY`, as Wi-Fi 7 agrees it) as its `CurrentAuthMode`. Asked over the bus because the supplicant's control socket answers into the client's `/tmp`, which its confined unit does not share. Whether hash-to-element was used the supplicant does not say: the claim holds SAE, not H2E. Broken by the radio leaving the network, mended by joining again |
| `networks:wifi_secret_not_in_image/<network>` | L1 | No keyfile under `/etc/NetworkManager/system-connections` has a `psk=` line: the passphrase did not become a literal on the way into the image. Every keyfile, not one by a name the installer may write differently |
| `networks:pppoe_user/<network>` | L2 | The account name `nmcli` shows is the declared one, compared whole, a colon escaped as `nmcli -g` escapes it |
| `networks:pppoe_secret_not_in_image/<network>` | L2 | `pppoe.password-flags` is `1`: an agent holds the secret, the profile does not |
| `networks:secret_from_vault/<network>` | L3 | Where the vault opens at boot: the keyring's journal holds its audit record `[keyring-network-secret-given] <network>, <setting>.<key>: …` — `pppoe.password` or `802-11-wireless-security.psk` — which it says each time it answers, by network and setting and never with the secret, and which the claim finds by the message's name and the network's, never by its words ([the journal's messages](../warnings/journal/README.md#keyring-network-secret-given)) |
| `networks:pppoe_dials_with_its_password/<network>` | L3 | The session is not dialled before its password is there, and comes up once it is. The profile does not dial by itself (`autoconnect=false`): NetworkManager asks an agent for a PPPoE password only while the provider waits for the CHAP response, and dials again at once where no agent gives it — before this, twenty sessions in a second and a half refused by the provider before the vault was open, which a provider that locks an account after refusals would have locked it for. The keyring, once NetworkManager took it, turns `connection.autoconnect` on in NetworkManager's memory, and NetworkManager dials, and dials again whenever the line is gone. Read from this boot's journal: no `authentication failed` of pppd's and no `No agents were available` of NetworkManager's in the boot, the keyring's `[keyring-dial-let] <network>: …`, found by the message's name and the network's, and NetworkManager's own record, in the order it wrote it: no `Activation: starting` of the session before its audit of the keyring's update (`op="connection-update"`, `args="connection.autoconnect"`, `result="success"`), then its `auto-activating connection`, then the session's `Activation: successful`. One writer's order, never two programs' times compared: the keyring says its line once NetworkManager answered the update, which may be after the session is up, and the journal's wall-clock times of two programs are when each line was sent or reached journald, which the time service may step between them (the vault's passphrase test of 2026-12-25 said "came up before its password was there" so). No time is bound: a QEMU machine judges order and liveness, and the auto-activation is the cause the session came up by. A test image holds the keyring back five seconds for it, so that the vault opens late. Shown red on the profile that dialled by itself (the QEMU run of the pairwise variant v5, 2026-12-25), which only another boot brings back. NetworkManager's limit, a detour (decision 0032, amended 2026-12-25): it has no way to hold a dial for its secret, which the network manager of atomos's own does (roadmap row M21.25); From then on the keyring lets the session dial one activation at a time, and one that did not come up with the password given is dialled again only after quirk Q-11's waits, half a minute doubling to five minutes, said once with the vault's entry (decision 0032, amended 2026-12-27); the vaulted machine's QEMU test counts them at its provider |
| `networks:pppoe_authentication/<network>` | L2 | The profile admits the methods its set admits — `ppp.refuse-pap` and `ppp.refuse-chap` after the profile's name, as `nmcli -g` prints them, compared whole: `yes`, `no` for CHAP alone, the standard; `no`, `no` where `pap` is written and acknowledged. Broken by flipping `ppp.refuse-pap` |
| `networks:pppoe_weak_methods_refused/<network>` | L2 | The profile refuses EAP, MS-CHAPv1 and MS-CHAPv2 whatever is written — `yes`, `yes`, `yes` for `ppp.refuse-eap`, `ppp.refuse-mschap` and `ppp.refuse-mschapv2` after the profile's name, compared whole. Broken by letting EAP in again. That the running session declines them is the acceptance tests': their provider asks for EAP-MD5 or MS-CHAPv1 first, and the machine declines it for the method it was told, as `atomos test`'s provider asks for EAP-MD5 first of every image |
| `networks:pppoe_keepalive/<network>` | L2 | The profile asks whether the line is there every ten seconds, gives it up after three unanswered, and dials again however long it is gone — `10`, `3`, `0` as `nmcli -g` prints them, compared whole. Without it, pppd asks nothing, and a provider whose line dies without a word leaves the machine on a session that carries nothing, for good; the acceptance test stands a provider whose line goes dead in front of a machine, which notices and dials again (Q-157) |
| `networks:pppoe_session/<network>` | L3 | The device of the network's name is a `ppp` link with a global IPv4 address: the session is up |
| `networks:pppoe_runs_over/<network>` | L3 | Where the binding is known: the socket (`<network>_port`) or the VLAN device (`<network>_vlan`) the session runs over is up, and has no address at all |

The claims from the `dns` block and from the machine's own resolution are on
the [`unbound`](unbound.md#tests) page; the port claims for what a `provider`
network serves are the [`firewall`](firewall.md)'s. `networks` itself is a
container and is listed in
[the unassertable fields](../unassertable-schema-fields.md): every claim comes
from the networks in it.

**Where they stand today.** The QEMU acceptance test
(`crates/atomos-cli/tests/qemu.rs`) starts [the kiosk](../../examples/lobby/kiosk01.atomos.yaml)
from its disk, built with `--settings` for its one card: its
network's profile is there, its address is DHCP's, and its default route leaves
through it — every network claim holds.
[The office gateway](../../examples/office/gw01.atomos.yaml) is started alone
without settings (`a_configuration_becomes_a_machine_that_starts`), which shows
its pool, its journal on it and its vault opened by its TPM; every claim it
makes is judged where its networks are bound and a world stands around it
(`the_flagship_bound_by_atomos_test_holds_every_claim`): `atomos test` with its
file server beside it, each machine bound by a settings file of its own, its
file as it ships -- `--settings gw01.settings.yaml --settings
files.settings.yaml`, each file going to the machine its `hostname` names
([each machine its own settings](../../manual/src/concepts/projects-machines-and-settings.md#each-machine-its-own-settings)) --
the provider in front of `external`, which it dials
over PPPoE (Q-112), and the prober as the world. Every claim holds there,
from inside and from its networks, and fails while it is broken.

A router and a client boot side by side on **two wires**, each machine bundling
its two cards into a bond in LACP (Q-116): the router serves two networks over
the bond — `private` untagged, `guests` in VLAN 20 — and the client is handed
an address on each over it, so that its `networks:up/guests` is a lease that
crossed both bonds tagged. The router is bound by a settings file, by hardware
address; the client binds itself, in its configuration, by the **PCI slots** of
its cards and with no settings file at all (Q-119). The client, booted
second, claims `networks:aggregated/private` and holds it — the two bonds
agreed on one aggregator across both wires. The router's round is deferred
until the client stands (`atomos.deferred`, [atomos-testd](../boot/testd.md#asked-on-its-line)),
so that it asks the same once its partner can answer, and holds every claim:
a claim that could only fail when asked is not asked then. With the client's
cables pulled, its ports down and the router's up, the router's claim fails
-- the partner's answer, not its own links -- and holds again once they are
back. The router's way out is a
third wire, to the prober, which stands as the world there as it does
behind a machine `atomos test` tests, asking nothing of the router -- the
network that hands the router its address, and beyond it
the resolvers, time servers and threat feeds the router asks, over TLS and
NTS under the names it pins, certified by an authority only a test image
trusts. No card of the three machines is on QEMU's user network, so the
test's verdict depends on nothing outside the host it runs on (roadmap
M0.117).

A router that goes out by **two ways** (Q-272, multi-WAN) -- fibre at the
fixed address its provider gave it first, LTE behind its carrier's address
translation next, the prober both providers and the internet behind them --
holds every claim, the two ways' among them; then `atomos test` pulls the
fibre's cable and asks the router, once a second, which way a question to
the world's resolver leaves by, until it is LTE's and answered; plugs it back,
and asks until it is the fibre's again; and asks every claim once more
(`a_router_goes_out_by_its_next_way_when_the_first_fails_and_by_the_first_again`,
[disturbing it](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)). Over LTE within 30 seconds, back
over the fibre within a minute, or the test fails.

`tests/networks.rs` binds the gateway's `private` network to a socket and reads
back its keyfile, at mode 0600, and its `.link` file, at 0644; the profiles
themselves are tested where they are made, in `atomos-settings`, and read back
by `nmcli --offline`.

## Pitfalls

**A change by hand lasts until the network's service or the machine starts
again, and is said, never undone** (the owner's decisions D-20261223-0423-2
and D-20261223-0659-5). An administrator may change a link, an address, a
route or a rule with `ip`: that takes root, and is therefore allowed. atomos's
Network Manager writes each object of the plan until the kernel holds it, and
from then on says what another changed -- once, at `warning`, with how it is
to be and how it is, and once more at `notice` when it ends: matched by hand,
no longer planned, or its kernel object gone -- and writes nothing back. A
link set down is one such departure, naming the routes the kernel took with
it; once the kernel announced the down and the link is up again, however
soon, the routes and IPv6 addresses the kernel took are written as on a link
made anew, but for those changed by hand before the down. The plan comes back
when the service or the machine starts again; a card plugged in again, a
lease at another router, a link made anew are written as planned. A network
stays configured while its link and its addresses are held as declared,
though a route by it departed; one whose link's own state or addresses
departed is not. Until the machine's status shows the network's departures, read them in
the Network Manager's journal or as its model's link state `departed`. Images
run NetworkManager until atomos's own ships (roadmap M21); this is how
atomos's behaves.

**A machine on DHCP is found by its name only by its card.** Its provider
binds the name to the hardware address its file names its socket by, on that
network, so that no other client can take it -- nor `wpad`, nor a name a lease
holds ([`kea`](kea.md#the-names-of-the-leases)). A socket named by its slot or
a bond, or left to the settings, names no card: the name is no client's, the
machine's own included, and `networks:named` is not asked of it. Name its
socket by its card, or give it an address of its own, where it is to be found
by name.

**A network's name is a name under the domain.** A network with a pool and
no `subdomain` answers under its name, and its resolver holds that zone as
its own: a network named `www` under `example.com` hides the public
`www.example.com` from its clients. The check refuses a subdomain, declared
or derived, that is a name the configuration uses -- a machine's name, a
name its tests serve, audit, fetch or resolve, the kiosk's page, a time
server, the dynamic DNS server, a backup target -- or that sits above a name
a machine serves other than its own name there, on the machine and across
the project ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)).
A public name the configuration never names it cannot see: name the network
by what it is -- `private`, `guests`, `office` -- or give it a `subdomain`
that is no public name.

**A declared network is a working network only on a machine it is bound to.**
An image built without its wiring — no `--settings`, and no network naming its
`socket:` — carries no profile: nothing gives a device
the network's name, the `consumer` networks get no address, Unbound answers on
the loopback alone, and Kea is not started, waiting for an interface of that
name — the installer, which would bind them, is not built. Built with `--settings`, every network comes up; a PPPoE session
and a wireless network are given their secrets by the keyring, where the
vault opens at boot ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)),
which a table beside the profiles points at the vault's entries.

**A PPPoE session's device has the network's name; what it runs over does not**
(Q-112, Q-121). The `ppp` device with the public address is `external` — the
device every rule names — and its socket is `external_port`; tagged, the VLAN
device between them is `external_vlan`. Both are up and carry no address of
either family, so nothing on the provider's line can be spoken to but the
session. The names keep their suffix and cut the network's name to fit the
kernel's fifteen characters (`a_very_lon_port`), and one that is another
network's is refused. A socket that carries only PPPoE sessions, each tagged —
the socket to the modem with VLAN 7 — is the naming rule's one exception, and is named
after the first of them. NetworkManager gets `pppd`, `/dev/ppp` and the PPPoE
socket family only on a machine that dials, and a connection forwarded out over
the session has its segment size clamped to what the line carries.

**A network untagged beside VLANs is a link above its port** (measurement
0487, roadmap M5.270). On a socket -- a card or a bond -- that carries a
tagged network as well, the untagged network is a `passthru` macvlan link of
its own name above the socket (NetworkManager's `macvlan` profile, mode 4,
not promiscuous: the kernel's `nopromisc`, so the card keeps its filter of
hardware addresses as it had it with the network on it), and the socket is named as its port, `<network>_port`, up and with no
address of either family, like a session's; the VLAN devices sit on the
port. The kernel hands a VLAN's frame to the port's packet taps before it
hands it to the VLAN's device, with the tag taken off into the frame's
metadata (`__netif_receive_skb_core`), so a packet socket on the port -- a
DHCP server's, Kea's among them -- reads every VLAN's frames as the untagged
network's own, and a host on any VLAN of the port could take its pool,
release its clients' leases and decline their addresses. The macvlan link
gets a frame from the port's receive handler, which the kernel runs only
after each VLAN's device took its own: no packet tap of the network's sees a
frame of the port's VLANs. A frame tagged for a VLAN the port carries for no
network of the machine's would reach the link all the same; where it is a
message to a DHCP server, the [ingress program](ingress.md) drops it at the
port. The link wears the
port's hardware address (passthru), so the socket's address is still the
network's, and every rule, service and claim names the network as before;
what reads the card itself -- the ingress program, `networks:on_port` --
reads the port. The untagged network may today be the machine's way out;
nothing refuses it or warns of it. The provider's side of the line is then
the trunk's native VLAN, from where a device reaches the tagged networks one
way by double tagging, and both ways behind a switch that is not VLAN-aware
([the manual's caveat](../../manual/src/foundations/networking/vlans.md#caveats)).
What an administrator does about it in atomos, a socket of its own for the
way out, the manual says [where atomos uses
VLANs](../../manual/src/foundations/networking/vlans.md#where-atomos-uses-it).
A socket that carries no tagged network is its untagged network, as before.
A radio carries no VLAN: a tagged network on a WLAN's socket is refused. A
PPPoE session untagged on such a socket runs over the port itself, as before
(Q-112).

**A network a machine runs needs a VLAN id, even when its socket is untagged.**
The id is what a second machine on the network has to agree on; untagged is a
property of one socket and is recorded by the installer. The project's
`office` has none — it is somebody else's — and a machine that says it runs
it is refused at its line:

```yaml refused networks.vlan
# gw01.atomos.yaml
networks:
  - network: office
    role: provider
  - network: external
dns:
  upstream: [9.9.9.9, 149.112.112.112]
```

**DHCP is handed out of a range.** A network somebody else runs has no range
in the project, and nothing of the project hands addresses out on it:

```yaml refused networks.dhcp
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: office
    dhcp: 192.168.1.100-192.168.1.200
machines:
  - name: laptop
    instances: one
```

**A subdomain needs a `domain`** to sit under; without one it is a name below
nothing.

```yaml refused networks.subdomain
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
machines:
  - name: gw01
    instances: one
```

**`dns` names where the machine's own resolver asks, on every machine that
writes one** (the coordinator's decision of 2026-12-22 on item 11.8,
which the owner's answer to cp-1 confirmed, D-20261231-1858-2: the newest
rules win, STD-SEC-59 and Q-634). A machine that serves, a server behind somebody
else's router at a fixed address and a machine that only joins networks by
DHCP or PPPoE alike run Unbound on the loopback and ask it: it asks the
block's resolvers over TLS under the name they prove, and checks every answer,
rather than taking whatever a network hands out in the clear. The project's
own names it asks of the project's machine that runs the network it is on,
which alone knows them (`dns:asks_the_project/<zone>`) -- over TLS on port
853 under that machine's name on the network, its certificate checked
against the project's root, and never in the clear
([M5.132](../planning/roadmap.md), D-20261224-0545); their signatures
unchecked, since nobody signs them, and said among its decisions.
A laptop that joins the office by DHCP asks Quad9 so, whatever resolver the
office hands out:

```yaml
# laptop.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
dns:
  upstream: [9.9.9.9, 149.112.112.112]

acknowledge:
  - warning: state-in-memory
    digest: 74b471efd8e062b130bc0a18010dfe5a12905669271c2f355bda35a2c0642aa6
    because: the threat feeds it keeps are fetched again at every start
```

**The run has to leave room for the gateway.** A `dhcp` that contains its
provider's address — the range's first host, unless the provider writes
another — is refused, as some client would be handed it; so is one outside
the range, or one that starts at the network's own address or ends at its
broadcast address, which no client can use.

**An address is a host's.** A network's own address, its broadcast address,
loopback, multicast and the reserved range are nobody's to have, on a network
this machine joins as much as on one it runs. On a network the project gives
a range, it is one of the range's hosts: the office's is 192.168.40.0/24, so
its broadcast address is refused, and so is an address of another network,
which the range's prefix length would otherwise quietly make it one of:

```yaml refused networks.address
# laptop.atomos.yaml
networks:
  - network: office
    address: 192.168.40.255
```

```yaml refused networks.address
# laptop.atomos.yaml
networks:
  - network: office
    address: 10.0.0.5
```

A `/31` is the exception: two addresses, one at each end of a link, and no
broadcast (RFC 3021) — so `100.64.0.1/31` is accepted, and the far end may be
an upstream resolver.

**A single machine's address follows from its name.** Where a single machine
writes no address on a network with a `range` that a machine of the project
provides, the project derives one: the first eight bytes of the name's
SHA-256, modulo the number of the range's hosts outside the `dhcp` run, pick
one of those hosts. Where it is held -- the provider's, a fixed address
another machine writes, a WireGuard peer's, or one derived from a name that
sorts first -- the machine takes the next free one. The names are taken in
their order, never the files', so the same project gives the same addresses,
and adding a machine moves one only where it takes that one's host; a range
with no free host left is refused at its `range` line. The machine sets the
address itself, its provider's resolver answers its name with it, and the
build prints it among the decisions, with the host its name leads to and whose
that is where it took the next. A class is handed its addresses by DHCP.

**Several ways out fail over when one is gone, not when it is silent.**
The next way out is taken when the first's link is down -- its cable out, its
session hung up, its lease run out -- as the kernel and NetworkManager see it.
A provider whose line stays up and carries nothing leaves the first's route in
place: no connectivity check runs, as it is an HTTP request to somebody else's
server ([networkmanager](networkmanager.md)). What crossed the first when it
went keeps its translation by it and starts again; the internet reaches the
machine by the way out taken, and the domain [`dyndns`](dyndns.md) keeps is
the first's address that the internet reaches into.

**The machine's own TCP goes out under BBR.** Each way out's default
route names BBR as its TCP congestion control (`congctl bbr`, roadmap
M5.26) where the kernel has it (below), and no other route does. A connection the machine itself opens or
accepts by a way out -- a backup sent to an off-site hub, a page it serves
to the internet -- runs under BBR: the kernel gives a connection its
route's congestion control as it connects, in place of what its program
asked for before. CUBIC, the kernel's default, reads a loss as congestion
and cuts its window by 30 % for each; BBR paces by the rate and the
round trip it measures. On a path of 100 Mbit/s and 50 ms that loses one
packet in a thousand, one connection carried 10 Mbit/s under CUBIC and 91
under BBR ([measurement
0397](../measurements/0397-bbr-against-cubic-on-a-way-out.md)). A route to
a network of the machine's own keeps the kernel's default, and what the
machine forwards keeps what its senders chose: a congestion control
belongs to the two ends of a connection, never to a router between them.

**BBR shares fairly where the bottleneck queues by flow.** On a router,
the machine's own connections share the way out with the connections it
forwards. Where the bottleneck is a single queue, BBR (the kernel's first
version) does not share it evenly with CUBIC: beside one CUBIC connection
it took 80 of 93 Mbit/s in a queue of one bandwidth-delay product, and
CUBIC took 85 of 95 in a queue of four (the medians of five runs). Under
fq_codel the two took 49 and 45, and CUBIC's round trip stayed within
3 ms of the path's own (0397). The shaper on
a way out (roadmap M5.28) puts that queue on the machine itself, where
the bottleneck then is; until it does, a deep queue upstream -- a modem's
-- lets forwarded CUBIC starve the router's own connections, and a
shallow one lets them crowd it.

**BBR is a fact of the image, and the kernel loads it.** The network
plan names BBR on each way out (`congestion`), as the build writes it: a
fact of the image, whose kernel carries `tcp_bbr` -- the build's kernel
step refuses an image whose kernel's modules have it neither as a module
nor built in. The manager names it on the way out's default routes as
the plan says, and the kernel loads the module as the route is written,
as it does for a writer that holds `CAP_NET_ADMIN` in the first user
namespace, the kernel's own (measurement 0397); systemd-networkd's
`TCPCongestionControlAlgorithm=` and `ip route ... congctl` work the same
way. The manager reads no list of the kernel's: the one there is,
`tcp_available_congestion_control`, names only what is loaded -- BBR is
a module, which is loaded by the route that names it -- and lies in
`/proc/sys`, which the service's walls hide. A kernel that refuses the
control anyway -- its module missing or not loadable -- answers the
route `EINVAL`; the manager writes the same route without `congctl`,
and where the kernel takes it, the way out keeps its default with the
kernel's own control, said once at `warning` with the control and the
kernel's words, and no route names that control again until the service
starts again; the claim `networks:congestion/<way out>` stays red. A
route refused both ways is said as any refused route is (roadmap M5.26,
M21.10).
A contained machine names none: it runs its host's kernel, not its
image's, and cannot have a module loaded. A
PPPoE session's default route names BBR once the session is the
manager's own (roadmap M21.9). The atomos Network Manager writes it,
and NetworkManager's profiles name nothing, so it holds where an image
runs that manager.

**The name is short.** At most fifteen characters, because it becomes an
interface name, and a name as every name is: `private-upstairs` is fine,
`private_upstairs` and `private-lan-upstairs` are refused.

## Example

The smallest machine on a network: one it joins and does not run. It gets the
backend and nothing served.

```yaml
# laptop.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
```

A gateway that uses every field there is: in the project, two networks it
runs — one with a subdomain, each keeping its clients apart, as every network
does unless it says `isolation: none` — a DSL line
dialled on the VLAN its provider insists on, and a wireless network to join
as a fallback:

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
    # The radio's country: Berlin's zone is Denmark's, Norway's and
    # Sweden's too, so the site says which.
    country: DE
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: visitors
    range: 192.168.60.0/24
    vlan: 60
    dhcp: 192.168.60.100-192.168.60.250
  - name: uplink
    internet: exposed
    vlan: 7
  - name: fallback
    internet: outbound
    wifi:
      ssid: Shop Floor 5GHz
      passphrase: vault:shop-wifi
machines:
  - name: gw01
    instances: one
acknowledge:
  - warning: unlock-key-without-escrow
    digest: 91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7
    because: an example, never installed
```

And in the gateway's file what it is on each — on a machine that says it has
a wireless card, without which joining a WLAN is refused (Q-096) — and a
printer that keeps its address:

```yaml
# gw01.atomos.yaml
hardware: [wifi]

networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider

  - network: visitors
    socket: pci-0000:00:11.0
    tagged: false
    role: provider

  - network: uplink
    socket: pci-0000:00:12.0
    tagged: false
    pppoe:
      username: ISP-user-12345
      password: vault:pppoe-isp
    priority: 1

  # The way out while the line is down.
  - network: fallback
    socket: pci-0000:00:13.0
    tagged: false
    priority: 2

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: private
      to: uplink
    - from: private
      to: fallback
    - from: visitors
      to: uplink
    - from: visitors
      to: fallback

vault:
  unlock: tpm
acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

The plan for it has five `networks` steps: the backend with the resolver on
this machine, `Configure DNS forwarding (Unbound): 9.9.9.9, 149.112.112.112`,
`Configure DHCP (Kea) on: private, visitors`, `Configure DHCP and DNS for
network private` and `Configure DHCP and DNS for network visitors`. `uplink` and
`fallback` are not served; `vlan`, `internet`, `pppoe` and `wifi` become claims,
and keyfiles where the machine's wiring is known — built with `--settings`, or
installed.

## See also

- [`unbound`](unbound.md) and [`kea`](kea.md) — what a served network gets
- [`networkmanager`](networkmanager.md) — the backend, and who writes
  `/etc/resolv.conf`
- [`time`](time.md) — the clock a served network is told about
- [`firewall`](firewall.md) — groups, routes, and the openings a `provider`
  network implies
- [`ssh`](ssh.md) — the first service whose `reachable_from` names these
  networks
- [The network phase](../planning/the-network-phase.md) — the other half
- [The settings file](../settings.md) — where the installer records which socket
  each network is
