# kea

## Summary

The addresses every network this machine runs hands out: ISC's Kea, Debian
13's 2.6 ([decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md),
which put it where dnsmasq was, and [M5.4](../planning/roadmap.md)). It is a
base module ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)):
it contributes no steps of its own and the configuration cannot name it. The
[`networks`](networks.md) module calls it once for the machine, with every
`provider` network that has `dhcp`, and once per such network, so that what a
client is told is decided once, here. Names are [`unbound`](unbound.md)'s.

| File | Written when | What it says |
| --- | --- | --- |
| `/etc/kea/kea-dhcp4-<network>.conf` | Once per `provider` network with `dhcp` | The configuration of the network's own Kea, whole: its interface by name, and no other; sockets tried again where an interface has no address yet ([below](#prerequisites)); leases kept in Kea's state directory across a restart -- and across a reboot where the machine has a pool, which keeps `/var/lib/kea` as a dataset of its own, `<pool>/atomos-kea` ([decision 0094](../decisions/0094-one-state-model.md); in memory, lost at every start, said as the warning `state-in-memory`, which stops the build until it is acknowledged, where it has none), in a file of the network's own, `kea-leases4-<network>.csv`; `authoritative`; twelve hours, renewed at half; a client's name of letters, digits, dots and hyphens alone, qualified with its network's domain and sent to no DNS server; multi-threaded, Kea's own default since 2.4, written (`"multi-threading": { "enable-multi-threading": true }`); no hook library -- but on a member of a router pair, ISC's High Availability hook and its lease commands, with the hook's dedicated listener and four threads each way ([below](#a-router-pair)); the network's part included by path |
| `/etc/kea/kea-dhcp4-<network>-alone.conf` | Once per such network, on a member of a router pair | The configuration of a Kea of no pair for the same network, which the primary serves from where it is given no certificate for its failover ([below](#a-router-pair)) |
| `/etc/kea/subnets/<network>.json` | Once per such network | Kea's number for the network -- its first address, as 32 bits, the same at every build; the subnet and the pool; the router as this machine's address -- on a member of a router pair, the pair's virtual address -- and the resolver and the clock as the same where atomos serves them there; where the network's `without` leaves its DNS out, the resolvers the project's own machines on it serve -- each whose service speaks `dns` there, at its address -- or none ([networks](networks.md#the-services-of-a-network-one-by-one), roadmap M3.172); the network's own subdomain under the project's domain -- the one it declares, or its name -- as the clients' domain and the qualifying suffix, where its DNS is served |
| `/etc/atomos/lease-names/<network>.conf` | Once per such network | What a lease there may be named ([below](#the-names-of-the-leases)): Kea's number for the network, its first address and prefix length, and its domain; the labels never given there (`refused`: `wpad`, `isatap`, `localhost`); the names the network publishes already (`taken`); each project machine on DHCP there, its name bound to its hardware address or to none (`reserved`), and the names it is answered by besides its lease's (`alias`) |
| `/etc/systemd/system/atomos-kea@<network>.service` | The same | The network's Kea, atomos's own unit ([below](#prerequisites), [hardening](#hardening)): bound to the network's unit of the XDP ingress program and wanted by it, started again after every failure; on a member of a router pair also after the keyring and wanting it, never requiring it, given `failover.pem`, `failover.key` and `failover-authority.pem` by the keyring's socket (`LoadCredential=`), each with the default `NOT_GIVEN` (`SetCredential=`), wanting the vault's gate and after it, and started through `/bin/sh -c` with a script that decides what it serves ([below](#a-router-pair)) |
| `/etc/atomos/credentials.d/kea-<network>` | Once per such network, on a member of a router pair | The keyring's `peer` line: the member's certificate for its own name under the instance's domain, its key and the pair's authority, issued at every start from the pair's own root ([below](#a-router-pair)) |
| `/etc/systemd/system/atomos-lease-names.service` | Where any network has `dhcp` | The service of `atomos-lease-names`, atomos's own program (`/usr/lib/atomos/atomos-lease-names`, laid where a machine hands addresses out), started with the networks it names: as a user systemd makes up for it, in Kea's group and Unbound's; started after Unbound is ready, stopped with it, reloaded by systemd's `SIGHUP` once Unbound's own reload is done (`Type=notify-reload`), and started again after a failure |

The call that writes them installs `kea-dhcp4-server` through [`apt`](apt.md)
for Kea's program and its account, and enables none of its unit: Debian's
`kea-dhcp4-server.service` serves every network in one process, so that one
network's fault -- a packet that crashes it, its card taken out -- would stop
every network's DHCP. Each network's Kea is a unit of its own instead (the
resilience research's G2, [decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)).

### The names of the leases

A client names itself, and the name it asks for is answered by the network's
resolver for as long as its lease lasts
([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)).
**Kea tells nobody anything**: it runs no hook (a router pair's members' Kea
run two, which tell the partner's Kea and nobody else: [below](#a-router-pair)), is in no group of Unbound's,
and writes nothing but its own lease files, `/var/lib/kea/kea-leases4-<network>.csv`,
one for each network's Kea. A service of its own, `atomos-lease-names`, reads
them -- as a user
systemd makes up for it, in Kea's group to read it (Kea writes it under
`UMask=0027`: its group reads it, nobody else does) and in Unbound's to reach
Unbound's control socket, on local sockets alone and writing nothing but its
own state directory -- every time a Kea writes its state directory (inotify,
across its cleanup's renames), and when the first lease it read ends by its
time; nothing else wakes it, and it starts no process for a write
([measurement 0386](../measurements/0386-what-wakes-an-idle-router-after-lease-names-in-rust.md):
the long run holds and loses what it did with the shell daemon before it;
its pace before and after is still owed). It reads, for each network, the files its Kea
reads at its start, in Kea's order, by the one reader of Kea's files (the
ingress program's, which takes each lease whole), keeps the last line of
each address, and holds every lease to what a client may be called there --
as dnsmasq held it -- answering nothing for a lease that asks for more:

- a lease Kea still holds: its state default, its lifetime not over, on a
  network this machine serves, at an address inside that network;
- one label of letters, digits and hyphens, at most 63, neither first nor
  last a hyphen, lower-cased, alone or under its
  network's own subdomain and nothing else -- the one the network declares,
  or its name: `laptop.office.example.com` on a network `office` under
  `example.com`. Never directly under the project's domain, where a client
  calling itself `mail` would shadow the public `mail.example.com` for every
  client of the network; and the subdomain itself is never a name the
  configuration uses, which the check refuses
  ([networks](networks.md)); never at the top of the tree, nor under anybody
  else's domain: a client asking for `www.example.org` or `com` is handed its
  address and no name;
- never a name no client is given: `wpad` and `isatap`, which a client
  looks a proxy's configuration and a tunnel's router up by unasked, and
  `localhost` ([RFC 6761](https://www.rfc-editor.org/rfc/rfc6761));
- no name the network publishes already -- the router's own, a project
  machine's with an address of its own, an alias below;
- the name of a project machine that takes its address there by DHCP only
  for the lease of the hardware address its file names its socket by
  (`socket:`, [Q-119](../QUESTIONS.md)) -- on that network; where the file
  names none, the name is no client's at all;
- one lease's: the one that holds a name keeps it while its lease lasts, and
  a free name goes to the first to ask for it -- the lease renewed least
  recently (Kea's `expire` less its `valid_lifetime`, the client's last
  transmission), and of two renewed in one second the lower address. No two networks share a
  subdomain (coherence, at the machine and across the project), so a name is
  one network's.

Each refusal of the last four is said in the journal once, at warning, as
the catalogue's message `lease-name-refused` (decision 0256) with the name,
the hardware address that asked and the address it was handed in fields of
their own (`ATOMOS_LEASE_NAME`, `ATOMOS_PEER_HARDWARE_ADDRESS`,
`ATOMOS_PEER_ADDRESS`, `ATOMOS_REASON`; the first three a person's, named in
`ATOMOS_PERSONAL_FIELDS`), its text naming the refusal's kind and nothing of the
client, as a record's text never names what its fields carry of a person
(`refused a lease the name its client asked for: a name no client is
given`), and said again only once it has stopped and come back.

What it tells Unbound is a record it writes itself, never a byte of the file:
an `A` record, the `PTR` record for the address, and the aliases below, each
with the resolver's TTL, over the control socket by atomos's own client
([decision 0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md);
`local_datas`, and `local_datas_remove` for a name no lease has any more or
another lease has now) -- only what changed. It keeps what it told in its
state directory, so that a name whose lease ended -- released, expired, or
taken while it was not running -- is taken back, and which lease holds which
name is known at its next start: by its address and its client's card, so
that another client given the address since holds nothing. Kea's cleanup
renaming a file between its listing and its reading has the files read
again, so that no round sees part of the leases alone. It is bound to Unbound, which forgets what
it was told whenever it reads its configuration again: the service starts
once Unbound is ready and tells every name, stops with it, and is reloaded
with it -- systemd hands Unbound's reload on to it once Unbound's own is done,
by `SIGHUP`, and the reload is done once it told every name again
(`Type=notify-reload`: `RELOADING=1`, then `READY=1`). That reload is a
job of its own, which systemd queues once Unbound's is done:
`systemctl reload unbound` returns when Unbound's job ends, before the
service's, so for one round of the service -- no clock: the time it takes
to tell every name -- a question finds the names gone; once systemd's job
queue is empty they are all answered again (the claim
`networks:lease_names_reloaded`). No program of the image reloads
Unbound past systemd: no image carries `unbound-control`, and Unbound's
own reload is atomos's `atomos-unbound-reload`, which its unit runs (root
could still run it by hand, or signal Unbound, and the names would stay
gone until the reader's next reload) ([unbound](unbound.md#hardening),
decision 0313). Nothing
waits on a clock. A resolver that does not take what it is told ends it, and
systemd starts it again after a wait that grows. A project machine that takes its address by DHCP has its whole name
and its sites answered as its lease's address, from the `alias` lines: an
alias is an address record of its own, which goes when the lease does.

Its source of leases is one part of the program, apart from what names them
and what tells Unbound: Kea's files today; the Network Manager's model's
served leases, a snapshot and then each lease whole or a tombstone
([decision 0136](../decisions/0136-varlink-synchronous-for-the-network-manager-s-model.md)),
once atomos serves DHCP itself (roadmap M21.21).

### A router pair

On a member of a router pair (`instances: pair`, Q-378), each network's Kea
shares its leases with the partner's Kea on the same network, through ISC's
own High Availability hook
([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)).
Nothing else runs between the members: no database, no cluster, no control
agent.

**Not built into an image yet.** What holds the pair's virtual address on
one member at a time is the VRRP engine of atomos's network subsystem
(roadmap M21.11), which is not built, and the failover is to be gated on it
(roadmap M5.5), without which two members started apart hand one pool out
twice; until both are, `atomos validate` and `atomos build` refuse a
member at `machines.instances`, naming both rows. What follows is what
this module writes for a member, tested on the members' images and by
oracles, ready for the engine.

- **The hooks**: `libdhcp_lease_cmds.so` and `libdhcp_ha.so`, by name,
  from the one directory Kea 2.6.3 loads hooks from; both in Debian's
  `kea-common`, which the server's package brings.
- **Hot standby.** Member `a` is the primary and answers the clients;
  member `b` is the standby: it takes every lease `a` hands out, as `a`
  hands it out, and answers no client while `a` lives. Both have
  `auto-failover`.
- **When the standby takes over** ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)):
  a heartbeat every 2 s (`heartbeat-delay`); the partner counted as
  unreachable after 10 s without an answer (`max-response-delay`); then
  partner-down only once more than one client (`max-unacked-clients` 1)
  has asked unanswered for longer than 30 s (`max-ack-delay`). A dead
  primary is taken over in about 35 s once two clients ask; a living
  primary whose channel is lost keeps serving -- after about 11 s of holding
  its answers back -- and the standby never takes over.
- **Its listener**: the hook's dedicated HTTPS listener in Kea's own
  process, on the member's own address on the network, port 8001
  (`FAILOVER_PORT`), which needs Kea's multi-threading -- on, as on every
  Kea of atomos's. The hook's own block adds `http-dedicated-listener`,
  and four client and four listener threads (`http-client-threads`,
  `http-listener-threads`: `FAILOVER_THREADS`), where Kea's default is one
  for each packet thread, as many as the machine has cores: each thread
  that asks keeps a connection of its own to the partner, which the
  partner's firewall counts. It takes the HA hook's commands and no other
  (`restrict-commands`): measured, a holder of a pair certificate asking
  `config-get` is answered 403 Forbidden, but `ha-heartbeat` is answered,
  so the firewall's partner-address rule is what keeps a third holder out
  ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)).
- **Mutual TLS**: `require-client-certs`; the member's certificate, its key
  and the trust anchor read from the unit's credentials,
  `/run/credentials/atomos-kea@<network>.service/failover.pem`,
  `failover.key` and `failover-authority.pem`. Kea checks no name of its
  partner's, so the anchor is a root of the pair's own, which no other
  certificate of the project chains to; the keyring issues the member's
  certificate from it at every start, for `<member>.<instance's domain>`
  (`gw-a.office.example.com`) -- Kea checks no name; the authority is what
  counts
  (`peer`, [atomos-keyring](../boot/atomos-keyring.md)), and keeps it in
  the device vault, giving the one kept where it cannot issue
  another.
- **Without its certificate** (F11, [decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md#decision)):
  the unit wants the keyring and the vault's gate and never requires
  either, and each credential has a default, the words of
  `atomos_secret::credential::NOT_GIVEN` (systemd 257 ignores an empty one in a unit file),
  which systemd gives where the keyring's socket cannot be read -- so the
  network's Kea starts with the keyring down. It starts through `/bin/sh
  -c` and a script, `kea::started`: with all three credentials given --
  neither empty nor those words -- it serves the pair's configuration;
  otherwise the
  primary serves the network **alone**, from
  `kea-dhcp4-<network>-alone.conf` (`kea::alone_configuration`), saying at
  priority 2 "`<member>` is given no certificate for its failover on
  `<network>`, and serves it alone as the pair's primary"; and the standby
  serves **nothing**, says "... and as the pair's standby serves nothing
  until it is" and exits 1, started again by the unit's recovery until it
  is given them. Both serving alone would hand one pool out twice.
- **What the clients are told**: the pair's virtual address, which the VRRP
  engine is to hold on one member at a time (M21.11), as their router,
  resolver and clock. Each member answers from its own address, its
  server identifier: Kea's packet socket takes a broadcast or its own
  address alone, so a shared identifier on the virtual address would never
  be heard on the member that does not hold it.
- **The names** stay [0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)'s:
  the standby's lease file holds the partner's leases, which its own
  `atomos-lease-names` reads and holds to the same rules.

## Parameters

Kea has no block of its own. What it writes follows from these fields,
documented on the [`networks`](networks.md#parameters) page:

| Field | What it becomes here |
| --- | --- |
| `networks.network` of a `provider` network with `dhcp` | The interface Kea serves, by name, and the file names |
| `networks.address` | This machine's address **without** its prefix length: the router, the resolver and the clock a client is told; and the subnet. On a member of a router pair, the pair's virtual address is what a client is told |
| `machines.instances: pair` (the project file) | The failover with the partner on each network the pair hands addresses out on, provided and with `dhcp` (`Config::failovers`) ([above](#a-router-pair)) |
| `networks.dhcp` (the project's run) | The pool. Without it the network is served names and no addresses, and Kea never hears of it |
| `networks.subdomain`, with `domain` -- or `networks.name` where there is no subdomain | The clients' `domain-name`, the suffix a client's name is qualified with, and the domain in the names file's `network` line |

Decided here, and not fields:

- **A server answers on the interfaces it serves, and on no other.** A DHCP
  server on somebody else's uplink breaks *their* network.
- **A lease is twelve hours.** Long enough that a laptop keeps its address
  across a lunch break, short enough that a renumbering is over within a
  working day.
- **Where there is DHCP there is time.** Every pool tells its clients the clock
  is this machine, and [`time`](time.md) makes sure one is there.
- **No DHCPv6.** IPv6 is off as a stack; Kea's DHCPv6 server is not installed.

## Prerequisites

- **Runs after** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md), [`apt`](apt.md) and
  [`unbound`](unbound.md), whose group and unit the reading service names.
- **One Kea for each network, bound to the program that protects it.**
  Kea's packet socket is handed every frame before the firewall
  ([below](#declared-ports)), and the XDP program [`ingress`](ingress.md)
  attaches is the one limit in front of it -- fail closed
  ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)). The
  network's Kea, `atomos-kea@<network>.service`, is bound to the network's
  unit of the program, `atomos-ingress@<network>.service` (`BindsTo=`,
  `After=`), and wanted by it; that unit is bound to the network's
  interface. So the network's Kea starts once the program protects the
  network, stops whenever the program does not -- the unit stopped, held,
  failed, or its interface gone -- and starts again with it, and no other
  network's Kea notices. A failed Kea is started again after a wait
  growing from one second to five, for as long as it fails: there is no
  start limit to run out of.
- **A network that is not there is said, and the rest are served.** A
  network whose interface never comes has its unit and its Kea not started
  ("dependency", never "failed"). The boot's assessment
  ([`ingress`](ingress.md)) says it at the journal's critical level where
  its card is missing -- a fault of the hardware, never a fallback of the
  version (the owner's decision of 2026-12-16) -- and fails the boot where
  the card is there and NetworkManager did not make the network, or where
  the program protects the network and its Kea holds no socket on it
  within a minute: faults of the version.
- **An interface there without its address yet** has no socket opened on
  it -- Kea needs the address to answer from -- so its Kea ends, failing,
  and its unit starts it again within five seconds, until the address is
  there: a network whose address came a moment after Kea started is served
  (measured: no lease without, a lease with). Kea opens its sockets once,
  as it starts, and never tries them again: a Kea 2.6.3 that tries again
  opens every interface made since as its own
  ([measurement 0352](../measurements/0352-a-vlan-s-kea-taken-by-another-s-socket-retry.md)).
  The restart stands in for the address's arrival until
  `wait-online@<network>` (roadmap M21.20) or atomos's own DHCPv4 server
  starts the server on it.
- **An interface made again is served again.** Kea's packet socket is bound
  to the interface it found at its start; one deleted and made again -- a
  VLAN NetworkManager makes anew, a card plugged in again -- is a new
  interface, on which Kea answers nobody until it starts again (measured).
  The old interface's going stops the network's unit and its Kea; the new
  one's device upholds the unit, which starts again, and its Kea after it
  ([`ingress`](ingress.md)). A card of a bond plugged in again is no new
  interface of the bond's: the bond's networks' Kea run on, and the card's
  own unit judges it for them.

## Declared ports

[`firewall`](firewall.md) opens 67/udp on each `provider` network with a
pool, with 60 a minute by hardware address. **Kea does not see it.** A
server answering a client with no address needs a raw packet socket, and
Kea binds its own to every protocol (`ETH_P_ALL`): the kernel hands it each
frame as a packet tap, before `tc` and nftables are asked at the device's
ingress, and so before the input chain too
([measurement 0095](../measurements/0095-what-a-packet-socket-sees-before-the-filters.md)).
The rule and its limit govern nothing Kea receives. What keeps Kea to its
networks is the interfaces it is given; what limits a client is the XDP
ingress program, the one place that sees the frame first
([Q-408](../QUESTIONS.md), [decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md);
Kea 2.6 in Debian has no hook for it -- the rate limiting hook is part of
what Kea 3.0 publishes), and Kea answers on no interface before the
program judges there ([above](#prerequisites)).

On a member of a router pair, [`firewall`](firewall.md) also opens 8001/tcp
on each network the pair hands addresses out on (provided, with `dhcp`),
**from the partner's address there
alone**, 120 new connections a minute with a burst of 30 -- the partner's
heartbeat begins one anew every two seconds while this member's Kea is
down -- never answered by the SYN proxy: the failover's listener, which TLS
with the pair's certificates guards beyond the address.

## Hardening

**The daemon runs confined** (Q-091). Debian's unit starts it as `_kea` with
the two capabilities it needs and confines nothing else --
`systemd-analyze security` scores it 9.1. Each network's Kea runs in
atomos's own unit under the baseline every unit of atomos's carries: `_kea`,
port 67 and the raw socket (`CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`);
`AF_UNIX`, `AF_INET`, `AF_PACKET` and `AF_NETLINK`, which finds the
interface; Kea's state directory (`StateDirectory=kea`, 0750, which a rule of
the storage module's gives `_kea` at every start as well, where the machine
keeps it on its pool, though no network's card is there to start a Kea:
[storage](storage.md)) and a runtime
directory of the network's own for its process's file, and nothing else; no
lock file (`KEA_LOCKFILE_DIR=none`), which two Keas would share. What it
writes is its group's to read and nobody else's (`UMask=0027`, for
`atomos-lease-names` and the ingress program's clients' teller, members of
its group). Its configuration directory stays as its package makes it
(root's and `_kea`'s, 0750): no unit of atomos's makes it again. The ceiling
is 2.2: an oracle scores the unit offline, and the claims
`hardening:confined/atomos-kea@<network>.service` and
`hardening:running/atomos-kea@<network>.service` ask the running machine.

**Kea cannot reach the resolver.** What a client sends is parsed by Kea, and
a Kea taken over by a client would otherwise be a way into Unbound's
configuration or its control socket -- which can change where Unbound
forwards and what it answers for any name, its own configuration's
validation included. So Kea holds neither:
no hook, no group of Unbound's, no file Unbound reads. (A router pair's
member's Kea loads the HA hook and its lease commands, which reach the
partner's Kea alone, never Unbound: [above](#a-router-pair).) The worst a Kea taken
over can do is write its own lease file, and what that file can make Unbound
answer is an address record of one label under the network's domain for an
address of that network -- what any client may already ask to be called.
`atomos-lease-names` is a unit of atomos's own, under the baseline from the
start: a user systemd makes up for it, `AF_UNIX` alone -- atomos's own
client reaches Unbound's control socket by its path and asks for no
address of the machine's -- no capability, 64 MB and 4 tasks; its unit
says the ceiling its walls derive (`X-AtomosExposure=`,
`hardening:confined/atomos-lease-names.service`).

`kea-common` links Kea's MySQL and PostgreSQL backends, so `libmariadb3` and
`libpq5` come with it, loaded and never used. Kea takes 23 MB at rest
([measurement 0094](../measurements/0094-unbound-and-kea.md)); a lease's name is told off
Kea's path, which no client waits for. **AppArmor**: Debian ships a profile
for `kea-dhcp4`, which images do not load yet
([M4.9](../planning/roadmap.md)); Kea runs nothing, so it needs no exception.

## Cut to atomos

**Checked:** 2026-12-20

What was read:

- Kea's [Administrator Reference Manual](https://kea.readthedocs.io/en/kea-2.6.3/)
  for 2.6.3, the version Debian 13 ships: the DHCPv4 server, the memfile
  backend and its lease file's columns and states, the restrictions on hook
  and lease paths, the High Availability hook -- its modes, its states, its
  timers, its TLS and its dedicated listener -- and the lease commands; and
  Debian's unit;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, whose word on a DHCP server is to run it where it is needed (2.2.x).

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | One Kea for each network, on its interface by name, bound to the network's unit of the XDP program | Served where it serves and the program protects, and nowhere else; one network's fault stops no other's |
| Security | `ddns-send-updates: false`, no hook but a pair's failover; a service of its own reads the lease file and tells Unbound | No DNS update protocol and no key for one, and nothing of Unbound's within Kea's reach: the names reach the resolver from a reader that holds them to one label of the network's ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)) |
| Stability | The network's Kea bound to the network's unit, which the interface's device upholds: started again when the interface is made again | Kea answers nobody on an interface made after its start |
| Security | `hostname-char-set` `[^A-Za-z0-9.-]`, replaced by nothing | A name of what a name is made of |
| Stability | `service-sockets-require-all`, `service-sockets-max-retries` 0: sockets opened once, at the start, or Kea ends and its unit starts it again | A Kea that tries its sockets again looks for interfaces anew, and Kea 2.6.3 opens every interface made since it started as its own: it took a VLAN's port once the VLAN's own Kea stopped (keavlan). An interface whose address comes after Kea started is served from the unit's next start |
| Stability | Kea's number for a network from its first address | The same at every build: a lease is kept against it across an update |
| Stability | memfile, `persist`, cleaned up hourly | Leases kept across a restart, in Kea's own directory |
| Stability | A router pair in hot standby, `max-unacked-clients` 1, `max-ack-delay` above the primary's own detection window | A dead primary taken over, a living one never: no split brain where the channel alone is lost ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md), [decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)) |
| Security | The failover over mutual TLS from the partner's address alone, the pair's own root its only anchor, `restrict-commands` | Kea checks no name: any other anchor would admit any certificate chained to it |
| Stability | A pair member's Kea wanting the keyring, its credentials defaulting to `NOT_GIVEN`, the primary serving alone and the standby nothing without them | DHCP never waits on the vault or the keyring (F11); one pool is never served twice by that path |
| Speed | Multi-threading written on every Kea; the failover's HA threads pinned to four each way | Kea's own default since 2.4, said; a thread count by cores would open a connection per core to the partner, which its firewall counts ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)) |
| Cost | Kea's 23 MB at rest, and the lease files read whole each time a Kea writes them, off the server's path | Against dnsmasq's 4.4 MB for both jobs: the price of the two tools decision 0047 chose ([measurement 0094](../measurements/0094-unbound-and-kea.md)) |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/networks.rs`:

| Assertion | Why it is there |
| --- | --- |
| `kea-dhcp4-private.conf` names `private` alone, never the uplink nor the loopback, and keeps its leases in `kea-leases4-private.csv`; a second network's configuration names its own interface and its own file | Served where it serves, each network's leases its own |
| The pool, the subnet, `authoritative`, twelve hours, the include, the retries | The range written is the range handed out |
| Router, resolver and clock name `192.168.10.1`, never `192.168.10.1/24` | A client is told where to send packets |
| The domain and the qualifying suffix are the network's own subdomain, its name where it declares none | A lease's name is under it, never alone, never directly under the project's domain |
| A second network's part has its own pool, router and suffix, and nothing of the first | Each network's own |
| A network served without a pool: no Kea at all | Nothing to hand out |
| The names file says the network, its domain, the labels never given, the names taken, and each project machine on DHCP bound to its card or to none, with its alias on the first network it leases on alone | What a lease may be named |
| The program is whole and `0755`; its service a made-up user in Kea's and Unbound's groups, bound to Unbound; Kea has no hook, no group and no writable path beyond its own | Kea tells nobody |
| One unit per served network, `atomos-kea@<network>.service`, bound to and after that network's unit of the ingress program and wanted by it, the VLAN's among them; Debian's unit never enabled | Kea answers nowhere the ingress program does not protect, and one network's Kea failing leaves every other network's serving |
| A network whose interface is missing has no Kea running, the boot's assessment says it critically and the boot stands; its unit, and its Kea after it, start when the interface appears | A missing card is a fault of the hardware, not of the image: no fallback, the other networks served |
| Kea's number is the first address, and never `0.0.0.0` | Kea reserves 0 |
| A step that reaches this module is refused, naming `kea::pool` | It contributes no steps |

A router pair's, in `crates/atomos-modules/tests/pair.rs`, both members
built into in-memory images:
`each_member_s_kea_shares_its_leases_with_its_partner_over_tls_alone` -- on
each member, each network's Kea loads the lease commands and the HA hook,
hot standby with `a` primary, the timings of [measurement
0114](../measurements/0114-a-router-pair-s-dhcp-failover.md), mutual TLS
from the unit's credentials with `restrict-commands`, the dedicated
listener with four client and four listener threads, each member named at
its own address on port 8001, the keyring's `peer` line for the member's
name under the instance's domain, the unit given its three credentials by
the keyring's socket with the `NOT_GIVEN` default each, wanting the
keyring and the vault's gate and after them and never requiring either, started through `/bin/sh -c`, the
configuration it serves alone with having no hook, its script serving
alone on `a` and exiting 1 on `b`, and the pool telling its clients the
pair's virtual address;
`a_machine_of_no_pair_loads_no_hook_and_shares_nothing` -- no hook,
multi-threading written, no failover table, no configuration to serve
alone with, no credential, and Kea started directly;
`the_firewall_lets_the_partner_in_for_the_failover_and_nobody_else` -- the
partner's address alone, at 120 a minute with a burst of 30;
`the_pair_s_name_and_address_are_answered_on_its_networks`
([unbound](unbound.md)); and
`a_failover_that_says_too_little_is_refused_rather_than_guessed_at`, a step
whose failover line has four fields of its eight refused rather than
filled in. Its
oracles, in the mechanism stage, run two Kea 2.6.3 as the build configures
them, with certificates as the keyring issues them, in network namespaces
on one wire, and busybox's `udhcpc` as the clients
([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)):
`two_keas_of_a_pair_share_their_leases_and_the_standby_serves_once_the_primary_is_gone`
-- hot standby reached, a lease in the standby's file as the primary hands
it out, and after the primary is killed the standby answering two clients,
one given its old address again, its last state partner-down and no
handshake refused;
`a_pair_whose_channel_is_cut_is_served_by_its_primary_alone` -- the
channel dropped both ways, the clients bound by the primary and the
standby never in partner-down;
`a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets`
-- both started with the channel cut and the network split between them,
both in partner-down, one address handed to two clients; the channel back,
hot standby, and the two clients answered by the primary with an address
each;
`a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover`
-- a partner holding a server certificate of the project's own CA refused
at the handshake, the two never in hot standby and both claims failing on
the primary; a client without a certificate refused ("alert certificate
required"); a third holder of a pair certificate refused `config-get`
(403 Forbidden) and answered `ha-heartbeat`;
`a_member_given_no_certificate_serves_alone_as_the_primary_and_not_at_all_as_the_standby`
-- the three credentials `NOT_GIVEN`: the primary serving a client from its
configuration of no pair, multi-threaded and with no `HA_` line, the
standby exiting 1 having handed nothing out;
`the_failover_lives_within_the_firewall_s_ceiling_on_its_port` -- each
member's own ruleset loaded, hot standby reached and reached again after
the primary's Kea was killed and started anew, a storm of 24 clients all
leased and in both lease files, a third address reaching no handshake,
and both claims holding on the standby at the end. The keyring's and the
vault's tests of the pair's certificates are on
[atomos-keyring](../boot/atomos-keyring.md)'s page.

**Oracles**, run on Debian's own programs at the versions an image installs,
from the pinned packages laid over `/usr` and `/etc` in a namespace of the
test's own ([decision 0077](../decisions/0077-oracles-from-pinned-debian-packages.md)).
`kea_reads_every_file_this_build_writes_for_it`: `kea-dhcp4 -t` parses three
shapes, each in a network namespace with its interfaces made as the
machine's would be. `a_client_s_lease_is_named_as_kea_hands_it_out`, end to
end: Kea, the reading service and Unbound as the image writes them, and a
DHCP client (busybox's `udhcpc`) in a namespace of its own on a wire to
them -- a lease named, by its whole name too and in reverse; a name the
configuration gives, a name of somebody else's domain and a name at the top
of the tree answered as nobody's; the project machine's name asked for from
another card, `wpad`, and a name another lease holds, each refused and said
in the journal once; a name answered again after a reload of Unbound and
after Unbound and the service start again; and a name taken back as its
lease is released while the service was not running.
`each_network_s_kea_holds_its_own_interface_s_port_and_no_other_s`: two
networks' Kea as the build configures them, the first started before its
interface has its address and the second's interface made meanwhile, as on
the gateway whose `private` Kea took the `voice` VLAN -- the first ends and
is started again, never takes the second's port, and nobody takes it while
the second's Kea is stopped (who holds a port as `ss` says it). On the
configuration before keavlan the first ran on and held the second's port
([measurement 0352](../measurements/0352-a-vlan-s-kea-taken-by-another-s-socket-retry.md)).
`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`,
the program's own (`crates/atomos-lease-names/tests/hostile.rs`), feeds its
reader and policy a lease file written by an adversary, with the network's
file of names as the build writes it -- every state, a
lease ended, another network's number, addresses outside the network or no
address at all, names of two labels, of other domains, names taken, too long
or of other characters, quotes and the record grammar itself, a short line,
names never given, published, a project machine's from another card or from
no card, two leases of one name -- and asserts that nothing but records of
its own grammar reaches Unbound, that a name goes to the first to ask or to
the lease that held it before, and what each refusal says. The program's
other tests hold the rest: its policy by
property tests (a name answered for one address at most, a holder keeping
its name, a refused lease never answered), its readers of the file of
names and of what it told by round trips and fuzz targets
(`read_lease_names`, `read_lease_names_told`; Kea's files are
`read_kea_leases`'), each refusal said once across rounds and starts, a
reload telling every name again, and, against Debian's Unbound, a name
forgotten by Unbound's reload and answered by the first question after the
program's; and the lease zone the sink was weighed against, measured: an
authority zone beneath the network's static zone, and a /24's reverse zone
beneath Unbound's default zone for 192.168.0.0/16 (RFC 6303), never
answered, where one beneath no local zone is
(`a_zone_unbound_reads_beneath_a_local_zone_is_never_answered`).
Its unit says the ceiling its walls derive, which the unit module's oracle
holds to `systemd-analyze security` (the [unit
module](systemd-unit.md#the-exposure-each-unit-says)).

**Derived claims.**

| Claim | Level | What is asked |
| --- | --- | --- |
| `networks:dhcp_range/<network>` | L1 | The network's part holds the pool |
| `networks:serves_nothing/<network>` | L3 | Where this machine hands addresses out: no packet socket of the running Kea's is on the `consumer` network's interface (`kea-serves-not`: the kernel's `/proc/net/packet` and each Kea's descriptors, read by the daemon) -- the negative that matters, asked of the server and not of its configuration. Asked only where the interface is there and Kea serves on another: with neither, no socket is no evidence, and the breaker could make none, so the claim fails rather than holding unasked. Broken by adding the network to Kea's interfaces and restarting it |
| `hardening:confined/kea-dhcp4-server.service`, `hardening:running/kea-dhcp4-server.service` | L3 | Under 2.2, and active |
| `hardening:confined/atomos-lease-names.service`, `hardening:running/atomos-lease-names.service` | L3 | Under 1.3, and active |
| `networks:lease_name_in_its_subdomain/<network>` | L3 | A client of the prober's own, from `02:00:00:00:4e:03` in a network namespace of its own, asks for `mail`: the network's resolver does not answer `mail.<domain>` with its address -- the name is the public one's, the client's is `mail.<network's subdomain>.<domain>`. Broken by naming the network's leases under the project's domain in both places that say it: the names file's `network` line, and the `ddns-qualifying-suffix` Kea qualifies a client's label with in the network's part of its configuration, Kea restarted. The names file alone leaves the lease Kea's, under the subdomain, which the service names nothing -- the claim held while broken at 4ddb22d9; an oracle breaks and mends it with real Kea, Unbound and the service |
| `networks:lease_name_never_given/<network>` | L3 | A client of the prober's own, from `02:00:00:00:4e:04` in a network namespace of its own, asks for `localhost`: the network's resolver does not answer it with its address. Broken by taking `refused localhost` off the network's names file -- `wpad` and `isatap` the network's view answers absent whatever a lease is named (roadmap M5.61), so the loopback's label is the one asked |
| `networks:proxy_untold/<network>` | L3 | A DHCP client of the prober's asks for option 252 (WPAD) by its parameter request list: it is handed an address and no such option -- no network declares a proxy until roadmap M5.130 (Q-568, M5.61). Broken by the option added to the network's pool in `/etc/kea/subnets/<network>.json`, the edit held to its line, and Kea started again |
| `networks:lease_name_reserved/<network>/<machine>` | L3 | A client from `02:00:00:00:4e:05` asks for the name of the first project machine on DHCP there: not given. Broken by binding the name to that client's card in the names file |
| `networks:lease_name_held/<network>` | L3 | A client from `02:00:00:00:4e:01` asks for `atomos-prober` and is given it; then one from `02:00:00:00:4e:02` asks for it, and the first keeps it. Broken by binding the name to the second card. Each claim asks from addresses of its own, so that the prober asks them all beside each other; every lease it takes is given back |
| `networks:lease_names_reloaded/<network>` | L3 | Asked of both machines in turn. A client from `02:00:00:00:4e:06` asks for `atomos-reloaded` and keeps the lease; the prober holds the claim once the network's resolver answers the name with that client's address. Then `atomos test` tells the router `reloaded <name>`: `systemctl reload unbound.service`, then a transient unit ordered after the service that names the leases (`systemd-run --wait -p After=atomos-lease-names.service`), whose start waits for the reload systemd queued for that service; once it ran, the router's resolver must answer the name with what it answered before the reload. Again after each disturbance and in the breaking run. Broken by a drop-in that has systemd send the service `SIGWINCH`, which it does not handle, for its reload, given up after five seconds: the resolver forgets the name and nobody tells it again. A drop-in cannot take `ReloadPropagatedFrom=` itself away, as systemd resets no list of dependencies. Mended by taking the drop-in away and starting the service again, which tells every name |
| `ingress:served/<network>` | L3 | For each network Kea serves: the network's Kea holds a packet socket on its interface; or the interface is missing, its Kea does not run, and the boot's assessment said so at the journal's critical level. Broken by the network's Kea told to serve no interface and started again, or, where the interface is missing, a dummy of its name made so that the network is there and unserved ([ingress](ingress.md)) |
| `ingress:dhcp_held_back/<network>` | L3 | Once a machine, on the first network Kea serves that arrives tagged, or else the first: the network's Kea's unit read to be bound to the network's unit of the program (`BindsTo=`), so that it does not run while the program does not protect the network. Read, never tried: the hold itself -- the network's unit held in its start, its Kea holding no packet socket on the interface for three seconds, every other network's running on, and its Kea back once released -- takes the program off the network, and the QEMU test of the gateway alone asks it (`atomos-testd held-back`). Broken by the Kea's binding to the network's unit taken out of its unit file ([ingress](ingress.md)) |
| `ingress:dhcp_restarted/<network>` | L3 | Once a machine where Kea serves a VLAN beside a network with an address of the machine's own, on the first that arrives tagged: every network's Kea holds packet sockets on its own interface alone; then the state in which Kea 2.6.3 took the gateway's `voice` VLAN is made -- the Kea beside kept trying its sockets, its DHCP port held by `atomos-testd`, the VLAN taken down, the Kea beside started and seen trying, the VLAN brought up again after it looked, the VLAN's Kea stopped for six seconds, during which no other network's takes a socket on its interface -- and both are put back whether it held or not, each Kea on its own interface alone again, every other network's run on. Shown failing on Kea's configuration before keavlan and under its breaker ([measurement 0352](../measurements/0352-a-vlan-s-kea-taken-by-another-s-socket-retry.md) §6). Broken by the Kea beside told to serve the interface beside its own and to try its sockets again every half second, which, started beside the VLAN's own Kea, holds a packet socket on the VLAN's interface ([ingress](ingress.md)) |
| `ingress:late_port/<network>` | L4 | Once a machine, on the first network Kea serves whose port is a card: the card taken off its PCI bus and found again; the Kea of each network on it stops with it, every other network's runs on; each network's unit starts again, its Kea after it, and serves the new interface. Broken by each device's upholding drop-in and the image's udev rule held aside ([ingress](ingress.md)) |
| `ingress:vlan_remade/<network>` | L4 | Once a machine, on the first network Kea serves that arrives tagged: NetworkManager takes the VLAN down and makes it again; its unit starts again, its Kea after it on the new interface, every other network's running on. Broken as `late_port` is ([ingress](ingress.md)) |
| `dhcp:failover/<network>` | L3 | On both members of a router pair, for each network with a pool: the **last** state the network's Kea reached in this boot's journal is hot standby (`journalctl --boot --output=cat --unit=atomos-kea@<network>.service --grep=HA_STATE_TRANSITION --lines=1` says `to HOT-STANDBY state`) -- the partner answers over TLS and takes this member's certificate now. A pair no longer in hot standby -- a partner down, a channel lost, a member serving alone -- fails it: the pair's alarm (the coordinator's Q2, 2026-12-20; its level the risk analysis's, Q-338, its wiring roadmap M7.50). Not broken on the machine: Kea says each state as it reaches it, and the oracles of two Kea in namespaces break the channel, the partner and the certificate, each asserting what the claim sees |
| `dhcp:failover/<network>/handshakes` | L3 | The same members and networks: no `HTTP_CONNECTION_HANDSHAKE_FAILED` in the network's Kea's journal this boot -- no certificate refused on the failover's port, which the firewall opens to the partner's address alone. Every refused handshake is the pair's alarm, as above. Not broken on the machine; the oracle of a stranger's certificate makes one |
| `services:dhcp/<network>` | L4 | Port 67 answers from the network, as the prober asks it -- on a router pair, claimed by the serving member `a` alone: the standby answers nobody while `a` lives |
| `services:dhcp_closed/<network>` | L4 | Port 67 does not answer on a served network without a pool. Broken by the test daemon's own server offering the address after the machine's, for a moment, Kea stopped while it runs |

**Where they stand today.** The office gateway's claims are judged where
`atomos test` binds its networks to cards
(`the_flagship_bound_by_atomos_test_holds_every_claim`): its Kea serves
`private`, and every claim of Kea's holds there and fails while it is broken.
`a_router_serves_its_network_to_a_machine_on_it` boots a router and a client on
a wire to it, and the client is handed its addresses by Kea. No router pair
is booted: a pair is refused until the VRRP engine (M21.11) holds its
addresses and the failover is gated on it (M5.5), and its test in QEMU -- the primary dying while the desk's
clients keep and renew their leases from the partner -- comes after it
(roadmap M5.5).

## Pitfalls

**A `provider` network without `dhcp` hands out no addresses.** It is served
names and the clock, and its clients are configured by hand.

**A client's name is its own word, and the first to ask has it.** dnsmasq gave
a name to the client that asked for it last, so any client could take a
printer's name, or `wpad`; here the first lease keeps it while it lasts. A
machine that matters is given its name in the project: with an address of its
own, or on DHCP with its socket named by its hardware address, which its
name is bound to. A project machine on DHCP whose socket is named by a slot or
a bond -- whose card the configuration does not know -- has a name no client
is given, itself included; name its socket by its card where it is to be
found by name.

**A router pair is refused until roadmap M21.11 and M5.5.** `atomos
validate` and `atomos build` refuse a member at `machines.instances`:
nothing holds the pair's virtual address yet, and nothing gates the
failover on it. A router built now is `instances: one`.

**A router pair's standby answers nobody while its partner lives**, and a
dead partner is taken over only once clients ask: on a quiet network, a
single new client is not served by the standby until a second one asks
([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)).
And a member that never reaches its partner -- the channel broken at its
start, or the partner's certificate not the pair's -- serves the pool on
its own after eight to twelve seconds, as Kea counts no unanswered clients
before it has reached its partner once: two members started apart, on a
network split between them, hand one address to two clients, and once
they meet the clash lasts until the client asks again -- up to six hours,
at its renewal. A client that always sends `secs` 0 is never counted
unanswered, so a network of such clients alone is never taken over by the
standby
([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md#limitations)).

## Example

A gateway with two networks it runs, one of them for the printers alone:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: printers
    socket: pci-0000:00:11.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:12.0
    tagged: false
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  routes:
    - from: private
      to: external
    - from: private
      to: printers
      ports: [tcp/631]
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

`kea-dhcp4-private.conf` then serves `private`, including
`subnets/private.json` with its pool and the router, resolver and clock
`192.168.10.1`, and `kea-dhcp4-printers.conf` serves `printers`, including
`subnets/printers.json` with its own -- each run by its own
`atomos-kea@<network>.service`. `external` is in neither. A printer is on
`printers` because its port or its 802.1X certificate puts it there, and is
reached across the route by its name under that network's subdomain -- never
by an address written down for it, which any device on the same wire could
take.

## See also

- [`networks`](networks.md) -- the module that calls this one
- [`unbound`](unbound.md) -- the names, and the resolver a client is told of
- [`time`](time.md) -- the clock a client is told of
- [`firewall`](firewall.md) -- the openings, and what they do not reach
