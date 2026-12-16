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
| `/etc/kea/kea-dhcp4.conf` | A `provider` network has `dhcp` | The machine's part, whole -- Debian's names example networks: the served networks' interfaces by name, and no other; sockets tried again where an interface has no address yet ([below](#prerequisites)); leases kept in Kea's state directory across a restart -- and across a reboot where the machine has a pool, which keeps `/var/lib/kea` as a dataset of its own, `<pool>/atomos-kea` ([decision 0094](../decisions/0094-one-state-model.md); in memory, lost at every start, said as the warning `state-in-memory`, which stops the build until it is acknowledged, where it has none); `authoritative`; twelve hours, renewed at half; a reserved address found first; a client's name of letters, digits, dots and hyphens alone, qualified with its network's domain and sent to no DNS server; no hook library; each network's part included by path |
| `/etc/kea/subnets/<network>.json` | Once per such network | Kea's number for the network -- its first address, as 32 bits, the same at every build; the subnet and the pool; the router, the resolver and the clock as this machine's address; the network's own subdomain under the project's domain -- the one it declares, or its name -- as the clients' domain and the qualifying suffix; a reservation per client whose hardware address was written down |
| `/etc/atomos/lease-names/<network>.conf` | Once per such network | What a lease there may be named ([below](#the-names-of-the-leases)): Kea's number for the network, its first address and prefix length, and its domain; the labels never given there (`refused`: `wpad`, `isatap`, `localhost`); the names the network publishes already (`taken`); each project machine on DHCP there, its name bound to its hardware address or to none (`reserved`), and the names it is answered by besides its lease's (`alias`) |
| `/usr/lib/atomos/lease-names` | With `kea-dhcp4.conf` | The program that reads Kea's leases and tells Unbound their names |
| `/etc/systemd/system/atomos-lease-names.service` | The same | Its service, as a user systemd makes up for it, in Kea's group and Unbound's; started, stopped and restarted with Unbound |
| `/etc/udev/rules.d/90-atomos-kea.rules` | The same | Kea restarted when an interface it serves is made again |
| `kea-dhcp4-server.service.d/10-atomos.conf` | The same | `ConditionPathExists=/sys/class/net/<network>` for each |

The call that writes `kea-dhcp4.conf` installs `kea-dhcp4-server` through
[`apt`](apt.md), enables `kea-dhcp4-server.service` in `multi-user.target` and
from each served interface's device unit
(`sys-subsystem-net-devices-<network>.device`, a `-` escaped as `\x2d`).

### The names of the leases

A client names itself, and the name it asks for is answered by the network's
resolver for as long as its lease lasts
([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)).
**Kea tells nobody anything**: it runs no hook, is in no group of Unbound's,
and writes nothing but its own lease file, `/var/lib/kea/kea-leases4.csv`. A
service of its own, `atomos-lease-names`, reads that file -- as a user
systemd makes up for it, in Kea's group to read it (Kea writes it under
`UMask=0027`: its group reads it, nobody else does) and in Unbound's to reach
Unbound's control socket, on local sockets alone and writing nothing but its
own state directory -- every time Kea adds a line, and every ten seconds
besides. It reads the files Kea reads at its start, in Kea's order, keeps
the last line of each address, and holds every lease to what a client may be
called there -- as dnsmasq held it -- answering nothing for a lease that asks
for more:

- a lease Kea still holds: its state default, its lifetime not over, on a
  network this machine serves, at an address inside that network;
- one label of letters, digits and hyphens, at most 63, lower-cased, under its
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
  a free name goes to the first to ask for it. No two networks share a
  subdomain (coherence, at the machine and across the project), so a name is
  one network's.

Each refusal of the last four is said in the journal once, at warning, with
the name, the hardware address that asked and the address it was handed --
`refused wpad.private.home.arpa to 02:00:00:00:4e:04 at 192.168.10.120: a name no
client is given` -- and said again only once it has stopped and come back.

What it tells Unbound is a record it writes itself, never a byte of the file:
an `A` record, the `PTR` record for the address, and the aliases below, each
with the resolver's TTL, over the control socket (`unbound-control
local_datas`, and `local_datas_remove` for what no lease names any more). It
keeps what it told in its state directory, so that a name whose lease ended
-- released, expired, or taken while it was not running -- is taken back,
and which lease holds which name is known at the next reading. It
is bound to Unbound: Unbound forgets what it was told when it stops, so the
service stops with it and starts again with it, telling every name again; a
reload forgets too, and the next tick, ten seconds later at most, tells them
again. A project machine that takes its address by DHCP has its whole name
and its sites answered as its lease's address, from the `alias` lines: an
alias is an address record of its own, which goes when the lease does.

## Parameters

Kea has no block of its own. What it writes follows from these fields,
documented on the [`networks`](networks.md#parameters) page:

| Field | What it becomes here |
| --- | --- |
| `networks.network` of a `provider` network with `dhcp` | The interface Kea serves, by name, and the file names |
| `networks.address` | This machine's address **without** its prefix length: the router, the resolver and the clock a client is told; and the subnet |
| `networks.dhcp` (the project's run) | The pool. Without it the network is served names and no addresses, and Kea never hears of it |
| `networks.subdomain`, with `domain` -- or `networks.name` where there is no subdomain | The clients' `domain-name`, the suffix a client's name is qualified with, and the domain in the names file's `network` line |
| `firewall.client_groups.clients.address` with `mac`, in a group on that network | A reservation: an address written down in a firewall rule is kept for the machine it was written for. A client with only an `address` gets none |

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
- **Every interface it serves is there.** Kea refuses a configuration naming an
  interface it cannot find, so its unit is conditioned on each: a machine
  booted without them skips Kea rather than failing it, and the last
  interface to appear starts it. One that is there without its address yet
  has no socket opened on it -- Kea needs the address to answer from -- and is
  tried again every five seconds for as long as Kea runs: without that, a
  network whose address came a moment after Kea started is never served
  (measured: no lease without, a lease with).
- **An interface made again is served again.** Kea's packet socket is bound
  to the interface it found at its start; one deleted and made again -- a
  bridge or a VLAN NetworkManager makes anew, a device plugged in again -- is
  a new interface, on which Kea answers nobody until it starts again
  (measured). A udev rule restarts Kea as one of its interfaces is added, by
  the name udev gives it and by the kernel's (`systemctl --no-block
  try-restart`, which does nothing while Kea is not running, and makes of
  restarts asked at once one).

## Declared ports

[`firewall`](firewall.md) opens 67/udp on each `provider` network with a
pool, with 60 a minute by hardware address. **Kea does not see it.** A
server answering a client with no address needs a raw packet socket, and
Kea binds its own to every protocol (`ETH_P_ALL`): the kernel hands it each
frame as a packet tap, before `tc` and nftables are asked at the device's
ingress, and so before the input chain too
([measurement 0095](../measurements/0095-what-a-packet-socket-sees-before-the-filters.md)).
The rule and its limit govern nothing Kea receives. What keeps Kea to its
networks is the interfaces it is given; what limits a client is not built
(Kea 2.6 in Debian has no hook for it -- the rate limiting hook is part of
what Kea 3.0 publishes), and the one place a limit would see the frame
first is XDP ([Q-408](../QUESTIONS.md)).

## Hardening

**The daemon runs confined** (Q-091). Debian's unit starts it as `_kea` with
the two capabilities it needs and confines nothing else --
`systemd-analyze security` scores it 9.1 -- so the drop-in
`/etc/systemd/system/kea-dhcp4-server.service.d/90-atomos-hardening.conf` lays
the baseline every unit of atomos's carries over it: port 67 and the raw
socket (`CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`); `AF_UNIX`, `AF_INET`,
`AF_PACKET` and `AF_NETLINK`, which finds the interfaces; its state, runtime
and log directories as Debian's unit declares them, and nothing else. That
scores 1.9, and the ceiling is 2.2: an oracle holds Debian's unit with the
drop-in under it offline, and the claims
`hardening:confined/kea-dhcp4-server.service` and
`hardening:running/kea-dhcp4-server.service` ask the running machine.

**Kea cannot reach the resolver.** What a client sends is parsed by Kea, and
a Kea taken over by a client would otherwise be a way into Unbound's
configuration or its control socket -- which can change where Unbound
forwards and what it answers for any name, its own configuration's
validation included. So Kea holds neither:
no hook, no group of Unbound's, no file Unbound reads. The worst a Kea taken
over can do is write its own lease file, and what that file can make Unbound
answer is an address record of one label under the network's domain for an
address of that network -- what any client may already ask to be called.
`atomos-lease-names` is a unit of atomos's own, under the baseline from the
start: a user systemd makes up for it, `AF_UNIX` and `AF_NETLINK` --
over which `unbound-control` lists the machine's addresses to resolve
Unbound's `control-interface:`, and stops where it cannot -- no capability,
64 MB and 16 tasks; it scores 1.0, under a ceiling of 1.3
(`hardening:confined/atomos-lease-names.service`).

`kea-common` links Kea's MySQL and PostgreSQL backends, so `libmariadb3` and
`libpq5` come with it, loaded and never used. Kea takes 23 MB at rest
([measurement 0094](../measurements/0094-unbound-and-kea.md)); a lease's name is told off
Kea's path, which no client waits for. **AppArmor**: Debian ships a profile
for `kea-dhcp4`, which images do not load yet
([M4.9](../planning/roadmap.md)); Kea runs nothing, so it needs no exception.

## Cut to atomos

**Checked:** 2026-12-14

What was read:

- Kea's [Administrator Reference Manual](https://kea.readthedocs.io/en/kea-2.6.3/)
  for 2.6.3, the version Debian 13 ships: the DHCPv4 server, the memfile
  backend and its lease file's columns and states, the restrictions on hook
  and lease paths; and Debian's unit;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, whose word on a DHCP server is to run it where it is needed (2.2.x).

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | The interfaces by name, a condition each | Served where it serves, and nowhere else |
| Security | `ddns-send-updates: false`, no hook; a service of its own reads the lease file and tells Unbound | No DNS update protocol and no key for one, and nothing of Unbound's within Kea's reach: the names reach the resolver from a reader that holds them to one label of the network's ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)) |
| Stability | A udev rule restarts Kea when an interface it serves is made again | Kea answers nobody on an interface made after its start |
| Security | `hostname-char-set` `[^A-Za-z0-9.-]`, replaced by nothing | A name of what a name is made of |
| Stability | `service-sockets-max-retries`, every five seconds | An interface whose address comes after Kea started is served |
| Stability | Kea's number for a network from its first address | The same at every build: a lease is kept against it across an update |
| Stability | memfile, `persist`, cleaned up hourly | Leases kept across a restart, in Kea's own directory |
| Cost | Kea's 23 MB at rest, and the lease file read whole every ten seconds, off the server's path | Against dnsmasq's 4.4 MB for both jobs: the price of the two tools decision 0047 chose ([measurement 0094](../measurements/0094-unbound-and-kea.md)) |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/networks.rs`:

| Assertion | Why it is there |
| --- | --- |
| `kea-dhcp4.conf` names `private` alone, never the uplink nor the loopback, and the condition and the device's unit start it | Served where it serves |
| The pool, the subnet, `authoritative`, twelve hours, the include, the retries | The range written is the range handed out |
| Router, resolver and clock name `192.168.10.1`, never `192.168.10.1/24` | A client is told where to send packets |
| The domain and the qualifying suffix are the network's own subdomain, its name where it declares none | A lease's name is under it, never alone, never directly under the project's domain |
| A second network's part has its own pool, router and suffix, and nothing of the first | Each network's own |
| One reservation for a printer in two groups; a client with no `mac` absent | A reservation needs something DHCP recognises |
| A network served without a pool: no Kea at all | Nothing to hand out |
| The names file says the network, its domain, the labels never given, the names taken, and each project machine on DHCP bound to its card or to none, with its alias on the first network it leases on alone | What a lease may be named |
| The program is whole and `0755`; its service a made-up user in Kea's and Unbound's groups, bound to Unbound; Kea has no hook, no group and no writable path beyond its own | Kea tells nobody |
| The udev rule restarts Kea for each served interface, by both names | An interface made again is served again |
| Kea's number is the first address, and never `0.0.0.0` | Kea reserves 0 |
| A step that reaches this module is refused, naming `kea::pool` | It contributes no steps |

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
`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`
feeds the program a lease file written by an adversary -- every state, a
lease ended, another network's number, addresses outside the network or no
address at all, names of two labels, of other domains, names taken, too long
or of other characters, quotes and the record grammar itself, a short line,
names never given, published, a project machine's from another card or from
no card, two leases of one name -- and asserts that nothing but records of
its own grammar reaches Unbound, that a name goes to the first to ask or to
the lease that held it before, and that each refusal is said once.
`systemd_analyze_scores_the_service_that_names_the_leases_under_its_ceiling`
holds its unit to 1.3.

**Derived claims.**

| Claim | Level | What is asked |
| --- | --- | --- |
| `networks:dhcp_range/<network>` | L1 | The network's part holds the pool |
| `networks:serves_nothing/<network>` | L3 | Where this machine hands addresses out: no packet socket of the running Kea's is on the `consumer` network's interface (`ss -0 -p`) -- the negative that matters, asked of the server and not of its configuration. Asked only where the interface is there and Kea serves on another: with neither, no socket is no evidence, and the breaker could make none, so the claim fails rather than holding unasked. Broken by adding the network to Kea's interfaces and restarting it |
| `firewall:reserved/<group>/<address>` | L1 | The network's part holds the reservation |
| `hardening:confined/kea-dhcp4-server.service`, `hardening:running/kea-dhcp4-server.service` | L3 | Under 2.2, and active |
| `hardening:confined/atomos-lease-names.service`, `hardening:running/atomos-lease-names.service` | L3 | Under 1.3, and active |
| `networks:lease_name_in_its_subdomain/<network>` | L3 | A client of the prober's own, from `02:00:00:00:4e:03` in a network namespace of its own, asks for `mail`: the network's resolver does not answer `mail.<domain>` with its address -- the name is the public one's, the client's is `mail.<network's subdomain>.<domain>`. Broken by naming the network's leases under the project's domain in both places that say it: the names file's `network` line, and the `ddns-qualifying-suffix` Kea qualifies a client's label with in the network's part of its configuration, Kea restarted. The names file alone leaves the lease Kea's, under the subdomain, which the service names nothing -- the claim held while broken at 4ddb22d9; an oracle breaks and mends it with real Kea, Unbound and the service |
| `networks:lease_name_never_given/<network>` | L3 | A client of the prober's own, from `02:00:00:00:4e:04` in a network namespace of its own, asks for `wpad`: the network's resolver does not answer it with its address. Broken by taking `refused wpad` off the network's names file |
| `networks:lease_name_reserved/<network>/<machine>` | L3 | A client from `02:00:00:00:4e:05` asks for the name of the first project machine on DHCP there: not given. Broken by binding the name to that client's card in the names file |
| `networks:lease_name_held/<network>` | L3 | A client from `02:00:00:00:4e:01` asks for `atomos-prober` and is given it; then one from `02:00:00:00:4e:02` asks for it, and the first keeps it. Broken by binding the name to the second card. Each claim asks from addresses of its own, so that the prober asks them all beside each other; every lease it takes is given back |
| `services:dhcp/<network>` | L4 | Port 67 answers from the network, as the prober asks it |
| `services:dhcp_closed/<network>` | L4 | Port 67 does not answer on a served network without a pool. Broken by the test daemon's own server offering the address after the machine's, for a moment, Kea stopped while it runs |

**Where they stand today.** The QEMU acceptance test boots the office gateway
with no network card: Kea is skipped by its condition, and
`hardening:running/kea-dhcp4-server.service` is listed as not built there.
`a_router_serves_its_network_to_a_machine_on_it` boots a router and a client on
a wire to it, and the client is handed its addresses by Kea.

## Pitfalls

**A `provider` network without `dhcp` hands out no addresses.** It is served
names and the clock, and its clients are configured by hand.

**A reservation needs a `mac`.** A firewall group client written with only an
`address` inside the network's `dhcp` run would be an address DHCP could hand
to another machine, and the rule written for the first would then apply to the
second -- so the check step refuses it. Give the client its `mac`, or an
address outside the range:

```yaml refused firewall.client_groups.clients.address
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  client_groups:
    - name: printers
      network: private
      clients:
        - address: 192.168.10.150
```

**A client's name is its own word, and the first to ask has it.** dnsmasq gave
a name to the client that asked for it last, so any client could take a
printer's name, or `wpad`; here the first lease keeps it while it lasts. A
machine that matters is given its name in the project: with an address of its
own, or on DHCP with its socket named by its hardware address, which its
name is bound to. A project machine on DHCP whose socket is named by a slot or
a bond -- whose card the configuration does not know -- has a name no client
is given, itself included; name its socket by its card where it is to be
found by name.

## Example

A gateway with two networks it runs and a printer that keeps its address:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: guests
    role: provider
  - network: external
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  client_groups:
    - name: printers
      network: private
      clients:
        - address: 192.168.10.50
          mac: "aa:bb:cc:dd:ee:ff"
  routes:
    - from: private
      to: external
    - from: guests
      to: external
vault:
  unlock: passphrase
```

`kea-dhcp4.conf` then serves `private` and `guests`, including
`subnets/private.json` with its pool, the router, resolver and clock
`192.168.10.1`, and the printer's reservation, and `subnets/guests.json` with
its own. `external` is in neither.

## See also

- [`networks`](networks.md) -- the module that calls this one
- [`unbound`](unbound.md) -- the names, and the resolver a client is told of
- [`time`](time.md) -- the clock a client is told of
- [`firewall`](firewall.md) -- the openings, and what they do not reach
