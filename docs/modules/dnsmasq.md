# dnsmasq

**Superseded ([round 16](../planning/round-16.md), [decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md)):** Kea serves addresses and Unbound
names; dnsmasq is removed. This page says what is built until then.

## Summary

The one place a network this machine runs is served: addresses by DHCP, names
by DNS, and the address of the clock, written as one file per network under
`/etc/dnsmasq.d/`. It is a base module
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)): it
contributes no steps of its own and the configuration cannot name it. The
[`networks`](networks.md) module calls it for every network with
`role: provider` and for the `dns` block, so that what a served network gets is
decided once, here, and not again by whatever serves a network next.

| File | Written when | What it says |
| --- | --- | --- |
| `/etc/dnsmasq.d/00-upstream.conf` | A `dns` block exists, or the machine provides a network and has no way out | `no-resolv`, one `server=` line per upstream resolver in the order written, `strict-order`. With no way out, no `server=` line and a comment saying why: a name the machine does not serve is refused at once (Q-268) |
| `/etc/dnsmasq.d/02-validating.conf` | As `00-upstream.conf` | `dnssec` against the root's keys as Debian's dnsmasq ships them (`conf-file=/usr/share/dnsmasq-base/trust-anchors.conf`), `dnssec-check-unsigned` written out, `dnssec-timestamp=/run/dnsmasq/dnssec.timestamp`: every answer checked before it is passed on ([below](#cut-to-atomos)) |
| `/etc/dnsmasq.d/01-the-machine-itself.conf` | The machine provides at least one network | `interface=lo` and `no-dhcp-interface=lo`: the machine asks its own resolver, and nothing is offered an address on the loopback. `localise-queries`: a name with an address on several networks is answered with the one on the network that asked |
| `/etc/dnsmasq.d/10-<network>.conf` | Once per `provider` network | `interface=<network>`; where a WireGuard access joins the network beside its wire, `interface=<network>-wg` and `no-dhcp-interface=<network>-wg` too, since its peers ask the same resolver and are handed no address ([`wireguard`](wireguard.md)); `bind-dynamic`, `domain-needed`, `bogus-priv`; `interface-name=<host>,<network>`, so this machine's name is its address on that network; the pool when the network has `dhcp`; a reservation per client whose hardware address was written down; the subdomain when it has one; and on a machine of a [project](../planning/projects.md), the project's other machines on the network ([below](#the-projects-other-machines)) |

The call that writes `00-upstream.conf` also installs `dnsmasq` and
`bind9-dnsutils` through [`apt`](apt.md) and enables `dnsmasq.service` in
`multi-user.target`. `bind9-dnsutils` is there because the derived claims ask
with `dig` — whether a resolver answers is a question only a query settles — and
because `dig` is the first thing anybody reaches for when a name does not
resolve.

### The project's other machines

On a machine of a project, the machine that runs a network is told of the
project's other machines on it (round 15): nobody writes it, because a machine
says what it is on a network and what it serves to which, and the provider's
resolver is the one place a client asks. Each is answered by its name, its
whole name under the instance's domain, and the name of each site it serves to
the network:

- one with an address of its own on the network, as that address:
  `host-record=files,files.office.example.com,wiki.office.example.com,192.168.10.5`;
- one that takes its address by DHCP, by the name its lease answers:
  `cname=desk.office.example.com,desk.lan.office.example.com`, and its sites
  the same way. Its short name is its lease's already.

A class (`instances: many`) is not among them: its devices are told apart by
the installer, and a name that is any number of machines is no name to answer.
A name one network would answer for two things — two machines' sites of one
name, or a site called as a machine is — is refused when the project is read,
naming both lines. `validate` and `build` say what was derived, under
`names`, and from what.

## Parameters

dnsmasq has no block of its own. What it writes follows from these fields,
which are documented in full on the [`networks`](networks.md#parameters) page
and in [the schema](../schema/README.md#networks-say-what-this-machine-is-not-which-socket):

| Field | What it becomes here |
| --- | --- |
| `networks.network` of a `provider` network | `interface=<name>` and the file name `10-<name>.conf`. The name is also the interface name once the installer binds the network to a socket ([Q-034](../QUESTIONS.md#settled)) |
| `networks.role` | Whether a network is served at all. A `consumer` network gets no file |
| `networks.address` | This machine's address **without** its prefix length: what clients are told to use as their router, their resolver and their clock |
| `networks.dhcp` (the project's run) | `dhcp-range=set:<network>,<first>,<last>,12h`, and `dhcp-option=tag:<network>,option:router`, `option:dns-server` and `option:ntp-server` pointing at this machine, and `dhcp-authoritative`. Tagged with the network, because every file here is one dnsmasq configuration: untagged, the second network's options are ignored as duplicates and its clients are told to route through the first. Without it the network is served names and no addresses |
| `networks.subdomain`, with `domain` | `domain=<subdomain>.<domain>,<the network>`, given to this network's clients only; `local=/<subdomain>.<domain>/`, `expand-hosts`, and `interface-name=<host>.<subdomain>.<domain>,<network>` |
| `system.hostname`, or the build's name | `interface-name=` lines: `/etc/hosts` gives this machine's name as `127.0.1.1`, which is right for the machine and, answered to a client, is the client |
| `dns.upstream` | One `server=` line each, in the order written |
| `dns.dnssec` | `false`: `02-validating.conf` says DNSSEC is off and checks nothing; every answer is passed on unchecked, the claims `dns:validates` and `dns:refuses_forgeries` are not made, and every build warns, [`dns-without-dnssec`](../warnings/dns-without-dnssec.md). The one way to turn the checking off, a field and never a mode (Q-151, Q-220); `true` or absent, every answer is checked |
| `firewall.groups.clients.address` with `mac`, in a group on that network | `dhcp-host=<mac>,<address>`: an address written down in a firewall rule is kept for the machine it was written for. A client with only an `address` gets no reservation |

Four things are decided here and are not fields, because none of them has an
answer a person would look up:

- **A lease is twelve hours.** Long enough that a laptop keeps its address
  across a lunch break, short enough that a renumbering is over within a
  working day.
- **A server binds to the interface it serves and to no other**
  (`bind-dynamic` with one `interface=`). A DHCP server answering on
  somebody else's uplink breaks *their* network, and nothing on ours would show
  it. Dynamic, so that it binds the interface when it appears: a socket gets its
  network's name when its driver loads, which can be after dnsmasq starts.
- **Where there is DHCP there is time.** Every pool tells its clients that the
  clock is this machine, and [`time`](time.md) makes sure one is there.
- **Our names are answered here.** A query under a served subdomain is answered
  locally (`local=`) rather than forwarded, which is faster and is one fewer
  place our names are visible.

## Prerequisites

- **Runs after** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md) and [`apt`](apt.md): every file goes through
  the first, the unit is enabled through the second, and the package comes from
  the third.
- **Reached only through [`networks`](networks.md).** A machine with no
  `provider` network and no `dns` block has no dnsmasq at all. The check step
  refuses a `provider` network without a `dns` block, so a machine that serves a
  network always gets the call that installs the package.
- **A device with the network's name.** dnsmasq binds to `interface=<network>`,
  and the device has that name only where the network is bound: which socket a
  network is on comes from outside the configuration — a settings file, a
  `port:`, or the installer — and the keyfiles that bring it up are
  [the network phase](../planning/the-network-phase.md) (Q-052, Q-119). Until
  then dnsmasq waits for it (`bind-dynamic`). See [Pitfalls](#pitfalls).

## Declared ports

dnsmasq declares nothing itself. A ruleset is one file and has one writer
([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)), so
[`firewall`](firewall.md) derives these from `role: provider` and writes them
into `/etc/nftables.conf`, each with the reason beside it:

| Port | For | Opened on | Limit, per client |
| --- | --- | --- | --- |
| 53/udp | The resolver | The interface of each `provider` network | 200 a second, by source address, every packet counted |
| 53/tcp | The resolver, for an answer too long for one packet | The same | 200 a second, by source address |
| 67/udp | DHCP | The same, where the network has `dhcp` | 60 a minute, **by hardware address**: a DHCP discover comes from `0.0.0.0`, and counting by address would put every client in one bucket |

The machine reaching its own resolver on `127.0.0.1` needs no opening: the
ruleset's baseline accepts what arrives on the loopback.

None of these faces outward. They are opened only on networks the machine
provides, and the check step refuses a `provider` network the internet is
behind (`internet: outbound` or `exposed`). The
limits are on by default and nobody has to switch them on
([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on));
why each number is what it is, is written beside it in the firewall module.

The port for the clock, 123/udp, is [`time`](time.md)'s.

## Hardening

**The daemon runs confined** (Q-091). Debian's unit hardens nothing —
`systemd-analyze security` scores it 9.4 — so a drop-in of atomos's,
`/etc/systemd/system/dnsmasq.service.d/90-atomos-hardening.conf`, lays the
baseline every unit of atomos's carries over it: the unit stays the package's
(§12a), and what changes is what dnsmasq may do once something has talked it
into doing something else. It keeps what answering needs and nothing more:
binding ports 53 and 67, `CAP_NET_ADMIN` to tell the kernel where a DHCP client
is, `CAP_NET_RAW` to ask whether an address is free, becoming its own user, and
writing its leases in `/var/lib/misc`; `/run/dnsmasq` is made for it, and
kept when it stops, as the directory it made itself would be. That scores 2.6,
and the ceiling is 3.0: an oracle holds Debian's unit with the drop-in under it
offline, and the claims `hardening:confined/dnsmasq.service` and
`hardening:running/dnsmasq.service` ask the running machine.

What the files apply:

- **One interface per server, bound.** What a server is not on, it cannot
  answer on.
- **No DHCP where nobody should get an address**: never on a `consumer`
  network, and switched off by name on the loopback.
- **These resolvers and nothing else.** `no-resolv` stops dnsmasq adding
  whatever `/etc/resolv.conf` says, which on a machine with a DHCP uplink is a
  resolver somebody else chose. `strict-order` asks them in the order written,
  so "the first one" means something and a slow second resolver is a fallback
  rather than half the queries.
- **`domain-needed` and `bogus-priv`.** A name without a dot, and a reverse
  lookup of a private address, are answered here rather than sent out to be
  logged by somebody else.
- **A reserved address stays reserved.** A client a firewall group names with
  its hardware address gets that address and nobody else does.

- **No rebinding**, where every resolver is on the internet:
  `stop-dns-rebind` refuses an answer from upstream that names an address of a
  private network — which is how a page in a browser on a served network is
  pointed at something behind the firewall — and `rebind-localhost-ok` lets
  the loopback through. An office's own resolver answers with its private
  addresses as a matter of course; with one in the list, the file says why it
  is not refused instead.
- **A cache for a day's names**, `cache-size=10000`, and EDNS answers no
  larger than any network carries unfragmented, `edns-packet-max=1232`.

What it does not do: change `dnsmasq.service` itself, which is Debian's unit
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)) — the
hardening above is a drop-in beside it. The rate limit is the firewall's, not
dnsmasq's own: dnsmasq has none per client.

**Boot proof.** The QEMU test `a_router_serves_its_network_to_a_machine_on_it`
boots a router built with `--settings` and a client on a wire to it: dnsmasq
starts under the drop-in, the router resolves through itself and forwards to its
upstream, and the client is handed its address and its default route by it.

## Cut to atomos

**Checked:** 2026-10-20

What was read:

- dnsmasq's own [manual page](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html)
  for 2.91, the version Debian 13 ships;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, whose only word on dnsmasq is to run it where it is needed (2.2.x) —
  which is a machine that serves a network, and no other;
- [DNS Flag Day 2020](https://www.dnsflagday.net/2020/), for the size of an
  answer;
- [OpenWrt's defaults](https://openwrt.org/docs/guide-user/base-system/dhcp)
  for the dnsmasq of a router: rebinding refused with the loopback let
  through, EDNS answers of 1232 bytes, a cache of 1,000 names — ten times
  that here, for the reason the measurement gives.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | `stop-dns-rebind`, `rebind-localhost-ok`, where every resolver is on the internet | An answer from the internet naming a private address is an attack on the networks served; an office's own resolver is not doubted |
| Security | `domain-needed`, `bogus-priv`, `no-resolv`, one interface bound per network | As before the cut: names of this network stay here, and only the resolvers the operator named are asked |
| Stability | `edns-packet-max=1232` | An answer that would be fragmented is one a firewall on the way may drop |
| Security | `dnssec`, against Debian's root anchors (Q-151, Q-191) | A forged answer is refused — for the machine and for every client it serves, whether or not they check themselves. The anchors are the package's, so a new root key reaches a machine as every other update of Debian's does: with the next image |
| Security | `dnssec-check-unsigned`, dnsmasq's own default, written out (Q-234) | An answer without a signature where the zone above says there is one is refused: a router that strips signatures is the attack this exists for |
| Stability | `dnssec-timestamp` in dnsmasq's runtime directory | Signatures' times are checked once the clock is past the file's time, which dnsmasq moves on: a machine without a clock of its own resolves the names it needs to set it, and checks them all once it has |
| Speed | `cache-size=10000` | Debian's 150 forgot all of 2,000 names between two rounds of asking; 10,000 answered every one of them the second time, for 1.1 MB |

**Validating DNSSEC** was asked first (Q-151) and is built: the time check
waits for the clock, as above, and `dns.dnssec: false` turns it off with a
warning at every build. It costs about six milliseconds for a name not yet
cached and nothing after
([measurement 0053](../measurements/0053-what-checking-names-costs.md)).
Q-234 asks again about `dnssec-check-unsigned`,
which the first answer turned off on a recommendation of mine that the manual
contradicts; it is on, as recommended there.

The claim `dns:refuses_rebinding` asks the machine's own resolver for a name
the world answers with a private address. What it costs:
[measurement 0039](../measurements/0039-dnsmasq.md).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/networks.rs` runs the planner
and the modules against an in-memory image, with a stand-in for the build
sandbox. What it asserts:

| Assertion | Why it is there |
| --- | --- |
| `10-private.conf` says `interface=private` and `bind-dynamic`, and does not mention `external` | Served on the network it serves and no other |
| The pool is `dhcp-range=set:private,192.168.10.100,192.168.10.200,12h`, with `dhcp-authoritative` | The range written is the range handed out |
| Router, resolver and clock options name `192.168.10.1`, never `192.168.10.1/24` | A client is told where to send packets, not how large the network is |
| `domain=lan.office.example.com,192.168.10.0/24` and `local=/lan.office.example.com/` | Our names are answered here, and the domain is this network's |
| A second served network's range, options and domain carry its own tag and subnet, and nothing of the first | dnsmasq keeps the first of two untagged options and ignores the rest |
| `interface-name=<host>,private` and `<host>.lan.office.example.com`, and `localise-queries` | This machine's name is its address on the network that asks, not the loopback |
| A `consumer` network gets no file; one `10-` file for one `provider` | A DHCP server on somebody else's uplink breaks their network |
| A machine that provides nothing has no `/etc/dnsmasq.d` and no `00-upstream.conf` | Nothing is served, and nothing is asked |
| `server=` for each resolver, `no-resolv`, no `resolv-file`, `strict-order`, in the written order | These resolvers, and nothing else |
| `dhcp-host=aa:bb:cc:dd:ee:ff,192.168.10.50`; a client with no `mac` is absent | A reservation needs something DHCP can recognise |
| `interface=lo` and `no-dhcp-interface=lo` on a machine that provides a network | The machine asks itself, and offers nobody an address there |
| When the sandbox refuses to install anything, the call fails and `00-upstream.conf` is not written | A configuration for a program that is not there is a file nothing reads |
| A step that reaches this module is refused, naming `dnsmasq::serve` | It contributes no steps; one arriving is a defect |
| The router of a project of three writes a `host-record` for the machine with an address of its own and its site, and a `cname` to the lease for the one on DHCP and its site (golden `networks/neighbours`) | What the provider is told of the others, and nothing of a class |
| In a project with no domain and no subdomain, the one with an address of its own is answered by its name alone, and the one on DHCP by its lease with nothing added | No whole names and no sites without a domain to name them under |

`crates/atomos-modules/tests/networkmanager.rs` asserts that a machine with a
resolver asks for `dnsmasq` and `bind9-dnsutils`.

**Oracle.** `dnsmasq_answers_the_project_s_other_machines_as_it_is_told` runs
Debian's dnsmasq, unprivileged on a port of the loopback, with the records a
project's router is written, and asks it with `dig`: the machine with an
address of its own by its name, its whole name and its site's, as that
address; the site and the whole name of the one on DHCP as the name of its
lease and the lease's address — a hosts file stands for the lease, which
dnsmasq keeps in the same table.

**Derived claims.** Embedded in the image and asked on the running machine
([§7](../../CONTRIBUTING.md#expectations-derived-from-the-configuration)). The
level is the one the code assigns:

| Claim | Level | What is asked |
| --- | --- | --- |
| `networks:served/<network>` | L1 | `10-<network>.conf` says `interface=<network>`, for each `provider` network |
| `networks:serves_nothing/<network>` | L1 | No file under `/etc/dnsmasq.d/` has that exact line, for each `consumer` network — the negative that matters |
| `networks:dhcp_range/<network>` | L1 | `10-<network>.conf` holds the range, tagged with the network, as dnsmasq writes it |
| `networks:subdomain/<network>` | L1 | `10-<network>.conf` says `domain=<the full subdomain>,`, bound to the network |
| `dns:upstream/<address>` | L1 | `00-upstream.conf` says `server=<address>` |
| `dns:asks_nowhere_else` | L1 | `00-upstream.conf` says `no-resolv` |
| `dns:the_machine_asks_itself` | L1 | `/etc/resolv.conf` says `nameserver 127.0.0.1` |
| `dns:answers_on_the_loopback` | L1 | `01-the-machine-itself.conf` says `interface=lo` |
| `dns:answers_its_own_name` | L3 | On a machine that serves a network and has no way out: `dig` through its resolver, given a second, says `status: NOERROR` with an answer for its own name (Q-268). Broken by stopping dnsmasq |
| `dns:refuses_the_world_at_once` | L3 | The same machine: `a.root-servers.net`, a name it does not serve, is answered `status: REFUSED` within that second — not waited for. Broken by giving dnsmasq, for a moment, a resolver that never answers -- a port on the machine nothing listens on, as an address a router alone has no route to is refused at once and dnsmasq refuses with it -- which the question then waits for |
| `dns:resolves_through_itself` | L3 | `dig localhost` through `/etc/resolv.conf` reports `status: NOERROR` — the status line, not the address, because `dig` prints the address in its own failure message |
| `hardening:confined/dnsmasq.service` | L3 | `systemd-analyze security --threshold=30 dnsmasq.service` passes on the running machine |
| `hardening:running/dnsmasq.service` | L3 | `systemctl show --property=ActiveState` says `ActiveState=active` — measured *and* running, which a measure of a unit nothing started would not say |
| `dns:reaches/<address>` | L4 | `dig @<address> a.root-servers.net` answers `198.41.0.4` |
| `dns:answers_for_the_world` | L4 | The same question through this machine's resolver |
| `dns:validates` | L4 | `dig +dnssec a.root-servers.net` through this machine's resolver: `NOERROR`, and `ad` among the flags — the answer was checked. In a test, against the world the prober serves, signed with the test world's key, which the test image trusts ([the daemon](../boot/testd.md#as-the-prober)). Broken by taking `02-validating.conf` away and restarting dnsmasq |
| `dns:refuses_forgeries` | L4 | `dig bogus.example`: `SERVFAIL` — the world serves it with the signature over its address broken, and only a resolver that checks refuses it. Broken the same way |
| `dns:refuses_rebinding` | L4 | Where every resolver is on the internet: `dig rebinding.example` through this machine's resolver is answered — `NOERROR`, or `NXDOMAIN` from the real internet, either way the world was reached, never `SERVFAIL` — with nothing of `192.168.1.5`, the private address the world the prober stands for answers it with |
| `networks:answers/<network>/<name>`, `networks:answers/<network>/<machine>/<site>` | L4 | Asked by the prober from the network, as a client there asks: each name the router is told of a project's other machine with an address of its own — its name, its whole name, each of its sites' — is answered with that address. From the project's entry of the machine, `atomos.project.yaml: machines.name:<line>`. Broken by telling dnsmasq, for a moment, that the name is nowhere. The names of a machine on DHCP are its lease's, which only a test world with that machine in it has; they are asked there |
| `networks:named/<network>` | L4 | On each of the project's other single machines, of itself, once for each machine that runs a network it is on -- on the first of them: its name -- its whole name, where the project has a domain -- asked of that network's resolver alone -- the router's address there, bound over `/etc/resolv.conf` in a mount namespace of the check's own, past the resolvers of other routers, and past the hosts file (`getent -s dns ahostsv4`) -- is answered with an address the machine has on one of the networks that router runs: the one it was written, or the lease it was handed, which only the machine itself knows. Once and on any, because dnsmasq gives a name to one lease, the last asked for: a machine on two networks of one router is answered with its address on whichever that is. From the project's entry of the router, which answers it. Broken by dropping what the machine asks on port 53 on its way out of that network's device |
| `networks:apart/<network>` | L4 | On a class's device, on each network of a machine of the project -- where a machine of the project runs every network it is on, as the test then boots another device of the class beside it: the router answers the two devices' addresses with a name each, asked from the network by the prober ([`apart`](../boot/testd.md#as-the-prober)), and not with the same. dnsmasq gives a name to one lease, the last asked for, and the other is answered by none: two devices of one name fail it, whichever came first. From the project's entry of the class, `machines.instances`. Broken by taking the device off the network with its lease given back, which takes its name from the router's answers |
| `services:dhcp/<network>`, `services:resolver/<network>` | L4 | Ports 67 and 53 reachable from the network served — 67 only where it has `dhcp` |
| `services:dhcp_closed/<network>` | L4 | Port 67 not reachable on a served network without `dhcp` |
| `services:resolver_closed/…` | L4 | The resolver on one network's address does not answer from another network, whatever the routes |

The claims that ask the world — `dns:reaches/…`, `dns:answers_for_the_world`,
`dns:validates`, `dns:refuses_forgeries` and `dns:refuses_rebinding` — are made
only where the machine has a way to a resolver, as the clock's are: through the
network the internet is behind, which carries its default route, or, for
`dns:reaches/<address>`, on a network of its own whose addresses hold the
resolver's. A resolver it has no way to is refused (Q-268), and a machine that
serves a network and has no way out names none: it answers its own names and
refuses every other at once, which `dns:answers_its_own_name` and
`dns:refuses_the_world_at_once` ask of it.

**Where they stand today.** The QEMU acceptance test
(`crates/atomos-cli/tests/qemu.rs`) boots
[the office gateway](../../examples/office/gateway.atomos.yaml) and requires
the claims about files to pass. `dns:reaches/…`, `dns:answers_for_the_world`,
`dns:refuses_rebinding`, `dns:validates` and `dns:refuses_forgeries` are listed
as not built, because the harness boots the machine with no network card — and
every one of them holds where `atomos test` boots it beside the prober. dnsmasq
starts — `bind-dynamic` binds a served network's interface when it appears,
rather than refusing to start without it — and `dns:resolves_through_itself`
passes: the machine asks itself, on the loopback dnsmasq always answers on, and
is answered. The test requires that no unit failed to start, dnsmasq included.
The port claims are answered from a network rather than from inside the
machine, and the daemon in the image reports them as asked elsewhere:
[the prober](../planning/the-prober.md) asks them, from a card on each network —
on the gateway of its acceptance test, DHCP, DNS and the clock answer on the
networks the machine runs and from no other. The names a project's router is
told of its other machines, `networks:answers/…`, are not asked in a booted
machine yet: the office gateway's boot has no prober, and the gateway the
prober stands beside is one file, not a machine of a project — it joins a
WireGuard access to its network, which a project does not carry yet. They are
asked when the project's test world boots its machines together; until then
the running-dnsmasq oracle answers for the records.

dnsmasq itself is asked about every file this build writes for it, by
`dnsmasq_reads_every_file_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`dnsmasq --test` parses a network with a pool and a subdomain, one without a
pool, a reservation and the upstream list, and starts nothing. Whether the
interfaces exist is not its question. The `mechanism` stage runs it.

## Pitfalls

**On a machine built without its wiring, dnsmasq serves nobody yet.** It is
told to serve `interface=private`, and on an image built without `--settings`
nothing gives a device that name until the installer binds the network — which
is not built. dnsmasq starts anyway and waits for the interface
(`bind-dynamic`), and the machine still resolves through itself on the
loopback. Built with `--settings`, every served network has its device, and
dnsmasq answers on it as soon as it is up.

**An address that goes and comes back is not always bound again.** With
`bind-dynamic`, dnsmasq 2.91 closes a network's socket when its address goes,
and in four of nine runs it did not open it again when the address came back
three seconds later: the network had no resolver until the run ended
([measurement 0058](../measurements/0058-a-cable-pulled-out.md)). A cable
pulled out no longer takes the address away — every wired network with a
written address keeps it ([`networkmanager`](networkmanager.md)), and a
`provider` network always has one — but taking it away by other means, an
administrator's `nmcli connection down` and `up`, can still leave the resolver
unbound until dnsmasq is restarted.

**A `provider` network without `dhcp` hands out no addresses.** It is served
names and the clock, and its clients have to be configured by hand: 67/udp stays
closed on it, and what is claimed is that it is.

**A reservation needs a `mac`.** A firewall group client written with only an
`address` gets no `dhcp-host` line. Inside the network's `dhcp` run, DHCP could hand that
address to another machine, and the rule written for the first one would then
apply to the second — so the check step refuses it. Give the client its `mac`,
which reserves the address, or an address outside the range:

```yaml refused firewall.groups.clients.address
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  groups:
    - name: printers
      network: private
      clients:
        - address: 192.168.10.150
```

**A served network needs somewhere to forward to, where there is a way out.**
A `provider` network with no `dns` block, on a machine with a way out, is
refused: its clients are told to ask this machine, and this machine would know
only its own names.

```yaml refused networks.role
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
    role: consumer
    address: dhcp
```

**A machine with no way out needs none** (Q-268). It has nobody to ask: it
answers its own names — the machine, its services, the devices DHCP knows —
and refuses every other at once, so that a client is told so rather than
left waiting for a resolver nothing reaches.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
vault:
  unlock: passphrase
```

**A resolver nothing reaches is refused** (Q-268): one on no network of the
machine's, from a machine with no way out. Every query would wait for it.

```yaml refused dns.upstream
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
```

**And two different resolvers, never one.** One is a single point of failure
whose failure looks like the internet being down. The same address twice is
refused for the same reason, and so are `127.x`, `0.x` and multicast addresses.

```yaml refused dns.upstream
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9]
```

## Example

The smallest machine that is served: one network it runs, names and no
addresses, and the two resolvers it forwards to.

```yaml
# names.atomos.yaml
networks:
  - network: admin
    role: provider
  - network: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
```

That writes `00-upstream.conf`, `01-the-machine-itself.conf` and
`10-admin.conf`, the last with `interface=admin`, `bind-dynamic`,
`domain-needed` and `bogus-priv` and nothing else.

A gateway with two networks it runs, a subdomain on one, a printer that keeps
its address and an uplink it only joins:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider

  - network: guests
    role: provider

  - network: external
    role: consumer
    address: dhcp

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  groups:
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

`10-private.conf` then reads, in order: the interface lines, the machine's name
on `private`, the pool tagged `private` with a twelve-hour lease, the three
options tagged `private` naming `192.168.10.1`, `dhcp-authoritative`,
`dhcp-host=aa:bb:cc:dd:ee:ff,192.168.10.50`, and
`domain=lan.office.example.com,192.168.10.0/24` with
`local=/lan.office.example.com/`, `expand-hosts` and the machine's full name on
`private`. `10-guests.conf` has its own pool, tagged `guests`, and no domain.
`external` has no file.

## See also

- [`networks`](networks.md) — the module that calls this one, and every field
  in the block
- [`networkmanager`](networkmanager.md) — who writes `/etc/resolv.conf`, and
  why it is not NetworkManager on a machine like this
- [`time`](time.md) — the clock the DHCP option points at
- [`firewall`](firewall.md) — the openings and the limits
- [The schema: where this machine asks about everything else](../schema/README.md#where-this-machine-asks-about-everything-else)
