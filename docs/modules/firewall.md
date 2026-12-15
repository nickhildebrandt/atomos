# firewall

## Summary

Closed, on every machine, and then opened in single places. The firewall is
**always on**: there is no field that turns it off and no way to ask for no
firewall, because a switch is a thing somebody sets once at three in the
morning and nobody sees again ([§12](../../CONTRIBUTING.md#12-the-hardening-maxim)).

The module makes one build step on every image, whatever the configuration
says. It installs `nftables` through [apt](apt.md), writes the whole ruleset into
`/etc/nftables.conf` through [system-file](system-file.md), and enables the
package's own `nftables.service` for `multi-user.target`, which loads the file
at boot. One table, `inet atomos`, with three chains — a fourth,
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
its address is counted by its IPv4 address, and over IPv6 by its address on
every network but the one the internet reaches into: there every client of
the network shares one /64, and counting by it would let one client use up
every other's allowance. From the internet a sender is counted by the /64 it
is in, the least network an IPv6 sender has (RFC 6177): counted by the
address alone, one sender would be as many clients as the addresses it
takes. A ceiling's set holds 65535 senders. On a network of one's own an opening
is accepted by recording its sender in a plain set of the same size beside
the ceiling's -- a lookup in the ceiling's own set, whose elements carry a
limit, matches nothing -- and a full set fails the record, so it refuses the
senders it has no room for until the ones it holds have been quiet for ten
minutes, and never lets one through uncounted. From the internet it does
not: a sender is counted from its first packet, before any handshake, and
one who forges source addresses fills a set in under a second -- a set that
refused would then take every public service away for as long as the
forging went on. There a full set stops counting, and the service goes on. On a network of one's own the
same is bounded rather than prevented: a client that takes address after
address in its network's /64 -- or hardware address after hardware address,
which nothing on the wire verifies -- fills an opening's IPv6 set, and new
IPv6 senders to that opening are refused for ten minutes. It is one client
of one's own network, its hardware address is in the machine's neighbour
table, and the IPv4 sets are its own: keyed by hardware address instead,
the count would be of devices that do not lie about themselves, and the
same bound would hold.

The ruleset is one file with one writer
([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)), so the
openings are derived from the whole configuration rather than declared by
each module -- in `atomos_config::openings`, the one list of what the machine
answers on, on each network: the ruleset is written from it, each opening with
the ceiling of what it is for, and the claim `firewall:answers` holds the
running machine to it.

## Parameters

The `firewall` block ([the schema](../schema/README.md#the-firewall-permits-nothing-denies)):
`client_groups` naming clients, and `routes` saying what may cross. Every entry is a
**permission** and nothing anywhere denies, so there is no precedence to get
wrong: an entry naming `client_groups`, `ports` or `rate` permits less than one that does
not, and cannot permit more.

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `firewall.client_groups` | list | empty | no | Named sets of clients, each on one network |
| `client_groups[].name` | a [name](../schema/rules.md#names) | — | yes | How a route refers to it; its set in the ruleset is `group.<name>` |
| `client_groups[].network` | network name | — | yes | The declared network these clients are on. A group does not span networks |
| `client_groups[].clients` | list | — | yes, not empty | The clients |
| `clients[].ip` | IPv4 address | — | yes | Another host's on the network, when the network has a static address: inside its range, and not this machine's address, the network's own or its broadcast address. Outside its DHCP pool, unless the client has a `mac` |
| `clients[].mac` | six lowercase hex octets, `aa:bb:cc:dd:ee:ff` | none | no | The client must also come from this hardware — and on a network with a pool, the address is reserved for it |
| `clients[].rate` | rate | none | no | A limit on this client alone, both ways alike, on the routes narrowed to its group |
| `clients[].upload`, `clients[].download` | rate | none | no | The same, each way its own: what the client sends, and what comes back to it |
| `client_groups[].rate` | rate | none | no | A limit on the group's traffic taken together, both ways alike: one bucket each way however many routes are narrowed to it |
| `client_groups[].upload`, `client_groups[].download` | rate | none | no | The same, each way its own |
| `client_groups[].connections` | map: `concurrent`, `new`, either or both | 8192 at once, 256 new a second | no | What each of the group's clients may have forwarded instead of what every client may: `concurrent` connections at once, 1 to 131072, and `new` ones a second, `1/s` to `65535/s`, four seconds' worth at once. What it leaves out stays everyone's |
| `firewall.routes` | list | empty | no | What may cross between networks. Everything else is denied |
| `routes[].from` | network name | — | yes | Where the traffic starts; never a network the internet reaches into (`internet: exposed`): the internet reaches services, named one by one, never a whole network |
| `routes[].to` | network name | — | yes | Where it may go — a different network |
| `routes[].client_groups` | list of group names | the whole source network | no | Narrows the route to these groups' clients |
| `routes[].ports` | list of `tcp/<n>` or `udp/<n>` | any TCP or UDP port | no | Narrows the route to these ports |
| `routes[].rate` | rate | none | no | A limit on what this entry permits — its groups and its ports — counted together across all of its rules, both ways alike |
| `routes[].upload`, `routes[].download` | rate | none | no | The same, each way its own: what the source network sends, and what comes back to it |

A **rate** is a count, `/` and a unit of time in packets — `100/min` — or a
size in bytes: `10MiB/s` ([the rules](../schema/rules.md#values)). Sizes are
binary, as nftables counts them — `1024KiB/s` is listed as `1 mbytes`; the
units of time are `s`, `min` and `h`, and a byte rate is per second or per
minute only, because nftables counts no further. The three levels — route,
group, client — each count on their own, and the strictest bites first. Nothing
is summed, and a limit never widens anything.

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
once — a sixteenth of the connection table — and start 256 new ones a second,
1024 at once. Past that its new connections are dropped, and nobody else's.
Without it, one client — a download manager, a device gone wrong — fills the
kernel's connection table, and once the table is full the kernel drops every
new connection of everyone. The image sizes the table itself, 131072 entries
and as many buckets, rather than leaving it to the kernel, which makes it 8192
on a machine of 1 GiB — one client's worth — and moves it with the memory,
where the ceilings are written into the ruleset
([measurement 0051](../measurements/0051-the-connection-table.md)). A group
says more, or less, for its clients — `connections: { concurrent: 20000 }` for
a server that holds many, `{ new: 10/s }` for printers that have no
business starting more — and each of its clients is held to it on its own, not
the group together.

Fields elsewhere in the configuration reach the ruleset too:

| Field | What it opens or decides |
| --- | --- |
| `networks[].name` | The interface name every rule matches on. A settings file, a `socket:` or the installer binds it to a device ([Q-034](../QUESTIONS.md), Q-119) |
| `networks[].role: provider` | The resolver and the clock are reachable from that network |
| `networks[].dhcp` | DHCP is reachable from that network as well — only where there is a pool to hand out |
| `networks[].internet` | `outbound` or `exposed`: a route *to* this network masquerades on the way out. `outbound`: every opening on it is accepted from the network's own subnet -- its `range`, or a fixed address's -- and IPv6 link-local alone (Q-330) |
| `networks[].range` | The subnet an opening on a network whose `internet` is `outbound` is accepted from, where the machine takes its address by DHCP |
| `domain`, with a vault that opens at boot | The keys of the clock over NTS, 4460/tcp, from each `provider` network ([`time`](time.md)) |
| `postgres.clients[].reachable_from` | PostgreSQL's 5432/tcp, from each network a client connects from ([`postgres`](postgres.md)) |
| `ssh.reachable_from` | Port 22, from each network named |
| `wireguard[].network`, `wireguard[].port` | That UDP port, from the exposed network. Beside a wire, the joined network is on two interfaces — its own and `<network>-wg` — and every rule about it is written for both: its openings but DHCP, its routes from it and to it, in the same sets and named limits; and the two are let through to each other. A group's client bound to its hardware is on the wire alone, so no rule about one is written for the tunnel. The input chain's check that a packet is for an address this machine has where it arrived asks the two together, since the kernel keeps the network's one address local to one of them alone: on either, a packet for any address of this machine's but the network's is dropped ([`wireguard`](wireguard.md)) |

## Prerequisites

It declares [apt](apt.md) and [systemd-unit](systemd-unit.md), the conventions
it writes through; where its steps run among the others is worked out from what
each reads and writes (Q-106). It needs
nothing from the configuration — a file with only a `name` gets a
firewall.

Every reference in the block is checked before anything is built: a group or a
route naming a network nobody declared, a route naming a group that does not
exist, and a client outside its network's range are refused, naming the lines
involved.

## Declared ports

What is opened, and from where. Nothing else is:

| Opening | Protocol and port | From | Ceiling per client | Counted |
| --- | --- | --- | --- | --- |
| The resolver | `udp/53`, `tcp/53` | each `provider` network | 200 a second, a burst of 100, by address | every packet |
| DHCP | `udp/67` | each `provider` network with a `dhcp` block | 60 a minute, **by hardware address** | every packet |
| The clock | `udp/123` | each `provider` network | 60 a minute, a burst of 8, by address | every packet |
| SSH | `tcp/22` | each network in `ssh.reachable_from` | 30 a minute, by address | new connections |
| The keys of the clock | `tcp/4460` | each `provider` network, where the machine serves NTS | 30 a minute, by address | new connections |
| PostgreSQL | `tcp/5432` | each network a client in `postgres.clients` connects from | 300 a second, a burst of 50, by address | new connections |
| A WireGuard access | `udp/<port>`, 51820 unless written | the exposed network | 30 a minute, by address | new flows |

Why each number is what it is, as the module records it:

- **The resolver**: a machine at work makes a handful of queries a second, and a
  browser opening a page with fifty hosts on it a burst of perhaps a hundred —
  an address of each family for every host. Two hundred is several times that
  and still two orders of magnitude below what a reflection attack needs. The
  burst is said because nftables' own is five packets, which drops most of a
  page's questions and leaves the browser asking again five seconds later; a
  declared service's fifty and the clock's eight are the same reasoning — a
  browser's parallel connections, chrony's `iburst` at start.
- **DHCP** is counted by hardware address because a client asks before it has an
  address: a discover comes from `0.0.0.0`, and counting by address would put
  every client into one bucket. Sixty a minute is a machine rebooting in a loop
  and still being served.
- **The clock**: a client polls every sixty-four seconds at its most eager.
- **The keys of the clock**: a client agrees them when it starts, and again
  when it has used up the eight cookies they gave it. Thirty a minute is a
  machine restarting chrony in a loop and still being served.
- **SSH**: a person opens one connection, or a few. Thirty a minute leaves that
  untouched and makes a password-guessing run pointless as well as slow — it
  cannot succeed anyway, since there are no passwords.
- **PostgreSQL**: this project does not know what a client does with it, so
  the number is one that cannot plausibly be reached by using it. It counts
  connections rather than packets, because the traffic inside a connection is
  the operator's business.
- **A WireGuard access** ([`wireguard`](wireguard.md)): a peer starts a flow
  when it comes up, again when its address or its port changes — a phone
  moving between networks, a NAT that forgot it — and again after lying idle
  longer than the kernel remembers the flow. Its handshakes, and everything its
  tunnel carries, ride the flow it started. Thirty a minute leaves room for
  several peers behind one address coming up together.

Each ceiling counts into a set keyed by the client — up to 65535 clients, an
entry forgotten after ten idle minutes — so a client that shouts takes the
service away from nobody else
([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)).
The ceilings sit **above** the state check: below it, the second query of a
client that reused its source port is already "established", and the limit would
count first packets while calling itself a limit on requests.

What a provider network opens is not optional: a served network whose clients
cannot reach the server is a network that was configured and does not work.

## Hardening

The baseline, and why each line is in it:

| Rule | Why |
| --- | --- |
| `policy drop` on input and forward | The default is closed, and opening something is an explicit act |
| `ct state established,related accept` | A reply to something this machine asked for. nftables has to be told this; a system that does it invisibly is one where nobody knows it is happening |
| `ct state invalid drop` | A packet that belongs to no conversation and claims to belong to one |
| `iif lo accept` | The machine talking to itself, which is most of what a service does |
| `ip saddr 127.0.0.0/8 drop`, after it | The loopback's addresses come from the loopback and from nowhere else — CIS's anti-spoofing rule. Linux drops such a packet by itself only while nothing has set `route_localnet`, as kube-proxy once did (CVE-2020-8558) |
| No ICMP rule | ICMP from outside is not accepted. What an existing conversation needs — a fragmentation notice — is already `related`, which is why this is an absence rather than a rule. One exception, on an end of a project's link between sites (Q-274): the other end's echo through the link, from its address there to this end's, which is how either asks whether the link carries |
| A link between sites | Its port on the exposed network, as an access's; between each network the end provides and the link, what is addressed to the other site's networks out, and what comes from them in -- nothing is translated on the way, so each site sees the other's addresses; the link's tunnel asked together with the network whose address it has, as a tunnel beside a wire is |

And what the rest of the ruleset holds to:

- **No rule names a public address of this machine.** A rule that named one
  would be stale the moment the address moved. Rules name interfaces; a
  client's address — the operator's own — is written down, and so is the
  fixed address a network has on this machine where a tunnel shares it -- one
  beside the network's wire, or a link between sites, whose other end's echo
  is let in from its address there to this end's.
- **A route carries TCP and UDP, and nothing else.** With no ports named it is
  `meta l4proto { tcp, udp }`; there is no field for another protocol.
- **A group is a named set**, so a rule reads `ip saddr @group.printers` rather than a
  list of addresses somebody has to recognise. A client that gave a `mac` is in a
  second set, `group.<group>.bound`, of hardware-and-address pairs, and has to match
  both halves; one set for both kinds would let a bound client in from any
  hardware.
- **The operator's limits sit above the state check too**, so they count every
  forwarded packet rather than the first of each conversation — the way out by
  the route's own match, the way back as `ct direction reply`, by
  `ct original ip saddr` and `ct original proto-dst`.
- **The connection ceilings sit above the state check too**, on a
  connection's first packet: `ct count` in a set keyed by the client's address,
  `atomos_concurrent`, and a limit in another, `atomos_new`, forgotten a minute
  after the client last started one. A group that says its own has sets of its
  own, `atomos_concurrent_<group>` and `atomos_new_<group>`, and its clients are
  left out of everyone's.
- **The connection table is the image's to size.**
  `/etc/sysctl.d/80-atomos-connections.conf` sets `nf_conntrack_max` and
  `nf_conntrack_buckets` to 131072, and `/etc/modules-load.d/atomos-conntrack.conf`
  loads `nf_conntrack` at boot, before `systemd-sysctl` applies them: a
  setting of a module that is not loaded yet is not there to be set.
- **Every rate is a named limit each way**: `route.<from>.<to>[.for.<groups>].<way>`,
  `group.<name>.<way>` and `client.<group>.<ip>.<way>`, declared once in the
  table and counted through by every rule that applies it.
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
- **The ruleset is a template rendered with a strict context**
  ([decision 0014](../decisions/0014-minijinja-for-templates.md)): a slot nothing
  filled stops the build with its name rather than leaving a word where a rule
  belongs.

**The networks wait for the firewall, and do not come up without it.** On a
machine with a network, a drop-in of this module's,
`NetworkManager.service.d/20-atomos-firewall.conf`, makes NetworkManager
require `nftables.service` and start after it: a ruleset that fails to load
leaves the machine on no network at all — the console says `Dependency failed
for NetworkManager.service` — rather than on every network with nothing in
front of it, which is what it did before
([measurement 0043](../measurements/0043-firewall.md)).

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
| Security | NetworkManager requires `nftables.service` and starts after it | Before, a ruleset that failed to load left the router on every network, serving and routing with no firewall; now it is on none until somebody looks. §12: the firewall is always on |
| Security | `ip saddr 127.0.0.0/8 drop` after `iif lo accept` | CIS's anti-spoofing rule, which holds whatever a package sets `route_localnet` to |
| Speed | Nothing to change, yet | 3.2 Gbit/s across a router took a tenth of its processors; the fast path is asked, Q-155 |
| Security | Every client 8192 forwarded connections at once and 256 new a second; the connection table 131072, whatever the memory | One client filling the table took every new connection from everyone; the kernel's own size is one client's worth on a small machine (Q-156, Q-196) |

What was left, and why:

- **`::1` from outside** (CIS's IPv6 half of the loopback rule): IPv6 is off
  on every machine ([hardening](hardening.md)), so there is nothing for it to
  arrive on.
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
| Always | A configuration that never mentions a firewall gets one; `nftables` is installed and `nftables.service` enabled; the step exists for every configuration; a build that cannot install `nftables` fails rather than writing rules nothing reads; NetworkManager requires the firewall and starts after it on a machine with a network, and nothing is written for it on one without |
| Closed | Both filtering chains drop by default; replies come back in both; `ct state invalid drop` and `iif lo accept`, and the loopback's addresses dropped from anywhere else after it; no `icmp` but an echo on a network the machine serves, counted per client, and through a route that names no port; no rule names this machine's address; a machine that serves and offers nothing has no `iifname` rule at all |
| Opened | A provider network opens 53 and 123, and 67 where it has a pool, each with its reason; PostgreSQL opens 5432 on its clients' networks alone, counted by address; two orderings of one configuration give the same ruleset |
| Crossing | Nothing crosses that no route named; a route is one direction; named ports and nothing else, or TCP and UDP and nothing else; groups as named sets, bound clients as `ether saddr . ip saddr @group.<group>.bound` |
| Limits | Every opening has a per-client ceiling, DHCP's by hardware, one by address by the IPv4 address, and by the IPv6 address -- from the internet by its /64; ceilings and the operator's limits sit above the state check; TCP counts new connections and UDP every packet; the three operator levels are three rules; a group with no rate gets none invented; byte rates are written as nftables writes them; `hour` is a window; every client's forwarded connections have their ceilings, and a group that says its own has those instead, its clients left out of everyone's; the connection table is sized at boot |
| Translation | A route to a network the internet is behind masquerades on that interface only, reaching in or not; a route between two provided networks translates nothing; a route out over a PPPoE session clamps the segment size on the session's device, and nothing names what it runs over |
| Refusals | A step missing one of its ten template slots is refused by name, and so is one that does not say what brings the networks up; a directory where the ruleset goes is refused naming the file |

`nftables_accepts_every_ruleset_this_module_writes` is the
[§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)
oracle: fourteen rulesets — a machine that serves nothing, one that serves a
network, one reached over SSH from the network it serves, a gateway with a
WireGuard network of its own, a router whose private
network WireGuard peers join, a router with groups, limits and translation, the
same with its way out a PPPoE session, with a route narrowed to eight
long-named groups, with byte rates, with a group no client of which is bound to
hardware, with a group whose clients may have more connections and start more,
with one whose clients may start fewer, with rates held each way apart, and
and with groups named like the ruleset's own sets — each put through `nft --check`
in a
user and network namespace of its own. The `mechanism` stage runs it, together
with the claims oracle below.

On a booted machine, the acceptance test of the office gateway example waits for
`Finished nftables.service` — nftables saying the generated file is a ruleset it
loads, which is the oracle that decides. The claims derived from the
configuration:

| Claim | Level | What it asks |
| --- | --- | --- |
| `firewall:routes/<from>-><to>` | L4 | Traffic crosses where a route permits it — sent, where every entry for the pair is narrowed to groups, as the first client of the first entry's first group, with its hardware address where the group bound it to one |
| `firewall:closed/<from>-><to>` | L4 | Traffic does **not** cross, for every ordered pair of networks no route permits — the claims that catch a ruleset that grew a hole |

Both for every ordered pair but two of the machine's several ways out
(Q-272), which the internet joins whatever the machine forwards -- a host on
one reaches the other without it, as the prober's world joins them; the
prober asks a pair it stands on both of.
| `firewall:answers/<network>` | L4 | What answers at the machine's address on the network, asked from it, is what the ruleset opens there, and nothing else — every TCP port scanned, and of UDP the ports a scanner can tell answering: the resolver and the clock, never a `WireGuard` access's, which answers nothing it is not asked in its own protocol. DHCP's `udp/67` is asked as a client asks -- whether the prober was handed an address -- since a server answers at the client's port, never at a scanner's (RFC 2131, 4.1). Round 14's security scan by default: a port nobody declared is found, whatever opened it. One list decides both, `atomos_config::openings`, which the ruleset is written from (§11c); broken by a listener of the breaker's own on one port more, opened on the network |
| `firewall:port/<pair>/<port>` | L4 | A host on the route's destination network answers at the named port from its source network, through this machine ([`forwards-port`](../boot/testd.md#the-file-it-reads)) — as a client of the entry's group, where the entry is narrowed to groups |
| `firewall:narrowed_out/<pair>/<port>`, `…/any` | L4 | For an entry narrowed to groups: a host on the source network that is in none of them does **not** get through, on each port the entry names — or, for an entry that names none, on a port nothing else on the pair opens. Where the claim above is the group's way through, this is its narrowing |
| `firewall:echo/<network>`, `firewall:no_echo/<network>` | L4 | An echo sent from the network to the machine's address on it is answered on a network it serves, and on no other (Q-255) — the claim of one the internet is behind points at its `internet` line. Broken by the echo dropped on its way in, or let in where it is not |
| `firewall:within/<network>/<protocol>/<port>`, `firewall:within_link/…` | L2 | On a network whose `internet` is `outbound`: `nft list ruleset` holds the opening accepted from the network's IPv4 subnet, `iifname "<network>" ip saddr <subnet> <protocol> dport <port> accept`, and from IPv6 link-local, `… ip6 saddr fe80::/10 …` (Q-330). Broken by flushing the ruleset |
| `firewall:not_beyond/<network>/<protocol>/<port>` | L2 | And no rule accepts it from every source on the interface, `iifname "<network>" <protocol> dport <port> accept`. Broken by adding that rule |
| `firewall:echoes/<from>-><to>`, `firewall:no_echoes/<from>-><to>` | L4 | An echo crosses a route that names no port and no group, sent as a host on the source network pings one on the other; and does not cross one that names its ports. A pair with an entry narrowed to groups alone and no port is not claimed: the echo is its clients' |
| `services:dhcp/<net>`, `services:resolver/<net>`, `services:ntp/<net>` | L4 | Each provider network reaches what it is served — DHCP only where it has a pool; the keys of its clock over NTS on 4460/tcp, where the machine serves NTS, are [`time`](time.md)'s to claim |
| `services:dhcp_closed/<net>` | L4 | A provider network without a pool is not answered on `udp/67` |
| `services:resolver_closed/<network>/from/<other>`, and the same for `ntp` | L4 | The resolver and the clock on one network's address do not answer from another network, whatever the routes: a route forwards between networks, and the baseline drops a packet for one of this machine's addresses that arrives on another network's interface |
| `ssh:reachable/<net>`, `ssh:unreachable/<net>` | L4 | SSH answers from the networks named, and from no other |
| `firewall:before_the_network` | L2 | `systemctl show` says NetworkManager requires `nftables.service` and starts after it. Only on a machine with a network |
| `firewall:group/<name>` | L2 | `nft list ruleset` on the machine declares the group's set |
| `firewall:member/<name>/<ip>` | L2 | `nft get element` finds the client in it — with its hardware address, for a bound client |
| `firewall:member_mac/<name>/<ip>` | L2 | A bound client's address is **not** also in the set that ignores hardware — asked as a yes or no, with the bound set there first |
| `firewall:reserved/<name>/<ip>` | L1 | A bound client on a network this machine hands addresses out on has its reservation in that network's part of Kea's configuration, `/etc/kea/subnets/<network>.json` |
| `firewall:only/<pair>/<group>` | L2 | The pair's rule matches on the group's set |
| `firewall:narrowed/<pair>/<port>` | L2 | Of the rules that accept the port across the pair, every one matches the sets of the entries that grant it, and one does — asked of what `nft -j list ruleset` answers, rule by rule, not of how its text is laid out (Q-095). One claim per port a narrowed entry names; tried against the same port opened to everyone, where it says no |
| `firewall:narrowed/<pair>/any` | L2 | For a narrowed entry with no ports: every port the open entry does not carry and no other entry names goes through its groups' sets only |
| `firewall:rate/<pair>[/<groups>]/<way>` | L2 | The entry's named limit that way, as `nft list limit` prints it: an entry's ceiling counts what it permits and nothing else on the pair (Q-095), each way on its own (Q-124). Only the ways the rate holds |
| `firewall:rate_counts/<pair>[/<groups>]/<way>` | L2 | The entry's rules drop through that limit |
| `firewall:group_rate/<name>/<way>`, `firewall:member_rate/<name>/<ip>/<way>` | L2 | The group's or the client's named limit that way, as `nft list limit` prints it — one for the group, however many routes are narrowed to it |
| `firewall:group_rate_counts/<name>/<way>`, `firewall:member_rate_counts/<name>/<ip>/<way>` | L2 | Rules drop through it. Only where a route narrows to the group |
| `firewall:connection_table/nf_conntrack_max`, `…/nf_conntrack_buckets` | L3 | The kernel holds the connection table at the size the image gave it, as `sysctl -n` says |
| `firewall:ceiling/concurrent`, `firewall:ceiling/new` | L2 | `nft list ruleset` on the machine holds every client's ceilings |
| `firewall:ceiling/<name>/concurrent`, `firewall:ceiling/<name>/new` | L2 | And a group's own, for each it says |

The ceilings are claimed as rules and not driven: reaching one from a network
takes 8193 connections of one client held open, and what `ct count over` does
with them is nftables' to test. Which addresses each rule holds, and which it
leaves to everyone's, the module's tests pin.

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

## Pitfalls

- **Nothing is reachable that was not named — and ping is named for you.**
  The machine answers an echo on each network it serves, ten a second from
  one client, and on no other — never on one the internet is behind (Q-255); a route that
  names no port carries an echo beside TCP and UDP, and a route that names
  its ports carries none. Any other ICMP from outside has no rule and no
  field.
- **A ruleset that does not load takes the network with it**, on purpose: the
  machine is then reachable on no network and says why on its console. And
  `systemctl restart nftables` restarts NetworkManager too — `reload` loads a
  changed ruleset without touching the network.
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
- **A group's rates need a route narrowed to it.** The group and client rates
  count what the routes that list the group in `client_groups` carry, and nothing else —
  on each pair, the ports those routes carry together, so that no packet is
  counted twice and a port none of them names is not the group's to count. A
  rate on a group no route uses would limit nothing, and is refused (Q-089). The group itself stays allowed — a client with a `mac` gets its
  address reservation from it — only the rate needs a route to apply to.
- **A group's ceilings need a route from its network.** They hold what its
  clients have forwarded, which only a route from their network carries — one
  open to the whole network, or narrowed to the group. Without one they would
  hold nothing, and are refused; the group stays.
- **A group is usable only from its own network.** A route from another network
  narrowed to it would permit nothing, and is refused — so is a group with no
  clients, a route from a network to itself, and the same permission written
  twice: a port twice in one entry, or two entries for the same pair and the
  same clients, where one carrying every port of the other adds nothing and
  otherwise one entry with the ports of both says the same.
- **A port is everyone's or the groups', not both.** A pair may be open to the
  whole source network on some ports and narrowed to groups on others — the web
  for everyone, SSH for the administrators — and a narrowed entry with no ports
  is everything else for its groups. A port in both entries is refused: the open
  entry is what holds, so the narrowed one would say something false. An open
  entry with no ports carries every port, so nothing can be narrowed beside it
  (Q-095). Several entries narrowed to different groups are fine.
- **A route's rate counts its entry.** Each entry with a rate is a named limit
  of its own each way, `route.<from>.<to>.<way>` or
  `route.<from>.<to>.for.<groups>.<way>`, and every rule the entry becomes —
  TCP and UDP, a group's loose and bound sets — drops through it, so one ceiling
  stays one and a rate on the web for everyone does not slow the administrators'
  SSH beside it (Q-095).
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
- **A copy under `files` to `/etc/nftables.conf` is refused.** The ruleset is the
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

A router with two networks of its own and an uplink. Each provider network is
served its resolver, DHCP and clock, the clock's keys over NTS since the
machine has a domain and a vault that opens at boot; `private` reaches SSH;
the printers group — one client bound to its hardware, limited on its own and
together, and each of them starting ten connections a second at most — may
reach the guest network's print port; guests may browse,
slowed to ten megabytes a second down and two up; and everything leaving
through `external` leaves as this machine:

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

users:
  - name: ada

ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop

vault:
  unlock: passphrase

firewall:
  client_groups:
    - name: printers
      network: private
      rate: 1000/min
      clients:
        - address: 192.168.10.50
          mac: "aa:bb:cc:dd:ee:ff"
          rate: 100/min
        - address: 192.168.10.51
      connections:
        new: 10/s

  routes:
    - from: private
      to: external
    - from: guests
      to: external
      ports: [tcp/80, tcp/443, udp/443]
      download: 10MiB/s
      upload: 2MiB/s
    - from: private
      to: guests
      client_groups: [printers]
      ports: [tcp/631]
      rate: 500/h
```

### Refused

A group on `private` cannot narrow a route that starts on `guests`: none of its
clients is ever the source of that traffic.

```yaml refused firewall.routes.client_groups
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
  routes:
    - from: guests
      to: private
      client_groups: [printers]
```

A rate on a group no route is narrowed to:

```yaml refused firewall.client_groups.rate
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
      rate: 100/min
      clients:
        - address: 192.168.10.50
```

Ceilings on a group whose clients no route carries:

```yaml refused firewall.client_groups.connections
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
      connections:
        concurrent: 64
      clients:
        - address: 192.168.10.50
```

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
