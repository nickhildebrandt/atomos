# Projects — the design

Every atomos undertaking is a project: a directory with a project file and a
file per machine, a single device included (round 15,
[decided](decided.md#the-project)). This page is the design, made whole
before anything of it is built, as the owner asked; the configuration's
[rules](../schema/rules.md) hold for every line of it.

## The files

```text
office/
  atomos.project.yaml        the project: what several machines share
  gateway.atomos.yaml        a machine: only itself
  files.atomos.yaml
  desk.atomos.yaml
  atomos.project.vault       the project's vault: never shipped
  atomos.project.lock        every package the machines install, pinned,
                             and the archive's state: written by atomos
  atomos.project.keys/       what the build makes and hands over, a
                             directory per machine
```

- **`atomos.project.yaml`** is the project file, one per directory, found by
  its name: a fixed name, so a directory is a project or is not, and nothing
  is guessed between several files.
- **A machine's file** is the one its entry names, `<name>.atomos.yaml`
  unless the entry says `file:`. Two entries may name one file: two gateways
  built alike, at two sites, are one description.
- **A machine's file has no `name`**: its name is its entry's. A name written
  in both places would be one thing said twice, and a file two entries share
  could not carry one.
- **There is no machine outside a project.** `atomos build` in a directory
  without a project file says so and points at `atomos init`, which makes one
  for a single machine as for many. Q-222's "one `*.atomos.yaml` in the
  directory" goes: what a command finds is the project file.

## The project file

atomos reads a project file as below. The blocks here are shown as text
rather than checked as configurations because the machines' own files they
name are not beside them; [`examples/office`](../../examples/office/atomos.project.yaml)
is a project that is built and tested.

```text
name: office
description: The Berlin office and its branch in Hamburg
domain: office.example.com

sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
  - name: hamburg
    timezone: Europe/Berlin
    people: 8

networks:
  - name: uplink-ber
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: guests
    range: 192.168.30.0/24
    vlan: 30
  - name: lan-ham
    range: 192.168.20.0/24
    vlan: 20
  - name: vpn
    range: 10.99.0.0/24
    vpn:
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: iilWAhRBAojX/fl20K8rd0exmrVdAuvwIVO1NaBWR/g=

machines:
  - name: gw-berlin
    file: gateway.atomos.yaml
    site: berlin
    instances: one
  - name: gw-hamburg
    site: hamburg
    instances: one
  - name: files
    site: berlin
    instances: one
  - name: desk
    site: berlin
    instances: many

links:
  - name: berlin-hamburg
    between: [gw-berlin, gw-hamburg]
    networks: [lan, lan-ham]   # Berlin's desks and Hamburg's; not the guests

tests:
  - name: desks-reach-the-wiki
    http: https://wiki.office.example.com/health
    by: desk
```

| Block | Holds |
| --- | --- |
| `name`, `description` | The project's |
| `domain` | The one name the instance answers to, inside and out; every site and machine below it |
| `sites` | Each place: `name`, `timezone`, `people` -- how many work from it, which the continuity model weighs (decision 0084, required by decision 0154) --, `hours` -- when they work, a weekly time such as `monday-friday 07:00-19:00`, assumed `always` where it is not written ([continuity objectives](../schema/README.md#a-workloads-continuity-objectives)) -- and `country` where the timezone does not settle it. A machine's clock is its site's: `timezone` goes from the machine's file. Where it is: a `position` -- `latitude`, `longitude` and the `radius` it is within -- and its `rooms`, each a `name` and a `position` of its own where it has one ([where a machine is](../schema/README.md#where-a-machine-is)) |
| `networks` | Each network, once ([below](#networks)) |
| `machines` | Each machine: `name`, `file`, `site`, `instances`, and the `room` of its site it stands in |
| `location` | Whom a desktop's position is looked up with, where a machine has a desktop: `lookup`, `beacondb` or `google` with the project's `key`; `none` is refused (D-20261222-2231) ([where a machine is](../schema/README.md#where-a-machine-is)) |
| `links` | WireGuard between two sites' machines, declared once ([below](#links-between-sites)) |
| `backups` | Where the machines back up, each target once: `name`, `url` (`sftp://user@host/path`), `host_key` -- a machine's `backup.to` names one, and is that name and nothing else: an address or a host key in a machine's `backup` is refused ([the backup](backup.md), Q-297, Q-271) |
| `tests` | Tests between machines ([below](#testing-a-project)) |
| `variables` | Entries as a machine's -- each a `name` and one of `value`, `file` or `command` -- looked up once before anything is built, and known as `${name}` in the project's file and in every machine file of the project; a name a machine file declares too is refused ([one thing a configuration may look up](../schema/README.md#one-thing-a-configuration-may-look-up)) |
| `acknowledge` | What the project knows it is warned of: a warning raised at a line of the project's file, for any machine of it -- held to a machine's rules, and one no machine raises said by `atomos validate` of the whole project ([acknowledging a finding](../warnings/README.md#acknowledging-a-finding)) |

`site` on a machine is derived where the project has one site, and required
where it has several. `sites` may be left out: a project without a site
keeps every machine on UTC.

## Networks

**A network is declared once, in the project, with what is the network's
own; a machine says it is on it, in which role, and what is its own there.**

On the project:

| Field | |
| --- | --- |
| `name` | The network's |
| `range` | Its addresses, `192.168.10.0/24`; absent for a network somebody else runs and hands an address on |
| `internet` | What the internet is to the network (Q-330): `none`, the default; `outbound`, behind it without reaching in -- a router of somebody else's translates the addresses, and an inward service is accepted from the network's `range` alone; `exposed`, reaching in -- PPPoE, a public address |
| `vlan` | Its id, which every machine on it and the switch agree on; required on a network a machine of the project provides with a wire. Unique among the networks the machines of one site are on: two sites' wires are apart, and each may use an id the other does (VLAN 7 of two lines of one provider) |
| `subdomain` | Its names below the domain |
| `clients` | `together` or `isolated` |
| `dhcp` | The run of addresses its provider hands out |
| `wlan` | `ssid` and `passphrase`, a vault reference, for a wireless network machines join |
| `vpn` | `port` and `peers`, for a network devices reach through a WireGuard tunnel ([WireGuard](#wireguard)) |

*Noted 2026-12-23 (roadmap M3.176):* the language as built writes a network's
`isolation: none | clients` where this table says `clients: together |
isolated` ([the rulebook](../schema/rules.md#yes-no-or-one-of-several),
S-BOOLEAN-5), and `internet` has no default: it is a fact, written where no
machine of the project provides the network ([decision
0100](../decisions/0100-no-implicit-choices.md)). The key built as `wifi` is
`wlan` by the owner's word (Q-337 c), which roadmap M3.177 makes the key.

In a machine's file:

```yaml
networks:
  - network: lan
    role: provider            # this machine runs it
    socket: trunk
    tagged: false
  - network: uplink-ber
    pppoe:
      username: ISP-user
      password: vault:pppoe-isp
```

| Field | |
| --- | --- |
| `network` | A network the project declares, by its name |
| `role` | `provider` — this machine runs it: addresses, DHCP, names, time — or `consumer`, the default |
| `address` | This machine's: an address on the network's range, or `dhcp`. Derived where it can be ([addresses](#addresses)) |
| `pppoe` | The session's login: the network dials its address, and an `address` beside the block is refused |
| `socket`, `tagged` | Where every machine of this entry has the same socket (Q-119) |
| `way_out` | `true` on the network that is this machine's way out, where it is on several a provider routes to an exposed network (Q-272) — and only there |
| `gateway` | The provider's router, beside a fixed address on an exposed network (Q-275), and only there |
| `priority` | Its place among the machine's several ways out (Q-272, multi-WAN), from 1, the one taken while it can be -- on each of several, and nowhere else ([networks](../modules/networks.md#parameters)) |

**A machine's way out** — its default route — is derived: a network it is on
that the internet is behind; else the one network it is on whose provider
routes it to such a network, said of its entry in the project file, as
`internet: outbound` (Q-330): the router translates the addresses, and the
internet does not reach in. Where there are several, the machine says which
with `way_out: true`; where there is one, saying it is refused as the
derivation said twice, and it is never said of a network it provides, of
one the internet is behind already, or beside one. A router on several
networks the internet is behind goes out by them in the order each one's
`priority` says (multi-WAN): the first while it is up, the next when it is
gone, the first again when it is back -- built (M5.6). Built (Q-272): the router and
client of the acceptance tests are one project, the client's way out the one
of the router's two networks it names.

**Exactly one provider per network.** Two machines that say `role: provider`
for one network are a build error naming both — two DHCP servers on one wire
are a riddle in operation, and here they are refused before anything is
built. A class never provides.

### Addresses

- **A provider's address** is the network's first host unless written.
- **A single machine on a network the project provides** gets an address
  derived from its name, outside the `dhcp` run, unless written: it sets it
  itself, and the provider's resolver answers its name with it. Two names
  that derive one address take the next; the build says which. Derived as
  an account's id is (Q-125): the first eight bytes of the name's SHA-256,
  modulo the number of the range's hosts outside the `dhcp` run, pick one
  of them; a host held -- the provider's, a fixed address, a WireGuard
  peer's, one derived from a name before it -- passes it to the next free
  one, round to the first again. The names in their order, never the
  files'; a range with no free host left is refused. Built
  (`crates/atomos-config/src/project/network_plan.rs`), the decision
  `address`.
- **A class gets its address by DHCP** and never a fixed one.
- **On a network nobody in the project provides** the address is taken by
  DHCP unless an address is written, or dialled by a `pppoe` block.
- **An address is one host's** on its network, across the project: two
  machines at one fixed address, a machine at its provider's -- the range's
  first host unless written -- or at a WireGuard peer's, and a fixed address
  in the `dhcp` run are refused, naming both lines, each in its file. Two of
  the project's networks whose ranges share an address, and one subdomain on
  two networks, are refused in the project file
  (`crates/atomos-config/src/project/network_plan.rs`, Q-331).

Every derived address is printed.

## Derivation

What one machine needs because of another is derived, and printed with what
it was derived from. The rule for choosing: **exactly one provider of a thing
in the project is used by everyone without being named; several, and the
machine names one, or the build fails naming the candidates.**

| What a machine says | What the others get |
| --- | --- |
| `role: provider` on a network | Its DHCP, its resolver and its clock on that network, for every machine on it |
| An app, a container or a pod on a port, `reachable_from` a network | Its name answered by every provider resolver of those networks; its port opened on its machine from them; a route on the machine that connects them where it is not on them itself |
| A site with a certificate of the internal CA | Every machine trusts the CA's root |
| A time server (a provider, Q-243) | Its clients ask it first, over NTS, with the CA's root to check it |
| A print server | Every machine with the printing client uses it |
| A backup target | Every machine that backs up sends there, each to a repository of its own |
| The build service | Every machine downloads its image from it |
| A link | Both halves ([below](#links-between-sites)) |

**One side declares a relationship**, where it is a decision: the server
says who reaches it; the client does not say it reaches the server. Only a
link between two sites, which neither owns, is declared between both — once,
in the project.

**References** go one way and only read: a machine names another machine, a
network or a site of the project, never a value of another machine's file.
Every one is resolved before anything is built.

## A single machine, a class or a router pair

`instances: one`, `instances: many` or `instances: pair`, written on every
entry, no default. A pair is the third answer, for a router alone
([below](#a-router-pair)).

1. **Only a single machine provides**: a network, DNS, DHCP, time, a backup
   target, a print server, the build service, a WireGuard endpoint. A class
   that would is refused.
2. **Only a single machine is named** by another machine, a link or a test's
   target.
3. **A class's address comes from DHCP.**
4. **What must differ per device is made at install time for a class**:
   machine id, SSH host keys, client certificates, WireGuard keys, the
   runtime vault's key, the host name. The build refuses to bake such a
   secret into a class's image, and the check that refuses it is a test of
   its own.
5. **A class's data is each device's**: a class's backup goes to a
   repository per device.

A class's host name is made by the installer: the class's name and a part of
the machine's id.

Built so far: a class's address is DHCP's, and a fixed one is refused; a class
provides no network; it is not among the machines a provider answers by name;
and a class's file is refused a database served its clients by a certificate
of the internal CA -- issuing one needs the CA's key, which is on the one
machine that issues -- and a `dyndns` block, one name kept by whichever device
asked last. (Until F12 the first was said of a site; the sites went with
Caddy.)
A class's host name is each device's: the class's name and the first eight
digits of its machine ID, filled by `atomos-init` at every boot from what the
build writes -- `kiosk-????????` -- so that a class of virtual machines,
which nothing installs, has it too ([Q-273](../QUESTIONS.md), built as
recommended until answered). A class's file is refused a card's hardware
address as a socket, which is one device's card: its sockets are slots, or a
bond's. A class is tested as a sample of two, the second device beside the
one under test ([step 5](the-project-test-world.md#in-the-order-it-is-built)).
Rule 4 (M3.9): a class's vault is reached only through a wireless network's
passphrase and the backup's two keys -- every one a reference that cannot
name an entry atomos keeps for one machine, the backup's now held to it too;
a class's settings bind its wiring and disks and name no device -- a
`hostname` there is refused at its line, and the image keeps the class's
name, filled at boot; the machine ID and the host keys are made at boot and refused in any
image by its audit; each refusal is a test of its own
([where each rule is held](../schema/rules.md#where-each-rule-is-held)).
Still to come: with the installer, the runtime vault's key, which a class's
devices derive from the one vault their image carries until the installer
makes each device's; and rule 5, each device's pools copied off it to a path
or a repository of its own -- no hub pulls a class, and nothing copies a
device's pools (roadmap M3.9, amended 2027-01-01).

### A router pair

`instances: pair` (Q-378, [decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md))
is one entry read as two single machines, `<name>-a` and `<name>-b`, each
built from the pair's one file, `<name>.atomos.yaml`, each with its own
image, vault and addresses -- every rule of a single machine holds for a
member. The pair is one provider of each network it provides, by its name,
so that "one provider per network" stays literally true; on each such
network the provider's address is the pair's virtual address, which one
member is to hold at a time (VRRP), and each member's own is derived from its
member's name -- so a pair provides only a network with a `range` ("a
network without a range, provided by a router pair" is refused). The
virtual address counts as held: it lies outside the network's `dhcp` run,
and no other machine may write it ("the router pair gw holds ..."). The
pair's name is at most 61 characters, so that a member's is a host name; a
member's name that is another machine's or a network's (Q-331) is refused
at the pair's. Everything else knows the pair by its name
(`Entry::known_as`): an administrator's right scoped `machines: [gw]` holds
on both members, and a right never names `gw-a` or `gw-b`.

A pair provides at least one network, its project has a domain, and its
vault opens at boot. Refused on a pair until what follows the active member
is built (roadmap M5.5): a PPPoE session, a WireGuard access on a network
it provides, a `dyndns` block, an end of a link between sites, and a test
that names it by `by` or `on`; and a fixed address on a network it does not
provide, which cannot be both members'. Its members share their leases
through Kea's own failover, and depend on no other machine of the project
for their operation ([kea](../modules/kea.md#a-router-pair)).

**Refused until roadmap M21.11 and M5.5.** What holds the virtual address
on one member at a time is the VRRP engine of atomos's network subsystem,
which is not built, and Kea's failover is to be gated on it, without which
two members started apart hand one pool out twice: a pair is read,
assembled and tested, and `atomos validate` and `atomos build` refuse a
member at `machines.instances`, naming both rows
(`atomos_config::project::awaiting_vrrp`); `atomos lock` and every build
refuse it before anything is made for it, the pair's authority included,
which `atomos key rotate pair-authority` makes anew. `atomos validate <pair>` selects
both members. A router built now is `instances: one`.

## Vaults

- **The project's vault**, `atomos.project.vault`, beside the project file on the build
  machine: every secret of the project — the CA's root and key, every
  WireGuard key, backup credentials, a WLAN's passphrase. **Never shipped.**
- **A machine's vault**, made by its first build from the project's and
  brought up to date by every later one: only the entries its configuration
  gives a reason for, the other side of a relationship by its public half
  alone, the CA's key only on the machine that issues; sealed under the
  machine's own passphrase, which the project's vault keeps, so that one
  machine's vault opens nothing of another's.
- **Every entry has a reason**, and the build says each: an entry it would
  put in without one is a build error; an entry of the project's vault no
  machine uses is a warning.
- **A machine claims what its vault holds**, and the breaking run checks
  the other direction: another machine's entry is not in it.
- **A class's vault holds nothing unique** — only what every device shares,
  a WLAN's passphrase, the CA's root.
- **The runtime vault** on the pool stays the machine's alone (Q-128).

Built so far: a machine of a project whose vault opens at boot carries a
vault of its own. **The project's vault is the only one** (Q-489): it keeps
the machine's vault and its passphrase in the machine's compartment,
`machines/<machine>` ([the compartments](#the-compartments)), and nothing
else keeps either -- no file beside the machine's keys. The build brings it
up to date from there at every build rather than making it anew: the key its
runtime vault is wrapped with and its pools' keys are derived from its
master key, and a new one at every build would be a machine that cannot
open what it keeps on its pool. At every build it holds exactly the entries
the machine's configuration refers to, as the project's vault holds them
now, and is sealed again -- and its compartment written -- only when that
changed: an image that carries it is the same as the last one built from the
same project's vault otherwise, and a build that wrote it says so, for the
project's vault to be committed with the change. So the project's vault and an
administrator's key alone give the machine's vault, and every key derived
from it, back: a machine's backups open from the vault alone (keys-review
F-04). Its passphrase is made by its first build; `atomos vault show
<project> machines/<machine>/passphrase --reveal` gives it to whoever types
it at a machine that asks. A compartment that keeps the passphrase without
the vault, or the vault without its passphrase, is refused, and nothing is
made in its place; so is a compartment gone that a build kept -- the
project's vault put back to one before it, or a write lost -- which the
witness a build leaves beside the project,
`atomos.project.keys/<machine>/vault.kept` whichever keys directory `--keys`
names, says: held by the vault's names before the build writes anything, an
automatic build without an administrator's key as well, and again under the
lock, until `atomos vault delete <project> machines/<machine>`, confirmed by
the machine's name, takes both away for a vault made anew and the machine
installed anew from it. The witness also names the identity of the vault it
kept (a digest of a value derived from its master key that says nothing
of its secret: [decision 0013](../decisions/0013-generated-key-material.md),
amended 2026-12-24), so that a compartment that keeps another vault -- a merge that kept
another computer's first vault of the machine, or the machine set up anew
elsewhere -- is refused as well, before the build writes anything (the
project's vault opened with the administrator's key the build asks for
anyway, and the machine's vault once more: 0.17 to 0.20 s, measurement
0071) and again under the lock, naming both ways out: the vault the witness
names put back, or the witness taken away where the machine was set up anew
from the vault kept now. The witness is the computer's alone: a fresh clone
has none, and there a vault that lost the compartment, because nobody
committed it after the first build, is met with a new one. Beside the
witnesses every write keeps the project's vault as it wrote it, sealed as
it is, the last three: `atomos.project.keys/atomos.project.vault.1` (the
newest) to `.3`, written with the vault in one write of several files and
before the witness, a copy sealed to a key the vault no longer is not
carried on. A build, a test of the project and every write hold the vault
to the newest before they write anything, by its names: one written here
before the newest, one that lacks what the newest holds, or none, is
refused naming `atomos vault restore -p <project>` (`--dry-run` says what
comes back), which puts the newest back whole, or puts what the vault
lacks into it and keeps what it holds where each side holds what the other
lacks, and `atomos vault accept -p <project>`, which keeps the vault as it
is, the former newest kept as an older copy; a copy that is not this
project's vault, by its anchor or its register's seed, is refused
(realuse-r21-1; [decision 0013](../decisions/0013-generated-key-material.md),
amended 2026-12-31; roadmap M4.321). The copies lie in the folder and are
no backup: a folder put back whole, its keys directory with it, takes them
back too. Every writer
of the project's vault -- `set`, `rename`, `delete`, `atomos key rotate`,
the administrators' commands and the build -- writes it under its lock, so
that none writes over what another kept, and `atomos vault verify` opens
every compartment and the machine's vault it keeps; a machine's vault an
atomos before kept beside its keys, `atomos.project.keys/<machine>/vault`,
is refused, naming Q-489 and decision 0082, never read. The build asks the
passphrase of the administrator's key, which opens the project's vault
(decision 0057), before anything takes minutes, and `build --test` and
`atomos test` open the test's copy by the passphrase the build had, asking
nothing twice.
Booted: the kept machine's host key, made at its first boot and kept in its
runtime vault, is the same at the second, its hypervisor handed the
machine's own passphrase; and `atomos test` of it, by hypervisor and by
passphrase, opens a copy with the administrator's key opened once. The build says each entry the machine's vault holds with the fields that
refer to it, a line of the project file named as such; an entry of the
project's vault no machine refers to -- a compartment's, which no
configuration names, is no entry -- is the warning [`vault-entry-unused`](../warnings/vault-entry-unused.md); and a
machine claims what its vault holds, each entry by its name, and, as a
machine of a project, nothing else (`vault:holds/<entry>`,
`vault:holds_only`). Still to come: a class's vault, which the installer
makes each device's.

### The compartments

What the project keeps of its own beside the entries a configuration names is
in the vault's **compartments** (Q-489, roadmap M4.58; research
project-store §6.9): each a body of entries written as one canonical byte
string and sealed whole with the vault's key, bound to the compartment's
name, on one line of the vault, `compartment <name> <sealed>`. Its name is
in the clear, what it holds -- names and values -- is not. A write of a
compartment replaces its one line by a new body, whose name, a digest of the
sealed body (`sha256:`), is what the project's ledger is to record the write
as (`vault.write`, roadmap M9.43); the wrap of the vault's key to its
administrators stays the vault's own until it is HPKE's (M4.18), so that each
of those changes one layer. Built: `machines/<machine>`, a machine's own
vault and its passphrase. Planned: `signing`, the keys the project signs
with -- the Secure Boot db key and each machine's PCR policy key, held in the
keys directory today -- whose move waits for the coordinator's ruling on
Q-489's amendment R-23 (roadmap M4.58).

## WireGuard

A network devices reach through a tunnel says so on the network, with its
peers — the devices — and the machine that provides the network is the
tunnel's end: the top-level `wireguard` block goes. The network's key is
`vpn` (the coordinator's ruling of 2026-12-31 12:2x on archreview-r160-7
(b)): the noun of `atomos vpn add` and `remove`, whose entries are the
`peers`; `wireguard:`, its word before, is no second spelling (decision
0082).

```text
networks:
  - name: vpn
    range: 10.99.0.0/24
    vpn:
      port: 51821
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: iilWAhRBAojX/fl20K8rd0exmrVdAuvwIVO1NaBWR/g=
```

Built: the access is assembled into its provider's configuration, its lines
the project file's; a device is written by its public key alone, by
`atomos vpn add`, which keeps its preshared key in the project's vault and
shows its configuration once (D-20261229-2152-19, amended 2026-12-31); its server key is made by `atomos vault wireguard
<project> <network>` into the project's vault, its public half beside the
project, where the build and the test's own device read it; the provider's
vault holds the key, and no other machine's
([wireguard](../modules/wireguard.md)).

A tunnel no machine ends is refused: a network with `vpn` that no
machine of the project provides (`role: provider`) is a contradiction at the
tunnel's first line, the one below `vpn:`, naming the network's `name`
line -- its peers would reach nothing, and nothing would check them, as a
peer is held to its network inside the configuration of the machine that ends
the tunnel. The remedy: the network's end is the machine that provides it;
give it one, or take `vpn` out. Checked with the project's other
guards across every machine, beside one provider each
(`network_plan::tunnels_ended`).

## Links between sites

```text
links:
  - name: berlin-hamburg
    between: [gw-berlin, gw-hamburg]
    networks: [berlin-office, hamburg-office]
```

Both ends single machines, each the provider of its site's networks and on an
exposed network. Written: `networks`, the networks that cross, of those the
two ends run -- one of each end's at least, each network's provider its end;
nothing else crosses, and there is no default of every network an end runs:
a link that leaves it out is refused as its file is read, and one that
names a network neither end runs or none of an end's is refused naming what
each end runs (realuse-r12-1, the coordinator's ruling
of 2026-12-30). Derived: a key pair for each end, its private half in that
machine's vault and its public half in the other's; each end a peer of the
other with its endpoint (the `domain`'s name for the site, or its fixed
public address) and the networks the link names of it as what it carries;
the firewall on each end letting exactly the named pairs through, both ways
on every port. Tested project-wide: the tunnel carries both ways, each named
pair crosses each way, and a network not named reaches nothing across.

What the plan left open is [Q-274](../QUESTIONS.md), built as recommended
until answered: a link has a `name`, which is a network's on both ends --
the tunnel's interface, what the firewall's routes and the claims name; each
end is on it at its address on the first network of its own the link names,
as a `/32`;
the pairs are made by `atomos vault wireguard <project> <link>`; an end with
a fixed public address, or the one the domain is kept pointing at, is
dialled there, and the other dials it and keeps the way open.

### How a link is built, in order

1. **Read**: `links` in the project file -- its name, once among the
   networks and the links; two single machines of the project, each on an
   exposed network and the provider of a network of its own; one of them
   reachable -- each refusal at its line. Built with the next step, as a link
   read and not built would be a tunnel the build silently left out.
2. **Each end's half**: a tunnel of its own named by the link -- not one
   of the machine's networks, as nothing is served on it -- the end's
   address on it, and its one peer, the other end --
   the other's public half, its endpoint where it has one, the networks the
   link names of it as what it may send from, a keepalive where it is the
   one that dials. Its port, one for both ends: the link's `port:`, else the one
   its name leads to in 62000 to 65535 (Q-125's numbering), two links of
   one machine on one port refused with a free one named.
   What each network the link names of this end sends to each it names of
   the other, and what comes back, let through its firewall, and nothing
   else. The pairs, by `atomos vault wireguard`.
3. **The profile and the keyring**: the tunnel's NetworkManager profile
   with the peer's endpoint, its networks and its keepalive; its private
   key the keyring's, as an access's is.
4. **The claims**: the tunnel up, the other end's handshake within a few
   minutes, and the tunnel carrying the other site -- the other end's
   address on its first network answering this end's own, asked from that
   address -- each broken by the tunnel's traffic dropped; each named pair
   crossing each way, broken by its forwarding rule taken out; each network
   of the end's not named apart from the other's named ones.
5. **The test world**: both ends booted, each on its exposed network, the
   prober standing for the internet between them -- routing between the
   exposed networks it stands on, as two providers' networks are joined by
   the internet -- and as a client on each network the other end runs, and
   the claims of both asked.

Built: steps 1 to 4 (`crates/atomos-config/src/project/links.rs`): `links`
read and refused at its lines, and each end told its half -- its tunnel, its
address on it, the vault entry its key is, the networks of its own that
cross, and its peer: the other end's networks, where it is reached, and
whether this end keeps the way open; the keys by `atomos vault wireguard`;
the tunnel's profile and its key the keyring's; the firewall's port, the
crossing both ways and the other end's echo; and the claims, asked of two
tunnels in network namespaces by an oracle
([wireguard](../modules/wireguard.md#tests)). And step 5: an end tested as a
machine of its project has the other end booted beside it, and the prober
stands as each one's provider and as the internet between them
([as the prober](../boot/testd.md#as-the-prober)); the `linked` fixture's
Berlin router, the hub of two links, holds every claim of both, Hamburg's
and Munich's beside it, each at a fixed address and the router its provider
named, which `gateway` says
([Q-275](../QUESTIONS.md); `a_hub_s_two_links_each_carry_its_site_to_the_hub_and_back`).
An end tested alone, with no machine of its project beside it, is refused,
saying so: the link's claims have no other end to answer them.

What crosses a link is what its `networks` names (realuse-r12-1): each end's
world names the other end (`linked`), and booted beside it the prober stands
on each network the other end runs as a client there, so that
`links:crosses` -- each named pair, each way -- and `links:apart` -- a
network of the end's not named, from and to the other end's named ones --
are asked from both sites' networks
(`a_link_carries_the_networks_it_names_and_no_other_both_ways`, the
`linked-named` fixture: Berlin's desks and administrators, Hamburg's branch
desks, a DHCP lease on the branch reaching the desks and not the
administrators, and with the administrators named, reaching them).

An end that dials and goes out by several ways (Q-272) takes the link
along when its first is gone: the tunnel leaves by the next way out, from
its address there, and the other end takes that address from what arrives
-- WireGuard's roaming, nothing dialled again, within the keepalive. The
`linked-uplinks` fixture's Berlin router has a fibre and an LTE way out;
`atomos test`'s `uplink` disturbance pulls its fibre cable and asks the
link's echo once a second until it holds by LTE, within a minute, and every
claim of both ends once the fibre is back
(`a_link_follows_the_dialling_end_to_its_next_way_out_and_back`). The end
that is dialled keeps one address the other reaches it at: several ways
out there need the name the domain keeps to follow the way out, which is
open.

## Building a project

`atomos build` builds every machine; `atomos build gw-berlin desk` the ones
named. Machines share every step they have in common through the step cache.
Each machine's image is its own, with its own vault, its own claims and its
share of the derivations; the build's summary says, per machine, what was
derived for it and from whom.

## Testing a project

`atomos test` boots the project's machines in one test world, on the wires
the project's networks are: a single machine once, a class as a sample of
two — the second is what shows two devices of one class in each other's way.
The claims between machines are derived as each machine's are: the desk
reaches the wiki, the backup lands, the tunnel carries both networks, the
client prints, the client's clock follows the router. Project `tests:` are a
machine's kinds with a machine more: `by` names the machine that asks (`from` a network, as
on a machine) and `on` the machine asked, where the kind does not say.

Machines boot as many at once as memory and cores allow (rule 3.3).

How it is built, in order -- the switch on each segment, the segments of a
project, the boot, the claims between machines, classes:
[the project's test world](the-project-test-world.md). Built so far: the
switch, the segments, each machine's test with the project's other
machines booted beside it on the networks they share -- one machine's
test too -- and of the claims between machines, the site reached.

Built of the project's `tests:`: an entry names the machine it is a test of
with `on`, and is that machine's test as its own file would write it --
asked on the machine, or by the prober from the network `from` names --
every refusal of it and its claim said of the project file's lines. `on` in a
machine's own file is refused: its tests are its own. Asked by a machine,
`by: desk`, it is the claim of the machine that asks, asked on it as any
client of the network asks, by the name its resolver answers, and asked once
what the machine does has settled:

| Kind | Asked from the machine | Broken by |
| --- | --- | --- |
| `port` | A port over TCP of the machine `on` names, at its whole name, answers | What the machine sends to the port, dropped |
| `tls` | The site's certificate is served and trusted, as the bundle every client reads trusts it: a handshake OpenSSL's client says it established, held to the bundle and the name -- a DNS name among the certificate's subject alternative names, never its Common Name (RFC 9525 section 2) -- whatever the server does after it, asked by the test daemon's `ask-certificate` as the prober judges its own `tls`. A port that closes before any handshake serves no certificate, though the client says it connected, and fails turned round too | The name pointed, in the hosts file, where nothing answers |
| `http` | The page over TLS -- `https://` -- with its certificate trusted by the machine's store, answers with `status`, holding `contains` in its content: asked by the test daemon's `ask-https`, atomos's one client under its own policy (`atomos_http_agent::policy::ASKED_PAGES`), within the test's `timeout`, its status and content read by atomos-http, no redirect followed; in a test, the world serves it so, out in the world ([the world's pages](../boot/testd.md#the-worlds-pages)). A page not answered at all, or answered in HTTP/1.0, which atomos-http does not read (D-20261226-1648), fails either way | The same |
| `resolves` | The name is answered, with `address` among its addresses where it says | What the machine asks a resolver, dropped |

`on` names a single machine, and only beside `port`: a class's devices have no
one name, and the other kinds name what they ask. Every other kind, a port
over UDP, a page in the clear, and `network` and `dnssec` -- which say how the
prober asks -- are refused from a machine, and asked from a network instead.
Turned round, `not`, a port is reached by its name and not answered, a
certificate served and not trusted, a page answered otherwise, a name not
answered so; only the name is broken then, pointed where the test says it is
not.

## How it is built

### One machine's configuration, assembled

Everything after the check -- the claims, the plan, the modules, the build,
the test -- reads one machine at a time, as it does today. So the project is
read, and then **each machine's configuration is assembled** from its entry,
its file and the project's blocks it is on: its name from the entry, the
domain from the project, its networks from the project's network and its own
attachment together, its clock from its site, a tunnel's peers from the
network. The rest of the pipeline is unchanged, and every derivation is a
value put into the assembled configuration, printed with where it came from.

An error is said where its line is. A value taken from the project keeps the
line it was written on there, and a refusal of the assembled configuration
names the project file for the fields that are the project's.

### The documentation's project

A module's page shows a machine's file. One project file of the
documentation's own, `docs/project/atomos.project.yaml`, declares the
networks, sites and domain the pages' examples are on, once, and the
documentation's check reads every example as a machine of it. A page that
needs a network the project does not have adds it there, so that two pages
never declare one network two ways.

Built: an example's first line names the file it shows,
`# gw01.atomos.yaml`, which tells the reader which file it is and the check
which machine of the project -- the project lists each machine the pages
show. The `docs` stage validates it with `atomos validate`, in the project
of that one machine: the project's own lines, the networks the machine is
on, and its entry -- never a network only another machine is on, whose
tunnel or range is that machine's to answer for; `atomos-config`'s
documented test reads and assembles it,
and holds a `yaml refused <field>` pitfall to its field. A page showing a
project's file starts the block with `# atomos.project.yaml`, read as a
project. Every page is turned over: a block that starts with `name:`, a
configuration of a single file, fails both checks. A measurement keeps the
configuration it measured as text, in the form it had then.

### A machine's file, read

A machine's file is read as a configuration whose networks are
attachments -- the machine's role, its address, its socket -- and whose
name is its entry's. What is the project's is refused in it, at its line: a
`name`, the `domain`, a `wireguard` block, and the host name, timezone and
country, which are the machine's entry and its site. A provider's address on
a network with a range is the range's first host unless written, and a
single machine's on a network the project provides is derived from its name
across the whole project, before any machine is assembled
([Addresses](#addresses)); an address written on such a network is the
address alone, the prefix length being the range's. What only the network's provider does on it -- its subdomain, its
addresses handed out, its clients kept apart -- reaches the provider's
assembled configuration and no other machine's. Built: reading
(`crates/atomos-config/src/project/types.rs`), assembling
(`crates/atomos-config/src/project/assemble.rs`) and the one provider of
each network (`crates/atomos-config/src/project/check.rs`),
and the network plan checked across every machine
(`crates/atomos-config/src/project/network_plan.rs`).

### Every machine at once, and what each is told

A machine is never assembled alone: what one is told of the others is part of
it, so every command reads every machine's file of the project, assembles each
and then tells each what the derivation gives it
(`project::assemble_every`). A derived value is held in the assembled machine
where the pipeline reads it -- never in a field anybody writes -- and a claim
derived from it is said of the line in the project file it follows from.

A command about one machine -- `validate`, `build`, `publish`, `install`,
`restore`, `journal verify` and every other command naming it, or naming a
router pair or machines of a project -- is
judged by the facts that machine is told, never refused for another
machine's fault (archreview-r82 R82-12, R89-5, the coordinator's ruling of
2026-12-27; `project::told`). Each fact is named by the rule that tells it:
the machines on a network it provides and the provider of one it is on, its
address derived from its name among the hosts the others hold, the clocks
the internal CA certifies, its cluster's members, a link's far end, its
site's backup hub or the machines it pulls, an allowance that names the
other machine, held on its resolver, and -- for the plane on the
perimeter -- where it would stand better. Another machine's file that is
refused -- its text, its declarations, a variable it cannot fill, or what
it says -- and says none of the facts the machine is told is said whole, as
the warning [`another-machine-refused`](../warnings/another-machine-refused.md),
and the machine is assembled from the project and the files that are not
refused; one that says such a fact stops the command, naming the fact. What
a refused file tells the others -- its networks and its pools -- is read on
its own where the rest of it is refused; where that does not read either,
or a key of the file's own reads as `networks` or `pools` misspelt, the
file may say any of them. The project's own checks run over what is read
and what each refused file tells the others: who provides a network and
ends its tunnel, whom an allowance reaches, that no address is held twice
and no VLAN id is two networks' on a site -- a file that does not read
may provide any network, and so refuses nothing by itself. What they need
of a refused file beyond that is said to wait for it. What the modules need of the project
(Q-464) is judged over every machine assembled with it -- every machine of
the project where no file is refused -- and a need only a refused machine
may meet stops the command, naming that machine's file. A command about every
machine of the project -- `atomos validate <project>`, `atomos build
<project>` -- refuses the project for any machine's file, as that machine's
own refusal.

Built so far, of [the derivation](#derivation): **names.** The machine that
runs a network is told of the project's other single machines on it, each
with its address there or, on DHCP, its lease, and the sites it serves to the
network; its resolver answers them (the [unbound](../modules/unbound.md#the-projects-other-machines)
page has the records), its build says so under `names`, and each name of a
machine with an address of its own is claimed, asked from the network. A name
a network would answer for two things is refused, naming both lines. The
office example is a project of two machines for this: the gateway answers the
file server and its wiki.

**Trust.** Where a single machine serves a site with a certificate of the
internal CA, every machine of the project -- a class's devices too -- trusts
the CA's root: the command that reads the project binds the root from
`atomos.project.keys/ca-root.crt` (or `--keys`), and the [trust](../modules/trust.md)
module puts it in the bundle every client reads. A root not made yet is the
warning `instance-root-not-made`, and an image that trusts nothing of the
instance's. Booted: the office gateway, built with a root, holds both its
claims, and breaks and mends them. And every machine on a network such a
site is reachable from, another's, claims to reach it by its name
(`sites:reaches/<site>`, [trust](../modules/trust.md); withdrawn with the sites in F12).

### What is a whole configuration, internally

The assembled form -- one file with the networks written whole -- stays what
the configuration crate's own tests write: it is the machine as the pipeline
reads it, and a test of one field is a test of the assembled machine. It is
not read from a user's directory: `atomos` reads projects.

## What is built in which order

1. The rules' types — sizes, durations, rates, names — and every block held
   to them, the files still single.
2. The project file read and checked; machine files without `name`, with
   networks as attachments; one machine's project building as today.
3. Derivation, the five rules, the vaults.
4. Several machines in one test world; links.
