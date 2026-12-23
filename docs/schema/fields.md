# Every field: its kind, and what its absence means

Each field a file can write is of one kind, and its kind decides what
leaving it out means ([the rulebook, "Defaults and absence"](rules.md#defaults-and-absence)).
This is the table of them all: one row per field, as the reader reads it,
with its kind, the value it holds and what a file that does not write it
gets. A row that says **Refused** is a field that has to be written, and
says why: only what atomos can neither know, derive nor guess safely is
(D4).

**This table is generated from the descriptions beside the reader's
types** (roadmap M3.59,
[decision 0320](../decisions/0320-the-schema-registry-described-beside-the-reader-s-types.md)):
the schema registry, `atomos_config::schema::registry`, which the JSON
Schema of each file ([a machine's](machine.schema.json), [the
project's](project.schema.json)) comes from too. Beside each type the
reader reads a block into stands its description in Rust -- each field's
key, kind, help and what its absence means, of the rulebook's classes, and
for a choice what atomos recommends -- built by one const that destructures
the type, so that a field without a description does not compile; the value
a field holds is its type's own. The registry's test
(`crates/atomos-config/tests/registry`) holds this page's part below to the
registry byte for byte; a change of the reader is written here again with
`ATOMOS_BLESS=1`, never by hand. A type read from text that neither file's
root reaches is refused by the conformance rule of CONTRIBUTING §11c.

Since the owner's decision of 2026-12-17 (Q-518, [decision
0100](../decisions/0100-no-implicit-choices.md)) absence means nothing,
never something, and since M3.54 the reader holds it: a choice is written
where it applies, and `validate` refuses every one missing at once as
`choice-not-written`, each with the line to copy and what atomos
recommends; the fields the rulebook names as removed are refused at their
line.

The kinds, in short:

| Kind | Holds | Absent means |
| --- | --- | --- |
| identity | the name an entry is known and referred to by | refused: nothing names it otherwise |
| fact | what atomos cannot know: the world, the operator's accounts and wiring | what atomos derives of it from the rest of the project, where it can (D8); else the conservative assumption where there is one (D5); else refused (D4) |
| choice | what two competent operators who know the same facts would rightly write differently | refused where it applies, `choice-not-written`, with the line atomos recommends (D7) |
| standard | the best answer whatever the purpose: a norm, an RFC, a measurement | the standard; written only to depart from it, and the standard itself written is turned away (D6) |
| consequence | what follows from other fields | the derivation, which `atomos validate` prints (D8) |
| opening | who reaches what | nothing is reached |
| narrowing | a limit on what its own entry opens | no limit on that entry alone (D3) |
| tool | the tool's own behaviour, which shapes no machine | atomos's own limit, said wherever it acts |
| list | entries of one noun | none |
| feature | a block that turns something on | the feature off |
| part | a block for what every machine has, written or not | the part as the standard has it, and what follows from the files; refused where a choice of it applies |
| record | what atomos's own commands write and sign | never written by hand |
| removed | a key the language once had, whose function left it (Q-331) | nothing; written, it is refused at its line, naming the decision that took it and what follows it |

A section for each file a person writes, and paths as that file writes
them, in the reader's order: a list's entries share their list's path
(`pools.datasets.path` is the path of every dataset of every pool), a
project file's fields are named as it writes them (`sites.timezone`), a
machine file's as it does (`networks.socket`), and a path both write --
`tests.on`, `variables` -- is a row of each. The value column names the
rulebook's value a field holds ([Values](rules.md#values)): its words where
it is one of a closed set, `block` where it holds others.

<!-- Generated from the schema registry (decision 0320): ATOMOS_BLESS=1 writes it again, never by hand. -->

## A machine's file

| Field | Kind | Value | Absent |
| --- | --- | --- | --- |
| `description` | fact | text | none |
| `variables` | list | names to block | none |
| `variables.value` | fact | datum | none; one of `value`, `file` and `command` is written |
| `variables.file` | fact | text | none; one of `value`, `file` and `command` is written |
| `variables.command` | fact | list of text | none; one of `value`, `file` and `command` is written |
| `variables.working_directory` | fact | text | the file's own directory |
| `variables.timeout` | tool | limit | 60s |
| `variables.parse` | fact | `yaml` | none: the value is the text as it is |
| `keyboard` | choice | text | choice-not-written: on every machine; us is recommended |
| `locale` | choice | text | choice-not-written: on every machine; C.UTF-8 is recommended |
| `sleep` | choice | `allowed`, `never` | choice-not-written: on a machine that provides nothing; allowed is recommended; refused on one that provides something, which never sleeps |
| `packages` | fact | list of text | none |
| `files` | list | list of block | none |
| `files.from` | fact | text | Refused: what is copied; nothing else says it |
| `files.to` | fact | text | Refused: where it goes in the image; nothing else says it |
| `files.mode` | fact | text | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `files.owner` | fact | text | root |
| `files.group` | fact | text | root |
| `files.recursive` | fact | boolean | false, one file |
| `files.dot_files` | fact | boolean | none; beside `recursive: true`, which needs it, refused without |
| `files.replaces_atomos` | opening | boolean | none: nothing atomos writes is replaced |
| `users` | list | list of block | none |
| `users.name` | identity | text | Refused: the account's name |
| `users.groups` | opening | list of text | none: the account is let into no group's files or programs |
| `users.shell` | choice | text | choice-not-written: on a person's account; /bin/bash is recommended; refused on a service account, which has none |
| `users.service` | fact | boolean | Refused: a person's account or a program's, a fact; taken for a person's, an account had the more rights (decision 0100) |
| `networks` | list | list of block | none, and no network at all |
| `networks.network` | fact | text | Refused: which of the project's networks the machine is on |
| `networks.role` | fact | `consumer`, `provider` | consumer, the lesser: it joins the network and runs nothing on it (D5) |
| `networks.address` | fact | text | derived where atomos knows it -- a provider's is its range's first host; a single machine's on a network the project provides, from its name; a PPPoE session's, the session's -- and said among the decisions (D8); elsewhere `dhcp`, asked of the network |
| `networks.pppoe` | feature | block | none |
| `networks.pppoe.username` | fact | text | Refused: the account the provider issued; atomos cannot know it |
| `networks.pppoe.password` | fact | secret | Refused: the account's password, in the vault; atomos cannot know it |
| `networks.pppoe.authentication` | fact | `pap`, `chap`, `ms_chap_v2` | none: negotiated with the other end among the methods the cryptography standard keeps |
| `networks.socket` | fact | text | none, the installer's to bind |
| `networks.tagged` | fact | boolean | none; refused beside `socket`, which needs it |
| `networks.way_out` | fact | boolean | derived where the machine has one way out, and said (D8); refused where it has several: which it goes out by, only the operator knows |
| `networks.gateway` | fact | text | none |
| `networks.priority` | fact | count | none; refused on each of several ways out, which need it |
| `bonds` | list | list of block | none |
| `bonds.name` | identity | text | Refused: how a network's `socket` names the bond |
| `bonds.mode` | fact | `lacp`, `active-backup`, `balance-rr`, `balance-xor`, `balance-tlb`, `balance-alb` | Refused: what the switch the bond is plugged into is set to, a fact atomos does not guess -- a bond whose mode the switch does not share never comes up (decision 0100) |
| `bonds.sockets` | fact | list of text | Refused: which sockets the bond bundles; atomos cannot know the machine's wiring |
| `hardware` | fact | list of `amd_graphics`, `intel_graphics`, `nvidia_graphics`, `audio`, `wifi` | none: the Debian standard and no more |
| `dns` | feature | block | none: the machine resolves what it does not serve itself, from the root; refused on a machine that serves a network and has a way out, which needs resolvers to forward to |
| `dns.upstream` | fact | list of text | Refused: which resolvers; `dns` written is written for them, and atomos cannot know whose the operator trusts |
| `dns.dnssec` | standard | boolean | true, the standard: every answer checked against the root's keys; written only as `false`, which passes answers on unchecked (`dns-without-dnssec`); `true` written states nothing, and is turned away |
| `dns.tls_name` | fact | text | derived where every resolver `upstream` names is one atomos knows -- Quad9's, Cloudflare's, DNS4EU's, Google's -- and all prove one name; refused where atomos knows not every one (D4, M3.55); `none` asks in the clear (`dns-in-the-clear`) |
| `dns.allowances` | list | list of block | none: every name a threat feed lists is refused, but those the machine and atomos need and those the project lets through (decision 0089) |
| `dns.allowances.name` | identity | text | Refused: the name let through, with every name below it, on every machine the block is written for |
| `dns.allowances.because` | fact | text | Refused: why the name is safe; a name a security list blocks is let through only for a reason somebody can read later |
| `dns.allowances.networks` | narrowing | list of text | every network the machine serves; in the project's block, every client of every machine |
| `dns.allowances.client_groups` | removed | none | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `dns.feeds_key` | removed | none | none: refused wherever it is written: a keyed feed's key is its entry's `key` in the project's `threats` (Q-518, decision 0100) |
| `firewall` | part | block | nothing is permitted |
| `firewall.client_groups` | removed | none | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `firewall.routes` | list | list of block | nothing |
| `firewall.routes.from` | fact | text | Refused: where the route starts; a route from anywhere would open everything |
| `firewall.routes.to` | fact | text | Refused: where the route goes; a route to anywhere would open everything |
| `firewall.routes.client_groups` | removed | none | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `firewall.routes.ports` | narrowing | list of text | every port |
| `firewall.routes.rate` | narrowing | rate | none, not held |
| `firewall.routes.upload` | narrowing | rate | none, not held |
| `firewall.routes.download` | narrowing | rate | none, not held |
| `tests` | list | list of block | none |
| `tests.name` | identity | text | Refused: the test's name, which its claim carries |
| `tests.command` | fact | program | none: a kind of test, one of which each test writes |
| `tests.file` | fact | text | none: a kind of test, one of which each test writes |
| `tests.directory` | fact | text | none: a kind of test, one of which each test writes |
| `tests.mount` | fact | text | none: a kind of test, one of which each test writes |
| `tests.unit` | fact | text | none: a kind of test, one of which each test writes |
| `tests.process` | fact | text | none: a kind of test, one of which each test writes |
| `tests.sysctl` | fact | text | none: a kind of test, one of which each test writes |
| `tests.kernel` | fact | text | none: a kind of test, one of which each test writes |
| `tests.user` | fact | text | none: a kind of test, one of which each test writes |
| `tests.group` | fact | text | none: a kind of test, one of which each test writes |
| `tests.package` | fact | text | none: a kind of test, one of which each test writes |
| `tests.link` | fact | text | none: a kind of test, one of which each test writes |
| `tests.listening` | fact | text | none: a kind of test, one of which each test writes |
| `tests.memory` | fact | size | none: a kind of test, one of which each test writes |
| `tests.disk` | fact | text | none: a kind of test, one of which each test writes |
| `tests.port` | fact | text | none: a kind of test, one of which each test writes |
| `tests.route` | fact | text | none: a kind of test, one of which each test writes |
| `tests.ping` | fact | text | none: a kind of test, one of which each test writes |
| `tests.resolves` | fact | text | none: a kind of test, one of which each test writes |
| `tests.http` | fact | text | none: a kind of test, one of which each test writes |
| `tests.tls` | fact | text | none: a kind of test, one of which each test writes |
| `tests.ntp` | fact | text | none: a kind of test, one of which each test writes |
| `tests.dhcp` | fact | text | none: a kind of test, one of which each test writes |
| `tests.reachable` | fact | list of text | none: a kind of test, one of which each test writes |
| `tests.encrypted` | fact | text | none: a kind of test, one of which each test writes |
| `tests.audit` | fact | text | none: a kind of test, one of which each test writes |
| `tests.latency` | fact | text | none: a kind of test, one of which each test writes |
| `tests.postgres` | removed | none | none: refused wherever it is written -- the query of a machine's own PostgreSQL went with the native module (Q-362) |
| `tests.logged_by` | fact | text | none: what a command prints is what the test asks; beside `command`, the unit that logs a line holding `contains` after it, refused without `contains` |
| `tests.contains` | fact | text | none: whatever the answer holds |
| `tests.value` | fact | text | none; beside `sysctl`, which needs it, refused without |
| `tests.version` | fact | text | none: any version installed |
| `tests.to` | fact | text | none; beside `link`, which needs it, refused without |
| `tests.free` | fact | size | none; beside `disk`, which needs it, refused without |
| `tests.within` | fact | duration | none; beside `latency`, which needs it, refused without |
| `tests.from` | fact | text | none; with a kind asked from outside, which needs it, refused without |
| `tests.by` | fact | text | none: the test is asked as a client of `from` asks |
| `tests.network` | fact | text | on `from` |
| `tests.address` | fact | text | none: any address it is answered with |
| `tests.authenticated` | fact | boolean | false: any answer, authenticated or not |
| `tests.status` | fact | count | 200 |
| `tests.holds` | fact | boolean | true |
| `tests.timeout` | tool | duration | 10s |
| `tests.on` | fact | text | none: the test is of the machine whose file writes it |
| `tests.files` | list | list of block | none: the test places no file |
| `tests.files.from` | fact | text | Refused: the file the test places; nothing else says it |
| `tests.files.to` | fact | text | Refused: where the test places it; nothing else says it |
| `tests.files.mode` | fact | text | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `tests.files.owner` | fact | text | root |
| `kiosk` | feature | block | nothing |
| `kiosk.user` | fact | text | Refused: the account the kiosk runs as; never guessed, and never root |
| `kiosk.url` | fact | text | none; one of `url` and `command` is written |
| `kiosk.command` | fact | program | none; one of `url` and `command` is written |
| `kiosk.allow` | opening | list of text | none |
| `kiosk.deny` | narrowing | list of text | none |
| `kiosk.display` | fact | `graphical`, `text` | graphical beside `url`, which a page is shown on, and written there refused; refused where not written beside `command`, as what a program draws on is a fact of the program (D4) |
| `desktop` | feature | block | nothing |
| `desktop.users` | fact | list of text | Refused: the people who sit at the machine, persons `users` declares; nobody is guessed to, and a session for nobody is refused |
| `ssh` | feature | block | none, and SSH off |
| `ssh.reachable_from` | opening | list of text | none, and nothing reaches SSH -- an `ssh` block nothing reaches, refused as one that does nothing |
| `ssh.users` | list | list of block | Refused: who logs in; SSH that lets nobody in is SSH off |
| `ssh.users.user` | fact | text | Refused: which account is let in |
| `ssh.users.keys` | fact | list of text | Refused: its public keys, or `generate`; SSH is by key alone, and atomos cannot know a person's |
| `dyndns` | feature | block | none |
| `dyndns.dyndns2` | fact | text | none; one of `dyndns2` and `rfc2136` is written |
| `dyndns.rfc2136` | fact | text | none; one of `dyndns2` and `rfc2136` is written |
| `dyndns.username` | fact | text | none; beside `dyndns2`, which needs it, refused without |
| `dyndns.password` | fact | secret | none; beside `dyndns2`, which needs it, refused without |
| `dyndns.key_name` | fact | text | none; beside `rfc2136`, which needs it, refused without |
| `dyndns.key` | fact | secret | none; beside `rfc2136`, which needs it, refused without |
| `dyndns.address_from` | fact | text | the exposed network's own address |
| `dyndns.every` | removed | none | none: refused wherever it is written: the domain is asked about every five minutes, a bound of the standard (Q-518, decision 0100) |
| `postgres` | removed | none | none: refused wherever it is written -- PostgreSQL runs only through `CloudNativePG` in k3s (Q-362, the owner's decision of 2026-12-16; roadmap M5.9), and the native module is removed |
| `services` | list | list of block | none |
| `services.name` | identity | text | Refused: the service's name, its unit's |
| `services.package` | fact | text | none |
| `services.command` | fact | program | Refused: the program it runs; nothing else says it |
| `services.ports` | opening | list of text | none: the service answers nobody |
| `services.reachable_from` | opening | list of text | none |
| `services.countries` | narrowing | list of text | the whole internet: a service is reached from every country the networks it names reach it from |
| `services.reads` | fact | list of text | none |
| `vault` | feature | block | none; refused where anything needs a vault -- a secret referenced, SSH's host key on a pool, an encrypted pool, the backup's keys -- as no way it opens is safe to guess while the TPM's opens nothing at boot (M8.4) |
| `vault.unlock` | choice | `passphrase`, `tpm`, `hypervisor` | Refused: choice-not-written: the block's one field: `vault` written says how it opens |
| `pools` | list | list of block | none, and a stateless machine |
| `pools.name` | identity | text | Refused: the pool's name, which the installer and the settings name it by |
| `pools.disks` | fact | count | Refused: how many disks; a wrong count silently changes what the pool keeps (D4) |
| `pools.mirrored` | standard | boolean | true, the standard: its disks keep each other's copy |
| `pools.encrypted` | standard | boolean | false, until the vault opens at boot by a TPM and encryption is the standard (M8.4) |
| `pools.external` | fact | boolean | false |
| `pools.datasets` | list | list of block | none |
| `pools.datasets.name` | identity | text | Refused: the dataset's name, `<pool>/<name>` |
| `pools.datasets.path` | fact | text | Refused: where it is mounted; nothing else says it |
| `pools.capacity` | fact | size | none; on a virtual machine, refused: the room its partition offers, which only the operator knows the machine will need; written nowhere else |
| `pools.holds` | fact | `backups`, `state` | nothing but its datasets; `backups` makes its machine the backup hub of its site, which pulls every single machine there with a pool (Q-454) |
| `mounts` | list | list of block | none |
| `mounts.path` | fact | text | Refused: where the filesystem is mounted; nothing else says it |
| `mounts.uuid` | fact | text | none; one of `uuid` and `label` is written |
| `mounts.label` | fact | text | none; one of `uuid` and `label` is written |
| `mounts.subvolume` | fact | text | its top |
| `journal` | part | block | choice-not-written: on every machine, which writes its `keep`; the journal itself is kept on the pool that holds the state, or in memory |
| `journal.keep` | choice | duration | Refused: choice-not-written: on every machine, the block's one field; 90d is recommended |
| `journal.size` | removed | none | none: refused wherever it is written: a tenth of the pool, at most 4 GiB, is the standard's bound (Q-518, decision 0100) |
| `file_cache` | choice | share | choice-not-written: on every machine with a pool, the share of the memory ZFS's file cache may take; 50% is recommended; refused on a machine without one |
| `target` | choice | `installation`, `vm` | choice-not-written: on every machine; installation is recommended |
| `updates` | feature | block | choice-not-written: on a single machine on the project's networks where it admits an administrator, who could sign a version -- its `reachable_from`; nothing elsewhere; refused where the project admits none, and naming a network on a class |
| `updates.reachable_from` | opening | list of text | Refused: the block's one field: `updates` written says where its receiver answers; written empty, nowhere, and versions reach the machine by stick alone (`updates-by-stick-alone`) |
| `acknowledge` | list | list of block | none |
| `acknowledge.warning` | identity | text | Refused: the warning acknowledged; an acknowledgement of nothing says nothing |
| `acknowledge.subject` | fact | text | none, where its warning is raised once at most, and refused there; refused where its warning is raised once for each pool, network, account, administrator, limit or thing the internet reaches: which of its findings the acknowledgement answers, as the warning's page names it (decision 0154) |
| `acknowledge.because` | fact | text | Refused: why the machine is right anyway; an acknowledgement without a reason is a dismissal |

## The project file

| Field | Kind | Value | Absent |
| --- | --- | --- | --- |
| `name` | identity | text | Refused: what the file builds; nothing names it otherwise |
| `description` | fact | text | none |
| `variables` | list | names to block | none |
| `variables.value` | fact | datum | none; one of `value`, `file` and `command` is written |
| `variables.file` | fact | text | none; one of `value`, `file` and `command` is written |
| `variables.command` | fact | list of text | none; one of `value`, `file` and `command` is written |
| `variables.working_directory` | fact | text | the file's own directory |
| `variables.timeout` | tool | limit | 60s |
| `variables.parse` | fact | `yaml` | none: the value is the text as it is |
| `domain` | fact | text | none |
| `sites` | list | list of block | choice-not-written: a project writes its sites, each its clock |
| `sites.name` | identity | text | Refused: the site's name, which a machine's `site` names |
| `sites.timezone` | fact | text | Refused: the site's clock, the one thing a site is for |
| `sites.country` | fact | text | derived from the timezone where tzdata names it one country's alone, else 00, the world domain; refused where a machine at the site has a radio and the zone is several countries' (D4) |
| `sites.position` | feature | block | none: the project keeps no position of the site for managing its machines; an application's position never comes from it either way (decision 0201, amended 2026-12-22) |
| `sites.position.latitude` | fact | degrees | Refused: where the site or the room is, degrees north on WGS 84; atomos cannot know it |
| `sites.position.longitude` | fact | degrees | Refused: where the site or the room is, degrees east on WGS 84; atomos cannot know it |
| `sites.position.radius` | fact | distance | Refused: how far from the point the site's or the room's machines are; a position without it would claim a certainty nobody has |
| `sites.rooms` | list | list of block | none |
| `sites.rooms.name` | identity | text | Refused: the room's name, which a machine's `room` names |
| `sites.rooms.position` | feature | block | none: the project keeps no position of the room; an application's position never comes from it either way (decision 0201, amended 2026-12-22) |
| `sites.rooms.position.latitude` | fact | degrees | Refused: where the site or the room is, degrees north on WGS 84; atomos cannot know it |
| `sites.rooms.position.longitude` | fact | degrees | Refused: where the site or the room is, degrees east on WGS 84; atomos cannot know it |
| `sites.rooms.position.radius` | fact | distance | Refused: how far from the point the site's or the room's machines are; a position without it would claim a certainty nobody has |
| `sites.people` | fact | count | none is assumed: `atomos validate` refuses a site without it, all at once with the line to copy -- how many people work from the site is a fact only the project knows, the headcount the continuity model weighs an outage by (decision 0084, decision 0154) |
| `networks` | list | list of block | none, and no network at all |
| `networks.name` | identity | text | Refused: the network's name, its interface's |
| `networks.range` | fact | text | none, where somebody else runs it and hands out an address on it |
| `networks.internet` | fact | `none`, `outbound`, `exposed` | none, where a machine of the project provides the network; where none does, refused: only its provider knows, and `none` would be the less careful answer (D5) |
| `networks.vlan` | fact | count | none |
| `networks.subdomain` | consequence | text | the network's name, where its provider hands addresses out (decision 0076); none where it hands none out |
| `networks.isolation` | standard | `none`, `clients` | none: its clients reach each other through its provider |
| `networks.rate` | narrowing | rate | none, not held |
| `networks.upload` | narrowing | rate | none, not held |
| `networks.download` | narrowing | rate | none, not held |
| `networks.connections` | part | block | 8192 at once and 256 new a second, what every client may |
| `networks.connections.concurrent` | standard | count | 8192, a sixteenth of the connection table |
| `networks.connections.new` | standard | rate | 256/s, four seconds' worth at once |
| `networks.dhcp` | opening | text | none, and nothing handed out |
| `networks.wifi` | feature | block | none |
| `networks.wifi.ssid` | fact | text | Refused: the radio network's name; atomos cannot know it |
| `networks.wifi.passphrase` | fact | secret | Refused: the radio network's key, in the vault; atomos cannot know it |
| `networks.wireguard` | feature | block | none |
| `networks.wireguard.port` | fact | count | 51820, `WireGuard`'s own: the UDP port a router in front of the provider forwards |
| `networks.wireguard.peers` | list | list of block | Refused: a tunnel's devices; a tunnel to nobody is no tunnel |
| `networks.wireguard.peers.name` | identity | text | Refused: the device's name, which the files made for it carry |
| `networks.wireguard.peers.address` | fact | text | Refused: the device's address in the tunnel |
| `networks.wireguard.peers.key` | fact | text | Refused: its public key, or `generate`: which of the two is the operator's to say |
| `networks.wireguard.peers.tunnel` | choice | `split`, `full` | choice-not-written: on every peer; split is recommended |
| `machines` | list | list of block | Refused: a project of no machine builds nothing |
| `machines.name` | identity | text | Refused: the machine's name, its host name and its file's |
| `machines.file` | fact | text | `<name>.atomos.yaml`, the file named after the machine |
| `machines.site` | fact | text | the project's one site; refused where it has several |
| `machines.room` | fact | text | none: the machine is in no particular room of its site, its failure domain the site's; refused where its site has no room of the name (decision 0201) |
| `machines.instances` | fact | `one`, `many`, `pair` | Refused: `one`, `many` or `pair` -- a router pair, two machines `<name>-a` and `<name>-b` from one file (Q-378, decision 0128), read and assembled but refused where it would be built until roadmap M21.11; a member's name may be no other machine's or network's, the pair provides only networks with a `range`, and its virtual address lies outside the `dhcp` run and is no other machine's: a wrong guess silently clones one identity or renames a server (D4) |
| `acknowledge` | list | list of block | none |
| `acknowledge.warning` | identity | text | Refused: the warning acknowledged; an acknowledgement of nothing says nothing |
| `acknowledge.subject` | fact | text | none, where its warning is raised once at most, and refused there; refused where its warning is raised once for each pool, network, account, administrator, limit or thing the internet reaches: which of its findings the acknowledgement answers, as the warning's page names it (decision 0154) |
| `acknowledge.because` | fact | text | Refused: why the machine is right anyway; an acknowledgement without a reason is a dismissal |
| `tests` | list | list of block | none |
| `tests.name` | identity | text | Refused: the test's name, which its claim carries |
| `tests.command` | fact | program | none: a kind of test, one of which each test writes |
| `tests.file` | fact | text | none: a kind of test, one of which each test writes |
| `tests.directory` | fact | text | none: a kind of test, one of which each test writes |
| `tests.mount` | fact | text | none: a kind of test, one of which each test writes |
| `tests.unit` | fact | text | none: a kind of test, one of which each test writes |
| `tests.process` | fact | text | none: a kind of test, one of which each test writes |
| `tests.sysctl` | fact | text | none: a kind of test, one of which each test writes |
| `tests.kernel` | fact | text | none: a kind of test, one of which each test writes |
| `tests.user` | fact | text | none: a kind of test, one of which each test writes |
| `tests.group` | fact | text | none: a kind of test, one of which each test writes |
| `tests.package` | fact | text | none: a kind of test, one of which each test writes |
| `tests.link` | fact | text | none: a kind of test, one of which each test writes |
| `tests.listening` | fact | text | none: a kind of test, one of which each test writes |
| `tests.memory` | fact | size | none: a kind of test, one of which each test writes |
| `tests.disk` | fact | text | none: a kind of test, one of which each test writes |
| `tests.port` | fact | text | none: a kind of test, one of which each test writes |
| `tests.route` | fact | text | none: a kind of test, one of which each test writes |
| `tests.ping` | fact | text | none: a kind of test, one of which each test writes |
| `tests.resolves` | fact | text | none: a kind of test, one of which each test writes |
| `tests.http` | fact | text | none: a kind of test, one of which each test writes |
| `tests.tls` | fact | text | none: a kind of test, one of which each test writes |
| `tests.ntp` | fact | text | none: a kind of test, one of which each test writes |
| `tests.dhcp` | fact | text | none: a kind of test, one of which each test writes |
| `tests.reachable` | fact | list of text | none: a kind of test, one of which each test writes |
| `tests.encrypted` | fact | text | none: a kind of test, one of which each test writes |
| `tests.audit` | fact | text | none: a kind of test, one of which each test writes |
| `tests.latency` | fact | text | none: a kind of test, one of which each test writes |
| `tests.postgres` | removed | none | none: refused wherever it is written -- the query of a machine's own PostgreSQL went with the native module (Q-362) |
| `tests.logged_by` | fact | text | none: what a command prints is what the test asks; beside `command`, the unit that logs a line holding `contains` after it, refused without `contains` |
| `tests.contains` | fact | text | none: whatever the answer holds |
| `tests.value` | fact | text | none; beside `sysctl`, which needs it, refused without |
| `tests.version` | fact | text | none: any version installed |
| `tests.to` | fact | text | none; beside `link`, which needs it, refused without |
| `tests.free` | fact | size | none; beside `disk`, which needs it, refused without |
| `tests.within` | fact | duration | none; beside `latency`, which needs it, refused without |
| `tests.from` | fact | text | none; with a kind asked from outside, which needs it, refused without |
| `tests.by` | fact | text | none: the test is asked as a client of `from` asks |
| `tests.network` | fact | text | on `from` |
| `tests.address` | fact | text | none: any address it is answered with |
| `tests.authenticated` | fact | boolean | false: any answer, authenticated or not |
| `tests.status` | fact | count | 200 |
| `tests.holds` | fact | boolean | true |
| `tests.timeout` | tool | duration | 10s |
| `tests.on` | fact | text | none: the test is of the machine whose file writes it |
| `tests.files` | list | list of block | none: the test places no file |
| `tests.files.from` | fact | text | Refused: the file the test places; nothing else says it |
| `tests.files.to` | fact | text | Refused: where the test places it; nothing else says it |
| `tests.files.mode` | fact | text | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `tests.files.owner` | fact | text | root |
| `links` | list | list of block | none |
| `links.name` | identity | text | Refused: the link's own name, its interface's |
| `links.between` | fact | list of text | Refused: the two machines it joins |
| `links.port` | fact | count | 51820, `WireGuard`'s own: the UDP port a router in front of the end forwards |
| `backup` | part | block | choice-not-written: where a pool of the project holds its site's backups, its `every` and `keep`; nothing elsewhere |
| `backup.every` | choice | duration | choice-not-written: where a pool of the project holds its site's backups; 1d is recommended |
| `backup.keep` | choice | duration | choice-not-written: where a pool of the project holds its site's backups; 90d is recommended |
| `administrators` | record | list of block | none |
| `administrators.name` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.mail` | record | text | Refused: written by atomos's admin commands and signed by the admission; never by hand |
| `administrators.external` | record | boolean | false: staff, a person of the organisation's own; written by atomos's admin commands and signed by the admission |
| `administrators.key` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.created` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.expires` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.rights` | record | list of block | none, for a person who asked and is not admitted yet; Refused for an administrator: written by atomos's admin commands and signed by the admission |
| `administrators.rights.right` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.rights.machines` | record | list of text | every machine of the project, where `sites` is not written either |
| `administrators.rights.sites` | record | list of text | every machine of the project, where `machines` is not written either |
| `administrators.admitted` | record | block | none: the first administrator admits itself |
| `administrators.admitted.by` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.admitted.signature` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed` | record | list of block | none: never renewed |
| `administrators.renewed.key` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed.created` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed.expires` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed.signature` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery` | record | block | none, before `atomos admin init` makes the recovery key |
| `recovery.key` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.created` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.made` | record | block | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.made.by` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.made.signature` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used` | record | list of block | none: never used |
| `recovery.used.on` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.admitted` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.fingerprint` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.admission` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.signature` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.acknowledged` | record | block | not yet acknowledged |
| `recovery.used.acknowledged.by` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.acknowledged.because` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.acknowledged.signature` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated` | record | list of block | none: the first recovery key |
| `recovery.rotated.key` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.created` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.replaced` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.uses` | record | count | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.by` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.signature` | record | text | Refused: written by atomos's admin commands and signed; never by hand |
| `host_keys` | list | list of block | none: no machine is certified, and every client that trusts the project's SSH host authority refuses its key -- the project's machines, and each administrator's computer `atomos ssh trust` wrote for; a client without the authority asks about it, as OpenSSH's default does |
| `host_keys.machine` | fact | text | Refused: the single machine, or the pair's member, whose key it is |
| `host_keys.key` | fact | text | Refused: the machine's Ed25519 host key, as the machine made it; `atomos ssh admit` writes it, vouched for by its fingerprint on the machine's console (decision 0268) |
| `revoked_host_keys` | fact | list of text | none: no key revoked; `atomos ssh revoke` moves a machine's key here (decision 0268) |
| `passwords` | part | block | the standard, NIST SP 800-63B-4's, for every password a person of the project chooses: fifteen characters at least, up to 120 of all of Unicode in its normal form, no rule of composition, no expiry, the shipped list of compromised passwords and a growing wait after failures that never locks for good (decision 0270) |
| `passwords.minimum_length` | standard | count | Refused: the block's one field: `passwords` is written only to depart from the standard's fifteen, from 8 to 64, and below fifteen it is `passwords-below-standard`, right only where every login asks a second factor; fifteen written is turned away |
| `brake` | part | block | its defaults: atomos's limits for every class of security-critical acts, for one administrator and for the project (decision 0097) |
| `brake.administrator_grants` | standard | list of rate | `[3/h, 5/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.administrator_removals` | standard | list of rate | `[5/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.publications` | standard | list of rate | `[5/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.device_admissions` | standard | list of rate | `[50/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.device_locks` | standard | list of rate | `[50/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.certificate_revocations` | standard | list of rate | `[20/h, 50/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.shell_access` | standard | list of rate | `[20/h, 50/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.secret_reads` | standard | list of rate | `[50/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.secret_changes` | standard | list of rate | `[20/h, 50/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.deletions` | standard | list of rate | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.backup_reductions` | standard | list of rate | `[2/h, 3/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.weakenings` | standard | list of rate | `[5/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.identity_changes` | standard | list of rate | `[50/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.containment` | standard | list of rate | `[5/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project` | part | block | its defaults: every administrator together may make twice what one administrator may |
| `brake.project.administrator_grants` | standard | list of rate | `[6/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.administrator_removals` | standard | list of rate | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.publications` | standard | list of rate | `[10/h, 40/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.device_admissions` | standard | list of rate | `[100/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.device_locks` | standard | list of rate | `[100/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.certificate_revocations` | standard | list of rate | `[40/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.shell_access` | standard | list of rate | `[40/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.secret_reads` | standard | list of rate | `[100/h, 400/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.secret_changes` | standard | list of rate | `[40/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.deletions` | standard | list of rate | `[20/h, 40/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.backup_reductions` | standard | list of rate | `[4/h, 6/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.weakenings` | standard | list of rate | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.identity_changes` | standard | list of rate | `[100/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.containment` | standard | list of rate | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `use` | removed | none | none: refused wherever it is written: the feeds a project takes, under their terms, are its `threats` (Q-496, Q-518, decision 0100) |
| `dns` | part | block | none: no name let through |
| `dns.allowances` | list | list of block | none |
| `dns.allowances.name` | identity | text | Refused: the name let through, with every name below it, on every machine the block is written for |
| `dns.allowances.because` | fact | text | Refused: why the name is safe; a name a security list blocks is let through only for a reason somebody can read later |
| `dns.allowances.networks` | narrowing | list of text | every network the machine serves; in the project's block, every client of every machine |
| `dns.allowances.client_groups` | removed | none | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `dns.threat_protection` | removed | none | none: refused wherever it is written: the feeds a machine that asks upstream takes are the project's `threats` (Q-518, decision 0100) |
| `time` | part | block | choice-not-written: where a machine of the project reaches the internet, its `servers`; nothing elsewhere |
| `time.servers` | choice | list of text | choice-not-written: where a machine of the project reaches the internet; PTB's and Netnod's, over NTS, are recommended |
| `threats` | list | list of block | choice-not-written: where a machine of the project resolves upstream or forwards for others; the free feeds are recommended, and one left out is `threat-feed-left-out`; refused where no machine would take one |
| `threats.feed` | identity | text | Refused: the feed, by its word in the catalogue |
| `threats.key` | fact | secret | none, for a free feed, where it is refused; refused where not written beside a feed published under a key |
| `proprietary` | choice | boolean | choice-not-written: in every project, whether its images take processor microcode, non-free firmware and codecs under patent pools; `true` is recommended, and `false` is `proprietary-left-out` wherever a machine would take any of it, which names what stays: Mesa's Vulkan Video decoders |
| `location` | part | block | choice-not-written: where a machine of the project has a desktop session, its `lookup`; refused where none has (decision 0201) |
| `location.lookup` | choice | `beacondb`, `google`, `none` | choice-not-written: where a machine of the project has a desktop session, whom it asks the position of the access points around it and of its public address; `beacondb` is recommended, `google` is `location-on-google-maps-only` |
| `location.key` | fact | secret | none, beside `beacondb` or `none`, where it is refused; refused where not written beside `google`, which is asked with the project's own key |
| `cache` | part | block | its defaults: no cap |
| `cache.size` | narrowing | size | none: reachability alone decides what the build machine's cache keeps -- what an image, a project or a record still uses, and nothing else. A size bounds what this project's roots alone reach, never what another project uses as well |
| `telemetry` | feature | block | none: no machine ships its journal |
| `telemetry.to` | fact | text | Refused: the receiver every machine of the project ships its journal to, `https://` with a domain (decision 0122); atomos cannot know where it is |
| `firewall` | removed | none | none: refused wherever it is written: the threat feeds a machine that forwards takes are the project's `threats` (Q-518, decision 0100) |

<!-- End of the generated part. -->
