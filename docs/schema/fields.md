# Every field: its kind, and what its absence means

Each field a file can write is of one kind, and its kind decides what
leaving it out means ([the rulebook, "Defaults and absence"](rules.md#defaults-and-absence)).
This is the table of them all: one row per field, as the schema reads it,
with its kind and what a file that does not write it gets. A row that says
**Refused** is a field that has to be written, and says why: only what
atomos can neither know, derive nor guess safely is (D4).

**This table is the reader as it stands, not yet the rulebook.** Since the
owner's decision of 2026-12-17 (Q-518, [decision 0100](../decisions/0100-no-implicit-choices.md))
absence means nothing, never something: a choice is written where it
applies, and what a row below calls a choice's or a tuning's default is
the value the reader still fills in and `validate` prints -- what the
rulebook now calls its recommendation. M3.54 makes the choices required
and removes the fields the rulebook names as removed; M3.59 generates this
page from the schema, and the kinds below give way to the rulebook's.

The contract stage holds the table to the schema (`ci/field-kinds.py`),
and fails on each of these -- refusing a table broken each way before it is
trusted with this one:

- a field without its row in its file's section, a row without its field,
  or the rows out of the schema's order;
- a kind the rules do not have, or a container's kind for a value;
- a required field whose row does not begin `Refused:` and say why, or a
  field with a default whose row begins with a refusal, in any case;
- a removed key that is required, or whose row does not say it is refused
  wherever it is written, and why;
- an identity that is not required;
- a `choice`, `derived`, `narrowing`, `tuning` or `opening` field required,
  but as the one field of its block (D4);
- a required field of a `settings` block, whose fields all have defaults;
- a `choice`, `derived`, `narrowing` or `tuning` field whose absence is
  refused anywhere: one atomos cannot always answer is a fact
  (`machines.site`, refused where there are several sites); an opening's
  absence is that nothing is reached, and where that leaves its block doing
  nothing, the block is refused (§11b), as its row says;
- one leaf name of two kinds, across both files (N1): a leaf that holds
  others in one place and a value in another, or two kinds of value -- an
  opening and its narrowing one kind, the two sides of who reaches what.
  Apart are a record, as no person writes one; a test's kind key, which
  names the property the test asks of (`tests.dhcp`) rather than setting it
  (`networks.dhcp`); and a reference named, by P3, for the list it refers
  to in a block that encloses it (an allowance's `networks`, the names of
  the file's `networks`).

The kinds, in short:

| Kind | Holds | Absent means |
| --- | --- | --- |
| identity | the name an entry is known and referred to by | refused: nothing names it otherwise |
| fact | what atomos cannot know: the world, the operator's accounts and wiring | what atomos derives of it from the rest of the project, where it can (D8); else the conservative assumption where there is one (D5); else refused (D4) |
| choice | a setting with a safe answer | the safe answer (D2) |
| opening | who reaches what | nothing is reached |
| narrowing | a limit on what its own entry opens | no limit on that entry alone (D3) |
| derived | what follows from other fields | the derivation, which `atomos validate` prints (D8) |
| tuning | a measure atomos has a value for | atomos's value; never required |
| list | entries of one noun | none |
| feature | a block that turns something on | the feature off |
| settings | a block of settings that all have defaults | every default |
| record | what atomos's own commands write and sign | never written by hand |
| removed | a key the language once had, whose function left it (Q-331) | nothing; written, it is refused at its line, naming the decision that took it and what follows it |

A section for each file a person writes, and paths as that file writes
them: a list's entries share their list's path (`pools.datasets.path` is
the path of every dataset of every pool), a project file's fields are named
as it writes them (`sites.timezone`), a machine file's as it does
(`networks.socket`), and a path both write -- `tests.on`, `variables` -- is a
row of each.

## A machine's file

| Field | Kind | Absent |
| --- | --- | --- |
| `acknowledge` | list | none |
| `acknowledge.because` | fact | Refused: why the machine is right anyway; an acknowledgement without a reason is a dismissal |
| `acknowledge.warning` | identity | Refused: the warning acknowledged; an acknowledgement of nothing says nothing |
| `bonds` | list | none |
| `bonds.mode` | fact | lacp: what the switch the bond is plugged into is set to |
| `bonds.name` | identity | Refused: how a network's `socket` names the bond |
| `bonds.sockets` | fact | Refused: which sockets the bond bundles; atomos cannot know the machine's wiring |
| `description` | fact | none |
| `dns` | feature | none: the machine resolves what it does not serve itself, from the root; refused on a machine that serves a network and has a way out, which needs resolvers to forward to |
| `dns.allowances` | list | none: every name a threat feed lists is refused, but those the machine and atomos need and those the project lets through (decision 0089) |
| `dns.allowances.because` | fact | Refused: why the name is safe; a name a security list blocks is let through only for a reason somebody can read later |
| `dns.allowances.client_groups` | removed | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `dns.allowances.name` | identity | Refused: the name let through, with every name below it |
| `dns.allowances.networks` | narrowing | every network the machine serves |
| `dns.dnssec` | choice | true |
| `dns.feeds_key` | fact | none: the feeds that need no key alone, Feodo Tracker |
| `dns.tls_name` | choice | none, asked in the clear on port 53 |
| `dns.upstream` | fact | Refused: which resolvers; `dns` written is written for them, and atomos cannot know whose the operator trusts |
| `dyndns` | feature | none |
| `dyndns.address_from` | fact | the exposed network's own address |
| `dyndns.dyndns2` | fact | none; one of `dyndns2` and `rfc2136` is written |
| `dyndns.every` | tuning | 5min |
| `dyndns.key` | fact | none; beside `rfc2136`, which needs it, refused without |
| `dyndns.key_name` | fact | none; beside `rfc2136`, which needs it, refused without |
| `dyndns.password` | fact | none; beside `dyndns2`, which needs it, refused without |
| `dyndns.rfc2136` | fact | none; one of `dyndns2` and `rfc2136` is written |
| `dyndns.username` | fact | none; beside `dyndns2`, which needs it, refused without |
| `files` | list | none |
| `files.dot_files` | fact | none; beside `recursive: true`, which needs it, refused without |
| `files.from` | fact | Refused: what is copied; nothing else says it |
| `files.group` | fact | root |
| `files.mode` | fact | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `files.owner` | fact | root |
| `files.recursive` | fact | false, one file |
| `files.replaces_atomos` | choice | false |
| `files.to` | fact | Refused: where it goes in the image; nothing else says it |
| `firewall` | settings | nothing is permitted |
| `firewall.client_groups` | removed | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `firewall.routes` | list | nothing |
| `firewall.routes.client_groups` | removed | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `firewall.routes.download` | tuning | none, not held |
| `firewall.routes.from` | fact | Refused: where the route starts; a route from anywhere would open everything |
| `firewall.routes.ports` | narrowing | every port |
| `firewall.routes.rate` | tuning | none, not held |
| `firewall.routes.to` | fact | Refused: where the route goes; a route to anywhere would open everything |
| `firewall.routes.upload` | tuning | none, not held |
| `hardware` | fact | none: the Debian standard and no more |
| `journal` | settings | its defaults |
| `journal.keep` | tuning | 90d |
| `journal.size` | tuning | journald's own share |
| `keyboard` | fact | us |
| `kiosk` | feature | nothing |
| `kiosk.allow` | opening | none |
| `kiosk.command` | fact | none; one of `url` and `command` is written |
| `kiosk.deny` | narrowing | none |
| `kiosk.display` | choice | graphical |
| `kiosk.url` | fact | none; one of `url` and `command` is written |
| `kiosk.user` | fact | Refused: the account the kiosk runs as; never guessed, and never root |
| `locale` | fact | C.UTF-8 |
| `mounts` | list | none |
| `mounts.label` | fact | none; one of `uuid` and `label` is written |
| `mounts.path` | fact | Refused: where the filesystem is mounted; nothing else says it |
| `mounts.subvolume` | fact | its top |
| `mounts.uuid` | fact | none; one of `uuid` and `label` is written |
| `networks` | list | none, and no network at all |
| `networks.address` | fact | derived where atomos knows it -- a provider's is its range's first host; a single machine's on a network the project provides, from its name; a PPPoE session's, the session's -- and said among the decisions (D8); elsewhere `dhcp`, asked of the network |
| `networks.gateway` | fact | none |
| `networks.network` | fact | Refused: which of the project's networks the machine is on |
| `networks.pppoe` | feature | none |
| `networks.pppoe.authentication` | fact | none: negotiated with the other end among the methods the cryptography standard keeps |
| `networks.pppoe.password` | fact | Refused: the account's password, in the vault; atomos cannot know it |
| `networks.pppoe.username` | fact | Refused: the account the provider issued; atomos cannot know it |
| `networks.priority` | fact | none; refused on each of several ways out, which need it |
| `networks.role` | choice | consumer, the lesser: it joins the network and runs nothing on it |
| `networks.socket` | fact | none, the installer's to bind |
| `networks.tagged` | fact | none; refused beside `socket`, which needs it |
| `networks.way_out` | fact | derived where the machine has one way out, and said (D8); refused where it has several: which it goes out by, only the operator knows |
| `outputs` | choice | uki, or qcow2 for a virtual machine |
| `packages` | fact | none |
| `pools` | list | none, and a stateless machine |
| `pools.capacity` | fact | none; on a virtual machine, refused: the room its partition offers, which only the operator knows the machine will need; written nowhere else |
| `pools.datasets` | list | none |
| `pools.datasets.name` | identity | Refused: the dataset's name, `<pool>/<name>` |
| `pools.datasets.path` | fact | Refused: where it is mounted; nothing else says it |
| `pools.disks` | fact | Refused: how many disks; a wrong count silently changes what the pool keeps (D4) |
| `pools.encrypted` | choice | false |
| `pools.external` | fact | false |
| `pools.holds` | fact | nothing but its datasets; `backups` makes its machine the backup hub of its site, which pulls every single machine there with a pool (Q-454) |
| `pools.mirrored` | choice | true |
| `pools.name` | identity | Refused: the pool's name, which the installer and the settings name it by |
| `postgres` | removed | none: refused wherever it is written -- PostgreSQL runs only through CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16; roadmap M5.9), and the native module is removed |
| `services` | list | none |
| `services.command` | fact | Refused: the program it runs; nothing else says it |
| `services.countries` | narrowing | the whole internet: a service is reached from every country the networks it names reach it from |
| `services.name` | identity | Refused: the service's name, its unit's |
| `services.package` | fact | none |
| `services.ports` | opening | none: the service answers nobody |
| `services.reachable_from` | opening | none |
| `services.reads` | fact | none |
| `sleep` | choice | allowed |
| `ssh` | feature | none, and SSH off |
| `ssh.reachable_from` | opening | none, and nothing reaches SSH -- an `ssh` block nothing reaches, refused as one that does nothing |
| `ssh.users` | list | Refused: who logs in; SSH that lets nobody in is SSH off |
| `ssh.users.keys` | fact | Refused: its public keys, or `generate`; SSH is by key alone, and atomos cannot know a person's |
| `ssh.users.user` | fact | Refused: which account is let in |
| `target` | fact | installation |
| `tests` | list | none |
| `tests.address` | fact | none: any address it is answered with |
| `tests.audit` | fact | none: a kind of test, one of which each test writes |
| `tests.authenticated` | fact | false: any answer, authenticated or not |
| `tests.by` | fact | none: the test is asked as a client of `from` asks |
| `tests.command` | fact | none: a kind of test, one of which each test writes |
| `tests.contains` | fact | none: whatever the answer holds |
| `tests.dhcp` | fact | none: a kind of test, one of which each test writes |
| `tests.directory` | fact | none: a kind of test, one of which each test writes |
| `tests.disk` | fact | none: a kind of test, one of which each test writes |
| `tests.encrypted` | fact | none: a kind of test, one of which each test writes |
| `tests.file` | fact | none: a kind of test, one of which each test writes |
| `tests.free` | fact | none; beside `disk`, which needs it, refused without |
| `tests.from` | fact | none; with a kind asked from outside, which needs it, refused without |
| `tests.group` | fact | none: a kind of test, one of which each test writes |
| `tests.holds` | fact | true |
| `tests.http` | fact | none: a kind of test, one of which each test writes |
| `tests.kernel` | fact | none: a kind of test, one of which each test writes |
| `tests.latency` | fact | none: a kind of test, one of which each test writes |
| `tests.link` | fact | none: a kind of test, one of which each test writes |
| `tests.listening` | fact | none: a kind of test, one of which each test writes |
| `tests.memory` | fact | none: a kind of test, one of which each test writes |
| `tests.mount` | fact | none: a kind of test, one of which each test writes |
| `tests.name` | identity | Refused: the test's name, which its claim carries |
| `tests.network` | fact | on `from` |
| `tests.ntp` | fact | none: a kind of test, one of which each test writes |
| `tests.on` | fact | none: the test is of the machine whose file writes it |
| `tests.package` | fact | none: a kind of test, one of which each test writes |
| `tests.ping` | fact | none: a kind of test, one of which each test writes |
| `tests.port` | fact | none: a kind of test, one of which each test writes |
| `tests.postgres` | removed | none: refused wherever it is written -- the query of a machine's own PostgreSQL went with the native module (Q-362) |
| `tests.process` | fact | none: a kind of test, one of which each test writes |
| `tests.reachable` | fact | none: a kind of test, one of which each test writes |
| `tests.resolves` | fact | none: a kind of test, one of which each test writes |
| `tests.route` | fact | none: a kind of test, one of which each test writes |
| `tests.status` | fact | 200 |
| `tests.sysctl` | fact | none: a kind of test, one of which each test writes |
| `tests.timeout` | tuning | 10s |
| `tests.tls` | fact | none: a kind of test, one of which each test writes |
| `tests.to` | fact | none; beside `link`, which needs it, refused without |
| `tests.unit` | fact | none: a kind of test, one of which each test writes |
| `tests.user` | fact | none: a kind of test, one of which each test writes |
| `tests.value` | fact | none; beside `sysctl`, which needs it, refused without |
| `tests.version` | fact | none: any version installed |
| `tests.within` | fact | none; beside `latency`, which needs it, refused without |
| `time` | settings | PTB's and Netnod's, over NTS |
| `time.servers` | choice | PTB's and Netnod's, over NTS |
| `updates` | feature | derived: the receiver answers on the networks the project runs that the machine is on, but one the internet reaches into or whose clients are kept apart -- the one opening atomos derives (decision 0098); refused where the project admits no administrator, who could sign a version, and naming a network on a class |
| `updates.reachable_from` | opening | Refused: the block's one field: `updates` written says where its receiver answers; written empty, nowhere, and versions reach the machine by stick alone (`updates-by-stick-alone`) |
| `users` | list | none |
| `users.groups` | opening | none: the account is let into no group's files or programs |
| `users.name` | identity | Refused: the account's name |
| `users.service` | fact | false |
| `users.shell` | fact | /bin/bash |
| `variables` | list | none |
| `variables.command` | fact | none; one of `value`, `file` and `command` is written |
| `variables.file` | fact | none; one of `value`, `file` and `command` is written |
| `variables.parse` | fact | none: the value is the text as it is |
| `variables.timeout` | tuning | 60s |
| `variables.value` | fact | none; one of `value`, `file` and `command` is written |
| `variables.working_directory` | fact | the file's own directory |
| `vault` | feature | none; refused where anything needs a vault -- a secret referenced, SSH's host key on a pool, an encrypted pool, the backup's keys -- as no way it opens is safe to guess while the TPM's opens nothing at boot (M8.4) |
| `vault.unlock` | choice | Refused: the block's one field: `vault` written says how it opens |

## The project file

| Field | Kind | Absent |
| --- | --- | --- |
| `acknowledge` | list | none |
| `acknowledge.because` | fact | Refused: why the machine is right anyway; an acknowledgement without a reason is a dismissal |
| `acknowledge.warning` | identity | Refused: the warning acknowledged; an acknowledgement of nothing says nothing |
| `administrators` | record | none |
| `administrators.admitted` | record | none: the first administrator admits itself |
| `administrators.admitted.by` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.admitted.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.created` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.expires` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.external` | record | false: staff, a person of the organisation's own; written by atomos's admin commands and signed by the admission |
| `administrators.key` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.mail` | record | Refused: written by atomos's admin commands and signed by the admission; never by hand |
| `administrators.name` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed` | record | none: never renewed |
| `administrators.renewed.created` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed.expires` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed.key` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.renewed.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.rights` | record | none, for a person who asked and is not admitted yet; Refused for an administrator: written by atomos's admin commands and signed by the admission |
| `administrators.rights.machines` | record | every machine of the project, where `sites` is not written either |
| `administrators.rights.right` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `administrators.rights.sites` | record | every machine of the project, where `machines` is not written either |
| `backup` | settings | a backup every day, kept 90 days, where a pool of the project holds the backups |
| `backup.every` | tuning | 1d |
| `backup.keep` | tuning | 90d |
| `brake` | settings | its defaults: atomos's limits for every class of security-critical acts, for one administrator and for the project (decision 0097) |
| `brake.administrator_grants` | tuning | `[3/h, 5/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.administrator_removals` | tuning | `[5/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.backup_reductions` | tuning | `[2/h, 3/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.certificate_revocations` | tuning | `[20/h, 50/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.containment` | tuning | `[5/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.deletions` | tuning | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.device_admissions` | tuning | `[50/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.device_locks` | tuning | `[50/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.identity_changes` | tuning | `[50/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project` | settings | its defaults: every administrator together may make twice what one administrator may |
| `brake.project.administrator_grants` | tuning | `[6/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.administrator_removals` | tuning | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.backup_reductions` | tuning | `[4/h, 6/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.certificate_revocations` | tuning | `[40/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.containment` | tuning | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.deletions` | tuning | `[20/h, 40/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.device_admissions` | tuning | `[100/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.device_locks` | tuning | `[100/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.identity_changes` | tuning | `[100/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.publications` | tuning | `[10/h, 40/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.secret_changes` | tuning | `[40/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.secret_reads` | tuning | `[100/h, 400/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.shell_access` | tuning | `[40/h, 100/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.project.weakenings` | tuning | `[10/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.publications` | tuning | `[5/h, 20/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.secret_changes` | tuning | `[20/h, 50/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.secret_reads` | tuning | `[50/h, 200/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.shell_access` | tuning | `[20/h, 50/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `brake.weakenings` | tuning | `[5/h, 10/d]`; a window written alone keeps the other's default, an hour's held to a day written below it |
| `cache` | settings | its defaults: no cap |
| `cache.size` | tuning | none: reachability alone decides what the build machine's cache keeps -- what an image, a project or a record still uses, and nothing else. A size bounds what this project's roots alone reach, never what another project uses as well |
| `description` | fact | none |
| `dns` | settings | its defaults: no name let through, and every machine that asks upstream refuses what the threat feeds list |
| `dns.allowances` | list | none |
| `dns.allowances.because` | fact | Refused: why the name is safe; a name a security list blocks is let through only for a reason somebody can read later |
| `dns.allowances.client_groups` | removed | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `dns.allowances.name` | identity | Refused: the name let through on every machine, with every name below it |
| `dns.allowances.networks` | narrowing | every client of every machine |
| `dns.threat_protection` | choice | true: every machine that asks upstream refuses what the threat feeds list |
| `domain` | fact | none |
| `firewall` | settings | its defaults: every machine that forwards for others drops what the threat feeds list |
| `firewall.threat_protection` | choice | true: every machine that forwards for others drops and logs what Feodo Tracker and Spamhaus DROP list |
| `links` | list | none |
| `links.between` | fact | Refused: the two machines it joins |
| `links.name` | identity | Refused: the link's own name, its interface's |
| `links.port` | fact | 51820, WireGuard's own: the UDP port a router in front of the end forwards |
| `machines` | list | Refused: a project of no machine builds nothing |
| `machines.file` | fact | <name>.atomos.yaml, the file named after the machine |
| `machines.instances` | fact | Refused: `one` or `many`: a wrong guess silently clones one identity or renames a server (D4) |
| `machines.name` | identity | Refused: the machine's name, its host name and its file's |
| `machines.site` | fact | the project's one site; refused where it has several |
| `name` | identity | Refused: what the file builds; nothing names it otherwise |
| `networks` | list | none, and no network at all |
| `networks.connections` | settings | 8192 at once and 256 new a second, what every client may |
| `networks.connections.concurrent` | tuning | 8192, a sixteenth of the connection table |
| `networks.connections.new` | tuning | 256/s, four seconds' worth at once |
| `networks.dhcp` | opening | none, and nothing handed out |
| `networks.download` | tuning | none, not held |
| `networks.internet` | fact | none, where a machine of the project provides the network; where none does, refused: only its provider knows, and `none` would be the less careful answer (D5) |
| `networks.isolation` | choice | none: its clients reach each other through its provider |
| `networks.name` | identity | Refused: the network's name, its interface's |
| `networks.range` | fact | none, where somebody else runs it and hands out an address on it |
| `networks.rate` | tuning | none, not held |
| `networks.subdomain` | derived | the network's name, where its provider hands addresses out (decision 0076); none where it hands none out |
| `networks.upload` | tuning | none, not held |
| `networks.vlan` | fact | none |
| `networks.wifi` | feature | none |
| `networks.wifi.passphrase` | fact | Refused: the radio network's key, in the vault; atomos cannot know it |
| `networks.wifi.ssid` | fact | Refused: the radio network's name; atomos cannot know it |
| `networks.wireguard` | feature | none |
| `networks.wireguard.peers` | list | Refused: a tunnel's devices; a tunnel to nobody is no tunnel |
| `networks.wireguard.peers.address` | fact | Refused: the device's address in the tunnel |
| `networks.wireguard.peers.key` | fact | Refused: its public key, or `generate`: which of the two is the operator's to say |
| `networks.wireguard.peers.name` | identity | Refused: the device's name, which the files made for it carry |
| `networks.wireguard.peers.tunnel` | choice | split |
| `networks.wireguard.port` | fact | 51820, WireGuard's own: the UDP port a router in front of the provider forwards |
| `recovery` | record | none, before `atomos admin init` makes the recovery key |
| `recovery.created` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.key` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.made` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.made.by` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.made.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated` | record | none: the first recovery key |
| `recovery.rotated.by` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.created` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.key` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.replaced` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.uses` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used` | record | none: never used |
| `recovery.used.acknowledged` | record | not yet acknowledged |
| `recovery.used.acknowledged.because` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.acknowledged.by` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.acknowledged.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.admission` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.admitted` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.fingerprint` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.on` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `sites` | list | none, and every machine on UTC in no country (the world's regulatory domain) |
| `sites.country` | fact | derived from the timezone, then the locale, then 00 |
| `sites.name` | identity | Refused: the site's name, which a machine's `site` names |
| `sites.timezone` | fact | Refused: the site's clock, the one thing a site is for |
| `tests` | list | none |
| `tests.address` | fact | none: any address it is answered with |
| `tests.audit` | fact | none: a kind of test, one of which each test writes |
| `tests.authenticated` | fact | false: any answer, authenticated or not |
| `tests.by` | fact | none: the test is asked as a client of `from` asks |
| `tests.command` | fact | none: a kind of test, one of which each test writes |
| `tests.contains` | fact | none: whatever the answer holds |
| `tests.dhcp` | fact | none: a kind of test, one of which each test writes |
| `tests.directory` | fact | none: a kind of test, one of which each test writes |
| `tests.disk` | fact | none: a kind of test, one of which each test writes |
| `tests.encrypted` | fact | none: a kind of test, one of which each test writes |
| `tests.file` | fact | none: a kind of test, one of which each test writes |
| `tests.free` | fact | none; beside `disk`, which needs it, refused without |
| `tests.from` | fact | none; with a kind asked from outside, which needs it, refused without |
| `tests.group` | fact | none: a kind of test, one of which each test writes |
| `tests.holds` | fact | true |
| `tests.http` | fact | none: a kind of test, one of which each test writes |
| `tests.kernel` | fact | none: a kind of test, one of which each test writes |
| `tests.latency` | fact | none: a kind of test, one of which each test writes |
| `tests.link` | fact | none: a kind of test, one of which each test writes |
| `tests.listening` | fact | none: a kind of test, one of which each test writes |
| `tests.memory` | fact | none: a kind of test, one of which each test writes |
| `tests.mount` | fact | none: a kind of test, one of which each test writes |
| `tests.name` | identity | Refused: the test's name, which its claim carries |
| `tests.network` | fact | on `from` |
| `tests.ntp` | fact | none: a kind of test, one of which each test writes |
| `tests.on` | fact | none: the test is of the machine whose file writes it |
| `tests.package` | fact | none: a kind of test, one of which each test writes |
| `tests.ping` | fact | none: a kind of test, one of which each test writes |
| `tests.port` | fact | none: a kind of test, one of which each test writes |
| `tests.postgres` | removed | none: refused wherever it is written -- the query of a machine's own PostgreSQL went with the native module (Q-362) |
| `tests.process` | fact | none: a kind of test, one of which each test writes |
| `tests.reachable` | fact | none: a kind of test, one of which each test writes |
| `tests.resolves` | fact | none: a kind of test, one of which each test writes |
| `tests.route` | fact | none: a kind of test, one of which each test writes |
| `tests.status` | fact | 200 |
| `tests.sysctl` | fact | none: a kind of test, one of which each test writes |
| `tests.timeout` | tuning | 10s |
| `tests.tls` | fact | none: a kind of test, one of which each test writes |
| `tests.to` | fact | none; beside `link`, which needs it, refused without |
| `tests.unit` | fact | none: a kind of test, one of which each test writes |
| `tests.user` | fact | none: a kind of test, one of which each test writes |
| `tests.value` | fact | none; beside `sysctl`, which needs it, refused without |
| `tests.version` | fact | none: any version installed |
| `tests.within` | fact | none; beside `latency`, which needs it, refused without |
| `use` | fact | commercial, the conservative assumption (D5): only the feeds whose terms allow a company's use are fetched |
| `variables` | list | none |
| `variables.command` | fact | none; one of `value`, `file` and `command` is written |
| `variables.file` | fact | none; one of `value`, `file` and `command` is written |
| `variables.parse` | fact | none: the value is the text as it is |
| `variables.timeout` | tuning | 60s |
| `variables.value` | fact | none; one of `value`, `file` and `command` is written |
| `variables.working_directory` | fact | the file's own directory |
