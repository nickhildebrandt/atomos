# Every field: its kind, and what its absence means

Each field a file can write is of one kind, and its kind decides what
leaving it out means ([the rulebook, "Defaults and absence"](rules.md#defaults-and-absence)).
This is the table of them all: one row per field, as the schema reads it,
with its kind and what a file that does not write it gets. A row that says
**Refused** is a field that has to be written, and says why: only what
atomos can neither know, derive nor guess safely is (D4).

**This table is the reader as it stands.** Since the owner's decision of
2026-12-17 (Q-518, [decision 0100](../decisions/0100-no-implicit-choices.md))
absence means nothing, never something, and since M3.54 the reader holds
it: a choice is written where it applies, and `validate` refuses every one
missing at once as `choice-not-written`, each with the line to copy and
what atomos recommends; the fields the rulebook names as removed are
refused at their line. M3.59 generates this page from the schema, and the
kinds below that the rulebook no longer names -- `derived`, `tuning`,
`settings` -- give way to its own.

`atomos-config`'s tests hold the table to the schema's walk
(`tests/field_kinds.rs`), and fail on each of these -- and refuse the table
broken each way, each of its rules shown to fail:

- a field without its row in its file's section, a row without its field,
  or the rows out of the schema's order;
- a kind the rules do not have, or a container's kind for a value;
- a required field whose row does not begin `Refused:` and say why, or a
  field with a default whose row begins with a refusal, in any case;
- a choice whose row does not begin `choice-not-written` and say where it
  applies (D7), or that word on a row of no choice, opening or block;
- a removed key that is required, or whose row does not say it is refused
  wherever it is written, and why;
- an identity that is not required;
- a `choice`, `standard`, `derived`, `narrowing`, `tuning` or `opening`
  field required, but as the one field of its block (D4) -- a removed key
  beside it is none of the block's;
- a required field of a `settings` block, whose fields all have defaults;
- a `standard`, `derived`, `narrowing` or `tuning` field whose absence is
  refused anywhere: one atomos cannot always answer is a fact
  (`machines.site`, refused where there are several sites); an opening's
  absence is that nothing is reached, and where that leaves its block doing
  nothing, the block is refused (§11b), as its row says;
- one leaf name of two kinds, across both files
  ([S-CLASS-13](rules.md#the-kinds)): a leaf that holds others in one place
  and a value in another, or two kinds of value -- an opening and its
  narrowing one kind, the two sides of who reaches what. Apart are the
  words S-CLASS-13 sets apart: a record, a removed key, and the words of
  two of [S-WORD-4](rules.md#words)'s stated variations, a test's kind and
  a reference named for its list.

The kinds, in short:

| Kind | Holds | Absent means |
| --- | --- | --- |
| identity | the name an entry is known and referred to by | refused: nothing names it otherwise |
| fact | what atomos cannot know: the world, the operator's accounts and wiring | what atomos derives of it from the rest of the project, where it can (D8); else the conservative assumption where there is one (D5); else refused (D4) |
| choice | what two competent operators who know the same facts would rightly write differently | refused where it applies, `choice-not-written`, with the line atomos recommends (D7) |
| standard | the best answer whatever the purpose: a norm, an RFC, a measurement | the standard; written only to depart from it, and the standard itself written is turned away (D6) |
| opening | who reaches what | nothing is reached |
| narrowing | a limit on what its own entry opens | no limit on that entry alone (D3) |
| derived | what follows from other fields | the derivation, which `atomos validate` prints (D8) |
| tuning | a measure atomos has a value for | atomos's value; never required |
| list | entries of one noun | none |
| feature | a block that turns something on | the feature off |
| part | a block for what every machine has, written or not | the part as the standard has it, and what follows from the files; refused where a choice of it applies |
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
| `acknowledge.digest` | fact | required of every finding of the configuration, as the refusal of the finding says it to copy: it answers the facts of that digest alone; without it the acknowledgement answers nothing, and the refusal names the digest. A finding of the hardware takes none |
| `acknowledge.expires` | fact | none: the acknowledgement answers until it is taken out; written, until that day, YYYY-MM-DD |
| `acknowledge.subject` | fact | none, where its warning is raised once at most, and refused there; refused where its warning is raised once for each pool, network, account, administrator, limit, emergency contact or thing the internet reaches: which of its findings the acknowledgement answers, as the warning's page names it (decision 0154) |
| `acknowledge.warning` | identity | Refused: the warning acknowledged; an acknowledgement of nothing says nothing |
| `bonds` | list | none |
| `bonds.mode` | fact | Refused: what the switch the bond is plugged into is set to, a fact atomos does not guess -- a bond whose mode the switch does not share never comes up (decision 0100) |
| `bonds.name` | identity | Refused: how a network's `socket` names the bond |
| `bonds.sockets` | fact | Refused: which sockets the bond bundles; atomos cannot know the machine's wiring |
| `bonds.switches` | fact | one is assumed (D5): how many independent switches the bond's sockets reach is a fact of the wiring atomos cannot know, and where machines others depend on reach a network through one switch the risk analysis raises `single-switch` in proportion (Q-613); refused at none, or at more than the bond has sockets |
| `description` | fact | none |
| `desktop` | feature | nothing |
| `desktop.applications` | narrowing | every application of the atomos Desktop, its utilities whole, an application atomos adds later among them; written, these alone, `[]` the session alone; never beside `without` |
| `desktop.users` | fact | Refused: the people who sit at the machine, persons `users` declares; nobody is guessed to, and a session for nobody is refused |
| `desktop.without` | narrowing | no application left out; written, every application but these, an application atomos adds later among them; never beside `applications`, nor written empty |
| `dns` | feature | none: the machine resolves what it does not serve itself, from the root; refused on a machine that serves a network and has a way out, which needs resolvers to forward to |
| `dns.dnssec` | standard | true, the standard: every answer checked against the root's keys; written only as `false`, which passes answers on unchecked (`dns-without-dnssec`); `true` written states nothing, and is turned away |
| `dns.feeds_key` | removed | none: refused wherever it is written: a keyed feed's key is its entry's `key` in the project's `threats` (Q-518, decision 0100) |
| `dns.tls_name` | fact | derived where every resolver `upstream` names is one atomos knows -- Quad9's, Cloudflare's, DNS4EU's, Google's -- and all prove one name; refused where atomos knows not every one (D4, M3.55); `none` asks in the clear (`dns-in-the-clear`) |
| `dns.upstream` | fact | Refused: which resolvers; `dns` written is written for them, and atomos cannot know whose the operator trusts |
| `dyndns` | feature | none |
| `dyndns.address_from` | fact | the exposed network's own address |
| `dyndns.dyndns2` | fact | none; one of `dyndns2` and `rfc2136` is written |
| `dyndns.every` | removed | none: refused wherever it is written: the domain is asked about every five minutes, a bound of the standard (Q-518, decision 0100) |
| `dyndns.key` | fact | none; beside `rfc2136`, which needs it, refused without |
| `dyndns.key_name` | fact | none; beside `rfc2136`, which needs it, refused without |
| `dyndns.password` | fact | none; beside `dyndns2`, which needs it, refused without |
| `dyndns.rfc2136` | fact | none; one of `dyndns2` and `rfc2136` is written |
| `dyndns.username` | fact | none; beside `dyndns2`, which needs it, refused without |
| `file_cache` | choice | choice-not-written: on every machine with a pool, the share of the memory ZFS's file cache may take; 50% is recommended; refused on a machine without one, and refused at 100%, a limit OpenZFS ignores |
| `files` | list | none |
| `files.dot_files` | fact | none; beside `recursive: true`, which needs it, refused without |
| `files.from` | fact | Refused: what is copied; nothing else says it |
| `files.group` | fact | root |
| `files.mode` | fact | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `files.owner` | fact | root |
| `files.recursive` | fact | false, one file |
| `files.replaces_atomos` | opening | none: nothing atomos writes is replaced |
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
| `journal` | removed | none: refused wherever it is written: the journal is security evidence, kept for the period the project's `retention.security_evidence` writes once for every machine (decision 0160), and its share of the pool, a tenth at most 4 GiB, is the standard's bound (Q-518) |
| `keyboard` | choice | choice-not-written: on every machine; us is recommended |
| `kiosk` | feature | nothing |
| `kiosk.administrator_key` | opening | none: no key leads out of the kiosk; refused on `display: text`, which has no compositor to read it |
| `kiosk.allow` | opening | none |
| `kiosk.blank_after` | tuning | none: the screen never blanks; written for a kiosk on `display: text`, which has no compositor to blank it, an error |
| `kiosk.command` | fact | none; one of `url` and `command` is written |
| `kiosk.deny` | narrowing | none |
| `kiosk.display` | fact | graphical beside `url`, which a page is shown on, and written there refused; refused where not written beside `command`, as what a program draws on is a fact of the program (D4) |
| `kiosk.url` | fact | none; one of `url` and `command` is written |
| `kiosk.user` | fact | Refused: the account the kiosk runs as; never guessed, and never root |
| `locale` | choice | choice-not-written: on every machine; C.UTF-8 is recommended |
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
| `networks.pppoe.authentication` | standard | CHAP alone, the standard (A-7): the session proves itself by CHAP with MD5; written only as `pap`, which admits PAP beside it where the provider insists, the password in the clear (`pppoe-password-in-the-clear`); `chap` written states nothing, and is turned away (Q-547's answer) |
| `networks.pppoe.password` | fact | Refused: the account's password, in the vault; atomos cannot know it |
| `networks.pppoe.renewal` | standard | learnt, the standard (Q-588): the session is renewed before its provider's deadline, where one was learnt, in the span of the day the machine learnt to be its quietest; written only to depart from it, as `never`, the provider's own cut alone, or a span of the day, `03:00-05:00`; `learnt` written states nothing, and is turned away |
| `networks.pppoe.username` | fact | Refused: the account the provider issued; atomos cannot know it |
| `networks.priority` | fact | none; refused on each of several ways out, which need it |
| `networks.role` | fact | consumer, the lesser: it joins the network and runs nothing on it (D5) |
| `networks.socket` | fact | none, the installer's to bind |
| `networks.tagged` | fact | none; refused beside `socket`, which needs it |
| `networks.way_out` | fact | derived where the machine has one way out, and said (D8); refused where it has several: which it goes out by, only the operator knows |
| `packages` | fact | none |
| `pools` | list | none, and a stateless machine |
| `pools.accelerate` | settings | the installation's plan decides by the disks it finds (zfs-tuning §4.2); refused on a virtual machine, whose faster disks are the host's, and refused wherever written until the plan lays faster disks out (M19.18) |
| `pools.accelerate.metadata` | standard | a special vdev wherever flash is assigned to a pool of rotational disks; `true` requires one, the installation refusing a machine without the flash for it; `false` lays none out (none is laid out before M19.18, `pools.accelerate` being turned away until then) |
| `pools.accelerate.reads` | fact | none: no read cache, which costs memory and helps only where the ARC's ghost lists show it would; `true` lays one out; `false` states nothing, and is turned away |
| `pools.accelerate.sync` | tuning | the installation's plan decides: synchronous writes on log-grade flash where it finds it beside sync-heavy data; `true` requires it, `false` lays none out |
| `pools.capacity` | fact | none; on a virtual machine, refused: the room its partition offers, which only the operator knows the machine will need; written nowhere else |
| `pools.datasets` | list | none |
| `pools.datasets.holds` | fact | files of every kind, the general case (D5); `media`, `archive`, `database`, `vm` or `logs` give the dataset that workload's properties (zfs-tuning §5.2; refused until M19.20), and a pool that holds a database is required to be redundant |
| `pools.datasets.name` | identity | Refused: the dataset's name, `<pool>/<name>` |
| `pools.datasets.path` | fact | Refused: where it is mounted; nothing else says it |
| `pools.datasets.zfs` | settings | its pool's properties: an allow-list of ZFS's own for a workload atomos has no word for (zfs-tuning §10.3); a key it does not take refused, `mountpoint`, `canmount`, `encryption` and `keylocation` among them as atomos's; refused wherever written until the profiles per workload are built (M19.20) |
| `pools.datasets.zfs.compression` | tuning | the pool root's lz4; `zstd-1` to `zstd-19`; `off` is held until acknowledged (`dataset-uncompressed`) |
| `pools.datasets.zfs.copies` | tuning | ZFS's one copy; `2` or `3` only, a copy never lowered, and `1` written turned away |
| `pools.datasets.zfs.dedup` | removed | none: refused wherever it is written, with any value -- atomos offers no deduplication at all (Q-510); block cloning, off until OpenZFS mends its issue 19739 (M19.63), shares a copied file's blocks |
| `pools.datasets.zfs.direct` | tuning | `standard`, ZFS's: a program's direct I/O passes the ARC by where it asks |
| `pools.datasets.zfs.logbias` | tuning | `latency`, ZFS's |
| `pools.datasets.zfs.primarycache` | tuning | `all`, ZFS's |
| `pools.datasets.zfs.quota` | tuning | no limit |
| `pools.datasets.zfs.recordsize` | tuning | 128 KiB, ZFS's; a power of two from 512 B to 16 MiB |
| `pools.datasets.zfs.redundant_metadata` | tuning | `all`, ZFS's, written turned away; `most` and `some` are held until acknowledged (`dataset-metadata-less-redundant`); `none` is turned away too, as one bad block of metadata would lose what it describes |
| `pools.datasets.zfs.refquota` | tuning | no limit |
| `pools.datasets.zfs.secondarycache` | tuning | `all`, ZFS's |
| `pools.datasets.zfs.special_small_blocks` | tuning | the pool's threshold; up to 16 MiB |
| `pools.datasets.zfs.sync` | tuning | `standard`, ZFS's, written turned away; `always` commits every write as it is made; `disabled` is turned away too, as a program told its write is kept would lose it |
| `pools.disks` | fact | Refused: how many disks; a wrong count silently changes what the pool keeps (D4) |
| `pools.encrypted` | standard | false, until the vault opens at boot by a TPM and encryption is the standard (M8.4) |
| `pools.external` | fact | false |
| `pools.holds` | fact | nothing but its datasets; a set of words, each once, each a choice of decision 0100 written where its consequence lands (Q-518): `backups` makes its machine the backup hub of its site, which pulls every single machine there with a pool (Q-454); `state` keeps the machine's own state on one of several pools; `builds` and `tests` place the project's builds and tests on its machine: refused in an image project, on a class and on a router pair; choices once the plane's scheduler is built (roadmap M9.24, `placement::UNPLACED`), each then choice-not-written in a managed project where no pool of a single machine holds it, the placement model's machine recommended, and until then written where a person places them (Q-472, roadmap M9.35) |
| `pools.name` | identity | Refused: the pool's name, which the installer and the settings name it by |
| `pools.survives` | standard | the decision table's number for its count of disks and their medium (Q-509): none for one disk, one for two, two for three -- a three-way mirror -- and from four rotational disks, RAIDZ2; the most of the media's numbers where they differ (4, 11, 22, 33, 44, 48 and more disks), which atomos applies by itself; written only below it, held until acknowledged (`pool-redundancy-lowered`); the number atomos applies, or more, turned away (storage design §5.1); created in one top-level device until M19.18, `unbuilt-pool-layout` where the table lays out several |
| `postgres` | removed | none: refused wherever it is written -- PostgreSQL runs only through CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16; roadmap M5.9), and the native module is removed |
| `services` | list | none |
| `services.command` | fact | Refused: the program it runs; nothing else says it |
| `services.countries` | narrowing | the whole internet: a service is reached from every country the networks it names reach it from |
| `services.dashboards` | fact | none: no dashboard of people's beside the one atomos generates; each a JSON file of the project's repository, by its path from the file that names it, read and checked as input from a person (decision 0278 section 7) |
| `services.devices` | opening | none: a `/dev` of its own, with the pseudo devices alone; each word of the one device vocabulary (Q-193) opens the device files its row names, `tun` refused |
| `services.metrics` | feature | none: the workload serves no metrics of its own, and its dashboard shows what the platform reads of it (decision 0278 section 1) |
| `services.metrics.bearer_token` | fact | none: the endpoint is read without a credential; a vault reference where it asks for one -- the held finding `metrics-bearer-token` |
| `services.metrics.path` | fact | assumed `/metrics`, the convention of Prometheus's exposition format (D5) |
| `services.metrics.port` | fact | Refused: the port the program serves its metrics on; nothing else says it |
| `services.metrics.series_limit` | standard | 20000 series a scrape, the standard; written above it, the held finding `metrics-series-limit-raised`; 0, which keeps nothing, and 20000, which says nothing, are turned away |
| `services.name` | identity | Refused: the service's name, its unit's |
| `services.package` | fact | none |
| `services.ports` | removed | none: refused wherever it is written -- a service says what it speaks, never which port (Q-336, decision 0082) |
| `services.reachable_from` | opening | none |
| `services.reads` | fact | none |
| `services.requires` | fact | none: it is started on its own, after nothing of the project's |
| `services.speaks` | opening | none: the service answers nobody |
| `sleep` | choice | choice-not-written: on a machine that provides nothing; allowed is recommended; refused on one that provides something, which never sleeps |
| `ssh` | feature | none, and SSH off |
| `ssh.reachable_from` | opening | none, and nothing reaches SSH -- an `ssh` block nothing reaches, refused as one that does nothing |
| `ssh.users` | list | Refused: who logs in; SSH that lets nobody in is SSH off |
| `ssh.users.keys` | fact | Refused: its public keys, or `generate`; SSH is by key alone, and atomos cannot know a person's |
| `ssh.users.user` | fact | Refused: which account is let in |
| `target` | choice | choice-not-written: on every machine -- `installation`, `vm`, or `test_world` for a machine of the test world alone; installation is recommended |
| `tests` | list | none |
| `tests.address` | fact | none: any address it is answered with |
| `tests.audit` | fact | none: a kind of test, one of which each test writes |
| `tests.authenticated` | fact | false: any answer, authenticated or not |
| `tests.body` | fact | none: the request carries no content; beside `http` with a method whose request carries one, a file on the build machine relative to the file that names it, read by `atomos test` and never put into the image |
| `tests.by` | fact | none: the test is asked as a client of `from` asks |
| `tests.command` | fact | none: a kind of test, one of which each test writes |
| `tests.contains` | fact | none: whatever the answer holds |
| `tests.dhcp` | fact | none: a kind of test, one of which each test writes |
| `tests.directory` | fact | none: a kind of test, one of which each test writes |
| `tests.disk` | fact | none: a kind of test, one of which each test writes |
| `tests.encrypted` | fact | none: a kind of test, one of which each test writes |
| `tests.file` | fact | none: a kind of test, one of which each test writes |
| `tests.files` | list | none: the test places no file |
| `tests.files.from` | fact | Refused: the file the test places; nothing else says it |
| `tests.files.mode` | fact | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `tests.files.owner` | fact | root |
| `tests.files.to` | fact | Refused: where the test places it; nothing else says it |
| `tests.free` | fact | none; beside `disk`, which needs it, refused without |
| `tests.from` | fact | none; with a kind asked from outside, which needs it, refused without |
| `tests.group` | fact | none: a kind of test, one of which each test writes |
| `tests.holds` | fact | true |
| `tests.http` | fact | none: a kind of test, one of which each test writes |
| `tests.journal` | fact | none: a kind of test, one of which each test writes |
| `tests.json` | fact | none: whatever the answer holds; beside `http`, an RFC 9535 JSONPath query that selects a node of the answer, its patterns RFC 9485 I-Regexps; refused beside `contains`, and with a pattern no text matches |
| `tests.kernel` | fact | none: a kind of test, one of which each test writes |
| `tests.latency` | fact | none: a kind of test, one of which each test writes |
| `tests.link` | fact | none: a kind of test, one of which each test writes |
| `tests.listening` | fact | none: a kind of test, one of which each test writes |
| `tests.logged_by` | removed | none: refused wherever it is written -- a command and the line a unit logs after it are a test's steps, the command and then `journal` (decision 0277 §3) |
| `tests.memory` | fact | none: a kind of test, one of which each test writes |
| `tests.message_id` | fact | none: a line with any message identifier; beside `journal`, the one its line carries |
| `tests.method` | fact | GET: the request curl sends, a page asked for |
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
| `tests.report` | fact | none: a command's test claims its exit alone; beside `command`, the file on the machine its suite writes its report to -- JUnit's XML, CTRF or TAP, read by what it is -- each case of which is a result of its own; refused beside `holds: false`, and in the verified system or the kernel's file systems |
| `tests.resolves` | fact | none: a kind of test, one of which each test writes |
| `tests.route` | fact | none: a kind of test, one of which each test writes |
| `tests.severity` | fact | none: a line of any severity; beside `journal`, the least severe its line is of |
| `tests.status` | fact | 200 |
| `tests.steps` | list | none: the test is of one kind; written, the test's checks and acts, one an item, taken in a world of the test's own (decision 0277 §3) |
| `tests.steps.address` | fact | none: any address it is answered with |
| `tests.steps.audit` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.authenticated` | fact | false: any answer, authenticated or not |
| `tests.steps.body` | fact | none: the request carries no content; beside `http` with a method whose request carries one, a file on the build machine relative to the file that names it, read by `atomos test` and never put into the image |
| `tests.steps.command` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.contains` | fact | none: whatever the answer holds |
| `tests.steps.dhcp` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.directory` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.disk` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.disturb` | fact | none: an act, one of which a step writes where it writes no kind -- a disturbance by the word `atomos test --leave-out` takes, done once, and the machine settled after it |
| `tests.steps.encrypted` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.file` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.files` | list | none: the test places no file |
| `tests.steps.files.from` | fact | Refused: the file the test places; nothing else says it |
| `tests.steps.files.mode` | fact | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `tests.steps.files.owner` | fact | root |
| `tests.steps.files.to` | fact | Refused: where the test places it; nothing else says it |
| `tests.steps.free` | fact | none; beside `disk`, which needs it, refused without |
| `tests.steps.from` | fact | none; with a kind asked from outside, which needs it, refused without |
| `tests.steps.group` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.holds` | fact | true |
| `tests.steps.http` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.journal` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.json` | fact | none: whatever the answer holds; beside `http`, an RFC 9535 JSONPath query that selects a node of the answer, its patterns RFC 9485 I-Regexps; refused beside `contains`, and with a pattern no text matches |
| `tests.steps.kernel` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.latency` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.link` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.listening` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.logged_by` | removed | none: refused wherever it is written -- a command and the line a unit logs after it are steps of their own, the command and then `journal` (decision 0277 §3) |
| `tests.steps.memory` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.message_id` | fact | none: a line with any message identifier; beside `journal`, the one its line carries |
| `tests.steps.method` | fact | GET: the request curl sends, a page asked for |
| `tests.steps.mount` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.network` | fact | on `from` |
| `tests.steps.ntp` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.package` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.ping` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.port` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.process` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.reachable` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.report` | fact | none: a command's step claims its exit alone; beside `command`, the file on the machine its suite writes its report to -- JUnit's XML, CTRF or TAP, read by what it is -- each case of which is a result of its own under the step's claim; refused beside `holds: false`, and in the verified system or the kernel's file systems |
| `tests.steps.resolves` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.restart` | fact | none: an act, one of which a step writes where it writes no kind -- the unit restarted, and the machine settled after it |
| `tests.steps.route` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.severity` | fact | none: a line of any severity; beside `journal`, the least severe its line is of |
| `tests.steps.status` | fact | 200 |
| `tests.steps.sysctl` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.timeout` | tuning | 10s |
| `tests.steps.tls` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.to` | fact | none; beside `link`, which needs it, refused without |
| `tests.steps.unit` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.upgrade` | fact | none: an act, one of which a step writes where it writes no kind -- the machine or workload upgraded (not built: roadmap M3.158) |
| `tests.steps.user` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.valid_for` | fact | none: valid now; beside `tls`, how long the certificate stays valid at least, from the moment it is asked |
| `tests.steps.value` | fact | none; beside `sysctl`, which needs it, refused without; beside `json`, any node the query selects |
| `tests.steps.version` | fact | none: any version installed |
| `tests.steps.within` | fact | none; beside `latency`, which needs it, refused without |
| `tests.sysctl` | fact | none: a kind of test, one of which each test writes |
| `tests.timeout` | tuning | 10s |
| `tests.tls` | fact | none: a kind of test, one of which each test writes |
| `tests.to` | fact | none; beside `link`, which needs it, refused without |
| `tests.unit` | fact | none: a kind of test, one of which each test writes |
| `tests.user` | fact | none: a kind of test, one of which each test writes |
| `tests.valid_for` | fact | none: valid now; beside `tls`, how long the certificate stays valid at least, from the moment it is asked |
| `tests.value` | fact | none; beside `sysctl`, which needs it, refused without; beside `json`, any node the query selects |
| `tests.version` | fact | none: any version installed |
| `tests.within` | fact | none; beside `latency`, which needs it, refused without |
| `updates` | feature | choice-not-written: on a single machine on the project's networks where it admits an administrator, who could sign a version -- its `reachable_from`; nothing elsewhere; refused where the project admits none, and naming a network on a class |
| `updates.reachable_from` | opening | Refused: the block's one field: `updates` written says where its receiver answers; written empty, nowhere, and versions reach the machine by stick alone (`updates-by-stick-alone`) |
| `users` | list | none |
| `users.groups` | opening | none: the account is let into no group's files or programs |
| `users.name` | identity | Refused: the account's name |
| `users.service` | fact | Refused: a person's account or a program's, a fact; taken for a person's, an account had the more rights (decision 0100) |
| `users.shell` | choice | choice-not-written: on a person's account; /bin/bash is recommended; refused on a service account, which has none |
| `users.uid` | fact | derived: the id the account's name leads to (Q-125); may be written on any account, and is needed where two accounts' would meet, refused naming both and a free id to write on the one that is new |
| `variables` | list | none |
| `variables.command` | fact | none; one of `value`, `file` and `command` is written |
| `variables.file` | fact | none; one of `value`, `file` and `command` is written |
| `variables.name` | identity | Refused: the variable's name, which `${name}` writes |
| `variables.parse` | fact | none: the value is the text as it is |
| `variables.timeout` | tuning | 60s |
| `variables.value` | fact | none; one of `value`, `file` and `command` is written |
| `variables.working_directory` | fact | the file's own directory |
| `vault` | feature | none; refused where anything needs a vault -- a secret referenced, SSH's host key on a pool, an encrypted pool, the backup's keys -- as the way decides who can open the machine's secrets |
| `vault.unlock` | choice | choice-not-written: the block's one field: `vault` written says how it opens |

## The project file

| Field | Kind | Absent |
| --- | --- | --- |
| `acknowledge` | list | none |
| `acknowledge.because` | fact | Refused: why the machine is right anyway; an acknowledgement without a reason is a dismissal |
| `acknowledge.digest` | fact | required of every finding of the configuration, as the refusal of the finding says it to copy: it answers the facts of that digest alone; without it the acknowledgement answers nothing, and the refusal names the digest. A finding of the hardware takes none |
| `acknowledge.expires` | fact | none: the acknowledgement answers until it is taken out; written, until that day, YYYY-MM-DD |
| `acknowledge.subject` | fact | none, where its warning is raised once at most, and refused there; refused where its warning is raised once for each pool, network, account, administrator, limit, emergency contact or thing the internet reaches: which of its findings the acknowledgement answers, as the warning's page names it (decision 0154) |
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
| `allowances` | list | none: every name a threat feed lists is refused, but those the machine and atomos need (decision 0089) |
| `allowances.because` | fact | Refused: why the name is safe; a name a security list blocks is let through only for a reason somebody can read later |
| `allowances.client_groups` | removed | none: refused wherever it is written -- atomos manages networks alone, and a device's network comes from its 802.1X certificate or its port (the owner's decision of 2026-12-16) |
| `allowances.machines` | narrowing | every machine of the project |
| `allowances.name` | identity | Refused: the name let through on every machine, with every name below it |
| `allowances.networks` | narrowing | every client of every machine |
| `backup` | part | choice-not-written: where a pool of the project holds its site's backups, its `every` and `keep`; nothing elsewhere |
| `backup.every` | choice | choice-not-written: where a pool of the project holds its site's backups; 1d is recommended |
| `backup.keep` | choice | choice-not-written: where a pool of the project holds its site's backups; 90d is recommended |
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
| `buckets` | list | none |
| `buckets.backed_up` | standard | backed up, the standard; written only `false`, for content its workload fetches or rebuilds -- the warning `not-backed-up`; `true`, the standard written, is turned away |
| `buckets.name` | identity | Refused: the bucket's name, and its name in the S3 API; one namespace with the databases, key-value stores and volumes |
| `cache` | settings | its defaults: no cap |
| `cache.size` | tuning | none: reachability alone decides what the build machine's cache keeps -- what an image, a project or a record still uses, and nothing else. A size bounds what this project's roots alone reach, never what another project uses as well |
| `database_clusters` | list | none |
| `database_clusters.databases` | list | Refused: a cluster holds one database at least, and one of none is nothing to run |
| `database_clusters.databases.connection_limit` | choice | choice-not-written: on each database of a cluster of several, its share of the cluster's connections; refused written on a cluster's one database, whose limit follows (DAS-106) |
| `database_clusters.databases.extensions` | fact | none: no extension created |
| `database_clusters.databases.name` | identity | Refused: the database's name, which a workload's `database` names; one namespace with the key-value stores, buckets and volumes |
| `database_clusters.databases.password_authentication` | standard | a certificate alone, the standard; written `scram-sha-256` for an outside system that cannot present one, beside the networks it reaches from -- the warning `database-password` -- and turned away where a workload refers to the database |
| `database_clusters.databases.reachable_from` | opening | only the workloads that refer to it |
| `database_clusters.machines` | choice | choice-not-written: where several single machines that provide no network may hold workloads' data, the machines with an instance each; refused written where one may, which holds them all, and naming a machine that provides a network (F11) |
| `database_clusters.memory` | choice | choice-not-written: on every cluster, one instance's memory, from which its settings follow; 1GiB is recommended |
| `database_clusters.name` | identity | Refused: the cluster's name, which its endpoints and objects carry |
| `database_clusters.postgresql` | removed | none: refused wherever it is written -- atomos releases the newest stable PostgreSQL major, and a new one reaches a cluster only with an atomos release that tested it (the owner's decision of 2026-12-22, 21:39) |
| `description` | fact | none |
| `domain` | fact | none |
| `emergency_contacts` | list | none: the release document names nobody to reach in an emergency (Q-504) |
| `emergency_contacts.duty` | fact | Refused: the duty whoever is reached holds, on one line, each once -- never a person's name, which the project's history does not hold (Q-489); one that reads like one is `contact-named-like-a-person` |
| `emergency_contacts.mail` | fact | none, where `phone` is written; refused where neither is, as a contact nobody can reach is none: a mailbox, as an administrator's `mail` is written -- a shared one, never a person's; one whose mailbox reads like a name is `contact-named-like-a-person` |
| `emergency_contacts.phone` | fact | none, where `mail` is written; refused where neither is: a number as ITU-T E.164 writes it, `+` and 8 to 15 digits |
| `firewall` | removed | none: refused wherever it is written: the threat feeds a machine that forwards takes are the project's `threats` (Q-518, decision 0100) |
| `host_keys` | list | none: no machine is certified, and every client that trusts the project's SSH host authority refuses its key -- the project's machines, and each administrator's computer `atomos ssh trust` wrote for; a client without the authority asks about it, as OpenSSH's default does |
| `host_keys.key` | fact | Refused: the machine's Ed25519 host key, as the machine made it; `atomos ssh admit` writes it, vouched for by its fingerprint on the machine's console (decision 0268) |
| `host_keys.machine` | fact | Refused: the single machine, or the pair's member, whose key it is |
| `key_value_stores` | list | none |
| `key_value_stores.backed_up` | standard | backed up, the standard, where the store does not evict; written only `false` -- the warning `not-backed-up` -- and turned away on a store that evicts, which keeps nothing; `true`, the standard written, is turned away |
| `key_value_stores.evicting` | fact | Refused: whether it evicts the least recently used key when full -- a cache -- or keeps every key and persists -- a queue; only what it is for says |
| `key_value_stores.machines` | choice | choice-not-written: on a store that does not evict, where several single machines that provide no network may hold workloads' data, the one whose pool holds it; refused on one that evicts, where one machine may, and naming a machine that provides a network (F11) |
| `key_value_stores.memory` | choice | choice-not-written: on every store, its maxmemory; 256MiB is recommended |
| `key_value_stores.name` | identity | Refused: the store's name, which a workload's `key_value_stores` names; one namespace with the databases, buckets and volumes |
| `language` | choice | choice-not-written: in every project a person wrote, the organisation's language, a tag of BCP 47 (RFC 5646) the release document's first page is written in; `en` is recommended (Q-504, decision 0314) |
| `links` | list | none |
| `links.between` | fact | Refused: the two machines it joins |
| `links.name` | identity | Refused: the link's own name, its interface's |
| `links.port` | fact | 51820, WireGuard's own: the UDP port a router in front of the end forwards |
| `location` | part | choice-not-written: where a machine of the project has a desktop session, its `lookup`; refused where none has (decision 0201) |
| `location.key` | fact | none, beside `beacondb` or `none`, where it is refused; refused where not written beside `google`, which is asked with the project's own key |
| `location.lookup` | choice | choice-not-written: where a machine of the project has a desktop session, whom it asks the position of the access points around it and of its public address; `beacondb` is recommended, `google` is `location-on-google-maps-only` |
| `machines` | list | Refused: a project of no machine builds nothing |
| `machines.file` | fact | <name>.atomos.yaml, the file named after the machine |
| `machines.instances` | fact | Refused: `one`, `many` or `pair` -- a router pair, two machines `<name>-a` and `<name>-b` from one file (Q-378, decision 0128), read and assembled but refused where it would be built until roadmap M21.11; a member's name may be no other machine's or network's, the pair provides only networks with a `range`, and its virtual address lies outside the `dhcp` run and is no other machine's: a wrong guess silently clones one identity or renames a server (D4) |
| `machines.name` | identity | Refused: the machine's name, its host name and its file's |
| `machines.power_supplies` | fact | one is assumed (D5): how many power supplies of its own the machine draws through, each on another of its place's feeds, is a fact of the machine atomos cannot know -- its own, another fact than its place's `power_feeds` (decision 0282, one home per key). The two are read together: a machine of one supply, or of two on a place of one feed, draws from one feed, and where machines others depend on do the risk analysis raises `single-power-feed` in proportion, saying which fact it read (Q-613, roadmap M4.95); refused at none |
| `machines.room` | fact | none: the machine is in no particular room of its site, its failure domain the site's; refused where its site has no room of the name (decision 0201) |
| `machines.site` | fact | the project's one site; refused where it has several |
| `name` | identity | Refused: what the file builds; nothing names it otherwise |
| `networks` | list | none, and no network at all |
| `networks.connections` | settings | 8192 at once and 256 new a second, what every client may |
| `networks.connections.concurrent` | tuning | 8192, a sixteenth of the connection table |
| `networks.connections.new` | tuning | 256/s, four seconds' worth at once |
| `networks.dhcp` | opening | none, and nothing handed out |
| `networks.download` | tuning | none, not held |
| `networks.internet` | fact | none, where a machine of the project provides the network; where none does, refused: only its provider knows, and `none` would be the less careful answer (D5) |
| `networks.isolation` | standard | clients, the standard (Q-492): its provider keeps its clients apart, and one reaches another only on what a machine of the project there opens to it; written only as `none`, which lets them reach each other unfiltered (`clients-not-isolated`); `clients` written states nothing, and is turned away |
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
| `networks.wireguard.peers.tunnel` | choice | choice-not-written: on every peer; split is recommended |
| `networks.wireguard.port` | fact | 51820, WireGuard's own: the UDP port a router in front of the provider forwards |
| `organisation` | fact | none is assumed: `atomos validate` refuses a project a person wrote without it, all at once with the line to copy -- the organisation the project is of is a fact only the project knows, the release document's first line (Q-504, decision 0314) |
| `passwords` | part | the standard, NIST SP 800-63B-4's, for every password a person of the project chooses: fifteen characters at least, up to 120 of all of Unicode in its normal form, no rule of composition, no expiry, the shipped list of compromised passwords and a growing wait after failures that never locks for good (decision 0270) |
| `passwords.minimum_length` | standard | Refused: the block's one field: `passwords` is written only to depart from the standard's fifteen, from 8 to 64, and below fifteen it is `passwords-below-standard`, right only where every login asks a second factor; fifteen written is turned away |
| `plane` | choice | choice-not-written: in a managed project -- a machine of it serves a network, offers a service, ends a site link or holds its site's backups, or it has two administrators or more (Q-511, Q-515, Q-621) -- the single machine its atomos Management Plane runs on, whole and indivisible; the placement model's machine is recommended -- off the perimeter, no desktop session, a redundant pool, never asleep -- and a class, a router pair or an unknown machine is refused at its line; nothing in an image project, which a plane written makes a managed one |
| `proprietary` | choice | choice-not-written: in every project, whether its images take processor microcode, non-free firmware and codecs under patent pools; `true` is recommended, and `false` is `proprietary-left-out` wherever a machine would take any of it, which names what stays: Mesa's Vulkan Video decoders |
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
| `recovery.rotated.scope` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.rotated.uses` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.scope` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used` | record | none: never used |
| `recovery.used.admission` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.admitted` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.confirmed` | record | not yet confirmed |
| `recovery.used.confirmed.because` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.confirmed.by` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.confirmed.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.fingerprint` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.on` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `recovery.used.signature` | record | Refused: written by atomos's admin commands and signed; never by hand |
| `retention` | part | choice-not-written: in every project, with the period of each class of data it keeps a kind of (decision 0160) -- the security evidence's in every one, its machines keeping their journals |
| `retention.anonymous_aggregates` | choice | choice-not-written: where the project keeps anonymous aggregates, which nothing it builds does before the telemetry stores (roadmap M7.6), and refused before; 397d is recommended |
| `retention.personal_detail` | choice | choice-not-written: where the project keeps personal detail apart from the journal, which nothing it builds does before the resolver's refusal lines are kept apart (roadmap M7.69) or flows are kept (M7.53), and refused before; 7d is recommended |
| `retention.security_evidence` | choice | choice-not-written: in every project, the journal's period among the evidence's; 90d is recommended |
| `revoked_host_keys` | fact | none: no key revoked; `atomos ssh revoke` moves a machine's key here (decision 0268) |
| `roles` | list | none: no role, and nothing a person may use is granted by one |
| `roles.description` | fact | none: the role is known by its name alone |
| `roles.name` | identity | Refused: what the role is called, in the project's file and in every assignment of it; a right's word is refused (Q-482) |
| `sites` | list | choice-not-written: a project writes its sites, each its clock |
| `sites.cluster` | feature | none: the site runs no cluster, and no machine of it runs k3s (decision 0148) |
| `sites.cluster.machines` | fact | Refused: the machines that run the site's cluster, each a server and a voter of its etcd, the first its founder; nothing else says which machines are the servers |
| `sites.cluster.network` | fact | the one network every member is on at a fixed address, derived; refused where they share several, as only the operator knows which carries the cluster |
| `sites.country` | fact | derived from the timezone where tzdata names it one country's alone, else 00, the world domain; refused where a machine at the site has a radio and the zone is several countries' (D4) |
| `sites.hours` | fact | assumed `always`, the conservative answer: closing hours assumed would make an outage look free; a weekly time, `monday-friday 07:00-19:00`, when the site's people work, within which the continuity model counts an outage's hours (decision 0084) |
| `sites.name` | identity | Refused: the site's name, which a machine's `site` names |
| `sites.people` | fact | none is assumed: `atomos validate` refuses a site without it, all at once with the line to copy -- how many people work from the site is a fact only the project knows, the headcount the continuity model weighs an outage by (decision 0084, decision 0154) |
| `sites.position` | feature | none: the project keeps no position of the site for managing its machines; an application's position never comes from it either way (decision 0201, amended 2026-12-22) |
| `sites.position.latitude` | fact | Refused: where the site is, degrees north on WGS 84; atomos cannot know it |
| `sites.position.longitude` | fact | Refused: where the site is, degrees east on WGS 84; atomos cannot know it |
| `sites.position.radius` | fact | Refused: how far from the point the site's machines are; a position without it would claim a certainty nobody has |
| `sites.power_feeds` | fact | one is assumed (D5): how many independent power feeds supply the site's machines that name no room is a fact of the building atomos cannot know, read with each machine's `power_supplies`, and where machines others depend on draw from one the risk analysis raises `single-power-feed` in proportion (Q-613); refused at none |
| `sites.rooms` | list | none |
| `sites.rooms.name` | identity | Refused: the room's name, which a machine's `room` names |
| `sites.rooms.position` | feature | none: the project keeps no position of the room; an application's position never comes from it either way (decision 0201, amended 2026-12-22) |
| `sites.rooms.position.latitude` | fact | Refused: where the room is, degrees north on WGS 84; atomos cannot know it |
| `sites.rooms.position.longitude` | fact | Refused: where the room is, degrees east on WGS 84; atomos cannot know it |
| `sites.rooms.position.radius` | fact | Refused: how far from the point the room's machines are; a position without it would claim a certainty nobody has |
| `sites.rooms.power_feeds` | fact | one is assumed (D5): how many independent power feeds supply the room's machines is a fact of the building atomos cannot know, read with each machine's `power_supplies`, and where machines others depend on draw from one the risk analysis raises `single-power-feed` in proportion (Q-613); refused at none |
| `sites.timezone` | fact | Refused: the site's clock, the one thing a site is for |
| `telemetry` | feature | none: no machine ships its journal |
| `telemetry.authority` | fact | none: the receiver is under the project's domain, which the project's CA certifies; refused for a receiver outside it, whose authority atomos cannot know (decision 0122, item 7) |
| `telemetry.security` | feature | none: no security receiver; the journal's receiver is sent every security event already, with its OCSF class (decision 0356) |
| `telemetry.security.authority` | fact | none: the security receiver is under the project's domain, which the project's CA certifies; refused for one outside it, whose authority atomos cannot know, as `telemetry.authority` |
| `telemetry.security.to` | fact | Refused: the security receiver every machine of the project that ships its journal sends its security events alone to, a SIEM, `https://` with the receiver's name, never an address, and never the journal's receiver again (decision 0356); atomos cannot know where it is |
| `telemetry.to` | fact | Refused: the receiver every machine of the project ships its journal to, `https://` with a domain and the receiver's name, never an address (decision 0122); atomos cannot know where it is |
| `tests` | list | none |
| `tests.address` | fact | none: any address it is answered with |
| `tests.audit` | fact | none: a kind of test, one of which each test writes |
| `tests.authenticated` | fact | false: any answer, authenticated or not |
| `tests.body` | fact | none: the request carries no content; beside `http` with a method whose request carries one, a file on the build machine relative to the file that names it, read by `atomos test` and never put into the image |
| `tests.by` | fact | none: the test is asked as a client of `from` asks |
| `tests.command` | fact | none: a kind of test, one of which each test writes |
| `tests.contains` | fact | none: whatever the answer holds |
| `tests.dhcp` | fact | none: a kind of test, one of which each test writes |
| `tests.directory` | fact | none: a kind of test, one of which each test writes |
| `tests.disk` | fact | none: a kind of test, one of which each test writes |
| `tests.encrypted` | fact | none: a kind of test, one of which each test writes |
| `tests.file` | fact | none: a kind of test, one of which each test writes |
| `tests.files` | list | none: the test places no file |
| `tests.files.from` | fact | Refused: the file the test places; nothing else says it |
| `tests.files.mode` | fact | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `tests.files.owner` | fact | root |
| `tests.files.to` | fact | Refused: where the test places it; nothing else says it |
| `tests.free` | fact | none; beside `disk`, which needs it, refused without |
| `tests.from` | fact | none; with a kind asked from outside, which needs it, refused without |
| `tests.group` | fact | none: a kind of test, one of which each test writes |
| `tests.holds` | fact | true |
| `tests.http` | fact | none: a kind of test, one of which each test writes |
| `tests.journal` | fact | none: a kind of test, one of which each test writes |
| `tests.json` | fact | none: whatever the answer holds; beside `http`, an RFC 9535 JSONPath query that selects a node of the answer, its patterns RFC 9485 I-Regexps; refused beside `contains`, and with a pattern no text matches |
| `tests.kernel` | fact | none: a kind of test, one of which each test writes |
| `tests.latency` | fact | none: a kind of test, one of which each test writes |
| `tests.link` | fact | none: a kind of test, one of which each test writes |
| `tests.listening` | fact | none: a kind of test, one of which each test writes |
| `tests.logged_by` | removed | none: refused wherever it is written -- a command and the line a unit logs after it are a test's steps, the command and then `journal` (decision 0277 §3) |
| `tests.memory` | fact | none: a kind of test, one of which each test writes |
| `tests.message_id` | fact | none: a line with any message identifier; beside `journal`, the one its line carries |
| `tests.method` | fact | GET: the request curl sends, a page asked for |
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
| `tests.report` | fact | none: a command's test claims its exit alone; beside `command`, the file on the machine its suite writes its report to -- JUnit's XML, CTRF or TAP, read by what it is -- each case of which is a result of its own; refused beside `holds: false`, and in the verified system or the kernel's file systems |
| `tests.resolves` | fact | none: a kind of test, one of which each test writes |
| `tests.route` | fact | none: a kind of test, one of which each test writes |
| `tests.severity` | fact | none: a line of any severity; beside `journal`, the least severe its line is of |
| `tests.status` | fact | 200 |
| `tests.steps` | list | none: the test is of one kind; written, the test's checks and acts, one an item, taken in a world of the test's own (decision 0277 §3) |
| `tests.steps.address` | fact | none: any address it is answered with |
| `tests.steps.audit` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.authenticated` | fact | false: any answer, authenticated or not |
| `tests.steps.body` | fact | none: the request carries no content; beside `http` with a method whose request carries one, a file on the build machine relative to the file that names it, read by `atomos test` and never put into the image |
| `tests.steps.command` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.contains` | fact | none: whatever the answer holds |
| `tests.steps.dhcp` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.directory` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.disk` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.disturb` | fact | none: an act, one of which a step writes where it writes no kind -- a disturbance by the word `atomos test --leave-out` takes, done once, and the machine settled after it |
| `tests.steps.encrypted` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.file` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.files` | list | none: the test places no file |
| `tests.steps.files.from` | fact | Refused: the file the test places; nothing else says it |
| `tests.steps.files.mode` | fact | derived: Git's, 0644, or 0755 where the source's owner may execute it; refused without for an absolute `from` |
| `tests.steps.files.owner` | fact | root |
| `tests.steps.files.to` | fact | Refused: where the test places it; nothing else says it |
| `tests.steps.free` | fact | none; beside `disk`, which needs it, refused without |
| `tests.steps.from` | fact | none; with a kind asked from outside, which needs it, refused without |
| `tests.steps.group` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.holds` | fact | true |
| `tests.steps.http` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.journal` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.json` | fact | none: whatever the answer holds; beside `http`, an RFC 9535 JSONPath query that selects a node of the answer, its patterns RFC 9485 I-Regexps; refused beside `contains`, and with a pattern no text matches |
| `tests.steps.kernel` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.latency` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.link` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.listening` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.logged_by` | removed | none: refused wherever it is written -- a command and the line a unit logs after it are steps of their own, the command and then `journal` (decision 0277 §3) |
| `tests.steps.memory` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.message_id` | fact | none: a line with any message identifier; beside `journal`, the one its line carries |
| `tests.steps.method` | fact | GET: the request curl sends, a page asked for |
| `tests.steps.mount` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.network` | fact | on `from` |
| `tests.steps.ntp` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.package` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.ping` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.port` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.process` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.reachable` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.report` | fact | none: a command's step claims its exit alone; beside `command`, the file on the machine its suite writes its report to -- JUnit's XML, CTRF or TAP, read by what it is -- each case of which is a result of its own under the step's claim; refused beside `holds: false`, and in the verified system or the kernel's file systems |
| `tests.steps.resolves` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.restart` | fact | none: an act, one of which a step writes where it writes no kind -- the unit restarted, and the machine settled after it |
| `tests.steps.route` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.severity` | fact | none: a line of any severity; beside `journal`, the least severe its line is of |
| `tests.steps.status` | fact | 200 |
| `tests.steps.sysctl` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.timeout` | tuning | 10s |
| `tests.steps.tls` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.to` | fact | none; beside `link`, which needs it, refused without |
| `tests.steps.unit` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.upgrade` | fact | none: an act, one of which a step writes where it writes no kind -- the machine or workload upgraded (not built: roadmap M3.158) |
| `tests.steps.user` | fact | none: a kind of test, one of which a step writes where it writes no act |
| `tests.steps.valid_for` | fact | none: valid now; beside `tls`, how long the certificate stays valid at least, from the moment it is asked |
| `tests.steps.value` | fact | none; beside `sysctl`, which needs it, refused without; beside `json`, any node the query selects |
| `tests.steps.version` | fact | none: any version installed |
| `tests.steps.within` | fact | none; beside `latency`, which needs it, refused without |
| `tests.sysctl` | fact | none: a kind of test, one of which each test writes |
| `tests.timeout` | tuning | 10s |
| `tests.tls` | fact | none: a kind of test, one of which each test writes |
| `tests.to` | fact | none; beside `link`, which needs it, refused without |
| `tests.unit` | fact | none: a kind of test, one of which each test writes |
| `tests.user` | fact | none: a kind of test, one of which each test writes |
| `tests.valid_for` | fact | none: valid now; beside `tls`, how long the certificate stays valid at least, from the moment it is asked |
| `tests.value` | fact | none; beside `sysctl`, which needs it, refused without; beside `json`, any node the query selects |
| `tests.version` | fact | none: any version installed |
| `tests.within` | fact | none; beside `latency`, which needs it, refused without |
| `threats` | list | choice-not-written: where a machine of the project resolves upstream or forwards for others; the free feeds are recommended, and one left out is `threat-feed-left-out`; refused where no machine would take one |
| `threats.collection` | fact | none; one of `feed` and `collection` is written: the organisation's own TAXII 2.1 collection, taken only where declared, by its URL, `https://<host>/<api root>/collections/<UUID>/`, one a project (roadmap M5.175) |
| `threats.feed` | fact | none; one of `feed` and `collection` is written: a feed of the catalogue, by its word |
| `threats.key` | fact | none, for a free feed, where it is refused; refused where not written beside a feed published under a key, or a collection, whose key is its credentials, `<user>:<password>` |
| `time` | part | choice-not-written: where a machine of the project reaches the internet, its `servers`; nothing elsewhere |
| `time.servers` | choice | choice-not-written: where a machine of the project reaches the internet; PTB's, Netnod's and BEV's, two each, and Cloudflare's, over NTS, are recommended |
| `title` | fact | none is assumed: `atomos validate` refuses a project a person wrote without it, all at once with the line to copy -- the project's title for a reader, the release document's, is a fact only the project knows (Q-504, decision 0314) |
| `use` | removed | none: refused wherever it is written: the feeds a project takes, under their terms, are its `threats` (Q-496, Q-518, decision 0100) |
| `variables` | list | none |
| `variables.command` | fact | none; one of `value`, `file` and `command` is written |
| `variables.file` | fact | none; one of `value`, `file` and `command` is written |
| `variables.name` | identity | Refused: the variable's name, which `${name}` writes |
| `variables.parse` | fact | none: the value is the text as it is |
| `variables.timeout` | tuning | 60s |
| `variables.value` | fact | none; one of `value`, `file` and `command` is written |
| `variables.working_directory` | fact | the file's own directory |
| `volumes` | list | none |
| `volumes.backed_up` | standard | backed up, the standard; written only `false` -- the warning `not-backed-up`; `true`, the standard written, is turned away |
| `volumes.machines` | choice | choice-not-written: where several single machines that provide no network may hold workloads' data, the ones whose pools hold it, recommended where its workload's other local entries are; refused written where one may, and naming a machine that provides a network (F11) |
| `volumes.name` | identity | Refused: the volume's name, which a workload's `mounts` names; one namespace with the databases, key-value stores and buckets |
| `workloads` | list | none |
| `workloads.availability` | derived | derived from `tolerable_downtime` by BSI 200-2's scale and printed; never written, as `validate` says at its line |
| `workloads.buckets` | fact | none: no bucket |
| `workloads.command` | fact | the image's own program |
| `workloads.confidentiality` | fact | `normal`, BSI 200-2's baseline the standard protection is built for, unless a workload that depends on it needs more; a module states its own (decision 0084) |
| `workloads.dashboards` | fact | none: no dashboard of people's beside the one atomos generates; each a JSON file of the project's repository, by its path from the file that names it, read and checked as input from a person (decision 0278 section 7) |
| `workloads.database` | fact | none: no database |
| `workloads.image` | fact | Refused: the image it runs, pinned by its digest; nothing else says which program it is |
| `workloads.integrity` | fact | as `confidentiality` |
| `workloads.key_value_stores` | fact | none: no key-value store |
| `workloads.memory` | choice | choice-not-written: on every workload, the memory one copy is granted; nothing is recommended, as only the application's load says |
| `workloads.metrics` | feature | none: the workload serves no metrics of its own, and its dashboard shows what the platform reads of it (decision 0278 section 1) |
| `workloads.metrics.bearer_token` | fact | none: the endpoint is read without a credential; a vault reference where it asks for one -- the held finding `metrics-bearer-token` |
| `workloads.metrics.path` | fact | assumed `/metrics`, the convention of Prometheus's exposition format (D5) |
| `workloads.metrics.port` | fact | Refused: the port the program serves its metrics on; nothing else says it |
| `workloads.metrics.series_limit` | standard | 20000 series a scrape, the standard; written above it, the held finding `metrics-series-limit-raised`; 0, which keeps nothing, and 20000, which says nothing, are turned away |
| `workloads.migrations` | feature | none, where the workload has no database; beside `database` refused absent: how its schema changes is a fact only the image's maker knows (§4.3), which its `command` writes -- a block holds others, so the fact is its leaves' kind |
| `workloads.migrations.at_start` | standard | the migrator's command, the standard; written `true` where the application migrates itself when it starts -- the warning `database-migrates-at-start`; `false`, which does nothing, is turned away |
| `workloads.migrations.command` | fact | none, where `at_start` is written; beside `database` otherwise refused absent: the program of the image that migrates its schema, a fact only the image's maker knows (§4.3) |
| `workloads.minimum_access` | fact | assumed `write`, the conservative answer: recovery means its full service (D5) |
| `workloads.minimum_capacity` | fact | assumed `100%`, the conservative answer (D5) |
| `workloads.mounts` | list | none: no volume, and the workload is spread by the scheduler |
| `workloads.mounts.path` | fact | Refused: where the volume appears in the container, an absolute path, once |
| `workloads.mounts.volume` | fact | Refused: the volume mounted, by its name |
| `workloads.name` | identity | Refused: the workload's name, <name>.<domain> and its identity's last part |
| `workloads.own_access` | fact | assumed that it keeps access rules of its own, the conservative answer |
| `workloads.recovery_point` | fact | none stated: nothing is judged against it, but what the workloads that depend on it state (decision 0084) |
| `workloads.recovery_time` | fact | derived from `tolerable_downtime`, less the 85 s a lost machine's workloads wait before they are replaced; else none stated; written, at most `tolerable_downtime` |
| `workloads.replicas` | choice | choice-not-written: on a workload that mounts no volume, how many copies run; 2 is recommended; refused written beside a mount, which makes it one |
| `workloads.tolerable_downtime` | fact | none stated: nothing is judged against it, but what the workloads that depend on it state (decision 0084) |
| `workloads.uses` | list | none |
| `workloads.uses.restore` | choice | choice-not-written: where both workloads keep data that is backed up, whether they come back to one instant; `together` is recommended; refused written elsewhere |
| `workloads.uses.workload` | fact | Refused: the workload it calls, by its name |
