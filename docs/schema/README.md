# The configuration schema

A machine's file describes one system, and its project's file what its
machines share: the name each is entered under, the domain, the sites, the
networks ([projects](../planning/projects.md)). Neither carries a version:
the format is the one this atomos reads, and a field it does not know is
refused like any other. This page is a machine's file; what is the project's
says so.

Every rule the language follows — how a size, a duration or a rate is
written, what a name may be, how a reference looks, when a field is a yes/no
— is in [the rules](rules.md), and every block is held to them. Round 15
brings the language to them block by block, and makes every undertaking a
[project](../planning/projects.md); this page says what is built.

## The guiding principle

> **One must be able to see at a glance what is being built.**

Every rule the files follow serves it, and every rule is stated once, in
[the rulebook](rules.md), with its reason and where it is held; every
field's kind and what leaving it out means is [the table of
fields](fields.md). This page states none of them again: it shows them at
work, block by block, and links to each where it leans on it. The ones it
leans on most:

- a field sits on the noun it belongs to, and nesting is a real belonging
  ([S-BLOCK-1](rules.md#blocks));
- one thing has one spelling, and a field one type
  ([S-PRINCIPLE-4](rules.md#the-principles), [S-SHAPE-6](rules.md#shapes));
- every choice is written, once, and nothing else
  ([S-PRINCIPLE-3](rules.md#the-principles),
  [S-CLASS-1](rules.md#defaults-and-absence));
- keys and values are English words in `snake_case`, and an owner's term
  keeps its owner's spelling ([S-WORD-7, S-WORD-8](rules.md#words));
- the file says what is meant, never a program's option or a line of its
  file, and holds no loop, condition or step
  ([S-PRINCIPLE-2](rules.md#the-principles),
  [S-DERIVE-3](rules.md#derived-and-said)).

## Reachability has exactly one expression

Who may reach a thing is said on the thing reached, and in no other way
([S-REACH-1 and S-REACH-4](rules.md#reachability)):

```yaml
reachable_from: [private]
```

A service of the operator's own says what it `speaks`, the application
protocols its program answers in, and never a port -- the ports follow from
each protocol's standard ([the catalogue](protocols.md)) -- and what it
speaks opens nothing by itself: written without `reachable_from`, it is
refused ([services](#a-program-runs-as-a-service-of-its-own)); the internet
is reached by naming the network it reaches into (Q-336).

## Blocks

| Block | Shape | What it says |
| --- | --- | --- |
| `name` | string | **The project's**: the machine's entry in `atomos.project.yaml`, never its file. Identifies the build and is its host name, and is written into the image's identity — so renaming re-runs that step and every one after it |
| `description` | string | For a human reader: the machine's name for a person ([identity](../modules/identity.md)) |
| `organisation`, `title`, `language` | strings | **The project's**, written in every project a person wrote (Q-504, [decision 0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)): the organisation the project is of, as it names itself, and the project's title -- facts only the project knows, each one line, which `atomos validate` asks for -- and the organisation's language, a tag of BCP 47 (RFC 5646), `en` recommended, never a machine's `locale`: what the release document of every version says on its first page ([below](#whose-the-project-is)) |
| `emergency_contacts` | list | **The project's**: whom to reach in an emergency, each by its `duty` -- never a person's name (Q-489) -- with a `phone` as ITU-T E.164 writes it, a `mail`, or both. Optional; the release document names them ([below](#whose-the-project-is)) |
| `variables` | list | Values looked up once, before anything is built: a list of entries, each a `name` and one of `value`, `file` or `command`, each usable in the project's or machine's file as `${name}` ([below](#one-thing-a-configuration-may-look-up)) |
| `keyboard`, `locale`, `sleep` | strings | Each at the top of the file, in no block, and each a choice ([decision 0100](../decisions/0100-no-implicit-choices.md)): the console's keyboard layout, written on every machine -- `us` the recommendation, which `atomos init` writes --; the locale, written on every machine -- `C.UTF-8` recommended, the same on every machine and in every log, a person's language where a desktop session is configured --; and `sleep`, written on a machine that provides nothing and refused on one that provides something, which never sleeps: `allowed`, the recommendation, or `never`, the lid, the keys and idling ignored ([sleep](../modules/sleep.md)). The host name is the machine's entry's, and `timezone` and — rarely — `country` its site's, in the project; a machine on no site is on UTC |
| `packages` | list of strings | Debian packages to install. Recommends are never pulled in. A package of a sound server other than PipeWire is refused at its line ([below](#one-sound-stack)) |
| `files` | list | `from`, `to`, `mode` (octal, quoted; absent is Git's: `0644`, or `0755` for a source its owner may execute; `from` a file of the project, never absolute, no `..`, no link on the way naming an absolute path or leading out), `owner`, `group` (both default `root`), `recursive`, `dot_files`, and — to replace a file atomos writes, said in so many words — `replaces_atomos`; `security_documents`, the paths of what the supplier of what the copy brings in says of it (its CycloneDX bill, its OpenVEX or CycloneDX statements), each held to the bytes copied (decision 0281) |
| `users` | list | `name`; `service`, whether it is a program's account or a person's, a fact written on every account; `groups`; and `shell`, a choice written on a person's account -- `/bin/bash` the recommendation -- and refused on a program's, which has none |
| `pools` | list | Pools of ZFS, each with `disks`, `survives` (atomos's standard: the decision table's number for its disks, written only to depart from it), `headroom` (atomos's standard: a tenth of a pool of rotational disks and a twentieth of one of flash kept free of every dataset, written only below it, Q-509), `accelerate`, `encrypted`, `external` (default false: its members on the machine's own disks alone), `datasets` — each a `name`, the `path` it is mounted at, what it `holds` and its `zfs` properties —, on a virtual machine alone and there required, `capacity`: the room its partition offers on the virtual disk, sparse until written -- and `holds`, a list of words, each once: `backups`, which makes the pool the one its site's backups are pulled into and its machine the site's backup hub (Q-454, [`backup`](../modules/backup.md)), every pool of a machine it pulls `encrypted`; the project's `backup` says how often, `every`, and how long the hub keeps them, `keep` -- two choices, `1d` and `90d` the recommendations; `state`, the machine's own state on one of several pools; and `builds` and `tests`, which place a managed project's builds and tests on the machine, each written on a pool of a single machine there -- required once the plane's scheduler is built (roadmap M9.24) -- and refused in an image project, on a class and on a router pair ([the Management Plane](../../manual/src/concepts/the-management-plane.md)) |
| `time` | map | **The project's**: `servers`, the time servers its machines keep time from, names -- written relative or absolute, with one final dot, and taken as one -- or IPv4 addresses, each asked over NTS: a choice written where a machine of the project reaches the internet, PTB's, Netnod's and TimeNL's, two each, the recommendation (decisions 0100 and 0207) -- never over plain NTP, which has no field (Q-243) ([the time module](../modules/time.md)) |
| `domain` | string | **The project's**: the one name this instance answers to, inside and out -- required wherever a machine serves a network (Q-278): `home.arpa` (RFC 8375) for a home, a subdomain of the company's own for an office |
| `threats` | list | **The project's**: the threat feeds its machines refuse and drop by, each a `feed` of the catalogue and, where the feed needs an account, its `key`, a vault entry -- abuse.ch's URLhaus and ThreatFox -- and refused beside a free one. Which lists, under whose terms, is the project's to say: naming a feed accepts its terms, which go with whoever holds its key, never with atomos. A choice written where a machine of the project resolves upstream or forwards for others, and refused where none does: every free feed is the recommendation, which `atomos validate` proposes, each with its terms as its comment, where the list is missing; a free feed left out, or the list written empty, is a weakening that holds the build until the project acknowledges `threat-feed-left-out`. The feed's kind decides where it applies -- a feed of names or addresses where a machine resolves upstream, a feed of addresses or networks where it forwards for others. Security lists alone today; advertising, tracking and the other categories are to be opt-in, never recommended, and none is in the catalogue yet (Q-569, roadmap M5.54) ([threats](../modules/threats.md), decisions 0089 and 0100) |
| `allowances` | list | **The project's**: names a DNS threat feed lists that are let through all the same, on the resolver of every machine of the project that asks upstream -- each with `name`, the name, with every name below it; `because`, why it is safe, required, said wherever it is let through; `networks`, the project's networks whose clients it is for, every client where none is written; and `machines`, the machines it holds on, by the names the project file knows them by, every machine where none is written. A machine lets one through where it is among its `machines`, for those of its networks it serves; a network no machine of the allowance serves is refused at its line. Their one home is the project's file, as the networks are the project's (decision 0282's layout) ([threats](../modules/threats.md), decision 0089) |
| `cryptographic_exceptions` | list | **The project's**: the servers its machines ask, and the names they serve, let in below atomos's cryptography, each alone -- `server`, a host name, or `served`, a name the machines serve, in lower case, and `allows`: `classical_key_agreement`, a key agreed without a post-quantum exchange, or `tls_1_2`, TLS 1.2 as well. Every other server is asked, and every other visitor served, with a post-quantum key exchange -- SecP384r1MLKEM1024 between atomos's machines, with X25519MLKEM768 towards the outside -- and one that offers less is refused, the refusal naming this field. Each is held until acknowledged for its name, `older-cryptography-excepted` ([decision 0066](../decisions/0066-post-quantum-key-exchange.md) as amended). What atomos itself fetches -- a build's sources, the public time servers -- needs none: atomos approves it in the product ([what atomos approves](../downloads.md#what-atomos-approves-below-the-strict-key-exchange)) |
| `networks` | list | The project's networks this machine is on: `network`, the project's network by its name, `role` (`consumer`, the default, or `provider`), `address` (`dhcp` or an address; unwritten, a network with a `pppoe` block dials it, a provider's is the range's first host, a class's is handed out by DHCP, and a single machine's on a network with a `range` that a machine of the project provides is derived from its name, outside the `dhcp` run and past every host held, and said among the build's decisions), `pppoe`, `gateway`, `way_out`, `priority` (its place among several ways out, Q-272); and `socket` with `tagged`, where every machine has the same socket ([naming the socket](#naming-the-socket-when-every-machine-has-the-same-one)). What is the network's own — `range`, `vlan`, `internet`, `subdomain`, `dhcp`, `clients`, `wifi` — the project says once ([networks](../modules/networks.md#parameters)) |
| `bonds` | list | Sockets bundled into one a network's `socket` names: `name`, `mode`, a fact required on every bond, as the switch it is plugged into is set to (`lacp`, `active-backup`, `balance-rr`, `balance-xor`, `balance-tlb` or `balance-alb`; decision 0100), and `sockets` |
| `hardware` | list | Coarse hardware categories: `amd_graphics`, `intel_graphics`, `audio`, `wifi`. Everything here adds; nothing is on by default |
| `retention` | map | **The project's**: how long each class of the data its machines keep is kept (decision 0160), each a whole number of days and a choice written where the project keeps a kind of the class -- `security_evidence` in every project, the journal's days among it, `90d` recommended; `personal_detail` (`7d`) and `anonymous_aggregates` (`397d`) once something the project builds keeps their kinds, refused before ([below](#everything-logs-to-the-journal); the manual's retention page gives the sources); and `backups`, how long a hub keeps a backup, no class, written where a pool holds the site's backups, from `backup.every`'s days to `3650d`, `90d` recommended ([the backup module](../modules/backup.md)) |
| `dns` | map | `upstream`: where this machine asks about names it does not serve, each one it reaches. Needed once it serves a network and has a way out; with none, it answers its own names and refuses the rest at once (Q-268). On a machine that serves no network, the resolvers its own resolver asks, over TLS and every answer checked, whatever it is told by a network (the owner's answer of 2026-12-22, item 11.8); required beside a fixed address on a network nobody in the project runs that is its way out -- a server behind somebody else's router. The project's own names are asked of the project's machine that runs the network it is on. Every answer is checked against the root's keys before it is passed on; `dnssec: false` passes them on unchecked, which warns at every build. Every resolver is asked over TLS -- port 853, TLS 1.3 alone ([unbound](../modules/unbound.md#over-tls)) -- under the name its certificate proves: the one atomos knows for Quad9's, Cloudflare's and Google's, and `tls_name` for any other -- DNS4EU's refused over TLS, as they agree no post-quantum exchange -- required there; `tls_name: none` asks in the clear, a weakening acknowledged as `dns-in-the-clear`. The resolvers are asked by how fast they answer, not in the order written ([unbound](../modules/unbound.md)). What DNS threat feeds list is refused wherever it asks upstream ([threats](../modules/threats.md), decision 0089), but the names the project's `allowances` lets through for its clients. The feeds are the project's `threats`, each a feed of the catalogue and, where it needs an account, its `key` from the vault. Turning the protection off is no switch: it is the project's `threats` leaving the feeds out. The block is the image file's alone: the project's file takes no `dns` |
| `firewall` | map | `routes` saying what is permitted, from a network to a network. A machine a route crosses drops, logs and counts, both ways, what the feeds of addresses and networks the project's `threats` names list -- Feodo Tracker, Spamhaus DROP -- ([threats](../modules/threats.md), decision 0092). A free feed of addresses the project's `threats` leaves out is a build error until the project acknowledges `threat-feed-left-out` |
| `ssh` | map | `reachable_from`, and `users` with a declared key source. Absent means SSH is off |
| `vpn` | map | **The project's**, on the network it joins: `port` (default 51820), and `peers` — `name`, `address`, `key` (the device's public key, written by `atomos vpn add`; `generate` refused, D-20261229-2152-19), `tunnel`, a choice written on every peer: `split`, the recommendation, or `full`, which needs a way out. Its end is the network's provider ([WireGuard](#wireguard-joins-a-network-it-never-makes-one)) |
| `links` | list | **The project's**: the WireGuard tunnels between sites, each a `name`, `between` its two single machines, `port` (the one its name leads to unless written) and `networks`, the networks that cross it -- one of each end's at least, refused where it is missing, and nothing else crosses ([below](#a-link-between-sites-carries-the-networks-it-names)) |
| `location` | map | **The project's**, where a machine has a desktop, and there a choice: `lookup`, whom an application's position is looked up with -- `beacondb`, the recommendation, or `google` with the project's `key`; never nobody, since which application has the position is the person's alone (D-20261222-2231). A site's `position` and its `rooms`' are the project's facts for managing its machines, never an application's position ([where a machine is](#where-a-machine-is)) |
| `dyndns` | map | The instance's `domain` kept pointing at the public address: `dyndns2: <update URL>` or `rfc2136: <server>`, the kind as the field's name, `username` and `password` for dyndns2 or `key_name` and `key` for rfc2136 — the secrets as `vault:` references — and, behind somebody else's NAT, `address_from`; the domain is asked about every five minutes, the protocol's etiquette and no field ([DynDNS](#dyndns-keeps-the-domain-pointing-at-the-machine)) |
| `vault` | map | `unlock`: how the vault opens at boot — `passphrase`, `tpm` (an installation's) or `hypervisor` (a virtual machine's). Required wherever something needs a vault -- a secret referenced, the host key of SSH beside a pool, an encrypted pool's key, the backup's keys, a WireGuard tunnel's end, a link, the internal CA's certificates, the receiver's key of a machine versions are pushed to -- and without a default: which way decides who can open the machine's secrets. Refused where nothing is kept in it ([how the vault opens](#how-the-vault-opens)) |
| `services` | list | Programs run as services of the operator's own (M3.22): each a `name`, the `package` that brings the program (optional), its `command`, the application protocols it `speaks` ([the catalogue](protocols.md)) with the networks that reach them, `reachable_from`, the `countries` the internet reaches it from where it names a network the internet reaches into, and the paths it `reads`. Its unit is atomos's, under the baseline ([services](#a-program-runs-as-a-service-of-its-own)) |
| `kiosk` | map | What it shows — `url`, a page, with `allow` and `deny` for where it may and may not go besides its own origin, or `command`, any application — on which `display` (`graphical`, the default, or `text`), as whom — `user`, a service account `users` declares, never root. Absent means the machine shows nothing of its own accord ([a kiosk](#a-kiosk-shows-one-thing)) |
| `desktop` | map | A desktop session on the machine's screen: `users`, the people who sit at it, persons' accounts `users` declares; every application of the atomos Desktop, or those `applications` names alone, or every one but those `without` names. The browser comes with it, Chromium, the default for web pages, and the atomos Manual, whose pages every app's Help opens in it, offline. Refused beside a `kiosk`. Absent means nothing graphical of its own ([a desktop session](#a-desktop-session-is-for-the-people-it-names)) |
| `diagnostics` | map | The machine's one switch for detail ([decision 0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md)): `debug`, `[everything]` or a list of the components whose programs say their debug entries -- each named as the section that configures it, and `system` for the service manager, the kernel's core and atomos's programs no section configures -- and `expires`, required and written as it is, never by a variable, the day the raised detail ends, after the build's and at most 90 days on, judged by the build: debug detail is personal detail, and ends. The entries go to the diagnostic record, a journal of its own beside the machine's journal, never shipped. Absent, nothing debugs -- the standard, not a choice (§12d). No debug build exists and nothing raises the detail while the machine runs: a debug image is built, tested and rolled out like any other; on the day it expires atomos's programs say their normal detail again, every command says the block is past its day, and a build refuses it until it goes. Shown here alone, never in the reference's files: it is no setting of an ordinary machine ([detail for a search](#detail-for-a-search)) |
| `tests` | list | The operator's own tests (Q-186): each a `name` and one kind -- or `steps`, each a kind or an act -- `command`, `file` (with `contains`), `directory`, `mount`, `unit`, `process`, `sysctl` (with `value`), `kernel`, `user`, `group`, `package` (with `version`), `link` (with `to`), `listening`, `memory`, `disk` (with `free`), and from outside, from the network `from` names, `port` (with `network`), `route` (with `port`), `ping`, `resolves` (with `network`, `address`, `dnssec`), `http` (with `network`, `status`, `contains`, `timeout`), `tls` (with `network`), `ntp`, `dhcp`, `reachable`, `encrypted`, `audit`, `latency` (with `within`) (each with `network`) -- turned round by `holds: false`, a command or a page limited by `timeout` ([your own tests](#where-your-own-assertions-fit)) |
| `target` | `installation` \| `vm` | How the image reaches its machine, which is always an x86-64 PC that boots by UEFI from its disks (decision 0063). A choice written on every machine, `installation` the recommendation and `vm` for a virtual machine's disk; whether first-boot work is remembered follows from the pools ([pools decide](#pools-decide-what-the-first-boot-remembers)). `network_boot` is refused, naming Q-404: no machine boots over the network |
| `updates` | block | How a new version reaches the machine, where its project admits an administrator: `reachable_from`, the networks the machine's receiver answers on, where the administrator's `atomos publish` pushes it over mutual TLS -- the receiver needs a vault that opens at boot (`unbuilt-receiver` where there is none). A choice, written on a single machine on the project's networks where the project admits an administrator ([decision 0100](../decisions/0100-no-implicit-choices.md)): what decision 0098 derived -- the networks the project runs that the machine is on, but one the internet reaches into, one whose DHCP pool hands an address to any device -- a network for guests, until `for: guests` names one -- and one kept apart that the machine takes its address on by DHCP or from a session -- is its recommendation. `reachable_from: []`: by its installer stick alone, nothing listening for a push -- the warning `updates-by-stick-alone`, acknowledged with why. A class runs no receiver (`unbuilt-receiver`) and refuses the field; so does a project with no administrator ([updates](../modules/updates.md#parameters)) |
| `acknowledge` | list | Findings the configuration knows it raises, each of which holds the build until it is here: each a `warning`, the identifier it is said with; `subject`, which of its findings, where the entry raises one for each pool, network, account or port -- required there and refused elsewhere; `digest`, the digest of the facts it answers, as the refusal of the finding says it to copy -- required of every finding of the configuration, which an acknowledgement without one answers nothing of; `expires`, its last day where it has one -- required, a year ahead at the most, of a declared cryptographic exception's (Q-412); and `because`, the reason the configuration is right anyway — required, a sentence. Only a finding about the configuration's described state may be acknowledged, never one about an operation ([the findings](../findings.md#acknowledging-a-finding), decision 0154) |

A block is written where the machine has what it says; a machine that has
none of them builds a minimal, hardened Debian system that boots to a
console. Its choices are written all the same: `target`, `keyboard` and
`locale` on every machine, the project's `retention` once, `sleep` on one that
provides nothing, and each other where it applies -- absence means nothing, never something, and `validate` refuses
every choice missing at once, each with the line to copy and what atomos
recommends ([decision 0100](../decisions/0100-no-implicit-choices.md),
[fields](fields.md)).

## Which Debian, and how much of it

**One Debian, trixie, and nothing else** — there is no field for it. Every
image's root is laid from trixie's own essential and required packages, and an
image that says it is another is refused (round 15's 3.5, [decision 0044](../decisions/0044-one-debian-trixie.md)):
the next Debian is a port, made on a branch with the whole suite green on it,
and a new atomos -- the break is accepted rather than softened with a
compatibility layer for the release before (§12c). A build says so from half a
year before Debian's security team hands trixie over to LTS, on 2028-08-09, and
before LTS ends, on 2030-06-30 ([`debian-support-ending`](../warnings/debian-support-ending.md)). A configuration that still
says `release:` is refused, because a field that is read and ignored is a
configuration whose author believes something false.

Which Debian an image's packages are is read back from what `base-files`
says, `/etc/debian_version` — `13` and a point release, which is no other
Debian — and not from `os-release`, which says what the system is: atomos
([identity](../modules/identity.md), M24.56). The package sources name
trixie's suites, from the one place the release is named.

All four components are active on every target:

```
Components: main contrib non-free non-free-firmware
```

Not a field, and not a decision per configuration. Firmware a machine needs to
have working hardware lives in `non-free-firmware`, and a driver category that
cannot install what it needs is a category that does not work.

Everything central comes from the official Debian archive and from nowhere else
— no third-party repository, no `.deb` fetched from a web page, no upstream
installer script (§12c). Proprietary is fine where Debian ships it, and
every image takes what its hardware needs of it ([below](#what-is-not-free)).

## One thing a configuration may look up

Everything else in the file is written down. A variable is the exception, and it
exists because some values are facts about the machine the build runs on rather
than about the machine being built: the revision a source tree is at, the name of
a branch, a version number that is kept in one file.

```yaml
# atomos.project.yaml
variables:
  - name: release
    value: 2.4.1
  - name: revision
    command: [/usr/bin/git, rev-parse, --short=12, HEAD]
    working_directory: ../source
  - name: licence
    file: LICENCE.txt

description: "gateway ${release} (${revision})"
```

`variables` is a list of entries, as every named collection is: each its
`name` first, then exactly one source -- `value`, `file` or `command` --
and beside a source the fields that belong to it
([S-SHAPE-3](rules.md#shapes)). The name may then be used **in a value** as
`${name}`: a project's variable in the project's file and in every machine
file of the project, a machine file's variable in that file alone.

| Key | Where the value comes from |
| --- | --- |
| `name` | The variable's name, in the rulebook's one [grammar for names](rules.md#names): lowercase letters, digits and hyphens, a letter first -- `release`, `git-revision`; an underscore is refused |
| `value` | The file itself — text, a whole number, a decimal, `true` or `false`, a list, a table, tables inside a list. Not a null, which would leave empty a field that `${name}` was written in, and not a whole number past 9223372036854775807 either way: in quotes, either is text |
| `file` | A file of the project, by its path from the configuration -- never absolute, no `..`, no link on its way leading out: a configuration takes no file from the build machine, and a secret is the vault's, never a variable's: a regular file — a device or a named pipe gives for as long as it likes, and is refused — of at most 16 MiB |
| `command` | A program and its arguments, run on the build machine — with no environment it did not set, nothing on its standard input, and a minute to finish, output included, before it is stopped and named. Whatever it started in the background is stopped with it. At most 16 MiB on either of its outputs: past that it is stopped too, because a value is a version, a list or a table and not whatever a program prints |
| `working_directory` | Where that program runs. The configuration's own directory unless this says otherwise, and it may point outside it |
| `timeout` | How long that program has, beside `command` only, a duration: `60s` when it is not written, and no limit at all with `unlimited` — the one way to ask for that, written where everybody sees it, so that leaving the field out never means waiting for ever (Q-086). The commands run one after another, because one may read what another wrote |
| `parse` | `yaml`, beside `command` or `file`: the output is read as YAML — JSON included — and the value is a table or a list, held to the same rule as a `value`. Output that does not parse is an error at the variable, naming the command |

### What resolution is, and when it happens

**Once, at the very start** (§14b): before anything is checked, and long
before anything is built. The file is read as YAML first, every variable is
resolved, and each value is put into the file as read wherever a `${name}`
asks for it. What the rest of the tool sees is that configuration, with the
values in it, so nothing behind this point has anything left to look up.

That is what makes the cache correct without any special handling: a changed
variable changes the configuration, which changes the inputs of every step
derived from it, which changes their keys. A variable that feeds four files
invalidates four files.

### Substitution, never templating

The file is YAML as written -- to an editor, to the assistant, to a JSON
Schema -- and a variable enters it one way: `${name}` in a value, put in
after the file is read, on the parsed file and never on its text (Q-270,
[decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
section 4; the rule is [the rulebook's](rules.md#the-files)). Nothing a value
holds can therefore make indentation, a key or a line. There are no loops,
conditions, filters or arithmetic in a configuration: a value goes in as it
is.

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines

sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 10

variables:
  - name: release
    value: 2.4.1
  - name: keep
    value: 90d

retention:
  security_evidence: ${keep}

machines:
  - name: gw01
    instances: one
```

```yaml
# gw01.atomos.yaml
variables:
  - name: tools
    value: [tcpdump, ethtool]

description: "gateway ${release}, tag v${release}"
packages: ${tools}
```

`packages: ${tools}` is a list of two packages, as if the list were written
there: a value that is **exactly** `${name}`, written plain or in quotes,
takes the variable's value with its type -- text, a whole number, a decimal,
`true` or `false`, a list or a table. `security_evidence: ${keep}` is the
duration `90d`, read by the field as if it were written there. `release` and
`keep` are the project's, so its own file and `gw01` may use them, and every
other machine file of the project too.
Inside `[ ]` or `{ }` a reference is written in quotes -- `["${tools}"]`:
there `{` and `}` end a plain value, as YAML says, so `[${tools}]` does not
read; in quotes it is the same whole value, with its type.

Inside a longer text, as in the `description`, each `${name}` is **spliced
in as text**: text as it is, a number as its digits, a yes or no as `true`
or `false`. A list or a table has no one spelling as text, and is refused
there at its `${`.

The rest is short:

- **A key is never substituted.** A key is the schema's word or a name the
  file declares; `${name}:` is no reference.
- **`$${` writes a literal `${`**, and it is the one escape: a lone `$`,
  `$$x` or a crypt hash `$6$...` stay as written. A `${` that does not begin
  `${name}` is refused at it.
- **What a variable reads is data.** What a `file` or a `command` gives,
  and what `parse: yaml` reads from it, is never substituted again, at any
  depth: a command that prints `${x}`, `{{ x }}` or `{% if %}` gives exactly
  that text. Whoever writes the file a variable reads need not be whoever
  wrote the configuration.
- **A name is known where it is declared.** A project's variable in the
  project's file and every machine file of it, a machine file's in that
  file alone; a name declared in both is refused, naming both lines -- one
  name has one value wherever it is read.
- **Unknown and unused are refused.** An unknown `${name}` is refused at its
  `${`, naming the nearest names that are known; a variable no file of the
  project uses is refused at its `name`. Any later error about a value that
  came from a variable names the line and column of its `${`.

**A command's output and a file's contents are text, unless they are a number.**
Their text loses its trailing line breaks, and text written the way a number
prints -- `16`, `-3`, `1.5` -- becomes one, so that `disks: ${count}` with a
command that prints `2` is the number two. Anything else stays text, and the
rule is "the way a number prints" so that a value is never other than what
the command said: `0123`, `+4`, `1.50` and `2.4.1` stay text, because as
numbers they would print as `123`, `4`, `1.5` and not at all.

### A value is one value

By construction (Q-101, [decision 0021](../decisions/0021-a-value-is-one-value.md),
T2 of decision 0282): a value is put into the parsed file as **one node of
its type**, never as text, so what a file holds or a command prints is text,
never structure. A file holding `2.4.1` and then a line `ssh:`, put into
`description: ${release}`, is a description with a line break in it -- not
an `ssh` block -- and `nginx, openssh-server` put into
`packages: ["${name}"]` is one package with a comma in its name, which
validation then refuses.

Structure comes in only as structure: a list or a table written as a
variable's `value`, or a command's YAML read with `parse: yaml`.

### What a variable may not do

| | Why |
| --- | --- |
| Refer to another variable | Everything is resolved in one pass, with no order of evaluation to know: a `${name}` in the `variables` list is refused, and `$${` there is still a literal `${`. The list holds values; the rest of the file uses them |
| Be declared twice | A name in both the project's file and a machine's is refused, naming both lines: no shadowing and no override |
| Stand unused | A variable no file of the project uses is refused at its `name`, as a declaration that changes nothing would mislead its reader |
| Be looked up on `PATH` | A command is named by its absolute path — `/usr/bin/git`, not `git` — so which program ran does not depend on the environment the build happened to have (§15.7) |
| Reach a shell | A program and an explicit argument list, however long. No `sh -c`, no string that gets split |
| Run on the target | Nothing is resolved at boot. A machine whose configuration depended on what the network was doing that morning is a machine nobody can reason about |
| Run outside a build | Only a command that builds an image -- `atomos build`, `test`, `install`, `publish` -- runs a `command`. `atomos validate`, `atomos diff`, `atomos doc` and an editor say it as a command's value not run here, and a check that refuses its stand-in waits for the build (R139-7): in a project several administrators share, a `command` one writes would otherwise run with another's rights at their next check. `atomos lock update` runs one only for a value it fetches with, and fetches with none a configuration gives: it takes each command's value from the project's newest finished record the cache keeps, or the one `--from-record` names, and refuses one that record does not hold as declared now, naming `atomos build` |

### Where the values are recorded

In the build log and the build manifest, by name, value and source --
`atomos validate` prints them in its Variables section, the project's and the
machine's, a command's as not run here, and `atomos build` prints and
records them. A command's output is
an **input**, recorded like a package version, and not a third exception to
byte identity (§13).

## Hardware, in four words

```yaml
# workstation.atomos.yaml
hardware: [amd_graphics, audio]
```

Coarse on purpose. Whoever writes the file does not have the machine in front of
them, so a chipset is not something they can name — and the build cannot look,
because there is nothing to look at. A category says *there is an AMD card in
this machine*, and what that means in packages is the
[drivers module](../modules/drivers.md)'s to know.

| Category | What it means |
| --- | --- |
| `amd_graphics` | An AMD or ATI card: `amdgpu`, its firmware, the Mesa stack |
| `intel_graphics` | Intel integrated graphics: `i915` or `xe`, its firmware, the Mesa stack |
| `audio` | A sound card: the server, the ALSA configuration, the DSP firmware |
| `wifi` | A wireless card: the firmware, what the backend authenticates with, and the country it may transmit in |

**Nothing is on by default**, which is the whole of §12c: a machine that names no
category carries no graphics stack. And nothing a category does is a removal
— the Debian kernel keeps every module it shipped either way.

Two graphics categories rather than one because that is how the free drivers are
organised: two kernel drivers and two firmware packages, with one Mesa stack
above both of them. A graphics category is **the video path and no display
server** — OpenGL through EGL, Vulkan, video decoding through VA-API, the
firmware — because which display server a machine runs, X or Wayland, is not
this block's decision (§12c). Nothing it installs pulls in the X server, and an oracle checks
that against Debian's own dependency graph
([decision 0015](../decisions/0015-coarse-driver-categories.md)).

## Where a machine is

```yaml
# atomos.project.yaml
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 12
    position: { latitude: 52.52, longitude: 13.405, radius: 200m }
    rooms:
      - name: server-room
        position: { latitude: 52.5201, longitude: 13.4049, radius: 10m }
        power_feeds: 2  # the room's A and B feeds
      - name: office
location:
  lookup: beacondb  # free, no key; google with the project's key
machines:
  - name: files
    room: server-room
    power_supplies: 2  # one supply on each of the room's feeds
  - name: desk
    room: office
```

A site's `position` and its rooms' are the project's own data: where the
project meant its machines to stand, for managing them -- the fleet, the
risk analysis, physical security. `radius` is how far the true place may be
from the point, a distance: `10m` for a room, a few hundred metres for a
campus. None of it reaches a machine: it says where a machine should be,
not where it is.

A room is a part of a site and a failure domain, and a machine names the
room it stands in: what its machines share is said of it. Its `power_feeds`
-- a site's, for its machines that name no room -- is how many independent
power feeds supply them; a machine's entry says its own `power_supplies`,
how many supplies of its own it draws through, each on another feed -- one
key in one home each (decision 0282) -- and a bond's `switches` how many
independent switches its sockets reach: facts of the building, the machine
and the wiring, one assumed where none is written (D5), and a network on a
socket that is no bond reaches one switch. A machine of one supply, or of
two on a place of one feed, draws from one feed. A network whose socket is
bound at installation reaches switches nobody can know before, and is
judged by no build. Where machines others depend on share one feed, or
reach their networks through one switch, the risk analysis raises one
finding for the place, naming each of them -- `single-power-feed`,
`single-switch` -- where the project's scale makes it severe (Q-613, Q-617;
[the findings](../warnings/README.md)).

A desktop's applications ask where the machine is -- a map, the weather, a
clock's sunrise -- through the portal, as a person grants each of them, and
`atomos-location` answers ([decision 0201](../decisions/0201-the-location-service.md))
from what it measures, never from the project's site, its rooms or its
timezone. What it knows, in the order it is asked:

- **The access points around the machine, looked up**, for an application
  a person granted the precise position.
  Filtered: a hidden network, a mobile hotspot and every name with `_nomap`
  or `_optout` in it never leave the machine, and the rest only while that
  application's session runs. Never for an approximate grant, which is
  never given what they found either, and nothing is ever contributed to
  the service.
- **The public address, looked up**: a city's worth, the last resort, and
  what an approximate grant is given.

Where neither has found a position yet, an application waits for one.

A lookup's answer holds until the access points around the machine move, or
an hour at most, counting the hours the machine sleeps: the same
neighbourhood is not told the service again while it is the same, and never
twice within a minute. A lookup that failed is asked again after a minute,
and twice as long after each failure in a row. An application granted the
approximate position is given it coarsened, without its source or its age. On a gateway, the resolver
lets the chosen service's host through whatever a threat feed lists, and
no other service's.

`location.lookup` is a choice wherever a machine of the project has a
desktop, and refused where none has: `beacondb`, a free service that needs no
key, is recommended; `google` needs the project's `key` from the vault, and
warns [`location-on-google-maps-only`](../warnings/location-on-google-maps-only.md),
as Google's terms allow the positions it finds to be shown on its own maps
alone. No lookup at all is no choice: `none` is refused at its line, since
the person in front alone allows an application the position, and a
project never sets or presupposes a person's privacy -- a refusal for
everybody least of all (the owner, 2026-12-22,
[D-20261222-2231](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md)).
An approximate grant is given a
position coarsened to a 2 km grid with an offset of the machine's own that
moves slowly
([measurement 0147](../measurements/0147-the-coarsened-position-under-averaging.md)),
never closer. No position of a machine goes anywhere central: a site's and
a room's are the project's data, and a dashboard may show them.

## Whose the project is

```yaml
# atomos.project.yaml
organisation: Example Office
title: The Berlin office's network and machines
language: de
emergency_contacts:
  - duty: IT service desk
    phone: +49 30 5550100
    mail: desk@example.org
```

Every project a person wrote says whose it is and what it is (Q-504,
[decision 0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)):
`organisation`, as the organisation names itself, and `title`, the
project's title for a reader -- the first line and the title of the
release document every version comes with. Both are facts only the
project knows: `atomos init` leaves them as comments, and `atomos validate`
refuses a project without them, proposing each line with a placeholder it
refuses too, so that nothing stands in for the organisation's own words.
Each is one line of 256 characters at most, the bound the Management API
holds a display name to.

`language` is the organisation's, the language of the release document's
first page: a tag of BCP 47 (RFC 5646) of the forms `en`, `de-DE`,
`sr-Latn-RS` and `es-419` -- a language of two or three small letters, a
script of a capital and three small letters, a region of two capitals or
three digits. A choice, `en` recommended, which `atomos init` writes. It is
no machine's `locale`, a POSIX locale such as `de_DE.UTF-8` that sets what
the machine's console and programs say.

`emergency_contacts` are optional: whom to reach in an emergency, each by
the duty they hold -- a service desk, an on-call rota -- and never by a
person's name, which the project's history, keeping every version, does not
hold (Q-489). Each has a `phone`, as ITU-T E.164 writes it (`+`, then 8 to
15 digits, a space allowed between groups), a `mail`, or both. A duty that
reads like a person's name -- two or three words, each a capital and small
letters -- is the warning
[`contact-named-like-a-person`](../warnings/contact-named-like-a-person.md),
acknowledged where it is right.

## What is not free

Every image carries the proprietary parts its hardware needs, where they
are well maintained and sensible: processor microcode, the firmware most
wireless, graphics and audio hardware needs, and codecs under patent pools
-- H.264, HEVC, VC-1, AAC ([decision
0118](../decisions/0118-one-consent-for-everything-proprietary.md) as
amended; the owner, 2026-12-29). No field says it and nothing asks it:
whoever builds an atomos image agrees to their terms, `atomos build` says
so in one line, and the manual's page [What is not free in an
image](../../manual/src/concepts/what-is-not-free.md) names each part.
`atomos validate` says, as a decision of each machine, what its image
carries. A project that writes `proprietary` is refused at the key, which
is removed ([fields](fields.md)). What it takes follows from what atomos
knows of the hardware:

| | Real machine | Virtual machine |
| --- | --- | --- |
| Both vendors' microcode, loaded early from the UKI | taken | never: the kernel loads none under a hypervisor |
| The general firmware ([kernel](../modules/kernel.md)) | taken | never: virtual hardware needs none |
| A hardware category's firmware and a graphics card's video decoding ([drivers](../modules/drivers.md)) | where the category is written | where the category is written |
| GStreamer's bad, ugly and libav sets ([media](../modules/media.md)) | with a desktop session | with a desktop session |

## One sound stack

```yaml
packages:
  - pipewire-jack  # PipeWire's JACK interface; jackd2 is refused here
```

An image carries one sound stack, PipeWire, and no other sound server beside
it (Q-593, the desktop rulebook's R18.7): PipeWire's own layers serve the
programs written for another server's interface -- `pipewire-pulse`, which
every image with sound carries, for PulseAudio's; `pipewire-alsa` for ALSA's
default device; `pipewire-jack` for JACK's, while packages are Debian's (the
base built from upstream releases builds no JACK, [decision
0300](../decisions/0300-the-exit-from-debian.md)); and none for Bluetooth
headsets, as atomos 1.0 has no Bluetooth ([decision
0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)). A package of
another server -- `pulseaudio`, `jackd`,
`jackd1`, `jackd2`, `nas`, `rplay-server`, `sndiod`, `osspd`,
`bluez-alsa-utils` -- is refused where `packages` or a service's `package`
names it, saying what serves its programs instead (roadmap M22.147).
`validate` reads no archive's index, so a server that only another package
needs -- `qjackctl` needs JACK's, `pavucontrol-qt` PulseAudio's daemon or
PipeWire's, the daemon first -- is refused by the build, before its first
step runs, naming what asks for it; where that is a choice beside
PipeWire's layer, the refusal says to write the layer -- `pipewire-pulse` --
in `packages` beside it, which takes PipeWire's (a project's packages are
resolved before the media stack's step; roadmap M15.134). Refused, never warned of: a second
server opens the sound card itself, where PipeWire's indicator and each
app's declared capture do not reach, so no machine has one harmlessly, and
the owner's "no other sound stack shipped" leaves nothing to acknowledge.
The clients' libraries and tools, `libpulse0`, `pulseaudio-utils` and
`libjack-jackd2-0`, serve nobody and are taken as any package is.

## Which country the radio is in

A wireless card may only use the channels and power levels that are legal where
it is, and the kernel has to be told the country. That is **derived** from what
the files already say, not a field anybody has to fill in (Q-067, as Q-518
amends it):

1. the site's `country`, when it is written;
2. the site's **timezone**, through tzdata's own table of which countries keep
   each zone (`zone1970.tab`), where it names exactly one — `Europe/Vienna` is
   Austria. A zone several countries keep alike names none of them —
   `Europe/Berlin` is Germany's, Denmark's, Norway's, Sweden's and Svalbard's
   clock — and a site with a radio at it then writes its `country`, which is
   refused where it is not;
3. `00`, the **world domain**, when neither says anything and no radio needs to
   know: the most restrictive one there is, and legal everywhere. A radio whose
   site's zone names no single country — `UTC`, which a machine of a project
   with no sites keeps, among them — is refused until a site writes its
   `country`.

The locale is never asked: radio law is about where the machine is, and a clock
is set for a place while a language is a preference — `en_US` on a machine in
Berlin says nothing about Berlin.

```yaml
# atomos.project.yaml
name: lobby
sites:
  - name: vaduz
    timezone: Europe/Zurich
    people: 6
    country: LI        # the clock is Swiss; the machine is in Liechtenstein
machines:
  - name: kiosk01
    instances: one
    site: vaduz
```

A site's `country` exists for the case the derivation cannot settle — a zone that
spans a border, a machine whose clock is kept for somewhere else — and is an ISO
code in capitals: `de` is refused, because it is also a language, and a field that
read a language as a country would be the ambiguity it exists to remove. Whatever
the answer, it is printed when the machine is built, with what it was derived
from, and the running machine is asked which country its regulatory core is
actually using.

## A virtual machine's disk is the installer's

```yaml
# runner.atomos.yaml
target: vm
pools:
  - name: data
    capacity: 8GiB
    disks: 1
    datasets:
      - name: work
        path: /srv/work
acknowledge:
  - warning: data-without-backup
    digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
    because: the hypervisor snapshots the virtual disk every night
```

`target: vm` is built as every machine is: its UKI, its system for a slot
and the boot loader. Its disk is written by the installer,
`atomos installer write runner.img runner.atomos.yaml`, as the one sparse
raw image every hypervisor imports, with the descriptor VMware is to read it
through beside it (`runner.vmdk`, Q-427; not yet run on VMware: roadmap
M11.7), and in the logical sectors
`--sector-size` says its hypervisor presents
([decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md),
[the command](../../manual/src/concepts/how-a-machine-is-installed.md#a-virtual-machines-disk)): a partition table, an EFI
System Partition of a gibibyte with the UKI on it, the system's two slots,
and **one partition per pool**, in the order `pools` declares them, empty and
marked by a GUID drawn as the disk is written and listed on the ESP, which
the machine creates the pool
on at its first start, as an installed machine creates its pools (Q-370,
[storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
The disk is at least 20 GB, as every boot disk is, and larger where its
pools need it. Which hypervisor it is for is said when it is written, not
when it is built: a disk in other sectors is a second `write` of one build.

Its cards are the build's to name. Whoever attaches a card to a virtual
machine chooses its hardware address, so the build of a single virtual
machine derives its settings: each wired network its file binds to no
`socket` on a card of its own, at an address derived from the project's, the
machine's and the network's names, which bind the image and are written
beside it as `runner.derived.settings.yaml` -- the addresses its hypervisor
gives its cards, which the build's summary says under **Hardware** with
every other card the image is bound to
([the settings](../settings.md#a-virtual-machines-settings-are-derived),
roadmap M11.8). An address another card of the project has is refused.

A virtual machine's pool has as many datasets as an installed machine's:
the machine creates them with the pool, and nothing about them is laid out
on the disk.

The capacity is the pool's own, **written on the pool and on a virtual
machine's alone** (Q-070, placed on the pool by the owner on 2026-12-14): a real
machine's pools are sized by disks the build never sees, so there a pool says
how many disks it needs and nothing more, and a `capacity` is refused; a virtual
machine's disk is laid out whole by the installer, and every one of its pools
says how large its partition is. A capacity is a whole number and a binary unit — `512MiB`, `8GiB` — and at
least 512 MiB, because ZFS keeps back up to half of a small pool and the first
pool keeps room for the journal, the device vault and what the services keep
(Q-287, decision 0094); all the pools
together are a pebibyte at most, because `atomos test` starts a virtual
machine from a qcow2 laid out around its UKI, and QEMU opens no qcow2 file
past two pebibytes. `8G` and `8GB` are refused: one of them means a power of ten and
the other might.

A VM with no pools is a disk with only the ESP and its slots — stateless, for a pipeline runner
that is thrown away — and **repeats its first-boot work every time**; with a pool
it has somewhere to remember it (Q-071) -- and what its services keep, a
DHCP server's leases and the threat feeds' zones, which without one are lost
at every start, said as the warning `state-in-memory`, which stops the build until it is acknowledged (decision 0094);
and the timers' records, so that a scheduled run missed while it was off is not made up, said as the build's decision. All
three are printed when the machine is built. Its console is the serial line, where a pipeline reads it, and
it carries no firmware blobs, because virtual hardware needs none.

## A finding is acknowledged with a reason, or the build stops

A finding about the configuration holds the build until the file
acknowledges it, by its identifier, its `subject` where it has one, the
digest of the facts it answers, as the refusal says it to copy, and why
([S-ACK-1 to S-ACK-7](rules.md#acknowledging-a-deviation)); each finding's
page under [`docs/warnings/`](../warnings/README.md) says why it is raised
and what to do. A finding raised at a line of the project's file is
acknowledged there, once for every machine of the project -- `isolation:
none` on the project's network, rather than in each provider's file:

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
networks:
  - name: visitors
    range: 192.168.60.0/24
    vlan: 60
    dhcp: 192.168.60.100-192.168.60.250
    isolation: none
  - name: external
    internet: exposed
machines:
  - name: gw01
    instances: one
acknowledge:
  - warning: clients-not-isolated
    subject: visitors
    digest: 39485fc0b460c59d634fda38a8f97f29b8580c7d5d719a9c9e57b49942b64b2e
    because: the visitors' telephones cast to the lobby's screens directly
```

and a machine's file what is its own; a gateway that knows one of its
findings:

```yaml
# gw01.atomos.yaml
networks:
  - network: visitors
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:11.0
    tagged: false
dns:
  upstream: [9.9.9.9, 149.112.112.112]
acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
vault:
  unlock: passphrase
```

The finding is then said as acknowledged, with the reason, and the build's
record keeps both
([acknowledging a finding](../findings.md#acknowledging-a-finding)).

## The velocity brake limits what administrators do, not who they are

A stolen administrator key, or an administrator's own mistake, does its harm
by doing much at once: every administrator replaced in an hour, every backup
deleted in a day. The project's `brake` block (decision 0097) says how many
acts of each class one administrator may make within an hour and within a
day before the machine that carries them out blocks the next, until an
approval releases it (`atomos approve`), and how many all of them together
may (under `project`). Known bulk work is planned instead: approved before,
naming every act (`atomos publish --planned`, then `atomos approve
--machine`).

```yaml
# atomos.project.yaml
brake:
  administrator_grants: [2/h, 3/d]
  backup_reductions: [1/d]
  project:
    administrator_grants: [4/d]
```

Each class is a field of its own, a list of rates -- a count over `h` or
`d`, or both; a window left out keeps atomos's default, and an hour's is
held to a day written below it. Every class not written keeps its default,
for one administrator here and for every administrator together under
`project`, where each default is twice one administrator's: a limit for
the project stops what many keys, or one person under several names, do
together.

| Field | What it counts | Default |
| --- | --- | --- |
| `administrator_grants` | administrators added, given another key or more days, the recovery key replaced | `[3/h, 5/d]` |
| `administrator_removals` | administrators taken away, or their days cut | `[5/h, 10/d]` |
| `publications` | versions published for machines | `[5/h, 20/d]` |
| `device_admissions` | devices admitted to the project | `[50/h, 100/d]` |
| `device_locks` | devices locked out | `[50/h, 100/d]` |
| `certificate_revocations` | certificates revoked | `[20/h, 50/d]` |
| `shell_access` | shells opened on machines | `[20/h, 50/d]` |
| `secret_reads` | secrets read | `[50/h, 200/d]` |
| `secret_changes` | secrets changed | `[20/h, 50/d]` |
| `deletions` | data deleted | `[10/h, 20/d]` |
| `backup_reductions` | backups deleted, retention cut, a target taken away | `[2/h, 3/d]` |
| `weakenings` | settings weakened, a limit raised among them | `[5/h, 10/d]` |
| `identity_changes` | persons' identities changed | `[50/h, 100/d]` |
| `containment` | machines contained | `[5/h, 10/d]` |

A limit lowered takes effect at once: each machine judges an update by the
lower of the limits it runs under and those the update declares. One raised
above its default weakens every machine: the warning `brake-raised` until
the project acknowledges it with a reason, and on each machine a weakening
that needs four eyes, judged under the old limits before the version
carrying it is written. Half a limit reached is said as an alert; nothing
is ever unlimited. Today the machines' updater carries out four classes --
administrator grants and removals, publications and weakenings -- from
what a release declares; the others are counted where their executors come
(decision 0097).

## One password policy, and the one thing a project may change in it

Every password a person of the project chooses -- at a machine's screen
and console, for a polkit prompt, in Identity, wherever one is set -- is
held to one policy, by one implementation (decision 0270). Unwritten, it is
the standard, NIST SP 800-63B-4's: fifteen characters at least, up to 120
of all of Unicode, counted in its normal form (NFKC), so that a password
typed on another keyboard is the same password; no rule of composition and
no expiry, which make people choose worse passwords, not better ones; the
list of passwords known from breaches that every release ships, which an
attacker guesses first; nothing made of the project's or a person's own
names; and after five failures in a row a wait that doubles from half a
minute to an hour, for that account alone and never for good, so that a
guesser gets a few dozen tries a day and the person is never locked out for
good: whoever types wrong passwords for an account makes it wait, an hour at
most at a time.

The one thing a project writes is the minimum:

```yaml
# atomos.project.yaml
passwords:
  minimum_length: 8
```

From 8 to 64. Above fifteen it is stricter. Below it, it is right only where
every login also asks a second factor, which NIST lets go to eight: the
warning `passwords-below-standard` until the project acknowledges it with
its reason. Fifteen written is the standard written, and is turned away.
The list, the wait and the absence of composition rules and expiry are not
written: each is the standard because the weaker versions are worse.

Until the login daemon is laid into the images (roadmap M6.29), no machine
holds a written minimum -- every account's password is locked, and nothing
sets one -- so a `passwords` block is the held finding
`unbuilt-password-policy`, acknowledged once in the project's file.

## Roles: what people may use, never who they are

```yaml
# atomos.project.yaml
roles:
  - name: household
    description: The people who run the house's automation
  - name: accounting
```

A role is what the project's people may use, declared once in the
project's file (Q-356): permissions arise only in configuration, so a role
is written here and checked with everything else. Who holds it is not: the
organisation's people and their groups are runtime data (Q-356, Q-392),
and a person is to hold a role because atomos Identity assigns it to a
group the person is in, at run time through the management API, recorded
in the ledger (Q-354; roadmap M6.10). An Identity group permits nothing of
its own and is never written in a file -- nor is it the `groups` of an
account a machine declares, which are the machine's Unix groups.

Each role has a `name`, once in the project, by [the grammar of
names](rules.md#names) and by none of the administrators' rights' words:
those are the control plane's, atomos's own and the signed administrator
list's (Q-482, Q-392), and a role is the operational plane's. A
`description`, one line, says what the role is for to whoever assigns it.
A machine's file that writes `roles` is refused at the key.

What a role permits is written with it, each kind of thing as its block is
built: dashboards and an application's data, metrics and logs (the owner,
2026-12-22; roadmap M7.6), printing (M12.2), a person's SSH access with
the key Identity holds for them (decision 0096). No role ever permits root
or a network: elevation is the administrator list's alone, and a device's
network follows from its certificate or its port -- what a port or a RADIUS
answer gives a device is its class (Q-487), never a role. How the permissions of
several roles add up is one rule for every kind ([the
rules](rules.md#roles-and-groups)).

Until a kind is built and Identity assigns roles, a role is its name alone
and nothing holds it, so a `roles` block is the held finding
[`unbuilt-roles`](../warnings/unbuilt-roles.md), acknowledged once in the
project's file.

## Why the output block sits last

It is the last thing you want to know when reading a file: first what the system
*is*, then what artefact to produce from it. Putting it first would mean
scrolling past packaging detail to reach the substance.

## A whole configuration

A router with three networks -- the office's, the printers' of their own
and the provider's line -- and a pool of two disks.
If it cannot be understood in one pass, the schema is wrong and the schema is
what changes.

Everything below **validates today**, and a test proves it: every fenced block
in this documentation that is a whole machine's file — its first line names
it, `# gw01.atomos.yaml` — is extracted and put through the check step as
that machine of [the documentation's project](../project/atomos.project.yaml),
so an example that goes stale fails the build (§8). The router's name, the
domain, its clock and what is the networks' own are the project's.

```yaml
# gw01.atomos.yaml
description: Gateway for the Berlin office


keyboard: de
locale: de_DE.UTF-8

files:
  - from: ./motd
    to: /etc/motd
    replaces_atomos: true  # the office's own greeting of an SSH login

# Only the project's administrators who hold `full` on this machine act as
# root here, through run0 (Q-364 as changed on 2026-12-23); no group grants
# root. atomos's authority behind run0 is roadmap M4.125, not built yet.
users:
  - name: nick
    service: false

pools:
  - name: system
    disks: 2
    datasets:
      - name: srv
        path: /srv

networks:
  - network: private
    role: provider

  # The printers, a network of their own: a printer is put on it by its
  # port or its certificate, and what it may do is its network's.
  - network: printers
    role: provider

  - network: external
    pppoe:
      username: ISP-user
      password: vault:pppoe-isp

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: private
      to: external
      ports: [tcp/80, tcp/443]
    # The office prints, over IPP; the printers reach nothing at all.
    - from: private
      to: printers
      ports: [tcp/631]

ssh:
  reachable_from: [private]
  users:
    - user: nick
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample nick@workstation

vault:
  unlock: tpm

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: data-without-backup
    digest: 6bb354091d84d9fef149d3d5fb40bf143915555323942cd79700a8f204271d29
    because: the page shows the machine alone, without the hub its site would have
```

What it does not write is the default, and said among the build's decisions:
an installation, its UKI the one output, and the vault -- which the PPPoE
password and the SSH host key are kept in -- opened by the TPM.

### WireGuard

The **WireGuard** block is built
([below](#wireguard-joins-a-network-it-never-makes-one)). What it is, is
settled — WireGuard joins a network and never creates one
(Q-017) — and so is how it is written
([Q-132](../planning/decided.md#q-132--how-wireguard-and-the-exposure-block-are-written)).

### What the internet reaches

What is named for it (Q-336), service by service: the network marked
`internet: exposed` is named in a `reachable_from` like any other network,
and a public service is an ordinary setting. Where what it opens has no
business on the internet -- SSH, a resolver, a clock, DHCP,
administration -- the build warns with the reason
([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)).
WireGuard's port needs no line: reaching it from outside is what an access is
for. Every build lists what the internet reaches among its decisions, and
`atomos validate` lists it for every machine of a project together. Nothing
else is reached: services, never ports, and never a network -- a route from
it is refused.

A public service may be narrowed to the countries its senders are in,
`countries: [DE, AT, CH]` -- ISO 3166 codes in capitals, as a site's
`country` -- by DB-IP's database, which the machine fetches and keeps
current (decision 0092). It narrows the network the internet reaches into
alone, IPv4 alone, and is an additional factor, never the protection: a
sender abroad behind a VPN at home is let in, and one DB-IP places wrongly
is not. Until a database is fetched and believed, the month of it the
image was built with narrows the service, from the first start: the
service is never reached from the whole internet for want of data. A
project's lock list pins that month, and `atomos lock update` raises it:

```yaml
services:
  - name: booking
    command: [/usr/bin/booking]
    speaks: [https/8443]
    reachable_from: [lan, uplink]
    countries: [DE, AT, CH]
```

`domains`, plural, is gone rather than pending: there is **one** domain for the
whole instance, inside and out, and networks take subdomains below it.

Six example projects hold the part of this that is implemented today, and a
test asserts each of their machines validates and builds. They grow as the
schema does, so the examples and the code cannot drift. Each has a README
that says what it shows, which file to read first, and the steps from a
checkout to its images, which its test takes word for word.

| | |
| --- | --- |
| [`office/`](../../examples/office/README.md) | A gateway, [`gw01.atomos.yaml`](../../examples/office/gw01.atomos.yaml): three networks -- its administrators' own among them, which versions are pushed from -- a firewall's routes, a pool, SSH and a vault of its own; and [`files.atomos.yaml`](../../examples/office/files.atomos.yaml), a file store with a pool of two disks on the network the gateway runs |
| [`lobby/`](../../examples/lobby/README.md) | A kiosk, [`kiosk01.atomos.yaml`](../../examples/lobby/kiosk01.atomos.yaml): installed, no pools, no SSH, one network it does not run, bound by the settings it is built with, and one page on its screen |
| [`ci/`](../../examples/ci/README.md) | A virtual machine, [`runner.atomos.yaml`](../../examples/ci/runner.atomos.yaml), with a pool for work, whose disk the installer writes as the one raw image every hypervisor imports, with a partition per pool |
| [`laptop-desktop/`](../../examples/laptop-desktop/README.md) | A person's laptop, [`kq7zvx.atomos.yaml`](../../examples/laptop-desktop/kq7zvx.atomos.yaml): the atomos Desktop at power-on, its graphics', sound's and Wi-Fi's firmware, and one encrypted pool on its USB disk whose datasets keep its work and its release key across a start; its person's home is the image's, begun anew at every start, until the person's home lies on the pool under the person's key (roadmap M6.39) -- [how it is installed](../planning/the-laptop-desktop.md) |
| [`studio/`](../../examples/studio/README.md) | How machines refer to each other: a router that runs four networks, a [file server](../../examples/studio/files.atomos.yaml) and an [intranet](../../examples/studio/intranet.atomos.yaml) on a network of their own, each at the address its name leads to, and a class of [desks](../../examples/studio/desk.atomos.yaml) that names none of them -- the router's routes, the project's backup target and a test one machine asks of another ([its validation](../../manual/src/concepts/how-a-configuration-is-checked.md#a-project-read-whole)) |
| [`company/`](../../examples/company/README.md) | A project's layout: three sites, each with its [gateway](../../examples/company/gw-berlin.atomos.yaml), joined by WireGuard links the project declares once, a [file server](../../examples/company/files.atomos.yaml) at the head office and a class of [laptops](../../examples/company/laptop.atomos.yaml) |

Several rather than one because the interesting rules are the ones that apply to
only some machines -- a virtual machine's disk partitions, a machine with no
pool that remembers nothing of a start -- and those are only exercised by a
configuration that would want them.

### The reference: every field, once

[`reference/`](reference/atomos.project.yaml) is a project whose files write
every field the configuration has, each with a comment saying what it means
and its default: the place a field is looked up, not a design to copy. Its
[`reference.atomos.yaml`](reference/reference.atomos.yaml) is one machine
with every field one machine can have; what excludes one of those -- a
virtual machine's disk, a program on a kiosk in place of a page, DynDNS by
DNS UPDATE, a way out chosen among several, the applications a desktop
leaves out against the ones it takes -- is on
[`branch.atomos.yaml`](reference/branch.atomos.yaml),
[`desk.atomos.yaml`](reference/desk.atomos.yaml) and
[`lab.atomos.yaml`](reference/lab.atomos.yaml), and the project's own
fields, the administrators' signed list among them, in its project file.

A test walks the schema's types as the reader reads a file -- through serde,
never from a list kept by hand, into every block, list and variant that
carries something -- and fails on a field the reference does not write in a
file of its kind: a machine's field in a machine's file, the project's in
the project's, so that a field is added there in the commit that adds it to
the schema. The fields the types read and a file may not write -- what is
the project's, in a machine's file -- are each shown to be refused by a file
of that kind
([`reference.rs`](../../crates/atomos-config/tests/reference.rs)). The
reference passes the check with every example; the administrators' keys are
a year's (Q-389), a test fails a month before their day, and
`cargo xtask build golden --package atomos-cli --test admin --only
the_reference_s_administrators_are_those_atomos_admin_writes` writes them
anew with the commands that write them in every project, run by the test
([`admin.rs`](../../crates/atomos-cli/tests/admin.rs)) that holds them
whenever it does not bless.

## A kiosk shows one thing

```yaml
# kiosk01.atomos.yaml
users:
  - name: kiosk
    service: true
kiosk:
  user: kiosk
  url: https://intranet.example.com/lobby
  allow: [https://cdn.example.com, 'https://*.example.com']
  deny: [https://intranet.example.com/admin/]
```

A kiosk is three choices that combine freely (Q-109, Q-113), and everything
else about it is decided ([the kiosk module](../modules/kiosk.md)): on the
first console, confined as far as what it shows goes.

**What it shows.** A web page on the network, `url`, shown by Chromium in
kiosk mode. The page goes nowhere but **its own origin and what
`allow` lists, and not to what `deny` lists** (Q-153, Q-194): an entry is a
scheme, a host — `*.example.com` for the domain and every name under it — a
port if not the scheme's, and the start of a path, `https://example.com/docs/`.
The entry that says the most about an address decides it — the longer host,
then the longer path — and where an allowing and a denying one say as much, it
is denied; a `deny` that covers the page itself is refused. Every other address
is refused by the browser's managed policy, and is never even asked for
([where the page may go](../modules/kiosk.md#where-the-page-may-go)). **Or any application**, `command`: the program by its absolute
path and its arguments, run as written — installed with `packages`, put there
with `files`:

```yaml
kiosk:
  user: kiosk
  command: [/usr/bin/foot, --fullscreen]
```

**On what.** `display: graphical`, the default: the atomos Desktop's compositor
in its kiosk profile, on Wayland — a graphical application there speaks
Wayland, because nothing atomos ships brings an X server. Or `display:
text`: no display server at all, the command alone on the first console,
drawing in text. A page needs a browser, and a browser
a compositor: `url` with `display: text` is refused.

**As whom.** `user`, a reference and never a declaration: the account is
declared under `users`, as a service's is — `service: true`, because the kiosk
is shown to whoever walks past and the account it runs as has no way in. A name
`users` does not declare, or a person's account, is refused at `kiosk.user`, and
so is a kiosk that names none. **A kiosk never runs as root** (Q-226): what it
shows, and whoever gets at it through the screen, would have the whole machine;
the devices it needs are given to its account by name. On a graphical display
the account runs the program alone: the compositor runs as an account of its
own, `atomos-kiosk-screen`, which atomos makes and no `users` may declare, so
that the program can neither stop the compositor nor end its session, and
reaches it by its socket alone.

**An address is written as an address**: absolute, `http` or `https`, with a
host, a port — if one is written — from 1 to 65535, and a space or a character
beyond ASCII percent-encoded — not left for a browser to guess at.

**No way out, and a screen that stays lit, unless written.** On a graphical
display no key leads out of the kiosk -- no other console, no window
switcher, no closing shortcut -- and the screen never blanks. Each can be
written:

```yaml
kiosk:
  user: kiosk
  command: [/usr/bin/foot]
  display: graphical
  administrator_key: Ctrl+Alt+F12   # leads to the second console
  blank_after: 10min                # dark after ten minutes without input
```

`administrator_key` is two or more of `Ctrl`, `Alt`, `Shift` and `Super`, in
that order, and a function key from `F1` to `F12`, joined by `+`: a function
key is the same key on every layout, and two modifiers keep the program's own
typing from being the chord by accident. `blank_after` is a duration from a
second to a day; the key or touch that lights the screen again reaches nobody.
On `display: text` neither is a field: there is no compositor to read them,
and each is refused there.

**The language and the keyboard are not fields.** They are the machine's,
`locale` and `keyboard`, read from there; a kiosk in another
language than its machine would be two places saying one thing. Which graphics
stack draws it is `hardware`'s.

## A desktop session is for the people it names

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
acknowledge:
  - warning: state-in-memory
    digest: fb728fb6471be3c279b89bd19fc93afb20c2120281bc6496093a3e4679b1e782
    because: a desk that starts clean at every start, for whoever sits at it next
  - warning: session-opens-unasked
    digest: 3d46e772cccbfb960d05bceb2b5ba6957890bec28650df866320dd6907292d9e
    because: the workstation stands in ben's own room, which nobody else enters
```

A desktop session says the one thing nothing else in the file can: **who
sits at the machine**, `users`, persons' accounts `users` declares, each
once. A service's account is refused there, as is a name `users` does not
declare, and so is a session for nobody: a machine whose screen is for
nobody writes no `desktop` (Q-465: what a configuration has decides what a
machine is, never a label). Until the login screen exists (roadmap M22.17)
the session opens at boot for its **one** person; a second is refused until
the walls between persons stand (REQ-LOGIN-175), which the login screen
alone does not build. A session that opens with nothing asked is a finding
of its own, [`session-opens-unasked`](../warnings/session-opens-unasked.md),
held until the machine's file acknowledges it.

Everything else follows from the block and is not written ([the desktop
module](../modules/desktop.md)):

- **The atomos Desktop**: the person's session at boot, on the first
  console -- the compositor under the baseline every unit carries, its
  devices handed over by logind alone, and the Settings -- and its
  applications there to be opened, none started before it is used, with
  their libraries, entries, icons, catalogues and settings schemas.
  The build takes the desktop's own programs from beside the `atomos` that
  runs it, where a release puts them, or from the directory `--programs` names.
- **The commands of its applications**: an application brings the
  commands of its functions ([decision 0409](../decisions/0409-what-a-window-can-do-a-command-can-do.md)),
  each reached as `atomos <noun>` from
  `/usr/libexec/atomos/commands`, and a name the command line's standard
  keeps for one -- `xdg-open` -- in `/usr/bin` with its completion for the
  atomos Shell, with the helpers each starts. A command that asks a
  service the machine does not run is refused at the line that chose its
  application; `atomos validate` says each command an image carries and
  which application brings it.
- **The atomos Manual**, built as HTML with its own offline search, at
  `/usr/share/doc/atomos/html`, where every app's Help opens its page --
  the build takes it from beside the `atomos` that runs it, where a release
  puts it, or from the directory `--programs` names.
- **A browser that opens it**, Chromium, Debian's package, with its
  translations where the machine's `locale` is not English: the default for
  `text/html` and for web addresses, written the freedesktop way into
  `/usr/share/applications/mimeapps.list`, where a person's own choice in
  their `~/.config/mimeapps.list` still comes first.

**Which applications** is the block's one choice, and it need not be
written: the default is the best there is, so a desktop takes every
application, the atomos Desktop Utilities an image carries, and an
application atomos adds to the images later reaches it by itself. A machine that wants fewer says so one of
two ways, never both:

```yaml
desktop:
  users: [ben]
  without: [text_editor]          # every application but the Text Editor
```

```yaml
desktop:
  users: [ben]
  applications: [files, calculator]   # these alone; [] for the session alone
```

`without` leaves some out and takes everything else, a new application
too; `applications` takes those it names and nothing more. Each is named by
its program's name without `atomos-`, in `snake_case` as every value, and
what an application needs comes with it and is never named: the Clocks
bring the service that rings their alarms and the broker that wakes the
machine for them, Files the decode helper. What the session itself is -- the
compositor, the Secret Service, the Settings -- comes with every desktop.

**Not beside a kiosk.** A kiosk is the machine's screen given to one page or
one program; a desktop session is the screen given to people. The two are
refused together, at `desktop`.

**Their homes lie on a pool.** What the people save goes into their homes,
`/home/<name>`, and a home lies on a pool (D-20261229-1348). On a machine
without one it lies in memory and is gone at every start, and
[`state-in-memory`](../warnings/state-in-memory.md) names each home and
holds the build until the machine has a pool or the configuration says why
the desktop starts clean ([Pools decide what the first boot
remembers](#pools-decide-what-the-first-boot-remembers)).

The login screen, the shell and the apps' own confinement are rows of their
own (M22.17, the shell's rows, M22.3); until they are built, the session
opens without a login.

### The project's own fonts

A project brings its own fonts into its images by naming them on what shows
text -- a desktop, or a kiosk on a graphical display -- the same entries on
each (the owner, 2026-12-27, D-20261227-1526-29: no Fonts app; fonts come
into an image by a module):

```yaml
desktop:
  users: [ben]
  fonts:
    - file: fonts/Acme-Sans.otf              # a path beside this file
      licence: OFL-1.1                        # an SPDX licence expression
      embedding: installable                  # what the font itself states
    - file: fonts/Acme-Serif.ttc
      licence: LicenseRef-Acme-Font-EULA      # a maker's own terms
      embedding: preview_and_print
```

`file` is the font: a TrueType or OpenType font, or a collection of them,
read by the one reader of fonts atomos has; a web font's WOFF is unpacked
first. It is laid under its own name in `/usr/share/fonts/project`, where
every program finds it through fontconfig -- the apps, the browser, a
kiosk's page by its family's name -- and the font cache is built with the
image's others at the build's end. The PDF engine's index of the machine's
fonts walks `/usr/share/fonts` itself and holds it too; no program of the
image asks that index yet, only the desktop's `desktop:fonts/scripts` claim.
Each name is laid once: two files of one name are refused, and so is a name
beginning with a dot, which fontconfig passes over, or one not ending in
`.ttf`, `.otf`, `.ttc` or `.otc` (in any case), the font reader's one list
of a font file's endings, by which that index takes a file for a font. The
font is the project's own: the file itself, never a link to it, in the
configuration's directory or below it, where no directory on its way leads
elsewhere.

`licence` is the licence the project has the font under, as an [SPDX licence
expression](https://spdx.github.io/spdx-spec/v3.0.1/annexes/spdx-license-expressions/).
Only the expression's grammar is checked: each identifier is held to the
shape of one, not to the SPDX License List, so `Proprietary` is read as
`MIT` is, and the bill of materials says what was written. A maker's own
terms are spelled `LicenseRef-` and a name, as the specification spells
them. `embedding` is what a document made on the machine may do with it, in
the words of OpenType's `fsType`: `installable`, `editable`,
`preview_and_print` or `restricted`. Both are written, because atomos
cannot know the licence and the right is the maker's word: `validate` and
the build read every face of the file and refuse a font whose faces state
another right than its entry names, saying both. The image's record and its bill of materials name each
font with its licence, its right and its faces ([the
record](../build/manifest.md)). On `display: text` a kiosk names none: its
console draws with its own font.

## SSH, because it is the case everything else follows

SSH is off unless an `ssh:` block exists, and the block carries no hardening
settings — keys only, root by key alone and only where it is named, no legacy
ciphers — because none of that is optional. The owner's default of
2026-12-16 -- the administrators' shell on wherever a machine provides
services or serves networks -- needs no field either: it is derived from
contents and comes with the SSH CA's short-lived certificates
([ssh](../modules/ssh.md), roadmap M18.11).

Two rules in it are worth stating on their own:

**Access is never inferred from keys.** A user is allowed in because `ssh.users`
names them, and the keys they log in with are written there and nowhere else:
no key sits on an account the block does not name.

**The keys are written, never guessed.** `keys:` lists the public keys the
account logs in with, each as its `.pub` file holds it -- an Ed25519 key, or
a FIDO2 security key's (`sk-ssh-ed25519`), and no other type: an RSA or
ECDSA key is refused at its line, saying how to make one that signs in
(the owner, 2026-12-24; [ssh](../modules/ssh.md#pitfalls)) -- and `generate` among
them makes a pair at build time — and the private half **never enters the image and never enters the vault**. It is
written into the machine's key directory, `atomos.project.keys/<machine>/`, at 0600, and
that is the only copy: a private key inside the image would mean every machine
built from that file carries the same one.

**Root logs in only where the block names it, by key** (Q-178, Q-250):
`- name: root` with `keys: [generate]`, or with a public key of the
operator's own, as every account. `sshd` is then told `PermitRootLogin prohibit-password`, and
the build warns ([`root-over-ssh`](../warnings/root-over-ssh.md)); without it,
`PermitRootLogin no`.

A second build of the same machine **uses the key it finds there again**, so an
update does not make every client re-trust the machine, and nothing in that
directory is ever overwritten — a file that is there and is not a key stops the
build rather than being replaced
([decision 0013](../decisions/0013-generated-key-material.md)).

Three things follow from the block that nothing in it asks for:

- **The port is 22 and is not configurable.** A non-standard port is
  obscurity, and the firewall already decides who may reach it —
  `reachable_from` is a firewall statement and is written into the ruleset,
  with the reason beside it.
- **SFTP is on, and there is no field for it**, for the accounts the block
  names: `sshd`'s own, which never starts a program through the account's
  shell, in a configuration atomos writes whole (Q-057 as amended
  2026-12-24). A file transfer over a connection already authenticated by
  key, on a machine whose port the firewall decides, is a person's own
  access.
- **The host keys made while building do not ship.** They were generated
  inside the build sandbox, so every machine built from one configuration
  would have the same ones; they are removed, and this machine makes its own —
  one, Ed25519 — on its first boot. A machine with a pool keeps it in the
  device vault, and so **says how its vault opens**: SSH and a pool
  without a `vault:` block are refused. A machine with no pool seals it to its
  TPM on its ESP at its installation's first start, and never makes another
  ([the first boot](../planning/the-first-boot.md)).

## WireGuard joins a network, it never makes one

An access is a network's, in the project file, and its peers become that
network's clients: its routes are theirs, and its limits (Q-017). Its end is
the machine that provides the network — with a wire, whose other clients a
peer then sits beside, or **of the VPN's own**: a network with no `vlan`, no
`dhcp` and no socket, which its access makes a tunnel.

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
networks:
  - name: uplink
    internet: exposed
  - name: vpn
    range: 10.99.0.0/24            # no vlan: a tunnel, because it has an access
    vpn:
      port: 51821                  # 51820 unless written
      peers:
        - name: sensor-hall        # a device or a site, never a person: a-z, 0-9 and -,
                                   # it names the device in what the machine says
          address: 10.99.0.2       # its address on the network, which its rules know it by
          key: DjX0GR6K6XKzv5fImXl37n3XDYucYSP9pFr7t2SitmU=  # its public key, as `wg pubkey` prints it
machines:
  - name: gw01
    instances: one
acknowledge:
  - warning: unlock-key-without-escrow
    digest: 91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7
    because: an example, never installed
```

and its end, the machine that provides the network, whose vault keeps the
server's key:

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false
  - network: vpn
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: tpm

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: state-in-memory
    digest: 74b471efd8e062b130bc0a18010dfe5a12905669271c2f355bda35a2c0642aa6
    because: what it keeps is fetched or handed out again at every start
```

What the check holds an access to: a network a machine of the project runs; for a tunnel, no pool and no socket; peers — devices and sites,
never a person (Q-183) — each at an address of its own on the network — not this
machine's, not the network's or its broadcast address, outside the pool; an
exposed network to be reached over, where its port is opened; and a port of its
own for each access a machine is the end of. One access per network.

**The keys are stated by whose they are** (master prompt §26): the server's is
the vault's, made once by the build; a peer's is the device's —
its public half written here, by `atomos vpn add`, which shows the device once
the file it joins with and writes it nowhere (D-20261229-2152-19; `generate`,
for a pair the build made, is refused since 2026-12-31): where it reaches the machine -- the `domain`, unless
it is a name set aside for inside (`home.arpa`, `local`, `internal`, ...), else
the exposed network's fixed address, else refused -- and the network alone
through the tunnel (Q-158, [`wireguard`](../modules/wireguard.md#a-foreign-devices-configuration)).

**Built:** both kinds of access, their peers' keys written
([`wireguard`](../modules/wireguard.md)) — beside a wire, the peers' interface
is the network's name and `-wg`, so the first twelve characters of two joined
networks' names differ; and a device whose key the build makes, handed its
file.

## A link between sites carries the networks it names

A link joins two sites' single machines, each the provider of its site's
networks, by a WireGuard tunnel the project declares once (Q-274). It
names the networks that cross it, of those its two ends run: a connection
may be opened from one named at one end toward one named at the other, and
the other way, on every TCP and UDP port and an echo; its answers come back
by the connection table. Every other network of either end crosses in
neither direction -- the administrators' network, a guests' network, a
branch's desks not named. There is no default: `networks` is required, so
a link that leaves it out is refused as the file is read; a list that is
empty, names a network neither end runs, or names none of an end's is
refused naming what each end runs (realuse-r12-1).

```yaml
# atomos.project.yaml, beside the networks and machines it names
links:
  - name: berlin-hamburg
    between: [gw01, gw02]
    networks: [private, branch]   # gw01's private, gw02's branch; not gw01's admin
```

Each network has one provider, so its name says its end. The tunnel lets the
other end send from the networks named of it alone, routes those alone into
the tunnel, and the firewall forwards the named pairs alone, both ways.
`atomos validate` says, beside each end's exposure, what crosses each way
and on what -- `from private to gw02's branch, and from gw02's branch to
private, on every TCP and UDP port and an echo; nothing else crosses` -- and
the claims `links:crosses` and `links:apart` ask it of the running machines,
the prober standing on the other end's networks as a client there
([the module](../modules/wireguard.md)).

## A program runs as a service of its own

The `services` block runs a program as a native service (M3.22, Q-314): a
general building block, not a module per kind of application. The test
laptop's release page (Q-332) is one -- Debian's nginx, on port 80 of the home
network, its configuration copied by `files`:

```yaml
# laptop.atomos.yaml
networks:
  - network: home
    socket: pci-0000:00:10.0
    tagged: false
files:
  - from: ./releases-nginx.conf
    to: /etc/releases/nginx.conf
services:
  - name: releases
    package: nginx
    command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
    speaks: [http]
    reachable_from: [home]
    reads: [/srv/work/releases]
```

A service says what it is: its `name`, which is its unit's,
`<name>.service`; the `package` that brings its program, installed as
`packages` are -- and whose own units do not start, as the service is the
unit atomos writes; its `command`, a program by its absolute path, run in the
foreground; what it `speaks`, the application protocols of
[atomos's catalogue](protocols.md) it answers in -- `http`, its ports its
standard's; `postgresql/15432` where the software listens elsewhere;
`tcp/7777` for software the catalogue does not describe -- and the networks
that reach them, `reachable_from`: the two together or neither, no port
twice, and no port another service or atomos's own answers on. Whether the
internet has any business reaching it is its protocol's judgement, never a
port's (Q-336);
and the paths it `reads` beyond the system's own files, each of which it
cannot start without. How it is confined is not a field: a user systemd makes
up for it, a `/dev` of its own, no capability but the one that binds a port
below 1024 where it answers on one, and the baseline every unit of atomos's
carries ([the module](../modules/services.md)).

## Every workload is observed by its declaration

Every workload -- a native service here, and a workload of the cluster in
the project's `workloads` -- gets its observation from what it is, with
nothing written for it ([Observing a workload](../../manual/src/guides/services/observe-a-workload.md),
roadmap M5.167): a folder of Grafana's of its own, `Workloads / <name>`;
data sources that answer for its series alone, through routes of the
plane's front that fix the workload's filter on every request; and a
generated dashboard whose sections appear only where something produces
them. Two fields add to that floor:

```yaml
# laptop.atomos.yaml
networks:
  - network: home
    socket: pci-0000:00:10.0
    tagged: false
services:
  - name: home
    command: [/usr/bin/home-assistant, --config, /srv/home]
    speaks: [tcp/8123]
    reachable_from: [home]
    metrics:
      port: 8123
      path: /api/prometheus
      bearer_token: vault:home-assistant-metrics
      series_limit: 30000
    dashboards:
      - dashboards/home/climate.json
vault:
  unlock: passphrase
acknowledge:
  - warning: unbuilt-observation
    digest: 239ba864ead6858e285ed2cc464f5de0e9c82aa1b8d5cf92d8f6401545fea583
    because: the observation is checked now and runs once the plane does (M5.168)
  - warning: metrics-bearer-token
    subject: home
    digest: 39e400c06dac4ae6f79160c2839aaf43202cbf8b5c599f3df54fb3285bc5d97c
    because: Home Assistant's endpoint answers a long-lived access token alone
  - warning: metrics-series-limit-raised
    subject: home
    digest: b1bb5bda0ea4fe1fbecd0567a426a2e9f7ec5db76a5ae6d68d4a4cffa21edf04
    because: every sensor of the house is a series, and the house has many
```

`metrics` says where the program serves its own metrics: the `port`, a
fact nothing else says, and the `path`, assumed `/metrics` where it is not
written. A `bearer_token` is a vault reference, presented across the
network: it raises the held finding `metrics-bearer-token`. The
`series_limit` bounds how many series one scrape keeps, 20000 unless
written; more is the held finding `metrics-series-limit-raised`, as the
room is the plane's. Each held finding stops the build until the file acknowledges
it, as this one does. Every series carries the labels `workload`, `job`,
`machine` and `instance`, and `site` at a site of the project, which the
collector sets over any the endpoint serves; a served label of one of those
names is kept as `exported_<name>`.

`dashboards` names the dashboards people made for the workload in
Grafana, each a JSON file of the repository by its path from the file that
names it. Each is input from a person, every viewer's browser runs it: it
is read and checked before anything is built, and refused at its line and
at the JSON path inside it where it names a data source not the workload's
own, reaches outside the project's domain, renders HTML or does what a
dashboard may not. What passes is given the workload's folder and a uid of
atomos's, and Grafana keeps it read-only.

## A workload keeps its data in entries of their own

A project's **workloads** are what it runs in its cluster, each a program
from an image; what they keep is written apart, each **entry** with its own
lines: a **database cluster** and its databases, a **key-value store**, a
**bucket** of object storage, a **volume** of a machine's pool (roadmap
M5.87, the owner's rule of 2026-12-18: *state written, wiring derived*). A
workload refers to each by its bare name, and a reference creates nothing:
a name nobody wrote is refused at its line, and deleting a workload deletes
no data.

```yaml
# atomos.project.yaml
database_clusters:
  - name: wiki-db
    machines: [files, intranet]  # an instance on each, in no order
    memory: 1GiB                 # one instance's: its settings follow
    databases:
      - name: wiki
buckets:
  - name: wiki-attachments
workloads:
  - name: wiki
    image: registry.example.org/wiki@sha256:3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b
    minimum_replicas: 2
    maximum_replicas: 6
    memory: 512MiB
    database: wiki
    migrations: { command: [/app/bin/migrate] }
    buckets: [wiki-attachments]
```

- **One name, one thing.** Databases, key-value stores, buckets and volumes
  share one namespace, so `wiki` names one of them; each cluster, store,
  bucket, volume and workload is named once. A bucket's name is its name in
  the S3 API: three characters at least, none of the affixes S3 keeps. A
  workload's name is `<name>.<domain>`: no machine's, network's or
  subdomain's, none of the names the platform's services and the standards
  hold (`id`, `mail`, `telemetry`, `wpad`, `isatap`, `autodiscover`,
  `autoconfig`, `mta-sts`, `openpgpkey`), never beginning `atomos-`.
- **Where data lives is written where it is a choice** (decision 0127):
  `machines`, a set in no order, on a cluster, a store that does not evict
  and a volume, wherever several single machines may hold a workload's data;
  with one, it is that machine, and written it is refused. A machine whose
  file provides a network holds none: a router never depends on the
  cluster (F11), so it is never recommended, and named it is refused. A
  store that
  evicts keeps nothing and is spread by the scheduler; a bucket lives on
  atomos's object storage, whose servers place it. A workload's volumes and
  stores that do not evict stand on one placement -- its state is restored
  as one snapshot of one pool -- and its database cluster may stand
  anywhere.
- **Copies.** `minimum_replicas` and `maximum_replicas` are choices, the
  fewest copies 2 recommended, the most the operator's bound, which nothing
  recommends (decision 0431). Between the two, the workload's processor and
  memory use decide: Kubernetes' autoscaler, which k3s runs, adds copies as
  they rise and gives them back as they fall, slowly enough not to flap, and
  never starts a copy the machines have no room for beside what each keeps
  for itself; equal, that many run always. What each copy uses is measured
  by k3s's metrics server, which comes with the cluster's images (roadmap
  M5.9); until it runs, the copies are held within the bounds alone. A
  workload that mounts a volume runs once, where the volume is, and either
  bound beside a mount is refused: copies cannot share the volume, so it
  gets no more copies under load either. How the copies are spread over
  the machines, how many of them a drain takes at once and how long they
  wait for a lost machine is no field: it follows from what the set is
  (roadmap M5.12) and `atomos validate` prints it. Its `memory`, the memory one copy
  is granted, is a choice nothing recommends. Its `command` is the program
  and its arguments where not the image's own. Its `security_documents` are
  what the image's supplier says of it -- a CycloneDX bill, OpenVEX or
  CycloneDX statements -- each a file of the repository by its path from the
  project's file, held by `atomos validate` to the digest `image` is pinned
  by, as a copy's are to the bytes copied (decision 0281).
- **A database's own lines.** Its `extensions`, each created in it, named as
  `CREATE EXTENSION` takes them, from the reviewed list (DAS-108); its
  `connection_limit`, its share of the cluster's connections, a choice where
  the cluster holds several databases and a consequence where it holds one.
  A workload's `migrations` say how its schema changes, beside `database`:
  `{ command: [...] }`, run as the migrator before each new version rolls
  out, or `{ at_start: true }`, where the application migrates itself.
- **One entry, one workload** (DDS-006): a database, a store, a bucket and a
  volume are each one workload's, and a cluster's databases are one
  workload's or one consistency group's -- workloads joined by `uses` with
  `restore: together`. An entry no workload refers to is valid: an outside
  system may be its user, reaching a database from the networks its
  `reachable_from` names, with `password_authentication: scram-sha-256` where
  it cannot present a certificate. A workload reaches its database by
  certificate alone.
- **The standard is not written.** What keeps data is backed up:
  `backed_up: false` departs from it, for what is fetched or rebuilt, and
  `true` is refused. A cluster's PostgreSQL major is no field: atomos
  releases the newest stable one, and a written `postgresql` is refused at
  its line (the owner, 2026-12-22, 21:39).
- **Trust is never written.** A module of atomos declares the plane's own
  workloads and entries in code, through the one constructor the project's
  lines take, with its trust a parameter; the plane's and the project's never
  share an entry.

`atomos validate` prints what follows, each with the line it follows from:
how many copies run and where, the workload's identity
(`spiffe://<domain>/workload/<name>`), and for each reference the instance
and the objects it needs (the database roles, the store's ACL user, the
bucket's access key), the credential, the network path that opens, what
appears in the container, what is measured and what is backed up; for each
entry its placement, protection, observation and upgrade; and the memory each
machine is asked for, summed. What it raises is a finding of the catalogue,
held until the project acknowledges it naming its subject and the digest
of its facts:
[`local-state`](../warnings/local-state.md),
[`database-migrates-at-start`](../warnings/database-migrates-at-start.md),
[`database-password`](../warnings/database-password.md),
[`not-backed-up`](../warnings/not-backed-up.md),
[`secret-in-environment`](../warnings/secret-in-environment.md),
[`secret-in-public-variable`](../warnings/secret-in-public-variable.md) -- and, while what runs
them is not all built, [`unbuilt-workloads`](../warnings/unbuilt-workloads.md). An entry's
size, the study's `size`, is not read yet: the word is the project cache's
already, of another kind, which the one-kind rule refuses until the
language decides it ([S-WORD-4](rules.md#words)).

### A workload's secrets

A workload names each secret it reads once, where it reads it, each an
entry of the project's vault by `vault:<entry>` (roadmap M5.37):

```yaml
workloads:
  - name: shop
    image: registry.example.org/shop@sha256:4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011
    minimum_replicas: 2
    maximum_replicas: 4
    memory: 1GiB
    environment:
      - { name: STRIPE_SECRET_KEY_FILE, secret_file: vault:stripe-key }
      - { name: SECRET_KEY_BASE, secret: vault:shop-key-base }
    secret_files: [vault:shop-signing-certificate]
    generated: [vault:shop-key-base]
```

- **A file, by default.** The workload's secrets are one Kubernetes Secret,
  `atomos-workload-secrets`, mounted whole at `/run/secrets` -- read-only,
  each file mode `0440`, owned by root and readable by the pod's group
  (`fsGroup` 2000), never one file by `subPath`, which a changed Secret
  never reaches. A variable's `secret_file` is the absolute path of its
  file, named by the variable -- `/run/secrets/STRIPE_SECRET_KEY_FILE` --
  so that a program finds one path on a server and in a development
  environment; `secret_files` are files with no variable, each named by
  its entry. Two variables of one name, or a file of a variable's name, are
  refused at their line.
- **One source per variable.** A variable is an entry of `environment`, its
  `name` first, and exactly one of `secret_file` or `secret` beside it; two,
  or none, are refused by validation, at its line. A variable's plain value and the
  references to the workload's entries come with the projection of
  `/bindings` (roadmap M5.89).
- **The value in a variable is a weakening.** `secret` gives the value
  itself, which every child process inherits and many error pages print:
  [`secret-in-environment`](../warnings/secret-in-environment.md), held
  until acknowledged. The operator writes the workload's lines and can
  choose the file; a development environment gives a program's variables
  as the program asks, because there atomos does not change a program's
  configuration.
- **No secret under a public name.** A secret under a variable whose prefix
  a web framework copies into the pages it serves -- `VITE_`,
  `NEXT_PUBLIC_`, `REACT_APP_`, `PUBLIC_`, `NUXT_PUBLIC_`, `EXPO_PUBLIC_`
  -- is [`secret-in-public-variable`](../warnings/secret-in-public-variable.md).
- **Generated, never typed.** An entry `generated` names is made by the
  build into the project's vault -- 256 random bits, nobody's choice -- and
  changes by overlapping generations when an operator asks, `atomos key
  rotate workload-secret --of <entry>`: the next generation staged and
  published beside the active one, then made active once every member of
  the cluster runs an image built with it, so that the pods roll onto it,
  and the old one retired once every member runs an image that presents
  the new one -- a phase at each build of a member. No age rotates it by
  itself; `atomos validate` says how old it is. A person's `atomos vault
  set`, `rename` or `delete` of a generated entry is refused. A generated entry is the workload's own key, which no outside
  counterpart checks; a database's credentials are its certificate's
  (decision 0230), never a password through these files.
- **Each change rolls the pods.** The pod template carries the generation
  of every entry it reads, `atomos.ts13.de/generations`: a new generation
  is a new template, and Kubernetes replaces the copies one by one.

### What a machine gives its workloads

Nothing of it is a field: every machine works it out of its own memory at
every start ([decision 0152](../decisions/0152-layer-isolation.md)), and
every workload of it -- k3s and its pods, a kiosk's or a desktop's
services -- shares it. The workload's slice is throttled a twentieth of
the memory below its bound, and holds as many tasks, processes and threads
together, as half of that throttle holds processes of 280 KiB
([measurement 0432](../measurements/0432-the-cost-of-a-process-and-the-workload-s-task-bound.md)).
A program that asks for one more is refused it (`EAGAIN` from `fork` or
`pthread_create`). A machine with a seat keeps 38 % of its memory for the
person's session and its services, and gives its workloads that much less:

| Memory | Throttle | Tasks | With a seat: throttle | With a seat: tasks |
| --- | --- | --- | --- | --- |
| 1 GiB | 0.48 GB | 842 | 0.08 GB | 131 |
| 2 GiB | 0.97 GB | 1,685 | 0.15 GB | 262 |
| 4 GiB | 1.93 GB | 3,370 | 0.30 GB | 524 |
| 8 GiB | 4.94 GB | 8,613 | 1.68 GB | 2,921 |
| 16 GiB | 12.03 GB | 20,971 | 5.50 GB | 9,586 |
| 32 GiB | 25.56 GB | 44,564 | 12.50 GB | 21,795 |
| 64 GiB | 52.18 GB | 91,001 | 26.07 GB | 45,463 |

A workload that needs more tasks than its machine's row needs a machine of
more memory. The build holds atomos's own units to it: where the ceilings
the workload's units declare -- each unit's `TasksMax=`, times the
instances a socket of its accepts at once -- sum to more than the bound at
the image's least memory, it is refused
([`workload-tasks-beyond-its-bound`](../warnings/workload-tasks-beyond-its-bound.md)),
naming the memory at which they fit. A service of yours (`services:`)
declares no ceiling: it is never counted or refused, and shares what the
units with a ceiling leave of the bound.

### A workload's continuity objectives

A workload states how important it is in the standards' own terms, as
fields of its own (decision
[0084](../decisions/0084-the-continuity-model.md); roadmap M5.23), and every
workload and entry it depends on carries what it needs:

```yaml
# atomos.project.yaml
sites:
  - name: hamburg
    timezone: Europe/Berlin
    people: 12
    hours: monday-friday 07:00-19:00, saturday 08:00-12:00
workloads:
  - name: wiki
    # ...
    tolerable_downtime: 1d     # ISO 22301's MTPD
    recovery_point: 1d         # ISO 22300's RPO
    confidentiality: high      # BSI 200-2's protection need
```

| Field | The term | Absent |
| --- | --- | --- |
| `tolerable_downtime` | the maximum tolerable period of disruption (MTPD), ISO 22301 8.2.2; BSI 200-4 | none stated: nothing is judged against it |
| `recovery_time` | the recovery time objective (RTO), ISO 22300; less than `tolerable_downtime`, refused where it is not, naming both lines | derived: the tolerable downtime less the 85 s a lost machine's workloads wait at most before its cluster replaces them (Kubernetes' node-monitor grace period and period, 55 s, and the 30 s a replaceable workload tolerates a machine not ready, M5.12); else none |
| `recovery_point` | the recovery point objective (RPO), ISO 22300 | none stated |
| `minimum_access`, `minimum_capacity` | the minimum business continuity objective (MBCO), ISO 22300; ISO/IEC 27031: `read` or `write`, a share | assumed `write` and `100%`, full service (D5) |
| `confidentiality`, `integrity` | the protection need, BSI 200-2 §8.2.1: `normal`, `high`, `very_high` | `normal`, the baseline the standard protection is built for -- not a guess, the category of BSI 200-2's standard protection |

- **Availability is derived, never written.** BSI 200-2 gives its
  protection-need categories as an example an organisation adapts; atomos
  fixes their bounds for availability after it and derives the category
  from the tolerable downtime: more than 24 hours, `normal`; from one hour
  to 24, `high`; less than one hour, `very_high`. `validate` prints it, and
  `availability:` written is refused at its line.
- **What depends carries down** (BSI 200-2's *maximum principle*): a
  workload depends on the workloads it `uses` and on the entries it keeps
  its data in, and each of those carries the strictest need of everything
  that depends on it, directly or through others. `validate` prints every
  need of every workload and entry with the line it follows from -- written,
  derived, inherited from which workload and through which, or absent and
  how it is read. A stricter need written on what is depended on stands; a
  weaker one is refused at its line, naming the line it is inherited from.
  Nothing is read from another file and nothing written is changed: the
  inherited need is a consequence of the lines, as every derivation is.
- **A module states what it ships** in the workloads it constructs
  (Q-442), through the one constructor the project's lines take -- the
  plane's Identity, vault and atomos CA at `very_high` as their modules come
  to construct them -- and never an organisation's downtime. The rule that
  carries them is built; no module constructs a workload yet. Not yet
  built either: a project's workloads do not depend on the plane's
  services -- Identity for a login, the database cluster, DNS, the network
  -- so their needs do not reach them; `validate` says of such a need that
  it is not derived yet, never that it is none (roadmap M5.23, block B).
- **A refusal rests on lines alone.** A need assumed or the baseline is
  carried and printed, but refuses nothing and hides nothing: a written need
  is held against the strictest one written or derived above it. A recovery
  time written not less than the tolerable downtime of what depends on it
  is refused as one not less than its own, naming the workload that
  tolerable downtime comes from.
- **A site's `hours`** say when its people work: a weekly time, days by
  their whole English names -- one, or a range with `-` that may run past
  Sunday -- then a span `HH:MM-HH:MM` (`24:00` the day's end; a span that
  ends before it begins runs past midnight), windows joined by `, `, or
  `always`. It is the shape of OpenStreetMap's `opening_hours`, with whole
  words, read in the site's `timezone`. Absent, it is assumed `always`, as closing hours assumed would make
  an outage look free. Windows that share a minute, or cover the whole week
  (which is `always`), are refused.

What the project can achieve against these -- the recovery time and point
its topology and its measured restores reach, and what each workload
survives -- and what atomos recommends or warns of from them are roadmap
M5.23's second part and M5.24.

## DynDNS keeps the domain pointing at the machine

The instance has one `domain`, inside and out; where its public address is
handed to it — DHCP, PPPoE — `dyndns` keeps the provider's record of that name
at whatever the address is now (Q-135). Two protocols: `dyndns2`, the
`nic/update` request over HTTPS that DynDNS and the providers that took it up
answer, and `rfc2136`, a DNS UPDATE to the zone's primary server signed with a
shared key (TSIG), over DNS over TLS (RFC 7858): nothing leaves the machine in
the clear.

```yaml
dyndns:
  dyndns2: https://dyndns.example.net/nic/update   # or rfc2136: <server>
  username: office
  password: vault:dyndns       # rfc2136: key_name, key: vault:...
  address_from: https://checkip.example.net   # only behind NAT
```

The address is the exposed network's own, noticed the moment it changes;
behind somebody else's NAT, where that is a private one, `address_from` is an
HTTPS URL that answers with the address alone, asked every five minutes:
the protocol's etiquette, and no field (`every` is refused, decision 0100).
What the check holds the block to: each protocol's own
credentials and not the other's, the secrets as vault references; an update
URL over HTTPS with no user, password or query in it — the service writes
those itself — or, for `rfc2136`, the server by a name or an IPv4 address,
which its certificate proves over TLS as a DNS name or an address name — a
host whose top label is all digits is an address in full or refused — and a
port where it is not 853, DNS over TLS's, never 53, DNS's in the clear; the
instance's `domain`, which is the name kept; an exposed network, or `address_from`; and a vault that opens
at boot, whose keyring gives the service its secret. The service is
`atomos-dyndns`, a program of atomos's own on the machine
([the module](../modules/dyndns.md), [decision 0038](../decisions/0038-the-dyndns-program.md)).

## Storage says how many disks, never which

A pool declares what it needs. Which disks those are is decided by the
installer against the machine in front of it and recorded in the settings file
on disk, so the same configuration describes a fleet rather than one box.

How many of its disks a pool may lose and keep its data, `survives`, is
atomos's standard (Q-509, [decision 0100](../decisions/0100-no-implicit-choices.md))
and written only to depart from it. The standard is a table of data
(`atomos_hardware::redundancy`, the ZFS research's §4.1), by the disks'
count and medium:

| Disks | Rotational | Solid-state |
| --- | --- | --- |
| 1 | 0, one disk | 0, one disk |
| 2 | 1, a mirror | 1, a mirror |
| 3 | 2, a three-way mirror | 2, a three-way mirror |
| 4 | 2, RAIDZ2 | 1, two mirrors |
| 5-8 | 2, RAIDZ2 | 2, RAIDZ2 |
| 9-10 | 2, RAIDZ2 | 2, RAIDZ2 vdevs of six to eight |
| 11 | 3, RAIDZ3 of eleven | 2, RAIDZ2 vdevs of six to eight |
| 12-47 | 2, RAIDZ2 vdevs of six to ten; 3 where only eleven-wide vdevs divide the disks (22, 33, 44) | 2, RAIDZ2 vdevs, six to eight wide to 16 disks, eight wide above |
| 48 and more | 2, dRAID2; 3 for members of 16 TB or more | 2, RAIDZ2 vdevs of eight |

A machine's file knows its disks' count and not their medium, which the
installation finds. So `validate` judges a written `survives` against every
row its count may meet, and atomos applies the most of them by itself --
where the media's numbers differ (four disks, eleven, 22, 33, 44, 48 and
more), the higher. Written, `survives` is only ever below that: a weakening,
held until acknowledged (`pool-redundancy-lowered`, whatever the machine
does). The number atomos applies, written, is the standard written and
turned away; more than it is turned away too, as a number written above the
table would freeze while the standard moves on (storage design §5.1).
Until the installation's plan reads the medium (M19.17), the machine creates
a pool not written for the most the table says of its count, in one
top-level device: a stripe for none, a mirror of every disk, or one RAIDZ of
that parity. `validate` prints it among what follows from the file; where
the table lays the disks out in several devices for that number -- two
mirrors, vdevs of a width, dRAID -- nothing creates that yet, and `validate`
refuses the pool at its `disks` until the plan does (M19.18), as a pool
keeps the layout it is created with: one to three disks, four surviving
two, five to eight and eleven surviving three are created as the table
lays them out, and any count written to survive none as a stripe. ZFS can find
a checksum error on a single disk and cannot repair it -- repair needs a
second good copy -- so a pool of one disk, where the risk analysis requires
it redundant, raises `pool-without-integrity`.

`accelerate` says which of a pool's work faster disks take -- `metadata`, a
special vdev; `sync`, synchronous writes on flash that keeps them through a
power cut; `reads`, a read cache -- each `true`, required, or `false`, never;
absent, the installation's plan decides by the disks it finds (zfs-tuning
§4.2); `reads: false` says nothing, as no read cache is laid out unasked, and
is turned away, and a virtual machine's pool takes none. A dataset's
`holds` says what it holds where it is not files of every kind -- `media`,
`archive`, `database`, `vm` or `logs` -- whose properties follow it, and a
pool that holds a database is one the risk analysis requires redundant. Its
`zfs` block is the allow-list of ZFS's own properties for a workload atomos
has no word for: `recordsize`, `compression` (`lz4`, `zstd-1` to `zstd-19`,
or `off`, acknowledged as `dataset-uncompressed`), `primarycache`,
`secondarycache`, `logbias`, `special_small_blocks`, `quota`, `refquota`,
`direct`, `copies` (2 or 3), `sync: always` and `redundant_metadata` (`most`
or `some`, acknowledged as `dataset-metadata-less-redundant`); a key it does
not take is refused, `dedup` with any value naming Q-510. `copies`, `sync`
and `redundant_metadata` guard the data and are only ever raised past ZFS's
own, which written is turned away (`copies: 1`, `sync: standard`,
`redundant_metadata: all`) and `sync: disabled` refused; the rest are
choices of speed and room, each value taken as written. Nothing sets
`accelerate`, `holds` or `zfs` on the machine yet: each is read and held to
the rules above, and then refused at its line until the plan (M19.17,
M19.18) and the profiles per workload (M19.20) are built.

Every pool is ZFS ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)):
each of its `datasets` is the dataset `<pool>/<name>`, mounted at
its `path` by a unit of atomos's (`mountpoint=legacy`). A pool's `name` is not
one ZFS reads as a kind of device — `mirror`, `raidz`, `draid` or `spare`, or
a name that begins with one, `log`, or `c` and a digit — which `zpool create`
refuses. `encrypted: true` is `aes-256-gcm`, its key derived from the vault
and loaded at boot, written nowhere, so a pool that says it needs a vault and
a way it opens ([`storage`](../modules/storage.md)). A dataset at a person's
home is given to the person, `0700`, at every start, until roadmap M6.39's
dataset homes are made the measured way; a home below a dataset's top is
made the person's by the start that finds it not there yet, and left as it
is found where it is
([how](../modules/storage.md#a-persons-home-is-given-its-owner-by-what-makes-it)).
On an encrypted pool a dataset is mounted after the start's rules, once the
pool has its key, so a home at its top stays root's and a home below it not
there yet is not made until roadmap M6.39's open item: the held finding
[`unbuilt-encrypted-home`](../warnings/unbuilt-encrypted-home.md).

`external: true` lets a pool's members be on disks anybody can take out —
USB, an SD card, Thunderbolt, FireWire — as a machine started from a stick,
or one whose one disk is an SD card, needs. Off, the default, the machine
refuses a member it finds on such a disk, whatever the list of members on its
ESP says: the field is in the image, signed with it, and the list is not
([`storage`](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
On it raises [`pool-on-external-disks`](../warnings/pool-on-external-disks.md),
which an unencrypted pool acknowledges before it builds; a virtual machine's
pool is never external.

### What outlives a start lies on a pool

Persistent storage is ZFS alone (the owner's decision D-20261229-1348):
what outlives a start lies on a dataset of a pool, encrypted as the
standard, and nowhere else. `mounts` -- a filesystem that exists already,
mounted at every start by its UUID or its label, a btrfs subvolume of it
among them -- is **no key any more**: it kept what outlives a start on
something nothing encrypts, and is refused at its line, naming the decision
and the way, a dataset of an encrypted pool -- with the vault that gives
the pool its key at boot -- with nothing translated
([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)):

```yaml
pools:
  - name: data
    disks: 1
    encrypted: true
    datasets:
      - name: cache
        path: /srv/cache
vault:
  unlock: tpm
```

Read alone, `validate` holds this example for three findings, each of
which its project acknowledges before it builds:
[`data-without-backup`](../warnings/data-without-backup.md), as no hub of
its site pulls the pool,
[`unlock-key-without-escrow`](../warnings/unlock-key-without-escrow.md), as
its TPM alone holds the key and the project has no recovery key, and
[`unbuilt-tpm-staging`](../warnings/unbuilt-tpm-staging.md), as the TPM's
way waits for atomos Setup.

A disk a hypervisor attaches, or a volume a cloud hands a runner, is a
member of a pool, which the installer or the host lays; a medium a person
plugs in and opens for a while -- a stick, a card, a foreign disk -- is no
entry of a machine's file. Nothing here ever makes a filesystem on a disk
that looks empty.

A dataset's `path` is refused where it has a control character, a `%`, a
space at either end or a backslash at the end, which a mount unit cannot
say, or a unit's name too long for a file; where the image owns it (`/usr`,
`/etc`, dpkg's `/var/lib/dpkg`, …) or it is a directory holding the
image's files beside room for data -- `/`, `/var`, `/var/lib` themselves,
while a directory below them is a place for a dataset; where another
dataset is mounted already; and where a file is copied that the dataset
would cover.

## Two levels of checking, both before anything is built

**Level one** is syntax: the file parses, fields exist, types match, unknown
fields are rejected.

A list that names one thing twice -- a package, a group, a key, a network
something is reachable from -- is refused at the second
([S-CLASS-15](rules.md#defaults-and-absence)): what a repeat usually shows is
two lists merged by hand, where the other one said something else as well.

**Level two** is coherence: does the file make sense as a whole? These are the
errors that do not announce themselves, because both halves are individually
valid:

```
error[contradiction]: "backups" is a service user and is granted SSH access
  --> gw.yaml:4:14
   |
 4 |     service: ****
   |              ^^^^ users.service: a service user has no shell and no keys
  ::: gw.yaml:12:13
   |
12 |     - user: *******
   |             ------- ssh.users.user: and this lets it in
   = help: grant the person who administers the service, not the account the service runs as
```

Every value in a line shown is asterisks, one a character, the keys as
written: a secret written where a `vault:` reference belongs is never
printed (D-20261225-0413-6). A private key or a token written into a field
of text -- a `description`, the `organisation`, the `title`, a `duty`, a
reason (`because`) -- or pasted where an SSH public key belongs is refused
at its line by its kind, before anything else of the field is checked, and
nothing of it is said; such a field's value is shown as a fixed run of
asterisks, whatever its length. It names every line it involves
([S-ERROR-1](rules.md#errors)): pointing at one of them and calling it the
error sends the reader to a line that is very likely correct.

Master prompt [section 24](../planning/master-prompt.md) lists the classes that
are searched for, and the search is expected to be systematic rather than
settled at the obvious cases. Some of what it finds is not a hard
contradiction but a combination that is valid and unsafe — a mount point on one
pool nested inside a mount point on another is legal, and means the inner data
silently becomes an empty directory whenever the outer pool is missing. Those
are reported too.

One class is worth naming on its own, because it looks like a detail and is
not: **two fields that each say the whole answer.** A host name with dots
beside a domain was one — `gw.other.test` under `office.example.com` gives two
fully qualified names, and whichever the builder picks, the file says the
other. A project settles it by where each is written: the host name is the
machine's entry's, a name without dots, and the domain the project's; a
machine's file that writes a host name is refused
([hostname](../modules/hostname.md#pitfalls)).

## Copied files are the narrow escape hatch

`files` exists for what no module covers yet: a path in, a path out, and the
metadata the destination needs. No templating and no inline content, because a
configuration that carries payload stops being readable at a glance.

It is also where several cross-block contradictions live, and they are the
quiet kind — every one of these would succeed at build time and do nothing, so
the check step refuses each, naming what the copy would fight:

| Written | What would happen |
| --- | --- |
| A file under a path a dataset mounts | The copy succeeds and the mount covers it |
| A file at `/etc/hostname`, which the machine's name decides | Both write it; which survives depends on builder order |
| A file under `/run`, `/tmp`, `/proc`, `/sys`, `/dev` | The kernel replaces the filesystem at boot |

### A whole directory, when the copy says so

```yaml
files:
  - from: ./site
    to: /srv/site
    recursive: true
    dot_files: false
```

`recursive` is asked for and never inferred. A `from` that has quietly become
a directory would otherwise turn one file into a thousand, and the
configuration would read exactly the same before and after.

`dot_files` has **no default**, and that is the point of it. Both answers are
wrong often enough that neither can be the quiet one: leaving them out drops an
`.htaccess` or a `.env` without saying so, and taking them along ships a `.git`
directory into the image. Writing `recursive: true` without an answer is an
error, and so is answering without recursing — one file is one file, and a
field that decides nothing reads as though it does.

The input check walks the tree it is about to copy, for anything in it that
would land where the hardening lives and anything it cannot read. The dot-file
answer decides what the walk looks at, so a tree is never refused for a file
that was never going to be copied.

What it claims afterwards is two things — the destination is a directory, and
its contents match the source tree with that answer — rather than one claim per
file. Deriving a claim per file would mean reading the tree while deriving, and
the expectation set would then depend on the machine that derived it (§13).

### The mode, and what is never carried

Write it octally, and quoted: `"0644"` (Q-337, F22 b). A number -- `644`,
`-644`, `0644` -- is refused as the file is read, naming the quoted form:
`644` is decimal where a mode is octal, and an unquoted `0644` is a number
to every other reader of YAML -- 420 to YAML 1.1, 644 to 1.2 -- which
atomos's own reader refuses where a value of any kind goes (Q-525). The
quoted mode is the text
it is (decision 0126), and the quotes keep every other reader of the file
there too. The symbolic form `ls` prints, `rw-r--r--`, is refused: one
spelling for one thing. Relative forms like `u+x` are an error besides: they
need a starting value, and here that would be whatever the source file happens
to have — a mode that means something different depending on a file nobody
looked at.

**A mode not written is Git's.** A file copied without one is `0644`, or
`0755` where its owner may execute it, and every directory a copy makes is
`0755`. Git records nothing else of a mode — no group or other bits, no
directory's — so the rest of a mode on the build machine is the umask of
whoever checked the project out: the same `motd` is `0664` under umask 002 and
`0644` under 022. An image that carried it would differ by who built it, and a
reproducible image does not depend on the builder's umask (§13). A declared
mode reaches a tree's directories as `chmod X` takes it, a search bit for each
read bit: `"0600"` makes them `0700`. **Git's mode never widens what a source
withholds**, so a source private on disk declares its mode or the check
refuses it: a file not everybody may read (`mode & 0444 != 0444`), a
directory not everybody may list and enter (`0555`), which a checkout under
umask 002 or 022 never is ([files](../modules/files.md#parameters)). **A
source is a file of the project** (D-20261224-1424-2): an absolute `from`, a
`..`, and a link on the way that leads out of the configuration's directory,
judged where the link leads, are refused, a mode written or not -- a
configuration takes no file from the build machine, so that one project is
one image wherever it is built, and a secret file or a token is the vault's. The claim derived from it changes shape accordingly: with a mode, that the file has
those bits; without one, that it has the mode its source's executable bit
gives it.

A setuid or setgid bit is therefore **never inherited**: Git cannot record one.
Nor is it written: a mode with one, `"4755"`, is refused at its line, because
no file of an image raises the privilege of whoever runs it ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)). A file whose bytes are not
everybody's to read writes its mode too, `"0600"`; private key material is
refused in the image whatever its mode, and belongs in the vault.

An owner or group is a **name**, checked against the accounts this image
creates (C-4, Q-337). A numeric id is refused: there is nothing in the
configuration to check it against -- not even `"0"`, which is written
`root`.

## Networks say what this machine is, not which socket

A network has one **role**, and the role decides everything else. Unwritten,
it is `consumer`: a machine joins networks far more often than it runs one,
and a network it does not run is the safe reading -- it serves nothing there.

| Role | Means | Then it may have |
| --- | --- | --- |
| `consumer` | somebody else runs this network and we are on it | `wifi` to join it, `internet` where the internet is behind it (`outbound`) or reaches in by it (`exposed`), `range` beside an address its DHCP server hands out -- where the internet is behind it, what an inward service is accepted from; where it is not, the subnet its lease's own table answers for (`to <range> table T`, beside the private ranges), no wider than a /8 -- `vlan` if the provider asks for one |
| `provider` | we run it: we address it, serve DHCP, answer DNS | `subdomain`, `dhcp`, and a `vlan` it must have |

**A network this machine runs says which VLAN it is.** Not optionally: the
check step refuses a `provider` network without a `vlan`. The id belongs to the
*network* rather than to this machine's wiring — two machines on it have to
agree about the number, because that is what the switch between them is
configured with, and this file is where they agree.

Whether this machine's socket carries it tagged or untagged is a different
question and a hardware one, recorded by the installer against the machine in
front of it — or here, beside the socket, when every machine has the same one
(below). "Untagged here" is not the absence of an id.

A network this machine only **joins** may leave it out, and often should: that
id is somebody else's to decide. It may also set one — with PPPoE a provider
frequently insists on a particular id, which is VLAN 7 at most German ones.

**What a network's clients start through its provider is the network's to
hold too** (roadmap M5.64): `rate`, or `upload` and `download` apart, is one
named limit each way on what every route from the network carries taken
together -- whichever route the traffic takes -- beside each route's own;
and `connections` raises or lowers, for every client of the network, what
the image lets each client have forwarded (8192 at once, 256 new a second).
A client is the network its 802.1X certificate or its port puts it on, so a
class of devices that needs another share is a network of its own. Both are
its provider's, as isolation (below) is: written on a network nobody of the project
provides they are refused, and a rate on a network no route leaves, or
ceilings on one whose clients start nothing through its provider, limit
nothing and are refused too.

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
networks:
  - name: guests
    range: 192.168.40.0/24
    vlan: 40
    upload: 10MiB/s            # every guest together, through every route from guests
    download: 50MiB/s
    connections:
      concurrent: 1024         # each guest; 8192 without it
      new: 64/s                # each guest, 256 at once
  - name: external
    internet: exposed
machines:
  - name: gw01
    instances: one
acknowledge:
  - warning: unlock-key-without-escrow
    digest: 91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7
    because: an example, never installed
```

```yaml
# gw01.atomos.yaml
networks:
  - network: guests
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:11.0
    tagged: false

dns:
  upstream: [9.9.9.9, 149.112.112.112]

vault:
  unlock: tpm

firewall:
  routes:
    - from: guests
      to: external
      ports: [tcp/80, tcp/443]
      download: 10MiB/s        # the web, one route, within the guests' fifty

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: state-in-memory
    digest: 74b471efd8e062b130bc0a18010dfe5a12905669271c2f355bda35a2c0642aa6
    because: what it keeps is fetched or handed out again at every start
```

**Whether a network's clients reach each other is the network's** (Q-199,
changed by Q-492): they do not, the standard, never written -- `isolation:
clients` written is refused, as atomos's standard is written only to depart
from it (decision 0100) -- or `isolation: none`, a weakening held until it is
acknowledged ([`clients-not-isolated`](../warnings/clients-not-isolated.md)).
It holds for whatever joins the network — a host on its wire, a WireGuard
peer — because there is no such thing as a VPN network with rules of its own,
only networks the peers join. Kept apart, a client reaches another only
through the network's provider, and only on what a machine of the project on
the network opens to it -- a service, SSH, the receiver of pushed versions,
each with the network in its `reachable_from` -- at that machine's address:
nothing else to write, the one expression of reachability read across the
project -- and counts the client that sends a peer what nothing lets
through. On a wire, a frame the switch carries from one client straight to
another never reaches the provider: isolation there depends on a switch that
keeps its client ports apart (protected ports, an isolated private VLAN),
which atomos enforces once it detects the wiring at run time (M5.74); until
then the provider answers on a wire for no address but its own, and each
machine that provides wired networks kept apart says so once, naming them
([`clients-isolated-on-a-wire`](../warnings/clients-isolated-on-a-wire.md)).

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
  - name: guests
    range: 192.168.40.0/24
    vlan: 40                   # kept apart, as every network's clients are
  - name: phones
    range: 192.168.50.0/24
    vlan: 50
    isolation: none            # the desk phones call each other directly
  - name: external
    internet: exposed
machines:
  - name: gw01
    instances: one
acknowledge:
  - warning: clients-not-isolated
    subject: phones
    digest: 6ed899f0a7c0daff8ba5b6cd27bbbe88b62577bb1334497a2588d0489e88d1dd
    because: the desk phones send their calls to each other directly
  - warning: unlock-key-without-escrow
    digest: 91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7
    because: an example, never installed
```

Two networks on one VLAN id at one site are refused: one id is one broadcast
domain on the site's switches, and two names for it would mean a firewall
between them that does not exist. Two sites' wires are apart, and each may use
an id the other does -- two sites each on a line of a provider that asks for
VLAN 7, or whose switches both carry their LAN on VLAN 10. The
check is over the networks the machines of each site are on; a machine whose
entry names no site is at the project's one.

**A fixed address is one a host can hold**, whatever the role: not the
network's own address or its broadcast address, not a loopback, multicast or
reserved one, and not a `/0`. A `/31` is the exception RFC 3021 makes — two
addresses, the two ends of one link, and no broadcast — and a `/32` the one
address alone; both are for networks this machine joins, since one it runs
needs room for somebody to hand an address to. The other end of a `/31` may be
an upstream resolver; this machine's own address may not. A fixed address on
a network the internet is behind names the router beside it, `gateway`, which
nothing else can say ([Q-275](../QUESTIONS.md)); no other network has one.
A machine on several networks the internet is behind says the order it goes
out by them, `priority` on each from 1 ([Q-272](../QUESTIONS.md)): on its one
way out it is refused, as it has nothing to come before.

There is **one domain** for the whole instance, the same inside and out.
Networks take subdomains below it, written out rather than derived from the
network name. A machine that serves a network needs it (Q-278): the names it
hands out there, its own and its clients', and the certificates the internal
CA issues for them are under it -- so a file with a `provider` and no
`domain` is refused at the `role`. A home takes `home.arpa`, which RFC 8375
sets aside for exactly that; an office a subdomain of the company's own
domain. A machine that only joins networks needs none.

### Naming the socket, when every machine has the same one

Which socket a network is on is a machine's, and usually the installer's to
record. When every machine the file builds has the same sockets — identical
machines, a fleet of one kind, a virtual machine's cards — the file may say
it itself (Q-119): `socket:` on the network, and `tagged:` beside it.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
    socket: trunk
    tagged: false
  - network: guests
    role: provider
    socket: trunk
    tagged: true
  - network: phones
    role: provider
    socket: trunk
    tagged: true
  - network: external
    socket: pci-0000:01:00.0
    tagged: false

dns:
  upstream: [9.9.9.9, 149.112.112.112]

bonds:
  - name: trunk
    mode: lacp
    sockets: [pci-0000:03:00.0, pci-0000:03:00.1]

vault:
  unlock: tpm

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: state-in-memory
    digest: 74b471efd8e062b130bc0a18010dfe5a12905669271c2f355bda35a2c0642aa6
    because: what it keeps is fetched or handed out again at every start
```

A socket is named by what does not change with the order the kernel found it in:
the **PCI slot**, as udev writes the device's `ID_PATH` (`pci-0000:03:00.0`) —
the same slot on every machine of one build — or a **hardware address**, which
is one card's and so one machine's; or a **bond** under `bonds`, as the settings
file declares one. `tagged` comes with every `socket` and never without one:
exactly one network arrives untagged on a socket, and which one is written rather
than guessed. A WLAN's socket is its radio, which joins one network and carries
no tag, so a WLAN leaves `tagged` out.

These bindings are the settings file's kind of thing, and held to the same
rules — the socket rule, a socket in one bond, no bond nothing uses — by the same
check, before anything is built. **A network is bound in one place**: one with
a `socket:` here, bound again in the settings, is refused, as is a bond declared
in both. What the file leaves unbound is the installer's; on a **stateless**
image nothing installs it, so the build -- and `atomos validate`, which binds
it by the same function -- refuses one it leaves unbound unless `--settings`
binds it, and names every network that is. A single **virtual machine**'s
are no one's to answer: its build derives a card for each wired network the
file leaves unbound ([above](#a-virtual-machines-disk-is-the-installers)). A **class** binds by the slot: a
hardware address is one device's card, and refused in a class's file.

### Dialling a PPPoE connection

A network with a `pppoe` block dials its address: a session that logs in, so
the block holds the two things a login needs — and one of them is a secret,
which means a `vault:` reference and never a literal. The block is the whole
of it: no `address` beside it, which would be a second source of the same
address, and no `role`, as a network one dials is one this machine consumes:

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
networks:
  - name: uplink
    vlan: 7
    internet: exposed
machines:
  - name: gw01
    instances: one
acknowledge:
  - warning: unlock-key-without-escrow
    digest: 91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7
    because: an example, never installed
```

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false
    pppoe:
      username: ISP-user-12345
      password: vault:pppoe-isp
vault:
  unlock: tpm

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
```

The check step refuses an `address` beside the block: two sources of one
address, of which one would be read and the other silently not.

`vlan: 7` is there because German providers ask for it. The id is optional on a
network this machine only joins, and this is the case where it usually is not.

**How the password is proved** is CHAP with MD5 alone, the standard (A-7),
and never written: `authentication: chap` is refused as the standard
written. Where the provider's concentrator takes PAP alone,
`authentication: pap` admits it beside CHAP: the password crosses the line
in the clear, a weakening held until the project acknowledges
[`pppoe-password-in-the-clear`](../warnings/pppoe-password-in-the-clear.md)
for the network. MS-CHAPv1, EAP and MS-CHAPv2 are refused at their line
(the cryptography standard of 2026-12-13; Q-547's answer).

**When the session is renewed** is learnt, the standard, and never written
(Q-588): where the provider ends every session at the same age, the
machine ends it itself before that deadline and dials again at once, in the
span of the day it learnt to be its quietest, deferred while a call or
one of its backups or updates runs, up to 30 minutes before the deadline. `renewal: never` leaves the session to the
provider's own cut; `renewal: 03:00-05:00`, a span of the day in the
machine's timezone, across midnight where it ends before it begins
(`23:00-01:00`), is for a person who knows when the line is idle. A line
whose provider never ends a session is never renewed, whatever is written.
`renewal: learnt` is refused as the standard written.

**A provider's quirks need no word.** A concentrator that rejects the name
servers asked for (quirk Q-8) is asked again without them, and one that
answers no Echo while traffic flows (quirk Q-9) is sent no more: the
client adapts to both by what the concentrator does, and nothing in the
block turns either off ([decision 0145](../decisions/0145-the-pppoe-client.md),
item 7, as the coordinator ruled on 2026-12-30).

### How the vault opens

A `vault:` reference is a secret in the vault, and a vault nobody says how to
open is one the machine cannot open. Which way is a decision about who can
open this machine's secrets (Q-014, Q-123), so it has **no default**: a
machine that keeps anything in the vault says how it opens, and with no
`vault` block it is refused, naming the field that needed one. On an
installation the one regular way is the **TPM's**, sealed to the boot's
measurements, which needs nobody at the console (Q-405):

```yaml
vault:
  unlock: tpm
```

| `unlock` | Who opens it | Where |
| --- | --- | --- |
| `passphrase` | Somebody typing it at the console, at every boot. It gives the image's unlock key, which opens only the machine's own key, kept on every ESP wrapped under it (the key wrap, `EFI/ATOMOS/vault/unlock`); the machine's key opens the vault and gives the early key, the device vault's and each pool's, so two installations of one image share none ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as amended 2026-12-27, D-20261224-0120). atomos Setup makes that key as it installs the machine and does not yet: until 06-setupseals (roadmap M8.30) [`unbuilt-tpm-staging`](../warnings/unbuilt-tpm-staging.md) is said at the build, holding nothing, and `atomos install`, an installer medium and Setup refuse the machine; `atomos test` stands in for Setup | Any target |
| `tpm` | The TPM — atomos Setup seals the vault's unlock key to it once, at installation, on every ESP, bound to the measurements of the machine's own boot, so a changed boot does not open it; the keyring's early unit opens it before `sysinit.target` and before any pool is read, the moment it opens in ended before a pool is, and nothing on the machine seals it again ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as amended 2026-12-29); until Setup seals (06-setupseals, roadmap M8.30), [`unbuilt-tpm-staging`](../warnings/unbuilt-tpm-staging.md) holds the build until it is acknowledged, and every installer refuses the machine, which installed any other way would stop at every start. Setup makes the machine's own unlock key and escrows it to the project's recovery key, which every image of the project carries: in a project with none, [`unlock-key-without-escrow`](../warnings/unlock-key-without-escrow.md) holds the build until the project acknowledges that the TPM alone holds the key (roadmap M8.48) | Any target, a virtual machine's through its virtual TPM (Q-405) |
| `hypervisor` | The hypervisor, which hands the virtual machine its passphrase as the credential `atomos.vault` — QEMU's `-smbios type=11,value=io.systemd.credential:atomos.vault=…`, libvirt's and Proxmox's SMBIOS settings. As with `passphrase`, the passphrase opens only the machine's own key from its key wrap on the ESP. Until 06-setupseals [`unbuilt-tpm-staging`](../warnings/unbuilt-tpm-staging.md) is said at the build, holding nothing, and `atomos install`, `atomos installer write` of the virtual machine's disk and Setup refuse the machine; `atomos test` stands in for Setup | `target: vm` alone, and never a fallback after another way failed (Q-120) |

The credential holds the **passphrase**, never the master key: a second secret
that opened the vault for good, and a command to print it, would be two more
things to keep. The price is the key derivation at every boot — 128 MiB of
memory for about a fifth of a second (decision 0001, Q-245), memory-hard on
purpose against trying passphrases, and free again at once. The summary says
which way, and for `hypervisor` says so by name with that memory.

A `vault` block with nothing to open it for is refused like any field that does
nothing: a secret referenced, or a host key to keep — SSH on a machine with a
pool, whose key the keyring keeps in the device vault on the first pool
([decision 0033](../decisions/0033-the-runtime-vault.md)). The machine's
settings file no longer says how the vault opens: the image does, and two
places would be two answers.

**What the machine does with it.** The image carries the vault file beside the
configuration as it is — every entry sealed, only the names in the clear — and
the build refuses to go on without one. At boot, before NetworkManager, the
keyring `atomos-keyring` opens it the one way the configuration says and holds it
open: with `passphrase` it asks through systemd's password agents, on the
console and on the serial line; with `hypervisor` it reads the credential --
either way the passphrase gives the image's unlock key once, which opens the
machine's own key from its key wrap on the ESP, and that key opens the vault;
with `tpm` it opens the passphrase from the seal atomos Setup put on the ESP,
through the TPM, before `sysinit.target`, and never asks for it (Q-484). A
wrong passphrase is asked again; a credential that does not open the vault, a
seal the TPM does not open, or a vault that is not one, **halts the machine**
with the reason on its console — there is no other way to fall back to
([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)). Until atomos
Setup makes the machine's own key (06-setupseals, roadmap M8.30), nothing but
`atomos test`'s stand-in makes it on any of the three ways, every installer
refuses the machine, and
[`unbuilt-tpm-staging`](../warnings/unbuilt-tpm-staging.md) says so at the
build -- held on the TPM's way, said alone on the other two.

### Joining a wireless network

A `consumer` network may be a wireless one. Two fields, and no more: the
network's name as it is broadcast, and where the passphrase comes from. The
machine has to say it has a wireless card — `wifi` under `hardware` — or the
block is refused: which hardware a machine has is something the configuration
says, and `wifi` is what brings the firmware, what authenticates, and the table
of where a card may transmit.

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 12
    country: DE  # Berlin's zone is kept by five countries; a radio obeys one
networks:
  - name: office
    internet: outbound
    wifi:
      ssid: Office 5GHz
      passphrase: vault:office-wifi
machines:
  - name: laptop
    instances: one
acknowledge:
  - warning: unlock-key-without-escrow
    digest: 91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7
    because: an example, never installed
```

```yaml
# laptop.atomos.yaml
hardware: [wifi]
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
vault:
  unlock: tpm

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
```

`ssid` is what an access point announces, so it is taken as written —
thirty-two bytes, spaces and punctuation included. It is not a hostname and is
not treated as one.

Being a wireless access point is a different thing and is refused rather than
quietly ignored: a `provider` network with a `wifi` block would mean running an
access point, which needs a channel, a band, a regulatory domain and a
security mode, none of which this block has. When that is wanted it gets its
own fields rather than a second meaning for these.

Secrets never appear. A WLAN passphrase is a `vault:` reference, and that is
enforced by the field's **type** rather than by a check — a check can be
forgotten on the next secret-bearing field, a type cannot.

### Where this machine asks about everything else

A machine that only *joins* networks needs nothing: it is told where to ask by
whoever runs the network it joined. A machine that **serves** one answers for
the names on it and has to ask somebody about the rest — and who that is
belongs to the operator. It is their network, their contract and often their
regulator, so it is a field:

```yaml
dns:
  upstream: [9.9.9.9, 149.112.112.112]
```

**Two of them, and two different ones.** One resolver is a single point of
failure that takes every name with it, and the failure looks like the internet
being broken rather than like a resolver being down. A list with one entry is
refused, and so is the same address twice.

A `provider` network with no `dns` block is refused too, on a machine with a
way out, because its clients are told to ask this machine and this machine
would have nowhere to forward to. A machine with no way out has nobody to ask:
it needs no block, answers its own names, and refuses every other at once
(Q-268). A resolver it has no way to — on none of its networks, and with no
way out — is refused. The other way round is also refused: resolvers on a
machine that serves nothing are a field that does nothing (§11b).

The machine asks **these and nothing else**. Without that, a resolver learned
from the uplink's DHCP joins the list, and the machine ends up talking to a
resolver nobody chose. It asks them by how fast they answer, as Unbound
measures it, not in the order they are written: neither is a fallback for the
other.

**Over TLS, always, but where the file says otherwise.** Every resolver is
asked on port 853 and has to prove a name against the machine's trust store,
over TLS 1.3 alone (M5.4, M3.55). For Quad9's, Cloudflare's and Google's
addresses atomos knows the name -- DNS4EU's, which agree no post-quantum key
exchange, are refused over TLS -- says it among the decisions, and
refuses it written; for any other, `tls_name` names it -- one name for the
list, in lower case, never an address -- and is required. `tls_name: none`
asks in the clear on port 53, a weakening acknowledged as
`dns-in-the-clear`:

```yaml
dns:
  upstream: [192.0.2.53, 192.0.2.54]
  tls_name: dns.example.net
```

Whether a resolver actually answers is checked twice, in two different places
and for two different reasons. `atomos validate` asks it from the build machine
and prints a **note** if it does not answer — never an error, because the
machine that boots the image is on a different network than the one that built
it. The image also *claims* it can reach each resolver, and that claim is
checked on the machine itself, where the answer means something.

### And where the machine itself asks

Not a field either, because it follows from the roles, the addresses and the
`dns` block (Q-053), derived once -- `Config::resolution` -- and read by every
place that acts on it:

- A machine that **provides** a network runs the resolver, so it asks **itself**:
  `/etc/resolv.conf` says `nameserver 127.0.0.1`, Unbound listens on the loopback
  as well as on each network it serves, and `NetworkManager` is told the file is
  not its to write. It is the one machine that should not have to ask somebody
  else's resolver — its own knows the names of the networks it serves, and the
  upstream knows none of them.
- A machine that provides none and whose `dns` block names its resolvers --
  on whatever network, however addressed -- asks **itself** as well: its
  Unbound asks them as the block says, over TLS and every answer checked,
  which a resolver handed to `NetworkManager` would be asked in the clear and
  unchecked (the owner's answer of 2026-12-22, item 11.8, amending Q-053). The
  project's own names -- the instance's domain, and the reverse zones of the
  networks its machines run -- it asks of the machine that runs the network it
  is on, which alone knows them.
- A machine that only **joins** networks and has no `dns` block has no resolver of its own, so it takes
  what DHCP or PPPoE named, or beside a fixed address on a network the
  project's machine runs, that machine's address -- which is exactly what
  `NetworkManager` is for.
- One that holds fixed addresses on networks nobody here runs, none its way
  out, and has no `dns` block is told no resolver, and asks nobody.

The claim is a real lookup on the running machine in both cases — on a machine
that only joins networks, of the configuration's `domain`, where it has one —
because a file that says where to ask proves nothing about whether anybody
answers. A machine
with a resolver therefore also carries something to ask it with — `dig`, which is
what the claims use and what anybody reaches for first when a name will not
resolve.

## The firewall permits; nothing denies

One list, and everything not in it is denied.

```yaml
firewall:
  routes:
    - from: private
      to: external
      ports: [tcp/443]           # optional: which ports
      rate: 10000/min            # optional: what this entry permits, counted together
```

**The firewall is always on.** There is no field to disable it, globally or
otherwise, and there will not be one.

What a machine **serves** is opened without anybody writing it down: a network
this machine provides can reach the resolver, the DHCP server and the clock on
it, because that is what providing a network means. Everything else is opened
by being named — a service's `port` and `reachable_from`, or the `ssh` block —
and each opening carries the reason it exists into the ruleset, so that
somebody reading a running machine's firewall finds out *why* a port is open
rather than only that it is.

A rate sits on a route, and only there: it counts what its entry permits,
and a limit never widens anything. The rules that enforce one sit above the
state check, so that a limit counts every packet rather than only the first of
each conversation.

**A rate is packets, or bytes if you say so.** `100/min` is a hundred
packets a minute; `10MiB/s` is ten mebibytes a second, which is what somebody
means by "slow this guest network down". A byte rate is per second or per
minute — the target counts no further than that, and the check step says so
rather than quietly turning your number into a different one.

**A rate holds each way on its own** (Q-124): what the source network sends,
`upload`, and what comes back to it, `download`. `rate` holds both alike, the
way a line is sold; `upload` and `download` each their own, and a way left out
is not held:

```yaml
      download: 10MiB/s
      upload: 1MiB/s
```

**Everything is already limited, and you never switch it on.** The resolver,
the address service, the clock, SSH and every service you declare have a
ceiling whether or not this block exists, because a service without one is a
service one shouting client takes away from everybody else. Each is counted
**per client** — by hardware address where a client does not have an address
yet — and each sits deliberately high: several times the worst honest burst, so
nothing in ordinary use ever meets it. The numbers, and the reasoning for each,
are in the firewall module's own documentation. What this block does is *change*
them and add limits of your own; there is nothing here to turn them on with.

**So is what a client has forwarded** (Q-156, Q-196): every client may have
8192 connections through this machine at once and start 256 new ones a second,
in a connection table the image sizes to at least 131072 entries, more with
the memory of a machine that carries others' connections, so that no one
client fills it for everybody. The two ceilings are the same for every
client, and nothing here changes them.

**A route is one direction.** `from: private, to: external` permits what starts
on `private`; the answers come back because they belong to a conversation this
machine already saw, and nothing else does.

**Networks are the unit, and nothing inside one is told apart** (the owner's
decision of 2026-12-16). A route names two networks; there is no set of
clients inside a network, and no rule about a client's address or its hardware
address — any client on the network may take either, so a rule about one would
hold nothing, and it would be a second way of segmenting beside the networks.
A device is on the network its 802.1X certificate or its port puts it on, at
run time. A class of devices that needs other rules — the printers, the
administrators' machines — is a network of its own, and a route says what it
may reach.

**Routing to a network the internet is behind translates.** A machine that
routes to a network whose `internet` is `outbound` or `exposed` masquerades
on the way out — the rule names the interface,
never an address, so it does not go stale when the address changes. Between two
networks this machine runs itself, nothing is translated: the addresses on both
sides are the operator's, and hiding one behind the other would only cost them
the ability to see which machine asked.

The specification asks for a network-to-network matrix as the upper bound, with
narrowing inside it and never widening. **That is achieved by
having one layer rather than two.** Every entry is a permission and nothing
anywhere denies, so there is no precedence to get wrong and nothing to
reconcile while debugging. An entry naming `ports` or `rate` permits less than
one that does not; it cannot permit more.

**One pair, one entry.** The check step refuses what reads as more than it
says: a second entry for the same pair — write one entry with the ports of
both. An entry naming no ports carries all of them. A route's `rate` counts
what its entry permits, together across all of the entry's rules.

One consequence falls out rather than being ruled: **a port number is just a
number.** Nothing stops you routing to 53; you may well be running your own
service there. What is protected is atomos's *own* resolver, DHCP server and
time service — and their reachability follows from the network role and this
matrix, not from a rule about numbers. Unbound is one process on several
addresses, so a client on `A` reaches the resolver serving `B` exactly when `A`
to `B` is permitted. Both halves of that are derived as claims: where the
matrix permits, the service answers; where it does not, it must not.

Making a service on *this host* reachable is a different thing, with one
expression: `reachable_from` on the service — and it answers one question only:
**which networks reach it**. Naming the network marked `internet: exposed`
makes the service public, and every build lists what the internet reaches
in one place, so that it is never assembled unseen out of parts that each
look harmless ([what the internet reaches](#what-the-internet-reaches),
Q-336).

## Pools decide what the first boot remembers

Whether anything a machine writes outlives a boot is **a property of the
configuration, not of how it is delivered** (Q-063, Q-114): a configuration
with a pool is persistent, and one without is **stateless** — an installation
and a virtual machine alike. A persistent machine
keeps on its pool what its services made the first time they started — the
SSH host key in the device vault, a service's own state — and finds it
there at every boot after; a stateless one has nowhere to, so that work runs
every time — which is correct, and why the two cannot be confused. The summary of `validate` and `build` says of a stateless
image that it is one, among the decisions: a fact, not a warning.

**A person's home is different.** A desktop's people save their work in
their homes, and a home lies on a pool (D-20261229-1348): on a machine
without one it lies in the writable layer, in memory, held to its share of
the memory and gone at every start, and nothing an image makes brings it
back. Its loss is the kind a pool is declared for, which [decision
0094](../decisions/0094-one-state-model.md) warns of, as of a lease handed
to another: the persistence decision names each home, and
[`state-in-memory`](../warnings/state-in-memory.md) names them and holds
the build until the machine has a pool or the warning is acknowledged with
why -- a classroom's or a lending laptop that starts clean for its next
person.

## Everything logs to the journal

Every program on an atomos machine logs to the journal, and nothing keeps a
file of its own beside it: no syslog daemon, no `logrotate`, no `dpkg.log`.
That is not a block anybody writes, and how long it keeps an entry is no
machine's either: the journal is security evidence, kept for that class's
period, which the project's file writes once for every machine (decision
0160):

```yaml
# atomos.project.yaml
retention:
  security_evidence: 365d
```

A machine's file says nothing of it, as this one shows; a `journal` block
written in it is refused at its line:

```yaml
# archive.atomos.yaml
pools:
  - name: system
    disks: 2
    datasets:
      - name: srv
        path: /srv

acknowledge:
  - warning: data-without-backup
    digest: 6bb354091d84d9fef149d3d5fb40bf143915555323942cd79700a8f204271d29
    because: the page shows the machine alone, without the hub its site would have
```

`security_evidence` is a whole number of days, `1d` to `3650d`, a choice
written in every project; ninety is recommended — the period the BSI's
minimum standard for logging names. How much of the pool the journal takes is no field
(decision 0100): journald's own bound, a tenth of the pool that holds the
state, at most 4 GiB, which that pool reserves for it (Q-287); its least
partition always keeps it ([storage](../modules/storage.md#prerequisites)).
Where it is kept follows from the pools: on the one that holds the state, in a
dataset of atomos's own, `<pool>/atomos-journal`, mounted at
`/var/log/journal` — or, on a machine with none, in memory for the boot, at
most 64 MiB.

The build looks through what is installed before it packs anything, and a log
daemon or `logrotate` — brought by a package somebody asked for — stops it,
naming that package ([the journal module](../modules/journal.md)).

### Detail for a search

What a program says at its usual level is what somebody needs the morning
after, and nothing debugs by default. Where a fault is to be found, the
image file raises the detail of the components it is looked for in -- a
build's own setting, so the image says it as it was tested ([decision
0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md)):

```yaml
# laptop.atomos.yaml
diagnostics:
  debug: [desktop, networks]   # or [everything]
  expires: 2027-01-31
```

A component is named as the section that configures it -- `desktop`,
`networks`, `pools`, `time` -- and `system` is the service manager, the
kernel's core and every program of atomos's no section configures. Each
program of a component named says its debug entries, through systemd's
own signal (`DEBUG_INVOCATION`, `systemd.exec(5)`), into the diagnostic
record: a journal of its own beside the machine's journal, journald's
namespace `atomos-record`, so that the security evidence is never pushed
out by detail. It is never shipped to the receiver; it leaves the machine
only in a diagnostics bundle somebody makes. What the kernel and systemd's
own daemons say at debug the namespace cannot take: it goes to the
machine's journal.

`expires` is required: debug detail is personal detail -- it records more
of what the machine's people do -- and ends. It is written as it is, never
by a variable, and the build judges it against its own day: after it, and
at most 90 days later; the detail is raised until the day before. Nothing
raises it while a machine runs (D-20261224-1421), and on the day it ends:
every program of atomos's says its normal detail from then on. A command
that reads the file afterwards never refuses it for the day, and says the
detail is past its date (`diagnostic-detail-past-its-date`); an image
without the block, or with a later day, is rolled out -- the service
manager and the foreign daemons stay raised until it is. Secrets, keystrokes and what a document says are in no
entry at any detail: atomos's programs cannot write them into one.

### And shipped to the project's receiver

A project that names a receiver for its telemetry has every machine ship
its journal there as well, and keep it all the same:

```yaml
# atomos.project.yaml
domain: lab.example.org
telemetry:
  to: https://telemetry.lab.example.org:4318
```

`to` is the receiver's address, `https://` only and by its name, never an
address: OpenTelemetry's logs over HTTP, posted to its `/v1/logs`, with
mutual TLS. Each machine shows a certificate the project's own CA issues it
-- which is why the project needs its `domain` -- and takes the receiver by
one authority alone, never by another the machine trusts besides. A
receiver under the domain is the project's own service, and its
certificate the project's CA's: the project's root is that authority. One
outside the domain names its own, the certificate of the authority that
certifies it, which the shipper then takes it by for its host alone:

```yaml
# atomos.project.yaml
domain: lab.example.org
telemetry:
  to: https://logs.example.net:4318
  authority: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

`atomos validate` refuses a receiver named by an address -- no certificate
the shipper takes names one, as the project's CA certifies names alone --
one outside the domain without its authority, and an authority beside a
receiver under the domain, each with what to write instead. The
journal itself is the buffer: a receiver
that is away misses nothing journald still keeps. A person's own entries --
their sessions' programs -- leave the machine only from a warning up; the
system's leave in full ([the telemetry module](../modules/telemetry.md),
[decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md)).

## The organisation's own authorities, for its domain alone

An organisation that runs a certificate authority of its own -- for its
intranet, its own services, a proxy that its own policy has look into
encrypted traffic -- names it in the project file, and every machine of the
project trusts it:

```yaml
# atomos.project.yaml
domain: office.example.com
variables:
  - name: office-root
    file: authorities/office-root.pem
authorities:
  - ${office-root}
```

Each entry is the authority's certificate in PEM, written in the file or
read from the project's PEM file by a variable's `file`, as every value
given from a file is. `atomos validate` refuses, at its line and saying
why, what is no authority to trust: text that is not one certificate
alone, a private key beside it, a certificate that is no authority, one
whose days are over, and one whose key is weaker than 128 bits of security
-- RSA of 3072 bits, or a curve of 256 -- the cryptography policy's floor
(whether an organisation's own authority may go below it awaits the
owner's answer). The plan says each one's name, fingerprint and end, and
the names it counts for.

**It counts for the project's domain alone**, the owner's rule
(D-20261224-1413-11), however far the authority's own name constraints
reach or whether it carries any: `office.example.com` and every name below
it, which is why the project needs its `domain`. Constraints of its own
that are narrower hold as well, and the plan names what the two leave in
common -- an authority that permits `dev.office.example.com` alone counts
for that and every name below it; one whose own constraints leave no name
of the domain is refused by `validate`, at its line. A public domain the
organisation owns may be that domain; a name outside it is never vouched
for, so that an organisation's authority cannot stand in for a bank's or a
mail provider's. atomos holds it there itself, not by trusting the
authority as it is: the first build that needs it makes an anchor of its
own that permits the domain alone, certifies the authority's own key and
name anew under it, with the domain's constraints narrowed by the
authority's own, and drops the anchor's key once it has signed, so that
nothing can sign under the anchor again. The two certificates are kept
beside the project's keys, `authorities/<fingerprint>.<domain>.pem`, and
every later build of every machine ships the same two; a pair whose
constraints are not those is refused when it is read back. Every verifier
that reads the machine's store -- OpenSSL's, GnuTLS's, NSS's, Go's and
webpki -- holds a chain to the constraints of each certificate on it,
whichever of the two it takes for its anchor, so whatever the authority
signs is taken for the domain and refused elsewhere. The browser reads no
store of the machine's: it is told each authority and the names it counts
for by its managed policy, `CACertificatesWithConstraints`, with the
instance's own root beside them. Java's keystore never holds it: Java's
verifier ignores name constraints, and would trust it for every name.

**It counts for the machine's people, never for atomos.** Their programs
and their browser trust it. Containers -- a development environment among
them -- do not get it yet: the one way they are to take it is roadmap
M18.53's, to come. atomos's own fetches -- updates, feeds, certificates
from ACME -- trust the public roots alone and never an authority of a
customer's (Q-568): on every image they read a store of their own,
`/etc/atomos/roots.pem`, which holds the distribution's roots and the
instance's own and nothing else. Two months before an authority ends,
`validate` and `build` say so
([`authority-ending`](../warnings/authority-ending.md)). An
organisation that holds the authority's key can read the encrypted traffic
of the domain's names on these machines and, in every form of name a
constraint holds, of no other names; a program that trusts a certificate
by a form its library does not hold -- a common name without a dot in
OpenSSL's programs, the subject's own name, an SRV-ID or another
`otherName`, a URI or an `SmtpUTF8Mailbox` in GnuTLS's -- trusts the
organisation's for whatever it names
([the trust module](../modules/trust.md)).

## Where your own assertions fit

Derivation covers what the file *says*. It cannot cover what you know about
your own deployment, and that is what the `tests` block is for (Q-186). Each
entry is a `name` and one kind, written as the key it is, with what it is
asked of as its value (Q-254):

```yaml
# gw01.atomos.yaml
tests:
  - name: backup-made
    file: /srv/backup/last
    contains: ok
  - name: telnet-gone
    file: /usr/sbin/telnetd
    holds: false
  - name: data-there
    directory: /srv
  - name: forwarding-off
    sysctl: net.ipv4.ip_forward
    value: "0"
  - name: nightly-check
    command: [/usr/lib/office/check, --quick]
    timeout: 30s
  - name: nightly-check-said
    steps:
      - command: [/usr/bin/systemctl, start, office-check.service]
        timeout: 2min
      - journal: office-check.service
        contains: "the check found nothing"
  - name: sensor-started-clean
    journal: sensor.service
    severity: err
    holds: false
```

| Kind | Holds where |
| --- | --- |
| `command` | The program -- by its absolute path, its words a list, no shell reading them -- ends with 0 within `timeout` (ten seconds unless written, ten minutes at most) |
| `file` | The file is there; with `contains`, it holds that text |
| `directory` | The directory is there |
| `mount` | Something is mounted on the path |
| `unit` | The unit is active |
| `process` | A process of that name runs, as the kernel names it (`comm`, 15 characters at most) |
| `sysctl` | The kernel setting holds `value`, as the kernel shows it under `/proc/sys`, word by word: named with dots, as `sysctl.d(5)` names one (letters, digits, `_`, `-`), and failing where it names none. Read by the test daemon itself, no program asked |
| `kernel` | The module is loaded |
| `user` | The machine knows the account |
| `group` | The machine knows the group (Q-254) |
| `package` | Debian's package of that name is installed -- with `version`, of a version that begins so: `version: "3.0"` |
| `link` | The path is a symbolic link to `to`, as `readlink` prints it -- broken by moving it aside |
| `listening` | Something on the machine listens on the port, `tcp/22` or `udp/53`, in the machine's own network: asked of the kernel's sockets there, whatever the firewall lets through -- which `port` asks from outside |
| `memory` | The machine has that much memory available at least (Q-256), `256MiB`, as the kernel counts what it can give without swapping |
| `disk` | The filesystem the path is on has `free` space at least, `1GiB` |
| `journal` | The unit logged a line since the machine started that holds `contains`, that is an instance of the message `message_id` names -- 32 hexadecimal digits in small letters, as `journalctl -o verbose` prints `MESSAGE_ID`: a line carrying it in its `MESSAGE_ID`, or, for a message of atomos's catalogue, one a program of atomos's said on its stream with the message's name at the head of its text, `[keyring-periods] ...`, which no other program's text counts as, and whose `contains` is looked for beside that name ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md) as amended 2026-12-27) -- or that is of `severity` or more severe -- [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424)'s term, the journal's `PRIORITY` field: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info` or `debug`, as `journalctl --priority` names them. One line holds all of those written. The journal is read whole -- every line of the unit and systemd's about it, `journalctl --unit`; among a test's steps, after an act, only the lines since the act. Turned round, no line since the start holds them: the unit started without an error is `severity: err` and `holds: false`. A program's standard output and error are logged at the unit's own level, `info`, unless a line begins with its severity, `<3>` (sd-daemon(3)); a program that logs through syslog or the journal says each line's severity itself. A line once logged cannot be taken back, so it is never broken. A line a program said by the journal's socket just before it ended comes with no unit, as journald reads the unit from the process when it takes the line ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md) §1), so where such a line would be the one asked for, the test fails either way, names it and says its unit is not known: a program that ends says its lines on its standard output or error, whose unit journald knows as the stream opens. With `holds: false` and a `contains` or a `message_id`, any such line counts, whoever said it; otherwise one counts that was said under a name the unit's own lines carry, the unit's own name or the name of a program atomos knows to end in it (`sshd-session` of `ssh.service`), by a process that said one of them, or by the unit's own user other than root |

A test of more than one step writes `steps` instead of a kind: a list,
each item one check written as a test is but for its name, or one act
(decision 0277 §3). An act is `restart` with a unit's name, `disturb` with
a disturbance by the word `atomos test --leave-out` takes -- `dhcp`, `dns`,
`cables`, `disk`, `delay`, `loss`, `reboot` and the rest -- or `upgrade`
with a machine's or a workload's name, which is not built yet (roadmap
M3.158). A `command`, and an `http` request of a method that changes what
it reaches, is a check and an act at once. After each act the machine is
settled: every claim derived from its configuration that held is asked
again, round after round, until each holds again -- five minutes at most,
or the step fails naming those that did not. A check is asked once, never
again; the first step that does not hold ends the test, and it is the
test's outcome. Each test of steps is taken in a world of its own -- the
machine booted again for it as it first came up -- so no test sees what
another did, and their order never matters. A program that reads the
journal itself -- `journalctl` in a `command` -- is refused: the command
and a `journal` step after it say what it would, and the line is read
once the machine settled and journald stored every line written before
the step (`journalctl --sync`), never raced. A test's `logged_by` -- once the
line a unit logged after the test's command -- is removed and refused
where it is written, naming decision 0082: it is those two steps, and a
line holding `contains` that came with no unit since the command is named
in the `journal` step's failure, as for `journal`. A
`journal` step with
`holds: false` after an act is refused: a check asked once cannot show
that nothing was said after it. A disturbance of what the machine's
networks give it none of is refused at its word: `dhcp` where it leases no
address, `routes` where it leases none or carries no tunnel, `dns` where no
network hands it a resolver, `provider` where it dials none, `air` where it
joins no WLAN, `uplink` where it has no second way out with a `priority`.
One whose world decides -- a network another machine of the project runs,
a clock that does not race -- fails its step
in the run, saying there is nothing to do, and the steps after it are not
asked. In the record, each step is a result of
its own, `tests:<name>/<number>`. A breaking run breaks a test of steps by
breaking its last check, where that check's kind can be:

```yaml
tests:
  - name: readings-survive-a-restart
    steps:
      - http: https://sensor.office.example/readings/today
        method: PUT
        body: tests/reading.json
        status: 201
        from: private
      - restart: readings.service
      - http: https://sensor.office.example/readings/today
        contains: "seeded"
        from: private
```

The project file's `tests:` holds tests between machines too:
each says which machine it is a test of with `on`, and is that machine's,
said of the project file's lines -- or, with `by` naming the machine
that asks it, is that machine's claim: a `port` over TCP of the machine `on` names, a
site's certificate (`tls`, with `valid_for` too), a page over TLS (`http`) or a name (`resolves`),
asked on it as any client asks ([projects](../planning/projects.md#testing-a-project)).
A page so asked is out in the world, which `atomos test` stands for: the
world serves it as the test asks it to be answered, so that what is tested
is the machine's way to it ([the world's pages](../boot/testd.md#the-worlds-pages)).
An application's request -- `method`, `body`, `json` -- is therefore no
test a machine asks: the world would answer it, not the application. It is
asked from outside, of the machine that serves it.

What is asked from outside is asked by the prober, the machine `atomos test`
stands on every wire with, from the network `from` names:

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false
  - network: private
    socket: pci-0000:00:11.0
    tagged: false
    role: provider
  - network: guests
    socket: pci-0000:00:12.0
    tagged: false
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  routes:
    - from: private
      to: uplink
tests:
  - name: no-telnet
    port: tcp/23
    from: private
    holds: false
  - name: resolver-not-at-private-from-guests
    port: udp/53
    network: private
    from: guests
    holds: false
  - name: private-goes-out
    route: uplink
    from: private
  - name: guests-stay-in
    route: uplink
    from: guests
    holds: false
  - name: no-echo-out-from-guests
    ping: uplink
    from: guests
    holds: false
  - name: the-wiki-is-found
    resolves: wiki.example.org
    authenticated: true
    from: private
  - name: no-rebinding
    resolves: intranet.example.org
    address: 192.168.50.5
    from: private
    holds: false
  - name: the-wiki-is-up
    http: https://wiki.office.example/health
    contains: ok
    timeout: 30s
    from: private
  - name: the-wiki-is-trusted
    tls: wiki.office.example
    from: private
  - name: the-wiki-stays-trusted-for-a-month
    tls: wiki.office.example
    valid_for: 30d
    from: private
  - name: the-sensor-is-calibrated
    http: https://sensor.office.example/state
    json: $.calibration.done
    value: "true"
    from: private
  - name: a-reading-is-taken
    http: https://sensor.office.example/readings/today
    method: PUT
    body: tests/reading.json
    status: 201
    from: private
  - name: no-sensor-is-faulty
    http: https://sensor.office.example/sensors
    json: "$.sensors[?@.state == 'faulty']"
    from: private
    holds: false
  - name: the-time-is-told
    ntp: private
    from: private
  - name: guests-are-not-told-the-time
    ntp: private
    from: guests
    holds: false
  - name: private-clients-get-addresses
    dhcp: 192.168.10.100-192.168.10.200
    from: private
  - name: the-internet-reaches-nothing
    reachable: []
    from: uplink
  - name: no-remote-desktop
    reachable: [tcp/3389, tcp/5900]
    from: private
    holds: false
  - name: the-clock-keys-are-encrypted
    encrypted: tcp/4460
    from: private
  - name: the-clock-keys-hold-up
    audit: gw01.office.example.com:4460
    from: private
  - name: ssh-holds-up
    audit: ssh
    from: private
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

| Kind | Holds where |
| --- | --- |
| `port` | The port, `tcp/<number>` or `udp/<number>`, answers at the machine's address on `network` -- on `from` where `network` names none -- asked from `from` |
| `route` | A connection from a host on `from` reaches a host on the network `route` names, through the machine; with `port`, on that port |
| `ping` | An echo from a host on `from` is answered by a host on the network `ping` names, through the machine. A route that names no port carries an echo beside TCP and UDP, and one that names its ports carries none (Q-255) |
| `resolves` | The machine's resolver at its address on `network` -- on `from` where `network` names none -- answers the name with an address, asked from `from`; with `address`, that one among them; with `authenticated: true`, marked authenticated -- refused on a machine whose resolver checks no signature, `dns.dnssec: false`, where it could never hold. Turned round, it answers and gives no address, or not that one. `network`, where written, is `from` itself (below). Broken in the resolver's view of the network, which answers a client there first: told the name is nowhere -- turned round, that it is at `address`, or at one of TEST-NET-1's ([unbound](../modules/unbound.md#tests)); never on a network the machine serves no names on, where atomos's resolver is not what answers |
| `tls` | The name, on 443 or the port after a colon, asked from `from` at the machine's address on `network`, is served with a certificate for it that the instance's root trusts; with `valid_for`, a horizon of whole seconds (`30d`), one that is still valid that long from the moment it is asked -- its `notAfter` that far off at least. Turned round, it is served one the root does not trust; a port that serves none fails either way, and a horizon turned round is refused: it says nothing of a certificate no root trusts. Asked from a network, a horizon is broken first by asking it one second past the last instant the certificate lasts -- its `notAfter` less the horizon, and a second -- where the test daemon's judgment must fail, then as the name is, by the port closed; asked by a machine (`by:`), as the name is, by the name pointed elsewhere |
| `ntp` | The machine's clock, at its address on the network `ntp` names, answers a time request sent from `from`. Turned round, nothing answers |
| `dhcp` | A client on `from` is handed an address by the machine within what `dhcp` says: `any`, or a run of addresses `first-last`, as a network's `dhcp` is written. Turned round, it is handed none within it |
| `reachable` | Exactly these ports answer at the machine's address on `network`, asked from `from` -- of every TCP port, and of UDP the ones named and those a scanner can tell answering: a resolver, the clock and the like, never a WireGuard access, which answers nothing it is not asked in its own protocol; DHCP's `udp/67` asked as a client asks, where `from` is `network`; `[]` for none. Turned round, none of them answers. A scan takes up to a minute |
| `encrypted` | The TCP port at the machine's address on `network`, asked from `from`, speaks TLS, whatever its certificate (`tls` asks whom it is trusted by). Turned round, it answers in the clear; a port that does not answer, or closes or resets the connection before any handshake with no alert, fails either way: neither is evidence of what it speaks |
| `audit` | An auditor run from `from` against the machine's address on `network` finds nothing it counts weak: `ssh`, by the test daemon's own SSH auditor ([an SSH server, audited](../boot/testd.md#an-ssh-server-audited)), or a TLS server by its name and a port after a colon where it is not 443, as `tls` writes it, by the test daemon's own TLS checker (Q-249) trusting the instance's root: met as the machine's own server on that port is: a page on 443, its headers asked; the clock's key exchange on 4460, `ntske/1` offered by ALPN and held to being agreed (RFC 8915 section 4); and bare on any other -- its key held to the post-quantum hybrid X25519MLKEM768, on 4460 as everywhere ([decision 0066](../decisions/0066-post-quantum-key-exchange.md)). Turned round, it finds something; an auditor that could not audit -- a server no connection reaches among them -- fails either way |
| `latency` | A connection to the TCP port at the machine's address on `network`, made from `from`, is made `within` a time, `5ms`, under 2s: the middle of five (Q-256). Turned round, it takes longer; one that is not made at all is neither, so a `within` of 2s or more, past the prober's wait for a connection, is refused: it could never hold turned round, and as written it asks no more than `port`. Broken by the port dropped there. A port the firewall holds one client to a rate on -- SSH's, thirty connections a minute -- counts the five, and whatever else that client opened: time a service's port |
| `http` | The page, by its URL, asked from `from` with its host at the machine's address on `network`, is answered with `status` -- 200 unless written -- within `timeout` (ten seconds unless written, ten minutes at most), and, with `contains`, holds that text. Over TLS it is trusted by the instance's root. Turned round, it is answered otherwise; a page not answered at all fails either way, and what is not to be reached at all is asked with `port` |
| `http`, `method` and `body` | The page is asked with that method -- `GET` unless written, as curl asks; in capitals, RFC 9110's token: `PUT`, `POST`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS` or one registered beside them -- and with `body`, a file of the project, by its path from the file that names it, sent as the request's content, its media type by its ending (`.json` `application/json`, `.xml`, `.yaml`, `.html`, `.csv`, `.txt`, else `application/octet-stream`). `atomos test` reads the file when it tests the machine it builds, a mebibyte at most, and hands it to the prober alone: it never goes into the image, which carries its claims wherever it goes. An image tested on its own carries no such content, and its request is not asked -- said among what nobody asked. A body beside `GET`, `HEAD`, `DELETE`, `TRACE` or `CONNECT`, whose requests carry none, is refused, and so is `contains` or `json` beside `HEAD`, whose answer has no content. A request is sent more than once -- again after its break, and as the machine is disturbed -- so its `status` is the one it is answered with every time: a `PUT` that creates a resource is answered 201 the first time and 204 once it is there, and a test of it asks a resource the application makes anew |
| `http` and `json` | The answer is a JSON document in which the query, [RFC 9535](https://www.rfc-editor.org/rfc/rfc9535)'s JSONPath -- `$.state`, `$.sensors[?@.state == 'faulty']` -- selects a node; with `value`, one of them is that value: a string by its text, a number by its decimal form (`"1"` is `1` and `1.0`), `true`, `false` or `null` by that word. Turned round, the page is answered with its `status` and a JSON document in which the query selects no such node: an answer that is no JSON document, or of another status, fails either way. Beside `json`, `contains` is refused: a text in a node is the query's own `search()` or `match()`, which reads it with [RFC 9485](https://www.rfc-editor.org/rfc/rfc9485)'s regular expressions, I-Regexps, written in quotes: `$.sensors[?match(@.name, 'hall-[0-9]+')]`. A pattern no text matches -- one that is no I-Regexp, such as `'hall-['`, or no string, such as `1` -- is refused at its line: RFC 9535 makes its test false on every answer, so the test could answer only one way |

Each names networks a wire carries: a `WireGuard` network of its own is
asked as its devices are, not from it. A client on `from` reaches the
machine at its address on `from` alone: the firewall drops what arrives on
one network for the machine's address on another, whatever the routes. So
`network` -- and the network `ntp` names -- is `from` itself for a kind
that holds only on an answer: `resolves`, `http`, `tls`, `encrypted`,
`audit` and `latency` either way round, and `port`, `ntp` and `reachable`
with a port as written. Another network there is refused when the file is
read, as a test that could never hold, its remedy the machine's address on
`from`. Turned round, a port, the time and the ports that answer are met
with that silence, and are what the firewall is asked: `network` may name
another network for them, and for `reachable: []`. A port is given twenty
seconds, an echo three tries of two, a name two tries of two, a page its
`timeout`, a certificate thirty seconds, the time two, an address three
tries of two, a connection a `latency` times two. The world the test stands
the machine in has every name a test resolves -- at the address the test
names, or at one of its own -- so what the machine answers is its own
doing: a name the world gives a private network's address is one its
resolver refuses, as it refuses it from the internet, and so is one at an
address of the documentation's networks (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), which the resolver counts among them.

`holds: false` turns any kind round: the file not there, the unit not active, the
command failing -- but not running out of time, which is no answer. Each test
is a claim, `tests:<name>`, the image carries beside the ones its
configuration implies; it is asked **once** and never again until it holds,
where a claim of the configuration's own is asked again while the machine
settles: a test that holds only on its third try is one that failed twice. A
test from outside is asked once the machine's own daemon has answered, which
is when the machine has come up. What is measured, names and pages asked from
outside, and the data's kinds come next ([the plan](../planning/tests.md)).

`atomos test` breaks each test where that is safe and puts it back, unless
`--leave-out breaking` says not:
a file or a directory moved aside or its content replaced, a unit or a mount
stopped, a port, a route, a page, a certificate, the clock or DHCP closed,
a name the resolver is told otherwise, a port answered that is not to be or
in the clear, an audit given something weak to find, a negated one made true
for a moment -- but for a page, a certificate, a clock, an address or a port
that is to be answered otherwise or not at all, which nothing can make the
machine serve without serving it, and an audit of a TLS server this file does not
serve. A directory something is mounted on cannot be moved aside, and
its test then says it could not be broken: test it with `mount`.

### A test's files

A test often needs data in place before it is asked: a file a program
imports, a configuration a command reads. A test asked on the machine says
so with `files` ([roadmap M3.151](../planning/roadmap.md), decision 0277
§4): entries of the [`files`](#copied-files-are-the-narrow-escape-hatch) block's shape, of its four fields
`from`, `to`, `mode` and `owner` alone -- each the same value, read by the
same rules, as a copy's:

```yaml
# gw01.atomos.yaml
users:
  - name: readings
    service: true
tests:
  - name: readings-are-imported
    command: [/usr/bin/sha256sum, --check, /srv/import/readings.sha256]
    files:
      - from: readings.csv            # beside this file
        to: /srv/import/readings.csv
        mode: "0640"                  # Git's where none is written
        owner: readings               # root where none is written
      - from: readings.sha256
        to: /srv/import/readings.sha256
```

**Never in what ships.** The build never reads a test's file: the image
names which test places what, where, with which mode and for whom -- its
world's `fixture` line ([the test daemon](../boot/testd.md#a-tests-files)) --
and nothing of where the file comes from or what it holds (Q-146): where a
project lies on the build machine changes no byte of the image. `atomos test`
takes each source from the configuration it has just read, relative to the
file that names the test -- the machine's, or the project's for a test the
project file writes -- and lays it in the test's own layer, below the
daemon's directory ([the UKI](../output/uki.md#a-test-image-is-made-from-the-image-that-ships)).
An image tested without its project has none to lay: each such test fails,
saying its file was not handed.

**Placed just before the test is asked, and removed after it.** Not at
boot: a pool's dataset mounted at `/srv` after the root was laid would hide
a file put there before. The test daemon copies each file into place, with
its mode and owner and in root's group, the directories missing above it
made `0755`, asks the test, and takes everything away again -- whatever
the answer, a failure or a timed-out command alike -- and the directories
it made where they are empty again. Each time the test is asked: after
each disturbance, and each time the breaking run asks it -- broken, and
once mended -- so an ask that uses its file up leaves the next its own.

**A place that is taken fails the test.** Where something is at `to`
already -- a file, a directory, a link, which is never followed, there or on
the way to it -- the test fails, unasked, with "the fixture's place is
taken": nothing of the machine's is overwritten. Afterwards the daemon
removes the file it placed, by its device and inode, and nothing else: what
the test's command put at the place in its stead is the machine's, left as
it is, and the test fails saying so.

What `validate` refuses, each at its line:

| Refused | Why |
| --- | --- |
| `group`, `recursive`, `dot_files`, `replaces_atomos` in a test's file | A test places one file at a time, of its owner and root's group, and never one atomos writes |
| `files` beside a kind asked from outside (`port`, `http`, ...) or by another machine (`by`) | The machine's daemon places a file just before it asks the test, and the prober or the other machine asks at a moment it does not know. A test's steps order the two: a `command` that puts the file where the page is to find it, then the check |
| `to` inside the system the image verifies -- `/usr`, the links into it, `/boot`, `/efi` | It is the image's own, verified block by block and written by its build alone: a file placed there is a machine that does not exist. Place it below `/srv`, `/var/lib` or `/etc` |
| `to` the root itself, or in the kernel's file systems -- `/proc`, `/sys`, `/dev` | The root is no file; those hold what the kernel shows of itself and of the devices, never a file a program keeps |
| A source that is no regular file -- a directory, a link, a pipe | A test places one file at a time, as it is |
| One test placing a path twice or one below another, two tests doing so | Each test starts from the machine as it settled, and what one places no other sees; a file below another could never be placed |
| `to` a file atomos writes: one it generates (`/etc/hostname`), one a block's claim describes, one `files` copies in or below a tree it copies | Every file has one writer; say what is wanted there with the block that writes it |
| `to` where the hardening lives, or a file of SSH keys in a home | As for a copy |
| A `file`, `directory` or `link` test of the path it places, or of a directory above it | The placing alone would make it hold: a file a test placed is never what proves it holds. Ask what the machine makes of it -- a `command` that reads it, a `file` the machine writes from it |
| An owner the image does not have | The daemon would find nobody to give the file to |

The test's breaker stays its kind's, and what proves it holds is its kind
too, never the file it placed.

On storage, the assertions people reach for are usually thresholds and
outcomes rather than configuration: that a pool has at least so much free
space, that a scrub completes without correcting anything, that a particular
directory has the ownership an application expects. Those are yours to write;
the fields above are ours to check.

**How much of your own surface your tests reach** is what [`atomos coverage
show`](../../manual/src/guides/testing/write-tests-of-your-own.md#see-what-your-tests-reach) says (decision 0277 §9): each service's
ports by every network `reachable_from` names, its unit, the paths it `reads`
and the datasets that hold them, each beside the claims atomos derives for it
and the tests of yours that ask it -- by what each asks: a port from its
network, a page by its URL's port, a name by a resolver's `udp/53`, a unit's
or a path's name -- and, with a run's record, the tests in whose time a port
took a connection. For each part no test of yours reaches it proposes one to
copy, every field atomos knows filled and the one only you know left open, a
word in angle brackets -- `<page>` in `http`, `<name>` in `resolves`, `<file>`
in `file`. `validate` refuses a test with such a part still in it, naming it:
written out, it is a test like any other. A test that asks exactly what a
derived claim asks -- the same check, asked the same way -- is said as
information, [`test-repeats-a-claim`](../warnings/test-repeats-a-claim.md),
and counts for nothing: each property is tested once (Q-566), and the claim
already asks it.

**How much of your own code your tests run** is what a coverage run says,
`atomos test --coverage` ([a coverage run](../../manual/src/concepts/how-a-machine-is-tested.md#a-coverage-run),
decision 0277 §9): on request, and in the run before a publication, gating
nothing. It measures each `services` entry as your tests ask it -- of your
project's own files, those `files:` copies from the project -- and says for
each how much ran, or why no coverage was recorded, never 0 %. A Node.js
service is measured where it exits on `SIGTERM`; Python and Java services
are not measured yet. What cannot be measured is said so, and no field of
the configuration changes that: compiled software atomos does not build --
a Debian or a vendor's package -- which carries no counters; a binary
without its source, or a foreign image, whose code is addresses, never
lines; a browser's code without a bundle built to be measured; and a
workload in k3s, which the coverage run does not reach (roadmap M5.87).

## The project's administrators

The project's file lists its administrators (decision 0057), and nothing
else says who is one: Identity never does. Each is a person with a key of
their own, which `atomos admin init` makes under a passphrase and which
OpenSSH signs with too, with their mail address and the rights
they hold, of atomos's fixed catalogue ([decision
0096](../decisions/0096-the-administrators-rights.md)). The project's vault is
encrypted to every administrator who holds `full` ([the project's
vault](../planning/administrators.md#the-projects-vault)).

```
administrators:
  - name: ada
    mail: ada@example.org
    key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
    created: 2026-12-12
    expires: 2027-12-12
    rights:
      - right: full
    admitted:
      by: ada
      signature: |
        -----BEGIN SSH SIGNATURE-----
        U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgPoNg9260UXPJM3sN3bU0i2Ze6y
        ...
        -----END SSH SIGNATURE-----
  - name: dora
    mail: dora@example.org
    key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAztJ6O6xFro/TsreuKwj1mtJp7joW3FZm6fcX7DCnqO
    created: 2026-12-14
    expires: 2027-12-14
    external: true
    rights:
      - right: diagnostics
      - right: lock
        sites: [berlin]
    admitted:
      by: ada
      signature: |
        ...
  - name: bert
    mail: bert@example.org
    key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFTitnLveJ/fG2MDu/u1p2Kku7hOELB6oRIPr5z4eHM/
    created: 2026-12-14
    expires: 2027-12-14
```

| Field | What it says |
| --- | --- |
| `name` | The administrator's name in the project: a name by the rules, each once |
| `mail` | Their mail address, each once: a dot-atom local part, `@`, and a domain of two labels or more in lower-case letters, digits and hyphens (RFC 5322's plain form), 254 characters at most -- whom to ask, which the list names beside the key |
| `external` | `true` for a person of another organisation, which raises [`external-administrator`](../warnings/external-administrator.md), a build error until the project acknowledges it; absent for the organisation's own staff |
| `rights` | What they hold, each a `right` of the catalogue -- `full`, `rollout`, `enrol`, `diagnostics`, `lock` -- once, and where: every machine of the project, or `machines` or `sites` and the names, each a machine or site of the project, once; `full` alone and never narrowed, as it holds every other. `diagnostics` is to admit them to a machine's attested report read from afar (roadmap M17.17, not built yet), and never gives a login at the machine. An administrator holds one or more; one who asked holds none yet. Signed by the admission with the mail and `external`: changed only by `atomos admin set`, which signs it anew |
| `key` | Their public key as OpenSSH writes it, `ssh-ed25519 <base64>`: an Ed25519 key, each once -- a key is one person's |
| `created` | The day the key was made, `YYYY-MM-DD`: today or a day before, as `validate`, `build` and `test` judge it |
| `expires` | The day it stops signing: it signs from `created` to the day before. A year after `created` at most (Q-389). Every command that builds or validates says, at this field, a key that expires within thirty days, and refuses one past the thirty days after it, in which it renews itself still |
| `admitted` | Who admitted them: `by`, an administrator of the list who holds `full`, and `signature`, their key's signature over the entry -- its name, key and days, or, where the key was renewed since, those of the first of `renewed` -- and then its `mail`, `external` and `rights`, as `ssh-keygen -Y sign -n atomos-administrator` writes it. The project's first administrator admits themselves, holding `full`; every other admission leads back to them |
| `renewed` | The keys the administrator held before this one, oldest first, as `atomos key rotate administrator` writes them ([renewing a key](../planning/administrators.md#renewing-a-key)): each its `key`, `created` and `expires`, and `signature`, that key's over the entry of the next -- the next of the list, or the entry itself -- as `ssh-keygen -Y sign -n atomos-administrator-renewal` writes it, made on a day it renewed on: no earlier than its own `created`, and before its `expires` or within thirty days after. Each key, here or as an entry's `key`, is in the list once: a key renews to one successor |

A renewed entry names the new key, and keeps the old one under `renewed`:

```
  - name: ada
    key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMUmQE1aNBnzcsTH8PnA+eB4j+3xIkbHumULQiIQjjvM
    created: 2027-12-01
    expires: 2028-12-01
    admitted:
      by: ada
      signature: |
        -----BEGIN SSH SIGNATURE-----
        ...
        -----END SSH SIGNATURE-----
    renewed:
      - key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
        created: 2026-12-12
        expires: 2027-12-12
        signature: |
          -----BEGIN SSH SIGNATURE-----
          ...
          -----END SSH SIGNATURE-----
```

An entry without `admitted`, as `bert`'s above, is a person who asked with
`atomos admin init` and is not an administrator yet: their key signs nothing
and it holds no right until an administrator who holds `full` runs `atomos
admin add bert --right ...`, which writes and signs them -- the vault
encrypted to the key only where one of them is `full`. Each of these is
refused at its field: a mail address written twice or not of the plain form,
a right the catalogue lacks, written twice, beside `full` or `full`
narrowed, a scope naming nothing or a machine or site the project lacks,
rights for a person not admitted, an admission by an administrator who does
not hold `full`, a key written twice, a key
that is not an Ed25519 key, a day the calendar does not have, an `expires`
not after `created`, an admission whose signature is not the admitter's over
this entry, a second administrator who admits themselves, a key good for longer than a
year, a key made on a day to come, a key held before held again -- named
with the place it was first -- a renewal of an entry nobody admitted, and a renewal whose
signature is not the key before's over the next entry, made while it
renewed.

An entry may be admitted `by: recovery`: the project's recovery key admitted
it (below), and the signature is that key's. `recovery` is therefore no name
an administrator may have.

### The project's recovery key

`recovery` is the project's one recovery key (Q-384): its public half, which
`atomos init` makes, showing the private half's words once to be written on
paper and typed back from it before anything is made
([the recovery key](../planning/administrators.md#the-recovery-key)). The
vault is encrypted to it beside the administrators, so that it opens with
every administrator gone, and it admits an administrator with `atomos admin
add --recovery`. Every use is recorded here, signed by the key. Every image of
the project carries its public half, `/etc/atomos/recovery`, whoever
administers the project: atomos Setup escrows the unlock key of each machine
whose TPM opens its vault to it, and a project without one is held at each
such machine until it acknowledges that the TPM alone holds the key
([`unlock-key-without-escrow`](../warnings/unlock-key-without-escrow.md),
[decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-24).

```
recovery:
  key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB5osusUa99xJpyzfoU/O5Y1zWZ7EjVCZ6nLyjRUbW2h
  created: 2026-12-12
  scope: office
  made:
    by: ada
    signature: |
      -----BEGIN SSH SIGNATURE-----
      ...
      -----END SSH SIGNATURE-----
  used:
    - on: 2027-03-01
      admitted: bert
      fingerprint: SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw
      admission: SHA256:nHG2sZscuzaBmOSetbvL+cogHHv8dZ/kz9eCkh4ZJbU
      signature: |
        -----BEGIN SSH SIGNATURE-----
        ...
        -----END SSH SIGNATURE-----
      confirmed:
        by: carl
        because: 'ada left the company with her laptop wiped, and nobody else administered it'
        signature: |
          -----BEGIN SSH SIGNATURE-----
          ...
          -----END SSH SIGNATURE-----
  rotated:
    - key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
      created: 2026-06-01
      scope: office
      replaced: 2026-12-12
      uses: 0
      by: ada
      signature: |
        -----BEGIN SSH SIGNATURE-----
        ...
        -----END SSH SIGNATURE-----
  printed:
    - on: 2026-12-12
      by: ada
      key: SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw
      name: office
      domain: office.example
      root: 3F:A0:...:9C
      signature: |
        -----BEGIN SSH SIGNATURE-----
        ...
        -----END SSH SIGNATURE-----
```

| Field | What it says |
| --- | --- |
| `key` | The recovery key's public half, `ssh-ed25519 <base64>`: an Ed25519 key that is no administrator's, held now or before, and not one of `rotated` |
| `created` | The day it was made: today or a day before. It never expires: a key kept in a safe is not one a person renews |
| `scope` | What the key is derived for: the project's `name` the day it was made, on one line. A rename of the project leaves it, so that the paper written then still opens the vault and admits |
| `made` | The administrator who vouched for it, `by`, an administrator the list admits, and `signature`, their key's over the recovery key, its day and its scope, as `ssh-keygen -Y sign -n atomos-recovery-key` writes it. Where that administrator renews their key, the new key vouches for it again; they are removed only with the key replaced (`atomos admin remove --rotate-recovery`) |
| `used` | Every use, oldest first, as `atomos admin add --recovery` writes it: `on`, the day; `admitted`, the administrator it admitted, whose entry says `by: recovery`; `fingerprint`, their key's; `admission`, the digest of the admission's signature; and `signature`, the recovery key's over the five, as `ssh-keygen -Y sign -n atomos-recovery-use` writes it -- by the current key, or by one of `rotated` whose replacement covers the use |
| `used.confirmed` | Another administrator's word that the use is known, as `atomos admin confirm` writes it: `by`, their name -- an administrator the list admits independently of the use: not the one it admitted, nor one whose admission leads back through them or through another use nobody independent confirmed; `because`, why it was right, on one line; and `signature`, theirs over the use and the reason (`atomos-recovery-confirmation`). Until it is written, `validate`, `build` and `test` say the use ([`recovery-key-used`](../warnings/recovery-key-used.md)) |
| `rotated` | The keys it replaced, oldest first, as `atomos key rotate recovery` writes them: each its `key`, `created`, `scope`, `replaced` -- the day the next was made -- `uses`, how many uses stood then, `by`, the administrator who replaced it, and `signature`, theirs over the key and its scope, the next and the digest of those uses (`atomos-recovery-rotation`). What a key replaced signs is taken only where its replacement covers it |
| `printed` | Every print of the key's emergency sheet, oldest first, as `--blank-sheet-output <file>` of the commands that make the key writes it (roadmap M18.28): `on`, the day; `by`, the administrator who printed it, one who holds `full`; `key`, the fingerprint of the recovery key it is the paper of; `name`, `domain` and `root`, the project's name, its domain where it names one and its root's fingerprint where it was made, as the sheet says them; and `signature`, theirs over the print (`atomos-recovery-sheet`). Never refused: the last print of the current key that is not their signature, or says another name, domain or root than the project, is said as [`emergency-sheet-outdated`](../warnings/emergency-sheet-outdated.md) |

Each is refused at its field: a key that is no Ed25519 key, or is an
administrator's or in the block twice; a day the calendar does not have, or
one to come; a `made`, a replacement or a confirmation by nobody the
list admits, or not their signature over what it says; a replacement whose
day is other than the next key's, or that covers fewer uses than the one
before, or more than there are; a use not signed by a recovery key of the
block, over another record, dated before the key was made, or signed by a
key replaced past what its replacement covers; a `fingerprint` or an
`admission` that is no digest; a confirmation without a reason, or by
an administrator not independent of the use. An entry `admitted` `by: recovery` is
refused where the project has no recovery key, where no use names it, its
key and its admission's digest on a day its key was made by, and where the
signature is not the key's that recorded the use, or is one a key replaced
signs past what its replacement covers.

## A file atomos changes keeps what a person wrote

Where atomos changes a configuration file -- `atomos admin` its list of
administrators and its recovery key, the assistant's commands their
blocks -- it changes only the lines the change is about
([decision 0101](../decisions/0101-the-configuration-editor.md)). The file
is read by the same parser `validate` reads it with, the change made as
one replacement of a range of its text in the file's own indentation and
list style, and the result read again -- by the editor and by `validate`'s
own reader: what it says has to be what it said with the change, and every
comment not the change's own has to stand where it stood, or nothing is
written. A comment beside a value stays beside it, and one above an entry
at its column stays above it; an entry removed takes the comments directly
above it at its column, the one beside it, and the comment lines after it
indented deeper than it -- so a comment about a whole list, written under
its last item and indented as deep as the items, goes with that item. The
comments that begin the file are its header, never its first entry's.
Blank lines, the order of keys and lists written `[a, b]` stay too. Text
that the reader could take for another type -- `no`, `nULL`, `2026-12-12`
-- is written quoted, and a `${` in text written as `$${`, so that it
reads back as the text written rather than as a variable. A file whose
text is no YAML is not changed, and the refusal names the line.

A file of the project that is no configuration keeps what a person wrote
too: `atomos init` adds its line to a `.gitignore` and its part to an
`AGENTS.md` that are there already, after what they say and only where
they do not say it yet; an `AGENTS.md` that is a symbolic link, no file or
no text it leaves as it is, and says so.

## Every field is a claim

A declaration is not only an instruction to the builder. It is a claim about the
finished system, and the builder derives checks from it automatically —
including the negative ones. `reachable_from: [private]` produces an expectation
that the service answers from `private`, and one for every other declared
network that it does **not** answer there.

A field that produces no such check is either an oversight or genuinely
unobservable, and the second case has to be argued in
[`docs/unassertable-schema-fields.md`](../unassertable-schema-fields.md). CI
fails on anything in neither place. See section 23 of
[the master prompt](../planning/master-prompt.md).

## Errors

Every error names the file, the line and the column, and says what was expected
against what was found. That provenance is carried from the parser through
validation and planning to the module that consumes the value; a layer that
drops it is a defect (§6).
