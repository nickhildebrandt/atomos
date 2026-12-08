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

Everything below follows from it, and each rule exists because its absence
makes a file harder to read rather than because it is tidier.

| Rule | Why |
| --- | --- |
| **Flat where possible** | Nesting only where it reflects a real belonging. A pool owns its subvolumes; a hostname belongs to nobody |
| **One spelling per thing** | No convenience variants. A field that accepts both a string and a list is two syntaxes to learn and two code paths to test |
| **Sensible defaults** | What is almost always the same does not appear in the file. A short file is a readable file |
| **`snake_case` everywhere** | Keys, file names, and any enum value that is an English word (`consumer`, `installation`). One convention, no thinking required |
| **Names keep their own spelling** | An enum value that is a proper noun is written the way its owner writes it: `sveltekit`, not `svelte_kit`; `nextjs`, not `next_js`. Deriving the spelling from an internal identifier produces words nobody types — [measurement 0002](../measurements/0002-serde-saphyr-acceptance.md) caught exactly that |
| **No free-form blobs** | No `extra_config`, no raw config-file passthrough. Anything expressible must have a field, or it is a gap to be closed rather than papered over |
| **Declarative, not procedural** | The file says what the system *is*. There is no step list and no ordering for the user to get wrong |

## Reachability has exactly one expression

This is the most important single rule in the schema, so it is stated on its
own:

```yaml
reachable_from: [private]
```

A service is reachable from the networks it names, through the reverse proxy,
and **from nowhere else**. Omit the field and it is reachable from nothing.
There is no port field, no "expose" flag, and no shorthand for "everywhere".

Opening something therefore always names a network, and the default is closed.
Because there is only one way to say it, there is no second way to say it by
accident — which is how ports get left open.

## Blocks

| Block | Shape | What it says |
| --- | --- | --- |
| `name` | string | **The project's**: the machine's entry in `atomos.project.yaml`, never its file. Identifies the build and is its host name, and is written into the image's identity — so renaming re-runs that step and every one after it |
| `description` | string | For a human reader |
| `variables` | map | Values looked up once, before anything is built: `value`, `file` or `command`, each usable anywhere in the file as `{{ name }}` |
| `system` | map | `keyboard`, `locale` and `sleep` (`allowed`, the default, or `never`: the lid, the keys and idling ignored, [sleep](../modules/sleep.md)). The host name is the machine's entry's, and `timezone` and — rarely — `country` its site's, in the project |
| `packages` | list of strings | Debian packages to install. Recommends are never pulled in |
| `files` | list | `from`, `to`, `mode` (octal or absolute symbolic; absent keeps the source's), `owner`, `group` (both default `root`), `recursive`, `dot_files`, and — to replace a file atomos writes, said in so many words — `replaces_atomos` |
| `users` | list | `name`, `groups`, `shell` (default `/bin/bash`), `service` |
| `storage` | map | `pools`, each with `disks`, `enforce_integrity` (default **true**), `encrypted`, `subvolumes` — each a `name` and a `mount`, or a `name` alone for a subvolume a service keeps its state on, which is then mounted where that state is |
| `mounts` | list | `path`, and the filesystem by `uuid` or by `label`; `subvolume` for a subvolume of a btrfs one. A filesystem that exists already, mounted at every boot — on every target |
| `journal` | map | `keep`, days an entry is kept (default `90d`), and `size`, how much of the pool it may take — only where there is a pool. Where the journal is kept is not a field: on the first pool, or in memory at most 64 MiB ([the journal](#everything-logs-to-the-journal)) |
| `time` | map | `servers`: the time servers every machine keeps time from **in place of** PTB's and Netnod's, names or IPv4 addresses, each asked over NTS -- never over plain NTP, which has no field (Q-243) ([the time module](../modules/time.md)) |
| `domain` | string | **The project's**: the one name this instance answers to, inside and out |
| `networks` | list | The project's networks this machine is on: `name`, `role` (`consumer` or `provider`), `address`, `pppoe`, `gateway`, `way_out`; and `port` with `tagged`, where every machine has the same socket ([naming the socket](#naming-the-socket-when-every-machine-has-the-same-one)). What is the network's own — `range`, `vlan`, `public`, `subdomain`, `dhcp`, `clients`, `wlan` — the project says once ([networks](../modules/networks.md#parameters)) |
| `bonds` | list | Sockets bundled into one port a network's `port` names: `name`, `mode` (`lacp`, the default, `active-backup`, `balance-rr`, `balance-xor`, `balance-tlb`, `balance-alb`), `ports` |
| `drivers` | list | Coarse hardware categories: `amd_graphics`, `intel_graphics`, `nvidia_graphics`, `audio`, `wifi`. Everything here adds; nothing is on by default |
| `dns` | map | `upstream`: where this machine asks about names it does not serve, each one it reaches. Needed once it serves a network and has a way out; with none, it answers its own names and refuses the rest at once (Q-268). Every answer is checked against the root's keys before it is passed on; `dnssec: false` passes them on unchecked, which warns at every build ([dnsmasq](../modules/dnsmasq.md)) |
| `firewall` | map | `groups` naming clients, and `routes` saying what is permitted |
| `web_apps` | list | **Planned, refused today.** `name`, `framework`, `source`, `domain`, `reachable_from` |
| `apps` | list | `name`, `description`, `command`, `isolated`, `state`, `user`, `runtime` for a program that compiles while it runs, `databases` it uses of the machine's PostgreSQL, and — when something reaches it — `port` and `reachable_from`, and `proxied: false` for one that does not speak HTTP: every other port is a site, `<name>.<domain>` on 443 through Caddy (Q-161), with a certificate of the internal CA or, by `certificate: public`, of Let's Encrypt's, and by `clients: <app>` asking its clients for a certificate that app issues (Q-180) |
| `containers` | list | Images from a registry the machine runs, baked in by the build: `name`, `image` (a tag, asked at every build, or a digest), and `network` -- a network of containers the file declares -- or `pod`; `address`, derived from the name where left out; and, as an app's, `port`, `certificate`, `clients` and `reachable_from` for a site through Caddy -- or `proxied: false`, its port forwarded to it from the networks it is reached from -- and `databases` it uses of the machine's PostgreSQL; its root read-only unless it says `writable: true`, acknowledged ([containers](#containers-run-from-images-the-build-baked)) |
| `pods` | list | Containers run as one: `name`, `network`, `address`, and a site's `port`, `certificate`, `clients` and `reachable_from` |
| `acme` | map | `email`: the address Let's Encrypt and ZeroSSL are told for the account a machine asks them with (Q-247). Needed where a site's certificate is `public`, refused where none is ([caddy](../modules/caddy.md)) |
| `exposure` | map | `apps`, `containers` and `pods`: what the internet reaches besides WireGuard, each by name in the list of its kind -- a site on 443 and 80, an app's port opened as it is on that port. Each warns. Absent means nothing ([what the internet reaches](#what-the-internet-reaches)) |
| `ssh` | map | `reachable_from`, and `users` with a declared key source. Absent means SSH is off |
| `wireguard` | map | **The project's**, on the network it joins: `port` (default 51820), and `peers` — `name`, `address`, `key` (the device's public key, or `generate`), `tunnel` (`split` by default, or `full`, which needs a way out). Its end is the network's provider ([WireGuard](#wireguard-joins-a-network-it-never-makes-one)) |
| `backup` | map | Where the machine's pools are backed up (V6, [the backup](../planning/backup.md)): `to`, a target the project's `backups` names -- or, in a machine's file without a project, an SFTP address `sftp://user@host/path` with `host_key` beside it -- `key` and `repository` as `vault:` references, and `every` (`daily`, the default, or `weekly`). Only on a machine with a pool; run where the vault opens at boot, said not built where a TPM opens it (`unbuilt-backup`) ([`backup`](../modules/backup.md)) |
| `dyndns` | map | The instance's `domain` kept pointing at the public address: `protocol` (`dyndns2` or `rfc2136`), `server`, `username` and `password` for dyndns2 or `key_name` and `key` for rfc2136 — the secrets as `vault:` references — and, behind somebody else's NAT, `address_from` and `every` ([DynDNS](#dyndns-keeps-the-domain-pointing-at-the-machine)) |
| `vault` | map | `unlock`: how the vault opens at boot — `passphrase`, `tpm` (an installation's) or `hypervisor` (a virtual machine's). Required once any field references a secret, or the machine has SSH and a pool, whose host key the vault keeps; refused without either ([how the vault opens](#how-the-vault-opens)) |
| `postgres` | map | The machine's PostgreSQL: `databases`, each a `name`, owned by a role of its own that logs in as nobody, reached through the server's socket -- and by `clients` over a network, each a `name`, `reachable_from` and `databases`, by a certificate alone ([PostgreSQL](#postgresql-keeps-the-databases)) |
| `kiosk` | map | What it shows — `url`, a page, with `allow` and `deny` for where it may and may not go besides its own origin, or `command`, any application — on which `display` (`weston`, the default, or `console`), as whom — `user`, a service account `users` declares, never root — and the `app` that serves it. Absent means the machine shows nothing of its own accord ([a kiosk](#a-kiosk-shows-one-thing)) |
| `tests` | list | The operator's own tests (Q-186): each a `name` and one kind -- `command`, `file` (with `contains`), `directory`, `mount`, `unit`, `process`, `sysctl` (with `value`), `kernel`, `user`, `group`, `package` (with `version`), `link` (with `target`), `listening`, `memory`, `disk` (with `free`), and from outside, from the network `from` names, `port` (with `network`), `route` (with `port`), `ping`, `resolves` (with `network`, `address`, `dnssec`), `http` (with `network`, `status`, `contains`, `timeout`), `tls` (with `network`), `ntp`, `dhcp`, `exposed`, `encrypted`, `audit`, `latency` (with `within`) (each with `network`), and of the machine's PostgreSQL `postgres` (with `database`, `contains`, `timeout`) -- turned round by `not`, a command or a page limited by `timeout` ([your own tests](#where-your-own-assertions-fit)) |
| `target` | `installation` \| `network_boot` \| `vm` | How the image reaches its machine. Defaults to `installation`; whether first-boot work is remembered follows from the pools ([pools decide](#pools-decide-what-the-first-boot-remembers)) |
| `vm` | map | `pools`: each pool's partition on a virtual machine's disk, a `pool` by its name and its `size`. Only with `target: vm` |
| `acknowledge` | list | Warnings the configuration knows it raises: each a `warning`, the identifier it is said with, and `because`, the reason the configuration is right anyway — required, a sentence. Only a warning about what the configuration decides may be acknowledged ([the warnings](../warnings/README.md#acknowledging-a-warning)) |
| `outputs` | list | What is written, as many at once as listed, from one build: `uki`; `raw`, the disk byte for byte — for a machine that is not virtual only its ESP, a boot stick, which the build says loudly; `live_installer` (not built yet); and a virtual machine's disks, `qcow2`, `vmdk` and `vhd`, for `vm` and nothing else — which needs one of them or `raw`. Defaults from the target: `uki`, or `qcow2` for `vm`. Last in the file ([the formats](../output/disks.md)) |

Every block of a machine's file is optional. An empty one builds a minimal,
hardened Debian system that boots to a console.

## Which Debian, and how much of it

**One Debian, trixie, and nothing else** — there is no field for it. Every
build starts from `debian:trixie-slim`, and an image that says it is another is
refused (round 15's 3.5, [decision 0044](../decisions/0044-one-debian-trixie.md)):
the next Debian is a port, made on a branch with the whole suite green on it,
and a new atomos -- the break is accepted rather than softened with a
compatibility layer for the release before (§12c). A build says so from half a
year before Debian's security team hands trixie over to LTS, on 2028-08-09, and
before LTS ends, on 2030-06-30 ([`debian-support-ending`](../warnings/debian-support-ending.md)). A configuration that still
says `release:` is refused, because a field that is read and ignored is a
configuration whose author believes something false.

Which codename `stable` meant for one build is read back out of the image —
`VERSION_CODENAME` in `/usr/lib/os-release` — and the package sources are written
for that codename, so they can never name a suite the image is not.

All four components are active on every target:

```
Components: main contrib non-free non-free-firmware
```

Not a field, and not a decision per configuration. Firmware a machine needs to
have working hardware lives in `non-free-firmware`, and a driver category that
cannot install what it needs is a category that does not work.

Everything central comes from the official Debian archive and from nowhere else
— no third-party repository, no `.deb` fetched from a web page, no upstream
installer script (§12c). Proprietary is fine where Debian ships it.

## One thing a configuration may look up

Everything else in the file is written down. A variable is the exception, and it
exists because some values are facts about the machine the build runs on rather
than about the machine being built: the revision a source tree is at, the name of
a branch, a version number that is kept in one file.

```yaml
variables:
  release:
    value: 2.4.1
  revision:
    command: [/usr/bin/git, rev-parse, --short, HEAD]
    working_directory: ../source
  licence:
    file: LICENCE.txt

description: "gateway {{ release }} ({{ revision }})"
```

One name, one source, three kinds of source, and the name may then be used
**anywhere in the file** — in any value, in a list, in a key — as `{{ name }}`.

| Key | Where the value comes from |
| --- | --- |
| `value` | The file itself — any value YAML can hold: text, a number, `true`, a list, a table, tables inside a list. Not a null, which would print as nothing where a value was meant, and not a number past 9223372036854775807 either way, which would be rounded and print as another number: in quotes, either is text |
| `file` | A file on the build machine, relative to the configuration: a regular file — a device or a named pipe gives for as long as it likes, and is refused — of at most 16 MiB |
| `command` | A program and its arguments, run on the build machine — with no environment it did not set, nothing on its standard input, and a minute to finish, output included, before it is stopped and named. Whatever it started in the background is stopped with it. At most 16 MiB on either of its outputs: past that it is stopped too, because a value is a version, a list or a table and not whatever a program prints |
| `working_directory` | Where that program runs. The configuration's own directory unless this says otherwise, and it may point outside it |
| `timeout` | How long that program has, beside `command` only, a duration: `60s` when it is not written, and no limit at all with `unlimited` — the one way to ask for that, written where everybody sees it, so that leaving the field out never means waiting for ever (Q-086). The commands run one after another, because one may read what another wrote |
| `parse` | `yaml`, beside `command` or `file`: the output is read as YAML — JSON included — and the value is a table or a list, held to the same rule as a `value`. Output that does not parse is an error at the variable, naming the command |

### What resolution is, and when it happens

**Once, at the very start** (§14b): before the file is parsed, before anything is
checked, and long before anything is built. What the rest of the tool sees is the
*rendered* configuration — the text with the values in it — so nothing behind this
point has anything left to look up.

That is what makes the cache correct without any special handling: a changed
variable changes the rendered text, which changes the inputs of every step derived
from it, which changes their keys. A variable that feeds four files invalidates
four files.

### The whole template language

The file is rendered with Jinja's full expressiveness (Q-069): loops over
lists, conditions, nested tables, arithmetic, and the filters that take a
command's output apart — `split`, `lines`, `trim`, `int`, `replace` and the rest
of the engine's built-ins, which are all of Jinja2's but four: `random` and
`lipsum`, which answer by chance, and `pprint` and `urlize`, which are for web
pages (Q-127). The engine is atomos's own and answers as Jinja2 does; where it
does not, the difference has a name
([decision 0030](../decisions/0030-the-template-engine-is-ours.md)).

```yaml
variables:
  admins:
    value:
      - { name: ada, shell: /bin/bash }
      - { name: grace, shell: /bin/zsh }
  kernel:
    command: [/usr/bin/uname, -r]
  cores:
    command: [/usr/bin/nproc]

description: "on {{ (kernel | split('-'))[0] }}, {{ cores * 2 }} workers"
users:
{%- for admin in admins %}
  - name: {{ admin.name }}
    shell: {{ admin.shell }}
{%- endfor %}
```

None of it costs determinism: all of it happens once, in the resolution phase,
before anything is built, and what the rest of the tool sees is the text it
produced. `atomos render <config>` prints that text. An error about a value
names the line of the file it is printed on, even when a loop wrote the line
many times over.

What a file renders to is at most 16 MiB, and so are the values it prints,
added up; and it prints at most 100,000 values, an item of a list one and the
list another (Q-129, [decision 0021](../decisions/0021-a-value-is-one-value.md)).
Past either the build stops, saying which — far past any configuration, and
what keeps the worst one from taking a build machine's memory.

**A command's output and a file's contents are text, unless they are a number.**
Text written the way a number prints — `16`, `-3`, `1.5` — becomes one, so
arithmetic works on it; anything else stays text, and arithmetic on text is a
build that stops, naming the line, rather than a string concatenated by accident.
The rule is "the way a number prints" so that a value never renders differently
from what the command said: `0123` and `2.4.1` stay text, because as numbers
they would print as `123` and not at all.

### A value is one value

What a file holds or a command prints is **text, never structure**, wherever it
is printed (Q-101, [decision 0021](../decisions/0021-a-value-is-one-value.md)). A
file holding `2.4.1` and then a line `ssh:` printed into `description:` is a
description with a line break in it — not an `ssh` block — and
`nginx, openssh-server` printed into `packages: [{{ name }}]` is one package
with a comma in its name, which validation then refuses.

| Where it is printed | What it becomes |
| --- | --- |
| Where a value goes — after `key: `, after `- `, as a key, in `[…]` or `{…}` | One whole value: text in double quotes, escaped; a number or `true`/`false` as it is; `null` for none; a list or a table as `[…]` or `{…}` of those |
| Inside `"…"` or `'…'` | Part of the text there, escaped for the quotes. Single quotes cannot hold a line break, and refuse one |
| In a block scalar, `\|` or `>` | The text, its further lines at the indentation of the line it starts on, so it cannot end the block |
| In a comment | The text, on the comment's one line |
| Against unquoted text — `name: gw-{{ site }}` | Refused, at the line and column of the value: the text goes in quotes, the value inside them — `name: "gw-{{ site }}"` |

There is no way to print text as YAML: structure comes in as a list or a table,
or as a command's YAML read with `parse: yaml`. Inside a `{% set %}` or a
`{% filter %}` block a value is printed as Jinja prints it — a list as
`['a', 1]`, as Python writes it — because what such a block makes is text the
file goes on to use, and that text is one value where it is printed.

### What a variable may not do

| | Why |
| --- | --- |
| Refer to another variable | Everything is resolved in one pass: the `variables:` block holds values, and the language that uses them is the rest of the file |
| Be looked up on `PATH` | A command is named by its absolute path — `/usr/bin/git`, not `git` — so which program ran does not depend on the environment the build happened to have (§15.7) |
| Reach a shell | A program and an explicit argument list, however long. No `sh -c`, no string that gets split |
| Run on the target | Nothing is resolved at boot. A machine whose configuration depended on what the network was doing that morning is a machine nobody can reason about |

### Where the values are recorded

In the build log, by name, value and source — `atomos validate` and
`atomos build` both print them. A command's output is an **input**, recorded like
a package version, and not a third exception to byte identity (§13).

## Hardware, in five words

```yaml
drivers: [amd_graphics, audio]
```

Coarse on purpose. Whoever writes the file does not have the machine in front of
them, so a chipset is not something they can name — and the build cannot look,
because there is nothing to look at. A category says *there is an AMD card in
this machine*, and what that means in packages is the
[drivers module](../modules/README.md)'s to know.

| Category | What it means |
| --- | --- |
| `amd_graphics` | An AMD or ATI card: `amdgpu`, its firmware, the Mesa stack |
| `intel_graphics` | Intel integrated graphics: `i915` or `xe`, its firmware, the Mesa stack |
| `nvidia_graphics` | An NVIDIA card through **nouveau** — the only NVIDIA driver this project installs ([Q-072](../QUESTIONS.md)) |
| `audio` | A sound card: the server, the ALSA configuration, the DSP firmware |
| `wifi` | A wireless card: the firmware, what the backend authenticates with, and the country it may transmit in |

**Nothing is on by default**, which is the whole of §12c: a server image names no
category and carries no graphics stack. And nothing a category does is a removal
— the Debian kernel keeps every module it shipped either way.

Three graphics categories rather than one because that is how the free drivers are
organised: three kernel drivers and three firmware packages, with one Mesa stack
above all of them. A graphics category is **the video path and no display
server** — OpenGL, Vulkan, both video acceleration interfaces, the firmware —
because which display server a machine runs, X or Wayland, is not this block's
decision (§12c). Nothing it installs pulls in the X server, and an oracle checks
that against Debian's own dependency graph
([decision 0015](../decisions/0015-coarse-driver-categories.md)).

## Which country the radio is in

A wireless card may only use the channels and power levels that are legal where
it is, and the kernel has to be told the country. That is **derived** from what
the files already say, not a field anybody has to fill in (Q-067):

1. the site's `country`, when it is written;
2. the site's **timezone**, through tzdata's own table of which country each
   zone is in — `Europe/Vienna` is Austria;
3. the machine's **locale's territory** when the timezone names no single
   country — `de_CH.UTF-8` at a site on `UTC` is Switzerland;
4. `00`, the **world domain**, when neither says anything: the most restrictive
   one there is, and legal everywhere.

The timezone comes before the locale because radio law is about where the machine
is, and a clock is set for a place while a language is a preference: `en_US` on a
machine in Berlin says nothing about Berlin.

```yaml
sites:
  - name: vaduz
    timezone: Europe/Zurich
    country: LI        # the clock is Swiss; the machine is in Liechtenstein
```

A site's `country` exists for the case the derivation cannot settle — a zone that
spans a border, a machine whose clock is kept for somewhere else — and is an ISO
code in capitals: `de` is refused, because it is also a language, and a field that
read a language as a country would be the ambiguity it exists to remove. Whatever
the answer, it is printed when the machine is built, with what it was derived
from, and the running machine is asked which country its regulatory core is
actually using.

## A virtual machine is built as its disk

```yaml
target: vm
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: work
          mount: /srv/work
vm:
  pools:
    - pool: data
      size: 8GiB
```

`target: vm` builds one `qcow2` file: a partition table, an EFI System Partition
with the UKI on it, and **one partition per pool**, in the order `storage`
declares them, **each made a btrfs filesystem by the build** — the pool's name
as its label, its subvolumes in it — so that the machine finds and mounts it at
its first boot as an installed machine finds its pools (Q-114,
[the pool's filesystem](../output/btrfs.md)). The ESP is at least 5 GiB — room
for the largest UKI FAT32 can hold and a gibibyte — and three times half again
the UKI where that is more (Q-138); the disk is the sum.

What the build cannot make is refused: a VM's pool is not `encrypted` — a key
the build encrypted it with would be a key the build keeps, and the hypervisor
encrypts the disk instead — and it has at most sixteen subvolumes, which is what
the filesystem the build writes holds in one block per tree: fifteen of its own
on the first pool where the machine keeps the vault's runtime half there
([decision 0033](../decisions/0033-the-runtime-vault.md)).

The sizes are under `vm`, **at the level of the image and not on the pool**
(Q-070): a real machine's pools are sized by disks the build never sees, so
`storage` says how many disks a pool needs and nothing more; a virtual machine's
disk is made by the build, and how large each partition is belongs to that one
image. A size is a whole number and a binary unit — `512MiB`, `8GiB` — and at
least 128 MiB, because btrfs makes no filesystem much smaller; all the pools
together are a pebibyte at most, because the disk is a qcow2 file and QEMU opens
none past two. `8G` and `8GB` are refused: one of them means a power of ten and
the other might.

A VM with no pools is a disk with only the ESP — stateless, for a pipeline runner
that is thrown away — and **repeats its first-boot work every time**; with a pool
it has somewhere to remember it (Q-071). Both are printed when the
machine is built. Its console is the serial line, where a pipeline reads it, and
it carries no firmware blobs, because virtual hardware needs none.

## A warning is acknowledged with a reason, or not at all

Every warning atomos raises has an identifier, and a page under
[`docs/warnings/`](../warnings/README.md) that says why it warns and what to do.
A configuration that knows what it is warned of, and is right anyway, says so
by the identifier — and says why, which is required:

```yaml
# gw01.atomos.yaml
networks:
  - name: visitors
    role: provider
  - name: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
acknowledge:
  - warning: clients-isolated-on-a-wire
    because: the switch keeps every port of the visitors' VLAN apart
vault:
  unlock: passphrase
```

The warning is then said as acknowledged, with the reason, and the build's
record keeps both. What is about one build rather than the configuration —
the archive's answer, the cache — cannot be acknowledged, and an
acknowledgement nothing answers is a warning of its own (Q-225).

## Why the output block sits last

It is the last thing you want to know when reading a file: first what the system
*is*, then what artefact to produce from it. Putting it first would mean
scrolling past packaging detail to reach the substance.

## A whole configuration

A router with two networks, a printer group, a web application and a database.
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
description: Gateway and app host for the Berlin office


system:
  keyboard: de
  locale: de_DE.UTF-8

packages:
  - vim
  - tcpdump

files:
  - from: ./motd
    to: /etc/motd

users:
  - name: nick
    groups: [sudo]

storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: postgres
          mount: /var/lib/postgresql
        - name: srv
          mount: /srv

networks:
  - name: private
    role: provider

  - name: external
    role: consumer
    address: pppoe
    pppoe:
      username: ISP-user
      password: vault:pppoe-isp

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  groups:
    - name: printers
      network: private
      rate: 1000/min
      clients:
        - address: 192.168.10.50
          mac: "aa:bb:cc:dd:ee:ff"
          rate: 100/min

  routes:
    - from: private
      to: external
      ports: [tcp/80, tcp/443]
    - from: private
      to: external
      only: [printers]
      ports: [tcp/631]

ssh:
  reachable_from: [private]
  users:
    - name: nick
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample nick@workstation

vault:
  unlock: tpm

target: installation

outputs:
  - uki
```

### Still to come

These blocks are specified and not yet implemented, so they are described
rather than shown: `web_apps`. It arrives with its phase, and its examples
arrive with it — held to the same rule, that an example which does not
validate fails the build.

The **WireGuard** block is built
([below](#wireguard-joins-a-network-it-never-makes-one)). What it is, is
settled — WireGuard joins a network and never creates one
(Q-017) — and so is how it is written
([Q-132](../planning/decided.md#q-132--how-wireguard-and-the-exposure-block-are-written)).

### What the internet reaches

One block for the whole machine names it, while every service's
`reachable_from` names internal networks alone (Q-018, Q-132):

```yaml
exposure:
  apps: [shop]
```

A site named here is served on 443 to the public network too, 80 redirecting;
a service whose port is opened as it is, on that port. WireGuard's port needs
no line: reaching it from outside is what an access is for. Without the block,
nothing else is reached from outside, and every build says so among its
decisions. A name that is no service, a service with no port, and a machine
with no `public: true` network are refused; each service named warns
([`public-site`](../warnings/public-site.md),
[`service-on-the-internet`](../warnings/service-on-the-internet.md)). A site the
block does not name, on a machine where it names another, lets in its own
networks' clients by their ranges and nobody else -- so its networks' addresses
have to be the machine's own ([`caddy`](../modules/caddy.md)).

`domains`, plural, is gone rather than pending: there is **one** domain for the
whole instance, inside and out, and networks take subdomains below it.

Three example projects hold the part of this that is implemented today, and a
test asserts each of their machines validates. They grow as the schema does, so the examples and the
code cannot drift.

| | |
| --- | --- |
| [`office/`](../../examples/office/atomos.project.yaml), [`gateway.atomos.yaml`](../../examples/office/gateway.atomos.yaml) | A router and application host: two networks, a firewall matrix, storage pools, SSH -- and [`files.atomos.yaml`](../../examples/office/files.atomos.yaml), a file server with a wiki on the network it runs, whose names it answers |
| [`lobby/`](../../examples/lobby/atomos.project.yaml), [`kiosk.atomos.yaml`](../../examples/lobby/kiosk.atomos.yaml) | The other end of the range: booted over the network, no disks, no SSH, one network it does not run, and one page on its screen |
| [`ci/`](../../examples/ci/atomos.project.yaml), [`runner.atomos.yaml`](../../examples/ci/runner.atomos.yaml) | A pipeline runner: a virtual machine, built as one `qcow2` disk with a partition per pool |

Several rather than one because the interesting rules are the ones that apply to
only some machines. A network-booted system has nowhere to record that
first-boot work already happened, so it cannot declare storage pools and cannot
ship a live installer — and those refusals are only exercised by a
configuration that would want to.

## Apps say what they are, not how they are hardened

```yaml
apps:
  - name: metrics
    description: Node exporter for the office dashboard
    command: [/usr/bin/node_exporter, --web.listen-address=:9100]
    isolated: false
    port: 9100
    reachable_from: [private]
    subvolume: metrics
```

Thirteen fields and no more — the six above; `state`, or `subvolume` to keep
it between boots; the `user` it runs as; the `runtime` it is, for a program
that compiles while it runs; `proxied: false` for one that does not speak
HTTP; `certificate` for a site, whose certificate is the internal CA's unless
it says `public`; and `clients` for a site whose clients are to show a
certificate, naming the app under `apps` that issues them (Q-180, Q-181) —
its own name, or another's.

A service on a port is a **site** unless it says that (Q-161): Caddy serves it
as `metrics.<domain>` on 443 to the networks it names, 80 redirecting, with a
certificate of the internal CA, and proxies to the port on the loopback, which
no network reaches itself ([`caddy`](../modules/caddy.md)). So a site needs the
instance's `domain`, and a `vault` for the CA's root. A site with `clients`
refuses a client that shows no certificate the issuing app's client
intermediate signed, and hands the app what a client showed, verified, as
`X-Client-Subject` and `X-Client-Fingerprint`; the app is given that
intermediate's key by the keyring, the same at every boot (Q-279), to issue
them with.
There is no field for a hardening directive, for a
capability or for a resource limit, because the answer is the same for every
service ([§12](../../CONTRIBUTING.md)).

### An app atomos builds

```yaml
apps:
  - name: shop
    description: The shop
    source: { path: shop }
    preset: web
    runtime: bun
    build: bun build index.ts --outdir dist --target bun
    artifact: dist
    start: index.js
    isolated: false
    port: 3000
    reachable_from: [private]
```

An app with a `preset` is built by atomos (Q-253) and needs no `command`:
`preset: web` is a web app, built on its runtime and run by it, always a site
behind Caddy. Its `source` is a folder beside the configuration -- `.` for the
configuration's own, where it sits in the app's project -- read as its working
folder is (Q-211), but for its dot files, `.git` and `.env` among them, and the
project's vault, keys and lock file. `build` is what a shell runs in a copy of
the source, in an environment of the build's base image with the runtime in
it, in the sandbox (Q-252) -- with no network yet, which Q-280 asks how it
reaches. `artifact` is the file or folder the build leaves that the image takes,
under `/usr/lib/atomos/apps/<name>/`, root's; `start` the file under it the
runtime starts. `test`, where written, is the app's own test, run there after
the build where the build is tested -- `build --test`, `atomos test` -- and
never otherwise. `runtime: bun` is Bun and `runtime: node` Node, which atomos
fetches from its project, checks against its project's keys and pins in the
project's lock file, `atomos.project.lock`
([decision 0043](../decisions/0043-runtime-signing-keys.md)), and places
under `/usr/lib/atomos/runtimes/<runtime>/`, its program in `bin/`; Node
with the one package of Debian's its program needs, `libatomic1`, and a
warning where its `build` runs no pnpm
([`node-without-pnpm`](../warnings/node-without-pnpm.md)). `preset: rust` is
an app cargo builds on the Rust project's toolchain, which atomos fetches and
pins the same way (Q-212), with Debian's `build-essential` and `pkg-config`
beside it in the environment alone -- the newest stable release, or the one
its source's `rust-toolchain.toml` names; it names no `runtime`, and runs as
the program its build leaves -- `artifact: target/release/<name>`, or `start`
under a folder. A `command` written beside a preset wins.

### The one thing that can be chosen about the user

A service runs as a user of its own either way. What `user` decides is whether
that user has a **name**:

```yaml
users:
  - name: backups
    service: true          # a system account for a unit, not for a person

apps:
  - name: nightly
    description: Copies what matters somewhere else
    command: [/usr/local/bin/backup, --once]
    isolated: false
    subvolume: nightly     # its state, kept between boots
    user: backups          # a reference, never a declaration
```

Without it, systemd invents a user for the life of the service and takes it away
again — nothing in `/etc/passwd`, nothing to clean up, nothing for a later
service to inherit — which is the right answer for anything that computes and
exits. With it, the service runs as the **service user** declared under `users`,
which is what something needs when a file it writes has to be recognisable to
anybody else afterwards.

`service: true` is one line and six decisions
([§12b](../../CONTRIBUTING.md)): a system id, a group of its own containing only
it, no password, no login shell, no home directory, and nothing anywhere that
would let anybody log in. The point of the marker is that nobody assembles those
by hand — and the check step refuses the fields that would contradict it (a
shell, a key, being granted SSH access) rather than ignoring them.

The account is declared where accounts are declared and the service names it,
which is [§11c](../../CONTRIBUTING.md) in both directions: a thing comes into
being in one block, and any block may refer to it. A service naming an account
that does not exist, or one that belongs to a person, is refused — the second
because an account that is both is an account whose files somebody can read by
logging in.

The module underneath can express everything the unit format can
([§5b](../../CONTRIBUTING.md)). This block exposes the coarse decisions,
because somebody reading the file should be able to see what the machine will
do without knowing what `ProtectKernelTunables` is.

### `isolated` is one switch over several things

It does **not** mean "less hardened" — nothing here does, and nothing here
could. It says what the service needs:

| | `isolated: true` | `isolated: false` |
| --- | --- | --- |
| The network | A namespace of its own with nothing in it | It may reach the network |
| Somewhere to write | Nothing that survives a boot | `subvolume: <name>` keeps `/var/lib/<name>` on a subvolume; `state: true` alone is refused, because on the writable layer it would not outlive a boot |
| Being reached | Nothing reaches it | `port` and `reachable_from` |

So it has **no default**. A service that reaches the network because nobody
said otherwise is a service nobody decided about, and asking for both — an
isolated service with a port, or with state — is refused rather than resolved
by picking one.

### The command is run, not interpreted

A list: the program by its absolute path, then each argument, as every program
to run is written ([the rules](rules.md#values)). There is no shell: systemd
hands the program the words as they are, so a `|`, a `>` or a `&&` is an
argument like any other and nothing a shell would have made of it happens. A
command that needs a shell wants a small script in the image, and that script
is visible where the command is not.

### Reachability

`reachable_from` names **internal** networks only, and a service that may be
reached has to say on which `port` — the firewall opens a port, not a service.
Naming the network marked `public: true` is a contradiction for the same reason
it is for SSH: whether anything outside reaches this machine is one decision
for the whole machine.

What that derives is a claim per network in **both** directions: reachable from
the ones named, and closed from every other. The second half is where most of
the claims come from, and it is the half that catches an opening nobody asked
for.

## A kiosk shows one thing

```yaml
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

**What it shows.** A web page, `url` — on the network, or served on the machine
itself by an app the kiosk then waits for, `app: <name>` — shown by
Chromium in kiosk mode. The page goes nowhere but **its own origin and what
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

**On what.** `display: weston`, the default: Weston's kiosk shell on Wayland — a
graphical application there speaks Wayland, because nothing atomos ships brings
an X server. Or `display: console`: no display server at all, the command alone
on the first console, drawing in text. A page needs a browser, and a browser
Weston: `url` with `display: console` is refused.

**As whom.** `user`, a reference and never a declaration: the account is
declared under `users`, as a service's is — `service: true`, because the kiosk
is shown to whoever walks past and the account it runs as has no way in. A name
`users` does not declare, or a person's account, is refused at `kiosk.user`, and
so is a kiosk that names none. **A kiosk never runs as root** (Q-226): what it
shows, and whoever gets at it through the screen, would have the whole machine;
the devices it needs are given to its account by name.

**An address is written as an address**: absolute, `http` or `https`, with a
host, a port — if one is written — from 1 to 65535, and a space or a character
beyond ASCII percent-encoded — not left for a browser to guess at.

**The language and the keyboard are not fields.** They are the machine's,
`system.locale` and `system.keyboard`, read from there; a kiosk in another
language than its machine would be two places saying one thing. Which graphics
stack draws it is `drivers`'.

## SSH, because it is the case everything else follows

SSH is off unless an `ssh:` block exists, and the block carries no hardening
settings — keys only, root by key alone and only where it is named, no legacy
ciphers — because none of that is optional.

Two rules in it are worth stating on their own:

**Access is never inferred from keys.** A user is allowed in because `ssh.users`
names them, and the keys they log in with are written there and nowhere else:
no key sits on an account the block does not name.

**The keys are written, never guessed.** `keys:` lists the public keys the
account logs in with, each as its `.pub` file holds it, and `generate` among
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
- **SFTP is on, and there is no field for it.** It could only have been turned
  off by deleting the program behind it — a second `Subsystem` line makes `sshd`
  refuse to start — and nothing a package ships is deleted (§12a, Q-057). A file
  transfer over a connection already authenticated by key, on a machine whose
  port the firewall decides, is not a gap worth breaking that rule for.
- **The host keys made while building do not ship.** They were generated
  inside the build sandbox, so every machine built from one configuration
  would have the same ones; they are removed, and this machine makes its own —
  one, Ed25519 — on its first boot. A machine with a pool keeps it in the
  vault's runtime half, and so **says how its vault opens**: SSH and a pool
  without a `vault:` block are refused. A machine with no pool makes a new key
  at every boot and says so ([the first boot](../planning/the-first-boot.md)).

## WireGuard joins a network, it never makes one

An access is a network's, in the project file, and its peers become that
network's clients: its routes are theirs, and its limits (Q-017). Its end is
the machine that provides the network — with a wire, whose other clients a
peer then sits beside, or **of the VPN's own**: a network with no `vlan`, no
`dhcp` and no socket, which its access makes a tunnel.

```yaml
networks:
  - name: vpn
    range: 10.99.0.0/24            # no vlan: a tunnel, because it has an access
    wireguard:
      port: 51821                  # 51820 unless written
      peers:
        - name: sensor-hall        # a device or a site, never a person: a-z, 0-9 and -,
                                   # it names the files the build writes
          address: 10.99.0.2       # its address on the network, which its rules know it by
          key: generate            # or the device's public key, as `wg pubkey` prints it
```

What the check holds an access to: a network a machine of the project runs; for a tunnel, no pool and no socket; peers — devices and sites,
never a person (Q-183) — each at an address of its own on the network — not this
machine's, not the network's or its broadcast address, outside the pool; a
public network to be reached over, where its port is opened; and a port of its
own for each access a machine is the end of. One access per network.

**The keys are stated by whose they are** (master prompt §26): the server's is
the vault's, made once by `atomos vault wireguard`; a peer's is the device's —
its public half written here, or `generate`, for a pair the build makes once and
hands over beside the other keys it generates, never into the image, with the
file the device joins with: where it reaches the machine -- the `domain`, else
the public network's fixed address, else refused -- and the network alone
through the tunnel (Q-158, [`wireguard`](../modules/wireguard.md#a-device-whose-key-is-generate)).

**Built:** both kinds of access, their peers' keys written
([`wireguard`](../modules/wireguard.md)) — beside a wire, the peers' interface
is the network's name and `-wg`, so the first twelve characters of two joined
networks' names differ; and a device whose key the build makes, handed its
file.

## PostgreSQL keeps the databases

The `postgres` block declares the machine's databases (Q-141, Q-257):

```yaml
# notes.atomos.yaml
target: vm
postgres:
  databases:
    - name: notes
    - name: archive
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: srv
          mount: /srv
vm:
  pools:
    - pool: data
      size: 4GiB
acknowledge:
  - warning: pool-without-integrity
    because: the hypervisor keeps the virtual disk on redundant storage
```

Debian's server serves them through its socket, `/run/postgresql`, and no
port; whoever connects is the role of the account it runs as (`peer`). Each
database is owned by `<name>_owner`, a role that logs in as nobody, and open
to no other role; it is made at the first boot that lacks it, and never
dropped. The data is kept on the first pool; a machine with none keeps it in
memory, and the build warns (`databases-in-memory`).

Four of its settings may be given, as they differ between machines (Q-258):
`memory`, its share of the machine's -- a size, `512MiB`, or a share,
`25%`, 12% where nothing says, worked out at every start on the machine it
runs on; `connections`, 100 where nothing says; `timeout`, how long a
statement may run, and `slow`, how long before one is logged with its text
-- each a duration, or `unlimited`, which both are where nothing says. Its
JIT is off, always, and no field: it would need memory written and then
run.

An app names the databases it uses, and reaches them as the account it runs
as -- one of its own, which the server's `peer` check names:

```yaml
# notes.atomos.yaml
target: vm
users:
  - name: keeper
    service: true
postgres:
  databases:
    - name: notes
apps:
  - name: notekeeper
    description: Keeps the notes
    command: [/usr/bin/sleep, infinity]
    isolated: true
    user: keeper
    databases:
      - name: notes          # access: write, the default
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: srv
          mount: /srv
vm:
  pools:
    - pool: data
      size: 4GiB
acknowledge:
  - warning: pool-without-integrity
    because: the hypervisor keeps the virtual disk on redundant storage
```

A writer works as the database's owner; one that says `access: read` reads
what is there and what is made there after. Each is told where in its
environment: `DATABASE_URL`, over the socket, and libpq's `PGHOST`, `PGUSER`
and `PGDATABASE` ([the module](../modules/postgres.md)).

Over a network, only a client the block names connects (Q-264), and only
with a certificate: `clients`, each a `name` -- the role it connects as,
which no account of the machine's may be called -- the networks it connects
from, `reachable_from`, and the `databases` it uses, as an app's. The server
then listens on 5432 over TLS 1.3 alone, opened on those networks alone,
with a certificate the internal CA issues at every start; `atomos vault
postgres <client>` issues the client its own ([the
module](../modules/postgres.md#a-client-over-a-network)). It needs the
machine's domain and a vault it opens at boot, and a network with a range
the image says: never the public one.

## Containers run from images the build baked

A container is an image from a registry the machine runs (Q-142): fetched
while the machine is built and baked into it -- nothing is fetched at boot --
run by root's Podman from the units its generator makes of the files the
build writes, each container in a user namespace of its own (Q-259). It joins
a network of containers, declared as every network is, at an address derived
from its name or written; several share one in a pod.

```yaml
# boxes.atomos.yaml
vault:
  unlock: passphrase
dns:
  upstream: [9.9.9.9, 149.112.112.112]
networks:
  - name: private
    role: provider
  - name: pods
    role: provider
  - name: external
    role: consumer
    address: dhcp
containers:
  - name: whoami
    image: docker.io/traefik/whoami:v1.10
    network: pods
    port: 80
    reachable_from: [private]
```

On a port, it is a site as an app is: `whoami.office.example.com`, through
Caddy, which reaches it at its address on `pods`. A network of containers is
a range in the project and nothing else, which the machine provides -- no
wire carries it, and Podman makes its bridge ([the module](../modules/containers.md)).

A container names the databases it uses as an app does, and reaches them as
the role of its name (Q-262): the machine is given an account of that name
for the id the container runs as -- the first of its range, and the one its
image says it runs as, its `User`, within it -- which the server's `peer`
check names. The server's socket is mounted into it, read-only, and it is told
where its databases are as an app is:

```yaml
# jotting.atomos.yaml
target: vm
networks:
  - name: pods
    role: provider
postgres:
  databases:
    - name: notes
containers:
  - name: jotter
    image: docker.io/library/redis:7
    network: pods
    databases:
      - name: notes          # access: write, the default
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: srv
          mount: /srv
vm:
  pools:
    - pool: data
      size: 4GiB
acknowledge:
  - warning: pool-without-integrity
    because: the hypervisor keeps the virtual disk on redundant storage
```

Its name is then no account the machine has already, and not `postgres`; two
containers of one pod that run as one id would be one role, and the build
refuses them.

## DynDNS keeps the domain pointing at the machine

The instance has one `domain`, inside and out; where its public address is
handed to it — DHCP, PPPoE — `dyndns` keeps the provider's record of that name
at whatever the address is now (Q-135). Two protocols: `dyndns2`, the
`nic/update` request over HTTPS that DynDNS and the providers that took it up
answer, and `rfc2136`, a DNS UPDATE to the zone's primary server signed with a
shared key (TSIG).

```yaml
dyndns:
  protocol: dyndns2            # or rfc2136
  server: https://dyndns.example.net/nic/update
  username: office
  password: vault:dyndns       # rfc2136: key_name, key: vault:...
  address_from: https://checkip.example.net   # only behind NAT
  every: 5min                  # only behind NAT; default 5min
```

The address is the public network's own, noticed the moment it changes;
behind somebody else's NAT, where that is a private one, `address_from` is an
HTTPS URL that answers with the address alone, asked `every` so often — a
minute to a day. What the check holds the block to: each protocol's own
credentials and not the other's, the secrets as vault references; an update
URL over HTTPS with no user, password or query in it — the service writes
those itself — or, for `rfc2136`, a server by name or address and a port where
it is not 53; `every` only with `address_from`; the instance's `domain`, which
is the name kept; a public network, or `address_from`; and a vault that opens
at boot, whose keyring gives the service its secret. The service is
`atomos-dyndns`, a program of atomos's own on the machine
([the module](../modules/dyndns.md), [decision 0038](../decisions/0038-the-dyndns-program.md)).

## Storage says how many disks, never which

A pool declares what it needs. Which disks those are is decided by the
installer against the machine in front of it and recorded in the settings file
on disk, so the same configuration describes a fleet rather than one box.

`enforce_integrity` **defaults to true**, and that is a §12 decision rather than
a convenience. btrfs can detect a checksum error on a single disk and cannot
repair it — repair needs a second good copy. So a single-disk pool has to turn
integrity off *by name*, which puts the trade-off in the file where a reader
will see it:

```
error: gw.yaml:6:14: pool "data" must repair checksum errors and has one disk to do it from
  line 6: storage.pools.disks: one disk: an error can be detected and not repaired
  integrity enforcement is on by default, because detection without repair is not
  integrity. Give the pool two disks, or set enforce_integrity: false to say in the
  file that errors will be found and not fixed
```

### A filesystem that exists already is mounted by what it is

A pool is made by the installer. A filesystem that is **there already** — a
disk a hypervisor attaches to a runner, a volume a cloud hands it, a stick — is
mounted by its **UUID** or its **label**, and for btrfs a **subvolume** of it:

```yaml
mounts:
  - path: /srv/cache
    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
  - path: /var/lib/builds
    label: scratch
    subvolume: data/builds
```

It is the one storage a machine without pools has, and it is there on every
target: a virtual machine and a network-booted machine are stateless, and their
disks, if they have any, are somebody else's to make. Never a device path —
`/dev/sdb1` is where the kernel found a disk this boot — and nothing here ever
makes a filesystem: a machine does not decide that a disk looks empty and
format it (Q-114). A mount is `nodev` and `nosuid` like every mount of
atomos's, waits ten seconds for its filesystem and then fails loudly (Q-061).

Refused: both `uuid` and `label`, or neither; a UUID that is not hex and
hyphens as `blkid` writes it — a long one in lower case, as udev links it; a
label or a subvolume udev would link with escapes, and `.` or `..` as either; a
path with a control character, a `%`, a space at either end or a backslash at
the end, which a mount unit cannot say; a path the image owns (`/usr`, `/etc`,
dpkg's `/var/lib/dpkg`, …) or a directory holding its files beside room for data
— `/`, `/var`, `/var/lib` themselves, while a directory below them is a place
for a mount; a path that is already a mount's or a pool's subvolume's; and a
file copied where a mount would cover it. A pool's subvolume is held to the
same paths.

## Two levels of checking, both before anything is built

**Level one** is syntax: the file parses, fields exist, types match, unknown
fields are rejected.

A list that names one thing twice — a package, a group, a key, a network
something is reachable from — is refused at the second. The repeat adds
nothing on its own; what it usually shows is two lists merged by hand, where
the other one said something else as well, and that is worth a second look
before anything is built.

**Level two** is coherence: does the file make sense as a whole? These are the
errors that do not announce themselves, because both halves are individually
valid:

```
error: gw.yaml:4:14: "backups" is a service user and is granted SSH access
  line 4: users.service: a service user has no shell and no keys
  line 12: ssh.users.name: and this lets it in
  grant the person who administers the service, not the account the service runs as
```

A contradiction names **every** line it involves. Pointing at one of them and
calling it the error sends the reader to a line that is very likely correct.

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
| A file under a path a subvolume mounts | The copy succeeds and the mount covers it |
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

The input check walks the tree it is about to copy and applies the same
privilege rule as for a single file: an inherited setuid or setgid bit is
refused. Buried in a tree it is worse than on its own, because nobody reading
the configuration can see how many files the copy covers. The dot-file answer
decides what the walk looks at, so a tree is never refused for a file that was
never going to be copied.

What it claims afterwards is two things — the destination is a directory, and
its contents match the source tree with that answer — rather than one claim per
file. Deriving a claim per file would mean reading the tree while deriving, and
the expectation set would then depend on the machine that derived it (§13).

### The mode, and the one thing that is refused

Write it octally (`"0644"`) or in the absolute symbolic form `ls` prints
(`"rw-r--r--"`, `"rwsr-xr-x"`). Relative forms like `u+x` are an error: they
need a starting value, and here that would be whatever the source file happens
to have — a mode that means something different depending on a file nobody
looked at.

**There is no default mode.** A copy without one keeps what its source had,
which is what a filesystem does anyway. The claim derived from it changes
shape accordingly: with a mode, that the file has those bits; without one, that
nothing altered the source's.

The exception is the one that matters. A setuid or setgid bit is **never
inherited silently**: copying a source that carries one without writing a mode
is an error. An explicit `"rwsr-xr-x"` is permitted — it is visible in the file
and reviewable. An inherited one reaches the image without appearing anywhere
in the configuration, and that is the dangerous case, not the loud one.

An owner or group **name** is checked against the accounts this image creates.
A **numeric id** is passed through, because there is nothing in the
configuration to check it against and inventing a check would mean inventing an
answer.

## Networks say what this machine is, not which socket

A network has one **role**, and the role decides everything else.

| Role | Means | Then it may have |
| --- | --- | --- |
| `consumer` | somebody else runs this network and we are on it | `wlan` to join it, `public` if our address comes from here, `vlan` if the provider asks for one |
| `provider` | we run it: we address it, serve DHCP, answer DNS | `subdomain`, `dhcp`, and a `vlan` it must have |

**A network this machine runs says which VLAN it is.** Not optionally: the
check step refuses a `provider` network without a `vlan`. The id belongs to the
*network* rather than to this machine's wiring — two machines on it have to
agree about the number, because that is what the switch between them is
configured with, and this file is where they agree.

Whether this machine's port carries it tagged or untagged is a different
question and a hardware one, recorded by the installer against the machine in
front of it — or here, beside the port, when every machine has the same one
(below). "Untagged here" is not the absence of an id.

A network this machine only **joins** may leave it out, and often should: that
id is somebody else's to decide. It may also set one — with PPPoE a provider
frequently insists on a particular id, which is VLAN 7 at most German ones.

**Whether a network's clients reach each other is the network's** (Q-199):
`clients: together`, the default, or `isolated`, on a network this machine
runs. It holds for whatever joins the network — a host on its wire, a
WireGuard peer — because there is no such thing as a VPN network with rules of
its own, only networks the peers join. This machine keeps apart only what
passes through it: two hosts on one wire reach each other through the switch,
so on a wire isolation is the switch's job too, and the build says so at every
build.

```yaml
networks:
  - name: guests
    role: provider
    vlan: 40
    address: 192.168.40.1/24
    clients: isolated          # nothing passes this machine from one guest to another
```

Two networks on one VLAN id are refused: one id is one broadcast domain, and
two names for it would mean a firewall between them that does not exist.

**A fixed address is one a host can hold**, whatever the role: not the
network's own address or its broadcast address, not a loopback, multicast or
reserved one, and not a `/0`. A `/31` is the exception RFC 3021 makes — two
addresses, the two ends of one link, and no broadcast — and a `/32` the one
address alone; both are for networks this machine joins, since one it runs
needs room for somebody to hand an address to. The other end of a `/31` may be
an upstream resolver; this machine's own address may not. A fixed address on
the public network names the provider's router beside it, `gateway`, which
nothing else can say ([Q-275](../QUESTIONS.md)); no other network has one.

There is **one domain** for the whole instance, the same inside and out.
Networks take subdomains below it, written out rather than derived from the
network name.

### Naming the socket, when every machine has the same one

Which socket a network is on is a machine's, and usually the installer's to
record. When every machine the file builds has the same sockets — identical
machines, a network-booted fleet, a virtual machine's cards — the file may say
it itself (Q-119): `port:` on the network, and `tagged:` beside it.

```yaml
networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
    port: trunk
    tagged: false
  - name: guests
    role: provider
    vlan: 20
    address: 192.168.20.1/24
    port: trunk
    tagged: true
  - name: uplink
    role: consumer
    address: dhcp
    public: true
    port: pci-0000:01:00.0
    tagged: false

bonds:
  - name: trunk
    mode: lacp
    ports: [pci-0000:03:00.0, pci-0000:03:00.1]
```

A port is named by what does not change with the order the kernel found it in:
the **PCI slot**, as udev writes the device's `ID_PATH` (`pci-0000:03:00.0`) —
the same slot on every machine of one build — or a **hardware address**, which
is one card's and so one machine's; or a **bond** under `bonds`, as the settings
file declares one. `tagged` comes with every `port` and never without one:
exactly one network arrives untagged on a port, and which one is written rather
than guessed. A WLAN's port is its radio, which joins one network and carries
no tag, so a WLAN leaves `tagged` out.

These bindings are the settings file's kind of thing, and held to the same
rules — the port rule, a socket in one bond, no bond nothing uses — by the same
check, before anything is built. **A network is bound in one place**: one with
a `port:` here, bound again in the settings, is refused, as is a bond declared
in both. What the file leaves unbound is the installer's; on a **stateless**
image nothing installs it, so the build refuses one it leaves unbound unless
`--settings` binds it, and names every network that is.

### Dialling a PPPoE connection

`address: pppoe` is a session that logs in, so it comes with the two things a
login needs — and one of them is a secret, which means a `vault:` reference and
never a literal:

```yaml
networks:
  - name: external
    role: consumer
    address: pppoe
    vlan: 7
    public: true
    pppoe:
      username: ISP-user-12345
      password: vault:pppoe-isp
```

The check step refuses `address: pppoe` without the block and the block without
`address: pppoe`: one without the other is half a thought, and both halves fail
late — a session that cannot log in, or two fields nothing will ever read.

`vlan: 7` is there because German providers ask for it. The id is optional on a
network this machine only joins, and this is the case where it usually is not.

**How the password is proved** is negotiated unless a provider insists
otherwise. `authentication: ms_chap_v2` — or `chap`, or `pap` — writes one
method down and refuses the others, and writing one down is therefore a
statement that somebody found out rather than a default nobody chose.

### How the vault opens

A `vault:` reference is a secret in the vault, and a vault nobody says how to
open is one the machine cannot open. So a configuration that references one
says how, and there is no default — which way is a decision about who can open
this machine's secrets (Q-014, Q-123):

```yaml
vault:
  unlock: tpm
```

| `unlock` | Who opens it | Where |
| --- | --- | --- |
| `passphrase` | Somebody typing it at the console, at every boot | Any target |
| `tpm` | The TPM, which the installer sealed the key to — bound to the boot's measurements, so a changed boot does not open it | `target: installation` alone: nothing seals one for a machine no installer prepares |
| `hypervisor` | The hypervisor, which hands the virtual machine its passphrase as the credential `atomos.vault` — QEMU's `-smbios type=11,value=io.systemd.credential:atomos.vault=…`, libvirt's and Proxmox's SMBIOS settings | `target: vm` alone, and never a fallback after another way failed (Q-120) |

The credential holds the **passphrase**, never the master key: a second secret
that opened the vault for good, and a command to print it, would be two more
things to keep. The price is the key derivation at every boot — 128 MiB of
memory for about a fifth of a second (decision 0001, Q-245), memory-hard on
purpose against trying passphrases, and free again at once. The summary says
which way, and for `hypervisor` says so by name with that memory.

A `vault` block with nothing to open it for is refused like any field that does
nothing: a secret referenced, or a host key to keep — SSH on a machine with a
pool, whose key the vault keeps on the first pool, in a runtime half of its own
([decision 0033](../decisions/0033-the-runtime-vault.md)). The machine's
settings file no longer says how the vault opens: the image does, and two
places would be two answers.

**What the machine does with it.** The image carries the vault file beside the
configuration as it is — every entry sealed, only the names in the clear — and
the build refuses to go on without one. At boot, before NetworkManager, the
keyring `atomos-keyring` opens it the one way the configuration says and holds it
open: with `passphrase` it asks through systemd's password agents, on the
console and on the serial line; with `hypervisor` it reads the credential. A
wrong passphrase is asked again; a credential that does not open the vault, or
a vault that is not one, **halts the machine** with the reason on its console —
there is no other way to fall back to ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)).
`tpm` waits for the installer, which seals the key: until then the vault is not
opened at boot, and the summary says so — of the secrets, and of a host key that
would be kept.

### Joining a wireless network

A `consumer` network may be a wireless one. Two fields, and no more: the
network's name as it is broadcast, and where the passphrase comes from. The
machine has to say it has a wireless card — `wifi` under `drivers` — or the
block is refused: which hardware a machine has is something the configuration
says, and `wifi` is what brings the firmware, what authenticates, and the table
of where a card may transmit.

```yaml
drivers: [wifi]
networks:
  - name: office
    role: consumer
    address: dhcp
    wlan:
      ssid: Office 5GHz
      passphrase: vault:office-wifi
```

`ssid` is what an access point announces, so it is taken as written —
thirty-two bytes, spaces and punctuation included. It is not a hostname and is
not treated as one.

Being a wireless access point is a different thing and is refused rather than
quietly ignored: a `provider` network with a `wlan` block would mean running an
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
resolver nobody chose.

Whether a resolver actually answers is checked twice, in two different places
and for two different reasons. `atomos validate` asks it from the build machine
and prints a **note** if it does not answer — never an error, because the
machine that boots the image is on a different network than the one that built
it. The image also *claims* it can reach each resolver, and that claim is
checked on the machine itself, where the answer means something.

### And where the machine itself asks

Not a field either, because it follows from the roles (Q-053):

- A machine that **provides** a network runs the resolver, so it asks **itself**:
  `/etc/resolv.conf` says `nameserver 127.0.0.1`, dnsmasq listens on the loopback
  as well as on each network it serves, and `NetworkManager` is told the file is
  not its to write. It is the one machine that should not have to ask somebody
  else's resolver — its own knows the names of the networks it serves, and the
  upstream knows none of them.
- A machine that only **joins** networks has no resolver of its own, so it takes
  what DHCP or PPPoE named, which is exactly what `NetworkManager` is for.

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
  groups:
    - name: printers
      network: private
      rate: 1000/min             # the group together
      connections:               # optional: what each client may have forwarded
        new: 10/s                #   new connections a second; or concurrent, at once
      clients:
        - address: 192.168.10.50
          mac: "aa:bb:cc:dd:ee:ff"
          rate: 100/min          # one client inside it

  routes:
    - from: private
      to: external
      only: [printers]           # optional: whose traffic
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

A rate may sit at three levels — route, group, client — and they do not
interfere: each counts independently and the strictest bites first. Nothing is
summed. Three levels of limit do not reintroduce a precedence problem, because
a limit never widens anything. The rules that enforce one sit above the state
check, so that a limit counts every packet rather than only the first of each
conversation.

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

A group's and a client's rate count what the routes narrowed to the group carry
and nothing else — one bucket each way, however many routes those are.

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
in a connection table the image sizes to 131072 whatever its memory, so that
no one client fills it for everybody. A group's `connections` says more or less
for each of its clients — `concurrent`, at once, and `new`, new ones a
second — and is refused where no route from its network carries what they
forward.

**A route is one direction.** `from: private, to: external` permits what starts
on `private`; the answers come back because they belong to a conversation this
machine already saw, and nothing else does. A group narrows it to some clients
and becomes a named set in the ruleset, so the rule reads `ip saddr @group.printers`
rather than a list of addresses somebody has to recognise. A client that also
gave a `mac` is in a second set, of address-and-hardware pairs, and has to
match both halves — which is the whole point of writing the hardware address
down, and would be lost if one set of addresses stood for both kinds of client.

**Routing to a public network translates.** A machine that routes to a network
somebody else runs masquerades on the way out — the rule names the interface,
never an address, so it does not go stale when the address changes. Between two
networks this machine runs itself, nothing is translated: the addresses on both
sides are the operator's, and hiding one behind the other would only cost them
the ability to see which machine asked.

The specification asks for a network-to-network matrix as the upper bound, with
ACLs and groups narrowing inside it and never widening. **That is achieved by
having one layer rather than two.** Every entry is a permission and nothing
anywhere denies, so there is no precedence to get wrong and nothing to
reconcile while debugging. An entry naming `only`, `ports` or `rate` permits
less than one that does not; it cannot permit more.

**One pair, several entries, each for its own clients.** A pair may have an
entry for each set of groups, and one open to the whole network beside them: the
web for everyone, SSH for the administrators ([Q-095](../QUESTIONS.md)). The
check step refuses what reads as more than it says: a second entry for the same
clients — write one entry with the ports of both — and a port that is open to
everyone and narrowed to groups at once, since the open entry is what holds. An
open entry naming no ports carries all of them. A route's `rate` counts what its
entry permits, together across all of the entry's rules, and nothing else on
the pair.

Two consequences fall out rather than being ruled:

- A group is usable only from the network it is on. That also settles hardware
  addresses: a MAC is visible only on its own segment, and a group's traffic
  has never been routed when the rule sees it.
- **A port number is just a number.** Nothing stops you routing to 53; you may
  well be running your own service there. What is protected is atomos's *own*
  resolver, DHCP server and time service — and their reachability follows from
  the network role and this matrix, not from a rule about numbers. dnsmasq is
  one process on several interfaces, so a client on `A` reaches the resolver
  serving `B` exactly when `A` to `B` is permitted. Both halves of that are
  derived as claims: where the matrix permits, the service answers; where it
  does not, it must not.

Making a service on *this host* reachable is a different thing, with one
expression: `reachable_from` on the service — and it answers one question only:
**which of our networks reach it**. Naming the network marked `public: true`
there is a contradiction, not a shortcut to exposing the service outward.
Whether anything outside reaches this machine at all is one decision for the
whole machine, in one place, precisely so that it cannot be assembled by hand
out of parts that each look harmless: the
[`exposure`](#what-the-internet-reaches) block (Q-018, Q-132).

## Pools decide what the first boot remembers

Whether anything a machine writes outlives a boot is **a property of the
configuration, not of how it is delivered** (Q-063, Q-114): a configuration
with a pool is persistent, and one without is **stateless** — an installation,
a virtual machine and a network-booted machine alike. A persistent machine
keeps on its pool what its services made the first time they started — the
SSH host key in the vault's runtime half, a database's files — and finds it
there at every boot after; a stateless one has nowhere to, so that work runs
every time — which is correct, and why the two cannot be confused. The summary of `validate` and `build` says of a stateless
image that it is one, among the decisions: a fact, not a warning.

A network-booted system cannot declare storage pools or ship a live installer:
both need the installer to run, and it never does.

## Everything logs to the journal

Every program on an atomos machine logs to the journal, and nothing keeps a
file of its own beside it: no syslog daemon, no `logrotate`, no `dpkg.log`.
That is not a block anybody writes; what the `journal` block says is how long
and how much:

```yaml
# archive.atomos.yaml
storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: srv
          mount: /srv
journal:
  keep: 365d
  size: 4GiB
```

`keep` is a whole number of days, `1d` to `3650d`, and ninety without it — the
period the BSI's minimum standard for logging names. `size` is how much of the
pool the journal may take, at least `64MiB`; without it, journald's own share.
Where it is kept follows from the pools: on the first one, in a subvolume of
atomos's own, `atomos-journal`, mounted at `/var/log/journal` — or, on a
machine with none, in memory for the boot, at most 64 MiB. That is why `size`
is refused there: memory is the machine's, and not a field.

```
error: gw.yaml:3:9: the journal is given a size on a machine with no pool
  line 3: journal.size: says how much of a pool the journal may take
  without a pool the journal is kept in memory for the boot, at most 64 MiB, which is
  not a field: memory is the machine's. Take `size` out, or give the machine a pool in
  `storage`
```

The build looks through what is installed before it packs anything, and a log
daemon or `logrotate` — brought by a package somebody asked for — stops it,
naming that package ([the journal module](../modules/journal.md)).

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
    not: true
  - name: data-there
    directory: /srv
  - name: forwarding-off
    sysctl: net.ipv4.ip_forward
    value: "0"
  - name: nightly-check
    command: [/usr/lib/office/check, --quick]
    timeout: 30s
```

| Kind | Holds where |
| --- | --- |
| `command` | The program -- by its absolute path, its words a list, no shell reading them -- ends with 0 within `timeout` (ten seconds unless written, ten minutes at most) |
| `file` | The file is there; with `contains`, it holds that text |
| `directory` | The directory is there |
| `mount` | Something is mounted on the path |
| `unit` | The unit is active |
| `process` | A process of that name runs, as the kernel names it (`comm`, 15 characters at most) |
| `sysctl` | The kernel setting holds `value`, as `sysctl` prints it |
| `kernel` | The module is loaded |
| `user` | The machine knows the account |
| `group` | The machine knows the group (Q-254) |
| `package` | Debian's package of that name is installed -- with `version`, of a version that begins so: `version: "3.0"` |
| `link` | The path is a symbolic link to `target`, as `readlink` prints it -- broken by moving it aside |
| `listening` | Something on the machine listens on the port, `tcp/22` or `udp/53`, in the machine's own network: asked of the kernel's sockets there, whatever the firewall lets through -- which `port` asks from outside |
| `memory` | The machine has that much memory available at least (Q-256), `256MiB`, as the kernel counts what it can give without swapping |
| `disk` | The filesystem the path is on has `free` space at least, `1GiB` |
| `postgres` | The query, run as the machine's PostgreSQL's superuser in `database` -- a database the block declares, or `postgres` -- within `timeout`, answers true, `t`, the whole of its answer; with `contains`, its answer holds that text. Turned round, it answers false, or does not hold the text; a query that fails answers neither |

In a project, the project file's `tests:` holds tests between machines too:
each says which machine it is a test of with `on`, and is that machine's,
said of the project file's lines -- or, with `from` naming a machine, is the
claim of the machine that asks: a `port` over TCP of the machine `on` names, a
site's certificate (`tls`), a page over TLS (`http`) or a name (`resolves`),
asked on it as any client asks ([projects](../planning/projects.md#testing-a-project)).

What is asked from outside is asked by the prober, the machine `atomos test`
stands on every wire with, from the network `from` names:

```yaml
# gw01.atomos.yaml
networks:
  - name: uplink
    role: consumer
    address: dhcp
  - name: private
    role: provider
  - name: guests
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
    not: true
  - name: resolver-not-at-private-from-guests
    port: udp/53
    network: private
    from: guests
    not: true
  - name: private-goes-out
    route: uplink
    from: private
  - name: guests-stay-in
    route: uplink
    from: guests
    not: true
  - name: no-echo-out
    ping: uplink
    from: private
    not: true
  - name: the-wiki-is-found
    resolves: wiki.example.org
    dnssec: true
    from: private
  - name: no-rebinding
    resolves: intranet.example.org
    address: 192.168.50.5
    from: private
    not: true
  - name: the-wiki-is-up
    http: https://wiki.office.example/health
    contains: ok
    timeout: 30s
    from: private
  - name: the-wiki-is-trusted
    tls: wiki.office.example
    from: private
  - name: the-time-is-told
    ntp: private
    from: private
  - name: guests-are-not-told-the-time
    ntp: private
    from: guests
    not: true
  - name: private-clients-get-addresses
    dhcp: 192.168.10.100-192.168.10.200
    from: private
  - name: the-internet-reaches-nothing
    exposed: []
    from: uplink
  - name: no-remote-desktop
    exposed: [tcp/3389, tcp/5900]
    from: private
    not: true
  - name: the-wiki-is-encrypted
    encrypted: tcp/443
    from: private
  - name: ssh-holds-up
    audit: ssh
    from: private
vault:
  unlock: passphrase
```

| Kind | Holds where |
| --- | --- |
| `port` | The port, `tcp/<number>` or `udp/<number>`, answers at the machine's address on `network` -- on `from` where `network` names none -- asked from `from` |
| `route` | A connection from a host on `from` reaches a host on the network `route` names, through the machine; with `port`, on that port |
| `ping` | An echo from a host on `from` is answered by a host on the network `ping` names, through the machine. A route carries TCP and UDP and no echo, so today it holds only turned round (Q-255) |
| `resolves` | The machine's resolver at its address on `network` -- on `from` where `network` names none -- answers the name with an address, asked from `from`; with `address`, that one among them; with `dnssec: true`, marked authenticated. Turned round, it answers and gives no address, or not that one |
| `tls` | The name, on 443 or the port after a colon, asked from `from` at the machine's address on `network`, is served with a certificate for it that the root the world's ACME server issues under or the instance's trusts. Turned round, it is served one neither trusts; a port that serves none fails either way |
| `ntp` | The machine's clock, at its address on the network `ntp` names, answers a time request sent from `from`. Turned round, nothing answers |
| `dhcp` | A client on `from` is handed an address by the machine within what `dhcp` says: `any`, a range `first-last`, or a network `address/prefix`. Turned round, it is handed none within it |
| `exposed` | Exactly these ports answer at the machine's address on `network`, asked from `from` -- of every TCP port, and of UDP the ones named and those a scanner can tell answering: a resolver, DHCP, the clock, WireGuard and the like; `[]` for none. Turned round, none of them answers. A scan takes up to a minute |
| `encrypted` | The TCP port at the machine's address on `network`, asked from `from`, speaks TLS, whatever its certificate (`tls` asks whom it is trusted by). Turned round, it answers in the clear; a port that does not answer fails either way |
| `audit` | An auditor run from `from` against the machine's address on `network` finds nothing it counts weak: `ssh`, by `ssh-audit`, or a site by its name, on 443, by the test daemon's own TLS checker (Q-249) trusting the roots the world's ACME server and the instance issue under. Turned round, it finds something; an auditor that could not audit fails either way |
| `latency` | A connection to the TCP port at the machine's address on `network`, made from `from`, is made `within` a time, `5ms`: the middle of five (Q-256). Turned round, it takes longer; one that is not made at all is neither. Broken by the port dropped there. A port the firewall holds one client to a rate on -- SSH's, thirty connections a minute -- counts the five, and whatever else that client opened: time a service's port |
| `http` | The page, by its URL, asked from `from` with its host at the machine's address on `network`, is answered with `status` -- 200 unless written -- within `timeout` (ten seconds unless written, ten minutes at most), and, with `contains`, holds that text. Over TLS it is trusted by the root the world's ACME server issues under or the instance's. Turned round, it is answered otherwise; a page not answered at all fails either way, and what is not to be reached at all is asked with `port` |

Each names networks a wire carries: a `WireGuard` network of its own is
asked as its devices are, not from it. A port is given twenty seconds, an
echo three tries of two, a name two tries of two, a page its `timeout`, a
certificate thirty seconds, the time two, an address three tries of two. The world the test stands
the machine in has every name a test resolves -- at the address the test
names, or at one of its own -- so what the machine answers is its own
doing: a name the world gives a private network's address is one its
resolver refuses, as it refuses it from the internet, and so is one at an
address of the documentation's networks (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), which dnsmasq counts among them.

`not: true` turns any kind round: the file not there, the unit not active, the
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
machine serve without serving it, and an audit of a site this file does not
serve. A directory something is mounted on cannot be moved aside, and
its test then says it could not be broken: test it with `mount`.

On storage, the assertions people reach for are usually thresholds and
outcomes rather than configuration: that a pool has at least so much free
space, that a scrub completes without correcting anything, that a particular
directory has the ownership an application expects. Those are yours to write;
the fields above are ours to check.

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
