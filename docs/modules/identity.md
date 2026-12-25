# identity

## Summary

What the image says it is, to somebody who has only the image. A machine that
somebody inherits, or finds in a rack, has no configuration file beside it;
what it has is `/usr/lib/os-release`, which every tool on a Linux system reads
and a boot menu shows. This module says there that the system is **atomos,
with the release of atomos that built it**, and which image of it this is;
greets an SSH login with the machine's name and the system's; gives the
machine its `description` as its name for a person; writes down how the image
reaches its machine; and
takes away the one identity an image must **not** have: a machine ID.

## Parameters

There is no `identity` block, and there will not be one. The machine's name
and two top-level fields of its file reach this module, and what it does with
each is decided here:

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `name` of the machine's entry, in `atomos.project.yaml` | a [name](../schema/rules.md#names) | — | yes | Identifies the machine and its build; it reaches `os-release` and the cache chain unquoted. Written as `IMAGE_ID=<name>`, which sorts no boot entry: every version's entry says the sort key `atomos`, so that the boot menu sorts every machine's versions by their version, whatever the machine is named ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md), amended 2026-12-30). A machine's file has none: its name is its entry's ([projects](../planning/projects.md#the-files)) |
| `description` | string | none | no | Free text for a human reader, on one line: the machine's name for a person. Written as `PRETTY_HOSTNAME="<description>"` in `/etc/machine-info`, with `\`, `"`, `$` and the backtick escaped; `hostnamectl` shows it as the pretty host name. Absent, there is no `/etc/machine-info` |
| `target` | `installation` \| `vm` | none: a choice | yes | How the image reaches its machine -- installed on its disks, or as a virtual machine's disk; one machine type either way ([decision 0063](../decisions/0063-one-machine-type.md)). Written as one word to `/etc/atomos/target`. `installation` is recommended, `vm` for a virtual machine's disk ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What it decides without a field:

| Path | What it becomes | Why |
| --- | --- | --- |
| `/usr/lib/os-release` | Written whole: `NAME="atomos"`, `ID=atomos`, `VERSION_ID=<release>`, `PRETTY_NAME="atomos <release>"`, `IMAGE_ID=<name>`, `HOME_URL`, the project's home page, and `BUG_REPORT_URL`, `mailto:` the project's one contact address (Q-420). The release is the one every program of atomos says (`atomos --version`); `/etc/os-release` is a link to it | The system names itself atomos with atomos's version (the owner, 2026-12-23 04:09). Nothing the packages' base said of itself is kept: no `ID_LIKE`, no codename, no Debian line |
| `/etc/motd` | `Machine: <name>` and `Description: <description>` where there is one, a line each, the labels aligned on their colon -- as wide as the line the build adds below them, `System: atomos <IMAGE_VERSION>`; no header | What an SSH login is greeted with, in place of Debian's text (roadmap M18.55): what the machine is and what it runs, static, written at build, so that nothing runs at a login to say it (D-20261223-0745). The system's line names the image's version, the one the management names it by, and not the release: the build writes it when it stamps that version into `os-release` after every module (`atomos_engine::deliver::greeted`), so that the version has one writer and the two cannot differ. A project's own greeting replaces it with `replaces_atomos: true` ([files](files.md)), and the build adds nothing to that |
| `/etc/atomos/target` | `installation`, `vm` or `test_world` | The one thing about an image that changes what an installer or an update may assume of the machine. Its readers are those two, which do not exist yet — the claim about it does |
| `/etc/machine-id` | Empty, mode `0444` | Empty rather than absent: systemd makes an ID for the boot and does not take it for a first boot, which an absent file would be at every start (`machine-id(5)`) |
| `/var/lib/dbus/machine-id` | A link to `/etc/machine-id`, where something made the file | D-Bus's copy of the same identity, made by a maintainer script inside the build sandbox |
| `/efi` | A directory, mode `0755` | Where `atomos-init` mounts the ESP the machine's ID is kept on, before systemd starts: the image's own mount point, so that no start makes it beside `/var` ([decision 0094](../decisions/0094-one-state-model.md) as amended 2026-12-27, STD-STRUCT-27) |

**Two versions, said apart.** `VERSION_ID` is the release of atomos that
built the image: an input of the build, like every program of that release.
The image's own version is the moment of the build's locked inputs (Q-325),
`IMAGE_VERSION`: the build stamps it into `/usr/lib/os-release` after every
module, and nothing writes it at start ([decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md), amended
2026-12-23). The file says both.

**The boot menu.** The UKI carries the image's `os-release` as its `.osrel`,
the same bytes, which systemd-boot names an entry by: `atomos <release>`.
It ranks two entries of one image by the version their `.osrel` says before
their files' names, and the first field it takes a version from is
`IMAGE_VERSION`, the moment: the newest is started first, and the release
of atomos (`VERSION_ID`) ranks nothing. Two entries of one name are told
apart by their files' names, `atomos_<moment>.efi`
([the UKI](../output/uki.md)).

**Which Debian the packages are** is not the system's name. While atomos's
images are assembled from Debian's packages, `base-files` says it in
`/etc/debian_version` (`13.8`), and the build holds that to the one Debian it
builds on ([decision 0044](../decisions/0044-one-debian-trixie.md)).

*Amended 2026-12-23 (the owner, 04:09; M24.56).* Until then the module kept
the distribution's own lines -- `ID=debian`, its `VERSION_ID` and URLs --
"because that is still true", and the `description` replaced the
distribution's `PRETTY_NAME`. The system names itself atomos now, and the
description, a person's name for the machine rather than the system's, went
to `machine-info`.

`os-release` and `/etc/motd` are **the files this project writes on top of a
package's**, and the exception is narrow enough to state whole. There is no
fragment directory a statement of the system's name could go into:
`os-release` is one file by specification, and a fragment of the message of
the day is shown beside the file base-files' script makes, which names
Debian. They are no longer the
distribution's statement: they answer "what is this system", and this system
is atomos. And nothing upgrades in place: the image is replaced whole, so the
fight [system-file](system-file.md)'s rule prevents cannot happen here.

## Prerequisites

[`system-file`](system-file.md), [`apt`](apt.md) and [`packages`](packages.md).
After the packages the configuration asked for. That is not the last word on
`os-release`: a module that installs something of its own runs apt again later.
What keeps the file this module's is the build's record of who wrote it — a
package that replaces it in a later apt run is refused, naming both.

Emptying the machine ID is not only this module's job. A maintainer script that
runs `systemd-machine-id-setup` makes an identity for the sandbox, which is not
a machine, so the package module calls the same function after every install,
as its catalogue of what a package makes for one machine says
([apt](apt.md#what-a-package-makes-for-one-machine)).
And when every step has run, the build looks through the finished tree and
**refuses** an image whose machine ID is not empty
([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).

## Declared ports

None. Nothing here listens or is reached.

## Hardening

Not a hardening module, but the identity it removes is a security property.
A root laid in a build sandbox can hold a machine ID, and it is the same one in every copy: every
machine built from one configuration would answer to the same name on a DHCP
lease, in a journal, and to anything else that asks systemd who this machine is.

An empty `/etc/machine-id` is also why no boot of an atomos image is a first
boot to systemd: an empty file is rule 4 of `machine-id(5)`, "not the first
boot", and `ConditionFirstBoot=yes` is never met — every booted image shows
`systemd-firstboot.service` skipped on it, and since 2026-12-27 the unit is not
in the image at all (D-20261226-1715). So nothing a machine needs may wait
for a first boot: the unit that makes the SSH host key asks whether the vault
holds one instead ([ssh](ssh.md)), and the units Debian's packages ship on that
condition — the first-boot wizard among them — do not run, which is meant: an
image is configured when it is built.

`/etc/atomos/target` goes through [system-file](system-file.md) as a value — a
single word, for the installer and updates to read, with no header. The empty
`/etc/machine-id` is the one write here that does not: systemd ships it `0444`,
and a system file is `0644` with no argument to say otherwise.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `identity:image_id` | L1 | `/usr/lib/os-release` contains `IMAGE_ID=<name>` | The operating system's own statement of what it is names this build. Level one, because only this file says it |
| `identity:named` | L2 | `/etc/os-release` sourced by `sh`, as `os-release(5)` allows a shell to read it, says `NAME=atomos ID=atomos VERSION_ID=<release>` | The running machine names itself atomos with the release that built it -- the image's own file through its link, read as its readers read it. Broken by an `os-release` naming Debian bound over it |
| `identity:hostnamectl` | L3 | `hostnamectl` shows `Operating System: atomos <release>` | What systemd says the operating system is, asked over the bus as every tool that shows it asks. Broken by the same file bound over it, and `systemd-hostnamed`, which keeps what it read, stopped |
| `identity:greeting` | L3 | The prober logs in over SSH as a person does -- on a terminal, running no command -- from the first network SSH answers on, as the first account with a key the build made it (Q-159), and what the login shows before the prompt holds the machine's lines of `/etc/motd` whole | An SSH login is greeted by atomos, as a person meets it, whichever program of the login prints it. Broken by Debian's text bound over `/etc/motd`. Claimed only where such a login is made, and not where a copy replaces `/etc/motd` (`replaces_atomos`) |
| `identity:greeting_version` | L2 | `/usr/lib/os-release` sourced by `sh` names an `IMAGE_VERSION`, and `/etc/motd` holds the line `System: atomos <IMAGE_VERSION>`, aligned as the build writes it | The greeting names the version the image states, the one the management names it by. Broken by a copy whose line names the release again, bound over `/etc/motd`. Not claimed where a copy replaces `/etc/motd` |
| `identity:pretty_hostname` | L1 | `/etc/machine-info` contains `PRETTY_HOSTNAME="<description>"`, escaped the way the module writes it | The machine's name for a person is the description. Derived only with a `description` |
| `identity:os_release` | L1 | `/etc/os-release` is a symbolic link whose target ends in `usr/lib/os-release` | What every tool reads is the signed image's own statement, the version among it -- which the build stamps there and into the UKI's `.osrel`, and nothing writes at start ([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)). Broken by the link pointed elsewhere |
| `target:recorded` | L1 | `/etc/atomos/target` equals the target | That the file says it |
| `target:root/verified` | L2 | A live device-mapper device `root`, whose squashfs, mounted a second time read-only, holds the `os-release` `/` shows | The root is read through dm-verity from the system's slot ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)). Unbreakable: the device the root stands on, made before it was entered |
| `target:root/hash` | L2 | SHA-256 of the salt and the top block of the tree on the verity partition the command line names equals its `roothash=` | The root hash the kernel holds every block to is the signed command line's: a block read is one held to it. Broken by a copy of the command line with another root hash, bound over `/proc/cmdline` for the moment |
| `target:root/parity` | L2 | The command line's verity options name the parity on the verity partition at two roots, and the kernel keeps `dm_verity_fec_buffers`, which dm-verity makes only for a table with forward error correction | A damaged block is repaired, not refused. Unbreakable: the table loaded at the start |
| `target:root/slot` | L2 | The device `root` stands on exactly the two partitions the command line names, by their GUIDs | The slot the machine read is the one its boot entry's UKI names. Broken by a copy of the command line naming another partition |
| `target:root/hash_driver` | L2 | The driver of the command line's hash that the kernel said dm-verity took when its table was loaded (`device-mapper: verity: sha256 using shash "<driver>"`) is the one of the highest priority `/proc/crypto` lists for that hash among the drivers of the kernel's synchronous message-digest interface (`shash`), self-tested and not internal | Every block read is hashed by the processor's own instructions where it has them -- SHA-NI's driver, not the kernel's generic one, which dm-verity would keep for as long as the root is mounted had `atomos-init` not loaded the faster one first (roadmap M15.87). An offload engine's asynchronous driver (`ahash`), which the running system loads later, is no instruction of the processor's and not compared. Broken by a copy of `/proc/crypto` listing a better driver, bound over it for the moment |

The five of the root are claimed by every machine -- `vm` and
`installation` -- since every one reads its system from its slot (decision
0063).

The boot menu's entry is not claimed on the machine: nothing on it reads a
UKI's sections (`bootctl` is not in the images). The build's own tests hold
the UKI's `.osrel` to the image's file without its version
(`atomos-engine`'s `deliver` tests), and stage 3 boots it. A typed check of
testd's that reads the started entry's `.osrel` through
`LoaderEntrySelected`, and the claim on it, are roadmap row M24.64.

Two QEMU tests log in over SSH on a terminal, as a person and as root
(`crates/atomos-cli/tests/qemu.rs`):
`a_login_is_greeted_by_the_message_of_the_day_the_image_holds_and_by_nothing_before_it`
holds the greeting, from its first line, to the machine's `IMAGE_ID`,
`IMAGE_VERSION` and `PRETTY_HOSTNAME` as the build wrote them, and
`a_login_is_greeted_by_the_project_s_own_text_where_its_copy_replaces_atomos_s`
to a project's own copy where it says `replaces_atomos: true`.

Settings' About page shows `PRETTY_NAME`, which it reads from the running
machine; no test reads the page itself. `identity:hostnamectl` holds the
same field, and stage 3 looks at the page on the desktop example.

Whether the first boot is remembered follows from the configuration, not the
delivery (Q-114): a machine with a storage pool has somewhere to remember it and
does, one without — an installation or a virtual machine — repeats it at
every boot
([the schema](../schema/README.md#pools-decide-what-the-first-boot-remembers)).
What is kept is on the [`storage`](storage.md#tests) page; no unit records a
first boot.

The module's own tests (`crates/atomos-modules/tests/identity.rs`) are L1 and
assert the parts no claim reaches: the file a shell reads names atomos, its
release and the image, for any release and name (a property); nothing of the
distribution's is kept; each field is said once; an SSH login's greeting is
the machine's name and its description, in place of Debian's text, the
system's line below them the build's (`atomos-engine`'s `deliver` tests); a description is the machine's name for a
person, read back by a shell as it was written; every `identity:` claim is a
line the module writes or what a shell reads of one; a machine ID the tree
held is emptied and keeps mode `0444`, one a package made inside the sandbox
does not survive; and changing `target` changes the step's cache key — a step
served from the cache with the previous answer would tell the first boot the
wrong thing. The release is in the step's key too: an image of another release
names another.

## Pitfalls

**A machine's name is narrow on purpose.** It reaches `os-release` and the
cache chain unquoted, so it is [a name](../schema/rules.md#names) —
lowercase letters, digits and hyphens — and uppercase, spaces and punctuation
are refused where the project names the machine:

```yaml refused machines.name
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
machines:
  - name: Office-Gateway
    instances: one
```

Renaming a machine changes this step's inputs, so it runs again, and so does
every step after it.

**`description` is one line.** It becomes a line of `machine-info`, so a
line break, a tab or any other control character is refused rather than
written; a line break would end the value and start a line its readers take
for a key of its own. Everything printable is fine: the four characters a
shell reads differently — `\`, `"`, `$` and the backtick — are escaped, as the
file's specification asks, so the name a person sees is the one that was
written.

```yaml refused description
# gw01.atomos.yaml
description: "Gateway\nsecond floor"
```

**The boot menu and `hostnamectl` say atomos, not the description.** The
system's name is atomos's on every machine; the description is the machine's
name for a person, which `hostnamectl` shows as its pretty host name and
`/etc/machine-info` keeps. A copy to `/etc/machine-info` beside a description
is refused as two answers in one file; to `/etc/os-release` always.

**A greeting of your own** replaces atomos's: a copy to `/etc/motd` says
`replaces_atomos: true`, and the machine then makes no `identity:greeting`
or `identity:greeting_version` claim, and the build adds no line to it; without it the build refuses the copy, naming this module, since one
file has one writer.
The build holds that copy as a
[`conflict-displacement`](../warnings/conflict-displacement.md) about
`path:/etc/motd` until the machine's file acknowledges it with why (decision
0276, CD-F1 (a)).

**`target` is a closed list.** `installation`, `vm` or `test_world`; anything else is
refused when the file is read:

```yaml refused syntax
# gw01.atomos.yaml
target: live
```

**There is no network boot** (Q-404, [decision
0063](../decisions/0063-one-machine-type.md)). `network_boot`, the target of a
machine whose firmware fetched its image over the network, is refused naming
the decision; nothing means the same, so it is not translated. A machine
without a disk of its own runs no atomos -- a kiosk is installed:

```yaml refused syntax
# kiosk01.atomos.yaml
target: network_boot
```

## Example

Without a `description`: `IMAGE_ID=gw01`, `PRETTY_NAME="atomos <release>"`,
no `/etc/machine-info`, and `installation` in `/etc/atomos/target`:

```yaml
# gw01.atomos.yaml
packages:
  - vim
```

An installed display, with a name a person can read, which `hostnamectl`
shows beside the system's:

```yaml
# kiosk01.atomos.yaml
description: Display in the entrance hall
```

A virtual machine built as its own disk. With no storage pool it has nowhere to
remember its first boot, and says so when it is built:

```yaml
# runner.atomos.yaml
description: A stateless virtual machine
target: vm
```

## See also

- [hostname](hostname.md) — the other name, the same machine's name
- [atomos-init](../boot/atomos-init.md) — which adds the image's version to the running machine's `os-release`
- [ssh](ssh.md) — the host keys, which once depended on the machine ID being empty
- [apt](apt.md) — which empties the machine ID again after every install
- [system-file](system-file.md) — the rule `os-release` is the exception to
- [The first boot](../planning/the-first-boot.md) — what `/etc/atomos/target` is written for
