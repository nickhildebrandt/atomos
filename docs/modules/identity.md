# identity

## Summary

What the image says it is, to somebody who has only the image. A machine that
somebody inherits, or finds in a rack, has no configuration file beside it;
what it has is `/usr/lib/os-release`, which every tool on a Linux system reads
and a boot menu shows. This module puts the machine's name and its `description`
there, writes down how the image reaches its machine, and takes away the one
identity an image must **not** have: a machine ID.

## Parameters

There is no `identity` block, and there will not be one. The machine's name
and two top-level fields of its file reach this module, and what it does with
each is decided here:

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `name` of the machine's entry, in `atomos.project.yaml` | a [name](../schema/rules.md#names) | — | yes | Identifies the machine and its build; it reaches `os-release` and the cache chain unquoted. Written as `IMAGE_ID=<name>`. A machine's file has none: its name is its entry's ([projects](../planning/projects.md#the-files)) |
| `description` | string | none | no | Free text for a human reader, on one line. Written as `PRETTY_NAME="<description>"`, in place of the distribution's, with `\`, `"`, `$` and the backtick escaped. Absent, the distribution's `PRETTY_NAME` stays |
| `target` | `installation` \| `vm` | none: a choice | yes | How the image reaches its machine -- installed on its disks, or as a virtual machine's disk; one machine type either way ([decision 0063](../decisions/0063-one-machine-type.md)). Written as one word to `/etc/atomos/target`. `installation` is recommended, `vm` for a virtual machine's disk ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What it decides without a field:

| Path | What it becomes | Why |
| --- | --- | --- |
| `/usr/lib/os-release` | The distribution's file, minus any `IMAGE_ID` line (and its `PRETTY_NAME` when there is a description), plus this build's lines. `ID`, `VERSION_ID` and the URLs are kept | What the distribution said about *itself* is still true, and a tool asking "whose packages am I holding" should still find the answer. `/etc/os-release` is a link to it, so both names say the same |
| `/etc/atomos/target` | `installation` or `vm` | The one thing about an image that changes what an installer or an update may assume of the machine. Its readers are those two, which do not exist yet — the claim about it does |
| `/etc/machine-id` | Empty, mode `0444` | Empty rather than absent: systemd makes an ID for the boot and does not take it for a first boot, which an absent file would be at every start (`machine-id(5)`) |
| `/var/lib/dbus/machine-id` | A link to `/etc/machine-id`, where something made the file | D-Bus's copy of the same identity, made by a maintainer script inside the build sandbox |

`os-release` is the **one file this project writes on top of a package's**, and
the exception is narrow enough to state whole. There is no fragment directory —
the file is one file by specification. It is no longer the distribution's
statement: it answers "what is this system", and this system is an atomos image
assembled from Debian packages. And nothing upgrades in place: the image is
replaced whole, so the fight [system-file](system-file.md)'s rule prevents
cannot happen here.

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
`systemd-firstboot.service` skipped on it. So nothing a machine needs may wait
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
| `identity:image_id` | L1 | `/usr/lib/os-release` contains `IMAGE_ID=<name>` | The operating system's own statement of what it is names this build — `os-release` is read as written by every tool that asks. Level one, because it is the module's own file read back: the tool that would report it otherwise, `hostnamectl`, asks over a bus the image does not have |
| `identity:os_release` | L1 | `/etc/os-release` is a symbolic link whose target ends in `usr/lib/os-release` | What every tool reads is the signed image's own statement, the version among it -- which the build stamps there and into the UKI's `.osrel`, and nothing writes at start ([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)). Broken by the link pointed elsewhere |
| `identity:pretty_name` | L1 | `/usr/lib/os-release` contains `PRETTY_NAME="<description>"`, escaped the way the module writes it | The name a person sees in a boot menu is this one. Derived only with a `description` |
| `target:recorded` | L1 | `/etc/atomos/target` equals the target | That the file says it |
| `target:root/verified` | L2 | A live device-mapper device `root`, whose squashfs, mounted a second time read-only, holds the `os-release` `/` shows | The root is read through dm-verity from the system's slot ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)). Unbreakable: the device the root stands on, made before it was entered |
| `target:root/hash` | L2 | SHA-256 of the salt and the top block of the tree on the verity partition the command line names equals its `roothash=` | The root hash the kernel holds every block to is the signed command line's: a block read is one held to it. Broken by a copy of the command line with another root hash, bound over `/proc/cmdline` for the moment |
| `target:root/parity` | L2 | The command line's verity options name the parity on the verity partition at two roots, and the kernel keeps `dm_verity_fec_buffers`, which dm-verity makes only for a table with forward error correction | A damaged block is repaired, not refused. Unbreakable: the table loaded at the start |
| `target:root/slot` | L2 | The device `root` stands on exactly the two partitions the command line names, by their GUIDs | The slot the machine read is the one its boot entry's UKI names. Broken by a copy of the command line naming another partition |
| `target:root/hash_driver` | L2 | The driver of the command line's hash that the kernel said dm-verity took when its table was loaded (`device-mapper: verity: sha256 using shash "<driver>"`) is the one of the highest priority `/proc/crypto` lists for that hash among the drivers of the kernel's synchronous message-digest interface (`shash`), self-tested and not internal | Every block read is hashed by the processor's own instructions where it has them -- SHA-NI's driver, not the kernel's generic one, which dm-verity would keep for as long as the root is mounted had `atomos-init` not loaded the faster one first (roadmap M15.87). An offload engine's asynchronous driver (`ahash`), which the running system loads later, is no instruction of the processor's and not compared. Broken by a copy of `/proc/crypto` listing a better driver, bound over it for the moment |

The five of the root are claimed by every machine -- `vm` and
`installation` -- since every one reads its system from its slot (decision
0063).

Whether the first boot is remembered follows from the configuration, not the
delivery (Q-114): a machine with a storage pool has somewhere to remember it and
does, one without — an installation or a virtual machine — repeats it at
every boot
([the schema](../schema/README.md#pools-decide-what-the-first-boot-remembers)).
What is kept is on the [`storage`](storage.md#tests) page; no unit records a
first boot.

The module's own tests (`crates/atomos-modules/tests/identity.rs`) are L1 and
assert the parts no claim reaches: the distribution's lines are kept, a
description replaces Debian's `PRETTY_NAME` rather than adding a second one,
every `identity:` claim is a line the module actually writes, a machine ID the
tree held is emptied and keeps mode `0444`, one a package made inside
the sandbox does not survive, and changing `target` changes the step's cache
key — a step served from the cache with the previous answer would tell the
first boot the wrong thing.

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

**`description` is one line.** It becomes a line of `os-release`, so a line
break, a tab or any other control character is refused rather than written;
a line break would end the value and start a line its readers take for a key
of its own. Everything printable is fine: the four characters a shell reads
differently — `\`, `"`, `$` and the backtick — are escaped, as the file's
specification asks, so the name a person sees is the one that was written.

```yaml refused description
# gw01.atomos.yaml
description: "Gateway\nsecond floor"
```

**No description, no name of your own in the boot menu.** Without one, the
distribution's `PRETTY_NAME` stays — a boot menu with an empty entry would be
worse than one naming Debian — and the image identifies itself only through
`IMAGE_ID`.

**`target` is a closed list.** `installation` or `vm`; anything else is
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

Without a `description`: `IMAGE_ID=gw01`, Debian's `PRETTY_NAME`, and
`installation` in `/etc/atomos/target`:

```yaml
# gw01.atomos.yaml
packages:
  - vim
```

An installed display, with a name a person can read:

```yaml
# kiosk01.atomos.yaml
description: Display in the entrance hall
```

A virtual machine built as its own disk. With no storage pool it has nowhere to
remember its first boot, and says so when it is built:

```yaml
# runner.atomos.yaml
description: A pipeline runner
target: vm
```

## See also

- [hostname](hostname.md) — the other name, the same machine's name
- [ssh](ssh.md) — the host keys, which once depended on the machine ID being empty
- [apt](apt.md) — which empties the machine ID again after every install
- [system-file](system-file.md) — the rule `os-release` is the exception to
- [The first boot](../planning/the-first-boot.md) — what `/etc/atomos/target` is written for
