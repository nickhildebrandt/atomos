# identity

## Summary

What the image says it is, to somebody who has only the image. A machine that
somebody inherits, or finds in a rack, has no configuration file beside it;
what it has is `/usr/lib/os-release`, which every tool on a Linux system reads
and a boot menu shows. This module puts the build's `name` and `description`
there, writes down how the image reaches its machine, and takes away the one
identity an image must **not** have: a machine ID.

## Parameters

There is no `identity` block, and there will not be one. Three top-level fields
reach this module, and what it does with each is decided here:

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | — | yes | Identifies the build. 1 to 64 characters of `a-z`, `0-9` and `_`, because it reaches `os-release` and the cache chain unquoted. Written as `IMAGE_ID=<name>` |
| `description` | string | none | no | Free text for a human reader, on one line. Written as `PRETTY_NAME="<description>"`, in place of the distribution's, with `\`, `"`, `$` and the backtick escaped. Absent, the distribution's `PRETTY_NAME` stays |
| `target` | `installation` \| `network_boot` \| `vm` | `installation` | no | How the image reaches its machine. Written as one word to `/etc/atomos/target` |

What it decides without a field:

| Path | What it becomes | Why |
| --- | --- | --- |
| `/usr/lib/os-release` | The distribution's file, minus any `IMAGE_ID` line (and its `PRETTY_NAME` when there is a description), plus this build's lines. `ID`, `VERSION_ID` and the URLs are kept | What the distribution said about *itself* is still true, and a tool asking "whose packages am I holding" should still find the answer. `/etc/os-release` is a link to it, so both names say the same |
| `/etc/atomos/target` | `installation`, `network_boot` or `vm` | The one thing about an image that changes what the **first boot** may assume. Its reader is the first boot, which does not exist yet — the claim about it does |
| `/etc/machine-id` | Empty, mode `0444` | Empty rather than absent: empty is systemd's way of saying "make one on the first boot" |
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
a machine, so the package module calls the same function after every install.
And when every step has run, the build looks through the finished tree and
**refuses** an image whose machine ID is not empty
([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).

## Declared ports

None. Nothing here listens or is reached.

## Hardening

Not a hardening module, but the identity it removes is a security property.
The base image ships a machine ID, and it is the same one in every copy: every
machine built from one configuration would answer to the same name on a DHCP
lease, in a journal, and to anything else that asks systemd who this machine is.

An empty `/etc/machine-id` is also what makes the first boot *be* one.
`ConditionFirstBoot=yes` is how a unit says "only on a machine that has never
run", and the answer comes from this file. The unit that makes the machine's SSH
host keys was one of those, so an image that inherited a machine ID was an image
whose `sshd` could not start — which is how this was found. That unit now asks
whether the keys are there instead ([ssh](ssh.md)); the units Debian's packages
ship still ask about the first boot.

`/etc/atomos/target` goes through [system-file](system-file.md) as a value — a
single word read by this project's own first boot, with no header. The empty
`/etc/machine-id` is the one write here that does not: systemd ships it `0444`,
and a system file is `0644` with no argument to say otherwise.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `identity:image_id` | L1 | `/usr/lib/os-release` contains `IMAGE_ID=<name>` | The operating system's own statement of what it is names this build — `os-release` is read as written by every tool that asks. Level one, because it is the module's own file read back: the tool that would report it otherwise, `hostnamectl`, asks over a bus the image does not have |
| `identity:pretty_name` | L1 | `/usr/lib/os-release` contains `PRETTY_NAME="<description>"`, escaped the way the module writes it | The name a person sees in a boot menu is this one. Derived only with a `description` |
| `target:recorded` | L1 | `/etc/atomos/target` equals the target | That the file says it |
| `target:first_boot_runs_once` | L2 | `systemctl cat atomos-first-boot.service` — the unit as systemd loaded it — has a `ConditionPathExists=` line (or, where the first boot is not remembered, has none) | Whether first boot is remembered. Not built yet: the unit is part of the first-boot phase |

Whether the first boot is remembered follows from the configuration, not the
delivery (Q-114): a machine with a storage pool has somewhere to remember it and
does, one without — an installation, a virtual machine or a network-booted
machine — repeats it at every boot
([the schema](../schema/README.md#pools-decide-what-the-first-boot-remembers)).

The module's own tests (`crates/atomos-modules/tests/identity.rs`) are L1 and
assert the parts no claim reaches: the distribution's lines are kept, a
description replaces Debian's `PRETTY_NAME` rather than adding a second one,
every `identity:` claim is a line the module actually writes, the machine ID the
base image shipped is emptied and keeps mode `0444`, one a package made inside
the sandbox does not survive, and changing `target` changes the step's cache
key — a step served from the cache with the previous answer would tell the
first boot the wrong thing.

## Pitfalls

**`name` is narrow on purpose.** It reaches `os-release` and the cache chain
unquoted, so uppercase, hyphens, spaces and punctuation are refused:

```yaml refused name
schema: 2
name: Office-Gateway
```

Renaming a build changes this step's inputs, so it runs again, and so does
every step after it.

**`description` is one line.** It becomes a line of `os-release`, so a line
break, a tab or any other control character is refused rather than written;
a line break would end the value and start a line its readers take for a key
of its own. Everything printable is fine: the four characters a shell reads
differently — `\`, `"`, `$` and the backtick — are escaped, as the file's
specification asks, so the name a person sees is the one that was written.

```yaml refused description
schema: 2
name: gw
description: "Gateway\nsecond floor"
```

**No description, no name of your own in the boot menu.** Without one, the
distribution's `PRETTY_NAME` stays — a boot menu with an empty entry would be
worse than one naming Debian — and the image identifies itself only through
`IMAGE_ID`.

**`target` is a closed list.** `installation`, `network_boot` or `vm`; anything
else is refused when the file is read:

```yaml refused syntax
schema: 2
name: gw
target: live
```

## Example

The minimum. `IMAGE_ID=gw`, Debian's `PRETTY_NAME`, and `installation` in
`/etc/atomos/target`:

```yaml
schema: 2
name: gw
```

An image fetched by the firmware on every boot, with a name a person can read:

```yaml
schema: 2
name: lobby_kiosk
system:
  hostname: kiosk01
description: Display in the entrance hall, booted over the network
target: network_boot
```

A virtual machine built as its own disk. With no storage pool it has nowhere to
remember its first boot, and says so when it is built:

```yaml
schema: 2
name: runner
description: A pipeline runner
target: vm
```

## See also

- [hostname](hostname.md) — the other name, defaulted from the same `name`
- [ssh](ssh.md) — the host keys, which once depended on the machine ID being empty
- [apt](apt.md) — which empties the machine ID again after every install
- [system-file](system-file.md) — the rule `os-release` is the exception to
- [The first boot](../planning/the-first-boot.md) — what `/etc/atomos/target` is written for
