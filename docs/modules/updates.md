# updates

## Summary

A machine on a disk holds two slots ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)): the system
it runs in one, the other empty or holding the version before. This module
writes what puts a new version into the other slot and what decides whether
it stays.

An update is three files, each named for its version -- the moment its
system was packed, `20261209T0130Z` ([Q-325](../QUESTIONS.md)) -- and the
partitions its root hash names (`atomos_image::disk::Update`):

| File | What it is |
| --- | --- |
| `atomos_<version>_<UUID>.root.raw` | the system, the build's `<name>.root.raw` |
| `atomos_<version>_<UUID>.root-verity.raw` | its verity partition, the build's `<name>.root-verity.raw` |
| `atomos_<version>.efi` | the UKI that starts it, the build's `<name>.efi` |

`systemd-sysupdate` writes the system and its verity partition into the slot
whose partitions are `_empty` or hold the older version, names them
`atomos_<version>` and `atomos_<version>_verity`, and gives them the UUIDs in
the files' names; and the UKI onto the ESP as
`EFI/Linux/atomos_<version>+3-0.efi`. The running version is never written
over, and two versions are kept, as there are two slots.

systemd-boot starts the newest version, a try counted off its name at each
start. Once the boot is complete with no unit failed, `systemd-bless-boot`
takes the count off and the version stays. A version whose three tries all
end before that is started last, and the machine starts the one before
again.

Every machine gets it, `installation` and `vm` alike: every one reads its
system from a slot (decision 0063).

## Parameters

None. Nothing in the configuration addresses this module: a machine on a
disk that cannot be updated, or whose update cannot fall back, is not one this
project builds.

**Where an update is taken from** is decided by [Q-406](../QUESTIONS.md),
open. Until then it is a directory on the machine, `/var/lib/atomos/update`,
root's alone: an administrator puts the three files there and starts
`atomos-update.service`, which runs `systemd-sysupdate --reboot update` --
nothing where nothing there is newer than what runs, and otherwise the update
written and the machine restarted into it.

**No source is trusted for a version check until Q-406 is answered.** Nothing
yet checks an update's signature, who signed it, or the TPM's minimum version
([Q-383](../QUESTIONS.md)); Secure Boot and dm-verity hold a version to what
its build signed, not to whether it may run here. So no source is offered
that anyone without root could fill: no medium is mounted when it appears,
and nothing is fetched.

## Prerequisites

- The disk's two slots and its ESP, which every build of a machine on a disk
  lays out and `atomos install` writes.
- `atomos-init`, which writes the version the machine runs into
  `/etc/os-release` as `IMAGE_VERSION=` from the name of the slot it booted
  from, points `/run/systemd/volatile-root` at that slot's partition, and
  mounts the ESP at `/efi` ([atomos-init](../boot/atomos-init.md)).
- systemd-boot at the ESP's fallback path, which the build writes beside the
  image as `<name>.loader.efi`, signed as the UKI is.

It installs `systemd-boot` -- `systemd-bless-boot` and the check that holds it
back -- and `systemd-container`, which is where Debian ships
`systemd-sysupdate`, through [apt](apt.md), and writes through
[system-file](system-file.md).

## Declared ports

None. The update service has no network at all (`PrivateNetwork=yes`): what
it reads is on the machine.

## Hardening

What it writes, below the header every system file carries:

| File | What it says |
| --- | --- |
| `/etc/sysupdate.d/50-system.transfer` | From `atomos_@v_@u.root.raw` in `/var/lib/atomos/update` to a partition of the root's type named `atomos_@v`, at most two |
| `/etc/sysupdate.d/60-verity.transfer` | From `atomos_@v_@u.root-verity.raw` to a partition of the root's verity type named `atomos_@v_verity` |
| `/etc/sysupdate.d/70-uki.transfer` | From `atomos_@v.efi` to `EFI/Linux/atomos_@v+@l-@d.efi` on the ESP, three tries left, none done |
| `/etc/systemd/system/atomos-update.service` | `systemd-sysupdate --reboot update`, where `/var/lib/atomos/update` holds anything; no network, no home, no new privileges. Started by an administrator, never by itself |

Each transfer protects the running version (`ProtectVersion=%A`, the
`IMAGE_VERSION` `atomos-init` wrote). The one link: `boot-complete.target`
requires `systemd-boot-check-no-failures.service`, so that a version with a
failed unit is never marked good.

What an update brings is held as any disk is: Secure Boot holds the UKI, and
the UKI's signed command line holds the system to its root hash. A file
changed on the way is a version that never starts, and the machine falls
back. An update older than what runs is not newer, and is not applied.

What the packages' scripts enable and this module does not want stays off
(Q-398): `systemd-boot-update.service`, which would put the package's
unsigned systemd-boot over the build's signed one; `systemd-sysupdate.timer`
and `systemd-sysupdate-reboot.timer`, which would ask a source the machine
has none of; and `machines.target`.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `updates:slot` | L2 | `IMAGE_VERSION` in `/etc/os-release` is the `PARTNAME` of the partition the command line reads the system from, after `atomos_`, and `/run/systemd/volatile-root` points at that partition's numbers | The machine says which version it runs, and an update finds the disk and leaves the running slot alone. Broken by moving the link aside |
| `updates:blessed` | L3 | `systemd-bless-boot status` says `good` -- or `clean`, for a version nothing counted -- waiting up to two minutes for the boot to complete (under `timeout`, which the daemon waits out), and the version's UKI lies under its own name, uncounted, on the ESP at `/efi`. Where it does not hold it says what it found: no `IMAGE_VERSION`, a boot still counted with the units that failed, a boot marked bad, the program failing, or what `EFI/Linux/` holds instead | The version booted stays. Broken by renaming its UKI as one with no tries left |

The golden case `updates/on-a-disk` holds every file and link. The stage-3 acceptance tests, on the
laptop (`acceptance::slots`):

- **An update into the other slot starts and is marked good**: a machine on
  a disk, a second build's update on a medium beside it, which the test
  image alone mounts at `/var/lib/atomos/update` and applies -- the test
  stands for the administrator (`deliver::tested_handed_an_update`); the machine writes it
  into slot B and restarts, the newer version starts, both claims hold, and
  the medium left in applies nothing again.
- **An update that never starts falls back**: the update's system spoiled
  past its parity; each of its three starts stops in the init and is reset,
  and then the version before starts, still marked good.

There is no oracle beside the claims: `systemd-sysupdate`, systemd-boot and
`systemd-bless-boot` read what it writes on the running machine alone.

## Pitfalls

**Two builds in one minute are one version.** A version is a minute; the
second is not newer, and an update of it applies nothing.

**A version that starts and has a failed unit is not kept.** That is the
point; a unit that fails on every machine -- a service whose device is not
there -- makes every update fall back. The claim `updates:blessed` says so on
the first version already.

**Nothing resets a machine that hangs.** A version that stops in the init
waits at its message; the count goes down at the next start, by a watchdog, a
person or a power cut.

**Root decides what a version is, for now.** Whoever is root can put any
version a build signed into `/var/lib/atomos/update`; nothing checks that it
is newer than the TPM's minimum or that its signer may update this machine,
until [Q-406](../QUESTIONS.md) and Q-383 are built.

## Example

None to write: every machine on a disk has it. To update one, put the files of
the newer build onto it and start the service:

```
scp gw.root.raw     root@gw:/var/lib/atomos/update/atomos_20261210T0800Z_<UUID>.root.raw
scp gw.root-verity.raw root@gw:/var/lib/atomos/update/atomos_20261210T0800Z_<UUID>.root-verity.raw
scp gw.efi          root@gw:/var/lib/atomos/update/atomos_20261210T0800Z.efi
ssh root@gw systemctl start atomos-update.service
```

The UUIDs are the halves of the root hash on the UKI's command line, its
`systemd.verity_root_data=` and `systemd.verity_root_hash=`.

## See also

- [Decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md) -- the slots, dm-verity and the boot counting
- [atomos-init](../boot/atomos-init.md) -- the version and the slot the running machine is told
- [The installer](../planning/the-installer.md) -- slot A written, and the slots beside another system
- [Q-406](../QUESTIONS.md) -- where an update is taken from for good
