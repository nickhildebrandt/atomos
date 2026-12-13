# The installer, in the order it can be built

25 September 2026 · decomposition, not a decision

> **Changed 2026-12-13** (Q-404, Q-405, [decision
> 0063](../decisions/0063-one-machine-type.md)): the installer image is built
> like any atomos system -- slots, verity, TPM, Secure Boot -- with the
> installer role on top, and no machine boots over the network, so the
> PXE-booted case below is gone. Every boot disk is 20 GB at least
> ([the requirements](../requirements.md)).

The owner's answer to [Q-038](../QUESTIONS.md) asks for an installer that can
do three things nothing here can do yet: **assign hardware**, **reconfigure a
machine that already exists**, and **take over a data pool that is already
there**. It also says the last two are a large feature, to be cut into steps
and interlocked with the storage block.

This page is that cut. It decides nothing that is the owner's to decide; where
a step needs an answer first, the answer it needs is named.

## What the installer is for

An image describes a *system*. It does not describe **which socket**, **which
disk** and **which machine** — those are hardware, and hardware is assigned
against the machine in front of you (Q-034). The installer is the one place
that assignment happens, and the settings file it writes is the one place it is
recorded.

Three jobs, and they are not the same job:

| | What it decides | When |
| --- | --- | --- |
| **Install** | Every binding, from nothing | A machine that has never run this |
| **Update** | Nothing. The UKI is replaced and every binding stays | The ordinary case, and it must stay ordinary |
| **Reconfigure** | Some bindings again, deliberately | A new network card, a changed MAC, a disk swapped, a pool to adopt |

The second is what happens by default when an image arrives. The third is
**never automatic** — it is asked for, out loud, by somebody who meant it.

## What it writes, and what reads it

One settings file on the machine, outside the image, holding exactly the things
the image cannot know:

- **Network**: for each logical network, the physical port it is on and whether
  it is tagged with that network's VLAN id or untagged. The port is named by
  its MAC address, and the mechanism is systemd's own: a `.link` file with
  `[Match] MACAddress=` and `[Link] Name=`, applied by `systemd-udevd` at every
  boot. No daemon of ours, no runtime logic, no naming scheme to defend —
  `enp3s0` becomes `private` before anything else looks.
- **Storage**: which disks make up which pool, by serial number, and which pool
  is the one being adopted rather than created.
- **The vault's sealing**, where the image says it opens by the TPM: the
  installer seals the key to this machine's boot PCRs. Which way the vault
  opens is the image's, in its `vault.unlock` (Q-123), and not recorded here.

NetworkManager's keyfiles then hang off the **logical** name — and how much of
each keyfile the image can hold is [the network phase](the-network-phase.md).

## The steps

Each step is a thing that can be built, tested and shipped without the next one
existing. The order is the order the dependencies fall in, not a priority.

### 1. The settings file — the format, and nothing that uses it · **built**

A file on the machine that holds the bindings, with a parser and a writer:
[`atomos-settings`](../settings.md). It is its own crate because three
sides read it and do not know each other, and the tool that writes it is a
second crate because a terminal interface in the same crate as a file format is
a crate nobody can test (Q-054).

What it refuses is the part that matters: a name the kernel would not take, a
port that is not a hardware address, two untagged networks on one socket, one
disk in two pools.

### 2. The storage block — pools, subvolumes, what mounts where

The schema half exists and is checked, and **the image's half is built**: the
[`storage`](../modules/storage.md) module installs `btrfs-progs` and writes a
mount unit per subvolume, found by the pool's label, failing within ten seconds
when the pool is not there (Q-061). Since decision 0054 the pools are ZFS's,
and every machine creates its own at its first start (Q-370) on the
partitions the build -- a virtual machine's -- or the installer marked as
their members: what the installer does for a pool is mark *n* disks, which
the settings file names.

Interlocks with step 1 by construction: the pool's shape comes from the image,
its disks from the settings.

**Needs first:** step 1. **Answers the seven `storage:` claims** that the
daemon reports as failed today.

### 3. First boot — the two things that are left

Master prompt section 25 leaves exactly two: empty data areas, and machine-own
keys. Both need somewhere to put them, which is step 2. The SSH host key lands
in the vault's runtime half on the first pool — built, and proven on a virtual
machine, whose pool the build makes ([decision
0033](../decisions/0033-the-runtime-vault.md)); an installation's follows as
soon as its pool exists. What is left is the installer's half of the machine
id: `atomos-init` reads it from the ESP the machine booted from, and makes one
there where there is none, which is built; the installer writes the same ID to
every ESP when it makes the pool, since the firmware may boot any of them
([Q-130](decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp)) —
written up as [the first boot](the-first-boot.md).

**Needs first:** step 2.

### 4. The network profiles — and it is not one line

NetworkManager keyfiles for every declared network. This step turned out to be
larger than the sentence above it, and it has its own design:
[the network phase](the-network-phase.md).

What changed: a profile is not missing *one* line. Whether a network is the
port renamed or a VLAN device on top of it decides the connection's **type** as
well as its `parent`, and both come from the wiring — so the image cannot hold
a finished keyfile at all. Who assembles them, from the image's declarations
plus this settings file, is [Q-052](../QUESTIONS.md).

What is built already: the backend itself — the package, the service, the
keyfile plugin and never a connection nobody declared. The writer that turns a
declaration into a keyfile has an oracle waiting for it, `nmcli --offline`,
which needs neither root nor a daemon.

**Needs first:** Q-052. **Answers the six `networks:` claims** the daemon
reports as failed today.

### 5. The installer itself — install

A program that runs on the machine, shows what it found, asks the operator to
assign each network to a port and each pool to disks, writes the settings file,
the `.link` files **and the network keyfile that carries the binding** — a
keyfile of its own that `NetworkManager` loads beside the ones in the image,
rather than a patch into one of them (Q-052). Then it hands over to the first
boot. The **install** case only: a machine with nothing on it.

Two rules it is built against from the start. Everything it writes, it
**confirms live** before it says it is done (§7) — the network comes up and
carries traffic, the disks are the ones it thinks they are. And everything it
can do is reachable **without it**, through `atomos` with a settings file, so
that a pipeline can do the same work ([the live image](the-live-image.md)).

The hostname is one of the things it always asks for, and there is deliberately
no option to take it from DHCP: only a PXE-booted machine, which has no
installer, gets its name that way.

**It refuses a disk that is too small** (Q-070), before it writes anything. Every
disk in a pool gets an ESP (decision 0003), so a disk must hold the ESP and the
UKI on it, and what a pool is for must have room after that: at least the
128 MiB btrfs needs to make a filesystem (the same floor a VM's partition has,
`MINIMUM_POOL`), and at least what the image says it needs. The check is the
installer's because only it has the disks in front of it — a build does not know
them — and the refusal names the disk, its size and what it would have to hold.
It is a pure function of the sizes, so it is tested without a disk and reused by
the command-line path that does the same work without the installer. **Built**:
`atomos_image::disk::fits`, laid out as a disk is laid out -- the partition table
and its backup, the ESP of 1 GiB and the two slots for the system of 8 GiB with
256 MiB of verity each ([Q-403](../QUESTIONS.md#settled), [decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)), the pool's
partition -- and what a disk holds and would have to said when it does not. A
boot disk is 17.5 GiB at least, and a disk of a pool that and the pool's floor.

### A disk that already holds other systems

A disk wholly given to atomos gets the plain layout: ESP, system A, verity A,
system B, verity B, the pools. A disk that holds another system -- Windows
beside it, or atomos's own data from before -- is **never laid out whole**
(decision 0061). What the installer may do there is closed, and checkable:

- **The ESP is shared.** One of 1 GiB or more is taken as it is; atomos
  writes only its own files on it, under `EFI/atomos/`, and the fallback
  path `EFI/BOOT/BOOTX64.EFI` only where atomos already owns it. A disk whose
  ESP is smaller is refused: making one would mean moving another system's
  partitions.
- **The slots go into free space**, the first stretch that holds all four
  (16.5 GiB), **or into room made at the end of a partition of atomos's
  own**: its filesystem shrunk online first, by the slots' size, and only
  where what it holds and a margin stay -- a tenth of what it holds, never
  less than 4 GiB. That is an installer step of its own, *make room at the
  end of an atomos-owned data partition*, confirmed as every step is: the
  filesystem's own size read back before the table is changed.
- **A foreign partition is never moved, shrunk, resized, deleted or
  written.** A disk with no room is refused, naming what the slots need. The
  firmware's boot order may change; another system's entries stay.

Where the slots go is a pure function of the table the installer found and
what each partition of atomos's holds: `atomos_image::disk::beside`,
**built**, its refusals tested (no ESP of a gibibyte, a foreign partition,
one of atomos's too full to give the room up).

**Built: `atomos install --beside <disk>`** (roadmap M8.15), from the
command line, into free space:

```text
atomos install <machine> --settings <file> --beside <disk> [--yes]
```

1. **Before the build**, every refusal: a configuration with a pool (its
   members are disks of its own: install it with `--disk`); a partition
   rather than the disk, or a disk of sectors other than 512 bytes; a table
   that is no GPT, fails a checksum, is laid out as no common tool lays one
   out, or whose backup at the disk's end does not agree with it
   (`atomos_image::gpt::read`, `Found::backed_by`); no ESP of 1 GiB or more;
   no free stretch of the slots' 16.5 GiB -- naming what they need and the
   largest stretch there is; an ESP that is mounted; and, for a device, no
   person there to confirm without `--yes`.
2. **What will be written, said in full** -- the four partitions, where in
   the free space; the files on the ESP; every other partition, untouched --
   and, on a device, confirmed by typing the machine's name, as every
   installation is.
3. **Written**: slot A's system and verity partition, then the table with
   the four entries in its free entries -- slot A under the UUIDs its root
   hash names, slot B `_empty` -- every entry it held byte for byte
   (`Found::with`), then atomos's files on the shared ESP
   (`atomos_image::esp::Shared`, FAT32 written in place, long names
   beside aliases of their own): systemd-boot, signed, as
   `EFI/atomos/atomos.efi`, the UKI under its version as
   `EFI/Linux/atomos_<version>.efi`, where systemd-boot finds it and an
   update puts the next (decision 0061), the settings, and a machine ID
   where the ESP holds none -- one it holds is kept. The fallback path
   `EFI/BOOT/BOOTX64.EFI` is written only where atomos owns it already --
   a UKI there carries atomos's `.claims` section, or it is the systemd-boot
   atomos put under its own directory -- and what it held is kept as
   `EFI/atomos/previous.efi`; another system's is left, and the summary
   says a boot entry has to name `EFI/atomos/atomos.efi`.
4. **Read back**: the table, every partition it held as it was and the four
   added; slot A byte for byte; the UKI and the boot loader on the ESP.

The kernel learns of the four partitions at the next start: the disk's
other partitions may be in use, so its table is not read again while it
runs. Its tests stand a file for the disk -- an ESP of another system's,
a partition of its own whose bytes are compared before and after, free
space -- and the oracles hold the edited table to `sfdisk --verify` and
`sfdisk --dump`, and the written ESP to `fsck.fat` and `mtype`, on a table
sfdisk wrote and an ESP mkfs.fat made; the stage-3 acceptance test installs
beside a disk holding another system's ESP and filesystem, compares that
filesystem's bytes after the installation and after the machine started,
and asks every claim of the machine (`acceptance::slots`). Still to come:
room made at the end of a partition of atomos's own (online shrinking), and
a UEFI boot entry written where atomos does not own the fallback path.

**The test laptop, converted once** (roadmap M8.16, by QA, once the slots
are mounted at boot). Windows is on `nvme0n1` and is not touched -- not its
partitions, not its ESP, not its boot entry. atomos's disk is `sda`, a USB
SanDisk SSD of 931.5 GiB: `sda1` a 2 GiB FAT ESP labelled `ESP`, with
`EFI/BOOT/BOOTX64.EFI`, `EFI/atomos/previous.efi` and
`EFI/atomos/machine.id`; `sda2` btrfs `atomos-work`, 929.5 GiB to the disk's
end, at `/srv/work`, 121 GiB used. The steps, on the running laptop:

1. Read `sda`'s table and `atomos-work`'s use; `disk::beside` places the
   slots at the end of `sda2` -- the ESP kept, nothing free to take.
2. Check the shrink is safe: `atomos-work` keeps 913 GiB and holds 121 GiB,
   far above what it holds and its margin (12.1 GiB).
3. By hand, as the online shrink is not built: shrink the filesystem
   first, `btrfs filesystem resize -16897m /srv/work` -- the slots' 16.5
   GiB and the mebibyte the alignment may take -- read its new size back,
   and shrink `sda2`'s partition to it, its start unchanged, leaving free
   space at the disk's end.
4. `atomos install <laptop> --settings <file> --beside /dev/sda`, with
   `sda1` unmounted: the four partitions made in that free space -- system
   A, verity A, system B, verity B, of the Discoverable Partitions
   Specification's types, B named `_empty` -- slot A written from
   `<name>.root.raw` and `<name>.root-verity.raw` of the build, onto the
   partitions whose UUIDs the root hash names.
5. On `sda1`, by the same command: systemd-boot as `EFI/atomos/atomos.efi`
   and the UKI as `EFI/Linux/atomos_<version>.efi`, and the fallback
   `EFI/BOOT/BOOTX64.EFI` atomos already owns there written with
   systemd-boot, the UKI it held kept as `EFI/atomos/previous.efi`, the
   machine ID kept;
   the USB boot entry (`Boot0003`) stays first.
6. Reboot, so that the kernel reads the new table.
7. Boot it; `atomos test` asks that the root is mounted through verity from
   slot A and that its root hash is the UKI's.

**It checks that a wireless card works** when the image joins a wireless
network (the owner, with Q-096). The configuration only says the machine has
one — `wifi` under `drivers`, without which a `wlan` block is refused — and only
the installer has the machine in front of it: a card is there, the firmware
loads, and it sees networks. Where it does not, the operator is told at least,
before the installer is done — not first at boot, when the network does not
come up.

**Needs first:** steps 1, 2 and 4.

### 5a. The command-line path — `atomos install --settings` · **built, one disk a pool**

What the screens do, for a machine whose wiring is known in advance (Q-139),
and the first thing of step 5 to be built, as everything the screens do has to
be possible without them:

```text
atomos install <configuration> --settings <file> [--yes]
```

1. **Built as `atomos build --settings` builds**: the image bound to this one
   machine -- its networks to its sockets -- as a virtual machine's and a
   network-booted one's already are (Q-052).
2. **Its disks found by their serials**, as the settings file names them,
   pool by pool, under `/dev/disk/by-id`; a serial no disk has, or two disks
   with one, refused before anything is written. `--disk <serial>=<path>`
   names one where it is not attached -- a file a pipeline writes for a disk
   it does not have, and the files the tests write.
3. **Each disk held to what it must hold** ([`fits`](#5-the-installer-itself--install),
   Q-070) and **said by name** -- vendor, model, size, serial -- and the
   machine's name typed out, or `--yes`, as `atomos write-image` asks.
4. **Each disk written as a virtual machine's disk is**, by atomos's own
   writers: the partition table, an ESP with the UKI, a copy of the settings
   and the machine's ID -- the same on every disk, as the firmware may start
   any of them (Q-130) -- the two slots, empty until the installer writes the
   system into them (M8.15; the UKI still carries it), and the pool's
   partition, the rest of the disk, empty and marked as the pool's `n`th
   member: atomos's own GPT type, named `<pool>:<n>`. The machine creates the
   pool on its members at its first start (Q-370), every disk the pool
   declares, never the installer.
5. **Confirmed**, as everything the installer writes is (§7): each disk read
   back, its partition table and its ESP's files held to what was written.

Where it runs is the operator's: on the machine itself, booted from
[the live image](the-live-image.md), or on any machine the disks are attached
to. Tested as it is meant to be used, on files standing for the disks,
booted after: `atomos test` of what it wrote.

### 6. Update — and the rule that it changes nothing

An image arrives, written into the other slot and started under boot
counting ([updates](../modules/updates.md), decision 0061), and every
binding stays. This step is mostly
a *refusal*: the update path must not touch the settings file, and the test
that matters is a machine that comes back with the same ports, the same pool and
the same vault after its image was replaced.

**Needs first:** step 5.

### 7. Reconfigure — asked for, never assumed

The same interface as step 5, entered deliberately on a machine that already
has settings: re-assign a port because a card was replaced or a MAC changed,
swap a disk, or **adopt** a pool that is already there rather than creating
one.

Three things make this its own step rather than a flag on step 5:

- **Adoption is not creation.** The installer has to recognise a pool it did
  not make, satisfy itself that it is the right one, and leave every byte in it
  alone. That is a different set of refusals from "make a pool here".
- **A changed binding has to be complete.** Half a re-assignment — a network
  moved to a port that another network still claims — is a machine that boots
  without a network, and the check belongs in the installer where it can be
  answered rather than at the next boot where it cannot.
- **It must be impossible to enter by accident.** An update that silently
  offered to reconfigure would be an update people stop applying.

**Needs first:** step 6, and a decision about what "the right pool" means —
a label, a UUID recorded in the settings file, or the operator looking at it and
saying yes.

## What this cut deliberately does not do

- It does not build the installer's interface, which is decided: one screen
  per decision, networks given their sockets by plugging the cable in or chosen
  from a list, and `atomos install --settings <file>` beside the screens
  ([Q-139](decided.md#q-139--the-installer)).
- It does not decide where the settings file lives, which is a storage question
  and therefore step 2's.
- It does not touch the live installer image (master prompt section 17), which
  is how the installer *arrives* rather than what it does.
