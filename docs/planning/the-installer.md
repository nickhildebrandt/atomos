# The installer, in the order it can be built

25 September 2026 · decomposition, not a decision

> **Superseded 2026-12-28** (roadmap M8.24's share of this page, carried by
> M14.62): this decomposition is history. It still describes the live
> image, a btrfs of 128 MiB, a boot disk of "20 GB" beside "17.5 GiB" and a
> hostname always asked, which [Q-370 as amended](../QUESTIONS.md#settled)
> (no live image, no separate installer image, the pools created by atomos
> Setup), [decision 0054](../decisions/0054-zfs-the-one-filesystem.md) (ZFS
> the one filesystem), [the requirements](../requirements.md) and Q-273 (a
> class's machines named by derivation) replaced. What holds is atomos
> Setup's rows of the [roadmap](roadmap/README.md) (M8.24, M8.29 to M8.32),
> [decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md),
> [atomos Setup's module page](../modules/setup.md), [the
> disks](../output/disks.md) and the manual's page of how a machine is
> installed (`manual/src/concepts/how-a-machine-is-installed.md`), in the
> words of the terminology (`manual/terminology.yaml`): atomos Setup, the
> installation medium, a disk, erase, reinstall, clean installation,
> sanitise, repair and the firmware settings.

> **Changed 2026-12-13** (Q-404, Q-405, [decision
> 0063](../decisions/0063-one-machine-type.md)): the installer image is built
> like any atomos system -- slots, verity, TPM, Secure Boot -- with the
> installer role on top, and no machine boots over the network, so the
> PXE-booted case is gone. Every boot disk is 20 GB at least
> ([the requirements](../requirements.md)).
>
> **Changed 2026-12-18** (the owner, voice, the night of 2026-12-18; Q-370
> amended, read back and confirmed; reconciliation R-39, 2026-12-20): every
> image contains the installer, except the images of atomos's own VMs, and
> there is no separate installer image that wraps an image. atomos Setup, a
> profile of every image's signed UKI, is the installer (roadmap M8.24,
> which absorbed M8.3 and M8.19); the installer creates the pools, on the
> device and with the device's own key, with no separate first-start step
> afterwards; and only boot disks carry an ESP and the slots,
> a pure data disk being a pool member alone. Where this page says the
> machine creates its pools at its first start, or that every disk carries
> an ESP, it describes what is built today and what M8.24 replaces.

The owner's answer to [Q-038](../QUESTIONS.md) asks for an installer that can
do three things nothing here can do yet: **assign hardware**, **reconfigure a
machine that already exists**, and **take over a data pool that is already
there**. It also says the last two are a large feature, to be cut into steps
and interlocked with the pools.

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

- **Network**: for each logical network, the socket it is on and whether
  it is tagged with that network's VLAN id or untagged. The socket is named by
  its permanent MAC address, and the mechanism is systemd's own: a `.link`
  file with `[Match] PermanentMACAddress=` and `[Link] Name=`, applied by
  `systemd-udevd` at every boot. No daemon of ours, no runtime logic, no
  naming scheme to defend — `enp3s0` becomes `private` before anything else looks.
- **Storage**: which disks make up which pool, by serial number, and which pool
  is the one being adopted rather than created.
- **The vault's sealing**, where the image says it opens by the TPM: the
  installer seals the vault's unlock key once, in its final form, on every
  ESP of the boot set, to the image's signed PCR policy -- the public key
  the UKI carries, for PCR 11 -- and to PCR 7 and PCR 12 by the values the
  machine's next start will hold, PCR 12 at noughts, worked out rather than
  read, as the installer's own start does not hold them
  ([decision 0065](../decisions/0065-the-signed-pcr-policy.md),
  [decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
  as amended 2026-12-23), so that every update's image opens it and another
  db, or a command line from outside the image, does not. Nothing on the
  machine seals it again. The keyring opens it before `sysinit.target`, in
  its unit and in the early unit, and nowhere later. Which way the vault
  opens is the image's, in its `vault.unlock` (Q-123), and not recorded
  here.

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
socket that is not a hardware address, two untagged networks on one socket, one
disk in two pools.

### 2. Storage — pools, datasets, what mounts where

The schema half exists and is checked, and **the image's half is built**: the
[`storage`](../modules/storage.md) module writes a mount unit per dataset,
failing within ten seconds when the pool is not there (Q-061). The pools are
ZFS's (decision 0054), and atomos Setup creates them when it installs the
machine (Q-370 as amended, decision 0054 as amended) on the partitions the
build -- a virtual machine's -- or the installer marked as their members:
what the installer does for a pool is mark *n* disks, which the settings
file names.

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
socket renamed or a VLAN device on top of it decides the connection's **type** as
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
assign each network to a socket and each pool to disks, writes the settings file,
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
no option to take it from DHCP: a machine's name is part of what it is
declared to be, never what a network hands it.

**It lays a disk out in the disk's own sectors**, 512 bytes or 4096 (4Kn):
the table counted in them and the ESP's FAT built in them, from one path
([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
The size is what the kernel says of the opened device (`BLKSSZGET`); a disk
that is a file is a disk of 512-byte sectors, or of what `--sector-size`
says. A disk of other sectors, or whose sectors the kernel does not say, is
refused as it is opened, before anything is written ([the
requirements](../requirements.md)).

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
atomos install <machine> --settings <file> --beside <disk> --image dist/<machine>.efi [--yes]
```

1. **Before the build**, every refusal: a configuration with a pool (its
   members are disks of its own: install it with `--disk`); a partition
   rather than the disk, or a disk of sectors other than 512 or 4096 bytes,
   as the kernel says of the opened device (`BLKSSZGET`), or whose sectors it
   does not say; a table read in the disk's own sectors
   that is no GPT, fails a checksum, is laid out as no common tool lays one
   out, or whose backup at the disk's end does not agree with it
   (`atomos_boot_disk::gpt::read`, `Found::backed_by`); no ESP of 1 GiB or more;
   no free stretch of the slots' 16.5 GiB -- naming what they need and the
   largest stretch there is; an ESP that is mounted, or held open by another
   program (its partition's device opened `O_EXCL`, which the kernel refuses
   then); a partition the kernel still knows where the slots go, a table it
   has not read again; and, for a device, no person there to confirm without
   `--yes`. Another partition of the disk may be mounted -- the laptop's
   `/srv/work` is -- as nothing of it is written. The disk is read and
   written past the kernel's page cache (`O_DIRECT`, in whole blocks from
   aligned memory, both as the kernel says for the disk -- `statx`'s
   `STATX_DIOALIGN`; a disk it says no alignment for is refused rather than
   guessed at), and the ESP through its own partition's
   device where the kernel has one: the whole disk's cache, which a mounted
   partition keeps from ever being thrown away, once handed back a FAT and
   a file deleted through a mount of the ESP since.
2. **Before a byte is written, the ESP's room**: the whole change tried in
   memory over the ESP as it is (`atomos_image::medium::Pretend`,
   `Shared::with_room`), counted in clusters -- every new file, every
   directory entry and every cluster a directory grows by -- and refused
   where what it takes at its most is more than the ESP has free, saying
   that and that nothing was written. Where atomos owns the fallback path,
   `previous.efi` is given back first, and what the fallback path held
   becomes it by its clusters, never copied: on the laptop's ESP, 114,309
   clusters free with UKIs of 834 and 797 MB, a new UKI of 834 MB fits --
   it would not without the 797 MB given back.
3. **What will be written, said in full** -- the four partitions, where in
   the free space; the files on the ESP; every other partition, untouched --
   and, on a device, confirmed by typing the machine's name, as every
   installation is.
4. **Written, in an order a failure can be undone from**: slot A's system
   and verity partition, read back; atomos's files on the shared ESP
   (`atomos_fat::edit::Editor`, FAT32 written in place, long names beside
   aliases of their own) under eight-and-three names of their own that
   nothing starts -- the UKI as `EFI/atomos/UKI.NEW`, its system entry as
   `loader/entries/SYSTEM.NEW`, systemd-boot as
   `EFI/atomos/ATOMOS.NEW`, `SETTINGS.NEW`, `MACHINE.NEW` where the ESP
   holds no machine ID (one it holds is kept), and systemd-boot again as
   `EFI/BOOT/BOOTX64.NEW` where atomos owns the fallback path; the table
   with the four entries in its free entries -- named and identified for
   where they lie, `atomos-a`, `atomos-a-verity`, `atomos-b` and
   `atomos-b-verity` ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md)),
   slot A holding the system and slot B left for the first update -- every
   entry it held byte for byte (`Found::with`), read back; then each file
   put in place (`Shared::renamed`) before what starts it: the settings and the
   machine's ID, the UKI under its version as
   `EFI/atomos/atomos_<version>.efi`, where an update puts the next
   (decision 0061), and the system's entry that starts it in
   `loader/entries/` -- no entry of atomos Setup's, as the ESP's
   `loader.conf` is the other system's and no `default` of atomos's keeps
   systemd-boot from starting Setup by itself (roadmap M8.32, until
   06-setuprescue, M8.42) --
   systemd-boot, signed, as
   `EFI/atomos/atomos.efi`, and the fallback path's last. That path is
   atomos's where a UKI there carries atomos's `.claims` section, or it is
   the systemd-boot atomos put under its own directory; what it held
   becomes `EFI/atomos/previous.efi`, by its clusters, and the one that was
   that is given back. A fallback path another system owns is left. Last,
   once the ESP is read back, a UEFI boot entry with no load options names
   `EFI/atomos/atomos.efi` first in the firmware's boot order, whoever owns
   the fallback path (decision 0102): `"atomos"`,
   `<the disk's path>/HD(<n>,GPT,<the ESP's GUID>,<start>,<size>)/File(\EFI\atomos\atomos.efi)`
   -- the disk named from the PCI root bridge down as the firmware names it
   itself (`install::device_path`), where the firmware's own entry for the
   disk confirms that path, as HP's firmware deletes at its next start an
   entry it did not make that starts at the partition; the short form,
   said, where the path cannot be named or is not confirmed -- under the
   number of atomos's own entry that names it there already (never
   another's, the firmware's own among them), or the first
   free `Boot####` (`atomos_image::load_option`, `boot_order`), written
   through efivarfs once everything else reached the disk -- only where
   this machine starts from the disk: its firmware started it from the
   disk's ESP, another of its entries names that ESP, or its root is on the
   disk. Where the fallback path is another system's, a disk this machine
   does not start from, a machine UEFI did not start and variables efivarfs
   does not show are refused before the build, unless
   `--for-another-machine` says the disk is another
   machine's; that one, and a disk that is a file, never touch this
   machine's firmware: the summary names the entry the firmware it starts
   on needs. Under Secure Boot, the firmware's `db` must hold the project's
   db certificate, or the installation is refused before the build with
   the remedy -- enrol it in the firmware's setup, or turn Secure Boot off;
   with Secure Boot off, the summary says so. What every write writes over is kept
   beside the cache first (`atomos_image::medium::Journal`), and a failure
   anywhere puts every byte back, the last first -- the firmware's
   variables with them -- and says what had been written and that it was
   undone. The FAT's information sector keeps its free count and next-free
   hint as the table says, so that `fsck.fat` finds the ESP clean.
5. **Read back**: the table, every partition it held as it was and the four
   added; slot A byte for byte; the UKI and the boot loader on the ESP.

What a cut power leaves, as nothing can undo it: before the files are put
in place, a disk that starts what it did, with slots and files nobody names
-- the next installation writes over both -- and, where atomos owns the
fallback path, without `previous.efi`; while they are, each file the old one
or the new, and at worst clusters nobody's, which `fsck.fat` gives back,
never two entries on one chain.

The kernel learns of the four partitions at the next start, which is all
an installation needs: nothing uses them before the machine starts from
them. The disk's other partitions may be in use, so its table is not read
again while it runs, and telling the kernel of each (`BLKPG`) is an `ioctl`
only `unsafe` code makes, which §3 keeps to `atomos-init`.

Its tests stand a file for the disk -- an ESP of another system's,
a partition of its own whose bytes are compared before and after, free
space -- and the oracles hold the edited table to `sfdisk --verify` and
`sfdisk --dump`, and the written ESP to `fsck.fat` and `mtype`, on a table
sfdisk wrote and an ESP mkfs.fat made; the stage-3 acceptance test installs
beside a disk holding another system's ESP and filesystem, compares that
filesystem's bytes after the installation and after the machine started,
and asks every claim of the machine (`acceptance::slots`). A second, in a
guest where it is root and the disk a block device (`atomos-testkit`'s
`atomos_install_beside_as_root_sees_what_a_mount_of_the_esp_wrote_and_leaves_it_clean`),
writes a file and deletes another through a mount of the ESP's partition,
has a mounted ESP refused with the table's hash unchanged, installs, and
finds both changes kept and `fsck.fat -n` clean -- on OVMF, through the
kernel's own efivarfs, reading atomos's entry back there and in
`BootOrder` first, then starting again and asserting that the entry starts
atomos from the disk. The boot entry's tests write into a directory
standing for efivarfs -- an entry under the first free number, one taken
again, a boot order that is no list refused and the whole installation
undone, a disk that does not settle never named -- and `efibootdump` reads
atomos's entry as it was meant; `atomos test` starts a disk installed so
in firmware carrying the same entry, which the stage-3 test boots on the
test laptop. Still to
come: room made at the end of a partition of atomos's own (online
shrinking).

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
4. `atomos build <laptop> --settings <file> -o dist/laptop` as its owner,
   then as root `atomos install <laptop> --settings <file> --image
   dist/laptop.efi --beside /dev/sda`, with `sda1` unmounted: the four partitions made in that free space -- system
   A, verity A, system B, verity B, of the Discoverable Partitions
   Specification's types, named `atomos-a`, `atomos-a-verity`, `atomos-b`
   and `atomos-b-verity` and identified by GUIDs derived from the disk's --
   slot A written from `<name>.root.raw` and `<name>.root-verity.raw` of
   the build; the root hash names no partition, and `atomos-init` finds the
   slot whose verity partition's top block it is the digest of.
5. On `sda1`, by the same command: systemd-boot as `EFI/atomos/atomos.efi`
   and the UKI as `EFI/atomos/atomos_<version>.efi` with its system entry
   in `loader/entries/` (since 2026-12-28, roadmap M8.32; on the laptop
   then `EFI/Linux/`), and the fallback
   `EFI/BOOT/BOOTX64.EFI` atomos already owns there written with
   systemd-boot, the UKI it held kept as `EFI/atomos/previous.efi`, the
   machine ID kept; and atomos's own boot entry, which hands systemd-boot
   no load options, first in the boot order, before the firmware's entry
   for the USB disk (`Boot0003`), which hands what it starts HP's vendor
   data (decision 0102) -- by the disk's whole path, `PciRoot(0x0)/
   Pci(0x14,0x0)/USB(<port>,0)/HD(...)/File(...)`, which the first start
   after it shows HP's firmware keeps or deletes; deleted, `Boot0003`
   starts systemd-boot, which hands the UKI nothing, and the image's line
   holds all the same.
6. Reboot, so that the kernel reads the new table.
7. Boot it; `atomos test` asks that the root is mounted through verity from
   slot A and that its root hash is the UKI's.

**The laptop's desktop image takes its place** (2026-12-21): how the
desktop, with what is left of the release runner inside it, is installed
beside the runner's slots and replaces them, each step undone where it
fails, is [the laptop's desktop image](the-laptop-desktop.md).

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
atomos build <configuration> --settings <file> -o dist/<name>         # as yourself
atomos install <configuration> --settings <file> --image dist/<name>.efi [--yes]   # as root
```

1. **Built as `atomos build --settings` builds**: the image bound to this one
   machine -- its networks to its sockets -- as a virtual machine's already
   is (Q-052). **Root never builds**: building
   and writing are two privileges -- the project's keys are their owner's,
   and Debian gives root no subordinate ids for the build sandbox -- so the
   owner builds first, and root installs what was built, `--image`, held
   before anything is written to the record beside it (the machine it is of,
   the UKI, `<name>.root.raw` and `<name>.root-verity.raw` each by the
   SHA-256 the record names) and, where the project's keys directory holds
   `secure-boot-db.crt`, its UKI to the db key's Authenticode signature.
   Root without `--image` is refused before anything else, naming both
   steps; an ordinary user may still build and install in one run, onto
   disks that are files.
2. **Its disks found by their serials**, as the settings file names them,
   pool by pool, by each whole disk's serial as udev spells it -- the one
   string the machine's hardware record, atomos Setup and udev's links in
   `/dev/disk/by-id` show (`atomos_hardware::serial`) -- exactly, asked
   for again as the kernel or udev reports a block device, up to 60
   seconds; a serial no disk has, or two disks with one, refused before
   anything is written. Each is measured, and read
   in sysfs, as the device that was opened, by its numbers -- never by the
   name of the link it was reached by. `--disk <serial>=<path>`
   names one where it is not attached -- a file a pipeline writes for a disk
   it does not have, and the files the tests write -- and is held to that
   serial by the rule disks are found by: refused before anything is
   written where the kernel shows another serial as the disk's own;
   identified by a link of udev's where it shows none of the disk's own;
   and otherwise installed as named, said so with every serial shown of it
   -- refused instead under `--yes` where one shows (archreview-r19 R19-7,
   the coordinator's ruling of 2026-12-24).
3. **Each disk held to what it must hold** ([`fits`](#5-the-installer-itself--install),
   Q-070) and **said by name** -- vendor, model, size, serial -- and the
   machine's name typed out, or `--yes` (`atomos installer write` asks the
   device's own name instead, `--yes=<name>` under `--yes`). *Amended
   2026-12-30* (roadmap M8.50; decision 0133 as amended 2026-12-30): no
   longer the installed machine's name whatever the disks hold -- a blank
   device is written without a question, and each device that holds
   anything is asked for by the name of the machine found on it, or its
   serial, through the code atomos Setup asks by
   (`atomos_installer::erasure`); `--yes` still answers in advance, and a
   file standing for a disk is not asked.
4. **Each disk written as a virtual machine's disk is**, by atomos's own
   writers, by its role (decisions 0003 and 0061 as amended 2026-12-20): a
   disk of the boot set gets the partition table, an ESP with the UKI, a
   copy of the settings and the machine's ID -- the same on every disk of
   the set, as the firmware may start any of them (Q-130) -- the two slots,
   slot A holding the system and its verity partition as the build wrote
   them and slot B empty until the first update
   ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)),
   and, where it carries one, the pool's partition after them; every other
   disk its table and the pool's partition alone. A partition is empty and
   marked as the pool's `n`th member, every member of a pool one size (the
   smallest room less a gibibyte): atomos's own GPT type, named
   `<pool>:<n>`. atomos Setup creates the pool on its members when it
   installs the machine, every disk the pool declares (Q-370 as amended,
   [decision 0054](../decisions/0054-zfs-the-one-filesystem.md) as
   amended) -- never the installer that writes the disks.
5. **Confirmed**, as everything the installer writes is (§7): each disk read
   back, its partition table and its ESP's files held to what was written.

Where it runs is the operator's: on the machine itself, as atomos Setup,
which every image carries (roadmap M8.24; there is no live image, decision
0063), or on any machine the disks are attached to. Tested as it is meant
to be used, on files standing for the disks, booted after: `atomos test` of
what it wrote.

### 6. Update — and the rule that it changes nothing

An image arrives, written into the other slot and started under boot
counting ([updates](../modules/updates.md), decision 0061), and every
binding stays. This step is mostly
a *refusal*: the update path must not touch the settings file, and the test
that matters is a machine that comes back with the same sockets, the same pool and
the same vault after its image was replaced.

**Needs first:** step 5.

### 7. Reconfigure — asked for, never assumed

The same interface as step 5, entered deliberately on a machine that already
has settings: re-assign a socket because a card was replaced or a MAC changed,
swap a disk, or **adopt** a pool that is already there rather than creating
one.

Three things make this its own step rather than a flag on step 5:

- **Adoption is not creation.** The installer has to recognise a pool it did
  not make, satisfy itself that it is the right one, and leave every byte in it
  alone. That is a different set of refusals from "make a pool here".
- **A changed binding has to be complete.** Half a re-assignment — a network
  moved to a socket that another network still claims — is a machine that boots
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
