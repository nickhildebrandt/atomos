# 0061 -- The system on partitions of its own, held by dm-verity

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by voice
(Q-403); the sizes, the parity and the shared disk the builder's, from the
numbers below; built in part (see *What is built*) · **Supersedes:**
[0002](0002-efi-size-limit.md) -- the UKI no longer carries the system, so
FAT32's largest file no longer bounds it -- and Q-138's ESP of five
gibibytes and more · **Amended by:** [0063](0063-one-machine-type.md)
(2026-12-13): no machine without a slot -- `network_boot` goes (Q-404) --
and every boot disk at least 20 GB, the stated minimum; by
[0102](0102-the-image-s-own-command-line.md) (2026-12-17): the command line
carried again in the initramfs, where no boot entry replaces it, and
`atomos-init` holding the kernel's to it · **Amends:**
[0054](0054-zfs-the-one-filesystem.md) (the system no longer the squashfs
carried in the UKI and held in memory) · **Paragraphs:** §6, §13, §14a,
§15.12

> **Confirmed 2026-12-13**, by voice: the slot of 8 GiB and the verity
> partition of 256 MiB are the owner's; the ESP stays at 1 GiB, the
> builder's call (see *The sizes are fixed*). **The minimum requirement is
> stated as every boot disk at least 20 GB** -- 17.5 GiB fixed for the
> system, the rest for data ([the requirements](../requirements.md), Q-405).
> F3 is answered: squashfs stays, and EROFS is not pursued
> ([measurement 0092](../measurements/0092-erofs-or-squashfs.md)).

> **Amended 2026-12-25** (roadmap M9.93, REQ-BOOT-207; the laptop round
> r7's finding): **a version is written in small letters**,
> `20261209t0130z`, in its UKI's name, `IMAGE_VERSION` and every record --
> the moment to the minute of Q-325 unchanged, ISO 8601's basic form with
> its designators in small letters, as RFC 3339 (5.6) allows them in its
> profile of ISO 8601. systemd-boot
> 257 folds what it is told to start (`LoaderEntryOneShot`,
> `LoaderEntryDefault`, `loader.conf`'s `default`) to small letters and
> matches it case-sensitively, while the entry of a UKI that counts its
> tries keeps its file name's case (src/boot/boot.c:1362, :1644-1646;
> mended upstream in systemd 263 by 1402519771a4, not in 257's stable
> line): a version on trial written `20261209T0130Z` could never be named
> by a one-shot or a default, only reached by the order of names. One
> spelling, read by `atomos_boot_disk::esp::is_version` alone: a manifest, a
> record or an `IMAGE_VERSION` in capitals is no version (decision 0082),
> while a UKI's file name is read in any case, as FAT holds the same file
> under every case of its name. A machine whose image is of the capital
> form refuses a manifest of the new one and is installed again, not
> updated (decision 0082). The rest of Part 3 stands.

> **Amended 2026-12-20** (reconciliation R-38, R-39; Q-585, Q-508): **the
> layout by role.** The owner, voice, the night of 2026-12-18, rejected the
> boot region on every pool disk -- "it wastes space, and a disk's layout
> must show plainly whether it is a boot disk": boot disks carry the ESP,
> the two slots and their verity, data-only disks are pool members without
> them, and a data-only disk cannot later become a boot disk without
> moving data. The boot set is one to three disks (research
> `storage-design.md` §3, roadmap M19.31). atomos Setup, the installer every
> image carries (Q-370 as amended), is profile `@1` of the UKI with a loader
> entry of its own (roadmap M8.24).

> **Amended 2026-12-23** (Q-325 amended; [decision
> 0078](0078-the-tpm-anchored-minimum-version.md) as amended that day,
> D-20261223-0641-3, roadmap M9.76): **a version is the moment of the
> image's locked inputs, and is inside the image.** The build writes it
> into the image's `/usr/lib/os-release` as `IMAGE_VERSION`, so it is in
> the UKI's signed `.osrel` and in the root dm-verity verifies; the UKI's
> name on the ESP carries the same moment. `/etc/os-release` is the
> image's link to `/usr/lib/os-release`, and `atomos-init` writes nothing
> there: part 3's "Versions" and "The running machine is told of its
> slot" under *What is built* describe what was built before.

> **Amended 2026-12-27** (the coordinator's ruling on block uimmap's
> question, the first of two ways; [decision
> 0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
> SC-20): **PID 1 records the verified layer's device.** Through the
> overlay `/`, a file of the image says, by `fstat(2)`, an anonymous device
> overlayfs makes for its lower layer -- the squashfs under dm-verity.
> Before the handover, while the writable layer is still empty,
> `atomos-init` reads that device of the image's `/usr/lib/os-release`
> through the overlay and writes it, `major:minor`, to
> `/run/atomos/verified-layer` in the new root: a new file of root's, mode
> 0644, in a directory of root's, mode 0755, before systemd starts the
> first unit, which the console says.
> `atomos_syscall_process::mapping::ReadOnlyFile` maps a regular file
> only where its device is the one recorded and,
> after the coordinator's second ruling that day
> (D-20261227-1526-33), only where root alone may write it: its owner
> root, and its mode granting neither its group nor others writing, as
> `fstat(2)` says of the open descriptor -- an access control list that
> grants a named user writing shows in the group's bits, as its mask. An
> image without the record, or a process that cannot read it, reads and
> never maps. No second path to the image's files is opened, and the
> root's layout stays as it is.
>
> **Why a file copied up is no longer read.** The first form of this note
> asked that a file copied up out of the lower layer be read. The claim
> `desktop:fonts/mapped` measured, on a booted desktop the same day, that
> such a file keeps the lower layer's device and its inode (`0:27`, a
> face whose times were set), so the device cannot tell it from the
> image's. But only a process with root's rights over the overlay can
> copy up and change a file of that device, and such a process can
> already change every program and library each process maps: no
> boundary the machine had is crossed. What must stay out is a file a
> lesser user can write or shorten -- and that is what the owner and the
> mode keep out, a copied-up file then being its owner's. So the claim
> now asks that a face copied up by root be mapped, the bytes it held,
> and that, once given to another user, it be read. The one trust left,
> root changing or shortening such a file in place while it is mapped,
> is written in SC-20 and in the mapping's contract: the trust the
> dynamic loader takes for every library, which every writer of atomos's
> own keeps by replacing such files by rename.

## Context

Until now the system was inside the UKI: a squashfs in the initramfs,
unpacked by `atomos-init` behind a loop device. That made one file the whole
machine, signed whole by Secure Boot -- and it made the UKI as large as the
system. A desktop's UKI is 834 MB: below 4 GiB the firmware keeps a copy of
it and systemd's stub one of its initrd, and a machine with 3 GiB below 4
GiB fails one boot in five ([measurement 0089](../measurements/0089-the-memory-a-large-uki-boots-in.md));
from 1 GiB on, OVMF does not load it at all. The ESP had to be sized for
three UKIs half again as large (Q-138), five gibibytes and more. An update
replaced one large file on a FAT32 volume that a power cut can leave half
written, and there was no second version to fall back to that the firmware
would choose by itself.

## Decision

**The system image lies on a raw partition of its own, read-only and
compressed, read through dm-verity. Its root hash is on the signed UKI's
command line, so Secure Boot covers the whole chain: firmware, UKI, root
hash, every block of the system.** The UKI keeps the kernel, a small
initramfs and the command line.

### The layout of every boot disk

| Partition | Type (Discoverable Partitions Specification) | Size | Name |
| --- | --- | --- | --- |
| ESP | EFI System, FAT32 | 1 GiB | `EFI System` |
| System A | Root (x86-64), `4f68bce3-…` | 8 GiB | `atomos-a` |
| Verity A | Root verity (x86-64), `2c7357ed-…` | 256 MiB | `atomos-a-verity` |
| System B | Root (x86-64) | 8 GiB | `atomos-b` |
| Verity B | Root verity (x86-64) | 256 MiB | `atomos-b-verity` |
| Each pool's member | atomos's pool member type (M19.5, Q-370) | the rest | `<pool>:<n>`, empty until the machine creates the pool |

Every boot disk carries identical copies, written by atomos -- copies, not a
RAID. **Changed by [decision 0067](0067-atomos-writes-its-own-updates.md):**
each slot's partitions are named for where they lie and identified by a
GUID derived from the disk's own and that name, once, when the disk is laid
out -- no update writes the table. The root hash on the command line names
no partition: `atomos-init` finds the slot whose verity partition's top
block hashes with the salt to it, on whichever disk it is. (This text first
gave a slot holding a system the UUIDs the specification derives from its
root hash, and an empty one the name `_empty`; renaming them with every
update would give the writer the whole disk, which decision 0067 refuses
it.)

`atomos_image::disk` holds the constants -- `ESP`, `SYSTEM`, `VERITY` and
`BOOT_DISK`, the least a boot disk is without a pool: **17.5 GiB**
(17,922 MiB: 1 GiB of ESP, two slots of 8,448 MiB, a mebibyte of table at
either end). A disk of a pool needs that and the pool's 128 MiB floor.

### The sizes are fixed, and why these

A requirement of the system, never a parameter: every disk of every machine
has room for the largest system atomos builds, and an update never meets a
slot too small. The numbers ([measurement 0092](../measurements/0092-erofs-or-squashfs.md)):

- **The largest plausible system**: a full GNOME desktop (`gnome`, `gdm3`),
  LibreOffice with its German parts and Thunderbird, every firmware package
  of trixie, NVIDIA's driver with the CUDA toolkit, and developer tools
  (GCC, Clang and LLVM, Rust, Go, Python, Node.js, OpenJDK 21, CMake, Meson,
  Git, Valgrind, Docker and Podman) -- 1,810 packages without recommends, as
  atomos installs them: **11.2 GiB installed, 3.5 GiB of `.deb` files**.
  NVIDIA and CUDA are half of it.
- **What that packs to**: the laptop's image packs to 1.40 times its
  packages' `.deb` files with atomos's squashfs writer (757 MiB for 540 MiB
  of packages; 0.345 of their installed size); the largest system so comes to
  **5.0 GiB**. With every recommended package it would be 4,993 MiB of
  `.deb` files and 6.8 GiB; at the most pessimistic ratio of installed size
  to image of the five measured images, the runner's 0.58, 6.5 GiB.
- **The slot: 8 GiB.** 62 % of it for the largest system atomos installs,
  and the pessimistic and the recommended estimates fit too: the margin is
  what Debian's next releases add. (EROFS would have cost 5 to 8 % more with
  zstd, 32 % with lz4hc at 64 KiB clusters; F3 is answered, squashfs stays
  and EROFS is not pursued, 2026-12-13.)
- **The verity partition: 256 MiB.** For a full slot, 2,097,152 blocks of
  4 KiB: the tree is 16,513 blocks (64.5 MiB) and the superblock one; the
  parity at two roots covers image and tree, 8,355 rounds of 253 blocks,
  16,710 blocks (65.3 MiB). 129.8 MiB in all, twice over -- room for more
  roots without a new layout.
- **The ESP: 1 GiB.** A UKI of a kernel, a small initramfs and a command
  line is 40 MB measured (12 MB of kernel, 22.5 MB of Intel's microcode),
  about 150 MB at the plausible worst (a larger kernel, a GPU's firmware in
  the initramfs); an update holds three for a moment, 450 MB, and the ESP's
  atomos files -- machine ID, settings, the db certificate (M8.10) -- are
  under a megabyte. FAT32 itself needs 256 MiB at 4 KiB clusters. 1 GiB
  holds the worst case twice; 512 MiB would leave about 60 MB beside the
  three UKIs of an update at their worst. The builder's call, kept when the
  owner confirmed the slot and the verity partition (2026-12-13).

A system image larger than its slot, or its verity partition larger than
its own, is refused when it is made, before the UKI is, naming both sizes
(`atomos_image::disk::holds`).

### dm-verity, and its parity

The verity partition is what `veritysetup format` writes, byte for byte --
the reference is the oracle (`atomos-image`'s `verity` tests): the
superblock, the tree (format 1, SHA-256 through OpenSSL, 4 KiB blocks, a
32-byte salt derived from the configuration's name, so that a build is
reproducible), and then the **forward error correction**: Reed-Solomon
codes of 255 bytes, 253 of data and **two roots**, interleaved as
cryptsetup and the kernel interleave them, so that one damaged block of
every 253 is repaired rather than refused. `veritytab(5)` documents
`fec-device=`, `fec-offset=` and `fec-roots=`, and
systemd-veritysetup-generator(8) reads `veritytab(5)`'s options from
`systemd.verity_root_options=` -- so FEC is used, through documented
options and no workaround. It costs 0.8 % of the image.

The command line names everything, in systemd's words, so that the signed
command line is the whole truth and the superblock on the disk is believed
for nothing:

```
roothash=<64 hex>
systemd.verity_root_options=superblock=false,format=1,hash=sha256,
  data-block-size=4096,hash-block-size=4096,data-blocks=<n>,hash-offset=4096,
  salt=<64 hex>,fec-offset=<bytes>,fec-roots=2
```

The parity lies on the verity partition, after the tree. The partitions are
the slot's whose top block -- the hash block at `hash-offset` -- hashes with
the salt to the root hash (decision 0067).

(one line, the options without spaces). `atomos-init` is PID 1 in the
initramfs, not systemd: it reads these words and sets the device up itself
through the kernel's documented dm-verity table, `use_fec_from_device`,
`fec_roots`, `fec_blocks` and `fec_start` among them -- the same parameters,
so a later switch to systemd in the initramfs keeps the command line.

### A/B, updates and rollback

An update writes a new version into the slot the machine does not run
from, leaving the partitions' names and identifiers as they are
(`systemd-sysupdate` at first, which named them for the version; atomos's
own writer since [decision 0067](0067-atomos-writes-its-own-updates.md));
the new UKI, carrying the new root hash, goes onto the ESP under
systemd-boot's boot counting (`+3-0` in its name). A new version that does
not reach `boot-complete.target` three times is counted down and the boot
loader starts the other; `systemd-bless-boot` marks it good (Q-383,
roadmap M9.19). This merges M9.1 with this decision. *Amended 2026-12-28* (roadmap M8.32, [decision 0260's amendment](0260-atomos-setup-the-uki-s-second-profile.md#amendment-2026-12-28-setup-reached-by-an-entry-of-its-own)):
the count is in the name of the version's system entry,
`loader/entries/atomos_<version>+3-0.conf`, and the UKI lies once as
`EFI/atomos/atomos_<version>.efi`, whose name never changes.

### A disk that already holds other systems

Never laid out whole (`atomos_image::disk::beside`):

- **The ESP is shared**: one of 1 GiB or more is taken as it is, and atomos
  writes only its own files on it, under `EFI/atomos/`, and the fallback path
  `EFI/BOOT/BOOTX64.EFI` only where atomos already owns it. A disk whose ESP
  is smaller is refused: making one would mean moving another system's
  partitions.
- **The slots go into free space** -- the first stretch that holds all four
  -- **or into room taken from the end of a partition of atomos's own**, an
  installer step that shrinks its filesystem online first and only where
  what it holds and a margin stay: a tenth of what it holds, never less than
  4 GiB (`disk::margin`).
- **A foreign partition is never moved, shrunk, resized, deleted or
  written**, and a disk with no room is refused, naming what the slots need.
  The boot order may change; another system's entries stay.

On a disk wholly given to atomos, the plain layout applies.

## What is built

Part 1, 2026-12-13: the hash tree and the parity (`atomos_image::verity`,
byte for byte as `veritysetup`), the layout with its constants and types,
the shared-disk placement, the build packing the system on its own, holding
it to its verity partition and refusing one too large, the UKI's command
line with the root hash, slot A on every disk a build writes (B empty), and
`<name>.root.raw` and `<name>.root-verity.raw` beside the image, in the
record.

Part 2, 2026-12-13:

- **The system out of the UKI.** The initramfs carries the init, the rescue
  shell and the drivers (`modules`), and no system; `atomos-init`
  finds both partitions by the root hash's GUIDs, loads dm-verity with its
  parity through the device-mapper and mounts the root from it. A UKI is
  about forty megabytes. *(Amended 2026-12-23, roadmap M15.71: one tree of
  modules, `modules/disks` merged into it, chosen from the disks' drivers,
  atomos-init's declarations and the processor's implementations of
  dm-verity's hash (M15.87) as roots with what their `modules.dep` and soft
  dependencies need, and loaded in modprobe's order by the one reader the
  build chose them with.)* *(Amended 2026-12-24, D-20261224-1352: the boot
  image carries no rescue shell any more.)*
- **Gone with it**: decision 0002's FAT32 check (the same number stands as
  the PE format's own, whose offsets are 32-bit), `large-boot-image` and
  measurement 0089's memory rule -- a test machine gets its UKI three times
  and a gibibyte, as Q-289 had it (`testing::plan::memory`).
- **Booted from slot A everywhere**: `atomos test` gives a UKI the system
  its build wrote beside it in slot A of the disk it boots from, the
  build's systemd-boot at the fallback path and the test UKI under
  `EFI/Linux/` *(amended 2026-12-30, roadmap M8.32, setupentrylay: under
  `EFI/ATOMOS/`, started by the version's system entry in
  `loader/entries/` and atomos's `default` in `loader/loader.conf`, as a
  build lays a disk; which entry starts is asked of
  `atomos_image::boot_entries`)*. An image that is a disk -- the prober's among them -- is
  started from that disk itself, beneath a qcow2 overlay that holds its ESP
  written again: every file as it was, the test UKI under the name the
  version the disk starts has there, its boot counter with it *(since
  2026-12-30 the counter in the system entry's name, which is left as it
  is; the UKI's own name counts nothing)*, and the list
  of its pools' members the test's; the table, the ESP's GUID, both slots
  and the pools' partitions the image's own, which QEMU reads read-only
  beneath the overlay. So each machine of a test has one disk, as it has
  once installed: the firmware names the ESP of the disk its slot is on,
  systemd-boot starts and counts the version, `updates:blessed` finds it at
  `/efi`, and no two partitions share a GUID. No machine of a slot is
  started by a UKI at the fallback path. **Corrected 2026-12-14**: a test
  started a disk image from a second disk around its test UKI, which held
  no slot; since decision 0067, `atomos-init` reads the system only from the
  disk whose ESP the firmware names, and refused that machine's slot as
  another's (stage 3 of 46a2735c, confirmed by a boot at 88c6e7ca); the
  prober was started from its UKI at the fallback path, and its
  `updates:blessed` failed. The acceptance tests' harness does the same
  (`acceptance::building::around`), and `atomos install` writes slot A on
  every disk of a machine (a disk of its own; beside other systems stays
  part 3).
- **The claims** of the root -- read through dm-verity, its root hash the
  signed command line's, its parity in use, the slot it was read from the
  one the command line names -- each with its breaker or why it has none
  (`target:root/verified`, `hash`, `parity`, `slot`, in `expectations::delivery`); and the stage-3 tests of a flipped bit, one
  repaired by the parity and too many refused.

**A machine booted over the network** (`target: network_boot`) was Q-404's
interim answer, a UKI that carried its system in its initramfs, mounted
behind a loop device. It is gone (roadmap M20.1-M20.3): there is no network
boot at all ([decision 0063](0063-one-machine-type.md)), and every machine
reads its system from its slot. A command line that names no verified root
stops the boot.

**The hermetic QEMU tests of the test kit** -- kernel, busybox and stub from
trixie's packages -- boot from a slot too, as every machine does: they test
the writers (cpio, squashfs, UKI, the disk) and `atomos-init`'s handover on
a disk with systemd-boot, the system in slot A and its verity partition
beside it. The `modules.dep`, `modules.softdep` and `modules.alias` of the
slot's drivers are derived from each module's own `.modinfo` section -- its
dependencies, soft dependencies and aliases, as the module declares them
and `depmod` reads them -- rather than written by hand: no second truth
about Debian's kernel. *(Amended 2026-12-13, roadmap M20.1; the soft
dependencies 2026-12-23, roadmap M15.71.)*

**Boot counting.** Part 1's ESP has no boot loader: the firmware starts the
UKI at the fallback path, `EFI/BOOT/BOOTX64.EFI`, and nothing counts a boot
or chooses between slots. The counting is systemd-boot's automatic boot
assessment, as decided above: systemd-boot becomes the program at the
fallback path -- Debian's `systemd-bootx64.efi`, from `systemd-boot-efi`,
which every image installs already for the stub, signed with the db key as
the UKI is -- and each version's UKI lies under `EFI/Linux/` as
`atomos_<version>+3-0.efi`; systemd-boot counts a try down at every start,
`systemd-bless-boot.service` takes the counter off once `boot-complete.target`
is reached, and an entry with no tries left is started last. *(Amended
2026-12-28: a version's system entry, `loader/entries/atomos_<version>+3-0.conf`,
is what is counted; the UKI lies once under `EFI/atomos/`, roadmap M8.32.)* The UEFI boot
manager's `BootNext`, which would count one try with no loader at all, needs
a boot entry per version written by the running system, which a virtual
machine's firmware forgets with its variables. Built with part 3, below.

Part 3, the installer beside other systems, 2026-12-13: `atomos install
--beside <disk>` writes the slots into a disk's free space -- slot A the
system under its root hash's UUIDs, slot B `_empty` -- adding their four
entries to the table it finds, every entry it held kept byte for byte
(`atomos_boot_disk::gpt::read`, `Found::with`), and atomos's files onto the ESP
it shares, FAT32 written in place (`atomos_boot_disk::esp::shared`): the UKI as
`EFI/atomos/atomos.efi`, the settings, the machine ID where there is none;
the fallback path only where a UKI of atomos's is there already, which is
kept as `EFI/atomos/previous.efi`. A configuration with a pool is refused
there -- its members are disks of its own -- and so is a mounted ESP, a
table whose backup disagrees and a disk without room, naming the slots'
size and the largest free stretch. Room made at the end of a partition of
atomos's own is still to come.

Part 3, a boot entry where the fallback path is another system's,
2026-12-15: where the fallback path of the shared ESP holds no UKI of
atomos's and not the systemd-boot atomos put under its own directory
(`atomos_image::disk::owns_the_fallback`, the one rule the installer and
`atomos test` decide by), the firmware starts atomos only by a UEFI boot
entry. `atomos install --beside` writes one -- an `EFI_LOAD_OPTION`
(UEFI 2.11, section 3.1.3, *Load Options*; *amended 2026-12-30*, boottexts:
the edition cited was 2.10) as `efibootmgr` writes an entry, `"atomos"`,
active,
`HD(<number>,GPT,<the ESP's unique GUID>,<start>,<size>)/File(\EFI\atomos\atomos.efi)`,
no optional data (`atomos_image::load_option`,
held to the bytes `efibootmgr` wrote for Debian's entry and to `efibootdump`
reading atomos's) -- under the number of an entry that names that loader
on that partition already, or the first free `Boot####`, and puts it
first in `BootOrder`, the other entries kept in their order
(`atomos_image::boot_order`). It writes them through efivarfs, each in one
write, last of all, after the ESP is read back and everything written has
reached the disk past every cache -- an entry never names a loader the
disk may not hold after a power cut; what each overwrote is kept, and a
failure there undoes them and every byte of the disk, each part put back
whatever another part's putting back came to, every failure said. The
kernel never makes `Boot####` or `BootOrder` immutable -- they are on its
own list of the variables it knows (`variable_validate` and
`efivar_variable_is_removable`, in `fs/efivarfs/vars.c` since Linux 6.1) --
so no flag is cleared. **Only where this machine starts from the disk**:
its firmware started it from the disk's ESP (`BootCurrent`), another of its
entries names that ESP -- the other system's own, as an installer started
from a stick finds the internal disk -- or its running root is on the disk
(`atomos-cli`'s `install::firmware`). A block device this machine does not
start from is refused, as is one of a machine UEFI did not start or whose
variables efivarfs does not show, each before the build and with what to
do; `--for-another-machine` says the disk is another machine's, and a disk
that is a file, as a build machine writes one, is too: started by the
firmware of whatever machine it is put in, never by this one's, whose
variables are not touched; the summary then names the entry that firmware
needs, by its description and its path. **Under Secure Boot, `db` must
hold the project's db certificate**: atomos's systemd-boot is signed with
the operator's key and no shim (Q-323), and firmware whose `db` holds only
other keys refuses it and starts the next entry -- the other system --
while the installation said atomos starts. The installer reads
`SecureBoot` and `db` (`EFI_SIGNATURE_LIST`s, `atomos_image::signature_list`)
and refuses, before the build, where Secure Boot is on and the certificate
is not there, naming the remedy: enrol it in the firmware's setup, or turn
Secure Boot off -- atomos's own enrolment is roadmap M8.5's. Where Secure
Boot is off, the summary says so. **A boot entry first in the order does
not stay first everywhere**: Windows puts Windows Boot Manager first again
at its updates, and some firmware -- HP's and Lenovo's among it -- does at
its next start, or keeps it first whatever `BootOrder` says; such a machine
starts atomos from the firmware's boot menu, or after the entry is put
first again in its setup. `atomos test` stands for the machine such a disk is in: the
disk's reader finds the entry it needs (`atomos_image::read::Image::entry`),
and the firmware the test starts it in carries it as `Boot0000` -- the
first free number -- first in `BootOrder`, written into OVMF's store as a
variable of no authenticated kind (`atomos_qemu::variables::Store::set`).
Booting such a disk is the stage-3 acceptance test of an installation
beside another system, which runs on the test laptop; and a guest on OVMF
installs beside onto its second disk through the kernel's own efivarfs,
reads the entry back there, starts again and is started by it into atomos
(`atomos-testkit`'s QEMU test of `install --beside` as root).

Part 3, updates and boot counting, 2026-12-13:

- **Versions.** A build's version is the moment its system was packed, UTC
  to the minute, `20261209t0130z` (Q-325; in small letters since
  2026-12-25): in its record (`version`), and
  in its UKI's name on the ESP, `EFI/Linux/atomos_<version>.efi`, which
  systemd-boot says it started (`LoaderEntrySelected`) -- since decision
  0067 no longer in the slot's partitions' names -- never in the UKI's or
  the system's bytes, which stay the same for the same inputs; since
  decision 0078 the name is believed where the manifest an administrator
  signed for that version, laid beside the UKI by the build, an
  installation and the writer alike, names its bytes, as nothing signs a
  name. FAT32 holds such a name as
  a long name beside an alias of its own (`atomos_boot_disk::esp::long_names`),
  written by the build's ESP writer and by `--beside`'s in place, and read
  back by both and by `atomos test`'s reader. *Amended 2026-12-23*
  (above): the version is the moment of the build's locked inputs, in the
  image's `os-release` and the UKI's signed `.osrel`; no manifest lies
  beside the UKI. *Amended 2026-12-28* (roadmap M8.32): the UKI is
  `EFI/atomos/atomos_<version>.efi`, and systemd-boot says the entry it
  started, `atomos_<version>.conf` or `atomos_<version>-setup.conf`.
- **systemd-boot at the fallback path**, Debian's `systemd-bootx64.efi`,
  signed as the UKI is and written beside it by the build
  (`<name>.loader.efi`, in the record); it starts the newest version under
  `EFI/Linux/` *(since 2026-12-28 the newest version's entry under
  `loader/entries/`, roadmap M8.32)*. `install --beside` puts it under `EFI/atomos/atomos.efi`
  and, where the fallback path is atomos's, there too.
- **The running machine is told of its slot** by `atomos-init`
  (`atomos_boot_disk::slot`): the slot's partition name, read from the kernel, as
  `IMAGE_VERSION` in `/etc/os-release` -- what `ProtectVersion=%A` protects
  (*amended 2026-12-23*: the image's own, which the build writes; above)
  -- and the slot's partition as `/run/systemd/volatile-root`, on a `/run`
  mounted as systemd mounts it, so that every program of systemd's that
  asks for the root's disk finds the slot's under the overlay. The ESP is
  mounted at `/efi` on every machine booted from a disk; `systemd.gpt_auto=0`
  keeps the partitions of a disk shared with another system unmounted.
- **Updates** (`modules/updates`): at first `systemd-sysupdate`'s three
  transfers from a directory on the machine, behind one seam until
  [Q-406](../QUESTIONS.md) was answered; since
  [decision 0067](0067-atomos-writes-its-own-updates.md), `atomos-update`:
  a fetcher with the network and no device, a writer with the free slot and
  the ESP and no network, which holds the manifest to an administrator's
  signature before a byte is written and each part to its hash as it writes
  it, names the slot and puts the UKI in place last. Since [decision
  0098](0098-versions-pushed-without-a-management-server.md) the version is
  pushed into the writer by `atomos publish`, and the stage-3 tests push it
  (`deliver::tested_pushed_to`).
- **Boot counting**: `systemd-bless-boot` and `systemd-boot-check-no-failures`,
  required by `boot-complete.target`; a version whose three tries end
  before it is started last, and the one before starts again. The claims
  `updates:slot` and `updates:blessed`, each broken by what it reads moved
  aside; the stage-3 tests of an update that starts and is marked good, of
  one that never starts and falls back, and of an installation beside
  another system whose partition stays the same bytes -- compiled here,
  booted on the laptop -- and, since decision 0067, of an update changed
after it was signed, refused with nothing changed.

The layout by role, 2026-12-28 (block bootset, roadmap M19.30 and
M19.31): the boot region -- the ESP, both slots and their verity -- is laid
on the disks of the boot set alone, as many as the image's `boot.disks`
says, two where it says nothing (Q-508); every other disk of a pool is one
member partition over the disk, its table showing no boot region
(`atomos_image::disk::Layout::boot`, `atomos_installer::install::laid_out`).
Each pool's members are one size, the smallest room among its disks rounded
down to a gibibyte, less one (`atomos_hardware::roles::member`); the
installer refuses a copy of the region asked of a disk beyond the boot set's
number, reads a member-only disk back by its table, and writes a boot entry
for the boot set's disks alone. The partitions keep their names --
`atomos-a`, `atomos-a-verity`, `atomos-b`, `atomos-b-verity`, the ESP's
`EFI System` and each member's `<pool>:<n>` -- where the roadmap row wrote
`slot-a` and `slot-b`: the names `atomos-init`, the updater and the claims
find the slots by stay one way.

Still to come: the version
command, room made at the end of a partition of atomos's own, the
TPM-anchored minimum version (M9.19) and the rest of what [decision 0067](0067-atomos-writes-its-own-updates.md)
leaves for later, and updates and rollbacks in the ageing tests (M0.25).
Roadmap M9.1, M8.15, M8.16.

## Alternatives

- **The system in the UKI, as before.** One file, but as large as the
  system, with the memory and firmware limits above and no fallback the
  firmware finds by itself.
- **`/usr` alone on the partition** (`usr`, `usr-verity`): the root a
  tmpfs. atomos's image is the whole root, `/etc` included, overlaid by a
  tmpfs; the specification's root types say what the partition is.
- **No parity.** Saves 0.8 %, and a single bad block -- the case a laptop's
  flash or an old disk produces -- stops a machine that could have read on.
- **Sizes from the image.** Smaller disks for small machines, but every
  update could then meet a slot its predecessor fitted and it does not.

## Consequences

- A boot disk is 17.5 GiB at least; a 16 GB stick cannot be one. The
  requirement is stated as **every boot disk at least 20 GB**: 17.5 GiB
  fixed for the system, the rest for data ([the requirements](../requirements.md)).
- A virtual machine's disk grows by 16.5 GiB of address space and not a byte
  more on the host: qcow2, VMDK and the raw disk store only what is written.
- The UKI is about forty megabytes, a hundred and fifty at the plausible
  worst -- on every machine, since none boots over the network (Q-404,
  decision 0063).
