# The disks atomos writes

**A build writes no disk.** For an installation and a virtual machine alike,
`atomos build` writes the [UKI](uki.md), the system image and its verity
partition, `<name>.root.raw` and `<name>.root-verity.raw`, systemd-boot,
signed, as `<name>.loader.efi`, and the record and bill of materials beside
them. Every disk is laid out by the installer from those files, for where it
goes, in that disk's own logical sectors
([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md),
[decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)):
an installed machine's disks by `atomos install`, the project's medium by
`atomos installer write`, and a virtual machine's disk by
`atomos installer write <file> <machine>`.

Every disk of a machine is one layout (`atomos_engine::disks`,
`atomos_image::disk`): the [partition table](gpt.md), the [ESP](fat.md) of
1 GiB with systemd-boot at the fallback path and the UKI under its version,
`EFI/Linux/atomos_<version>.efi` -- and, for a machine that takes updates,
beside it the manifest that proves its version,
`EFI/Linux/atomos_<version>.manifest` -- the system's two slots, each
partition named for where it lies and never renamed: system A, `atomos-a`,
holding the system image, verity A, `atomos-a-verity`, its hash tree and
parity, and system B and verity B, `atomos-b` and `atomos-b-verity`, empty
until the first update writes them
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
[decision 0067](../decisions/0067-atomos-writes-its-own-updates.md),
`atomos_image::disk::SLOT_NAMES`)
-- and a partition for each pool's member, empty and marked by its GUID,
which the machine creates the pool on at its first start (Q-370). The
version is the build's moment, UTC to the minute, in its record (Q-325); it
is in the UKI's name on the ESP, never in the bytes of the UKI or the system --
a machine that takes updates holds the name to the manifest an
administrator signed for it
([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md#the-version-that-runs-is-the-proven-one)).
The build signs it, with the administrator key of the person who builds,
once the UKI is signed, and writes it beside the images as
`<name>.update-manifest`, which the installer lays onto every disk it
writes -- a proof of the version, signed as one (`atomos-proof 1`), never
taken as an update. The disk is described as the few pieces of it that hold
anything, so no format ever holds its zeroes in memory, and most do not
store them at all.

## A virtual machine's disk

The installer writes a virtual machine's disk into a file, in the format the
file's ending names and in the logical sectors `--sector-size` says the
hypervisor presents the disk in: 512 bytes where it is not given, as a
hypervisor presents a virtual disk unless it is told otherwise, or 4096 for
one told to present it in them (QEMU's `logical_block_size=4096`). The disk
is laid out once and written in that one format; another format is another
`write` of the same build. Every writer is atomos's own
(`atomos_image::format`), and each is another way of writing one disk down:

| Format | Ending | For | What is stored |
| --- | --- | --- | --- |
| [`qcow2`](qcow2.md) | `.qcow2` | QEMU, libvirt, Proxmox | Only the 64 KiB clusters that hold anything |
| `vmdk` | `.vmdk` | VMware, VirtualBox, and the clouds that import a VMware disk | Only the 64 KiB grains that hold anything, each compressed with deflate |
| `vhd` | `.vhd` | Hyper-V, and Azure, which takes no other | The disk byte for byte and a 512-byte footer; written sparse |
| `raw` | `.img`, `.raw` | Every hypervisor's import | The disk byte for byte; written sparse |

None of the four records a logical sector size: a hypervisor is told that
apart from the file, and a disk laid out in 4096-byte sectors is a table it
finds only where it presents them. The disk is as large as a disk of
atomos's is held to be, at least 20 GB
([decision 0099](../decisions/0099-hardware-requirements-per-image.md)),
larger where its pools' partitions need it, in whole mebibytes, as Azure
takes a VHD of no other size; a pool's partition is the
`capacity` the configuration gives it. The pools' members are marked by
GUIDs the installer draws as it writes the disk, as `atomos install` draws an
installed machine's (Q-543); the list of them lies on the ESP beside the
UKI, and the machine takes a member only by the GUID it names
([storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
The disk is laid out in memory before its format's writer lays it into the
file -- the system and its verity partition, a few hundred megabytes --
since the writers take extents, not a stream.

**Every identifier on a disk is derived but the members'**: the table's and
the ESP's from the machine's name, a VHD's unique identifier and a VMDK's
content identifier likewise; the members' GUIDs are drawn, since one
anybody could work out is one anybody could write on a stick
([storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
A VMDK's descriptor names the file it is written as, so a `.vmdk`'s bytes
follow its name as well.

**Builds are reproducible; a disk is a delivery** (Q-543: "Installations
need no reproducibility; builds keep it"). A disk's hash is in no record:
a disk is a delivery of a build, not a second product of it. The build's
files are the same whoever builds (§13): Ed25519 signs deterministically, so
the proof of a machine that takes updates is the same again for the same
signer on the same day -- the manifest expires the day it is signed -- and
the UKI and the system are the same bytes. The same build written with the
same command line -- the format, the sectors, the file's name -- is the
same file, byte for byte, for a machine without pools; with pools, the
disks differ in their members' GUIDs alone, sixteen bytes a member and the
checksums of the tables that hold them.

## The installer medium

`atomos installer write` lays out the project's medium (Q-324,
[decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md),
`atomos_image::installer`): laid out by the
installer for the disk it goes onto, in its own logical sectors, from the
finished builds of every machine of the project whose target is an
installation.

| Partition | Type | Size | Holds |
| --- | --- | --- | --- |
| ESP | EFI System, FAT32 | 1 GiB, larger where the UKIs need it | systemd-boot at the fallback path; `loader/loader.conf` (`timeout 10`, the project's first machine the default); `loader/entries/<machine>.conf`, one a machine, titled by it and sorted in the project's order (`sort-key atomos-001` onwards); `EFI/atomos/<machine>/atomos_<version>.efi` and, for a machine that takes updates, its `.manifest` |
| `medium-1` | Root (x86-64) | the first machine's system image, to the mebibyte | its system |
| `medium-1-verity` | Root verity (x86-64) | its verity partition, to the mebibyte | its hash tree and parity |
| `medium-2`, ... | | | each further machine's, in the project's order |

A medium holds one version of each machine and no slot B: it is never
updated. Its pairs are no slots -- `atomos_image::disk::slots` holds a
disk's two to the names `atomos-a` to `atomos-b-verity` -- so an update
never writes one machine's system over another's. The chosen entry's UKI
finds its system as it finds a slot, by the verity partition whose top block
its root hash is the digest of.

## vmdk, stream-optimised

The format VMware calls `streamOptimized`: a header, the disk's own description
as text, every grain of 64 KiB that holds anything — compressed with deflate,
behind a marker saying where it goes — and at the end the grain tables and the
directory of them, written once everything they point at has been. One pass,
front to back. Only the tables something is in are written, and only what is in
them is held while writing: a table for every grain would be four bytes per
64 KiB of the disk, 64 GiB of memory for the petabyte a configuration may
declare. The header is little-endian, unlike qcow2's and VHD's; a grain
is compressed at deflate's fastest level, on every core, because most of what
a disk holds is the system image and the UKI, both compressed already.

## vhd, fixed

The disk, then a footer: `conectix`, the size twice, the geometry an old BIOS
would see as the specification's appendix works it out, *fixed*, a checksum, and
an identifier. The time it was made is the format's epoch, 2000-01-01, so that
two builds are one file. `qemu-img` reads the size from the footer rather than
from the geometry, as Hyper-V and Azure do.

## raw

The disk byte for byte: each piece that holds anything written where it goes,
and the file given the disk's length, so that the rest is a hole. A disk of six
gigabytes is two hundred megabytes on the machine that built it, and six
gigabytes to anybody who reads it.

## Read back

`atomos test <image>` is handed the UKI a build wrote or a disk the installer
wrote, on whatever machine, and reads the claims out of the UKI on it
(`atomos_image::read`): a `.efi` is the UKI; a disk is read in its format as a hypervisor reads it -- the disk a guest
sees, wherever the format keeps each part of it -- then the partition table, in
the logical sectors the disk is laid out in, found where its header is, byte
512 or byte 4096 (decision 0133), for the partition of the ESP's type, then FAT32 for the UKI the disk starts: the
version's under `EFI/Linux/` that systemd-boot at the fallback path starts, or,
on a disk with no system in a slot, `EFI/BOOT/BOOTX64.EFI` itself, which is
what the firmware starts. Beside another system, systemd-boot is
`EFI/atomos/atomos.efi` and `EFI/Linux` is the eight-and-three `LINUX` the
installer writes; names are matched as FAT matches them, in any case. Of the
versions' UKIs the reader takes the one systemd-boot starts: one with no tries
left (`+0-N`) last, then the newest, then the most tries left; `.efi` in any
case. With it the reader gives its name, counter and all, its version and the
boot loader that starts it -- read only where atomos's own is not under
`EFI/atomos/` -- which the disk `atomos test` starts a disk image's test UKI
from holds the same way. A disk of gigabytes is opened, not loaded: the reader
reads the table, the directories and the file's clusters, and nothing else.

Each format is read as it is specified, not only as this project writes it, so
a disk converted by `qemu-img` reads the same: a qcow2 of version 2 or 3 laid
out as `qemu-img` lays it out, a stream-optimised VMDK whose grains of zeroes
are entries of one. What this project never writes, and a reader would have to
guess at, is refused by name: a qcow2 with a backing file -- but for the
overlay `atomos test` starts a disk image from, read through the one image it
is named over and no other file (`read::overlay`) -- compressed clusters,
encryption or an incompatible feature beyond "not closed cleanly"; a dynamic or
differencing VHD; a VMDK that is not stream-optimised.

The file may be anyone's, so nothing it says of itself is taken on trust: no
table is allocated larger than 32 MiB -- QEMU's own limit on a qcow2's first
table, which covers a disk far past any a configuration declares -- no grain is
taken that is longer than deflate makes of a grain, none inflates past a grain,
and a chain of clusters that comes back on itself is an error rather than a
loop. The checksums of the partition table are not checked: what is read is
held to being a UKI whose sections parse, which a damaged table does not give.

## What checks them

Each format is read back, by a reader in the tests and by `qemu-img` in the
`mechanism` stage, as the disk that was written, byte for byte (§7); the
installer reads every disk it wrote back through the file it wrote it to:
the UKI its ESP holds is the build's, systemd-boot starts it, and the list of
members is the build's. The disk reader is held to the UKI each format was
written with, to what `qemu-img` writes in each format, and to refusing, by
name, every kind of file above it does not read and every hostile size and
loop. The acceptance tests have the installer write the `runner` example's
disk in all four formats, in 512- and 4096-byte sectors, hold each with
`qemu-img check` where the format has tables to check and by `qemu-img
convert` to a raw disk that atomos reads as it reads the file, and start a
machine from each, its pool created
on the partition the installer marked
(`a_virtual_machine_s_disk_the_installer_wrote_in_each_format_boots`,
`a_virtual_machine_s_disk_of_4096_byte_sectors_in_each_format_boots`); a
version pushed onto such a disk starts and is marked good in both sizes
(`a_version_pushed_onto_a_virtual_machine_s_disk_the_installer_wrote_is_marked_good`,
`a_version_pushed_onto_a_vm_disk_of_4096_byte_sectors_the_installer_wrote_is_marked_good`).
The gateway boots from its UKI. Every file a build wrote is recorded by the
hash `sha256sum` gives it.
