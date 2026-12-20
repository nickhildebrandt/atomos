# The disks a build writes

One system, written in every format the configuration's `outputs` names (Q-085):
the build lays the disk out once — the [partition table](gpt.md), the
[ESP](fat.md) of 1 GiB with systemd-boot at the fallback path and the
[UKI](uki.md) under its version, `EFI/Linux/atomos_<version>.efi` -- and,
for a machine that takes updates, beside it the manifest that proves its
version, `EFI/Linux/atomos_<version>.manifest` -- the
system's two slots --
system A holding the system image, named `atomos_<version>`, verity A its
hash tree and parity, `atomos_<version>_verity`, system B and verity B
`_empty` ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)) --
and for a virtual machine a partition per pool, empty and marked as the
pool's member, which the machine creates the pool on at its first start
(Q-370) — and each format is another way of writing that one disk
down. The system image and its verity partition are also written beside the
disks, as `<name>.root.raw` and `<name>.root-verity.raw`, with systemd-boot,
signed, as `<name>.loader.efi`: what an installer and an update write. The
version is the build's moment, UTC to the minute, in its record (Q-325); it is
in the names on the disk, never in the bytes of the UKI or the system -- a
machine that takes updates holds the name to the manifest an administrator
signed for it ([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md#the-version-that-runs-is-the-proven-one)).
The build signs it, with the administrator key of the person who builds,
once the UKI is signed; it lies on every disk the build writes and beside
the images as `<name>.update-manifest`, which `atomos install` copies onto
every disk it writes -- a proof of the version, signed as one
(`atomos-proof 1`), never taken as an update. Ed25519 signs
deterministically, so a disk of such a machine is the same again for the
same signer on the same day -- the manifest expires the day it is signed
-- and the UKI and the system are
the same whoever builds. The
disk is described as the few pieces of it that hold anything, so no format ever
holds its zeroes in memory, and most do not store them at all.

| Format | File | For | What is stored |
| --- | --- | --- | --- |
| [`qcow2`](qcow2.md) | `.qcow2` | QEMU, libvirt, Proxmox | Only the 64 KiB clusters that hold anything |
| `vmdk` | `.vmdk` | VMware, VirtualBox, and the clouds that import a VMware disk | Only the 64 KiB grains that hold anything, each compressed with deflate |
| `vhd` | `.vhd` | Hyper-V, and Azure, which takes no other | The disk byte for byte and a 512-byte footer; written sparse |
| `raw` | `.img` | Every hypervisor's import | The disk byte for byte; written sparse |

All four are a virtual machine's disks and nothing else's, laid out in
512-byte logical sectors, as a hypervisor presents a virtual disk unless it
is told otherwise (`VIRTUAL_DISK_SECTOR`). A machine that is installed is
delivered through the installer, never as a disk the build lays out: its
build writes the UKI and the system beside it, and `atomos install` or
`atomos installer write` lays the disk out for the disk it goes onto, in
that disk's own logical sectors, 512 bytes or 4096
([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
`raw` asked of such a machine is refused at its line, and `live_installer`
names no format.

**Every identifier on a disk is derived from the configuration** — the table's,
the partitions', a pool's filesystem's, a VHD's, a VMDK's content identifier —
so two builds of one machine are the same files (§13).

**Written together.** Once the UKI exists the formats do not depend on each
other, so each is written on a thread of its own, the UKI itself among them
(Q-110). For the `runner` example, measured on warm builds: `qcow2` alone 0.14 s,
`vmdk` 0.28 s, `vhd` 2.7 s, `raw` 2.7 s — all four together 2.7 s rather than the
5.8 s of one after another. A `raw` or `vhd` file is recorded by the hash
`sha256sum` gives it, holes included, which is most of that time: 6.5 GB, nearly
all of it the ESP's empty space — measured when the ESP was 4 GiB. Since the
slots (decision 0061) a disk is 17.5 GiB and more, nearly all of it slot B and
the empty rest of slot A, about three times as much to hash.

## The installer medium

`atomos installer write` lays out the project's medium (Q-324,
[decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md),
`atomos_image::installer`): no disk a build writes, but laid out by the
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
is compressed at deflate's fastest level, on every core, because most of a disk
is the UKI, which is compressed already.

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

`atomos test <image>` is handed whatever a build wrote, on whatever machine, and
reads the claims out of the UKI on it (`atomos_image::read`): a `.efi` is the
UKI; a disk is read in its format as a hypervisor reads it -- the disk a guest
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
`mechanism` stage, as the disk that was written, byte for byte (§7). The disk
reader is held to the UKI each format was written with, to what `qemu-img`
writes in each format, and to refusing, by name, every kind of file above it
does not read and every hostile size and loop. The
acceptance test builds the `runner` example in all four, boots the qcow2, and
has `qemu-img compare` hold every other format to it; the gateway boots from its
UKI. Every file's hash is `sha256sum`'s, and is what the record says.
