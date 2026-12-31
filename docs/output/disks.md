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

Every disk of a machine is one layout by its role (`atomos_engine::disks`,
`atomos_image::disk`; decisions 0003 and 0061 as amended 2026-12-20). A
disk of the boot set -- one to three of them, two the standard (Q-508) --
holds the [partition table](gpt.md), the [ESP](fat.md) of
1 GiB with systemd-boot at the fallback path, the UKI once under its
version, `EFI/atomos/atomos_<version>.efi`, and the two entries that start
it in `loader/entries/`: the system's, `atomos_<version>.conf`, whose name
carries the version's count of tries once an update puts it on trial, and
atomos Setup's, `atomos_<version>-setup.conf` with the options `@1`, which
counts nothing, each titled with the version (`atomos, the version is
<version>`, `atomos Setup, the version is <version>`; roadmap M8.32) --
and `loader/loader.conf` with `default atomos_*[0-9]z.conf`, the system
entries alone, so that systemd-boot never starts Setup by itself, not even
where no system entry has a try left (decision 0260 as amended
2026-12-28) -- the system's two slots, each
partition named for where it lies and never renamed: system A, `atomos-a`,
holding the system image, verity A, `atomos-a-verity`, its hash tree and
parity, and system B and verity B, `atomos-b` and `atomos-b-verity`, empty
until the first update writes them
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
[decision 0067](../decisions/0067-atomos-writes-its-own-updates.md),
`atomos_boot_disk::disk::SLOT_NAMES`)
-- and, where it carries one, a pool's member after them; every other disk
is its table and a pool's member alone, no boot region on it. A member is
empty and marked by its GUID, which atomos Setup creates the pool on when it
installs the machine (Q-370 as amended,
[decision 0054](../decisions/0054-zfs-the-one-filesystem.md) as amended). The
version is the moment of the build's locked inputs, UTC to the minute, in
its record (Q-325); it is in the UKI's name on the ESP, and inside the
image: `IMAGE_VERSION` in the system's `/usr/lib/os-release` and the UKI's
signed `.osrel`, which is where a machine reads the version it runs
([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)).
Nothing but the build's own files is laid on a disk: no manifest lies
beside the UKI, and the installer signs nothing. The disk is described as
the few pieces of it that hold anything, so no writer ever holds its zeroes
in memory, and no file stores them.

## A virtual machine's disk

The installer writes a virtual machine's disk as **one image for every
hypervisor** (Q-427, decision 0141 as amended): a raw disk, byte for byte,
written sparse into a file named `.img` or `.raw` (`atomos_image::raw`) --
each piece that holds anything where it goes, and the file given the disk's
length, so that the rest is a hole the file system does not store and reads
as zeroes. QEMU, libvirt and Proxmox import that file as it is. Beside it,
under the same name ending `.vmdk`, the installer writes the descriptor
VMware reads the same file through (`atomos_image::vmdk`): no format of any
one hypervisor's is written, and Hyper-V is not supported (Q-425). A file
named otherwise -- `.qcow2`, `.vmdk`, `.vhd`, or with no ending -- is refused
before anything is opened, naming the file to write instead.

It is laid out in the logical sectors `--sector-size` says the hypervisor
presents the disk in: 512 bytes where it is not given, as a hypervisor
presents a virtual disk unless it is told otherwise, or 4096 for one told to
present it in them (QEMU's `logical_block_size=4096`). Neither file records a
logical sector size: a hypervisor is told that apart from the file, and a
disk laid out in 4096-byte sectors is a table it finds only where it
presents them. A disk in other sectors is another `write` of the same build.
The disk is as large as a disk of atomos's is held to be, at least 20 GB
([decision 0099](../decisions/0099-hardware-requirements-per-image.md)),
larger where its pools' partitions need it, in whole mebibytes; a pool's
partition is the `capacity` the configuration gives it. The pools' members
are marked by GUIDs the installer draws as it writes the disk, as `atomos
install` draws an installed machine's (Q-543); the list of them lies on the
ESP beside the UKI, and the machine takes a member only by the GUID it names
([storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
The disk is laid out in memory before the writer lays it into the file --
the system and its verity partition, a few hundred megabytes -- since the
writer takes extents, not a stream. The summary says what the file takes of
the file system, measured, beside the disk's size: a disk of eighteen
gibibytes takes a few hundred megabytes.

### The descriptor VMware reads it through

A VMDK need not hold its disk: the format VMware calls `monolithicFlat`
(*Virtual Disk Format 1.1*, "The Descriptor File") is a few lines of text
whose one extent of type `FLAT` names another file that holds the disk byte
for byte. For `runner.img` of 20 GB, `runner.vmdk` is:

```text
# Disk DescriptorFile
version=1
encoding="UTF-8"
CID=<derived>
parentCID=ffffffff
createType="monolithicFlat"

# Extent description
RW 39063552 FLAT "runner.img" 0

# The Disk Data Base
#DDB

ddb.virtualHWVersion = "4"
ddb.geometry.cylinders = "2431"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.adapterType = "lsilogic"
```

The extent counts the raw file's exact size in 512-byte sectors, whatever
logical sector the disk is laid out in, and names it by its file name, in
the descriptor's own directory, from its start: the two files are moved
together. The geometry is that of a disk on a SCSI adapter, as VMware and
`qemu-img` write one; a firmware that starts the disk by its GUID partition
table reads none of it. VMware Workstation and Fusion open the descriptor as
it is; vSphere imports it into a datastore with `vmkfstools -i runner.vmdk
-d thin`, VMware's documented import of a hosted disk. **Caveat:** no VMware
host has read it yet; spike M11.7 holds it to VMware, and `qemu-img`'s VMDK
reader, an independent one of the format, reads through it the raw file
byte for byte (below). Nor is it known yet whether VMware presents a disk in
4096-byte logical sectors, which a disk written with `--sector-size 4096`
needs. The descriptor's place is written over only where it holds nothing,
or a descriptor whose extents name this raw file alone -- the one an
earlier write left; a descriptor of another disk there -- a VMware
machine's own, naming its `-flat.vmdk`, or the one `runner.img` left where
`runner.raw` would put its own -- and a file of anything else are refused
before anything is written.

**Every identifier on a disk is derived but the members'**: the table's and
the ESP's from the machine's name, the descriptor's content identifier
likewise; the members' GUIDs are drawn, since one anybody could work out is
one anybody could write on a stick
([storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
The descriptor names the raw file by its name, so its bytes follow that name.

**Builds are reproducible; a disk is a delivery** (Q-543: "Installations
need no reproducibility; builds keep it"). A disk's hash is in no record:
a disk is a delivery of a build, not a second product of it. The build's
files are the same whoever builds (§13): the version is the moment of the
inputs, not of the build, so the UKI and the system are the same bytes, the
version in them among them. The same build written with the same command
line -- the sectors and the file's name -- is the same file, and the same
descriptor, byte for byte, for a machine without pools; with pools, the
disks differ in their members' GUIDs alone, sixteen bytes a member and the
checksums of the tables that hold them.

## The installation medium

`atomos installer write` lays out the project's medium (Q-324,
[decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md),
`atomos_image::installer`): laid out by the
installer for the disk it goes onto, in its own logical sectors, from the
finished builds of every machine of the project whose target is an
installation.

| Partition | Type | Size | Holds |
| --- | --- | --- | --- |
| ESP | EFI System, FAT32 | 1 GiB, larger where the UKIs need it | systemd-boot at the fallback path; `loader/loader.conf` (`timeout menu-force`: the menu waits for a choice and starts nothing by itself; the project's first machine where it begins); `loader/entries/<machine>.conf`, one a machine, titled `atomos Setup: <machine>`, sorted in the project's order (`sort-key atomos-001` onwards), starting the machine's UKI in atomos Setup's profile (`options @1`); `EFI/atomos/<machine>/atomos_<version>.efi` and its `settings.yml` |
| `medium-1` | Root (x86-64) | the first machine's system image, to the mebibyte | its system |
| `medium-1-verity` | Root verity (x86-64) | its verity partition, to the mebibyte | its hash tree and parity |
| `medium-2`, ... | | | each further machine's, in the project's order |

A medium holds one version of each machine and no slot B: it is never
updated. Its pairs are no slots -- `atomos_boot_disk::disk::slots` holds a
disk's two to the names `atomos-a` to `atomos-b-verity` -- so an update
never writes one machine's system over another's. The chosen entry's UKI
finds its system as it finds a slot, by the verity partition whose top block
its root hash is the digest of, and starts atomos Setup, never the system
itself ([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md)):
Setup installs the machine onto the disks its `settings.yml` names, by their
serials, and starts the machine again from them ([the setup
module](../modules/setup.md)).

## Read back

`atomos test <image>` is handed the UKI a build wrote or a disk the installer
wrote, on whatever machine, and reads the claims out of the UKI on it
(`atomos_image::read`): a `.efi` is the UKI; a disk is read as a hypervisor
reads it -- the raw disk byte for byte, or a [qcow2](qcow2.md) of the test
harness's through its tables -- then the partition table, in
the logical sectors the disk is laid out in, found where its header is, byte
512 or byte 4096 (decision 0133), for the partition of the ESP's type, then FAT32 for the UKI the disk starts: the
version's that systemd-boot at the fallback path starts by its system entry
in `loader/entries/`, or,
on an installation medium, the UKI of the entry its `loader/loader.conf` names
as the default -- its first machine's, where the menu begins -- or, on a disk with neither,
`EFI/BOOT/BOOTX64.EFI` itself, which is what the firmware starts. Beside another system, systemd-boot is
`EFI/atomos/atomos.efi`; names are matched as FAT matches them, in any
case. Of the entries the reader takes the one systemd-boot starts, as
`atomos_image::boot_entries`, the one model of its order, has it: the menu
ranked as systemd-boot 257 ranks it -- one with no tries left (`+0-N`)
last, then by each entry's sort key and version, the newest first -- and
of it the first entry whose ID the `default` of `loader/loader.conf`
matches, else the first of the menu; the UKI is the one that entry's `efi`
names. With it the reader gives its name, counter and all, its version and the
boot loader that starts it -- read only where atomos's own is not under
`EFI/atomos/` -- which the disk `atomos test` starts a disk image's test UKI
from holds the same way. A disk of gigabytes is opened, not loaded: the reader
reads the table, the directories and the file's clusters, and nothing else.

A qcow2 is read as it is specified, not only as this project writes it, so
one converted by `qemu-img` reads the same: version 2 or 3, laid out as
`qemu-img` lays it out. What this project never writes, and a reader would
have to guess at, is refused by name: a qcow2 with a backing file -- but for
the overlay `atomos test` starts a disk image from, read through the one
image it is named over and no other file (`read::overlay`) -- compressed
clusters, encryption or an incompatible feature beyond "not closed
cleanly". So is the descriptor VMware reads a raw disk through, which holds
no disk: the raw file it names is the one to hand over.

The file may be anyone's, so nothing it says of itself is taken on trust: no
table is allocated larger than 32 MiB -- QEMU's own limit on a qcow2's first
table, which covers a disk far past any a configuration declares -- and a
chain of clusters that comes back on itself is an error rather than a
loop. The checksums of the partition table are not checked: what is read is
held to being a UKI whose sections parse, which a damaged table does not give.

## What checks them

The raw disk is read back, by a reader in the tests and by `qemu-img` in the
`mechanism` stage, as the disk that was written, byte for byte (§7), and its
allocation is measured: the file takes what its extents hold, not its
holes. The descriptor's text is held to the format, its extent to the raw
file's name and exact size, and `qemu-img` reads through it a monolithic
flat disk whose one extent is the raw file, identical to it. The installer
reads every disk it wrote back through the file it wrote it to -- the UKI
its ESP holds is the build's, systemd-boot starts it, and the list of
members is the one drawn -- and the descriptor as it wrote it. The disk
reader is held to the UKI a disk was written with, to what `qemu-img`
writes, and to refusing, by name, every kind of file above it does not read
and every hostile size and loop. The acceptance tests have the installer
write the `runner` example's disk in 512- and 4096-byte sectors, measure it
sparse, read it through its descriptor with `qemu-img` (`info`, `compare`,
and `convert` to a raw disk that atomos reads as it reads the file), and
start a machine from it, its pool created on the partition the installer
marked (`a_virtual_machine_s_raw_disk_the_installer_wrote_boots`,
`a_virtual_machine_s_raw_disk_of_4096_byte_sectors_boots`); a version pushed
onto such a disk starts and is marked good in both sizes
(`a_version_pushed_onto_a_virtual_machine_s_disk_the_installer_wrote_is_marked_good`,
`a_version_pushed_onto_a_vm_disk_of_4096_byte_sectors_the_installer_wrote_is_marked_good`).
The gateway boots from its UKI. Every file a build wrote is recorded by the
hash `sha256sum` gives it.
