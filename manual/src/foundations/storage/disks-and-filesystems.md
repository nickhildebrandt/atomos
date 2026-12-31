---
type: explanation
---

# Disks, partitions and filesystems

A disk stores numbered blocks and nothing else: it knows no files, no
directories and no owners. Everything a person or a program calls a file is
an arrangement that software lays over those blocks. This page explains the
three layers of that arrangement -- the disk and its sectors, the partition
table that divides it, and the filesystem that turns a partition into files
-- and how Linux joins many filesystems into the one tree a program sees.

This page builds on [The kernel, processes and files](../linux/kernel-processes-and-files.md).

## Blocks and sectors

{{#diagram disks-and-filesystems}}

A disk, whether it spins or is made of flash, presents itself to the
computer as a long row of equal blocks, each with a number, the *logical
block address* (LBA). The computer asks for block 4096 and gets its bytes;
it writes block 4096 and the disk keeps them. That is the whole interface,
for a SATA hard disk, an NVMe drive and a virtual machine's disk alike.

The block the interface counts in is the *logical sector*, 512 bytes on most
disks for historical reasons. The block the disk actually writes inside is
the *physical sector*, 4096 bytes on nearly every disk made since about
2011 (*Advanced Format*). A disk that reports 512-byte sectors but writes
4 KiB ones has to read, change and write a whole physical sector whenever
it is asked to write one small part of it. A filesystem that knows this
writes in whole, aligned 4 KiB units and never pays that cost; one that
does not can lose half its write speed on such a disk.

Flash adds a layer of its own. An SSD cannot overwrite a page in place: it
writes to pages already erased, erases only in large *erase blocks*, and
maps the logical blocks onto its flash itself, in its *flash translation
layer*. It therefore needs to be told which blocks no longer hold anything,
so that it can erase them ahead of time. That message is *TRIM* on SATA
and *Deallocate* on NVMe, and a filesystem sends it either as it frees
blocks or periodically, in one pass.

## Partitions and the GUID Partition Table

One disk often holds several independent things: the files the firmware
starts from, a system, the data. A *partition table* at the start of the
disk divides it into *partitions*, each a contiguous range of blocks that
the system treats as a disk of its own.

The old table, the *master boot record* of the IBM PC of 1983, has room for
four entries, addresses at most 2 TiB with 512-byte sectors, and keeps
itself in one sector with no checksum. Its successor, the *GUID Partition
Table* (GPT), is part of the UEFI Specification:

- **A header and an array of entries**, at block 1 and the blocks after it,
  with room for 128 partitions by default.
- **A copy at the end of the disk**, header and entries, so that a damaged
  start of the disk can be repaired from the end.
- **A CRC32 checksum** over the header and over the entries, so that
  damage is noticed rather than read as a different layout.
- **Each partition named by GUIDs**: a *type GUID*, which says what the
  partition is for (an EFI System Partition, a Linux root file system, a
  ZFS member), and a *unique GUID*, which names this one partition and no
  other in the world. A partition also carries a human-readable name of up
  to 36 characters.
- **A protective MBR** in block 0, one entry spanning the whole disk, so
  that an old tool that knows only the MBR sees the disk as full rather
  than empty.

The type GUID is what lets software find a partition by what it is, not by
where it lies. The UAPI Group's *Discoverable Partitions Specification*
assigns type GUIDs to the partitions of a Linux system -- the root file
system, its verity hash data, `/home` -- per processor architecture, so
that a boot loader and the system can find each one without a list written
anywhere else.

Partitions are aligned to 1 MiB by every current partitioning tool. The
alignment is a multiple of any physical sector and of nearly every flash
erase block, so a partition never starts in the middle of one.

## Filesystems

A partition is still only blocks. A *filesystem* is the data structure,
written into those blocks, that turns them into named files in directories,
with owners, permissions and times. Every filesystem keeps the same kinds of
thing, in its own way:

- **The superblock**, which says what kind of filesystem this is, how large
  it is and where everything else begins.
- **Inodes**, one per file: its type, size, owner, permissions, times and
  where its data lies.
- **Directories**, which map names to inodes. A name is not part of the file;
  the same file can have several names, *hard links*, in several
  directories.
- **Free-space accounting**, which says which blocks are in use.
- **The data blocks**, holding the files' contents.

A change to a file usually touches several of these structures at once: the
data, the inode, the free-space map, perhaps a directory. If the power
fails between two of the writes, the structures disagree. Filesystems have
answered that in three generations:

1. **Checking afterwards.** The filesystem notices that it was not shut
   down cleanly and a checker walks every structure to make it consistent
   again, which takes hours on a large disk and can still lose files.
2. **Journalling.** The filesystem first writes what it is about to do
   into a *journal*, then does it. After a crash it replays the journal.
   ext4 and XFS work this way. A journal usually protects the metadata and
   not the data, so a file can still hold half-old, half-new contents.
3. **Copy-on-write.** The filesystem never overwrites a block that is in
   use. It writes every change to free blocks and then, in one final
   atomic write, switches the root of its tree to the new version. ZFS and
   Btrfs work this way. The disk always holds one consistent version, the
   old or the new one, and nothing between them.
   [ZFS pools and datasets](zfs.md) explains the consequences.

Some filesystems are read-only by design. *squashfs* packs a whole tree,
compressed, into one image that nobody changes afterwards, which is what a
system that boots from a verified image wants.
[Compression and memory](compression.md) explains it. *FAT*, the
filesystem of 1977's floppy disks in its 32-bit form, survives because every
UEFI firmware must read it: the *EFI System Partition* (ESP) that the
firmware starts its boot loader from is a FAT filesystem.

## Mounting: one tree from many filesystems

{{#diagram disks-and-filesystems-mount}}

Linux shows its programs one tree of directories, beginning at `/`. Each
filesystem is attached to that tree at a directory, its *mount point*, by
*mounting* it: after the root filesystem is mounted at `/`, a pool's dataset
may be mounted at `/var/lib/postgresql`, a tmpfs, which lives in memory, at
`/tmp`, and so on. A program that opens `/var/lib/postgresql/base/1` does not
know or care which filesystem holds it.

A mount carries options of its own besides the filesystem: read-only;
`nodev`, so that no device file on it is honoured; `nosuid`, so that no
program on it gains its owner's rights; `noexec`, so that nothing on it may
run. These options are a cheap and strong way of limiting what a
filesystem can be used for, and a hardened system sets them everywhere they
fit.

Linux can also put several filesystems over each other. An *overlay*
mount shows a read-only lower layer and a writable upper layer laid over it: a
file read comes from the upper layer if it is there and from the lower one
otherwise, and a file written always goes into the upper layer. A system
image can stay read-only, unchanged and verifiable, while programs still
write where they expect to.

Filesystems are found and named in several ways: by the device
(`/dev/nvme0n1p2`, which can change when disks are added), by the
filesystem's own UUID or label, or by the partition's GUID or name. Only
names that are part of the disk's contents stay the same from start to
start, and only a cryptographic check proves that a partition is the one
that was meant and not one that merely carries the same name.

## Caveats

- **A label proves nothing.** A partition's type, name and UUID are bytes
  anybody can write on a USB stick. A system that mounts "the partition
  called data" mounts whatever partition is called that. Only a checksum
  or signature the system holds itself proves which partition it is.
- **Device names move.** `/dev/sda` is the first disk the kernel found at
  this start, which need not be the same disk at the next.
- **Misaligned partitions cost speed silently**: a partition that starts off
  a 4 KiB boundary works, and writes slower.
- **A journal protects structure, not contents.** After a crash, ext4 and
  XFS are consistent; a file being written may still be half written.
- **A disk can lie.** Some disks report a write as done while it is still in
  a volatile cache, and lose it when the power fails. Only a disk with
  power-loss protection, or a filesystem that tells the disk to flush at the
  right moments, keeps what it acknowledged.
- **Flash wears out.** Every erase wears the cells; an SSD's rating in
  terabytes written is a real limit, and TRIM and free space prolong its
  life. [Disk health and SMART](disk-health.md) says how to watch it.

## Where atomos uses it

- Every atomos boot disk has one fixed GPT layout: a 1 GiB ESP, two system
  slots of 8 GiB with a 256 MiB verity partition each, and the rest for the
  machine's pool, the types taken from the Discoverable Partitions
  Specification; [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains why the system lies there read-only.
- atomos writes the partition table itself, once, when it installs a
  machine, and never again in an update; [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  describes the slots an update writes into.
- Everything a machine without a pool writes lands in an overlay in memory
  over the verified system and is gone at the next start, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  describes.
- `/home` is a mount of its own over that overlay, `nodev` and `nosuid`,
  and so is every home on a filesystem of its own: a program a person makes
  in their home runs with their rights and no one else's, and a device file
  there opens nothing. Not `noexec`, since people build and run programs in
  their homes. The overlay itself is neither, by a ruling that keeps room
  for an SELinux policy; the kernel atomos ships today has no SELinux, and
  nothing on the image is setuid.
- A member of a pool is a partition with a GPT type of atomos's own, and
  atomos accepts it only where the pool's own identifier matches the one
  the machine recorded, never by its name or type alone.
  [Add a ZFS pool](../../guides/storage/add-a-zfs-pool.md) is the guide.

## Specifications

- [UEFI Specification](https://uefi.org/specifications), version 2.10,
  section 5, *GUID Partition Table (GPT) Disk Layout*
- [Discoverable Partitions Specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/),
  the UAPI Group's type GUIDs for the partitions of a Linux system
- [The Linux kernel's filesystem documentation](https://docs.kernel.org/filesystems/index.html),
  among it [Overlay Filesystem](https://docs.kernel.org/filesystems/overlayfs.html)
- [NVM Express Base Specification](https://nvmexpress.org/specifications/),
  the command set of NVMe drives, Deallocate among it

## Related

- [ZFS pools and datasets](zfs.md), the filesystem of every atomos pool
- [Redundancy and parity](redundancy-and-parity.md), several disks that
  survive the loss of one
- [Compression and memory](compression.md), the read-only system image
- [How a PC starts](../boot/how-a-pc-starts.md), the ESP the firmware
  starts from
- [dm-verity](../boot/dm-verity.md), the check of every block of the system
