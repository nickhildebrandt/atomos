# The disk a test starts a machine from

The qcow2 encoder writes the test harness's disks, and never a delivery: a
virtual machine is delivered as one sparse raw image for every hypervisor
([the disks](disks.md#a-virtual-machines-disk), Q-427,
[decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)
as amended). `atomos test` starts a virtual machine's UKI from a qcow2 it
lays out around it (`atomos_image::disk::write`), and a disk image from a
qcow2 overlay over it (below): what QEMU takes that a raw file cannot be.

## Why it holds only what is on the disk

Most of a disk is nothing. An ESP here is 1 GiB and holds a UKI of some
forty megabytes; slot B is empty until the first update; a data partition
that a first boot will put a filesystem on holds nothing at all. A disk of
atomos's is 20 GB at least, and the system a few hundred megabytes of it.

A qcow2 holds only the clusters that have something in them, and everything
else reads as zeroes because the format says an unallocated cluster does: a
cluster of zeroes is not allocated, so a disk is a file the size of what is
on it — the UKI and the filesystem's own tables — rather than the size of its
partitions: an ESP's free space and an empty data partition take nothing. The
encoder is handed the disk the same way, as the stretches that hold
something, so it never holds the zeros either; a cluster that lies inside one
stretch is written straight from it
([measurement 0016](../measurements/0016-the-esp-as-pieces.md)).

## The layout, which is `qemu-img`'s own

| Cluster | What |
| --- | --- |
| 0 | The **header**: the virtual size, where the tables are, which features the file uses |
| next | The **refcount table**, pointing at the refcount blocks |
| next | The **refcount blocks**: how many references each cluster of *this file* has |
| next | The **L1 table**: one entry per 512 MiB of the virtual disk |
| then | An **L2 table** per L1 entry that has anything under it |
| then | The **data clusters**, in the order the disk holds them |

Deliberately the same order `qemu-img create` writes, because a file laid out the
way the reference implementation lays it out is one whose oddities are the
format's rather than ours.

Nothing a disk laid out around a UKI is written with uses a feature bit, a
backing file, a snapshot or the format's own encryption. It is whole or it
is not a disk; what this project encrypts, it encrypts on the machine.

## The overlay `atomos test` starts a disk image from

The one qcow2 here with a backing file is the disk `atomos test` starts a
disk image from (`atomos_image::overlay`). The image
is its backing file, named by its absolute path, its format in the header
extension QEMU reads it from (`0xE2792ACA`), so that QEMU never probes it. The
overlay holds the image's ESP written again around the test image, and holds
it **whole**: a cluster of the ESP with nothing in it is an L2 entry with bit 0
set -- version 3's "reads as zeroes" -- never an unallocated one, which would
read the backing file's bytes beneath it. Every other cluster is left to the
image. So the machine has one disk, its own, as once installed: its table, its
slots, its pools' partitions and the ESP's GUID the image's, which `atomos-init`
needs -- it reads the system only from the disk whose ESP the firmware names
(decision 0067). `qemu-img check`, `info`, `compare` and `map` are the oracle
(`crates/atomos-image/tests/overlay.rs`).

## Two traps, both silent

**Everything is big-endian.** The format is, throughout — and every other
structure in this crate is little-endian, so a field written the way the
neighbouring code writes one is a file `qemu-img` calls corrupt.

**The copied flag.** Bit 63 of an L1 or L2 entry says "the cluster this points at
has exactly one reference". A file whose refcounts say one and whose entries do not
set the bit is one `qemu-img check` reports an error on for every cluster — and no
hypervisor complains until something writes to it.

## The refcounts are computed twice, and twice is enough

A refcount block accounts for the file's own clusters, **including the refcount
blocks**, so the size depends on itself. It is worked out in two rounds rather
than guessed once, and two rounds settle it for a reason worth stating: one more
block accounts for another 32 768 clusters and costs one, so a second round cannot
need a third.

## The oracle

§7, and here it is the strongest available: `qemu-img` is the implementation every
hypervisor reads this format with.

- `qemu-img check` finds no errors — which is what catches a refcount that
  disagrees with an entry, a table pointing outside the file, or a missing copied
  flag.
- `qemu-img info` reports the virtual size, the cluster size and `compat: 1.1`.
- `qemu-img convert` back to raw gives **exactly the bytes that were written**,
  with zeroes in every hole. That is the claim that matters: not that the file is
  well-formed, but that the disk it describes holds what was put on it.

The `mechanism` stage runs all three; a machine without `qemu-img` gets a named
skip rather than a quiet pass.
