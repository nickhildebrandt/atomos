# The file a hypervisor is given

The third of the three encoders a [VM target](../planning/the-vm-target.md) needs,
after [the FAT filesystem](fat.md) and [the partition table](gpt.md): a partition
table, a filesystem in a partition, and a file that says *this is a disk with
those on it*.

## Why qcow2 and not a raw disk

Because most of a disk is nothing. An ESP here is at least 5 GiB — room for
the largest UKI there can be and for three versions of this one (Q-138) — and
holds one UKI of a few hundred megabytes; a data partition that a first boot will put a filesystem on holds
nothing at all.

A raw image is that size on disk and that size to copy. A qcow2 holds only the
clusters that have something in them, and everything else reads as zeroes because
the format says an unallocated cluster does. **That is the one thing in this
encoder that changes what a build produces** rather than only how it is written: a
cluster of zeroes is not allocated, so a disk is a file the size of what is on it —
the UKI and the filesystem's own tables — rather than the size of its partitions:
an ESP's free space and an empty data partition take nothing. The encoder is
handed the disk the same way, as the stretches that hold something, so it never
holds the zeros either; a cluster that lies inside one stretch is written straight
from it ([measurement 0016](../measurements/0016-the-esp-as-pieces.md)).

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

Nothing here uses a feature bit, a backing file, a snapshot or the format's own
encryption. An image is whole or it is not an image; what this project encrypts,
it encrypts with LUKS on the machine.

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
