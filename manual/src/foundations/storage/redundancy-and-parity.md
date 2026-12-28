---
type: explanation
---

# Redundancy and parity

Every disk fails eventually, and a disk that fails takes everything on it
along. Redundancy stores data on several disks in such a way that the loss
of one, or of a few, loses nothing. This page explains the two ways of doing
that -- keeping copies, and keeping parity from which a lost disk can be
computed -- what each costs in capacity and speed, how long a pool is
exposed while it rebuilds, and why redundancy is still no backup.

This page builds on [Disks, partitions and filesystems](disks-and-filesystems.md).

## Why one disk is not enough

Disks fail in two ways. They fail *whole*: a motor, a controller, the
flash's firmware gives out, and the disk no longer answers. And they fail
*in part*: one sector cannot be read any more, or worse, returns other bytes
than were written, with no error at all. Large studies of disks in
operation tell the same story. Backblaze's yearly statistics of its
hundreds of thousands of hard disks put their failure rate at around one to
two percent a year; Google's study of 2007 found up to eight percent a year
in disks of three years, and higher rates in the first months. Across
twenty disks over five years, a failure is not a risk but a certainty.

In 1988 Patterson, Gibson and Katz proposed *A Case for Redundant Arrays of
Inexpensive Disks*: many cheap disks, arranged so that the array survives
the failure of a member, instead of one expensive disk that was supposed
never to fail. Their RAID levels still name the arrangements today.

## Copies: the mirror

{{#diagram redundancy-and-parity}}

The simplest redundancy is a *mirror* (RAID 1): every block is written to
two disks, or three in a *three-way mirror*. Every disk holds everything.

- **Survives**: all but one member. A two-way mirror survives one failed
  disk, a three-way mirror two.
- **Costs**: half the raw capacity at two copies, two thirds at three.
- **Reads**: from any member, so a mirror reads up to as fast as all its
  disks together.
- **Writes**: to every member, so a mirror writes as fast as its slowest
  disk.
- **Rebuilds**: by copying the surviving member, a plain sequential read.

A mirror is expensive in capacity and cheap in everything else, which is why
it is the usual choice for few disks and for flash.

## Parity: computing what was lost

Parity trades capacity for arithmetic. Take the blocks at the same place on
several disks, a *stripe*, and store with them one more block, their
*parity*: the bitwise exclusive or (XOR) of all of them. XOR has the
property that any one block of a stripe is the XOR of all the others. So if
one disk is lost, each of its blocks can be computed from the blocks of the
same stripe on the remaining disks.

A worked example with three data disks holding one byte each:

```text
disk 1      1011 0010
disk 2      0110 1100
disk 3      1100 0111
parity      0001 1001     (disk 1 XOR disk 2 XOR disk 3)

disk 2 lost: disk 1 XOR disk 3 XOR parity = 0110 1100, its byte again
```

One parity block survives one lost disk (RAID 5). Two independent parity
blocks, computed by Reed-Solomon codes over a finite field rather than by
XOR alone, survive any two (RAID 6). ZFS offers one, two and three,
*RAID-Z1*, *RAID-Z2* and *RAID-Z3*.

- **Survives**: as many disks as it has parity.
- **Costs**: the parity's share. Six disks in RAID-Z2 give four disks of
  capacity, two thirds; twelve give ten.
- **Reads and writes**: in RAID-Z every block is spread across all disks of
  the group, so a group serves small random reads about as fast as *one*
  of its disks, however many it has. Large sequential transfers use them
  all.
- **Rebuilds**: by reading *every* surviving disk and computing, which takes
  long and loads every disk while it runs.

## The write hole, and how copy-on-write closes it

Classic RAID 5 changes a stripe in place: it writes the new data block and
then the new parity block. If the power fails between the two writes, the
parity no longer matches the data, and nobody knows. The stripe looks
healthy until a disk fails and the wrong parity rebuilds wrong data. This is
the *RAID 5 write hole*. Hardware controllers hide it behind a battery-backed
cache; software RAID needs a journal for it.

RAID-Z never updates a stripe in place. Each block is written as a stripe of
its own, sized to the block, into free space, with its parity, and only then
does the filesystem's tree point to it. A crash in between leaves the old
version pointed to and intact. That is why RAID-Z belongs inside the
filesystem rather than beneath it: only a filesystem that knows which blocks
are in use can write every stripe whole.

## The resilver window

{{#diagram redundancy-and-parity-resilver}}

A redundant group that has lost a member is *degraded*. It still serves
every block, but with less redundancy, until a new disk is filled again: in
ZFS's word, *resilvered*. That time is the window in which one more failure
costs data.

The window is long on large disks. A 20 TB hard disk written at about
200 MB/s needs more than a day to be filled, if nothing else uses the
pool, and much longer if the machine keeps working. ZFS resilvers only the
blocks in use, which shortens it on a pool that is not full. During the
window every surviving disk is read from end to end, at the moment its
siblings have just shown their age.

Two effects make the window more dangerous than its length suggests:

- **Unreadable sectors.** A consumer disk's data sheet allows one
  unrecoverable read error in 10^14 bits read, about one in 12.5 TB. Real
  disks do much better than their data sheets, but a rebuild that reads
  tens of terabytes from a group with no redundancy left can meet one, and
  then that block is lost.
- **Correlated failures.** Disks of the same model and batch, bought on the
  same day and worked equally hard, tend to fail close together.

Adam Leventhal's *Triple-Parity RAID and Beyond* (2009) made the argument
that, as disks grow faster than they speed up, single parity no longer
protects a large array, and double parity is the next to fall short. That is why large
hard disks are put in RAID-Z2 or a three-way mirror, and why RAID-Z3 exists.
OpenZFS's *dRAID* goes further for very large arrays: it spreads the spare
space over every disk, so that a rebuild writes to all of them in parallel
and the window shrinks by the number of disks.

## Choosing a layout

The general guidance of OpenZFS's documentation and of storage vendors:

| Layout | Survives | Usable | Suits |
| --- | --- | --- | --- |
| Two-way mirror | 1 disk | 50 % | two disks, flash, random I/O |
| Three-way mirror | 2 disks | 33 % | three disks; data that must not go |
| RAID-Z1 | 1 disk | (n-1)/n | small flash groups; not large hard disks |
| RAID-Z2 | 2 disks | (n-2)/n | four to about twelve hard disks |
| RAID-Z3 | 3 disks | (n-3)/n | wide groups of very large hard disks |
| dRAID | 1 to 3, per group | per group | dozens of disks, fast rebuild |

A pool can join several groups, called *vdevs*, and spreads its data across
them, so twelve disks as two RAID-Z2 groups of six serve twice the random
reads of one group of twelve, at the cost of two more parity disks.
[ZFS pools and datasets](zfs.md) explains vdevs.

## Caveats

- **Redundancy is not a backup.** A mirror copies a deletion, a ransomware
  encryption or a bug's damage to every member at once, faithfully. Only a
  copy elsewhere, kept from earlier, brings data back. RAID protects against
  a disk failing; a backup protects against everything else.
- **A RAID-Z group reads small blocks like one disk.** Wide groups of hard
  disks are slow for databases and virtual machines.
- **Small blocks waste parity in RAID-Z.** A block smaller than the group's
  width still needs its parity sectors and padding; a 4 KiB block on a
  RAID-Z2 of 4 KiB sectors occupies three sectors. A dataset of small blocks
  on wide RAID-Z holds much less than the capacity table promises.
- **Layouts are hard to change.** A vdev's redundancy level cannot be
  changed in place; turning a mirror into RAID-Z2 means a new pool and a
  copy. RAID-Z expansion, added in OpenZFS 2.3, widens a group by one disk
  at a time but keeps old blocks at their old ratio until they are
  rewritten.
- **Hardware RAID hides what the filesystem needs.** A controller that
  presents several disks as one hides which disk returned bad data, so a
  checksumming filesystem on top of it can detect damage but not repair it.
- **Correlated failures are not in the table.** Two disks of a mirror on one
  power supply, one controller or one batch can fail together, and the
  table's "survives" says nothing about that.

## Where atomos uses it

- A pool atomos makes is redundant unless the project says otherwise, and
  less redundancy is written explicitly and acknowledged. The defaults
  decided, and being built with the full set of layouts, are RAID-Z2 for
  four or more hard disks and a three-way mirror for three disks, with
  headroom kept free; [Add a ZFS pool](../../guides/storage/add-a-zfs-pool.md)
  is the guide.
- The boot disks carry identical copies of the boot partitions, written by
  atomos itself, copies rather than a RAID, so that the machine starts from
  any of them; [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  describes the slots they hold. The boot set is chosen apart from the
  pools: two disks unless the machine's file writes `boot.disks` -- `1`,
  acknowledged, or `3` -- each named by its serial in the settings' `boot`.
  atomos Setup choosing them on the machine is planned.
- Disks of one model and batch in one mirror are to be shown in the
  dashboard as information, since nobody can always buy from another batch,
  and their wear is watched (planned).
- A backup lives on another machine, the site's backup hub, because a
  mirror is no backup, as [Backups](../../concepts/backups.md) explains.

## Specifications

- [D. A. Patterson, G. Gibson and R. H. Katz, *A Case for Redundant Arrays of Inexpensive Disks (RAID)*](https://dl.acm.org/doi/10.1145/971701.50214),
  SIGMOD 1988
- [A. Leventhal, *Triple-Parity RAID and Beyond*](https://queue.acm.org/detail.cfm?id=1670144),
  ACM Queue, 2009
- [OpenZFS documentation, *RAIDZ*](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/RAIDZ.html)
- [OpenZFS documentation, *dRAID*](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/dRAID%20Howto.html)
- [OpenZFS manual, `zpoolconcepts(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zpoolconcepts.7.html),
  the virtual devices and how they fail

## Related

- [ZFS pools and datasets](zfs.md), the filesystem the layouts are part of
- [Snapshots, send and receive](snapshots-and-replication.md), the copies
  that redundancy is not
- [Disk health and SMART](disk-health.md), noticing a disk before it fails
- [Availability and failure domains](../availability/availability-and-failure-domains.md),
  the same reasoning applied to whole machines
