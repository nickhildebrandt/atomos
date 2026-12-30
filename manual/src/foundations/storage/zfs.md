---
type: explanation
---

# ZFS pools and datasets

A filesystem that trusts its disks believes whatever they return, and a
disk sometimes returns other bytes than were written, without an error. ZFS
trusts no disk: it checksums every block, keeps the checksum apart from the
block, and repairs what fails the check from a redundant copy. It also
replaces the separate layers of RAID, volume manager and filesystem with
one. This page explains how a pool is built from virtual devices, how
copy-on-write and the tree of checksums work, what a dataset is, how ZFS
caches, and what a pool needs to stay fast and safe.

This page builds on [Disks, partitions and filesystems](disks-and-filesystems.md)
and [Redundancy and parity](redundancy-and-parity.md), and touches
[Hashes and hash trees](../cryptography/hashes-and-hash-trees.md).

## Where it comes from

Jeff Bonwick and Matthew Ahrens designed ZFS at Sun Microsystems from 2001;
it shipped with Solaris 10 in 2006 and was published as open source in
OpenSolaris under Sun's CDDL licence. After Oracle closed OpenSolaris in
2010, the open code lived on in illumos, FreeBSD and the ZFS on Linux
project, which came together as *OpenZFS* in 2013. OpenZFS 2.0 (2020)
united the Linux and FreeBSD code in one repository. Because the CDDL and
the Linux kernel's GPL are considered incompatible, ZFS is not part of the
kernel's own source: it is built as a separate kernel module.

## Pools and virtual devices

{{#diagram zfs}}

ZFS has no partitions or volumes of fixed size. All disks of a *pool*
contribute their space to one store, and every filesystem of the pool draws
from it as it needs.

A pool is built from *virtual devices*, vdevs:

- **Data vdevs** hold the data. Each is a single disk, a mirror, or a RAID-Z
  or dRAID group, and its redundancy is its own. The pool spreads new
  writes across all its data vdevs. A pool survives only what each of its
  vdevs survives: if any vdev is lost, the pool is lost, so a pool of two
  mirrors survives one disk of each mirror and not both disks of one.
- **Special vdevs** hold metadata, and optionally small blocks, on fast
  flash in front of a pool of hard disks. They are as vital as the data
  vdevs and need the same redundancy.
- **Log vdevs**, the *SLOG*, take synchronous writes quickly (see below).
- **Cache vdevs**, the *L2ARC*, extend the read cache onto flash.
- **Spares** stand by to replace a failed disk.

Each disk of a vdev is written in units of 2^`ashift` bytes. `ashift` is
fixed when the vdev is created; at 12, the unit is 4 KiB, which suits
every current disk whatever sector size it reports.

## Copy-on-write and the tree of checksums

{{#diagram zfs-checksums}}

ZFS stores everything as a tree of blocks. Each block is found through a
*block pointer* in its parent, and the block pointer holds, besides where
the block lies, the block's *checksum*. The checksum of a block is therefore
never stored in the block itself, where a disk that wrote the wrong block,
or wrote to the wrong place, would also have written a matching checksum. It
is stored one level up, and that block's checksum one level higher, up to
the root of the tree, the *uberblock*. The structure is a Merkle tree, the
same idea as a verified boot image's hash tree.

ZFS never overwrites a block in use. A change is written to free space; the
block pointers that lead to it, which now hold a new checksum, are written to free
space too, and so on up to the root. ZFS collects the changes of a few
seconds into a *transaction group* and ends each one by writing a new
uberblock into one of the slots of a ring at the start and end of every
disk. Until that last write, the disk holds the previous transaction group
whole; after it, the new one. There is no moment at which the pool is
inconsistent, and so no checker to run after a crash.

Reading follows the tree down and checks every block against its pointer.
When a block fails its checksum:

1. ZFS reports a *checksum error* against the disk that returned it.
2. If the vdev is redundant, it reads the block from another mirror member
   or computes it from parity, checks that copy too and returns the good
   one.
3. It writes the good copy back over the bad one: *self-healing*.

Without redundancy, ZFS still notices the damage and returns an error
rather than wrong data, which is far better than not knowing. A *scrub*
does the same for every block of the pool, on purpose, so that damage in
data nobody reads is found and repaired while the redundancy to repair it
is still there.

The checksum is a fast checksum by default (Fletcher-4) or a cryptographic
hash (SHA-256, SHA-512, BLAKE3) by choice. Either finds damage; only a
cryptographic hash also resists someone who chooses the damage.

## Datasets and their properties

A pool holds *datasets*, organised as a tree of names such as `tank`,
`tank/db` and `tank/db/wal`:

- A **filesystem** dataset holds files and directories and is mounted.
- A **volume**, a *zvol*, is a block device of a given size, used as a
  virtual machine's disk or under another filesystem.
- A **snapshot** is a read-only image of a dataset at one moment, and a
  **bookmark** is a mark of that moment without its data.
  [Snapshots, send and receive](snapshots-and-replication.md) explains both.

Every dataset has *properties*, inherited down the tree unless set: where
it is mounted, its compression, its quota and reservation, its encryption,
its `recordsize`. Properties make one pool serve very different data well:

- **`recordsize`** is the largest block a file is written in, 128 KiB by
  default. A database that reads and writes 8 KiB or 16 KiB pages runs
  better on a dataset whose record size matches its page; a store of large
  media files on 1 MiB records. A volume's equivalent, fixed when it is
  made, is `volblocksize`.
- **`compression`** compresses every block as it is written; with LZ4 it
  costs almost nothing and often speeds things up, since less is written.
- **`quota`** bounds what a dataset and its descendants may hold;
  **`reservation`** guarantees them space whatever else fills the pool.
- **`atime`** says whether every read writes the time of access, which on
  copy-on-write means a write for every read; it is usually off.

## Caches: the ARC, the ZIL and the SLOG

ZFS keeps its own read cache in memory, the *Adaptive Replacement Cache*
(ARC), after the algorithm of Megiddo and Modha (2003). It remembers both
the blocks used recently and the blocks used often, and shifts its memory
between the two by what it sees, which serves a mix of a backup's single
pass and a database's hot pages better than a plain least recently used
cache. Its size is bounded by a maximum, by default about half the memory on
Linux, and it gives memory back when the system needs it, though not as
quickly as the kernel's own page cache does.

A program that writes *synchronously* -- a database that must know a
transaction is on stable storage before it answers -- cannot wait for the
next transaction group. ZFS writes such writes at once into the *ZFS intent
log* (ZIL), a log within the pool, and answers. Normally the ZIL is only
read after a crash. A separate fast device for it, the SLOG, shortens the
wait for synchronous writes on a pool of hard disks; it must have
power-loss protection, or it loses exactly what it promised to keep.

## Caveats

- **A full pool is a slow pool.** Copy-on-write needs free space for every
  change, and finding it grows slower as the pool fills, sharply beyond
  about 80 to 90 percent on hard disks. A pool that fills completely can be
  hard to free, because even deleting needs space. Headroom kept in reserve
  is the remedy.
- **Any lost vdev loses the pool.** A single disk added to a pool of mirrors
  by mistake becomes a vdev without redundancy, and removing a vdev is only
  possible in some layouts.
- **`ashift` is fixed for a vdev's life.** A vdev created with 512-byte
  units on a 4 KiB disk stays slow, and mixing them later is refused.
- **Checksums need memory that holds.** A block corrupted in memory before
  it is checksummed is written and checksummed as corrupt. ECC memory
  closes that gap; ZFS without it is still safer than a filesystem without
  checksums.
- **Deduplication costs far more than it saves** on almost all data: its
  table must stay in memory or every write waits for the disk.
- **A module outside the kernel** has to be built for every kernel the
  machine runs; a kernel it does not build for cannot use the pool.
- **The ARC competes for memory** with the applications; left unbounded on
  a machine that runs large services, it can crowd them.

## Where atomos uses it

- ZFS is atomos's one filesystem for data: every pool is ZFS, built from
  upstream OpenZFS in the build sandbox for exactly the kernel the image
  carries, and signed with the project's own Secure Boot keys. It is the
  one kernel module atomos takes from outside Debian's archive.
- atomos Setup creates a machine's pools when it installs the machine, with
  `ashift` of at least 12 -- more where a disk writes larger blocks whole -- LZ4
  compression, no access times, the features of OpenZFS 2.4 alone
  (`compatibility=openzfs-2.4`, so that an image of the series before can
  still import them) and datasets mounted by atomos's own units;
  it imports a pool only by the identifier it recorded, scrubs monthly,
  trims weekly and checks health and room daily.
  [Add a ZFS pool](../../guides/storage/add-a-zfs-pool.md) is the guide.
- How much memory the ARC may take is a choice every machine with a pool
  writes down: its file cache's share of the memory the services leave. A
  budget that recommends the share from what the machine runs is being
  built.
- Deduplication cannot be switched on, and block cloning is off. OpenZFS
  can copy a file by sharing its blocks, but an open defect of its own can
  leave such a copy with wrong contents. Until a release of OpenZFS that
  atomos ships fixes it, a copy on a pool is an ordinary copy, which takes
  the time to write the file and its full room.
- Direct I/O is off. OpenZFS can write what a program asks to bypass the
  cache straight to the disks, but an open defect of that path can stop
  the whole system when several writers fill one new file that way at
  once. Until a release of OpenZFS that atomos ships fixes it, such a
  write still works, and goes through the cache like every other write.
- The system itself is not on ZFS: it is a verified, read-only image, and a
  pool holds only what the machine keeps, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.

## Specifications

- [OpenZFS documentation](https://openzfs.github.io/openzfs-docs/), among it
  [`zpoolconcepts(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zpoolconcepts.7.html),
  [`zfsprops(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zfsprops.7.html)
  and [`zpoolprops(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zpoolprops.7.html)
- [N. Megiddo and D. S. Modha, *ARC: A Self-Tuning, Low Overhead Replacement Cache*](https://www.usenix.org/conference/fast-03/arc-self-tuning-low-overhead-replacement-cache),
  USENIX FAST 2003

## Related

- [Redundancy and parity](redundancy-and-parity.md), the layouts of a vdev
- [Snapshots, send and receive](snapshots-and-replication.md), what
  copy-on-write makes cheap
- [Encryption at rest](encryption-at-rest.md), ZFS's native encryption
- [Compression and memory](compression.md), LZ4 and zstd
- [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md), the
  idea beneath the checksums
