---
type: explanation
---

# Disk health and SMART

A disk rarely fails without warning. Before it dies it moves bad sectors
aside, retries reads, runs hotter or wears out its flash, and it keeps
counts of all of that. Nobody reads those counts by hand, so the only way
to hear those warnings is to ask the disk regularly and to say loudly what
it answers. This page explains what disks report about themselves, through
SMART on SATA and SAS disks and the health log on NVMe drives, how
self-tests work, what a filesystem with checksums adds, and how little any
of it can promise.

This page builds on [Disks, partitions and filesystems](disks-and-filesystems.md)
and [Redundancy and parity](redundancy-and-parity.md).

## How a disk fails

A hard disk is a mechanism: platters spinning at 5,400 to 7,200 turns a
minute, heads flying nanometres over them, a motor and an arm. It fails
mechanically -- a bearing, a head touching the platter -- or in its
magnetic surface, sector by sector. A disk keeps spare sectors for that:
when a sector can no longer be written reliably, the disk *reallocates* it
to a spare, invisibly to the system. A growing number of reallocations is
the surface wearing away.

An SSD has no moving parts and fails differently. Flash cells wear out with
every erase; the drive spreads its writes evenly (*wear levelling*) and
keeps spare blocks to replace worn ones. Its endurance is rated in terabytes
written or in drive writes per day. SSDs also fail suddenly, in their
controller or firmware, often with no warning at all.

## SMART on SATA and SAS disks

{{#diagram disk-health}}

*Self-Monitoring, Analysis and Reporting Technology*, SMART, grew out of
IBM's and Compaq's failure prediction of the early 1990s and became part of
the ATA standard. A SATA disk keeps a table of *attributes*, each with a raw
value, a value normalised by the manufacturer to a scale such as 1 to 253,
and a threshold below which the manufacturer considers the disk failing.
If any attribute crosses its threshold, the disk's overall assessment
becomes *failing*.

The attributes and their meaning are partly the manufacturer's own; some
are common and telling:

| ID | Attribute | What a rising raw value means |
| --- | --- | --- |
| 5 | Reallocated sectors | sectors moved to spares: the surface wearing |
| 187 | Reported uncorrectable | reads the disk could not correct |
| 188 | Command timeout | operations that did not finish in time |
| 197 | Current pending sectors | sectors waiting to be reallocated, unreadable now |
| 198 | Offline uncorrectable | sectors found bad by the disk's own scan |
| 199 | UDMA CRC errors | damage in the cable or connector, not the disk |
| 194 | Temperature | heat; sustained heat shortens a disk's life |
| 9 | Power-on hours | age |

SAS disks report similar facts in their own log pages, without the
attribute table.

### Self-tests

A disk can also test itself while it keeps serving requests. A *short
self-test* checks the electronics and a sample of the surface in a minute
or two; a *long self-test* reads the whole surface at the disk's own pace
and can take many hours on a large disk. A failed self-test names the first
block it could not read, which is a clear sign to replace the disk.

## The health log of NVMe drives

NVMe drives report their health in one standard log page, the *SMART /
Health Information* log, defined by the NVM Express Base Specification
rather than left to each manufacturer:

- **Critical warning**: bits for spare capacity below its threshold,
  temperature beyond its limits, reliability degraded, the drive put into
  read-only mode, a failed volatile memory backup.
- **Composite temperature** and its warning and critical thresholds.
- **Available spare**, in percent, and the threshold the drive warns at.
- **Percentage used**: the manufacturer's estimate of how much of the
  drive's rated endurance is spent. It may exceed 100, which means the
  rating is passed, not that the drive has failed.
- **Data units read and written**, each unit 1,000 sectors of 512 bytes.
- **Media and data integrity errors**: errors the drive could not correct.
- **Unsafe shutdowns**: how often the power went without warning.

Because the log is standard, "percentage used" means the same on every
NVMe drive, which no SATA attribute does.

## What the filesystem adds

A disk reports what *it* knows went wrong. It cannot report a block it
returned wrong without knowing: a firmware fault, a write that went to the
wrong place, a bit that flipped on the way. A filesystem that checksums
every block, as ZFS does, catches exactly those and counts them per disk:
read errors, write errors and checksum errors. A disk with a clean SMART
report and rising checksum errors in ZFS is failing in a way SMART does not
see, or sits on a bad cable or controller.

Regular *scrubs* make ZFS read every block on purpose, so that silent
damage shows up while redundancy can still repair it. Scrubs and long
self-tests both read whole disks; run at the same time, each takes twice as
long.

## Error recovery and redundancy

A disk without error recovery control that meets an unreadable sector may
retry for a minute or more, hoping to read it after all, because for a lone disk that sector is
the only copy. In a redundant group that behaviour is harmful: the system
waits a minute for a block it could have read from the other copy in
milliseconds, and may even drop the whole disk as unresponsive. Disks meant
for arrays let the system bound that time, by *error recovery control*
(SCT ERC, often set to seven seconds), so that the group answers from
redundancy instead.

## Caveats

- **SMART predicts poorly.** Google's study of more than 100,000 disks
  (2007) found that more than a third of the disks that failed had shown no
  SMART warning at all. Backblaze found that most failed disks had shown a
  rise in at least one of five attributes (5, 187, 188, 197, 198), and a few
  percent of healthy disks had too. A clean report is no promise; a bad one
  is a reason to act.
- **The overall assessment is the manufacturer's.** Thresholds are set to
  avoid warranty returns, and a disk often passes its overall check while
  its raw counts are already alarming.
- **Not every path passes SMART through.** Many USB enclosures and some RAID
  controllers hide it, and virtual disks have none: the host has to watch
  the real ones.
- **SSDs die suddenly.** Wear is predictable; a controller fault is not.
  Redundancy, not monitoring, is what survives that.
- **Correlated wear.** Two SSDs of one model in a mirror, written equally,
  wear out together. Their wear readings say so in advance.
- **A warning nobody reads is no warning.** Monitoring is only as good as
  the path its findings take to a person.

## Where atomos uses it

- Every atomos image runs `smartd` on real hardware, watching and reading
  every SATA, SAS and NVMe disk, and changing one thing alone: at its start
  `smartd` turns SMART on in every ATA disk it watches, another system's
  too, which no setting of it avoids and which ends when atomos watches the
  disks without it. A failing disk is written to the journal at its
  critical level, as [Journal integrity](../../concepts/journal-integrity.md)
  describes the journal that keeps it.
- The disks atomos holds whole -- the one it started from and its pools'
  members', where every partition is one atomos laid out -- and only those
  are given a short self-test every Sunday at 03:00 and an extended one on
  the fifteenth of every month at 04:00, apart from the pools' monthly
  scrub; every other disk, another system's beside atomos among them, is
  read alone. A native SCSI or SAS disk, whose self-test is SCSI's own, is
  not yet given one: it is said in doubt at each run. No command wakes a
  disk asleep at its time, but finding the disks atomos holds reads every
  disk's partition table, which may wake one that is spun down; and a
  running test is never cut short.
- ZFS's event daemon, confined, writes every read, write and checksum error
  of a pool into the journal, and atomos checks each pool's health and room
  daily; [Add a ZFS pool](../../guides/storage/add-a-zfs-pool.md) is the
  guide.
- Memory errors counted by the kernel's EDAC and the hardware's
  temperatures and fans are watched beside the disks, since a disk is not
  the only part that fails slowly.
- SMART wear as a metric with alerts, disks of one batch in one mirror shown
  as information, and error recovery control set on every disk of a
  redundant group are planned.

## Specifications

- [NVM Express Base Specification](https://nvmexpress.org/specifications/),
  the *SMART / Health Information* log page
- [INCITS ATA/ATAPI Command Set, ACS-4](https://www.t13.org/),
  the SMART feature set and SCT Error Recovery Control, published by the
  T13 committee
- [E. Pinheiro, W.-D. Weber and L. A. Barroso, *Failure Trends in a Large Disk Drive Population*](https://www.usenix.org/conference/fast-07/failure-trends-large-disk-drive-population),
  USENIX FAST 2007
- [smartmontools, `smartd.conf(5)`](https://manpages.debian.org/trixie/smartmontools/smartd.conf.5.en.html),
  as Debian 13 ships it
- [OpenZFS manual, `zpool-scrub(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zpool-scrub.8.html)

## Related

- [Redundancy and parity](redundancy-and-parity.md), what survives the disk
  that monitoring did not foresee
- [ZFS pools and datasets](zfs.md), checksums and scrubs
- [Disks, partitions and filesystems](disks-and-filesystems.md), sectors and
  flash
- [Availability and failure domains](../availability/availability-and-failure-domains.md),
  failures that come together
