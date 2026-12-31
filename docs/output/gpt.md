# The table a disk begins and ends with

A disk image is a partition table, some partitions, and a second copy of the
table at the other end. This is the table: one function from a list of partitions
to the bytes at the front and the bytes at the back, with nothing between them —
what goes between them is the partitions, and the installer does not hold a
disk in memory twice.

The installer lays it out on every disk it writes: a virtual machine's disk,
an ESP and the slots and -- where the configuration asks for them -- one
partition per pool, as the one raw image every hypervisor imports; an installed
machine's disks; the project's medium
([the disks](disks.md)). One table serves them all, in the logical sectors
of the disk it goes onto.

## What a GPT is

| Where | What |
| --- | --- |
| LBA 0 | A **protective MBR**: one partition of type `0xEE` covering the disk |
| LBA 1 | The **primary header**: where the entries are, how many, how big, and two CRCs |
| LBA 2–33, or 2–5 | The **entry array**: 128 bytes per partition, 128 entries, 16 KiB |
| The 32 sectors before the last, or 4 | The **backup entry array** |
| The last LBA | The **backup header** |

### Counted in the disk's own sectors

An LBA is a logical block of the disk: 512 bytes on nearly every disk, 4096
on a disk of native 4096-byte sectors (4Kn). The firmware looks for the
header at LBA 1 in the disk's own block, byte 512 or byte 4096, so the table
is written in the sector size of the disk it goes onto, from one function
that takes it (`atomos_boot_disk::sector::Size`): the entry array fills 32
sectors of 512 or 4 of 4096, the first usable LBA is 34 or 6, and the backup
at the end is 33 sectors or 5. The protective MBR is the first 512 bytes of
LBA 0 in either, the rest of a 4096-byte sector zero. A table is read in the
size it is said to be in; one of the other size is no table there, as the
firmware finds none
([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).

The protective MBR is entirely defensive. A tool that understands only MBR sees a
partition of an unknown type filling the disk, and therefore sees no free space to
offer anybody — which is the difference between a disk that is left alone and one
that gets helpfully repartitioned.

The backup is not optional either: a disk with only a primary header is one the
kernel complains about, and firmware is entitled to prefer the backup. Both are
written and they agree — they differ in exactly three fields: where each one
is and where the other is, swapped, and where its copy of the partition entries
starts — the backup's are just before it, at the end of the disk. A backup
header pointed at the primary's entries is the classic GPT mistake; every reader
that checks the backup then reads the wrong sectors.

## The identifiers are derived, never random

A GPT needs a GUID for the disk and one for every partition, and the obvious way
to make one is randomly. That would put a fresh identifier in every image, so two
builds of one configuration would differ — the [§13](../../CONTRIBUTING.md) defect
this project is built to avoid.

So a GUID arrives at the encoder as **data**. Deriving it is the caller's
business: it comes from the configuration, which makes it stable across builds of
one machine and different between two machines. The encoder's job is the bytes.
The one exception is the partition of a pool's member, which the machine takes
by the GUID its ESP lists: derived from a key of the machine's own instead, or
drawn at random by the installer, so nobody foresees it
([storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).

## The three traps

All three produce a table that is well-formed and wrong, which is worse than one
that is malformed: a malformed table is refused by everything, and a wrong one is
read differently by everything.

| | |
| --- | --- |
| **Mixed endianness** | A GUID is written `C12A7328-F81F-11D2-…` and stored with its first three groups little-endian. A table with them the other way round identifies every partition as something nothing mounts, so the conversion happens in exactly one place and the test checks it against the bytes a real ESP has |
| **The header CRC's extent** | It covers exactly 92 bytes, with its own field zeroed. A CRC over the whole sector is the classic way to write a table every tool calls corrupt |
| **Last sector, not one past it** | An entry says where a partition *ends*, and an off-by-one here is a partition that overlaps the next one or leaves a gap |

The checks that refuse a table are all of the same kind: a partition outside the
disk, two partitions on one sector, a partition inside the table itself, a
partition of no size, a name that would have to be cut. Each of those would
produce a disk somebody has to debug with a hex editor.

## The oracle

§7: the tool that reads the structure says whether the structure is right. Here it
is `partx --show --bytes`, util-linux's own reader, which lists the partitions it
finds — and it finds two at the sectors the table named, which means it read the
GPT rather than the protective MBR. The `mechanism` stage runs it; a machine
without `partx` gets a named skip rather than a quiet pass.

`file(1)` was tried first and is not used: version 5.46 describes the protective
MBR and says nothing about the GPT behind it, so it would have been a test that
passes for a table that is not there.

## What is not here

**Nothing resizes, moves or reads a table.** A table is written once, whole, like
everything else in this crate ([decision 0010](../decisions/0010-the-tree-is-data.md)).
Reading one back is a test's business, and the test borrows somebody else's
implementation to do it.
