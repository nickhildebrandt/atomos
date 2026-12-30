# The filesystem firmware reads

Firmware reads exactly one filesystem, and it is FAT. An EFI System Partition
with `/EFI/BOOT/BOOTX64.EFI` on it is the whole requirement — which is what makes
writing FAT32 a bounded piece of work rather than an adventure.

Every boot disk carries one: a [VM's disk](../planning/the-vm-target.md), and
every disk an installation writes, which the installer gives an ESP and both
slots today (`atomos_engine::disks::installed_disk`, [the disks](disks.md)) --
so this is shared work rather than one target's detour. An ESP on the disks
of the boot set alone, the data-only disks without one
([decision 0003](../decisions/0003-esp-on-every-pool-disk.md) as amended
2026-12-20), waits for the layout by role (roadmap M19.31, M8.24).

## What it deliberately cannot do

| | |
| --- | --- |
| **Long names only where 8.3 does not fit** | `EFI`, `BOOT` and `BOOTX64.EFI` are 8.3 names and are written as such. A name that is not -- a version's UKI, `EFI/ATOMOS/atomos_20261209t0130z.efi`, or its entry, `loader/entries/atomos_20261209t0130z.conf` ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md), roadmap M8.32) -- is written as a long name in pieces before an alias of its own, `ATOMOS~1.EFI`, as VFAT has it (`atomos_fat::names`). A name is one to 255 letters, digits, `.`, `_`, `+` and `-`, neither beginning nor ending with a dot; anything else is **refused**, never shortened: firmware looks for an exact path, and a silently truncated one is a machine that does not boot. Two names that differ only in case are one name |
| **No editing** | A filesystem is assembled in memory and handed on, like everything else here ([decision 0010](../decisions/0010-the-tree-is-data.md)). What is changed in place -- another system's ESP `atomos install --beside` writes to, the one PID 1 repairs before it mounts it -- is the editor's (`atomos_fat::edit`), never this writer's. A volume atomos changes as a whole -- an ESP's UKIs put, renamed and taken away -- is changed by one transaction (`atomos_fat::transaction`, REQ-BOOT-195, roadmap M7.60): the new tree written beside the old, verified, and committed by one block |
| **Only what holds anything** | The volume comes back as its pieces — the reserved sectors and both tables, each directory, each file — with everything between them zero. A file's contents are the caller's own bytes, not a copy: an ESP is a gibibyte around a UKI of some forty megabytes and a boot loader, and neither the zeros nor a second copy of a UKI is held ([measurement 0016](../measurements/0016-the-esp-as-pieces.md), taken when a UKI carried the system and was hundreds of megabytes) |
| **No free-space bookkeeping** | Clusters are handed out in order, once — and none to a file of no bytes, whose entry says cluster zero as the specification has it |

**In the disk's own sectors.** The boot sector states its bytes per sector,
and firmware and kernel read the volume only where that is the disk's
logical sector. The volume is built in either size from one function
(`atomos_fat::write::write`, decision 0133): a cluster is 4096 bytes, eight
sectors of 512 or one of 4096; the 32 reserved sectors, the information
sector at sector 1 and the backup boot sector at sector 6 are the same in
either, counted in the volume's own sectors.

**Where it lies on its disk.** The boot sector says how many of the disk's
sectors come before the volume (`BPB_HiddSec`, fatgen103): the partition's
first sector, as the table places it -- 2048 for an ESP a mebibyte into a
disk of 512-byte sectors, 256 on one of 4096. Firmware ignores it; a reader
that holds a volume to its partition finds it where it is.

What is *not* optional is the arithmetic. A boot sector whose numbers disagree
with each other is a filesystem some firmware mounts and others do not — the
worst class of fault this project can ship, because it works on the machine it
was tested on. So the numbers are derived from one another rather than written
twice, and a volume asked to be FAT32 -- the ESP is -- refuses to be smaller
than FAT32's own floor of 65 525 clusters: below it the specification says the
volume is FAT16, and a volume that claims FAT32 with fewer is one some firmware
will not touch.

## Three things that were found by asking somebody else's implementation

The first made a volume some sizes of which no reader opened:

- **The table is sized to the clusters every reader counts.** A reader works
  the cluster count out from the space the reserved sectors and both tables
  leave. Sizing the clusters first and the table after left, at 507 MiB and
  every 513 MiB above it — sizes an ESP grew to around a UKI that carried the
  system, before decision 0061 — one
  cluster's worth of space unclaimed, which every reader counted as a cluster
  the table had no entry for; `mtools` refused the volume. The table is now the
  smallest that holds an entry for every cluster the space beside it makes, and
  that count is the one written down.

The other two would have produced a filesystem that looks right and reads as
empty:

- **The root directory has no `.` and `..`**, and the two slots cannot simply be
  left blank — an entry whose first byte is zero means *end of directory*, so
  every reader stopped at the first one and reported an empty disk.
- **`.` and `..` are written literally**, not split on the dot the way every
  other name is. Split, they become two entries with no name at all.

## The oracle

§7: the tool that reads the file says whether the file is right. Here that is
`mtools` — an implementation of FAT written by somebody else, from the days when
that was the only filesystem there was:

| | |
| --- | --- |
| `minfo` | It is a FAT32 volume, with the geometry the boot sector claims |
| `mdir` | The directory tree walks, and `/EFI/BOOT/BOOTX64.EFI` is where firmware will look |
| `mtype` | The file comes back byte for byte, including one whose cluster chain crosses a boundary |

Those run in the `mechanism` stage where `mtools` is installed, and are a named
skip where it is not. The structural claims — the volume's size, the signature,
the chain in the allocation table, and that two identical inputs give identical
bytes (§13) — are checked without it.

## Related

- [The UKI](uki.md) — what goes on it, beside systemd-boot and the machine's own files
- [The VM target](../planning/the-vm-target.md) — what needs a disk rather than a file
