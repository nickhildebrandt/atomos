# atomos-pools

The check the unit that creates a pool at the machine's first start asks
before it creates anything (Q-370,
[`storage`](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)):
`atomos-pools <pool> <disks> mirrored|single internal|external`; and the
keeper of the GUID each pool was created with, which binds the pool to the
machine — given after the creation as `atomos-pools <pool> <disks>
mirrored|single internal|external <guid>`, asked by the import as
`atomos-pools <pool> internal|external`. The last word is the pool's
configuration's, `external: true` or not, which the unit carries in the
signed image: whether the pool's members may be on disks anybody can take
out. An image with a pool carries
it as `/usr/lib/atomos/atomos-pools`, root's alone, linked against the image's
own libraries — the C library and OpenSSL's libcrypto, which OpenZFS's own
programs link on the same machine — which the build checks. It creates
nothing itself: it reads the disks, decides, clears only what a creation
of its own machine cut short left, and keeps the GUIDs.

## Why it is a program of its own

It was `atomos-init`'s, which reads a disk's partition table already to find
the ESP. A label's checksum is a SHA-256, and every hash atomos takes is
OpenSSL's ([CONTRIBUTING §4](../../CONTRIBUTING.md)); PID 1 links the C
library alone, which its initramfs carries. So the check is a crate and a
program of its own on the target side, reading a table's entries with
`atomos-init`'s reader, and running no other program (§3): what libblkid
would say of a member, it says itself, from a table of signatures of its own.

## What it reads

The list of the members on the ESP, `/efi/EFI/atomos/members.id`, a line per
member, `<pool>:<n> <partition GUID> <internal|external>`, written by
whoever marked them — the `vm` target, `atomos install`, `atomos test`, the
installer. None there, and it creates nothing, and says so; a line that is
not a member, its GUID and what carried its disk, or one listed twice, and
the same.

Then every disk's partition table, through sysfs — each partition's number,
size and disk, the disk's table off its device. A member is a partition
**whose GUID is listed** for the pool and a number, of atomos's member type
(`a9bfc33b-a71f-4296-b2bf-445dbabb14dc`) and named `<pool>:<n>` for that
number. One marked as the pool's and not listed is passed over unread, and
named at the journal's warning level; one listed and of another type or name
refuses the pool. A listed member is **carried as the list says**, or the
pool is refused, both named, the partition never read: `external` where the
disk's `removable` is 1, a device among those it hangs off in sysfs is of the
subsystem `usb`, `mmc`, `thunderbolt`, `firewire` or `ieee1394`, or one says
it is `removable`, as the kernel says of a PCI device behind a port the
firmware calls external — and `internal` otherwise. One found `external` of
a pool whose unit says `internal` is refused, whatever the list says of it,
the reason named and the partition never read: the list is on the ESP, which
nothing signs, and whoever can write it can list their own stick as
`external`; whether a pool's members may be there at all is the
configuration's, signed with the image. One listed and found `external` of a
pool that says `external` is taken, and said once at the journal's notice
level, naming what carries it. And a listed GUID **on more than one
partition** refuses the pool, every partition named: one is a copy, and none
is picked. The import, `atomos-pools <pool> internal|external`, asks every
look of the creation's too, and one more: the four labels of **every other
partition**, and of every disk without one, read, and the import refused,
naming it, where one carries the pool's labels of the GUID kept — a member
copied onto a stick under another partition GUID, which ZFS, looking at every
device, would take into the pool; one that cannot be read refuses it as well,
never taken for one that holds none. Then it says `recorded <guid>` and the
devices of the members it took, `/dev/<name>` each, which the import names to
`zpool import -d` one by one, so that ZFS looks at nothing else.
The GUIDs
on the list are ones nobody foresees — the build derives them from a key of
the machine's own, the installer and `atomos test` draw them at random
([storage](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded))
— though no secret against whoever holds the disk, which is what binding the
carrier and refusing copies are for. Of each member it reads the four places
ZFS writes a label —
two at the front, two at the end of the size aligned to 256 KiB — and finds
it:

- **empty** — noughts at all four;
- a **pool's** — an uberblock that committed a transaction, past transaction
  group nought, in a label whose configuration's checksum holds; and whose,
  as its configuration says it — the pool's `name`, its `pool_guid` and the
  `hostid` of the machine that had it last, read from the list `nvlist_pack`
  packs in XDR, its own pairs alone — every committed label saying the same;
- **cut short** — every place noughts or a label as `zpool create` writes
  it, at least one a label, and no uberblock in any past transaction group
  nought: a creation a crash ended;
- **anything else**.

A label is one as `zpool create` writes it where its first 8 KiB are
noughts and its boot environment, configuration and uberblock ring each
carry ZFS's embedded checksum, and it holds: `ZEC_MAGIC`, then the SHA-256
of the block with the checksum's four words replaced by the block's place on
the device — OpenZFS's `zio_checksum_label_verifier` — each word eight bytes
of the digest read big-endian, in the byte order the magic is in. The
digest is OpenSSL's. A stray magic, a checksum that does not hold, or
anything beside a label is anything else.

And of every member that is not a pool's it looks for the signature of
another format, where libblkid looks for it — its sources in util-linux
are the reference: ext2/3/4, XFS, Btrfs, LUKS1 and LUKS2 (both headers),
Linux swap at each page size, md RAID 0.90, 1.0, 1.1 and 1.2, an LVM2
physical volume, bcache, VDO, NTFS, exFAT, FAT, ISO 9660, squashfs, EROFS,
F2FS, and a GPT or an MBR inside the partition. One found makes the member
anything else, whatever its labels' places hold, and the refusal names the
format. The table knows nothing of ZFS's labels: the two looks are
independent of each other.

## The GUIDs it keeps

The GUID `zpool create` drew for each pool the machine created, in
`/efi/EFI/atomos/pools.id` — on the ESP the machine booted from, beside its
ID, which `atomos-init` mounts at `/efi` for an image that carries this
program, root's alone — a line per pool, `<pool> <guid>`, in decimal. The
ESP because it is the machine's own, outlasts a boot and is open before any
pool is: the root is the image's and forgets, the host ID is made of the
machine's ID at every start ([below](#the-machines-host-id)), and a pool
cannot vouch for itself. A GUID is
kept once, under a lock — two pools created at one start write at once — and
synced with its directory; never kept over with another. A last line without
its end is a write a crash cut short, read as never written and written over;
any other line that is not a pool and its GUID binds no pool, and every
answer fails.

## What it says

Asked about a pool whose GUID is kept, it says `recorded <guid>` and looks at
nothing: the pool was created, and **is never created again**. Otherwise,
on a machine with a host ID and its ESP at `/efi`, it waits for every member
from one to `<disks>`, looking once a second, a minute at most, and then says
on its standard output `made <guid>` — a member holds the pool, of its name
and last had by this machine's host ID, every such member one GUID, which it
keeps now — or `create <vdevs>`: every member there, once, empty or cut
short, of one size within 16 MiB and at least 64 MiB, laid out as `zpool
create` takes it (`mirror a b` pairs, an odd disk a `spare`, or a stripe).
Before it says `create`, it clears what a creation cut short left — noughts
at the four places, as `zpool labelclear` writes — and nothing else ever.
Everything else it refuses, at the journal's error level on its standard
error, and exits 1: a member missing after its minute, two of one number, of
other sizes, too small, or holding anything — a format by name, a pool of
another name, of another host ID or of none, or two pools' GUIDs; a machine
without a host ID; an ESP not there, or a record it cannot read.

Given a GUID after the creation, it keeps it and says `recorded <guid>`.
Asked by the import, `atomos-pools <pool>`, it says `recorded <guid>`, or
refuses a pool whose GUID is not kept — one this machine never created.

## The machine's host ID

A ZFS pool carries the host ID of the machine that imported it last, and is
not imported by another without `-f`, which atomos never says
([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)): so a
machine's host ID is its own, and the same at every boot. It is made of its
machine ID — the last of its four groups of eight hexadecimal digits that is
not all noughts, read as a number, the last because in an ID made as systemd
makes one those are random throughout — which the machine keeps on its ESP
([Q-130](atomos-init.md#the-machines-id)) and systemd places in
`/etc/machine-id` before any unit runs.

`atomos-pools hostid`, which `atomos-zfs-hostid.service` runs at every start
before any pool is created or imported ([storage](../modules/storage.md)),
writes it to `/etc/hostid`, four bytes in the machine's own order, as
`sethostid(3)` writes it, and says so on its standard output:

```
the host ID is e5f60718, of the machine ID
```

**A unit of its own, not the ARC's.** The ARC's most is written by
`atomos-zfs-arc.service`, of the same program, and the host ID could have
been a second step of it. It is not: each unit does one thing and may write
one path, the host ID's needs no order after ZFS's module is loaded where
the ARC's does, and a failure of the one leaves the other written.

**The file, which every reader reads.** OpenZFS's module reads `/etc/hostid`
where its parameter `spl_hostid` holds none (`zone_get_hostid`), and its
programs read the module's answer, `/proc/sys/kernel/spl/hostid` — or,
where they are not shown `/proc/sys`, as no unit of atomos's that runs
`zpool` is (`ProcSubset=pid`), the file itself (`get_system_hostid`). Given
to the parameter alone, the host ID was the module's and not those units':
`zpool status` said the pool just created was another system's
("Mismatch between pool hostid and system hostid"), and the import at the
next start refused it ("pool was previously in use from another system"),
in QEMU on 2026-12-25. The image lays `/etc/hostid` empty — no host ID to
OpenZFS, which reads four bytes or none, while the C library's
`gethostid(3)` makes one of the host's address instead —
so that the unit is granted that one file of `/etc` to write, and nothing
else. Until 2026-12-25 `atomos-init` wrote it before systemd; only a pool
needs the host ID, and a unit before the pools is where that belongs (the
makeshift list's B4-07).

A machine ID that cannot be read, or holds none, and a file that cannot be
written give no host ID: said at the journal's error level, and the unit
fails. Its failure needs no import ordered to fail with it: OpenZFS without
a host ID imports no pool another host ID had last, and the creation refuses
a machine without one (above).

**A machine ID made for the boot.** A machine whose ID could not be kept on
its ESP runs with one systemd made for the boot, and is given the host ID of
that. It creates and imports no pool of itself, as its ESP, where the list of
members and the GUIDs are, is not mounted. A pool a person imports by hand on
that boot, with `zpool import -f`, carries that boot's host ID in its
labels, and at the next start — the machine's own ID back, and so its own
host ID — the machine's import, which never forces, refuses it as another
system's. Before 2026-12-25 such a boot had no host ID, and the labels none.
The way out is the one for a pool another machine had last
([storage](../modules/storage.md)): at that next start the pool is imported
once by hand with `zpool import -f`, which writes the machine's own host ID
into its labels, and the machine's own import takes it at every start after.
A pool exported with `zpool export` before the boot that imported it ends is
imported at the next start without it.

**Claimed** where the machine has a pool: `storage:hostid`, the C library's
`hostid` and the host ID OpenZFS's module says it holds against the machine
ID's group, broken by another host ID in the file for a moment
([`storage`](../modules/storage.md)); and every claim of a pool's health,
which `zpool` answers in its units.

## How it is proven

Against a machine of files — a sysfs and a `/dev` of the test's own — in
`crates/atomos-pools/src/lib.rs`: labels written as `zpool create` writes
them, with their checksums, cut short, committed, moved, changed by a byte,
and beside a RAID member's superblock; of another machine's host ID, of none
and of another name, refused and never cleared; a member listed as external
on USB, an SD card, Thunderbolt, FireWire under both its names, behind an
external port and on a removable disk taken and said at the notice level, and
one listed as internal and fixed in the machine taken unsaid; one listed as
internal and found on USB, or as external and found fixed, refused unread;
one listed GUID on two partitions refused at the creation and the import,
both named; one marked and not listed passed over, one listed of another type
refused, no list and a list without the transport refused; a GUID kept,
asked for, never
kept over, and a pool whose GUID is kept never created again, its disks
there or not. Each signature of the table found on its own, in
`crates/atomos-pools/src/signatures.rs`; a configuration's pairs read, and
every malformed list refused, in `src/configuration.rs`; the record read,
written, a line cut short written over, in `src/record.rs`; the list of
members read, every malformed one refused, in `src/members.rs`; and the list
the `vm` target and `atomos test` write read back as this reads it, in
`crates/atomos-image/tests/disk.rs` and `atomos test`'s stand-ins. The host
ID, in `src/hostid.rs`: the rule and that it is never nought, by partition
and property tests; the file written as `gethostid(3)` reads it, the empty
one read as none; each way none is written, said. The C library itself reads
back what `atomos-pools` writes, a group whose highest bit is set among the
machine IDs, in `crates/atomos-pools/tests/hostid.rs` (an oracle). The unit and the empty
file, in `crates/atomos-modules/tests/storage.rs`, and the unit under its
exposure ceiling by `systemd-analyze security`. On a running machine, the
claim with its breaker; the pool's label, read off its member by `zdb`,
carrying the host ID (`pools::a_machine_with_a_pool_loads_the_openzfs_its_build_signed`);
and the pool imported at the start after its creation
(`pools::a_machine_rebooted_while_it_creates_its_pool_keeps_it_as_its_own_at_the_next_start`).
The readers of a
table's entries, a member's name, the labels, their configuration, the
signatures, the arguments and the record are fuzzed
(`fuzz/targets/read_esp.rs`). What it is linked against is its crate's
`libraries`, held on the release's bytes by the effect stage.

## Related

- [atomos-init](atomos-init.md) — whose table reader it reads with
- [storage](../modules/storage.md) — the unit that runs it
- [decision 0054](../decisions/0054-zfs-the-one-filesystem.md) — ZFS, the one
  file system
