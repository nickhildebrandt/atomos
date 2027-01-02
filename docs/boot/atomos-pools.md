# atomos-pools

The program every unit of a pool runs, the one that creates it at the
machine's first start among them (Q-370,
[`storage`](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)):
each asks it for an act in one argument vector, and it does the act through
ZFS's own libraries (`atomos-zfs`, [decision
0054](../decisions/0054-zfs-the-one-filesystem.md) as amended 2026-12-23),
never through a shell, `zpool` or `zfs`. It checks the members before it
creates anything, creates the pool on them, and keeps the GUID each pool
was created with, which binds the pool to the machine; the import takes
the pool by that GUID from the members alone. The word `internal` or
`external` is the pool's configuration's, `external: true` or not, which
the unit carries in the signed image: whether the pool's members may be on
disks anybody can take out. An image with a pool carries it as
`/usr/lib/atomos/atomos-pools`, anybody's to run as `zpool` is -- what it
may do is its caller's: root's units create and import, and scrub, trim
and watch with the right to administer or none and `/dev/zfs` alone of the
devices, which is root's alone but where the backup's accounts act on the
pools (roadmap M19.76) -- linked against the image's
own libraries — the C library, OpenSSL's libcrypto and OpenZFS's libzfs,
`libzfs_core` and libnvpair, which atomos builds from the release it pins —
which the build checks. Of a disk it writes nothing itself but to clear
what a creation of its own machine cut short left; ZFS writes the pool.

## What it is asked

Each act's first word is its verb (`atomos_pools_model::acts`):

- `create <pool> <disks> <survives> <internal|external>
  [<property>=<value>...]` — the pool created on its members with its own
  properties (the unit gives `cachefile=none`, `autoexpand=on`,
  `autoreplace=off` and its role's `failmode`, [storage](../modules/storage.md#each-pool-by-its-role-in-every-state)),
  its record of its datasets with its headroom planned, and its block shift, `ashift`, the larger
  of 12 and the base-2 logarithm, rounded up, of the largest physical
  block of its members' disks, at most 16, OpenZFS's `ASHIFT_MAX`
  (`atomos_pools_model::ashift`), set
  on each member as `zpool create -o ashift=` sets it, and its `autotrim`,
  `on` where every member lies on an NVMe or a virtual machine's disk and
  `off` otherwise (`atomos_pools_model::autotrim`), and its
  `compatibility`, the older of the two slots' series
  (`atomos_zfs_model::compatibility::created`) -- a unit that names any of
  the three is refused --, where its
  GUID is not kept yet, and its GUID then kept; nothing where it is kept
  ([What it does at the creation](#what-it-does-at-the-creation));
- `import <pool> <internal|external> <standard|percent>
  [<property>=<value>...] [<dataset> [<property>=<value>...]...]` — the pool imported by the GUID
  kept from its members alone, its root dataset given the properties before
  any dataset is made, as each dataset's below, and each dataset that has no key of its own made
  where it is not there -- its headroom among them where its record plans
  one, the share the third word says of the room its datasets have then:
  `standard`, its members' medium's, or a whole number of per cent
  ([storage](../modules/storage.md#the-headroom)); a dataset marked `+`,
  `+data/srv`, holds people's files and is made with its names in form D,
  `normalization=formD` and `utf8only=on`, every other as ZFS makes one;
  then each dataset there given the properties that follow its name -- its
  profile by what it holds
  ([storage](../modules/storage.md#each-dataset-by-what-it-holds)) --
  where the configuration changed them since atomos last gave them (each
  dataset's own record `atomos:given`, of its properties given now alone;
  one that cannot be read gives the dataset nothing, said), set once and
  said at the notice level, and one set otherwise since said at the
  warning level and left; a property before any dataset belongs to the
  root, one with no value is refused;
- `reserve <pool> <journals> (<dataset> <bytes|journal>)...` — the room
  each dataset keeps, the journal's worked out of the pool's size for the
  machine's `<journals>` by the one function the configuration's claim
  calls too (`atomos_journal::room::reservation`, decisions 0094 and 0100):
  a tenth of the pool, at most 4 GiB, what journald fills, and above it a
  hundredth of the pool between 128 MiB and 512 MiB, never less than a
  rotation of every journal at once charges;
- `reserved <pool> <journals> (<dataset> <bytes|journal>)...` — the same
  room read back and judged, each dataset's `reservation` at least what
  `reserve` sets: the claim `storage:reserved`;
- `properties <pool> <failmode> <standard|percent> [<property>=<value>...]
  [<dataset> [<property>=<value>...]...]`
  — the pool's failure mode, its root's properties, each dataset's and its headroom read
  back and judged, the headroom within a hundredth of the room of the share
  the configuration writes or, for `standard`, of the medium read of the
  pool's own members' disks: the claim `storage:properties`; a dataset
  lost or not made is passed over, its own claims saying it is gone;
- `profile (<dataset> <property>=<value>...)...` — each dataset's
  properties read back and judged, nothing of its pool's, a dataset lost
  or not made passed over: the claim `storage:profile`, of a dataset whose
  configuration writes its properties;
- `shared <pool> <dataset>...` — on a backup hub, each machine's dataset
  bounded by a quota, its even share of nine tenths of the room the pool's
  datasets have beside its headroom, as the hub's delegation asks it;
- `key <pool> <encryption> (<dataset> [<property>=<value>...])...` — the pool's own key, a key the
  vault derives, handed as a credential loaded into each dataset, or the
  dataset made with it -- one marked `+` with its names in form D, as
  `import`'s --; nothing loaded or made while the image carries a
  restore order of the pool that the pool marks begun (`atomos-replaced`'s
  `atomos:restore-order`), for which a dataset of the key is moved aside
  below `atomos-replaced`, and which it does not record carried out -- a
  restore systemd counted done while it still ran, and killed, which the
  next start takes up -- said at the error level, the unit failed
  (REQ-ZFS-21; the earlydone study, row D8); a restore that refused before
  it moved anything holds nothing back; each dataset of the key there then
  given its properties, as `import` gives its own;
- `early-key <pool> <encryption> (<dataset> [<property>=<value>...])...` — the same of the early key,
  derived at every start and kept nowhere (decision 0258 as amended
  2026-12-23), whose datasets no restore puts back;
- `scrub <pool>`, `trim <pool>`, `health <pool>` and `room <pool> <full>` —
  a pool looked after: the room watch judges its datasets against what its
  headroom leaves them, and its warning names the headroom's release.

What an act says, it says on its standard error, each line at its journal
priority and as it is said -- the line that announces a step is in the
journal before the step, and nothing said is lost where a stop's timeout
kills the act; it exits 1 where the act failed. Besides the acts, one question:
`recorded <pool> <internal|external>`, which a claim of the pool's asks, is
answered on its standard output as `recorded <guid> /dev/<name>...` — the
GUID kept and the devices of the members the import would take — or
refused at the journal's error level on its standard error, and 1. Its verb
is one no act has, so that no pool's name, `internal` or `external` among
them, reads as another question.

## Why it is a program, and two crates

It was `atomos-init`'s, which reads a disk's partition table already to find
the ESP. A label's checksum is a SHA-256, and every hash atomos takes is
OpenSSL's ([CONTRIBUTING §4](../../CONTRIBUTING.md)); PID 1 links the C
library alone, which its initramfs carries. So the check is a program of its
own on the target side, reading a table's entries with `atomos-init`'s
reader, and running no other program (§3): what libblkid would say of a
member, it says itself, from a table of signatures of its own; what `zpool`
and `zfs` would do, it asks ZFS's libraries.

It is three crates. `atomos-pool-members` (`crates/atomos-pool-members`)
says which partitions are a pool's members — their type, their names, the
list on the ESP, each partition's entry in its disk's table and the record
of the pools' GUIDs — and nothing the pools decide. `atomos-pools-model`
(`crates/atomos-pools-model`) decides — which of them a pool takes, the
labels, the signatures, the layout, the acts' words and what each makes of
ZFS's answers — and links no ZFS. `atomos-pools` (`crates/atomos-pools`) is
the program alone, `src/main.rs` and the calls of each act through
`atomos-zfs` (`src/acted/`). The build, the image's writer and the installer
link the members' crate for the members' type, names, list and record, and
the model where they need a member's least size or what a disk holds, and
the fuzz targets both, never the program: `cargo xtask build sysroot` builds
`atomos-manual-build`, which links `atomos-cli`, and with `atomos-zfs`,
whose build script links ZFS's libraries from the
[sysroot](../build/sysroot.md), beneath the library they link, the sysroot
could not be laid before it existed. The package name `atomos-pools` stays
the program's, as every program a release ships is built by its crate's
name.

## What it reads

The list of the members on the ESP, `/efi/EFI/ATOMOS/members.id`, a line per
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
is picked. The import asks every
look of the creation's too, and one more: the four labels of **every other
partition**, and of every disk without one, read, and the import refused,
naming it, where one carries the pool's labels of the GUID kept — a member
copied onto a stick under another partition GUID, which ZFS, looking at every
device, would take into the pool; one that cannot be read refuses it as well,
never taken for one that holds none. Then it hands ZFS the devices of the
members it took, `/dev/<name>` each, one by one (`zpool_search_import()`),
so that ZFS looks at nothing else. A search that fails saw nothing that
time and is asked again within the same patience, as each look is, the
last one's reason said with the refusal where the patience ends.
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

The GUID ZFS drew for each pool the machine created, in
`/efi/EFI/ATOMOS/pools.id` — on the ESP the machine booted from, beside its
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

## What it does at the creation

Where the pool's GUID is kept, it does nothing and looks at nothing: the
pool was created, and **is never created again**, whether its disks are
there or not. Otherwise, on a machine with a host ID and its ESP at `/efi`,
it waits for every member from one to `<disks>`, looking once a second, a
minute at most, and then decides (`atomos_pools_model::creation`):

- **made** — a member holds the pool, of its name and last had by this
  machine's host ID, every such member one GUID: a start ended before the
  GUID was kept. It imports the pool, as a creation leaves the pool it
  creates -- taking it as it is where that start left it imported -- and
  finishes the creation where that start cut it before its root's record
  -- the pool's mark `atomos:begun` there, the root unrecorded and nothing
  but the root on the pool: the record the mark holds written to the root,
  said as `pool-creation-finished` at the notice level; a pool without the
  mark, or with anything besides its root, left as it is for the import
  to say ([storage](../modules/storage.md#a-dataset-made-once)). Only
  then is the GUID kept, said at the journal's notice level, so that a
  start cut or failed before is found so again by the next;
- **create** — every member there, once, empty or cut short, of one size
  within 16 MiB and at least 64 MiB: it clears what a creation cut short
  left — noughts at the four places, as `zpool labelclear` writes, after
  a marker of its own at each and before it takes the markers away, each
  step flushed — and nothing else ever; marks each member's four places
  before the creation, so that a label torn as ZFS writes it is still the
  creation's at the next start, and takes the markers away, flushed, once
  the pool committed and before its GUID is kept -- a pool made at a start
  cut short in between is unmarked as the next keeps it; says `creating the pool <pool> on <layout>` -- the
  layout as `zpool create` is told it, `mirror /dev/vda6 /dev/vdb6` -- at
  the journal's info level, and creates the pool (`zpool_create()`, never
  forced) with the properties it was given and every feature of the
  pinned release enabled, as `zpool create` enables them, laid out as
  `atomos_pools_model::layout` lays it out in one top-level device that
  survives what the pool does (`atomos_hardware::redundancy::Layout`): one
  `mirror` of every member where it survives all but one, one `raidz1` to
  `raidz3` of every member otherwise, and each partition on its own where it
  survives none. Among the pool's own properties is its mark,
  `atomos:begun`, the record the creation begins the pool with
  (`Record::created`), which OpenZFS writes in the transaction that creates
  the pool; the same record is its root's `atomos:made`, which OpenZFS
  writes in a transaction after it, so a cut between the two leaves the
  pool marked and its root unrecorded, which the next start finishes
  ([storage](../modules/storage.md#a-dataset-made-once)). The root
  dataset's other properties are the import's, given before any dataset
  is made. Then it keeps the pool's GUID
  (`atomos_pools_model::kept`); where it cannot, it lets the pool go
  (`zpool_export()`, never forced) and fails: `the pool <pool> is created,
  and let go: its GUID is not kept, which the next start keeps (<why>)` —
  the next start finds it made. A stop of the unit -- a shutdown, a reboot
  -- is held off where systemd waits for it: the program, the first
  process of a PID namespace of its own, holds `SIGTERM` off for the whole act (blocked, and read from a
  signalfd) and asks for it where the act may end. While a member is waited
  for, once a round, it ends the act: `the pool <pool> is not created yet:
  the unit was stopped while a member was waited for, nothing is written,
  and the next start creates it`. Once the pool is created and its GUID
  kept: `the pool <pool> is created and its GUID kept: the stop asked while
  it was created waited for it`. Both at the info level, the unit ending
  well; never while labels are cleared or the pool is created. The unit's
  stop timeout, systemd's default of 90 seconds, bounds the wait: a
  creation hanging past it is killed and the unit failed at the error level
  (roadmap M19.58). Debian's systemd 257 does not always wait: where it
  takes the program for none of its own children -- alone in its unit, as
  it is -- `SIGKILL` follows `SIGTERM` at once, and the stop is a kill at
  any instant -- which the next start finishes as it finishes a start whose power was lost -- until
  systemd 263 (roadmap M24.79).

Everything else it refuses, at the journal's error level on its standard
error, and exits 1: a member missing after its minute, two of one number, of
other sizes, too small, or holding anything — a format by name, a pool of
another name, of another host ID or of none, or two pools' GUIDs; a machine
without a host ID; an ESP not there, or a record it cannot read; a creation
ZFS refuses.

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
else. Until 2026-12-31 `atomos-init` wrote it before systemd; only a pool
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
system's. Before 2026-12-31 such a boot had no host ID, and the labels none.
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
`crates/atomos-pools-model/src/lib.rs`: labels written as `zpool create` writes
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
there or not; the members laid out in one device that survives what is
asked, a mirror, a RAIDZ of each parity or a stripe. Each
signature of the table found on its own, in
`crates/atomos-pools-model/src/signatures.rs`; a configuration's pairs read, and
every malformed list refused, in `src/configuration.rs`; the record read,
written, a line cut short written over, in `src/record.rs`; the list of
members read, every malformed one refused, in
`crates/atomos-pool-members/src/members.rs`, and each partition's entry read
off its disk's table, a disk without one and one that does not read, in
`crates/atomos-pool-members/src/tests.rs`; and the list
the `vm` target and `atomos test` write read back as this reads it, in
`crates/atomos-image/tests/disk.rs` and `atomos test`'s stand-ins. The host
ID, in `atomos-pools-model`'s `src/hostid.rs`: the rule and that it is never nought, by partition
and property tests; the file written as `gethostid(3)` reads it, the empty
one read as none; each way none is written, said. The C library itself reads
back what `atomos-pools` writes, a group whose highest bit is set among the
machine IDs, in `crates/atomos-pools-model/tests/hostid.rs` (an oracle). The unit, its
enforced profile and the empty file, in `crates/atomos-modules/tests/storage.rs`. On a running machine, the
claim with its breaker; the pool's label, read off its member by `zdb`,
carrying the host ID (`pools::a_machine_with_a_pool_loads_the_openzfs_its_build_signed`);
and the pool imported again after its power is cut, its host ID the same
(`pools::a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force`).
The readers of a
table's entries, a member's name, the labels, their configuration, the
signatures, the arguments and the record are fuzzed
(`fuzz/targets/read_esp.rs`). Each act's words are read in
`crates/atomos-pools-model/src/acts/`, and what each act decides of ZFS's
answers is tested there without ZFS; the program's arguments that ask for
nothing in `crates/atomos-pools/tests/program.rs`, and what it is linked
against in `crates/atomos-pools/tests/linked.rs`. What the acts do on a
machine, through ZFS's libraries, is the pools' QEMU tests'
([REQ-ZFS](../specification/zfs.md)).

## Related

- [atomos-init](atomos-init.md) — whose table reader it reads with
- [storage](../modules/storage.md) — the unit that runs it
- [decision 0054](../decisions/0054-zfs-the-one-filesystem.md) — ZFS, the one
  file system
