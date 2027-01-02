# 0601 -- The room a service that fills its pool leaves the backup: a reservation against a quota on the pool's root

**Date:** 2027-01-01
**Question:** Can a reservation keep the room the backup's snapshots need
on a pool a service fills to its end? Q-509's headroom is a dataset that
reserves its share of the pool, and the brief poolkeepsroom
(archreview-r176-4) asks to enlarge it by the backup's 64 MiB if it keeps
that room, or else to say by a measurement why it does not. The other
candidate is one quota on the pool's root: the pool's room less the 64 MiB,
which ZFS counts over every dataset below it at every write.
**Answer:** **A reservation does not keep the room; the root's quota
does.** With an empty dataset reserving 64 MiB more beside the headroom's
own 90.6 MB, a service filled the pool to its end (`No space left on
device`), and ZFS then refused every snapshot (`out of space`), the
backup's and a bare `zfs snapshot`. A reservation counts as used in the
space check of a snapshot's transaction, so the room it keeps is room no
snapshot may take -- as decision 0058 measured on 2026-12-30 for a
`refreservation` on each dataset. With the root bounded at its room less
64 MiB instead, the same service was refused at the bound (`Disk quota
exceeded`), 66.6 MB stayed beside it, and the backup's snapshot of the
pool's three datasets was taken at one moment; a bare snapshot was taken
too. At the bound every dataset below the root is full, so no moment
marker could be written (`Disk quota exceeded`), each said, and the
snapshot's unit failed for it.

## Input

The QEMU test image of `backed_up` (atomos-cli's qemu tests), its machine
`files` as the test `Site::backed_up` builds it: one pool `data` on one
disk of 1 GiB (`zpool list` size 1,040,187,392 bytes), three datasets
backed up (`data/srv`, `data/notes`, `data/ledger`), each owned by its
service, beside atomos's own (`atomos-headroom` reserving 90,596,966 bytes,
`atomos-journal` reserving 238,236,467, `atomos-keyring`, `atomos-timers`
and `atomos-timesync` 64 MiB each). The tree was the block poolkeepsroom
on develop's 1e482aeb1c7, with the delegation's per-dataset quotas taken
away at the start of the measurement (`quota=none`), so that only the
mechanism measured bounds the pool.

A temporary test of the block, removed from the tree after the run,
`backed_up::measured_room_by_reservation_and_by_the_root_s_quota`, ran
two phases on one machine:

- **A, a reservation:** an empty dataset `data/measure-room` created with
  `refreservation=64M` (the headroom enlarged by the backup's room, as the
  brief's first branch asks); `notes`'s service then fills its dataset
  until a write is refused; the backup's snapshot unit is started; then a
  bare `zfs snapshot` of two datasets and a write to `/srv`.
- **B, the root's quota:** the reservation destroyed, the fill removed,
  the pool synced; the root's quota let go, its room read as `used +
  available`, and the quota set to that room less 64 MiB; then the same
  fill, snapshot, bare snapshot and write, and at the end the root's
  quota let go again to read the room the bound left beside it.

## Hardware

A QEMU guest of the qemu test harness on the build VM atomos-build3 (64
cores; load per core 1.27 at the run's start), OpenZFS 2.4.5 as pinned.
The pool's single disk is a file-backed virtual disk of 1 GiB.

## Command lines

On this machine, with the temporary test in the tree:

```
nice -n 19 timeout 7000 ~/tcc/atomos-coordination/vm-qemu.sh \
  /home/nick/tcc/atomos-poolkeepsroom -- -p atomos-cli --features qemu \
  --test qemu -- --exact \
  backed_up::measured_room_by_reservation_and_by_the_root_s_quota
```

Run `atomos-poolkeepsroom-qemu-20270101T033536-3989368`. Each phase's
listing in the guest:

```
zpool sync data
zfs list -H -p -o name,used,available,refreservation,reservation,quota -r data
zpool list -H -p -o name,size,allocated,free data
```

Phase B's bound:

```
zfs set quota=none data
room=$(( $(zfs get -H -p -o value used data) + $(zfs get -H -p -o value available data) ))
zfs set quota=$(( room - 67108864 )) data
```

## Results

Bytes, as `zfs list -p` and `zpool list -p` said them. "Root" is the
dataset `data`; its available room is what a dataset without a
reservation of its own may still write.

| Step | Root used | Root available | Root quota | Pool allocated | Pool free |
| --- | --- | --- | --- | --- | --- |
| Start, quotas taken away | 534,469,017 | 371,500,647 | none | 8,531,968 | 1,031,655,424 |
| A: 64 MiB reserved | 601,627,033 | 304,342,631 | none | 8,679,424 | 1,031,507,968 |
| A: `notes` filled | 906,054,041 | 0 | none | 313,413,632 | 726,773,760 |
| B: bounded | 534,964,633 | 303,896,167 | 838,860,800 | 9,052,160 | 1,031,135,232 |
| B: `notes` filled | 838,977,945 | 0 | 838,860,800 | 313,110,528 | 727,076,864 |

In B the room read with the quota let go was 905,969,664 bytes, and the
quota set 838,860,800 (that less 67,108,864).

What each phase said:

| | A: a reservation | B: the root's quota |
| --- | --- | --- |
| The fill refused by | `No space left on device` | `Disk quota exceeded` |
| The backup's snapshot | `cannot create snapshots : out of space`, none taken | taken at one moment (`atomos-20270101T030620Z`), bookmarked and signed |
| Its three moment markers | unwritten, `No space left on device` (os error 28) | unwritten, `Disk quota exceeded` (os error 122) |
| The snapshot's unit | failed | failed, for the markers |
| A bare `zfs snapshot` of `srv` and `ledger` | refused, `out of space` (rc 1) | taken (rc 0) |
| A write to `/srv` | refused, `No space left on device` | refused, `Disk quota exceeded` |
| The room beside | the reservation's 67,010,560 available inside `measure-room` alone | 66,610,791 bytes available once the quota was let go |

The datasets with a reservation of their own kept writing at the bound in
both phases: the journal had 233,714,483 bytes available at the end of B,
the keyring, the timers and the time service 66,908,160 each.

## Reading

- A reservation is counted in its parent's used bytes, and the space
  check of a snapshot's transaction counts the root's used bytes against
  the pool's size. So the room a reservation keeps is room no snapshot
  may take, whatever dataset holds it: Q-509's headroom, enlarged, would
  keep the room for its own dataset alone. The brief's first branch is
  therefore not taken.
- A quota on the pool's root is counted by ZFS over every dataset below
  it at every write, so it holds at every moment and whatever dataset
  grows, where a quota per dataset counts only what the others held when
  it was set. The pool's room beside it is kept for what the quota does
  not count: the snapshots' transaction and the pool's own metadata.
- The root's quota bounds every dataset below it at once: at the bound
  none may write, so no moment marker can be written, and each dataset's
  snapshot carries none and is refused alone by a restore. The old
  per-dataset quota held back the full dataset's marker alone; that is
  lost, because ZFS offers no way to bound one dataset against what the
  others hold. The snapshot itself, which the backup pulls, is taken.
- The datasets with a reservation of their own (the journal and the
  other atomos datasets) write on within it at the bound, so the journal
  says what happened.
