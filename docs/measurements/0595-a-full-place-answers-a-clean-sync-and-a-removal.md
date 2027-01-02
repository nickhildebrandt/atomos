# 0595 -- What a full place answers a clean sync and a removal

**Date:** 2027-01-01
**Question:** Does a program that starts on a place with no block left
fail because of a sync or a removal that writes nothing new? A
program's start syncs what it finds clean, syncs its root and takes away
what a run cut short left beside its files. The Secret Service's start
after f0e728b35c2 did not come up on a full home. Three other starts of
that commit were left unsettled by the answer to this question: the
node's `lay_down` (a sweep, then the directory's sync), PID 1's sealed
key (the install mark taken away, then the directory's sync) and the
ledger's open (the root's sync at every open). The answer says whether
`ENOSPC` from `fsync(2)` means a full place or a lost write-back, as
atomos-ledger's `unsynced` and atomos-syscall-process's `kept` read it.
**Answer:** **Neither needs room.** On OpenZFS at its quota -- also where
a snapshot holds what the removal takes away, so that it gives back no
block --, on OpenZFS whose pool is full, on ext4 with no block left and on
FAT with no cluster left, each of the five questions answered 0: the sync of a clean file, of a clean directory, of the file
system's root, `unlink(2)` of a kept file, and the directory's sync after
it. On each, one byte more or one name more answered `EDQUOT` (OpenZFS
at its quota) or `ENOSPC` (the full pool, ext4, FAT), so the place had no
block left. An `ENOSPC`
from a sync therefore says that something written before it could not be
written back, never that a sync of what nothing changed wants room. A
start that only syncs and takes away starts on a full place, and the sweep
of what a stopped writer left -- the Secret Service's copy of its key, the
node's cursor, the ledger's staged names -- is no write a full place
refuses. (ext4 still
had names left: a name more is held by the kit's full place, tmpfs, not
here.)

## Input

Five places, each emptied before and after:

- **OpenZFS**: a dataset `data/atomos-full-place` of the machine's pool,
  `quota=67108864` (64 MiB), `compression=off`;
- **OpenZFS, held**: a dataset `data/atomos-full-held` as the one before,
  a snapshot of it (`@held`) taken once its kept files were laid, so that
  taking one away gives back no block (the second round);
- **OpenZFS, the pool full**: a dataset `data/atomos-full-pool` of no
  quota, filled until the pool has no room left but what its datasets'
  reservations hold aside, before the machine is started again on it (the
  second round);
- **ext4**: a disk of 128 MiB, `mkfs.ext4 -q -m 0`, so that no blocks are
  reserved for root;
- **FAT**: a FAT32 volume of 128 MiB with clusters of 512 bytes, written by
  atomos-fat (`atomos_fat::write`) as the ESP is.

On each, a directory `kept` got two files, `file` and `gone`, synced with
their directory (on the held dataset, then the snapshot). Then the place was filled by `dd` from `/dev/urandom` in
rounds of blocks of 1 MiB, 4 KiB, 512 bytes and 1 byte, six rounds each,
with the file system synced between rounds (`zpool sync` on OpenZFS,
`sync -f` on the others) so that space held by delayed writes is counted.

## Hardware

A QEMU/KVM guest, the pooled test image of the block's tree (base
1e482aeb1c7, with its changes; in the second round, promisereds' handed
commit 79d98342f5c, with them), on atomos-build5 and atomos-build17
(Debian 13), run beside other lanes' work. The kernel and OpenZFS were the image's own. The ext4
and FAT disks were virtio disks whose files were on the host's disk.

## Command lines

Three `vm-qemu.sh` runs, the first two on atomos-build5, the same answers
in each for what each asked:

- `atomos-startsonfullplace-qemu-20270101T015457-4029450`: `cargo test -p
  atomos-cli --features qemu --test qemu --
  pools::a_move_onto_a_filled_place_is_refused_and_a_full_place_answers_a_clean_sync
  --nocapture`, the test's name before the restart on a full ESP and pool
  was added to it;
- `atomos-startsonfullplace-qemu-20270101T025942-2520826`: `cargo test -p
  atomos-cli --features qemu --test qemu -- --exact
  pools::a_move_onto_a_filled_place_is_refused_and_a_machine_starts_on_full_places
  --nocapture`, the script as the test file held it then;
- `atomos-startsonfullplace-qemu-20270101T071556-745757` on atomos-build17,
  the block on promisereds' handed commit 79d98342f5c: the same test, with
  the held dataset and the full pool added (the second round).

The measurement is `a_full_place_answers_a_clean_sync_and_a_removal` in
`crates/atomos-cli/tests/acceptance/full_places.rs`, run as root in the
guest, once per place, where `$d` is the place:

```
sync "$d/kept/file"    # clean file
sync "$d/kept"         # clean directory
sync "$d"              # the root
rm "$d/kept/gone"      # removal
sync "$d/kept"         # the directory after it
```

coreutils' `sync` given a file opens it and calls `fsync(2)` on it, for a
directory as for a file.

Each line printed its exit status and what it said.

## Results

| Place | laid | one more (control) | clean file | clean directory | root | removal | directory after removal |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OpenZFS, quota met | 0 | 1, `Disk quota exceeded` | 0 | 0 | 0 | 0 | 0 |
| ext4, full | 0 | 1, `No space left on device` | 0 | 0 | 0 | 0 | 0 |
| FAT32, full | 0 | 1, `No space left on device` | 0 | 0 | 0 | 0 | 0 |
| OpenZFS, quota met, a snapshot holding what was laid | 0 | 1, `Disk quota exceeded` | 0 | 0 | 0 | 0 | 0 |
| OpenZFS, the pool full | 0 | 1, `No space left on device` | 0 | 0 | 0 | 0 | 0 |

The first run took 137 s with the image's start.

## Reading

- The three starts f0e728b35c2 left unsettled start on a full place. The
  node's `lay_down` unlinks and syncs only where a run left something
  behind, and writes its token to `/run`. PID 1's sealed key removes the
  install mark and syncs the directory once, at the first start after an
  install, and says a failure and goes on. The ledger's open creates no
  name where its lock is already there, and its root's sync answers 0.
- What a full place does refuse is a write of a new name or a block: the
  one replacement (its staging file) and anything that grows. So a start
  that writes again what it already holds -- the Secret Service's key
  before promisereds' mend, atomos-location's offset within the hour --
  fails on a full place. Such a start must write nothing, or say the
  failure of its write and go on.
- A sweep of what a stopped writer left -- a name taken away and its
  directory's sync -- asks no room: not at a dataset's quota, not where a
  snapshot keeps the block the name held, not on a full pool, which keeps
  back its slop space for frees. A start whose sweep failed met a disk that
  failed, not a full one, and is refused as any start on it. The sweep's
  error paths stay (the Secret Service's `unlock::kept`, the ledger's
  `unstaged`, the node's `lay_down`), and no leftover is read as what it
  stands beside: the Secret Service's row with a stopped start's copies
  (`atomos_secret_service_sweeps_a_stopped_start_s_copies_on_a_full_home`)
  holds it.
- The machine's start on a full pool and a full ESP is held by the same
  QEMU test.
