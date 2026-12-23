# 0203 -- A full pool's room: `zpool list`'s capacity against its root dataset's

**Date:** 2026-12-22
**Question:** When nothing more can be written to a ZFS pool of atomos's
-- a write refused for want of space (`ENOSPC`) -- how full do `zpool
list`'s `capacity` and the root dataset's `used` against `used` and
`available` say it is? And which of the two can the room watch,
`atomos-pool-room-<pool>`, read, so that a full pool reaches its warning at
nine tenths (Q-296)?
**Answer:** **The root dataset's.** On the test machine's mirror of two
1 GiB disks, filled until a write was refused, `zpool list` said the pool
was **69 %** full, and 305 MiB free; the root dataset said **100 %**,
`available` 0. `zpool list` counts the blocks written: the pool still had
ZFS's own reserve, 128 MiB here, and the 162 MiB of atomos's reservations
(the journal's and the runtime vault's) not yet written to. The root
dataset counts every reservation whole and leaves only the reserve out:
its `used` was the pool's size less 128 MiB, to within 29 KiB. A watch
reading `capacity` never reaches nine tenths on this pool, however full;
the room watch (`crates/atomos-modules/src/storage.rs`, `room`) reads it
still, as its text is shipped shell, which grows no further (Nick,
2026-12-23 07:45). Reading the root dataset is the storage library's, in
Rust. 15.5 MiB of the root dataset's `used` is neither written blocks
nor an unwritten reservation; this measurement does not say what it is.

---

## Input and hardware

The pooled machine of the QEMU tests, installed on a mirror of two disks
(`a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back`,
roadmap M19.46): 2048 MiB of memory, its pool `data` a mirror of two raw
files of 1 GiB each, attached through virtio (`vdb1`, `vdc1`), OpenZFS
2.4.5 as the image carries it, Debian 13's kernel. Its datasets as
`atomos-modules` sets them at boot: `data/atomos-journal` with a
reservation of 104018739 bytes and `data/atomos-keyring` with 64 MiB
(Q-287, decision 0094). Run under QEMU with KVM on the build VM
`atomos-build`, the scenario's eighth run, on the tree of
`feat/poolfaults` as staged.

## Method

In the scenario's third start, once the returned member was resilvered and
every claim held, root on the machine ran, in one script:

```sh
f=/srv/.atomos-measured; dd if=/dev/urandom of=$f bs=1M 2>/dev/null; sync
zpool list -Hp -o size,allocated,free,capacity data
zfs get -Hp -o name,property,value used,available,reservation,refreservation \
    data data/atomos-journal data/atomos-keyring
rm -f $f; sync
```

`/srv` is a dataset of the configuration's on `data`; `dd` writes what
does not compress (lz4 is on) until a write is refused. The test prints
each line of the reading as `MEASURED 0203 <line>` and asserts the root
dataset's share at nine tenths at least. The seventh and tenth runs held
the same assertion without printing; the eleventh, on the code as staged,
printed 720097280 bytes written, 320090112 free, `capacity` 69, and the
root dataset's `used` 906105651 with `available` 0 -- the same shares.

## Raw output

```
MEASURED 0203 1040187392	720011264	320176128	69
MEASURED 0203 data	used	905999155
MEASURED 0203 data	available	0
MEASURED 0203 data	reservation	0
MEASURED 0203 data	refreservation	0
MEASURED 0203 data/atomos-journal	used	1351680
MEASURED 0203 data/atomos-journal	available	102667059
MEASURED 0203 data/atomos-journal	reservation	104018739
MEASURED 0203 data/atomos-journal	refreservation	0
MEASURED 0203 data/atomos-keyring	used	102400
MEASURED 0203 data/atomos-keyring	available	67006464
MEASURED 0203 data/atomos-keyring	reservation	67108864
MEASURED 0203 data/atomos-keyring	refreservation	0
```

## Conclusion

| | bytes | MiB | share of the pool's size |
|---|---:|---:|---:|
| the pool's size (`zpool list`) | 1040187392 | 992.0 | 100 % |
| written blocks (`allocated`) | 720011264 | 686.7 | 69 % (`capacity`) |
| free blocks (`free`) | 320176128 | 305.3 | 31 % |
| the reservations not written to (journal 102667059, vault 67006464) | 169673523 | 161.8 | 16 % |
| the root dataset's `used` | 905999155 | 864.0 | 87 % |
| the size less `used` | 134188237 | 128.0 | 13 % |

- ZFS's reserve (`spa_slop_shift` 5: a thirty-second of the pool, 31 MiB
  here, at least 128 MiB) is the size less the root dataset's `used`, to
  within 29491 bytes, `used` the larger: `used` and `available` together are what the
  datasets may fill, and the root's `used` counts each reservation whole.
- Free blocks are the reserve, the unwritten reservations and 15.5 MiB
  besides (320176128 - 134217728 - 169673523 = 16284877 bytes); the same
  15.5 MiB is the difference between the root's `used` and the written
  blocks with the unwritten reservations (905999155 - 720011264 -
  169673523 = 16314368 bytes). What ZFS counts there is not measured here.
- The root dataset's share, `used * 100 / (used + available)`, was 100 on the
  full pool; `zpool list`'s `capacity`, which the room watch reads, was
  69. Its reserve and the reservations are fixed sizes, so the smaller the
  pool the further
  `capacity` stays from nine tenths when it is full: on this pool it can
  never reach it.
