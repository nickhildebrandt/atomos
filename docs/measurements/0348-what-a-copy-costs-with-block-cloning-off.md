# 0348 -- What a copy costs on a pool with OpenZFS's block cloning off

**Date:** 2026-12-24
**Question:** The owner turned OpenZFS's block cloning off until its
issue #19739 is mended (2026-12-24 14:24, D-20261224-1424, amending
Q-510; roadmap M19.63). A copy on a pool is then an ordinary copy. What
does it cost against a clone, in time and in room, at the sizes a person
copies -- a document, a photograph's raw file, minutes of film?
**Answer:** **At 1 MiB nothing measurable; at 16 MiB twice the copy's
time; at 256 MiB about thirteen times the time and the file's whole size
in room.** The median copy (`cp`) of 256 MiB took 240 ms against 19 ms,
and 269 ms against 72 ms until the pool had written it; the pool grew by
256.2 MiB against 0.6 MiB. At 16 MiB, 12 ms against 6 ms (102 ms against
41 ms synced); at 1 MiB, 3.9 ms against 4.7 ms, within each other's spread.
Every copy with cloning off was its original's equal and the pool counted
no cloned block; every copy with it on was counted whole as cloned. A copy
now takes the time to write the file, at about 1 GB/s here, and the room
it fills.

## 1. Input and hardware

- **Host:** atomos-build20, a Standard_D64ads_v7 Azure Spot VM with KVM
  (`build-vms.md`), the run unit `atomos-bcloneoff-qemu-20261224T150851-1603000`.
- **Machine:** the pooled test machine of `atomos-cli`'s QEMU tests, the
  image of this block's tree (`eb1c3305d8e6` with the block's change
  staged), signed by its own build, started with 8 processors and 4096 MiB
  (`acceptance::pooled`'s `LOADED` shape); its pool `data` on one virtual
  disk of 2 GiB, its dataset `data/srv` at `/srv`, encrypted as every
  dataset is (Q-585, `aes-256-gcm`; the machine's `storage:encrypted/data`
  held).
- **Kernel and OpenZFS:** 6.12.122+deb13-amd64 and 2.4.5-1, as the machine
  said them. Its ARC holds half the memory at most, so every original was
  in the cache when it was copied: what is measured is the writing side.
- **The switch:** `/sys/module/zfs/parameters/zfs_bclone_enabled`, written
  1 for the five rounds of each size with cloning and 0 for those without,
  in that order; the image gives 0, and the run gave back what it found.

## 2. Method

The test `pools::what_a_copy_costs_with_block_cloning_on_and_off_is_measured_on_a_machine_with_a_pool`
(`acceptance::pooled::copies_measured`) logs in as root and runs, for each
switch and for each size of 1, 16 and 256 MiB: a random original written
to `/srv/atomos-copies-measured` and synced; then five rounds, each with
the pool's `allocated` and `bcloneused` read, `cp original copy` -- `cp`
of coreutils 9.7, which asks the kernel to clone (`FICLONE`) and else to
copy (`copy_file_range(2)`), as Files copies -- timed by `date +%s%N`
before and after it and after `zpool sync data`, the two counters read
again, the copy compared with its original (`cmp`), deleted and synced
twice. `copied` is the time `cp` took, `synced` the time until the pool
had written what the copy made, `allocated` and `cloned` what the pool's
allocation and its count of cloned bytes grew by.

The command line, on atomos-build20, from a checkout of the block's tree,
[as a QEMU test is run](README.md#running-a-records-commands):

```console
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  pools::what_a_copy_costs_with_block_cloning_on_and_off_is_measured_on_a_machine_with_a_pool \
  --exact --ignored --nocapture
```

## 3. The rounds

Each line as the machine said it: `MEASURED cloning <switch> <MiB>
<round> copied <ns> synced <ns> allocated <bytes> cloned <bytes>`.

```text
MEASURED cloning 1 1 1 copied 4694101 synced 20593227 allocated 65536 cloned 1048576
MEASURED cloning 1 1 2 copied 5559699 synced 24520091 allocated 40960 cloned 1048576
MEASURED cloning 1 1 3 copied 5101895 synced 22917305 allocated 45056 cloned 1048576
MEASURED cloning 1 1 4 copied 4293991 synced 21553285 allocated 40960 cloned 1048576
MEASURED cloning 1 1 5 copied 3542885 synced 15832015 allocated 45056 cloned 1048576
MEASURED cloning 1 16 1 copied 4025085 synced 18035619 allocated 73728 cloned 16777216
MEASURED cloning 1 16 2 copied 6204621 synced 33619449 allocated 73728 cloned 16777216
MEASURED cloning 1 16 3 copied 6790199 synced 63538707 allocated 61440 cloned 16777216
MEASURED cloning 1 16 4 copied 5099677 synced 40983003 allocated 49152 cloned 16777216
MEASURED cloning 1 16 5 copied 7594257 synced 52547957 allocated 53248 cloned 16777216
MEASURED cloning 1 256 1 copied 17889356 synced 78648319 allocated 626688 cloned 268435456
MEASURED cloning 1 256 2 copied 19097224 synced 76976050 allocated 589824 cloned 268435456
MEASURED cloning 1 256 3 copied 18629385 synced 67367549 allocated 626688 cloned 268435456
MEASURED cloning 1 256 4 copied 21211588 synced 65012454 allocated 626688 cloned 268435456
MEASURED cloning 1 256 5 copied 17981388 synced 72311037 allocated 638976 cloned 268435456
MEASURED cloning 0 1 1 copied 4199565 synced 19028194 allocated 1064960 cloned 0
MEASURED cloning 0 1 2 copied 3674948 synced 17247063 allocated 1077248 cloned 0
MEASURED cloning 0 1 3 copied 4670224 synced 16197888 allocated 1064960 cloned 0
MEASURED cloning 0 1 4 copied 3243188 synced 14913446 allocated 1064960 cloned 0
MEASURED cloning 0 1 5 copied 3924949 synced 94653861 allocated 1077248 cloned 0
MEASURED cloning 0 16 1 copied 14166901 synced 38862389 allocated 16777216 cloned 0
MEASURED cloning 0 16 2 copied 11375740 synced 588649755 allocated 16814080 cloned 0
MEASURED cloning 0 16 3 copied 12400569 synced 101903537 allocated 16805888 cloned 0
MEASURED cloning 0 16 4 copied 12051869 synced 145541967 allocated 16781312 cloned 0
MEASURED cloning 0 16 5 copied 11698971 synced 37219061 allocated 16793600 cloned 0
MEASURED cloning 0 256 1 copied 559845975 synced 600328166 allocated 268632064 cloned 0
MEASURED cloning 0 256 2 copied 301379576 synced 349200630 allocated 268668928 cloned 0
MEASURED cloning 0 256 3 copied 230930150 synced 263008840 allocated 268644352 cloned 0
MEASURED cloning 0 256 4 copied 184637432 synced 217616696 allocated 268922880 cloned 0
MEASURED cloning 0 256 5 copied 239787605 synced 268894398 allocated 268648448 cloned 0
```

The medians of the five rounds, and their range:

| Size | Switch | Copied (ms) | Synced (ms) | Allocated grew by | Cloned |
| --- | --- | --- | --- | --- | --- |
| 1 MiB | on | 4.7 (3.5-5.6) | 21.6 (15.8-24.5) | 44 KiB (40-64) | 1 MiB |
| 1 MiB | off | 3.9 (3.2-4.7) | 17.2 (14.9-94.7) | 1.02 MiB | 0 |
| 16 MiB | on | 6.2 (4.0-7.6) | 41.0 (18.0-63.5) | 60 KiB (48-72) | 16 MiB |
| 16 MiB | off | 12.1 (11.4-14.2) | 101.9 (37.2-588.6) | 16.02 MiB | 0 |
| 256 MiB | on | 18.6 (17.9-21.2) | 72.3 (65.0-78.6) | 612 KiB (576-624) | 256 MiB |
| 256 MiB | off | 239.8 (184.6-559.8) | 268.9 (217.6-600.3) | 256.2 MiB | 0 |

The rounds without cloning spread more: one round of each size took two
to six times its median until synced, a transaction group that wrote the
copy's blocks among other work. With cloning, what the pool writes is
the table of shared blocks, which grows by a few blocks of metadata.

## 4. Conclusion

- A copy with cloning off costs what writing the file costs: at 256 MiB
  about 1 GB/s here, 13 times the clone's time for the copy and 3.7 times
  until synced, and at 16 MiB twice. At a mebibyte, the size of most of a
  person's documents, the two do not differ beyond their spread.
- A copy takes the room of the file: the pool's allocation grew by the
  file's size and a little metadata, where a clone grew it by under a
  megabyte. What atomos sizes counts with that ([block cloning
  off](../modules/storage.md#block-cloning-off)).
- `cp` with cloning off clones nothing, and with it on clones the whole
  file, counted exactly in `bcloneused`: what the claim
  `storage:block_cloning_off` reads, and what its breaker, the switch
  written 1, makes it see.
- Measured again when OpenZFS's pin carries the fix of #19739 and cloning
  comes back on, so that the change is weighed by its numbers.
