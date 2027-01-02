# 0608 -- The profiles per what a dataset holds: records, compression, `logbias`, `autosit`

**Date:** 2027-01-01
**Question:** Roadmap M19.20 gives each dataset the properties of what it
holds, from one table (`atomos_config::schema::storage::profile`), and
04-poolproperties' item 4 asks each value the research left "to be
measured" of a machine: (1) the record PostgreSQL's data and write-ahead
log are kept on, 16K, 32K, 64K or 128K, under a pgbench load, with its
compression ratio (roadmap M19.7, M5.18 as merged); (2) a virtual
machine's disk image; (3) objects written whole, as an S3 store keeps its
chunks; (4) the journal's compression, LZ4 against Zstandard at 16K and
128K -- its ratio alone, the write volume being speed-r16's; (5) whether
a RAIDZ keeps `autosit` on (archreview-r28); and (6) before `logbias` is
chosen, whether OpenZFS issue #20475 -- a block left a mix of two writes
by the intent log's replay though `fsync()` returned -- happens on the
pinned release, and what `logbias=throughput`, its way round, costs
(the coordinator, 2027-01-01 02:48).
**Answer:** **PostgreSQL at 32K, a virtual machine's image at 64K,
what is written whole at 1M, the journal and logs on Zstandard at 128K,
`logbias=latency` everywhere, and `autosit=on` on every RAIDZ.** (1)
pgbench ran 5,073 and 5,249 transactions a second at 32K in two passes
and wrote 32 to 33 sectors a transaction; 16K ran 19 and 27 % fewer for
as many sectors, 64K 11 and 5 % more for 29 and 44 % more sectors, 128K
10 % more in the first pass and 5 % fewer in the second (5,603 and
4,977) for 81 and 89 % more; the database and its log compressed 4.8 to
1 at 32K. (2) An image at 64K ran 51 % and 63 % more operations than at 16K, a guest's 4 KiB and
64 KiB loads, and 29 % and 25 % more than at 128K, compressed 1.77 to
1. (3) Objects of 8 MiB were written as fast at 128K and 1M (2.2 and
2.4 GB/s) into the same room and read back 3.4 times as fast at 1M. (4)
The journal compressed 7.0 and 6.5 to 1 with Zstandard at 128K where LZ4
did 4.9 and 4.7, for 2 to 30 ms more on 3 MB; at 16K both fell to 2.7
to 2.9. (5) With one RAIDZ2 member 200 ms late, the reads took 16.3 s
with `autosit=off` and 7.1 s with it on, the late member sat out. (6)
OpenZFS #20475 did not happen in 12 rounds, about 19,000 writes raced
over one block of a frozen pool and replayed: each replay left one
whole write; `logbias=throughput`, the way round, cost PostgreSQL 10 to
13 % of its transactions and an image 10 to 25 % of its operations.

## 1. Input and hardware

- The pooled machine of atomos-cli's QEMU tests
  (`crates/atomos-cli/data/machines/pooled/pooled.atomos.yaml`), built
  from the tree of 04-poolproperties on base 0c22042ea206, started in its
  loaded shape: 8 processors, 4 GiB (`LOADED`,
  `crates/atomos-cli/tests/acceptance/pooled.rs`), OpenZFS 2.4.5
  (`zfs-2.4.5-1 zfs-kmod-2.4.5-1`), the ARC held to 1 GiB
  (`zfs_arc_max`), so that a database of 1.5 GiB is not held whole.
- The measured pool `pm` on a disk of its own beside the machine's: a
  sparse raw file of 24 GiB on the VM's work disk, virtio, `ashift=12`,
  LZ4, `atime=off`, `xattr=sa`, `dnodesize=auto`, as every pool atomos
  makes. The RAIDZ2 of six sparse files of 2 GiB beside it.
- The host: the build VMs atomos-build13 (the profiles) and atomos-build8
  (#20475, the property names), each 64 processors of an AMD EPYC 9V45,
  251 GiB, Debian 13's kernel 6.12.12x, QEMU 10.0.13 with KVM.
- PostgreSQL 18 and `fio` 3.x of the build host (the PostgreSQL Global
  Development Group's packages, build-vms.md), handed to the machine as a
  tar archive with each library they load on the host but the C
  library's own, under `/run/pm/lib` (`LD_LIBRARY_PATH`): the image
  carries neither.

## 2. Method

Every figure is printed by the test as a line beginning `MEASURED`, read
here by hand:

- `pools::each_profile_per_what_a_dataset_holds_is_measured_on_a_machine_with_a_pool`
  (`crates/atomos-cli/tests/qemu/pools.rs`, its scripts in
  `crates/atomos-cli/tests/acceptance/pooled_profiles.rs`), run by
  `vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu --
  pools::each_profile_per_what_a_dataset_holds_is_measured_on_a_machine_with_a_pool
  --ignored --nocapture`;
- `pools::openzfs_s_property_names_and_a_log_write_raced_over_one_block_are_read_on_a_machine_with_a_pool`
  (`crates/atomos-cli/tests/acceptance/pooled_grown.rs`), run the same
  way, with its two claims beside it.

Each dataset differs from the next in one property alone; the disk's
sectors written are its counters in `/sys/block/<disk>/stat` before and
after a load.

- **PostgreSQL** (`database`): its data and its write-ahead log each on
  a dataset of the record measured (`recordsize`, LZ4), `initdb
  --no-sync`, the server's defaults but for its socket,
  `full_page_writes=on` and `max_wal_size=2GB`; `pgbench -i -s 100`, a
  checkpoint, 30 s of `pgbench -c 8 -j 8` to warm, then 120 s measured.
  The records 16K, 32K, 64K and 128K forward, then backward, so that a
  drift of the host over the run shows; then 32K with
  `logbias=throughput`.
- **A virtual machine's image** (`image_load`): a file of 4 GiB laid with
  data that compresses by half (`fio --buffer_compress_percentage=50`),
  then read and written at random, 70 reads in a hundred, by four
  writers each flushing every 32 writes, 60 s in blocks of 4 KiB and 60 s
  in 64 KiB; at 16K, 64K and 128K, then 64K with `logbias=throughput`.
- **Objects** (`objects`), as an S3 store keeps its chunks, which no
  dataset of atomos holds yet (roadmap M19.29): 256 files of 8 MiB that
  do not compress, each flushed as it is closed, then read back once the
  pool was exported and imported again; at 128K and 1M.
- **Copies** (`copied_onto`): the journal's files as journald left them on the
  machine's own pool (25 MB, most of it sparse; 2.3 to 4.2 MB that ZFS
  stores), and the image's programs and libraries as a tar stream (419
  MB), each copied onto LZ4 and Zstandard at 16K, 128K and 1M.
- **`autosit`** (`sat_out`): a RAIDZ2 of the six disks, ten files of 24
  MiB that do not compress, `primarycache=metadata`, read four at once
  while its first member answered each read 200 ms late (`zinject -d
  <member> -D 200:1 -T read`), with the RAIDZ's `autosit` off, then on,
  `vdev_read_sit_out_secs` 30 and `vdev_raidz_outlier_check_interval_ms`
  1000, as OpenZFS's own suite asks it
  (`tests/functional/events/slow_vdev_sit_out.ksh`); a RAIDZ's members
  are judged from five (`LAT_CHILDREN_MIN`, `module/zfs/vdev_raidz.c`).
- **OpenZFS #20475** (`raced`), as the coordinator's note describes it --
  a write logged as `WR_NEED_COPY`, split over log blocks, its range
  written again during the commit --, the reporter's own program not at
  hand: a dataset of 128K records and no log device, a file of two
  records, the pool frozen (`zpool freeze`: nothing synced but the intent
  log, as the ZFS suite's `slog_replay_fs` tests make a crash), two
  writers each writing the file's first 31,995 bytes again and again
  with `O_DSYNC` (`dd oflag=dsync`) for 15 s, each write one number of
  its own repeated; then the pool exported and imported again, its log
  replayed, and the distinct lines of the region counted -- one where the
  replay left a whole write, two or more where it left a mix. Six rounds
  under `logbias=latency`, six under `throughput`. Writes of 7,681 to
  32,767 bytes with `O_DSYNC` are logged as a copy of the data without a
  log device (`zil_write_state()`, `module/zfs/zil.c` of 2.4.5); such a
  record is split over log blocks where it does not fit
  (`zil_lwb_assign()`), and each part's data is read as its block is
  written, under a range lock over that part alone (`zfs_get_data()`,
  `dmu_read()`); `logbias=throughput` logs the block by `dmu_sync()`
  instead, which writes and locks the whole block -- the reporter's way
  round.

## 3. What it said

### 3.1 PostgreSQL

| Record | `logbias` | Pass | Transactions a second | Sectors a transaction | Ratio, data and WAL | Ratio, WAL |
| --- | --- | --- | --- | --- | --- | --- |
| 16K | latency | 1 | 4,098 | 33.5 | 3.31 | 3.26 |
| 32K | latency | 1 | 5,073 | 33.1 | 4.77 | 4.46 |
| 64K | latency | 1 | 5,607 | 42.7 | 5.81 | 5.79 |
| 128K | latency | 1 | 5,603 | 59.8 | 6.50 | 6.22 |
| 128K | latency | 2 | 4,977 | 60.4 | 6.38 | 6.00 |
| 64K | latency | 2 | 5,501 | 46.2 | 5.63 | 5.47 |
| 32K | latency | 2 | 5,249 | 32.0 | 4.84 | 4.59 |
| 16K | latency | 2 | 3,822 | 34.7 | 3.24 | 3.13 |
| 32K | throughput | 3 | 4,561 | 28.3 | 4.79 | 4.49 |

pgbench's accounts compress far better than most data; the ratios say
how each record compresses the same data, not what a database of
people's data gains. ZFS's ratio of the data's dataset counts its child,
the log's, with it: at 32K 3.8 GB logical and 0.8 GB stored, the log
2.2 GB and 0.5 GB of them, the data alone 1.65 GB and 0.32 GB (5.2 to
1) -- larger than the ARC's gibibyte, its compressed blocks not.

### 3.2 A virtual machine's image

| Record | `logbias` | Block | Reads a second | Writes a second | Sectors written |
| --- | --- | --- | --- | --- | --- |
| 16K | latency | 4 KiB | 16,510 | 7,105 | 20,864,648 |
| 16K | latency | 64 KiB | 14,478 | 6,227 | 60,648,672 |
| 64K | latency | 4 KiB | 24,949 | 10,736 | 59,356,632 |
| 64K | latency | 64 KiB | 23,547 | 10,129 | 52,752,744 |
| 128K | latency | 4 KiB | 19,378 | 8,339 | 78,172,144 |
| 128K | latency | 64 KiB | 18,786 | 8,084 | 75,992,200 |
| 64K | throughput | 4 KiB | 18,702 | 8,047 | 41,813,128 |
| 64K | throughput | 64 KiB | 21,241 | 9,139 | 47,489,608 |

The image's ratio: 1.33 at 16K, 1.77 at 64K, 1.88 at 128K (3.2, 2.4 and
2.3 GB stored of 4.3).

### 3.3 Objects

| Record | Written | Read back | Stored |
| --- | --- | --- | --- |
| 128K | 2,233,388 KiB/s (939 ms) | 1,567,378 KiB/s (1,338 ms) | 2,149,810,176 bytes |
| 1M | 2,444,233 KiB/s (858 ms) | 5,322,720 KiB/s (394 ms) | 2,149,810,176 bytes |

4,232,416 and 4,228,304 sectors written.

### 3.4 Copies

Two runs on atomos-build13, the first at about 13:35 and the
measurement's at about 15:10; ratio, and the time of the copy and its sync:

| What | Compression | Record | Ratio, run 1 | Ratio, run 2 | ms, run 1 | ms, run 2 |
| --- | --- | --- | --- | --- | --- | --- |
| journal | lz4 | 16K | 2.74 | 2.68 | 27 | 33 |
| journal | lz4 | 128K | 4.86 | 4.68 | 21 | 29 |
| journal | zstd | 16K | 2.92 | 2.90 | 35 | 52 |
| journal | zstd | 128K | 7.01 | 6.52 | 23 | 59 |
| journal | lz4 | 1M | 7.11 | 7.11 | 21 | 45 |
| journal | zstd | 1M | 10.71 | 10.60 | 56 | 38 |
| programs | lz4 | 16K | 1.30 | 1.30 | 1,877 | 1,165 |
| programs | lz4 | 128K | 1.50 | 1.50 | 941 | 719 |
| programs | zstd | 16K | 1.49 | 1.49 | 1,190 | 790 |
| programs | zstd | 128K | 1.76 | 1.76 | 1,012 | 747 |
| programs | lz4 | 1M | 1.53 | 1.53 | 852 | 664 |
| programs | zstd | 1M | 1.88 | 1.88 | 970 | 679 |

### 3.5 `autosit`

| `autosit` | The reads took | The late member sat out | Events |
| --- | --- | --- | --- |
| off | 16,273 ms | no | none |
| on | 7,078 ms | yes (`sit_out` on), the others not | one `ereport.fs.zfs.sitout` |

### 3.6 OpenZFS #20475

| `logbias` | Rounds | Writes raced | Rounds whose replay left a mix |
| --- | --- | --- | --- |
| latency | 6 | 10,557 | 0 |
| throughput | 6 | 8,618 | 0 |

In each round the region held one number repeated, the last write of
one of the two writers (`b0000959` after 958 and 959 writes): the log
replayed whole.

### 3.7 Beside it

The property names the pinned OpenZFS lists of a dataset (85) and of a
pool (37) were read on the same machine and kept as the fixtures
`crates/atomos-config/tests/fixtures/openzfs/`, which the allow-list's
keys and every property atomos gives are held to. The pool atomos made,
its member replaced by a larger disk with `autoexpand=off`, kept its
size, and with it on grew to the new disk's
(`a_pool_grows_once_its_member_is_replaced_by_a_larger_disk_and_not_with_autoexpand_off`).

## 4. Conclusion

- `holds: database` takes 32K: as many transactions as 64K within a
  tenth (10 and 5 % fewer), and 22 and 31 % fewer sectors written for
  each, which flash and the backup's streams pay; 16K gives up 19 and
  27 % of the transactions for nothing written less.
- `holds: vm` takes 64K, the fastest of the three for both a guest's
  small and large blocks.
- `holds: media` and `archive` keep 1M: objects written whole read back
  3.4 times as fast, into the same room; the same holds for an S3
  store's chunks, whose dataset is roadmap M19.29's.
- The journal's row and `holds: logs` take Zstandard at 128K: a third
  more history in the journal's reservation for milliseconds a commit;
  128K stays (speed-r16, speed-r20), as 16K compresses it at 2.7 to 2.9
  alone.
- `logbias` stays `latency` on every row: #20475 did not happen on
  2.4.5 under its described conditions, and `throughput` costs a tenth
  or more; the ignored test `openzfs_s_property_names_and_a_log_write_raced_over_one_block_are_read_on_a_machine_with_a_pool`
  is run again when the issue is answered or OpenZFS's pin moves.
- `autosit=on` on the RAIDZ of every role: a late member costs every
  read it is asked for, and sitting it out halved the time; OpenZFS sits
  out one member at a time and none of a degraded RAIDZ. atomos sets it
  once its ZFS binding sets a vdev's properties (roadmap M19.20's note).

Measured on a virtual machine of the build hosts, not on the test
laptop's NVMe, which stays Windows' (roadmap M19.28's note).
