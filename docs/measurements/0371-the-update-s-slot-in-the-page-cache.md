# 0371 -- The update's slot in the page cache

**Date:** 2026-12-25
**Question:** The writer (`atomos-update take`, the units
`atomos-update-push-a@` and `-b@`) writes an update's system into the free
slot and reads it back to hold it to the manifest's SHA-256
(decision 0067). Written and read back through the page cache, the slot's
bytes compete for memory with the services the machine runs: a small
gateway with 2 GiB, its database working, would lose its database's cached
pages to an update's 820 MiB. Which of four ways of writing costs such a
service least -- (A) as the writer wrote until now, through the cache,
synced and dropped with `posix_fadvise(DONTNEED)` before the read-back;
(B) A, and dropped again after the read-back; (C) past the cache with
`O_DIRECT`, as the installer writes a device; (D) A, settled and dropped
every 64 MiB written, and B's drop at the end -- by the database's
refaulted pages (`workingset_refault_file`) and its p99 latency, five
rounds of each, interleaved?
**Answer:** **C, past the cache.** Over the update window the database
refaulted **0** pages in all five rounds of C, against a median of 17,417
(68 MiB) for A, 14,983 for B and 1,799 for D; C's range lies below D's,
and D's below A's. A leaves the 2 GiB full at its end (`file` 2017 MiB,
the read-back cached); C does not move the cgroup's cache at all. The
service's latency does not tell the four apart at about 150,000 select
transactions a second: update-window p99 medians 0.089 ms (A), 0.080 (B),
0.082 (C), 0.082 ms (D), inside the round-to-round spread -- except one
round of B that thrashed (4.9 million refaults, p99 0.455 ms), not
explained. The writer's time is the same for all four (9.1 to 9.7 s, 8.6 s
of it the paced write). The writer and the installer now write a device
one way, past the cache (`atomos_init::direct`, decision 0067 as amended
2026-12-25).

## The input

A harness written for this measurement alone (its source is below,
verbatim), run once on a build VM from a checkout of the block's tree. It
stands a 2 GiB machine in by a memory cgroup rather than a guest: a
transient slice with `MemoryMax=2G MemorySwapMax=0`, PostgreSQL in one
scope of it and each round's writer in another, so that the writer's page
cache and the database's are charged under one limit, as on a machine of 2
GiB. The update's system is 860,000,000 bytes generated in memory
(xoshiro256**, seeded per round and variant), written at 100 MB/s in pieces
of 1 MiB to a regular file of 1 GiB that stands for the slot's partition --
for the page cache, `posix_fadvise` and `O_DIRECT` a regular file and a
block device are the same, and a loop device would need root -- and read
back and hashed with SHA-256 (`sha2` 0.11.3, as the workspace locks it).
Every read-back of all 20 rounds matched.

## The hardware

| | |
|---|---|
| VM | atomos-build13 (picked for the run, none named) |
| CPU | AMD EPYC 9V45 96-Core Processor, 64 CPUs visible |
| Memory | MemTotal 263,914,192 kB (251.7 GiB) |
| Kernel | 6.12.122+deb13-cloud-amd64; MGLRU on (`/sys/kernel/mm/lru_gen/enabled` = 0x0007); vm.dirty_ratio 20, dirty_background_ratio 10 |
| /srv/work | XFS on /dev/md127, md RAID0 of 4 NVMe (nvme1n1 to nvme4n1, 512k chunks); options rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=4096,noquota |
| PostgreSQL | 18.7 (Debian 18.7-1.pgdg13+5) |
| Load average | at harness start 94.93 44.54 28.75; at the end 25.67 29.11 42.38. 1-min load per round, before and after, is in the raw rows: 22 to 98 on 64 CPUs, from other lanes' work |
| Run | 2026-12-25, 05:12 to 06:01 UTC, about 49 min, the run's unit `atomos-updatewire-run-20261225T061205-1367140`, exit 0 |

## How it was set up

- **The 2 GiB machine:**
  - It is the transient user slice `updatewire0371.slice`, set to `MemoryMax=2G MemorySwapMax=0`. `memory.max` read back as 2147483648 and `memory.swap.max` as 0.
  - PostgreSQL's postmaster runs in the scope `updatewire-0371-pg.scope` in that slice. Each round's writer runs in its own scope `updatewire-0371-w<round><variant>.scope` in the same slice. Both are started with `systemd-run --user --scope --slice=updatewire0371.slice`, and each is a direct child of the harness.
  - So the writer's page cache and the database's are charged under one 2 GiB limit.
  - `memory.stat` is read at the slice. This is the hierarchical sum, and it includes the cache of the writer scopes after they end, which is reparented to the slice.
  - It is also read at the postgres scope (`pg_refault_*` columns). All refaults counted were the postgres scope's, except 60 pages in B round 1.
- **pgbench, the client, runs outside the 2 GiB cgroup,** in the run's unit. It stands for remote clients, and its per-transaction log files (100 to 300 MB a window) are therefore not charged to the 2 GiB. A choice the question left open.
- **Cluster:**
  - `initdb --auth=trust --no-instructions -E UTF8 --locale=C -D /srv/work/slots/<slot>/updatewire-0371/pg`
  - Appended to postgresql.conf: `shared_buffers = 128MB`, `listen_addresses = ''`, `unix_socket_directories = '<that pg directory>'`. fsync stays at its default, on.
  - The settings line printed `shared_buffers=163848kB`. That is the harness gluing setting 16384 to unit 8kB: 16384 x 8 kB = 128 MB.
  - `pgbench -i -q -s 80` took 8.1 s, then `CHECKPOINT`. Database size 1204 MB (1,262,524,095 bytes).
  - After the initialisation the slice held file = 1830 MiB and anon = 6 MiB.
- **Programs:** pgbench is `/usr/lib/postgresql/18/bin/pgbench`, the binary that `/usr/bin/pgbench`'s pg_wrapper selects, called directly. Every run uses `-n -S -c 8 -j 8`, which skips the vacuum before each run.
- **The "partition":**
  - It is the regular file `/srv/work/slots/<slot>/updatewire-0371/part.img`, 1 GiB, made with `fallocate`. Once, before the rounds, every extent was written with zeros through O_DIRECT, so that no round meets unwritten extents and the prefill leaves no cache. It is then overwritten in place by every round.
  - A regular file stands in for the block device. Both are page cache, and `posix_fadvise` and O_DIRECT act on them in the same way. A loop device would need root.
- **The part:**
  - 860,000,000 bytes (820.2 MiB) in 821 pieces of 1 MiB. The last piece is 167,680 bytes; C writes and reads it as 167,936 (rounded up to 4096) and hashes the real 167,680.
  - The bytes are generated in memory by xoshiro256** seeded through splitmix64 (seed = round<<8 | variant index). No source file is read.
  - SHA-256 is the `sha2` crate 0.11.3, from the VM's offline registry, the version the repository locks. It hashes every byte as it is written and again on the read-back. All 20 rounds printed `hash-ok`.
- **Pacing:** piece k is written no earlier than k x 1,048,576 B / 100,000,000 B/s after the writer's start. The write phase is therefore 8.6 s (8.599 s in 18 of 20 rounds).
- **Variants, as implemented in `writer()`:**
  - A: buffered `write_all_at` 1 MiB; then `sync_all` + `posix_fadvise(0, 0, DONTNEED)`; buffered `read_exact_at` 1 MiB read-back.
  - B: A, plus `sync_all` + `fadvise(0, 0, DONTNEED)` after the read-back.
  - C: opened with `O_DIRECT` (`libc::O_DIRECT` = 0o40000). Every write and read is 1 MiB at 1 MiB offsets, from one 1 MiB buffer allocated by `std::alloc::alloc_zeroed` with `Layout` alignment 4096. `sync_all` after writing; no fadvise.
  - D: A, plus `sync_data()` + `fadvise(end - 64 MiB, 64 MiB, DONTNEED)` after every 64 MiB written (12 times; the last 52.2 MiB are settled by the end settle), plus B's drop after the read-back.
- **One round:**
  1. Warm: `pgbench -S` for 60 s.
  2. Baseline: a 30 s run with `-l`, and the slice's `memory.stat` before and after.
  3. Update window: `pgbench -T 45 -l`. 5 s after it starts, `memory.stat` is taken and the writer is started. `memory.stat` is taken again at the writer's end and 10 s after it, and pgbench is waited for.
- **Latency figures:**
  - Nearest-rank percentiles over the per-transaction latencies (us) in all 8 per-thread logs.
  - The update window holds the transactions whose completion time is at or after the writer's start (wall clock). Its tps is that count / (last completion - writer start).
  - The baseline tps is count / (last completion - first transaction start).
  - The update window lasted about 40 s: the writer's 9.1 to 9.7 s and then 30.3 to 30.9 s (column `tail_s`, >= 10 s in every round). Note that the window is therefore about three quarters after the writer, which dilutes any writer effect in the percentiles. The window as the question defines it.
- **Order:** A B C D, 5 times, interleaved, in one run on one VM. The cluster was kept between rounds and nothing was dropped by hand.
- **Exit:** at the end `pg_ctl stop -m fast -w` exited 0. The directory `/srv/work/slots/<slot>/updatewire-0371`, holding `pg`, `logs`, `part.img` and `pg.log`, was removed by exact names. checked afterwards to be gone (`ls -d ...` on atomos-build13 reports no such file).

## The command lines

The measurement, one invocation, from the root of the block's tree with
the harness below laid in `measure-updatewire/`. No shell script or
wrapper was used:

```
cargo run --release --offline --manifest-path measure-updatewire/Cargo.toml -- run 5
```

What the harness ran as children on the VM. `<W>` = `/srv/work/slots/<slot>/updatewire-0371`, and PG = `/usr/lib/postgresql/18/bin`:

```
PG/initdb --auth=trust --no-instructions -E UTF8 --locale=C -D <W>/pg
systemd-run --user --scope --quiet --collect --slice=updatewire0371.slice --unit=updatewire-0371-pg -- PG/postgres -D <W>/pg
systemctl --user show -p ControlGroup --value updatewire0371.slice
systemctl --user set-property --runtime updatewire0371.slice MemoryMax=2G MemorySwapMax=0
systemctl --user show -p ControlGroup --value updatewire-0371-pg.scope
PG/pg_isready -q -h <W>/pg
PG/pgbench -i -q -s 80 -h <W>/pg postgres
PG/psql -X -q -c CHECKPOINT -h <W>/pg postgres
PG/psql -X -At -c "select pg_size_pretty(...)..." -h <W>/pg postgres
# per round:
PG/pgbench -n -S -c 8 -j 8 -T 60 -h <W>/pg postgres                                   # warm
PG/pgbench -n -S -c 8 -j 8 -T 30 -h <W>/pg -l --log-prefix=<W>/logs/base postgres     # baseline
PG/pgbench -n -S -c 8 -j 8 -T 45 -h <W>/pg -l --log-prefix=<W>/logs/upd postgres      # update window
systemd-run --user --scope --quiet --collect --slice=updatewire0371.slice --unit=updatewire-0371-w<r><V> -- \
    <target>/release/measure-0371 write <V> <W>/part.img <r<<8|i>                      # 5 s into it
# end:
PG/pg_ctl stop -m fast -w -t 60 -D <W>/pg
```

## The raw numbers

Latencies are in ms. Refaults are `workingset_refault_file` deltas in pages of 4 KiB, at the slice. Memory figures are in MiB, at the slice.

| Figure | A (today) | B (A + drop at end) | C (O_DIRECT) | D (per-64 MiB settle + B's end) |
|---|---|---|---|---|
| baseline p50 | 0.049 [0.044, 0.050] | 0.049 [0.046, 0.050] | 0.049 [0.041, 0.051] | 0.048 [0.040, 0.053] |
| baseline p99 | 0.086 [0.074, 0.108] | 0.082 [0.077, 0.088] | 0.089 [0.068, 0.091] | 0.094 [0.064, 0.115] |
| baseline p99.9 | 0.181 [0.118, 0.268] | 0.161 [0.147, 0.173] | 0.163 [0.110, 0.184] | 0.196 [0.082, 0.218] |
| baseline tps | 150,563 [147,172, 170,159] | 152,303 [151,146, 163,051] | 151,713 [149,421, 180,227] | 150,474 [140,787, 190,521] |
| update p50 | 0.050 [0.044, 0.051] | 0.048 [0.042, **0.130**] | 0.049 [0.039, 0.051] | 0.048 [0.040, 0.049] |
| update p99 | 0.089 [0.074, 0.112] | 0.080 [0.068, **0.455**] | 0.082 [0.057, 0.115] | 0.082 [0.071, 0.099] |
| update p99.9 | 0.180 [0.142, 0.292] | 0.152 [0.128, **1.579**] | 0.147 [0.076, 0.255] | 0.143 [0.108, 0.285] |
| update tps | 146,932 [143,652, 172,753] | 156,372 [**56,791**, 180,714] | 154,174 [143,461, 196,616] | 155,510 [150,814, 186,267] |
| refaults, baseline | 0 [0, 12] | 0 [0, 813] | 0 [0, 527] | 0 [0, 311] |
| **refaults, update window** | **17,417 [10,867, 34,745]** | **14,983 [5,841, 4,946,493]** | **0 [0, 0]** | **1,799 [15, 6,591]** |
| file at writer start | 1352.7 [1349.0, 1482.5] | 1352.2 [1342.0, 2011.2] | 1351.2 [1350.3, 1388.2] | 1351.2 [1350.3, 1387.6] |
| file at writer end | 2017.9 [2017.1, 2019.1] | 1318.0 [599.3, 1331.5] | 1351.2 [1350.3, 1388.2] | 1344.4 [1327.0, 1367.2] |
| active_file at end | 11.0 [3.4, 46.2] | 13.9 [1.9, 736.6] | 13.9 [7.3, 738.0] | 5.0 [4.0, 1206.4] |
| inactive_file at end | 1862.2 [1827.4, 1870.5] | 1116.1 [451.2, 1165.3] | 1198.2 [469.7, 1199.5] | 1194.2 [0.0, 1208.3] |
| file +10 s | 2016.2 [1340.1, 2017.9] | 1349.1 [477.6, 1350.2] | 1351.2 [1350.3, 1388.2] | 1350.0 [1347.9, 1385.6] |
| active_file +10 s | 13.8 [3.9, 46.2] | 13.9 [6.9, 738.0] | 13.9 [7.3, 738.0] | 5.0 [4.0, 1206.5] |
| inactive_file +10 s | 1859.0 [1151.0, 1870.6] | 1178.4 [326.1, 1196.0] | 1198.2 [469.7, 1199.5] | 1200.5 [0.0, 1227.5] |
| writer: write (s) | 8.599 [8.599, 8.829] | 8.599 [8.599, 8.766] | 8.599 [8.599, 8.599] | 8.599 [8.599, 8.605] |
| writer: settle (s) | 0.040 [0.027, 0.140] | 0.035 [0.011, 0.124] | 0.009 [0.000, 0.051] | 0.035 [0.007, 0.076] |
| writer: read-back (s) | 0.584 [0.523, 0.817] | 0.532 [0.523, 0.731] | 0.623 [0.589, 0.686] | 0.636 [0.493, 0.692] |
| writer: end drop (s) | 0 | 0.011 [0.003, 0.059] | 0 | 0.017 [0.002, 0.038] |
| writer: total (s) | 9.223 [9.159, 9.707] | 9.188 [9.144, 9.633] | 9.222 [9.201, 9.336] | 9.246 [9.101, 9.385] |

The bold extremes in B are all round 1.

### Per-round deltas, update window minus baseline (rounds 1 to 5)

| Variant | p99 (ms) | p99.9 (ms) |
|---|---|---|
| A | +0.000, +0.000, +0.012, +0.004, +0.000 | -0.001, -0.013, +0.057, +0.024, +0.024 |
| B | +0.373, -0.007, -0.008, +0.041, -0.009 | +1.432, -0.008, -0.019, +0.221, -0.045 |
| C | +0.009, -0.008, +0.024, -0.017, -0.011 | +0.052, -0.037, +0.087, -0.040, -0.034 |
| D | -0.012, -0.014, -0.016, +0.004, +0.007 | -0.070, -0.046, +0.067, -0.010, +0.026 |

### Odd things

1. **B round 1 thrashed.** In B1:
   - **The thrash:**
     - The update window refaulted 4,946,493 pages (about 18.9 GiB re-read in about 40 s).
     - tps fell to 56,791, against 143k to 197k in every other update window.
     - p50 rose to 0.130 ms, p99 to 0.455 ms and p99.9 to 1.579 ms.
   - **The cgroup's cache:** `file` was 1342 MiB at the writer's start and 599 MiB at its end. Ten seconds later it was 478 MiB, while the limit is 2 GiB.
   - **Why not B's extra step:**
     - B's write and read-back run A's code path; B differs only by a 0.009 s `sync_all`+`fadvise` at its very end.
     - The cache kept shrinking after the writer had ended, which the limit alone does not explain.
     - B's other 4 rounds (5,841 to 40,733 refaults) are in A's range.
   - **Not explained:** The harness did not record `anon`, `memory.current`, `memory.events` (max/high) or the VM's `/proc/vmstat` per round, so it cannot say whether the cgroup's limit or VM-wide reclaim caused it.
   - **What can be said:** the VM carried a 1-min load of about 51 at the time (from other lanes' builds), and on another VM, build2, earlier that hour free memory was 3 of 251 GiB with 218 GiB in buff/cache. That makes VM-wide reclaim plausible, not shown. No OOM kill happened (`oom_kill` 0 throughout).
   - **Effect on the result:** it happened once in 20 rounds and does not change the medians' ranking. It is the only round in which any variant's latency differs visibly.
2. **The active/inactive split jumps between rounds.** For example, active_file was 736 to 1206 MiB in B5, C5 and D3 (inactive 0 in D3), against 3 to 46 MiB elsewhere. The kernel runs MGLRU, which reports its generations through these two counters, so the split says little here. `file` and the refaults are the figures to read.
3. **A leaves the cgroup at its limit.** A's `file` stays at 2015 to 2019 MiB, the limit, from the writer's end through +10 s in rounds 2 to 5. In round 1 it fell to 1340 MiB by +10 s. Before B5, the cache A5 left was still there through B5's warm and baseline steps (file 2011 MiB at B5's writer start). Before the other B rounds, the warm step had brought it back to about 1350 MiB.
4. **Noise from other load:**
   - The 1-min load ranged from 22 to 98 on 64 CPUs. In round 5 (1-min load 22 to 41), every variant's baseline tps was 163k to 191k, against 141k to 166k in rounds 1 to 4.
   - Everything ran under `nice -n 19`, as the tool that drove the build machines ran every run.
   - Latency differences of up to 0.02 ms either way at p99 between rounds of the same variant are common, so the variants' p99 differences (<= 0.009 ms between medians) are inside the noise.
5. **Nothing failed:** no transaction failed (`failed` 0), every read-back hash matched, and in every round pgbench ran on at least 30.3 s past the writer's end.

### Each round

These are the `ROW` lines as the harness printed them, in the interleaved order A B C D per round. Units: ms, tps, pages, MiB, s. `refault_*` is at the slice; `pg_refault_*` is at the postgres scope. `tail_s` is how long pgbench ran past the writer's end. `load1_*` is the VM's 1-min load before the round's warm step and after its update window.

```
HEAD	variant	round	base_p50_ms	base_p99_ms	base_p999_ms	base_tps	upd_p50_ms	upd_p99_ms	upd_p999_ms	upd_tps	refault_base	refault_upd	pg_refault_base	pg_refault_upd	file_ws_mib	file_end_mib	active_end_mib	inactive_end_mib	file_10_mib	active_10_mib	inactive_10_mib	w_write_s	w_settle_s	w_readback_s	w_drop_s	w_total_s	hash	base_n	upd_n	failed	tail_s	oom_kill	load1_before	load1_after
ROW	A	1	0.050	0.089	0.181	147172.305	0.051	0.089	0.180	143651.522	12.000	34745.000	12.000	34745.000	1482.500	2017.105	46.242	1827.402	1340.078	46.242	1151.039	8.750	0.140	0.817	0.000	9.707	hash-ok	4414414	5749103	0	30.2627827	0	93.0	50.85
ROW	B	1	0.049	0.082	0.147	151145.598	0.130	0.455	1.579	56790.928	813.000	4946493.000	813.000	4946433.000	1342.027	599.340	1.898	453.160	477.570	6.855	326.074	8.599	0.015	0.731	0.009	9.353	hash-ok	4533533	2277976	0	30.447629499	0	50.9	50.09
ROW	C	1	0.049	0.085	0.148	153657.604	0.050	0.094	0.200	148890.272	0.000	0.000	0.000	0.000	1388.191	1388.191	46.656	1198.234	1388.199	46.656	1198.234	8.599	0.008	0.655	0.000	9.261	hash-ok	4608956	5956862	0	30.726027724	0	50.1	78.1
ROW	D	1	0.048	0.094	0.213	150473.669	0.048	0.082	0.143	155510.277	311.000	6451.000	311.000	6451.000	1387.629	1367.164	14.680	1208.273	1385.605	14.680	1227.477	8.599	0.035	0.588	0.017	9.239	hash-ok	4512882	6222101	0	30.703583482	0	78.1	56.7
ROW	A	2	0.050	0.086	0.189	150562.778	0.048	0.086	0.176	156223.389	0.000	13917.000	0.000	13917.000	1388.273	2019.051	4.918	1870.242	2015.195	5.891	1865.848	8.599	0.046	0.579	0.000	9.223	hash-ok	4516073	6250123	0	30.739174517	0	56.7	44.68
ROW	B	2	0.048	0.086	0.160	153570.274	0.046	0.079	0.152	163112.882	106.000	14983.000	106.000	14983.000	1360.398	1320.320	10.840	1165.254	1350.246	10.840	1195.949	8.599	0.035	0.528	0.012	9.173	hash-ok	4606120	6525814	0	30.753735004	0	44.7	56.45
ROW	C	2	0.049	0.090	0.184	151520.822	0.049	0.082	0.147	154173.865	0.000	0.000	0.000	0.000	1353.723	1353.723	11.668	1198.598	1353.723	11.668	1198.598	8.599	0.000	0.623	0.000	9.222	hash-ok	4544941	6168235	0	30.701606995	0	56.5	40.22
ROW	D	2	0.051	0.097	0.196	147074.872	0.049	0.083	0.150	154893.280	0.000	1758.000	0.000	1758.000	1353.723	1344.402	4.309	1196.164	1350.078	4.309	1202.312	8.599	0.008	0.636	0.003	9.246	hash-ok	4411528	6197087	0	30.734726005	0	40.2	46.12
ROW	A	3	0.048	0.083	0.159	155433.852	0.050	0.095	0.216	146931.967	0.000	17460.000	0.000	17460.000	1352.727	2018.387	12.266	1862.215	2016.215	13.758	1859.000	8.599	0.040	0.584	0.000	9.222	hash-ok	4662186	5878084	0	30.68159443	0	46.1	87.59
ROW	B	3	0.049	0.088	0.167	152302.795	0.048	0.080	0.148	156372.340	0.000	10295.000	0.000	10295.000	1352.199	1317.965	13.883	1160.105	1349.191	13.883	1191.852	8.599	0.011	0.523	0.011	9.144	hash-ok	4568068	6256189	0	30.806154603	0	87.6	55.43
ROW	C	3	0.051	0.091	0.168	149420.528	0.051	0.115	0.255	143460.569	0.000	0.000	0.000	0.000	1351.109	1351.109	13.891	1193.762	1351.109	13.891	1193.762	8.599	0.051	0.686	0.000	9.336	hash-ok	4480541	5739599	0	30.626995891	0	55.4	70.46
ROW	D	3	0.053	0.115	0.218	140787.252	0.048	0.099	0.285	150814.241	0.000	15.000	0.000	15.000	1351.109	1349.898	1206.441	0.000	1349.957	1206.500	0.000	8.605	0.041	0.692	0.038	9.375	hash-ok	4221469	6035005	0	30.617959532	0	70.5	97.6
ROW	A	4	0.049	0.108	0.268	149258.686	0.050	0.112	0.292	144418.565	0.000	17417.000	0.000	17417.000	1350.266	2017.898	3.402	1870.539	2017.922	3.898	1870.566	8.829	0.027	0.681	0.000	9.537	hash-ok	4475942	5777599	0	30.418601323	0	97.6	97.35
ROW	B	4	0.050	0.081	0.161	151575.506	0.049	0.122	0.382	146696.542	0.000	40733.000	0.000	40733.000	1351.449	1287.414	27.008	1116.125	1348.883	27.035	1178.391	8.766	0.124	0.684	0.059	9.633	hash-ok	4546435	5869157	0	30.300222371	0	97.3	51.01
ROW	C	4	0.049	0.089	0.163	151713.251	0.044	0.072	0.123	170673.392	527.000	0.000	527.000	0.000	1350.277	1350.277	7.297	1199.523	1350.277	7.297	1199.523	8.599	0.009	0.609	0.000	9.217	hash-ok	4550608	6828284	0	30.729565305	0	51.0	32.94
ROW	D	4	0.046	0.075	0.144	166172.672	0.045	0.079	0.134	164857.367	0.000	1799.000	0.000	1799.000	1350.281	1342.125	3.980	1194.180	1347.898	3.980	1200.457	8.600	0.076	0.688	0.022	9.385	hash-ok	4982876	6595479	0	30.585016287	0	32.9	41.13
ROW	A	5	0.044	0.074	0.118	170158.708	0.044	0.074	0.142	172752.565	0.000	10867.000	0.000	10867.000	1349.031	2017.320	10.957	1862.191	2017.059	20.352	1853.246	8.599	0.037	0.523	0.000	9.159	hash-ok	5104018	6911406	0	30.821658178	0	41.1	32.86
ROW	B	5	0.046	0.077	0.173	163051.252	0.042	0.068	0.128	180713.940	0.000	5841.000	0.000	5841.000	2011.172	1331.504	736.582	451.152	1349.074	738.012	467.602	8.599	0.055	0.532	0.003	9.188	hash-ok	4890774	7229817	0	30.78060618	0	32.9	26.43
ROW	C	5	0.041	0.068	0.110	180227.247	0.039	0.057	0.076	196616.289	0.000	0.000	0.000	0.000	1351.152	1351.152	738.012	469.680	1351.152	738.012	469.680	8.599	0.014	0.589	0.000	9.201	hash-ok	5404978	7866102	0	30.778988542	0	26.4	22.2
ROW	D	5	0.040	0.064	0.082	190520.943	0.040	0.071	0.108	186267.316	0.000	6591.000	0.000	6591.000	1351.152	1326.977	5.012	1178.129	1348.996	5.012	1200.523	8.599	0.007	0.493	0.002	9.101	hash-ok	5714838	7452020	0	30.883409472	0	22.2	25.67
```

### Facts the harness printed

```
FACT	host	atomos-build13
FACT	cpu	AMD EPYC 9V45 96-Core Processor
FACT	cpus	64
FACT	mem	MemTotal:       263914192 kB
FACT	kernel	6.12.122+deb13-cloud-amd64
FACT	srv-work	/dev/md127 on /srv/work (xfs rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=4096,noquota)
FACT	postgres	postgres (PostgreSQL) 18.7 (Debian 18.7-1.pgdg13+5)
FACT	loadavg-start	94.93 44.54 28.75 35/10010 170327
FACT	work	/srv/work/slots/lane87/updatewire-0371
FACT	cgroup	/sys/fs/cgroup/user.slice/user-1087.slice/user@1087.service/updatewire0371.slice
FACT	pg-cgroup	/sys/fs/cgroup/user.slice/user-1087.slice/user@1087.service/updatewire0371.slice/updatewire-0371-pg.scope
FACT	memory.max	2147483648
FACT	memory.swap.max	0
FACT	pg-scope	0::/user.slice/user-1087.slice/user@1087.service/updatewire0371.slice/updatewire-0371-pg.scope
FACT	pgbench-init-s	8.1
FACT	db-size	1204 MB|1262524095
FACT	settings	fsync=on listen_addresses= server_version=18.7 (Debian 18.7-1.pgdg13+5) shared_buffers=163848kB unix_socket_directories=/srv/work/slots/lane87/updatewire-0371/pg
FACT	memory.stat-after-init	file=1830MiB anon=6MiB
FACT	loadavg-end	25.67 29.11 42.38 6/9133 3411065
NOTE	pg_ctl stop: Ok(ExitStatus(unix_wait_status(0, "exit status: 0")))
NOTE	pg.log tail:
NOTE	removed /srv/work/slots/lane87/updatewire-0371
```

## The conclusion

The slot is written and read back past the page cache. Of the four ways,
only `O_DIRECT` leaves the service's cache as it was: no refaults in five
rounds, the cgroup's `file` unmoved, and nothing left behind for the
machine to reclaim after the update. The drops of A, B and D still let the
written and read-back pages push the database's out while they are there;
D's settling every 64 MiB narrows that to a few MiB but not to nothing, and
adds a code path the device's own `O_DIRECT` makes needless. The writer's
settling every 8 MiB of [measurement
0240](0240-the-memory-each-built-part-holds.md), laid beside this one, is
D's way at a smaller piece, and leaves the same: a few MiB, not nothing.
The cost is
none the service or the writer could see: the read-back past the cache took
0.59 to 0.69 s against 0.49 to 0.82 s through it. As the installer already
wrote a device past the cache, the module that did so moved from
`atomos-cli` to `atomos-init` (`atomos_init::direct`), and the writer opens
the free slot's partitions with it: one way of writing an image to a
device. The staged UKI, a file on the ESP's FAT, which no device's
`O_DIRECT` reaches, is settled as it is written and forgotten as it is
read back, 8 MiB at a time, as measurement 0240 has it
(`atomos_update::settled`): the one way left for a file the writer writes.

**Variant C is not the shipped code.** The harness's C stands for the way
of writing, not for the writer: it writes and reads in pieces of 1 MiB at
1 MiB offsets from one aligned buffer it allocates once, rounds the last
piece up to 4096 bytes by writing zeros past the part's end, and hashes
bytes it generated itself. The shipped writer (`atomos-update take`,
through `atomos_init::direct::Direct`) allocates an aligned buffer for each
stretch of at most 4 MiB it reads or writes and copies the bytes into it;
reads a block the bytes cover only in part and writes it back whole -- the
last block of a part, and the first after a beginning taken up -- rather
than writing zeros past the end; takes its bytes from the push's TLS
connection in pieces that end on mebibyte boundaries; and reads the
beginning of a taken-up system back before it writes. None of these puts a
page into the cache -- each is a read or write past it, or memory of the
writer's own -- but they cost the writer processor time and memory the
harness did not measure, and the writer's memory is charged to the same
2 GiB.

Not shown by this run: the shipped writer itself; a guest of 2 GiB rather
than a memory cgroup of 2 GiB on a build VM of 251 GiB, whose other lanes
loaded it (1-minute load 22 to 98 on 64 processors); the latency effect of
the cache under a service that misses its cache more often than
PostgreSQL's select-only load at scale 80 (1.2 GB in 2 GiB) does; and the
cause of B's thrashing round. Roadmap row M9.92 measures the shipped writer
in a gateway guest of 2 GiB under a database's load, and names beforehand
what overturns this choice: the shipped writer's median refaulted pages
above 1,000 over the update window, or its median p99 more than 10 % above
the median p99 of the same rounds' baselines while the writer through the
cache stays within it. This is to be measured again, besides, when the
kernel's reclaim (MGLRU here) changes.

## The harness, verbatim

`measure-updatewire/Cargo.toml`:

```toml
[package]
name = "measure-0371"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
sha2 = "=0.11.3"
libc = "=0.2.192"

[profile.release]
opt-level = 3
debug = false

[workspace]
```

`measure-updatewire/src/main.rs`:

```rust
//! Measurement 0371 (lane updatewire): what writing and reading back an
//! 860 MB update part costs a PostgreSQL service that shares one 2 GiB
//! memory cgroup with the writer.
//!
//!   measure-0371 run <rounds>                 the driver (outside the cgroup)
//!   measure-0371 write <A|B|C|D> <file> <seed> the writer (started in the cgroup)

use std::alloc::Layout;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

const MIB: u64 = 1 << 20;
const PART: u64 = 860_000_000;
const FILE_LEN: u64 = 1 << 30;
const PACE: f64 = 100e6; // bytes per second the source delivers
const RANGE: u64 = 64 * MIB; // variant D's settle range
const ALIGN: usize = 4096;
const PG: &str = "/usr/lib/postgresql/18/bin";
const SLICE: &str = "updatewire0371.slice";
const PG_SCOPE: &str = "updatewire-0371-pg";
const WARM_S: u64 = 60;
const BASE_S: u64 = 30;
const UPD_S: u64 = 45;
const LEAD_S: u64 = 5;
const VARIANTS: [char; 4] = ['A', 'B', 'C', 'D'];

type Res<T> = Result<T, String>;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("write") if args.len() == 5 => match writer(&args[2], Path::new(&args[3]), &args[4]) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("writer: {e}");
                1
            }
        },
        Some("run") if args.len() == 3 => {
            let rounds: usize = args[2].parse().expect("rounds");
            let result = driver(rounds);
            // Whatever an early failure left, by exact names (Db's drop cleans after a start).
            if let Ok(user) = whoami() {
                for base in [format!("/srv/work/slots/{user}"), format!("/srv/work/{user}")] {
                    let w = PathBuf::from(base).join("updatewire-0371");
                    if w.exists() {
                        clean(&w);
                    }
                }
            }
            match result {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("driver: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("usage: measure-0371 run <rounds> | write <A|B|C|D> <file> <seed>");
            2
        }
    };
    std::process::exit(code);
}

// ---------------------------------------------------------------- writer

/// A 4096-aligned buffer (O_DIRECT needs one; every variant uses it).
struct Aligned {
    ptr: *mut u8,
    layout: Layout,
}

impl Aligned {
    fn new(len: usize) -> Self {
        let layout = Layout::from_size_align(len, ALIGN).expect("layout");
        // SAFETY: layout has non-zero size.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "allocation failed");
        Aligned { ptr, layout }
    }
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: ptr is a live allocation of layout.size() bytes owned by self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
    }
}

impl Drop for Aligned {
    fn drop(&mut self) {
        // SAFETY: allocated with this layout in new().
        unsafe { std::alloc::dealloc(self.ptr, self.layout) }
    }
}

/// xoshiro256** seeded by splitmix64: the source's bytes, made in memory.
struct Rng([u64; 4]);

impl Rng {
    fn new(mut seed: u64) -> Self {
        let mut s = [0u64; 4];
        for v in &mut s {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *v = z ^ (z >> 31);
        }
        Rng(s)
    }
    fn next(&mut self) -> u64 {
        let s = &mut self.0;
        let r = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        r
    }
    fn fill(&mut self, buf: &mut [u8]) {
        let mut chunks = buf.chunks_exact_mut(8);
        for c in &mut chunks {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        let rest = chunks.into_remainder();
        let last = self.next().to_le_bytes();
        let n = rest.len();
        rest.copy_from_slice(&last[..n]);
    }
}

fn dontneed(file: &File, at: u64, len: u64) -> Res<()> {
    // SAFETY: plain syscall on an open descriptor.
    let rc = unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            at as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("posix_fadvise: errno {rc}"))
    }
}

fn round_up(n: u64) -> u64 {
    n.div_ceil(ALIGN as u64) * ALIGN as u64
}

fn writer(variant: &str, path: &Path, seed: &str) -> Res<()> {
    let v = variant.chars().next().ok_or("variant")?;
    if !VARIANTS.contains(&v) || variant.len() != 1 {
        return Err(format!("unknown variant {variant}"));
    }
    let seed: u64 = seed.parse().map_err(|_| "seed")?;
    let direct = v == 'C';
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if direct {
        opts.custom_flags(libc::O_DIRECT); // 0o40000
    }
    let file = opts.open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut aligned = Aligned::new(MIB as usize);
    let buf = aligned.bytes();
    let mut rng = Rng::new(seed);
    let mut came = Sha256::new();
    let pieces = PART.div_ceil(MIB);
    let start = Instant::now();

    // Write, paced: piece k no earlier than k MiB / 100 MB/s after the start.
    for k in 0..pieces {
        let due = Duration::from_secs_f64((k * MIB) as f64 / PACE);
        let elapsed = start.elapsed();
        if elapsed < due {
            std::thread::sleep(due - elapsed);
        }
        let at = k * MIB;
        let len = MIB.min(PART - at) as usize;
        rng.fill(&mut buf[..len]);
        came.update(&buf[..len]);
        if direct {
            let wlen = round_up(len as u64) as usize;
            buf[len..wlen].fill(0);
            file.write_all_at(&buf[..wlen], at).map_err(|e| format!("write at {at}: {e}"))?;
        } else {
            file.write_all_at(&buf[..len], at).map_err(|e| format!("write at {at}: {e}"))?;
        }
        let end = at + len as u64;
        if v == 'D' && end % RANGE == 0 {
            file.sync_data().map_err(|e| format!("sync_data: {e}"))?;
            dontneed(&file, end - RANGE, RANGE)?;
        }
    }
    let t_write = start.elapsed();

    // Settle.
    file.sync_all().map_err(|e| format!("sync_all: {e}"))?;
    if !direct {
        dontneed(&file, 0, 0)?;
    }
    let t_settle = start.elapsed();

    // Read back and hash.
    let mut read = Sha256::new();
    for k in 0..pieces {
        let at = k * MIB;
        let len = MIB.min(PART - at) as usize;
        let rlen = if direct { round_up(len as u64) as usize } else { len };
        file.read_exact_at(&mut buf[..rlen], at).map_err(|e| format!("read at {at}: {e}"))?;
        read.update(&buf[..len]);
    }
    let t_read = start.elapsed();

    // B and D: what the read-back cached dropped too.
    if v == 'B' || v == 'D' {
        file.sync_all().map_err(|e| format!("sync_all: {e}"))?;
        dontneed(&file, 0, 0)?;
    }
    let t_drop = start.elapsed();

    let ok = came.finalize().as_slice() == read.finalize().as_slice();
    let s = |d: Duration| d.as_secs_f64();
    println!(
        "WRITER\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{}",
        s(t_write),
        s(t_settle - t_write),
        s(t_read - t_settle),
        s(t_drop - t_read),
        s(t_drop),
        if ok { "hash-ok" } else { "HASH-MISMATCH" }
    );
    if ok {
        Ok(())
    } else {
        Err("read-back hash differs".into())
    }
}

// ---------------------------------------------------------------- driver

fn now_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn loadavg() -> String {
    read("/proc/loadavg").trim().to_owned()
}

fn load1() -> f64 {
    loadavg().split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(f64::NAN)
}

/// Waits for `child` until `secs`; past it, kills it by its PID and says so.
fn wait_deadline(child: &mut Child, secs: u64, what: &str) -> Res<std::process::ExitStatus> {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(st) = child.try_wait().map_err(|e| format!("{what}: {e}"))? {
            return Ok(st);
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{what}: past its deadline of {secs} s, killed (pid {})", child.id()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Runs a command to its end within `secs`, stdout and stderr into files under `dir`.
fn run(dir: &Path, tag: &str, cmd: &mut Command, secs: u64) -> Res<String> {
    let out = dir.join(format!("{tag}.out"));
    let err = dir.join(format!("{tag}.err"));
    cmd.stdout(File::create(&out).map_err(|e| e.to_string())?)
        .stderr(File::create(&err).map_err(|e| e.to_string())?);
    let mut child = cmd.spawn().map_err(|e| format!("{tag}: spawn: {e}"))?;
    let st = wait_deadline(&mut child, secs, tag)?;
    let o = std::fs::read_to_string(&out).unwrap_or_default();
    let e = std::fs::read_to_string(&err).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&err);
    if !st.success() {
        return Err(format!("{tag}: {st}\nstdout: {o}\nstderr: {e}"));
    }
    Ok(o)
}

fn stat(cg: &str) -> HashMap<String, u64> {
    read(&format!("{cg}/memory.stat"))
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_owned(), it.next()?.parse().ok()?))
        })
        .collect()
}

fn events(cg: &str) -> HashMap<String, u64> {
    read(&format!("{cg}/memory.events"))
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_owned(), it.next()?.parse().ok()?))
        })
        .collect()
}

fn mib(m: &HashMap<String, u64>, k: &str) -> f64 {
    m.get(k).copied().unwrap_or(0) as f64 / MIB as f64
}

fn refault(m: &HashMap<String, u64>) -> u64 {
    m.get("workingset_refault_file").copied().unwrap_or(0)
}

/// Transactions of one pgbench run: (end us since the epoch, latency us), and failures.
fn transactions(prefix: &Path, pid: u32, jobs: u32) -> Res<(Vec<(u64, u64)>, u64)> {
    let mut all = Vec::new();
    let mut failed = 0;
    for j in 0..jobs {
        let name = if j == 0 {
            format!("{}.{pid}", prefix.display())
        } else {
            format!("{}.{pid}.{j}", prefix.display())
        };
        let text = std::fs::read_to_string(&name).map_err(|e| format!("{name}: {e}"))?;
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 6 {
                continue;
            }
            let (Ok(lat), Ok(s), Ok(us)) = (f[2].parse::<u64>(), f[4].parse::<u64>(), f[5].parse::<u64>()) else {
                failed += 1;
                continue;
            };
            all.push((s * 1_000_000 + us, lat));
        }
        std::fs::remove_file(&name).map_err(|e| format!("rm {name}: {e}"))?;
    }
    Ok((all, failed))
}

struct Lat {
    p50: f64,
    p99: f64,
    p999: f64,
    tps: f64,
    n: usize,
}

fn latencies(tx: &[(u64, u64)], from_us: Option<u64>) -> Lat {
    let start = from_us.unwrap_or_else(|| tx.iter().map(|&(e, l)| e - l).min().unwrap_or(0));
    let mut lat: Vec<u64> = tx.iter().filter(|&&(e, _)| e >= start).map(|&(_, l)| l).collect();
    let end = tx.iter().map(|&(e, _)| e).max().unwrap_or(start);
    lat.sort_unstable();
    let n = lat.len();
    let pct = |p: f64| {
        if n == 0 {
            return f64::NAN;
        }
        let idx = ((p * n as f64).ceil() as usize).clamp(1, n) - 1;
        lat[idx] as f64 / 1000.0
    };
    Lat {
        p50: pct(0.50),
        p99: pct(0.99),
        p999: pct(0.999),
        tps: n as f64 / ((end - start) as f64 / 1e6),
        n,
    }
}

fn pgbench(sock: &Path, secs: u64, log: Option<&Path>) -> Command {
    let mut c = Command::new(format!("{PG}/pgbench"));
    c.args(["-n", "-S", "-c", "8", "-j", "8", "-T", &secs.to_string(), "-h"])
        .arg(sock);
    if let Some(prefix) = log {
        c.arg("-l").arg(format!("--log-prefix={}", prefix.display()));
    }
    c.arg("postgres");
    c
}

fn facts() {
    let cpuinfo = read("/proc/cpuinfo");
    let model = cpuinfo
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .unwrap_or("?")
        .trim()
        .to_owned();
    let cpus = cpuinfo.lines().filter(|l| l.starts_with("processor")).count();
    let mem = read("/proc/meminfo").lines().next().unwrap_or("").to_owned();
    let mounts = read("/proc/self/mounts");
    let mut best = ("".to_owned(), "".to_owned(), "".to_owned());
    for l in mounts.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 3 && "/srv/work/".starts_with(&format!("{}/", f[1].trim_end_matches('/'))) && f[1].len() >= best.1.len() {
            best = (f[0].to_owned(), f[1].to_owned(), format!("{} {}", f[2], f[3]));
        }
    }
    let pgv = Command::new(format!("{PG}/postgres"))
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    println!("FACT\thost\t{}", read("/proc/sys/kernel/hostname").trim());
    println!("FACT\tcpu\t{model}");
    println!("FACT\tcpus\t{cpus}");
    println!("FACT\tmem\t{mem}");
    println!("FACT\tkernel\t{}", read("/proc/sys/kernel/osrelease").trim());
    println!("FACT\tsrv-work\t{} on {} ({})", best.0, best.1, best.2);
    println!("FACT\tpostgres\t{pgv}");
    println!("FACT\tloadavg-start\t{}", loadavg());
}

fn whoami() -> Res<String> {
    let o = Command::new("id").arg("-un").output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

fn place(user: &str) -> Res<PathBuf> {
    for base in [format!("/srv/work/slots/{user}"), format!("/srv/work/{user}")] {
        let w = PathBuf::from(&base).join("updatewire-0371");
        if Path::new(&base).is_dir() {
            if w.exists() {
                clean(&w);
            }
            if std::fs::create_dir(&w).is_ok() {
                return Ok(w);
            }
        }
    }
    Err("no writable place under /srv/work".into())
}

/// Removes what the run made, by exact names.
fn clean(w: &Path) {
    for d in ["pg", "logs"] {
        let p = w.join(d);
        if p.exists() {
            if let Err(e) = std::fs::remove_dir_all(&p) {
                eprintln!("could not remove {}: {e}", p.display());
            }
        }
    }
    for f in ["part.img", "pg.log"] {
        let p = w.join(f);
        if p.exists() {
            if let Err(e) = std::fs::remove_file(&p) {
                eprintln!("could not remove {}: {e}", p.display());
            }
        }
    }
    if let Err(e) = std::fs::remove_dir(w) {
        eprintln!("could not remove {}: {e}", w.display());
    }
}

/// The database, its scope's postmaster a child of the driver.
struct Db {
    child: Child,
    data: PathBuf,
    work: PathBuf,
}

impl Drop for Db {
    fn drop(&mut self) {
        let stop = Command::new(format!("{PG}/pg_ctl"))
            .args(["stop", "-m", "fast", "-w", "-t", "60", "-D"])
            .arg(&self.data)
            .status();
        println!("NOTE\tpg_ctl stop: {stop:?}");
        if wait_deadline(&mut self.child, 90, "postgres").is_err() {
            println!("NOTE\tpostgres did not end; killed by its PID");
        }
        println!("NOTE\tpg.log tail:\n{}", read(&self.work.join("pg.log").display().to_string()).lines().rev().take(15).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"));
        clean(&self.work);
        println!("NOTE\tremoved {}", self.work.display());
    }
}

fn driver(rounds: usize) -> Res<()> {
    facts();
    let user = whoami()?;
    let w = place(&user)?;
    println!("FACT\twork\t{}", w.display());
    let data = w.join("pg");
    let logs = w.join("logs");
    std::fs::create_dir(&logs).map_err(|e| e.to_string())?;

    run(&w, "initdb", Command::new(format!("{PG}/initdb"))
        .args(["--auth=trust", "--no-instructions", "-E", "UTF8", "--locale=C", "-D"])
        .arg(&data), 300)?;
    let mut conf = OpenOptions::new().append(true).open(data.join("postgresql.conf")).map_err(|e| e.to_string())?;
    writeln!(conf, "\n# measurement 0371\nshared_buffers = 128MB\nlisten_addresses = ''\nunix_socket_directories = '{}'", data.display())
        .map_err(|e| e.to_string())?;
    drop(conf);

    let pglog = File::create(w.join("pg.log")).map_err(|e| e.to_string())?;
    let child = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "--collect", &format!("--slice={SLICE}"), &format!("--unit={PG_SCOPE}"), "--"])
        .arg(format!("{PG}/postgres"))
        .arg("-D")
        .arg(&data)
        .stdout(pglog.try_clone().map_err(|e| e.to_string())?)
        .stderr(pglog)
        .spawn()
        .map_err(|e| format!("postgres: {e}"))?;
    let db = Db { child, data: data.clone(), work: w.clone() };

    // The slice's limit: one 2 GiB machine.
    let deadline = Instant::now() + Duration::from_secs(30);
    let cg = loop {
        let o = Command::new("systemctl")
            .args(["--user", "show", "-p", "ControlGroup", "--value", SLICE])
            .output()
            .map_err(|e| e.to_string())?;
        let c = String::from_utf8_lossy(&o.stdout).trim().to_owned();
        if !c.is_empty() {
            break format!("/sys/fs/cgroup{c}");
        }
        if Instant::now() > deadline {
            return Err("the slice did not appear".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    run(&w, "set-property", Command::new("systemctl")
        .args(["--user", "set-property", "--runtime", SLICE, "MemoryMax=2G", "MemorySwapMax=0"]), 30)?;
    let pg_cg = {
        let o = Command::new("systemctl")
            .args(["--user", "show", "-p", "ControlGroup", "--value", &format!("{PG_SCOPE}.scope")])
            .output()
            .map_err(|e| e.to_string())?;
        format!("/sys/fs/cgroup{}", String::from_utf8_lossy(&o.stdout).trim())
    };
    println!("FACT\tcgroup\t{cg}");
    println!("FACT\tpg-cgroup\t{pg_cg}");
    println!("FACT\tmemory.max\t{}", read(&format!("{cg}/memory.max")).trim());
    println!("FACT\tmemory.swap.max\t{}", read(&format!("{cg}/memory.swap.max")).trim());
    println!("FACT\tpg-scope\t{}", read(&format!("/proc/{}/cgroup", db.child.id())).trim());

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let ok = Command::new(format!("{PG}/pg_isready")).arg("-q").arg("-h").arg(&data).status().map(|s| s.success()).unwrap_or(false);
        if ok {
            break;
        }
        if Instant::now() > deadline {
            return Err("postgres not ready within 60 s".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    let t = Instant::now();
    run(&w, "pgbench-init", Command::new(format!("{PG}/pgbench")).args(["-i", "-q", "-s", "80", "-h"]).arg(&data).arg("postgres"), 1800)?;
    println!("FACT\tpgbench-init-s\t{:.1}", t.elapsed().as_secs_f64());
    run(&w, "checkpoint", Command::new(format!("{PG}/psql")).args(["-X", "-q", "-c", "CHECKPOINT", "-h"]).arg(&data).arg("postgres"), 300)?;
    let size = run(&w, "size", Command::new(format!("{PG}/psql")).args(["-X", "-At", "-c", "select pg_size_pretty(pg_database_size('postgres')), pg_database_size('postgres')", "-h"]).arg(&data).arg("postgres"), 60)?;
    println!("FACT\tdb-size\t{}", size.trim());
    println!("FACT\tsettings\t{}", run(&w, "settings", Command::new(format!("{PG}/psql")).args(["-X", "-At", "-c", "select string_agg(name||'='||setting||coalesce(unit,''), ' ') from pg_settings where name in ('shared_buffers','fsync','listen_addresses','unix_socket_directories','server_version')", "-h"]).arg(&data).arg("postgres"), 60)?.trim());

    // The partition: 1 GiB, preallocated, every extent written once (O_DIRECT, no cache).
    let part = w.join("part.img");
    {
        let f = OpenOptions::new().read(true).write(true).create_new(true).custom_flags(libc::O_DIRECT).open(&part).map_err(|e| e.to_string())?;
        // SAFETY: plain syscall on an open descriptor.
        let rc = unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, FILE_LEN as libc::off_t) };
        if rc != 0 {
            return Err(format!("fallocate: {}", std::io::Error::last_os_error()));
        }
        let mut z = Aligned::new(MIB as usize);
        let zb = z.bytes();
        for k in 0..FILE_LEN / MIB {
            f.write_all_at(zb, k * MIB).map_err(|e| e.to_string())?;
        }
        f.sync_all().map_err(|e| e.to_string())?;
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    println!("FACT\tmemory.stat-after-init\tfile={:.0}MiB anon={:.0}MiB", mib(&stat(&cg), "file"), mib(&stat(&cg), "anon"));

    println!("HEAD\tvariant\tround\tbase_p50_ms\tbase_p99_ms\tbase_p999_ms\tbase_tps\tupd_p50_ms\tupd_p99_ms\tupd_p999_ms\tupd_tps\trefault_base\trefault_upd\tpg_refault_base\tpg_refault_upd\tfile_ws_mib\tfile_end_mib\tactive_end_mib\tinactive_end_mib\tfile_10_mib\tactive_10_mib\tinactive_10_mib\tw_write_s\tw_settle_s\tw_readback_s\tw_drop_s\tw_total_s\thash\tbase_n\tupd_n\tfailed\ttail_s\toom_kill\tload1_before\tload1_after");
    let mut rows: Vec<(char, Vec<f64>)> = Vec::new();
    for r in 1..=rounds {
        for (vi, &v) in VARIANTS.iter().enumerate() {
            let load_before = load1();
            // 1. Warm.
            run(&w, "warm", &mut pgbench(&data, WARM_S, None), WARM_S + 120)?;
            // 2. Baseline window.
            let s0 = stat(&cg);
            let p0 = stat(&pg_cg);
            let bp = logs.join("base");
            let mut bc = pgbench(&data, BASE_S, Some(&bp));
            bc.stdout(Stdio::null()).stderr(Stdio::null());
            let mut b = bc.spawn().map_err(|e| e.to_string())?;
            let bpid = b.id();
            let st = wait_deadline(&mut b, BASE_S + 120, "pgbench baseline")?;
            if !st.success() {
                return Err(format!("pgbench baseline: {st}"));
            }
            let s1 = stat(&cg);
            let p1 = stat(&pg_cg);
            let (btx, bfail) = transactions(&bp, bpid, 8)?;
            let base = latencies(&btx, None);
            drop(btx);
            // 3. Update window.
            let up = logs.join("upd");
            let mut uc = pgbench(&data, UPD_S, Some(&up));
            uc.stdout(Stdio::null()).stderr(Stdio::null());
            let mut u = uc.spawn().map_err(|e| e.to_string())?;
            let upid = u.id();
            std::thread::sleep(Duration::from_secs(LEAD_S));
            let sw = stat(&cg);
            let pw = stat(&pg_cg);
            let ws_us = now_us();
            let wout = Command::new("systemd-run")
                .args(["--user", "--scope", "--quiet", "--collect", &format!("--slice={SLICE}"), &format!("--unit=updatewire-0371-w{r}{v}"), "--"])
                .arg(&me)
                .args(["write", &v.to_string()])
                .arg(&part)
                .arg(((r as u64) << 8 | vi as u64).to_string())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| format!("writer: {e}"))?;
            let mut wout = wout;
            let wst = wait_deadline(&mut wout, 300, "writer")?;
            let we = Instant::now();
            let se = stat(&cg);
            let mut wtext = String::new();
            if let Some(mut so) = wout.stdout.take() {
                use std::io::Read as _;
                let _ = so.read_to_string(&mut wtext);
            }
            if !wst.success() {
                return Err(format!("writer {v} round {r}: {wst}: {wtext}"));
            }
            let wf: Vec<String> = wtext.lines().find(|l| l.starts_with("WRITER\t")).ok_or("no WRITER line")?.split('\t').skip(1).map(str::to_owned).collect();
            let later = we + Duration::from_secs(10);
            let n = Instant::now();
            if later > n {
                std::thread::sleep(later - n);
            }
            let s10 = stat(&cg);
            let ust = wait_deadline(&mut u, UPD_S + 120, "pgbench update")?;
            if !ust.success() {
                return Err(format!("pgbench update: {ust}"));
            }
            let pe = Instant::now();
            let send = stat(&cg);
            let pend = stat(&pg_cg);
            let tail = pe.saturating_duration_since(we).as_secs_f64();
            let (utx, ufail) = transactions(&up, upid, 8)?;
            let upd = latencies(&utx, Some(ws_us));
            drop(utx);
            let load_after = load1();
            let ev = events(&cg);
            let wnum = |i: usize| wf.get(i).and_then(|s| s.parse::<f64>().ok()).unwrap_or(f64::NAN);
            let vals = vec![
                base.p50, base.p99, base.p999, base.tps,
                upd.p50, upd.p99, upd.p999, upd.tps,
                refault(&s1).saturating_sub(refault(&s0)) as f64,
                refault(&send).saturating_sub(refault(&sw)) as f64,
                refault(&p1).saturating_sub(refault(&p0)) as f64,
                refault(&pend).saturating_sub(refault(&pw)) as f64,
                mib(&sw, "file"),
                mib(&se, "file"), mib(&se, "active_file"), mib(&se, "inactive_file"),
                mib(&s10, "file"), mib(&s10, "active_file"), mib(&s10, "inactive_file"),
                wnum(0), wnum(1), wnum(2), wnum(3), wnum(4),
            ];
            println!(
                "ROW\t{v}\t{r}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.1}\t{}",
                vals.iter().map(|x| format!("{x:.3}")).collect::<Vec<_>>().join("\t"),
                wf.get(5).map(String::as_str).unwrap_or("?"),
                base.n, upd.n, bfail + ufail,
                tail,
                ev.get("oom_kill").copied().unwrap_or(0),
                load_before, load_after
            );
            if tail < 10.0 {
                println!("NOTE\t{v} round {r}: pgbench ended only {tail:.1} s after the writer");
            }
            rows.push((v, vals));
        }
    }

    // Summary per variant: median [min, max] over the rounds.
    let names = [
        "base_p50_ms", "base_p99_ms", "base_p999_ms", "base_tps", "upd_p50_ms", "upd_p99_ms", "upd_p999_ms", "upd_tps",
        "refault_base", "refault_upd", "pg_refault_base", "pg_refault_upd", "file_ws_mib", "file_end_mib", "active_end_mib", "inactive_end_mib", "file_10_mib",
        "active_10_mib", "inactive_10_mib", "w_write_s", "w_settle_s", "w_readback_s", "w_drop_s", "w_total_s",
    ];
    for (i, name) in names.iter().enumerate() {
        let mut line = format!("SUM\t{name}");
        for v in VARIANTS {
            let mut xs: Vec<f64> = rows.iter().filter(|(rv, _)| *rv == v).map(|(_, x)| x[i]).collect();
            xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let med = if xs.is_empty() { f64::NAN } else if xs.len() % 2 == 1 { xs[xs.len() / 2] } else { (xs[xs.len() / 2 - 1] + xs[xs.len() / 2]) / 2.0 };
            line += &format!("\t{v}: {med:.3} [{:.3}, {:.3}]", xs.first().copied().unwrap_or(f64::NAN), xs.last().copied().unwrap_or(f64::NAN));
        }
        println!("{line}");
    }
    println!("FACT\tloadavg-end\t{}", loadavg());
    drop(db);
    Ok(())
}
```

`measure-updatewire/Cargo.lock` is a copy of the repository's Cargo.lock, which cargo pruned to the harness's packages: sha2 0.11.3, digest 0.11.3, block-buffer 0.12.1, crypto-common 0.2.2, hybrid-array 0.4.15, typenum 1.20.1, cpufeatures 0.3.1, cfg-if 1.0.5, const-oid 0.10.3 and libc 0.2.192.
