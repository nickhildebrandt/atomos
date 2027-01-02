# 0501 -- What the host keeps beside its guests

**Date:** 2026-12-28
**Question:** How much of a build VM's memory may the effect stage give
its test machines, so that the kernel, the build's pages and the data
waiting to be written keep what they need; and does a ceiling for that
data in bytes (`vm.dirty_bytes` 4 GiB, `vm.dirty_background_bytes`
1 GiB) help the tier (roadmap M0.575, the brief guestroom, study
hoststand §5)?
**Answer:** **The host keeps about 48 GiB of its 251.7 beside the
guests: 4 to 5 GiB of data waiting, 23 GiB its kernel holds after the
build, 20 GiB the build's working set; with the room so reckoned, 204 GiB
instead of 239, effect part 4/5 ran its 82 machine tests in 1627 s cold
against 1857 s, with a ninth of the direct-reclaim stalls, `MemAvailable`
never under 49 GiB (2.2 GiB before) and the dirty threshold never under
4 GiB (0.2 GiB before).** Less room did not make the tier longer: no test
waited for room. The two runs are of two trees -- the study's run A on
develop 0e1ce673f80 that morning, run 1 on 3b033c2131a with this change,
the same 82 machine tests -- and one run each, whose spread is not known,
so the 230 s between them is no measured gain. The
ceiling of 4 GiB in bytes, against the kernel's ratio on otherwise equal
warm runs, one each, cut the stalls by a third (25,871 against 38,537),
PSI memory full from 15.4 to 11.5 s and the most data waiting from 9.5 to
2.3 GiB; the part took 1948 s against 2066 s and its machine tests 1507
against 1529 s, a difference within what one run each can tell: the
spread of two equal warm runs on this host is not known.
**Consequence:** the driver's room for guests is the host's memory less
the ceiling for data waiting to be written, what the kernel holds and
keeps free as the run starts, and a working set of 20 GiB
(`atomos_ci::admission::room`); `ci/host-setup.sh` sets the ceiling (`dirty-ceiling`), which
the stages that run guests ask for; the parts need no new split.

The three runs' logs are not in the repository: the build machine's own
lines in them name the measuring account's home folder. The probe's records
are named below by their digests.

## Hardware

atomos-build24, Azure Standard_D64ads_v7 pay-as-you-go (never evicted):
AMD EPYC 9V45, 64 threads, 251.7 GiB of memory (`MemTotal` 263914180
kB), no swap, Debian's kernel 6.12.122+deb13-cloud-amd64, transparent
huge pages `always`, `/srv/work` on XFS over a software RAID
(`/dev/md127`) of local NVMe disks; `vm.dirty_ratio` 20 and
`vm.dirty_background_ratio` 10 as Debian leaves them, `min_free_kbytes`
67584, `watermark_scale_factor` 10 (read over SSH on 2026-12-28). The
host was lent to this measurement alone from 14:46 to 18:30 CET, the
coordinator's leave, and every run of it lies within that window; the
study's probe of the three-day watch read beside it at about 1 % of a
core.

## Method

Effect part 4/5 -- atomos-cli's `qemu` target, 82 tests, and
atomos-testkit's, 6 -- run alone on the host, each run the whole part as
a gate runs it, on atomos-build24 from a checkout of the tree:

```text
cargo xtask ci --part 4/5 effect > runN.log 2>&1
```

Beside every run, a probe sampled the host each second: a copy of the study
hoststand's lab probe (never staged; beside this record as it ran:
[run-passive.sh](0501-what-the-host-keeps-beside-its-guests/run-passive.sh), the
probe's [main.rs.txt](0501-what-the-host-keeps-beside-its-guests/main.rs.txt),
[Cargo.toml.txt](0501-what-the-host-keeps-beside-its-guests/Cargo.toml.txt) and
[rust-toolchain.toml.txt](0501-what-the-host-keeps-beside-its-guests/rust-toolchain.toml.txt),
a package's `src/main.rs`, `Cargo.toml` and `rust-toolchain.toml` laid beside
`run-passive.sh` in a directory of their own; its `Cargo.lock`, which names no
package but its own, cargo writes at the first build) that adds the file pages'
lists, the slab caches, the page tables, the refaults and the summed resident
memory of every `qemu-system*` and `swtpm` process to hoststand's figures, and
keeps its canaries: a thread pinned to each processor waking every 100 ms (how
late, and how much of it on a run queue), a 64-byte write every 100 ms and a
file created every second on `/srv/work`, and 2 MiB of fresh memory touched
every second.

On atomos-build24, in that directory:

```text
./run-passive.sh 12600
```

The runs:

| Run | Tree | Room | Data waiting | Build |
| --- | --- | --- | --- | --- |
| A (study hoststand, 11:51-12:39 UTC) | develop 0e1ce673f80 | the run slice's bound, 239.0 GiB | the kernel's ratio, 20 % | cold |
| 1 (13:54-14:32 UTC) | develop 3b033c2131a and this block | 203.8 GiB | the kernel's ratio, 20 % (5.0 GiB reckoned) | cold |
| 2 (14:33-15:06 UTC) | the same | 205.0 GiB | `dirty_bytes` 4 GiB, background 1 GiB (4.0 GiB reckoned) | warm |
| 3 (15:08-15:43 UTC) | the same | 203.5 GiB | the kernel's ratio, 20 % (5.0 GiB reckoned) | warm |

Run A is the study's own run on the same host, read from its probe's
records (`probe-b24.log` of the study, 2,439,687 bytes compressed with
zstd, SHA-256
`a65f034ae202d560c5742002a363b229e41c16713fbc0a288eb93f2d88af52b6`, not
in the repository); its probe had no file lists, refaults or machines'
memory. The coordinator set the sysctls between runs 1 and 2 and back
between runs 2 and 3 (`sysctl -w`, read back). Run 3's tree is run 2's
with the independent review's changes to the driver's messages and tests,
the reckoning unchanged, and the setting's row in `ci/tools.tsv` made
`by-hand` for the run alone, so that the preflight did not refuse a host
without the ceiling.

The figures below are each run's tier of atomos-cli's tests, from the
first machine to the last as the probe saw them, in UTC (run 1
14:05:15-14:32:23, run 2 14:41:24-15:06:29, run 3 15:16:13-15:43:45,
atomos-testkit's six with it; run A, whose probe did not count machines,
12:08:00-12:39:00, the tier's start as the study read it and its 1857 s),
computed by `summ.py <probe log> <from> <to>`, beside this record as it
ran ([summ.py](0501-what-the-host-keeps-beside-its-guests/summ.py); with
it the lab's [an.py](0501-what-the-host-keeps-beside-its-guests/an.py)).

### The raw numbers

The runs' logs (`run1-newroom-ratio.log`, `run2-ceiling-warm.log`,
`run3-ratio-warm.log`) are not in the repository (above), nor the probe's
every second (`probe-b24.log`, 2,369,471 bytes compressed with zstd,
SHA-256
`9eca918b1758fd5e6302a03e1b0aceed9cedb313ab9a2d5ec8fadcffb649cab5`); the
gate's evidence of run 1, its plan and its events, lies beside this
record
([gate-evidence/](0501-what-the-host-keeps-beside-its-guests/gate-evidence/)).

## Results

### The tier

| Run | atomos-cli's tier | Tests one after another | The part, whole | Most at once |
| --- | --- | --- | --- | --- |
| A | 1857 s | 16737 s | 2738 s, exit 0 | 21 |
| 1 | 1627 s | 14060 s | 2275 s, exit 0 | 21 |
| 2 | 1507 s | 13364 s | 1948 s, exit 0 | 21 |
| 3 | 1529 s | 13525 s | 2066 s, exit 0 | 21 |

Each run's 82 tests and atomos-testkit's 6 passed. A waited for room
before three of its four slowest tests (104.5, 23.1 and 71.8 s), none of
runs 1 to 3 before any: the waits for room went with the reclaim, not
with the room's size.

### The memory

| Run | Direct-reclaim stalls (seconds with any) | PSI memory full | File refaults | `MemAvailable` least | Free least | Dirty most | Dirty threshold least (seconds under 1 GiB) | Guests most |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | 451,782 (383 s) | 24.4 s | not read | 2.2 GiB | 1.1 GiB | 18.6 GiB | 0.2 GiB (57 s) | anonymous memory 218 GiB |
| 1 | 50,756 (262 s) | 27.1 s | 9.3 GiB | 55.6 GiB | 6.8 GiB | 8.5 GiB | 8.9 GiB (0 s) | 174.9 GiB |
| 2 | 25,871 (190 s) | 11.5 s | 6.8 GiB | 56.4 GiB | 1.6 GiB | 2.3 GiB | 4.0 GiB (0 s) | 175.7 GiB |
| 3 | 38,537 (199 s) | 15.4 s | 9.2 GiB | 49.4 GiB | 1.9 GiB | 9.5 GiB | 7.7 GiB (0 s) | 178.6 GiB |

### The canaries' longest

| Run | A processor's wake (all of it on a run queue) | A 64-byte write | A file created | 2 MiB touched |
| --- | --- | --- | --- | --- |
| A | 314 ms | 48.6 ms | 17.1 ms | 3.0 ms |
| 1 | 88 ms | 6.1 ms | 0.7 ms | 0.8 ms |
| 2 | 71 ms | 37.0 ms | 1.7 ms | 0.2 ms |
| 3 | 115 ms | 11.0 ms | 6.9 ms | 1.0 ms |

No processor woke late without run delay in any run: no standstill.

## What the host keeps, term by term

Read with the room as each run started (the driver's own note) and over
the tier, while the guests held more than 32 GiB:

- **The kernel's share**, `MemTotal` less what is free and what holds
  pages of files and processes, and the 148866 pages its zones keep free:
  22.8, 23.0 and 23.1 GiB as runs 1, 2 and 3 started, after the build;
  over the tier 21.6 to 22.0 GiB at the median and 25.7, 27.0 and 26.2
  GiB at most (runs 1, 2 and 3). Of the start's figure 11.8 GiB were reclaimable slab caches,
  4.1 GiB unreclaimable ones and about 6 GiB what no field of
  `/proc/meminfo` names. The kernel grows by up to 3-4 GiB beyond its
  start under 60 guests: their page tables, and the slab caches of their
  QEMUs.
- **The data waiting:** at most 8.5 and 9.5 GiB under the ratio (runs 1
  and 3), 2.3 GiB under the ceiling (run 2); the ratio reckoned 5.0 GiB of it, the ceiling
  4.0 GiB.
- **The build's working set:** the anonymous memory outside the guests --
  the tests' own programs, the images they build -- 3.4 GiB at the median
  and 13.7 to 14.6 GiB at the 99th percentile (runs 1 to 3); the file pages the kernel
  kept active under the guests' pressure, 1 to 3 GiB once the build's
  pages were gone; the refaults, 6.8 to 9.3 GiB over a whole tier, under
  10 MB a second. Together with the kernel's growth past its start, the
  memory the tier needed beside its guests and the start's kernel was at
  most about 14.6 + 3 + 4 = 21.6 GiB at the 99th percentile; the 20 GiB
  of `atomos_ci::admission::room::WORKING_SET` keep it but at the top percent, where the guests
  themselves left 28 GiB of the room unused.

## Conclusion

1. **The room:** the former room, the run slice's bound (95 % of the
   host, 239.0 GiB), left the kernel, the page cache and the data waiting
   12 GiB between them; the host reclaimed under every allocation and held
   every writer (run A). Reckoned as the host's memory less the ceiling
   for data waiting, the kernel's share as the run starts and a working
   set of 20 GiB, it is 203.4 to 205.0 GiB here, and nothing ran short:
   the reclaim that remains is the page cache taken back in the minute
   that fifty to sixty guests start, PSI memory full 11 to 27 s over a
   tier.
2. **The time:** less room did not make the tier longer: no test waited
   for room, where three of run A's slowest did, and the stalls fell to a
   ninth. Its machine tests took 1627 s against 1857 and the whole part
   2275 s against 2738, cold against cold -- but run A and run 1 are of
   two trees (develop 0e1ce673f80 and 3b033c2131a with this change, the
   same 82 machine tests) and one run each, whose spread is not known, so
   the difference is no measured gain. The parts need no new split by
   memory.
3. **The ceiling:** in bytes it keeps the threshold from falling with the
   free memory by construction, and it cut the most data waiting to a
   quarter and the stalls by a third in the one pair measured; the room alone already
   kept the threshold above 4 GiB. It is set by the host's setup and
   asked for by the stages that run guests; its effect on the tier's time
   is within the unknown spread.
4. **The working set** is a measured figure of this host and this tier,
   64 threads and 21 tests at once; a host with fewer cores runs fewer
   tests at once and needs less, which is not measured: the figure is kept
   whole on every host until it is.
5. **The kernel's share** grows by 3 to 4 GiB past its reading as the run
   starts while sixty guests run; the working set's margin holds it.
