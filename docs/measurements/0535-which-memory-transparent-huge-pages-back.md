# 0535 — Which memory transparent huge pages back, and what they buy

**Date:** 2026-12-29
**Question:** Three runs of the desktop test went red on the person's other
processes (41.0 -- 41.1 in this record's own reading of the run --, 40.4
and 40.3 MiB of a 40 MiB budget), the last on
develop's round 11 of 2026-12-29 with PipeWire 4,096 kB, WirePlumber
2,048 kB, pipewire-pulse 2,048 kB and testd 12,288 kB in transparent huge
pages. Which of the kernel's settings of transparent huge pages should an
atomos image boot with -- `always` (Debian's and the kernel's default),
`madvise`, `always` with khugepaged's `max_ptes_none` 0, `madvise` with
64 KiB folios, or `never` -- for memory that is the same in every run and
no speed lost (decision 0443)?
**Answer:** **`madvise`.** It puts no memory of the idle desktop in huge
pages, in every run (0 KiB, against 20 to 28 MiB of the session's heaps
under `always`, a different set each boot), and nothing measured is slower
for it: pgbench, a k3s member, Speedometer 3, a crate build's wall time, the
apps' starts. The programs that gain ask by themselves: QEMU advises every
guest's memory, which stays in huge pages under `madvise` (1 GiB of 1 GiB),
and a guest without them builds 7 to 10 % slower and serves a median 16 %
fewer pgbench transactions. **The larger figure is not the processes' huge
pages but the zones' watermarks:** with khugepaged running -- under
`always` or `madvise` -- the kernel raises `min_free_kbytes` to 67,584 kB
on the test's 3 GiB machine against 6,824 kB under `never`, and the idle
session holds 587.1 to 594.8 MiB against 409.7 to 415.1.

## Input and hardware

- **The desktop (track 1):** atomos's desktop image of develop f5500f95ea8
  (2026-12-29 12:06) in the QEMU test
  `desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`,
  2 vCPU, 3 GiB, softpipe and llvmpipe, Secure Boot, on the build VMs
  (`VM_HOST=auto`, so on several hosts); kernel `6.12.122+deb13-amd64`
  (`CONFIG_TRANSPARENT_HUGEPAGE_ALWAYS=y`), read back in every run. The
  readings are the test's own, with the session idle and no app, in the
  person's last login (the test logs the person out and in again before it).
- **The reference workloads (track 2):** five Debian 13 guests at once on
  one build VM per run (`debian-13-genericcloud-amd64.qcow2`, kernel
  6.12.122+deb13-cloud-amd64, UEFI, q35, KVM, `-cpu host` on AMD EPYC 9V45,
  6 vCPU and 10 GiB each); QEMU 10.0.13, PostgreSQL 17.12, Chromium
  156.0.8078.159, rustc 1.101.0, Speedometer 3 at a9ba16a2e65, k3s
  v1.37.4+k3s1. The hosts carried other lanes' load (61 to about 700 on 64
  cores): absolute speeds are noisy, variants are compared within one run.

## Method

- **Desktop variants:** A `always`/511 (the images until now); B
  `transparent_hugepage=madvise` on the command line; C `always` with
  `max_ptes_none` 0 written at the session's handing out; D `madvise` with
  the 64 KiB folios `always`, written likewise; E
  `transparent_hugepage=never`. The command-line words were added to the
  image's line by a lab-only build of `atomos-engine`: `deliver`'s `cmdline`
  appended the words of `option_env!("ATOMOS_TRIAL_THP_WORDS")` at build
  time, after every other word. The two settings that have no command-line
  word on 6.12 were written by the test as root at the session's handing
  out, 20 to 60 s after power-on and before the person's later logins the
  readings are taken in: the script of the environment variable
  `ATOMOS_TRIAL_THP_SYSFS` (`echo 0 >
  /sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none`, `echo
  always > /sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled`),
  then a read-back of `uname -r`, `/proc/cmdline`, every file of
  `/sys/kernel/mm/transparent_hugepage` named above, the `thp_` and
  `compact_` counters of `/proc/vmstat` and `/proc/sys/vm/min_free_kbytes`.
  Each run, [as a QEMU test is run](README.md#running-a-records-commands):
  `cargo test --locked -p atomos-cli --features qemu --test qemu -- --exact
  <test> --nocapture`. The five foldtrainx runs of 620c6b7b65e (the red's
  own, `always`) are counted with A.
- **Guest variants,** written to sysfs after boot and read back before each
  workload: V1 `always`/511, V2 `madvise`, V3 `always`/0, V4 `never`, V5
  `madvise` with 64 KiB `always`.
- **Workloads:** k3s single server with its agent, embedded etcd and
  atomos's disables, read 10 minutes after Ready (n=4); pgbench at scale
  100, `shared_buffers` 2 GB, `huge_pages` off, `-c 16 -j 8 -T 60`,
  select-only and tpcb-like (n=6); `cargo build --release --offline
  --locked -p atomos-config`, a clean target (n=3); 4 GiB touched page by
  page beside page cache filled with about 15 GB and 4.5 GB held in small
  pages with every other one freed (n=6); Chromium's idle page and
  Speedometer 3 (n=3).
- **A guest's own huge pages:** two identical Debian guests at once, P
  plain and N with QEMU under `prctl(PR_SET_THP_DISABLE, 1)` (verified: N's
  RAM 0 in `AnonHugePages`, `THP_enabled` 0 in 39 readings of 39), four
  rounds with the start order swapped, a crate build and pgbench in each.
- **The apps' starts:**
  `desktop_session::the_starts_of_the_shell_s_parts_and_three_apps_measured`
  (`--ignored`), 20 starts each, the processor time of the app's unit per
  start; two runs of `always` and two of `madvise` on different hosts, then
  one pair on one host (`always` at boot, `madvise` written at the
  session's handing out, before any measured start).

## Results

### The desktop

| Variant (runs) | Person's other processes, MiB (budget 40) | Held, MiB (budget 770) | Kept free by watermarks and reserves, MiB | `min_free_kbytes` | Processes' memory in 2 MiB pages, MiB | `thp_fault_alloc` / `thp_collapse_alloc` |
|---|---|---|---|---|---|---|
| A `always`/511 (7) | median 39.1; 38.7 to **41.1** | median 608.6; 600.1 to 624.3 | 229.2 to 229.4 | 67,584 | 20 to 28 (testd 12 to 14, the person's service manager, WirePlumber, pipewire-pulse, PipeWire, the shell's parts 2 each) | 112 / 139 (A1) |
| B `madvise` (3) | 38.9, 38.8, 38.5 | 587.6, 594.8, 587.1 | 229.2 to 229.4 | 67,584 | **0** in every run | 0 / 0 |
| C `always`, `max_ptes_none` 0 (2) | 38.8, 39.0 | 602.8, 593.4 | 229.4 | 67,584 | 20, 22 | 113 / 39 (C1) |
| D `madvise` + 64 KiB `always` (2) | 39.8, 35.7 | 621.9, 592.5 | 229.2 to 229.4 | 67,584 | 0 in 2 MiB pages; 63.5 to 63.6 thousand 64 KiB faults | 0 / 0 |
| E `never` (2) | 38.9, 38.7 | **409.7, 415.1** | **42.4, 50.4** | **6,824** | 0 | 0 / 0 |

The compositor's login session (137.1 to 142.4 MiB) and the shell's parts
(65.6 to 68.7 MiB) do not move with the setting -- the compositor because
it kept itself off huge pages by its own `PR_SET_THP_DISABLE` in every run;
that it asks for none under `madvise` without it is read by the desktop
test of decision 0443's block, which holds every process at 0. Power-on to the revealed
session took 10.0 to 20.7 s, ordered by host and load, not by setting.

### The reference workloads

| k3s member at rest | V1 | V2 | V3 | V4 | V5 |
|---|---|---|---|---|---|
| k3s and containerd PSS, MB | 576 (571 to 579) | 561 (555 to 569) | 567 | 558 | 566 |
| of it in 2 MiB pages, MB | 374 | 0 | 329 | 0 | 0 |
| MemTotal less MemAvailable, MB | 855 | 834 | 855 | 667 | 846 |
| Ready after, s | 12 | 11.5 | 10 | 11 | 11.5 |

pgbench: select-only 100.5 to 103.9 thousand transactions a second at the
median, p99 455 to 488 µs; tpcb-like 3.9 to 4.0 thousand, p99 17.1 to
17.9 ms; no variant effect. 1.64 of PostgreSQL's 1.65 GB is shared memory,
which no variant reaches (`AnonHugePages` and `ShmemHugePages` 0).

| Crate build | V1 | V2 | V3 | V4 | V5 |
|---|---|---|---|---|---|
| wall, s | 135.7 | 134.9 | 137.6 | 138.8 | 140.4 |
| user, s | 323.5 | 327.1 | 326.3 | 329.9 | 329.4 |
| sys, s | 14.2 | 23.7 | 14.0 | 23.9 | 14.5 |
| max RSS, MB | 1,504 | 1,411 | 1,506 | 1,411 | 1,431 |
| in 2 MiB pages at peak, MB | 932 | 0 | 1,065 | 0 | 0 |

| Faults beside fragmented memory (medians) | plain area: total, p99 per 2 MiB | advised area: total, p99, max | advised: compaction stalls | advised: PSI memory some |
|---|---|---|---|---|
| V1 | 1,659 ms, 1.9 ms | 1,420 ms, 2.3 ms, 5.5 ms | 1,862 | 0.77 s |
| V2 | 2,291 ms, 2.4 ms | 1,349 ms, 2.3 ms, 5.7 ms | 1,945 | 0.69 s |
| V3 | 1,710 ms, 1.8 ms | 1,251 ms, 2.5 ms, 5.7 ms | 1,745 | 0.78 s |
| V4 | 2,373 ms, 3.1 ms | 2,157 ms, 1.4 ms, 3.5 ms | 0 | about 0 |
| V5 | 1,629 ms, 2.1 ms | 1,389 ms, 4.6 ms, 16.3 ms | 3,757 | 1.04 s |

Chromium's idle page: 412 to 416 MB PSS in V1 to V4, 10 to 14 MB of it in
huge pages under V1 and V3, 0 under V2; V5 421 MB. Speedometer 3 rose with
the host's load in every variant from round to round (V1 11.4, 14.2, 17.1;
V2 12.5, 15.1, 16.8; V4 12.4, 14.8, 16.3): no variant effect. QEMU's guest
memory carries `hg` (`MADV_HUGEPAGE`) in every variant and is
1,048,576 kB of 1,048,576 in huge pages under V1, V2, V3 and V5, 0 under
V4; QEMU's `system/physmem.c` (`ram_block_add`) advises every RAM block.

### A guest's own huge pages (pooled, n=12 each)

| | P (huge pages behind the guest) | N (none) |
|---|---|---|
| crate build wall, s | 107.7 | 118.8 |
| user, s | 251.3 | 267.0 |
| sys, s | 11.1 | 18.7 |
| pgbench select-only, transactions a second | 131,235 | 126,853 |
| pgbench p99, µs | 392 | 447 |

P was faster in all four rounds: the build's wall time 7 to 10 % less, the
transactions 5 to 34 % more (the median of the rounds 16 %), p99 lower in
every round.

### The apps' starts

The two `madvise` runs spent less processor time per start than the two
`always` runs (Calculator 584 to 709 against 1,038 to 1,345 ms), but they
ran on other hosts; the pair on one host turned it round (Calculator
1,279.6 ms under `madvise` against 852.0 under `always`). No effect of the
setting on a start is shown: the spread between hosts is larger than any
setting's.

### The desktop's budget rows read again, the image built with `madvise`

The block hugepageswire built decision 0443 into the image -- the word on
every image's command line, the compositor's own `PR_SET_THP_DISABLE`
gone -- and ran the same test on its tree (`cargo test --locked -p
atomos-cli --features qemu --test qemu -- --exact
desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws
--nocapture`), which now holds every process of the machine at 0 KiB in
huge pages. Five runs of 2026-12-29, on atomos-build15 (1 to 3 and 5) and
atomos-build8 (4), each passed:

| Run | Held, MiB | of it watermarks, MiB | Compositor's login session, MiB | Shell's parts, MiB | Person's other processes, MiB |
|---|---|---|---|---|---|
| 1 | 593.4 | 229.3 | 143.0 | 67.0 | 38.7 |
| 2 | 599.2 | 229.3 | 142.8 | 67.5 | 38.9 |
| 3 | 598.1 | 229.3 | 136.8 | 66.9 | 38.7 |
| 4 | 605.1 | 229.2 | 136.8 | 66.9 | 38.7 |
| 5 | 586.1 | 229.2 | 142.6 | 66.7 | 38.5 |

`min_free_kbytes` read 67,584 in every reading; the kernel bracketed
`madvise` in every one; no process held memory in a huge page, the
compositor included. The apps alone and idle held 116.1 to 137.1 MiB,
each below the figure 0186 had given its row of the budgets; the rows now
rest on these five runs:

| App, MiB | 1 | 2 | 3 | 4 | 5 | Median |
|---|---|---|---|---|---|---|
| Archive Manager | 118.4 | 117.5 | 117.2 | 116.1 | 117.2 | 117.2 |
| Calculator | 137.1 | 133.9 | 135.3 | 133.5 | 134.7 | 134.7 |
| Camera | 127.2 | 125.9 | 126.4 | 127.3 | 125.9 | 126.4 |
| Clocks | 125.3 | 124.3 | 124.4 | 124.2 | 123.4 | 124.3 |
| Console | 125.0 | 123.9 | 123.5 | 123.4 | 123.9 | 123.9 |
| Files | 123.4 | 120.7 | 120.8 | 120.5 | 124.2 | 120.8 |
| Sound Recorder | 121.1 | 119.6 | 120.6 | 120.9 | 119.7 | 120.6 |
| System Monitor | 124.6 | 126.0 | 128.0 | 128.1 | 125.2 | 126.0 |
| System Settings | 123.6 | 122.6 | 124.9 | 125.9 | 125.4 | 124.9 |
| Text Editor | 128.2 | 128.4 | 129.6 | 128.3 | 128.6 | 128.4 |

## Interpretation

- `always` puts small, chance amounts of the session in huge pages: heaps
  that grow into a 2 MiB-aligned range, at fault time as much as by
  khugepaged's collapses. `max_ptes_none` 0 stops most collapses, not the
  fault-time pages. `madvise` makes it zero, because nothing in the session
  asks.
- The raised watermarks are the kernel's own: `set_recommended_min_free_kbytes`
  (`mm/khugepaged.c`) raises `min_free_kbytes` whenever khugepaged may run,
  which it does under `always` and `madvise` alike; only `never` leaves the
  square-root rule's value. That is about 180 MiB of the 3 GiB machine,
  nine times what the processes' huge pages cost, and `never` would take
  the guests' huge pages with it.
- A build's kernel time in faults is about 40 % less with huge pages (or
  64 KiB folios); its wall time does not show it.
- `madvise` alone does not give the person's other processes their room
  back: they hold 38.5 to 38.9 MiB of 40 under it. That row's recorded
  measurement (31.6 MiB) is stale by the programs the session gained since
  -- the search, the session manager, the console host, the clipboard
  history --; huge pages were only the last 2 MiB of the red.

## Limits

- QEMU's timings on shared build VMs are liveness only; a verdict on speed
  belongs to the hardware (the apps' starts and the laptop's watermark
  figure on 32 GB wait for the test laptop).
- The Debian guests are not atomos's kernel line: Debian's cloud kernel,
  without `init_on_free` and `init_on_alloc`; they were set by sysfs after
  boot, every workload starting after it.
- Linux 7.3, the base line's kernel (decision 0300), was read from its
  documentation and `mm/Kconfig`, not booted.
- The study's logs and scripts lie outside the repository, in the
  coordination's offload logs (`hugepages-runs/`, each run's log and
  `extract.py`; `hugepages-lab/`, the guests' runs and `SUMMARY.md`) and
  the lab tree `atomos-hugepages-lab` (the guests' QEMU command lines, the
  fragmentation program and the Speedometer driver); they are described
  above as far as a run is repeated by them.
