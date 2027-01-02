# 0527 — One ordinary machine

**Date:** 2026-12-29
**Question:** Can a person with one ordinary computer -- Debian 13, a
processor of 8 logical cores, 16 GiB of memory -- set atomos up, build it
and run stages 1 and 2 on it, and how long does each step of a change's
workflow take there: the setup, a check and a build of everything from
nothing, a crate's own check and tests, the first answer, stage 1 and stage
2? How much memory and disk does each step take? The study
qualityconcept's strand C (§3.7, 2026-12-28) measured a check from nothing
on 8 pinned processors of a build VM and extrapolated the rest; this
measurement runs every step, from a fresh clone, under a memory bound as
well, and is the record [the development machine's
page](../development-machine.md) states its figures from (roadmap M0.629).
**Answer:** Up to the first answer, yes, with more memory than asked. On
8 logical cores the setup took 5 minutes, a check of everything from
nothing 4, every test program built 14, stage 1 a minute, and a crate's
check and tests after an edit seconds; `target/` held 83 GB after the
first answer. The first answer of a change to `atomos-yaml`, which 295
crates depend on, took 97 minutes and held 17.6 GiB: at 16 GiB it was
stopped twice, its processes killed at the bound, so such a change needs
32 GiB, and a change to a crate fewer depend on answers sooner. Stage 2 of that change did not end in 4 hours,
against strand C's 1.5 to 3 extrapolated, and its `target/` grew to
354 GB: one ordinary machine judges a change most crates depend on in
more than half a working day, and its `target/` alone takes more than
354 GB; a stage 2 run to its end was not measured, nor the toolchain's,
the registry's and the tools' disk.

---

## The figures

Each step ran on 8 logical cores -- 4 cores of two threads each -- of a
build VM, under a bound of its memory with no swap: 16 GiB, and 32 GiB for
the first answer and stage 2, after the first answer was stopped twice at
16 GiB, its processes killed at the bound. The VM's other work shared the
8 cores, 7 % to 52 % of their time, the most during the first answer:
each time is as long as a machine of one's own takes, or longer.
In a person's first day's order; a change to `atomos-yaml` from the
crate's check on:

| Step | Command | Wall time | Processor time | Memory held, at most | `target/` after it |
| --- | --- | --- | --- | --- | --- |
| The setup, the sysroot built | `cargo xtask setup` | 5.0 min | 24 min | 3.1 GiB | 6.9 GB |
| A check of everything, from nothing | `cargo check --workspace --all-targets --locked` | 3.8 min | 22 min | 2.4 GiB | 15.0 GB |
| Every test program built, from nothing | `cargo test --workspace --no-run --locked` | 14 min | 99 min | 5.3 GiB | 82.5 GB |
| Stage 1 | `cargo xtask ci` | 1.0 min | 2.6 min | 7.2 GiB | -- |
| A crate's check after an edit | `cargo check -p atomos-yaml --locked` | 1.4 s | 1.4 s | 0.2 GiB | -- |
| A crate's tests after an edit | `cargo test -p atomos-yaml --locked` | 34 s | 2.2 min | 1.0 GiB | -- |
| The first answer | `cargo xtask first-answer` | 97 min | 196 min | 17.6 GiB | 83.7 GB |
| Stage 2 | `cargo xtask ci --tier feature` | over 4 h | over 9 h | 20.9 GiB | 354 GB |

The memory held is the step's anonymous memory at its most, sampled every
2 s -- of a step shorter than that, its largest process's resident size --
never the page cache, which the bound took back as it filled. The
`target/` directory grows from row to row.

A first answer of a change to a crate most of the workspace depends on,
as `atomos-yaml`, needs more than 16 GiB: it held 17.6 GiB, and under a
bound of 16 GiB a process of it was killed and the answer said nothing,
twice. Until roadmap M0.557 sizes the first answer by the memory its
control group leaves, such a change wants a machine of 32 GiB; no
smaller change was measured.

Stage 2's row is a run whose edit, a number, Clippy refused, every other
job of it run on; it was ended at the step's bound of 4 hours, after the
tests of the 295 crates affected had taken 2 h 47 min, with its
coverage started 68 minutes before and one minute of the processor into
it. Its processor time is its jobs' until then, as the driver's own
summary gives it, and its `target/` -- the test programs' 152 GB, the
build's 109 GB, the coverage's 87 GB -- is as large as it was then. A
second such run agreed with it.

## The machine and the method

- **The machine:** a build VM, an Azure Standard_D64ads_v7 (AMD EPYC 9V45,
  Zen 5, 64 logical processors, 251 GiB, no swap; `/srv/work` an xfs file
  system on NVMe RAID 0; kernel 6.12.122+deb13-cloud-amd64; Debian 13),
  shared with other lanes' work as every build VM is. Each step ran on its
  logical processors 0 to 7 alone (`taskset -c 0-7`), which are four cores
  of two threads each (`thread_siblings_list` 0-1, 2-3, 4-5, 6-7): a
  processor of 4 cores and 8 threads, as an ordinary laptop's, and as
  strand C's 8 pinned processors were. Cargo was told 8 jobs
  (`CARGO_BUILD_JOBS=8`); the CI's driver counts the processors it may run
  on, and so planned for 8 cores.
- **The memory bound:** each step ran in a transient scope of the slot
  user's service manager bound to 16 GiB with no swap (`systemd-run --user
  --scope --slice=measure0527.slice -p MemoryMax=16G -p
  MemorySwapMax=0`), whose bound the driver reads as the machine's memory.
  The scope is in a slice of its own: in `app.slice` the driver starts
  itself in a scope of `atomos-ci.slice` (`atomos_ci::reaper::APART`), out
  of the bound -- which a first run met, and whose stage-1 figures are left
  out for it. A process the kernel kills at the bound makes systemd stop
  the whole scope (`OOMPolicy=stop`), so the scope's `oom_kill` count was
  sampled every 2 s.
- **The tree:** develop c3d60077aed, cloned fresh (`git clone
  --no-checkout`, its own `develop` checked out, as a person's first day
  has it), Rust 1.101.0 as `rust-toolchain.toml` pins it, an empty
  `target/`, an empty cache of its own (`XDG_CACHE_HOME`), so that the
  setup builds the sysroot as on a new machine, and an empty history of
  the CI's times (`ATOMOS_CI_HISTORY`), as a new machine has none. The
  cargo registry, the toolchain, the checks' cargo tools and the advisory
  snapshot were the slot's, set up before, as `cargo xtask setup` and the
  scheduled jobs leave them.
- **The steps,** in the order a person's first day takes them: `cargo
  xtask setup`; `cargo check --workspace --all-targets --locked`; `cargo
  test --workspace --no-run --locked`; `cargo xtask ci` (stage 1); an edit
  of `atomos-yaml` -- a line `const _CONTRIBUTORPAGE_EDIT: &str = "<the
  time>";` appended to `crates/atomos-yaml/src/lib.rs`, the crate most of
  the workspace depends on (the first answer names 295 crates affected),
  in the first four runs a number, `u64`, which stage 2's Clippy refuses
  unseparated (`clippy::unreadable_literal`) --
  then `cargo check -p atomos-yaml --locked`, `cargo test -p atomos-yaml
  --locked`, `cargo xtask first-answer` and `cargo xtask ci --tier
  feature` (stage 2).
- **What was recorded,** for each step: its wall time; the processor time
  of every process it waited for and the largest one's resident size
  (`/usr/bin/time -f '%e %U %S %M'`); the scope's anonymous memory
  (`memory.stat`'s `anon`, sampled every 2 s: what the step itself held,
  never the page cache, which the bound reclaims) and its `memory.peak`,
  page cache included; the `target/` directory's bytes and files after it
  (`du -sb`, `find -type f`); and the busy and stolen time of processors 0
  to 7 from `/proc/stat` around it, from which the time other work took of
  them is the busy time less the step's own.
- **Five runs,** each on a build VM of its own, the VMs alike:
  - the first (11:36 to 12:00) took the steps through the crate's tests
    and a first answer, its stage-1 runs out of the bound (above), its
    first answer stopped at the bound;
  - the second (12:16 to 17:48) every step but the check, its first
    answer stopped at 16 GiB as the first run's, then at 32 GiB stopped by
    the step's hour with 818 of its 1675 test programs run, then stage 2
    on the number's edit, red at Clippy;
  - the third (13:42 to 18:11) the setup, every test program built and
    stage 2, on the number's edit, red at Clippy, ended at its step's
    bound of 4 hours as the second's, its processor time not recorded
    (the bound ended the timer before it wrote, and its log went with its
    VM);
  - the fourth (14:25 to 16:22) the setup, every test program built, the
    edit and the first answer at 32 GiB, given three hours;
  - the fifth (15:13 to 18:40) the setup, every test program built, the
    edit as a string and stage 2 at 32 GiB -- stopped unfinished at the
    block's hand-over, about 3 hours into its stage 2, which has no row
    for it.

  The figures give the first run's rows up to every test program built,
  which it took in the first day's order, the check among them; the
  second's stage 1 and the crate's check and tests; the fourth's first
  answer; and the second's stage 2, red at Clippy on the number's edit,
  the third's agreeing with it. A stage 2 that met a red ran its other
  jobs on, as the second and third did; no stage 2 on the string's edit
  ended inside a bound.

The script is `measure.sh` of the block contributorpage, in the record's
lab as it ran ([measure.sh](0527-one-ordinary-machine/measure.sh), the
coordination's tool's name taken out of its comment); every command above
is verbatim, and every step's line below is its record.

## The raw numbers

| Run | Step | Exit | Wall, s | Processor, s | Largest process, GiB | Memory held, GiB | Peak with the page cache, GiB | Bound | Other work on its cores | Load of the VM, 1 min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `setup` | 0 | 298.5 | 1,453.8 | 2.15 | 3.12 | 4.73 | 16 GiB | 28 % | 65.72 to 91.19 |
| 1 | `setup-again` | 0 | 2.5 | 1.6 | 0.09 | 0.08 | 0.26 | 16 GiB | 82 % | 91.19 to 88.77 |
| 1 | `check-cold` | 0 | 229.8 | 1,290.9 | 1.41 | 2.38 | 7.77 | 16 GiB | 27 % | 88.77 to 117.12 |
| 1 | `tests-cold` | 0 | 836.6 | 5,947.2 | 3.10 | 5.25 | 16.00 | 16 GiB | 7 % | 117.12 to 55.97 |
| 1 | `stage1-a` | 0 | 75.2 | 182.8 | 7.20 | 0.00 | 0.09 | 16 GiB | 42 % | 54.06 to 50.81 |
| 1 | `stage1-b` | 0 | 72.7 | 176.6 | 7.21 | 0.00 | 0.09 | 16 GiB | 42 % | 50.81 to 51.48 |
| 1 | `loop-check` | 0 | 1.5 | 1.5 | 0.25 | -- | 0.25 | 16 GiB | 21 % | 51.48 to 49.36 |
| 1 | `loop-tests` | 0 | 32.3 | 134.6 | 0.65 | 1.41 | 1.90 | 16 GiB | 24 % | 49.36 to 50.63 |
| 1 | `first-answer` | 143 | 485.5 | -- | -- | 13.39 | -- | 16 GiB | -- | 50.63 to 100.54 |
| 1 | `first-answer-again` | 1 | 20.2 | 27.2 | 0.19 | 0.20 | 0.95 | 16 GiB | 63 % | 100.54 to 88.94 |
| 2 | `setup` | 0 | 285.0 | 1,422.5 | 2.14 | 3.12 | 5.60 | 16 GiB | 24 % | 69.68 to 94.85 |
| 2 | `tests-cold` | 0 | 844.7 | 5,883.1 | 3.10 | 5.36 | 16.00 | 16 GiB | 7 % | 94.85 to 21.27 |
| 2 | `stage1` | 0 | 59.8 | 153.3 | 7.21 | 7.19 | 8.71 | 16 GiB | 22 % | 21.27 to 26.88 |
| 2 | `loop-check` | 0 | 1.4 | 1.4 | 0.24 | -- | 0.23 | 16 GiB | 14 % | 26.88 to 26.88 |
| 2 | `loop-tests` | 0 | 33.9 | 131.2 | 0.70 | 1.04 | 1.77 | 16 GiB | 38 % | 26.88 to 40.53 |
| 2 | `first-answer` | 143 | 568.9 | -- | -- | 13.54 | -- | 16 GiB | -- | 40.53 to 79.24 |
| 2 | `first-answer-32g` | 124 | 3,600.1 | -- | -- | 18.11 | 18.88 | 32 GiB | -- | 79.24 to 35.31 |
| 2 | `stage2` | 124 | 14,400.1 | 33,819.9, its jobs' by the driver's summary | -- | 20.87 | 32.00 | 32 GiB | -- | 34.57 to 157.49 |
| 3 | `setup` | 0 | 335.2 | 1,674.7 | 2.12 | 3.11 | 5.32 | 16 GiB | 32 % | 85.24 to 137.73 |
| 3 | `tests-cold` | 0 | 897.5 | 6,551.5 | 3.09 | 5.27 | 16.00 | 16 GiB | 4 % | 137.73 to 83.83 |
| 3 | `stage2` | 124 | 14,400.1 | -- | -- | 21.70 | 32.00 | 32 GiB | -- | 78.32 to 137.68 |
| 4 | `setup` | 0 | 286.3 | 1,509.2 | 2.16 | 3.11 | 7.23 | 16 GiB | 19 % | 122.58 to 54.24 |
| 4 | `tests-cold` | 0 | 878.3 | 6,266.7 | 3.13 | 5.34 | 16.00 | 16 GiB | 6 % | 54.24 to 70.49 |
| 4 | `first-answer-32g` | 0 | 5,840.0 | 11,738.2 | 18.74 | 17.64 | 32.00 | 32 GiB | 52 % | 70.49 to 125.77 |
| 5 | `setup` | 0 | 264.6 | 1,386.1 | 2.11 | 3.06 | 6.60 | 16 GiB | 18 % | 121.39 to 95.53 |
| 5 | `tests-cold` | 0 | 805.3 | 5,831.0 | 3.09 | 5.11 | 16.00 | 16 GiB | 4 % | 95.53 to 83.33 |

| Run | `target/` | Size |
| --- | --- | --- |
| 1 | after-setup | 6.9 GB, 29,149 files |
| 1 | after-check | 15.0 GB, 57,306 files |
| 1 | after-tests | 82.5 GB, 292,031 files |
| 1 | after-loop | 82.7 GB, 298,476 files |
| 2 | after-setup | 6.9 GB, 29,149 files |
| 2 | after-tests | 74.3 GB, 264,209 files |
| 2 | after-first-answer | 84.8 GB, 303,892 files |
| 2 | after-stage2 | 354.5 GB, 1,339,156 files |
| 3 | after-tests | 74.3 GB, 264,209 files |
| 3 | after-stage2 | 345.2 GB, 1,266,326 files |
| 4 | after-tests | 74.3 GB, 264,209 files |
| 4 | after-first-answer | 83.7 GB, 297,941 files |
| 5 | after-tests | 74.3 GB, 264,209 files |

## What follows

- **One process holds most of it.** In the second run at 16 GiB the
  step's memory rose from 4.8 to 14.5 GiB in 8 seconds before the kernel
  killed a process at the bound, and the whole step was stopped (systemd's
  `OOMPolicy=stop`) with no answer said; the fourth run's largest process
  reached a resident size of 18.7 GiB. Which program it is was not found
  here. The first answer runs a quarter of the cores' count of programs at
  once (`atomos_ci::first_answer::jobs`) and asks nothing of the memory its
  control group allows, where the stages size their jobs by both; naming
  the process a bound killed, and sizing by the memory, belong to roadmap
  M0.557.
- **Stage 2 is the long step.** Of its 4 hours, the tests of the 295
  crates affected took 2 h 47 min (442 min of the processor), two
  programs at a time as the stage sizes them for 8 cores, and its coverage
  had run 68 minutes when the bound ended it; none of its other jobs took
  longer than 26 minutes. Its one red besides
  Clippy's was the base's own -- `atomos-exchange-rates`'
  `systemd_s_varlinkctl_speaks_with_the_answerer`, red 5 of 5 on the base
  too, on that VM.
- **Other work shared the cores.** The build VMs are shared: other lanes'
  work took 7 % to 52 % of CPUs 0 to 7 while a step of the figures ran
  (the raw numbers' column), the most during the first answer; steal was
  0. Every time above is an upper bound of what a machine of one's own
  takes.
- **The disk.** `target/` reached 83 GB after the first answer, 74 GB
  without the check's part, and 354 GB after 4 hours of stage 2, its test
  programs, build and coverage each a target of their own; the
  sysroot's store in the person's cache took 0.76 GB; the
  toolchain, cargo's registry and the checks' tools besides were measured
  neither here nor in strand C.
- **The setup's own parts** -- the host's packages, the merge drivers, the
  sysroot -- were not timed apart: every package was there already, as on
  a machine set up before, so the first row is the driver's build and the
  sysroot's.
- **A fresh clone has no base.** Until `develop` is a local branch, a run
  of the stages compares with nothing; the page's first day switches to
  it first.

## Prior: strand C

Strand C measured on the same kind of VM, with the same 8 pinned
processors: a check of everything from nothing in 127 s (930 s of the
processor), and extrapolated a build of everything with every test program
to 12-15 minutes, stage 1 to about a minute, and a whole stage 2 to 1.5 to
3 hours from the processor time of the stage-2 runs kept (about six
processor-hours a run). Its target directory then took 121 GB; measurement
0495 halved the test programs' part since, with the linker's compression
of their debug information.
