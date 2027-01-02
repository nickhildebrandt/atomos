# 0597 -- The mutants of five landings' changed core lines, and one run of them

**Date:** 2027-01-01
**Question:** Until 1.0 the tier after landing mutates each landing's
changed core lines (the owner's D-20261223-0803 and "adopt first, prove
after"; the coordinator's ruling mut-3 (a)). Do the mutants of a landing
fit the judging run's 90-minute wall beside the tier's other stages, or do
they run as a job of their own below it? What does one landing cost in
processor hours, held to the coordinator's rule of 2027-01-01 (one machine,
idle priority, the copies' processors together at most half its cores)?
**Answer:** **They do not fit: they run apart**, as the job
`after-landing-mutation` (REQ-CI-6269). The last five landings changed core
lines holding **67, 190, 290, 778 and 550 mutants** (1,875 together). The
smallest, run whole in four copies of three cores each on atomos-build11,
took **73 minutes of the clock and 10.4 processor-hours**. Each copy's
baseline, the build and the tests of the core's crates unmutated, took about
855 s, and a mutant took 193 s of a copy's clock in the mean. The plan
grants the job half a machine's cores and half its memory, 8 GiB a copy:
eight copies on a 64-core machine of 128 GiB or more -- the build VMs'
251 GiB, the landing pool's golden machine's 128 -- four on one of 64 GiB.
At eight copies that is 43 minutes for the smallest landing, but 1.5 to 5.5
hours for each of the other four; at four, 69 minutes and 2.8 to 10.7
hours: before the tier's other stages, whose coverage alone took about 50
minutes (M0.602).
- **Processor time.** A landing's mutants cost about **6.7
  processor-minutes each, plus at most 0.7 processor-hours for each copy's
  baseline**. At eight copies that is about 13 processor-hours for the
  smallest landing and 93 for the largest; at four, 2.8 fewer.
- **Memory.** The first run was stopped: it spent **44.9 processor-hours in
  75 minutes, 97 % of it the kernel's**, and user time stood still.
  - Cause: the stage's copies were held back at 4 GiB (`MemoryHigh=`), with
    no swap (`MemorySwapMax=0`). Each copy's compilers held 4.3 GB (4.0 GiB)
    of anonymous memory, which no reclaim can free, so the kernel scanned
    about 20 billion pages a copy and freed nothing.
  - The peak: one copy unbounded, sampled each second over its baseline and
    a mutant, held 2.4 GiB of anonymous memory at the most and 8.2 GiB with
    its page cache; four copies' mutants held 2.7 GiB.
  - Remedy, for the stage in every tier: a copy is held back at 6 GiB
    (`MEMORY_HIGH_PER_COPY`), half again above the most measured, and
    bounded at 8 (`MEMORY_PER_COPY`), where it was 4 and 6.
- **The processor bound.** `CARGO_BUILD_JOBS=3` does not hold a copy to
  three cores: cargo-mutants' jobserver and every test program take as many
  as the machine has. The first run's eight copies kept 28 to 38 cores busy.
  A landed range's copy is therefore held to three cores by its scope
  (`CPUQuota=300%`).
- **The survivors.** Two mutants of the smallest landing survived:
  `replace || with &&` in `once` in
  `crates/atomos-config/src/expectations/hardening/mod.rs`, at lines 1702
  and 1703. Git's blame over the range names the same commit for both,
  6e6968e05e6 ("fix(keyring)!: never make a missing device vault again"),
  one of the range's 11 commits and not its tip: the culprit the job names.
- **Neither is one.** The second pass the stage now runs (the
  coordinator's note of 2027-01-01 on archreview-r182 R182-5) caught
  both by atomos-cli's tests, which cargo-mutants' first pass never ran:
  atomos-config's tests alone do not tell them. The pass cost this
  landing 67 minutes of one copy's clock and 2.5 processor-hours, a
  quarter of the first pass's 10.4. One dependent's tests,
  atomos-manual-build's, fail unmutated in any copy, where no sysroot is
  laid, so the stage leaves such a dependent out by name.

---

## Input

- The last five moves of `develop` before this block's base, as `develop`'s
  reflog records them. Each is a fast-forward, the range's base being the
  develop before the move:

  | Range | Commits | Lines of the core's diff |
  | --- | ---: | ---: |
  | `188f5c33ac9..784b39f70f5` | 11 | 740 |
  | `784b39f70f5..64adf22ddc5` | 58 | 2,635 |
  | `64adf22ddc5..d2e9486d5de` | 88 | 4,492 |
  | `d2e9486d5de..3bf724a9e80` | 166 | 9,521 |
  | `3bf724a9e80..2e09ef8e6bc` | 134 | 8,861 |

- The core's paths: each landing's top's own `ci/core-paths.tsv`. The
  change: `git diff` from the range's base to its top over those paths, as
  the stage hands it to cargo-mutants (`Cut::Range`, one change at the top's
  tree).
- cargo-mutants 27.1.0, Rust 1.101.0, each landing's `Cargo.lock` fetched
  into a cargo home of the run's own.

## Hardware

- `atomos-build11` (both runs) and `atomos-build8` (the count): 64 vCPUs,
  AMD EPYC 9V45, 251 GiB memory, `/var/tmp` on a 3.5 TB NVMe array, Linux
  6.12.123+deb13-amd64.
- Shared with other lanes' gates. build11 was at load 540 to 735 during the
  first run, and at 58 to 130 during the second.

## Command lines

Every run went through `vm-run.sh` in this block's tree, under
`nice -n 19`. The count, for each range of the table, `base..top`, in a
fresh clone of the repository (`common`, its Git directory) at the top:

```sh
git clone --quiet --shared --no-checkout "$common" "$tree"
git -C "$tree" checkout --quiet --force --detach "$top"
paths=$(grep -v '^#' "$tree/ci/core-paths.tsv" | awk -F'\t' 'NF>=2 {print $1}')
git -C "$tree" diff --no-ext-diff --no-color --no-renames --src-prefix=a/ \
    --dst-prefix=b/ "$base" "$top" -- $paths > "$tree.diff"
(cd "$tree" && CARGO_TARGET_DIR=$tree/target \
    cargo mutants --list --workspace --in-diff "$tree.diff") | grep -c .
```

The second, whole run of `188f5c33ac9..784b39f70f5`, in four clones of the
repository at the top, each a shard:

```sh
CARGO_BUILD_JOBS=3 systemd-run --user --scope --quiet --collect --slice-inherit \
    --property MemoryMax=16G --property MemorySwapMax=0 \
    --property OOMPolicy=continue --property CPUWeight=idle --property CPUQuota=300% -- \
    cargo mutants --in-place --workspace --in-diff change.diff \
        --shard "$copy/4" --sharding round-robin --no-shuffle \
        --timeout-multiplier 5 --output "out/$copy"
```

Each scope's processor time is its `cpu.stat` and its memory its
`memory.peak`, read as it ended. Its anonymous memory is `memory.stat`'s
`anon`, sampled every 20 s (161 samples) from 20 minutes after the copies
started, once their baselines were built. The first run was the same with
eight copies, `MemoryHigh=4G`, `MemoryMax=6G` and `CPUWeight=100`, the
stage's settings for a gate then. The peak run (atomos-build3) was one such
copy with `--shard 0/67`, its scope's `anon` read each second (400 samples)
from its start to its end.

The second pass over the smallest landing's two survivors, in a fresh
clone at its top with a cargo home of its own, each step in a scope as
above (three cores, `MemoryHigh=6G`, `MemoryMax=8G`, idle weight).
`packages` is atomos-config and the 14 workspace members that depend on
it directly (`cargo metadata --no-deps`); `kept` is the same without
atomos-manual-build, in the second run. Its cargo-mutants timeout is the
stage's rule: the build's 783 s and five times the unmutated tests'
1,960 s of the first run.

```sh
# $packages: -p each; $kept: --test-package each
cargo test --locked --no-fail-fast $packages --no-run
cargo test --locked --no-fail-fast $packages    # the first run alone
cargo mutants --in-place --workspace --in-diff change.diff \
    --re 'hardening/mod.rs:170[23]:[0-9]+: replace \|\| with &&' \
    $kept --baseline skip --timeout 10583 --no-shuffle --output out
```

## Results

The count (atomos-build8, 2027-01-01 01:23 UTC), each list taking 37 to
58 s:

| Range | Mutants | Crates with the most |
| --- | ---: | --- |
| `188f5c33ac9..784b39f70f5` | 67 | atomos-modules 36, atomos-config 23, atomos-program-manifest 8 |
| `784b39f70f5..64adf22ddc5` | 190 | atomos-engine 63, atomos-config 54, atomos-init 17 |
| `64adf22ddc5..d2e9486d5de` | 290 | atomos-config 171, atomos-modules 87, atomos-protobuf 16 |
| `d2e9486d5de..3bf724a9e80` | 778 | atomos-ecosystem 230, atomos-engine 148, atomos-migrate 98 |
| `3bf724a9e80..2e09ef8e6bc` | 550 | atomos-config 197, atomos-engine 122, atomos-modules 54 |

**The first run of `188f5c33ac9..784b39f70f5`** (eight copies, 01:44 to
02:59 UTC) was stopped:
- it had tested no mutant;
- its cgroup had used 161,670 s of processor time, 157,648 s of it the
  kernel's, and its user time did not move between two readings a minute
  apart;
- each copy stood at its `MemoryHigh` with 4.3 GB anonymous and 26 to 72 MB
  of file memory, about 5 million `high` events and 20 billion pages
  scanned;
- five of its eight copies wrote nothing to their build's log for 70
  minutes.

**The second run** (four copies, 03:01 to 04:15 UTC):

| Copy | Mutants | Outcome | Baseline | Processor s (user + system) | Memory peak |
| --- | ---: | --- | --- | ---: | ---: |
| 0 | 17 | 15 caught, 2 unviable | 466 s build + 385 s test | 9,545 (5,628 + 3,918) | 16 GiB |
| 1 | 17 | 17 caught | 464 s + 389 s | 9,564 (5,443 + 4,121) | 16 GiB |
| 2 | 17 | 14 caught, 2 unviable, 1 missed | 851.7 s | 9,073 (5,380 + 3,693) | 16 GiB |
| 3 | 16 | 13 caught, 2 unviable, 1 missed | 859.9 s | 9,135 (5,262 + 3,873) | 16 GiB |

- In all: 59 caught, 2 missed, 6 unviable and 0 timed out, in 4,325 s of the
  clock from the copies' start and 4,405 s from the fetch.
- Each mutant's build and tests took, of a copy's clock: mean 192.9 s,
  median 210.0 s, 90th percentile 406.4 s, at most 464.5 s, 12,924 s in sum.
- Anonymous memory after the baselines: at most 2,694 MiB in one copy. No
  copy's process was ended for its memory (`oom_kill` 0); each copy reached
  its bound by the page cache, which the kernel took back (1,337 to 3,652
  `max` events).

**The peak run** (one copy, 05:14 to 05:21 UTC): its baseline 134 s of
build and 93 s of tests, its one mutant caught, 404 s in all; 848 s of
processor time (565 user, 283 system); at most 2,405 MiB anonymous, 157 s
after it started, and 8,846,143,488 bytes with the page cache
(`memory.peak`).

**The second pass** (atomos-build11):
- The first run (09:33 to 10:22 UTC) built the 15 packages' tests in 783
  s of the clock and 2,132 processor-seconds (1,760 user, 371 system),
  6,448,087,040 bytes at the most; then ran them unmutated in 1,960 s
  and 3,512 processor-seconds (3,010 and 502), 4,159,258,624 bytes.
  9,277 passed and 1 failed: atomos-manual-build's
  `a_laid_sysroot_is_left_as_it_is_and_a_stale_one_needs_a_store_to_be_laid`,
  which needs the sysroot `cargo xtask setup` lays. It was stopped
  before its mutants: its timeout, 1,800 s, was below the tests' own
  time.
- The second run (10:24 to 10:59 UTC), atomos-manual-build left out,
  built the 14 packages' tests in 765 s and 2,078 processor-seconds
  (1,726 and 353). cargo-mutants then took 1,286 s and 3,447
  processor-seconds (2,926 and 522), 6,453,043,200 bytes at the most:
  **2 caught**, none missed. Each mutant's build took 313 and 309 s, its
  tests 318 and 284 s, ended by atomos-cli's test target `doc` failing:
  `the_model_of_each_example_project_is_its_golden_and_an_instance_of_its_schema`.

**Reproduced:** the stated count over `188f5c33ac9..784b39f70f5` gave 67
three times -- the count on atomos-build8 and each run's own list on
atomos-build11 (43 s and 56 s).

## Reading

- **Processor hours.** The second run's 37,317 processor-seconds hold four
  baselines of at most three cores for about 855 s each, at most 10,260 s
  together, so the mutants took at least 27,057 s: 404 s, **6.7
  processor-minutes, a mutant**.
  - A landing of `n` mutants at eight copies costs about 5.7 + 0.112 n
    processor-hours: 13 for the smallest of the five, 27, 38, 93 and 67 for
    the others.
  - The largest, 93 processor-hours, is about four hours of the 24 cores
    eight copies are held to -- within the rule's half of a 64-core
    machine -- where no gate freezes them.
- **The clock.** At eight copies, a baseline of 855 s and 193 s a mutant
  take 43 minutes for 67 mutants, 91 for 190, 2.2 hours for 290, 3.9 for
  550 and 5.5 for 778.
  - Only the smallest fits the judging run's 90 minutes, and none fits it
    beside the coverage run's 50.
  - So the judging run leaves the stage to a run of its own, one range at a
    time, a waiting move judged first, below every gate: frozen while one
    holds the machine, and bounded at 44 hours (`LANDED_WITHIN`) within a
    wall of two days.
- **The measured times are of a loaded machine**, a copy at idle weight
  beside other lanes' gates: an upper figure for the clock, not for the
  processor.
- **The stage's memory settings** -- 4 GiB held back and 6 GiB at most,
  with no swap -- stalled a copy of today's core's crates: 4.0 GiB of
  anonymous memory at the throttle, the copy's need above it. They are now
  6 and 8, in every tier, the coordinator's word (2027-01-01 04:2x): the
  stall is the stage's fault, mended with the measured peak.
- **The second pass's cost.** For this landing: the build, 765 s and
  2,078 processor-seconds; the unmutated tests, 1,960 s and 3,512; each
  mutant about 600 s of the clock where it is caught, the build again
  and the tests up to the first that fails. Together 4,011 s -- 67
  minutes -- of one copy's clock and 9,037 processor-seconds, 2.5
  processor-hours, 24 % of the first pass's 37,317.
  - A survivor that survives the pass too costs its build and all the
    tests, about 2,270 s here; the pass's timeout, about 10,600 s,
    bounds a hung one.
  - The fixed part, the build and the unmutated run, grows with the
    package's direct dependents: 14 for atomos-config, about 112 for
    atomos-cryptography (measured at 784b39f70f5), whose pass builds and
    tests most of the workspace.
  - It is paid once per package that has survivors, within the job's 44
    hours, and it turned both of this landing's reds false.
