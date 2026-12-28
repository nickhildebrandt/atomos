# 0496 — One test program a crate

**Date:** 2026-12-28
**Question:** Every file of a crate's `tests/` is a program of its own:
1,218 integration-test programs in 239 crates, each linked with its own
copy of everything it depends on. After an edit of a crate many others
depend on, every one of them is linked again -- 2,126 processor-seconds
after an edit of `atomos-error` (the study qualityconcept, strand C §3.2).
Cargo's own developers merged their test programs into one a crate and
measured three times less compile time and five times less disk (matklad,
"Delete Cargo Integration Tests", 2021). What does that do here, on
`atomos-config`'s 49 programs -- to the build after an edit, to the disk,
to the run, and to the edit of a test itself -- so that the step for every
crate (roadmap M0.563) is decided by figures?
**Answer:** **The build after an edit below the tests takes 8.6 times less
processor time after an edit of the crate (102.3 to 11.9 s, the medians of
three) and 4.9 times less after one of `atomos-error` (110.4 to 22.5 s);
the integration-test programs' bytes fall 29.5 times (5.01 GB to 0.17 GB;
with the library's test program, 5.13 to 0.29 GB, 17.7 times), the build
directory 2.8 times (8.24 to 2.99 GB).** The wall clock of those builds
does not change on 48 jobs (8.3 against 6.2 s, 7.1 against 8.5 s): the
chain of crates is the wait, and the programs were built beside it.
`cargo test` runs the crate's tests 2.4 times sooner (111.0 to 45.5 s),
and side by side, 16 programs at once, as soon as before (44.9 and
37.4 s): the slowest program before, `expectations`, was as long as the
one program after. **In a whole stage, among the workspace's 1,552
programs, the one program ran 133.0, 56.7 and 70.7 s in three runs against
`expectations`' 64.3, 48.2 and 48.2 s** (the median of its last five on
each run's machine), its processor time 372, 249 and 281 against the 49
programs' 214, 185 and 185 s: at most 2.1, 1.2 and 1.5 times as long as
the 49 programs took in such a stage, a bound and not the ratio, since the
runner keeps no program's start and the 49's span was not measured; in
runs whose slowest program took 333 to 355 s. **The price is the edit of a test file: 3.4 to 5.7 s
instead of 0.9 to 2.2 s**, the one program compiled and linked again
instead of one small one. The same 2,116 tests ran, by the same names
under their module.

---

## Input

The tree of the block testprogramspilot, develop 0e1ce673f80 (*before*:
the 49 programs, its tree laid out by `git archive HEAD`) and the same
commit with the block's staged change (*after*: `tests/it/main.rs`, each
program a module, `tests/common/` its `common`). Each side built in a
build directory of its own (`CARGO_TARGET_DIR`), warm after a first
build, so that one side's build never touched the other's. Every figure
is of `cargo test -p atomos-config --locked`, which builds the crate's
library tests and its integration tests and every dependency they need.

The edits, each followed by `cargo test -p atomos-config --locked
--no-run`:

- **of the crate:** `touch crates/atomos-config/src/lib.rs`;
- **of a hub:** `touch crates/atomos-error/src/lib.rs` (170 crates depend
  on it);
- **of a test file, touched:** `tests/accounts.rs` (small) and
  `tests/expectations/networks.rs` (large), or their `tests/it/` places;
- **of a test file, changed:** a test appended to the same two files, a
  different one each round, the file restored after the build.

The runs, each after the build:

- **`cargo test -p atomos-config --locked --lib --tests`**, cargo's own
  way: one program after another, each running its tests on every core;
- **side by side:** every program the build made started as the CI's
  runner starts them ([decision 0144](../decisions/0144-test-programs-side-by-side.md)),
  in the crate's directory, a quarter of the cores at once (16), by
  `xargs -P 16`: the runner's own admission and order were not asked for
  this crate alone, so the figure is the runner's bound by its count of
  programs at once, not its schedule.

Each figure was taken three times, *before* and *after* in turn within a
round (paired), and is shown whole below.

## Hardware and software

- **Machines:** atomos-build18 for the builds after an edit, the disk, the
  runs and the touched test files; atomos-build8 for the changed test
  files (the tool chose the machine; each side's pair on one). Both an
  Azure VM of 64 vCPUs of an AMD EPYC 9V45, 251 GiB, Debian 13.8, kernel
  `6.12.122+deb13-cloud-amd64`.
- **Load:** atomos-build18 ran other lanes' work: load averages of 61 to
  157 over one minute (1.0 to 2.5 a processor) beside each figure, named
  in the raw numbers; atomos-build8 29 to 34 beside the rounds, 52 and 40
  beside its cold builds.
- **Build:** Rust 1.101.0 (`rust-toolchain.toml`), the workspace's dev
  profile (`debug = "line-tables-only"`), rust-lld, `CARGO_BUILD_JOBS=48`
  as `vm-run.sh` sizes it, `nice -n 19`.

## Command lines

Through `~/tcc/atomos-coordination/vm-run.sh`, in the block's tree on the
VM (`$TREE`), `OUT=$TREE/target/pilot`, `<side>` `before` or `after` and
`$src` its tree (`$OUT/tree-before`, or `$TREE`), with
`TIMEFORMAT='%R %U %S'` and bash's `time` around each command (wall, user
and system seconds of the command and every child it waited for), and the
load read from `/proc/loadavg` before it:

    git -C "$TREE" archive HEAD | tar -x -C "$OUT/tree-before"
    # a build, cold, after an edit, after a touch
    (cd "$src" && CARGO_TARGET_DIR=$OUT/target-<side> \
      cargo test -p atomos-config --locked --no-run)
    # the edits
    touch "$src/crates/atomos-config/src/lib.rs"
    touch "$src/crates/atomos-error/src/lib.rs"
    touch "$src/crates/atomos-config/tests[/it]/accounts.rs"
    touch "$src/crates/atomos-config/tests[/it]/expectations/networks.rs"
    cp -- "$file" "$OUT/kept.rs"
    printf '\n#[test]\nfn the_pilot_s_edit_%s_%s() {\n    assert_eq!(%s + 1, %s);\n}\n' \
      "$which" "$round" "$round" "$((round + 1))" >>"$file"
    # ... the build, then
    cp -- "$OUT/kept.rs" "$file"
    # the programs and their bytes: each artifact of atomos-config with an
    # executable, from the build's messages
    (cd "$src" && CARGO_TARGET_DIR=$OUT/target-<side> \
      cargo test -p atomos-config --locked --no-run --message-format=json)
    du -sb "$OUT/target-<side>" "$OUT/target-<side>/debug/incremental"
    # the names: each program's, an integration program's prefixed by its
    # name and `::`, sorted, the two sides compared with cmp
    (cd "$src/crates/atomos-config" && "$exe" --list --format terse)
    # cargo's own run
    (cd "$src" && CARGO_TARGET_DIR=$OUT/target-<side> \
      cargo test -p atomos-config --locked --lib --tests)
    # side by side: every executable of the build, 16 at once
    xargs -P $(( $(nproc) / 4 )) -I{} bash -c 'cd "$1/crates/atomos-config" \
      && s=$(date +%s.%N); CARGO_MANIFEST_DIR=$PWD "$2" \
      >"$3/run-$(basename "$2").log" 2>&1; rc=$?; e=$(date +%s.%N); \
      echo "PROG $(basename "$2") rc $rc wall $(awk -v s=$s -v e=$e "BEGIN{print e-s}")"' \
      _ "$src" {} "$OUT/runs-<side>"

## Raw numbers

Processor time is user and system seconds together. Load is the one-minute
average as the command began.

**Programs, bytes and disk** (atomos-build18):

| | Before | After |
| --- | --- | --- |
| test programs | 50 (49 integration, the library's) | 2 (`it`, the library's) |
| integration programs' bytes | 5,006,925,344 (42,414,600 to 117,622,240 each) | 169,534,744 |
| the library's test program | 120,297,136 | 120,297,048 |
| the build directory, whole | 8,239,658,420 | 2,989,952,722 |
| of it, `incremental/` | 2,272,871,091 | 1,861,113,835 |
| tests listed (`--list`) | 2,116 | 2,116, the same names |

**Builds after an edit** (atomos-build18), wall / processor seconds, load:

| Edit | Before | After |
| --- | --- | --- |
| none, cold | 53.4 / 361.5, 129 | 46.4 / 210.3, 157 |
| the crate, round 1 | 11.3 / 102.3, 107 | 6.2 / 11.9, 117 |
| the crate, round 2 | 8.1 / 98.5, 103 | 5.4 / 11.2, 86 |
| the crate, round 3 | 8.3 / 112.0, 83 | 10.1 / 16.7, 95 |
| `atomos-error`, round 1 | 7.1 / 103.8, 129 | 7.1 / 21.0, 111 |
| `atomos-error`, round 2 | 7.0 / 110.4, 96 | 8.5 / 22.5, 82 |
| `atomos-error`, round 3 | 11.7 / 116.3, 80 | 11.2 / 27.7, 99 |

On atomos-build8, the cold builds: 37.4 / 298.5 before, 34.2 / 161.2
after.

**Runs** (atomos-build18), wall / processor seconds, load; no test failed
in any:

| Run | Before | After |
| --- | --- | --- |
| `cargo test`, round 1 | 134.8 / 272.6, 105 | 45.5 / 226.0, 88 |
| `cargo test`, round 2 | 111.0 / 237.3, 64 | 56.0 / 258.8, 74 |
| `cargo test`, round 3 | 85.0 / 192.6, 69 | 45.1 / 240.0, 134 |
| side by side, round 1 | 38.3 / 211.1, 104 | 37.4 / 223.0, 72 |
| side by side, round 2 | 44.9 / 229.1, 66 | 54.7 / 248.4, 67 |
| side by side, round 3 | 73.8 / 282.8, 61 | 33.3 / 229.8, 93 |

**The CI's runner** ([decision 0144](../decisions/0144-test-programs-side-by-side.md)),
from its records in each machine's history
(`$XDG_STATE_HOME/atomos-ci/<machine>/programs.tsv`, each program run
without arguments, the tier the record names): *before*, the last five
passing runs of each of the 49 integration programs on that machine,
other lanes' runs of develop's tests; *after*, three runs of the block's
`affected` stage -- alone (`vm-gate.sh <tree> -- affected`, exit 0 after
2,021 s; 33,194 tests in 1,552 programs, 4,763.6 s together, the slowest
355.3 s), in which the 212 programs of 5 s or more that ran before took
their usual time (this run over the median of their last five: 1.00,
quartiles 0.94 and 1.06); within the block's first stage 2, which was
stopped after it as the tree changed (the load, read 26 minutes after
`it` ended, 173 over one minute and 240 over five; none was read while it
ran); and within the block's stage 2 on its final tree (exit 0; 33,194
tests in 1,552 programs, 4,636.2 s together, the slowest 332.5 s):

| Machine | Before: the 49, medians summed | Before: `expectations` | After: `it` |
| --- | --- | --- | --- |
| atomos-build13 (commit tier, 2026-12-28 05:01-13:32) | 90.7 s, 213.7 processor-seconds | 64.3 s at 2.59 cores | 133.0 s at 2.80 cores, 372.4 processor-seconds |
| atomos-build5 (commit tier, 2026-12-26 04:28 to 12-28 10:51) | 72.8 s, 184.5 processor-seconds | 48.2 s at 2.83 cores | 56.7 s at 4.39 cores, 248.9 processor-seconds |
| atomos-build5, the final tree's stage 2 | the same | the same | 70.7 s at 3.98 cores, 281.4 processor-seconds |

The runner keeps one time a run for every program -- the run's end -- and
no program's start (`atomos_ci::programs`, its history's `when`), so the
49 programs' span in a stage, from the first's start to the last's end,
is not in any record; `expectations`' time is its lower bound (the runner
starts the slowest program first, but only once its cores are free), and
`it`'s time over it the upper bound of the lengthening.

**The affected job**, the whole workspace's here (the block changes files
every crate's tests read): 1,910.8 s alone on atomos-build13 (24,728
processor-seconds) and 1,137.6 s within the final stage 2 on
atomos-build5; the 28 other blocks' stage 2 that ran every crate's tests
(263 to 279 crates) on 2026-12-28 between 13:56 and 16:03, on twelve
machines, took 1,224 to 3,491 s, median 2,123 s, quartiles 1,590 and
2,718 s. The job is held by the workspace's slowest programs and its
build, not by this crate's: no before of the job for `atomos-config`'s
change alone exists, as no such change was gated.

In the feature tier the 49 summed 99.3 s on atomos-build13 and 105.8 s
on atomos-build5, `expectations` 73.3 and 77.0 s.

Side by side, the longest program before was `expectations` each time
(38.2, 44.8 and 73.7 s), then `accounts` (20.3, 17.6 and 38.8 s), `kept`
(8.7, 9.3 and 12.6 s); the programs' walls summed to 109.2, 120.2 and
186.9 s. After, `it` ran 37.2, 54.7 and 33.3 s.

**An edit of a test file** -- touched on atomos-build18 (load 65 to 70),
changed on atomos-build8 (load 29 to 34) -- wall / processor seconds:

| Edit | Before | After |
| --- | --- | --- |
| touched, small, rounds 1-3 | 1.4 / 2.5, 1.6 / 2.3, 1.6 / 3.0 | 4.3 / 5.6, 4.8 / 6.3, 5.7 / 7.1 |
| touched, large, rounds 1-3 | 2.2 / 3.3, 2.1 / 3.3, 1.8 / 3.4 | 4.0 / 5.5, 5.1 / 6.9, 5.6 / 6.7 |
| changed, small, rounds 1-3 | 0.9 / 2.1, 1.4 / 4.5, 1.2 / 4.2 | 4.4 / 7.2, 3.9 / 6.8, 3.4 / 6.2 |
| changed, large, rounds 1-3 | 1.4 / 4.7, 1.3 / 4.4, 1.2 / 4.1 | 3.6 / 6.5, 3.4 / 6.2, 3.5 / 6.3 |

## What it means

- **What an edit below the tests costs is the count of programs built,
  and it is the processor's, not the clock's.** One program a crate cuts
  the processor time of `atomos-config`'s test build after an edit of the
  crate by 90.4 s and after one of `atomos-error` by 87.9 s: 1.8 to 1.9 s
  for each of the 48 programs no longer built -- each compiled again with
  its own copy of `common` and linked, about 100 MB; the two were not
  timed apart. On 48 jobs the wall clock did not move, at 1.0 to 2.5 loads
  a processor: the chain of crates was the wait, and the programs were
  built beside it. On fewer processors their time is a floor of the wait:
  102 processor-seconds are at least 12.8 s on eight.
- **The disk is the programs' copies of their dependencies:** 49 copies of
  `atomos-config` and everything below it in 5.0 GB, one in 0.17 GB.
- **The run: alone, as soon as before; in a whole stage, longer.**
  With 16 programs at once on a machine of other work, the crate's
  slowest program was as long as the one program is. In a whole stage,
  where every program of the workspace shares the machine, the one
  program took 1.2, 1.5 and 2.1 times as long as `expectations` there
  (56.7 and 70.7 against 48.2 s, 133.0 against 64.3 s) and 1.3, 1.5 and
  1.7 times the 49 programs' processor time -- an upper bound of the
  lengthening, since the 49's span in a stage was not measured, and three
  runs, whose causes were not measured apart: libtest starts a program's tests in the order of their names,
  where the runner starts the slowest program first, and 64 threads of
  one process share one address space where 49 processes did not. Not on
  the stage's path here (its slowest program took 355 s); for a crate of
  many slow programs it could be.
  `cargo test`, which runs one program after another, gains 2.4 times, for
  a person who runs it by hand.
- **The edit of a test file costs 2 to 4 s more.** Before, it rebuilt one
  program of the 49; after, the one program, all 2,116 tests compiled
  anew where incremental compilation cannot reuse them and linked. That is
  the trade: the loop of writing a test is slower by seconds, every build
  after an edit beneath the tests cheaper by a program's link each.
- **For the workspace**, read with these figures and not measured: of the
  1,218 integration programs, 1,132 are of the ordinary suite and in no
  list that keeps a program whole (`harness = false`, a feature that gates
  the target, `ci/machine-bound.tsv`'s whole binaries); one program a crate
  makes them 234, and leaves 320 programs where there were 1,218. Each
  program not linked saves its link, which grows with its size (the median
  program is 43 MB, strand C §3.2). The decision and what it touches --
  decision 0144's runner, the lists keyed by a program, the suites, a
  failure that ends a process -- are the coordinator's to weigh (roadmap
  M0.563). The step names each crate's program `integration`, a whole
  word (CONTRIBUTING §5d rule 14), not this pilot's `it`, which stays as
  it is so that these figures stand: the step renames it.
