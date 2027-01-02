# 0378 -- atomos-config split by job: the release's critical path, the test build and the tests' coverage

**Date:** 2026-12-25
**Question:** What does taking the configuration editor out of
`atomos-config` into a crate of its own, `atomos-yaml-edit` (decision
0101 as amended on 2026-12-25), and cutting `project/mod.rs` into its
three jobs change in the release build of `atomos` and in the test build
of the configuration's crates; do the tests that moved cover what they
covered; and would a crate of the claims (`expectations`) gain anything
(roadmap M3.97)?
**Answer:** **No change of either build's time that these measurements
can tell from the machine's load; the critical paths are the same; the
tests moved whole and cover the same lines.** What is certain is
structural: in the release build `atomos-config` is on the critical path
only up to its metadata -- its front end, 5.1 to 9.4 s; its code
generation runs beside the crates after it -- and the path ends in the
fat-LTO link of `atomos`, 88 to 123 s of a 136 to 193 s build; the
editor, 2.0 to 4.3 s, is built before `atomos-config` starts and is off
the path. In the test build the last unit is `atomos-config`'s own
unit-test binary, which no longer compiles the editor and its 60 tests.
Whether that makes the test build shorter is not shown: a first series,
before and after back to back in two rounds, gave the whole 14 to 15 %
shorter; a second, interleaved in five rounds, gave the median 29.2 s
before and 35.0 s after, the pairs falling both ways. Both ran on build
VMs other lanes' gates shared, at load averages of 16 to 140 on 64 vCPUs,
and the differences are within what the load moves. The coverage of the
moved code is the same line for line: the editor's nine files 4,651
counted lines, 4,634 covered, before and after; the project's module
3,861 and 3,864 counted, 12 uncovered both times.
**Consequence:** the editor stays out (it is the right place whatever the
timing, decision 0101's amendment); the project's module is cut by job
inside the crate; no crate of the claims. A claims crate cannot be cut
without a cycle -- the coherence checks derive the claims
(`expectations::derive` in `coherence/mod.rs` and
`coherence/operator_tests.rs`) and the schema's operator tests read them
(`expectations::reading` in `schema/operator_tests.rs`) -- and if
coherence went with it, it would still sit on the same path:
`atomos-engine`, `atomos-modules` and `atomos-cli` all read the claims,
and only `atomos-modulekit` could start sooner, by part of a front end of
at most 9.4 s in a build whose link alone is 88 s or more. A claim of a
speed gain from a split of this kind needs a measure the machine's load
does not move (the compiler's own instruction count), not wall time on a
shared VM.

## Method

Every build in a target directory of its own, empty at its start, so
that every unit is compiled and timed; Rust 1.101.0 on 64-vCPU build VMs
(AMD EPYC 9V45), each series one run on its build VM, from a checkout of
the block's tree:

- **before:** develop 46b25c9926, taken whole by `git archive`;
- **after:** the same tree with this block's change staged;
- **release:** `cargo build --release --locked --timings -p atomos-cli
  --bin atomos`;
- **test:** `cargo test --no-run --locked --timings -p atomos-config`
  before, `-p atomos-config -p atomos-yaml-edit` after;
- **series 1** (atomos-build13, `atomos-configjobs-run-20261225T092249-1320801`):
  two rounds, each before then after, release then test;
- **series 2** (atomos-build18, `atomos-configjobs-run-20261225T113230-3425074`):
  interleaved, the order turned each round (before, after, after, before,
  ...): three rounds of the release build, then five of the test build;
  the load average read before each build;
- **coverage** (series 2's run, before the timings): `cargo llvm-cov
  --locked --lcov` of `-p atomos-config` before and of `-p atomos-config -p
  atomos-yaml-edit` after, each line of the lcov export counted, and
  covered where its count is above 0.

The critical path is read from each report itself: the chain of units
that each unblocked the next, back from the last to end
(`unblocked_units` and `unblocked_rmeta_units` of cargo's report).

## Results

The release build of `atomos` (s; load is the one-minute average before
the build):

| Series, build | Load | Wall | `atomos-config` front end | The `atomos` link (LTO) |
| --- | --- | --- | --- | --- |
| 1, before, round 1 | 33 | 136.50 | 5.82 | 90.79 |
| 1, after, round 1 | 37 | 192.96 | 7.90 | 123.35 |
| 1, before, round 2 | 119 | 165.41 | 8.09 | 97.68 |
| 1, after, round 2 | 47 | 160.72 | 9.44 | 88.16 |
| 2, before, round 1 | 100 | 160.45 | 8.27 | 92.84 |
| 2, after, round 1 | 38 | 166.60 | 5.88 | 99.67 |
| 2, after, round 2 | 48 | 145.01 | 5.10 | 98.43 |
| 2, before, round 2 | 25 | 158.13 | 5.98 | 109.67 |
| 2, before, round 3 | 47 | 165.81 | 6.14 | 119.33 |
| 2, after, round 3 | 90 | 169.31 | 8.07 | 100.64 |

Series 2's medians: before 160.45 s, after 166.60 s (n = 3 each). The
critical path is the same in every build: `proc-macro2`, `syn`,
`zerocopy`, `netlink-packet-route`, `atomos-netlink`, `atomos-feeds`,
`atomos-config`, `atomos-modulekit` and `atomos-engine`, each to its
metadata, then `atomos-scan` to its metadata and `atomos-cli`'s library
whole -- or `atomos-engine` whole -- and the link. `atomos-config`'s code
generation, `atomos-yaml-edit` (2.0 to 4.3 s, ending before
`atomos-config` starts) and the module split do not lie on it.

The test build (s); in every build its last unit is `atomos-config`'s
unit-test binary:

| Series, build | Load | Wall | `atomos-config`'s unit-test binary |
| --- | --- | --- | --- |
| 1, before, round 1 | 87 | 44.79 | 19.75 |
| 1, after, round 1 | 140 | 38.19 | 13.88 |
| 1, before, round 2 | 24 | 27.17 | 11.73 |
| 1, after, round 2 | 26 | 23.50 | 8.93 |
| 2, before, round 1 | 37 | 24.97 | 9.68 |
| 2, after, round 1 | 27 | 22.87 | 8.74 |
| 2, after, round 2 | 21 | 22.62 | 8.71 |
| 2, before, round 2 | 16 | 27.17 | 11.03 |
| 2, before, round 3 | 21 | 41.23 | 18.41 |
| 2, after, round 3 | 39 | 48.98 | 18.96 |
| 2, after, round 4 | 63 | 37.01 | 12.57 |
| 2, before, round 4 | 58 | 29.23 | 11.17 |
| 2, before, round 5 | 46 | 31.54 | 15.12 |
| 2, after, round 5 | 40 | 35.03 | 15.58 |

Series 2's medians: before 29.23 s, after 35.03 s (n = 5 each); the
editor's two test targets, 0.5 to 2.4 s, are built beside the rest,
early.

**The tests moved unchanged:** `cargo test --lib --tests -- --list` lists
1,681 tests before (`-p atomos-config`) and 1,681 after (`-p
atomos-config -p atomos-yaml-edit`); sorted, with the 60 unit tests'
module path `edit::` left off as their crate now names them, the two
lists are the same (SHA-256
4458e2b5c2651fa33367c73be95652fd612a7ac7306770292b3bb30f6a97f481 both).

**And cover the same lines** (lcov lines counted, covered, uncovered, by
the crates' own tests):

| Code | Before | After |
| --- | --- | --- |
| The editor's nine files (`atomos-config/src/edit/` before, `atomos-yaml-edit/src/` after) | 4,651, 4,634, 17 | 4,651, 4,634, 17 |
| The editor, file by file | `journal.rs` 1,137/4 uncovered, `key.rs` 372/6, `layout.rs` 480/5, `replace.rs` 871/2, the other five whole | the same, `mod.rs` now `lib.rs` |
| `atomos-config/src/project/` | 3,861, 3,849, 12 | 3,864, 3,852, 12 |
| Its old `mod.rs`, by job after | `mod.rs` 1,537, 4 uncovered | `types.rs` 175/0, `check.rs` 546/1, `assemble.rs` 800/3, `mod.rs` 19/0 |
| `atomos-config` without the editor | 44,854, 43,241, 1,613 | 44,857, 43,244, 1,613 |

The three lines the split adds are counted and covered; no line that was
covered is uncovered. The lines this measure leaves uncovered are covered
by other crates' tests in the workspace's own coverage stage, whose list
of gaps holds no row for the editor's files, before or after, and 4 for
the project's old `mod.rs`, after 3 for `assemble.rs` and 1 for
`check.rs`.

`atomos-config`'s `src/` held 95,486 lines before and 87,600 after; the
editor's crate holds 7,967, its crate root's example among them.

The reports, the two test lists, the two lcov exports with their counts,
the runs' logs and the readings of the reports are kept outside the
repository with the block's evidence (`configjobs-m0378`).
