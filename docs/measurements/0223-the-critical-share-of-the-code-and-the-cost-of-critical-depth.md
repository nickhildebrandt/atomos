# 0223 -- The critical share of the code by the specification's levels, and the cost of critical depth

**Date:** 2026-12-23
**Question:** Decision 0259 section 6 and CONTRIBUTING §7a rule 11 test
critical code deeper than the rest -- every region, decision tables with
an MC/DC set, no surviving mutant. Roadmap M0.129 asks that, before the
specification's rows are written, the share of the code at critical be
measured and the cost of that depth estimated. With every module levelled
by path (`docs/specification/README.md`), how much of the code is
critical, and what would its depth cost?
**Answer:** **37.1 % of the measured lines of code
outside the tests (198,687 of 535,190) and
37.8 % of its regions (232,441 of
614,315) are critical, in 602 of 2,225 files.** In
critical code, 10,997 regions are not run by the fixed tests;
4,142 of them lie on lines that are run -- line coverage cannot see
them, and they are what every region costs beyond every line -- and the rest
on the 6,201 critical lines not run at all, which §7's line
coverage already owes (the coverage gaps' list). Critical code holds
2,675 lines that decide on two conditions or more (5,674 conditions
in all), and 473 of the mutants that survived the
router's complete pass. At the rates assumed below, the critical depth
costs about **190 work-days**: 86 for the
regions, 84 for the decision tables, 20
for the survivors -- an estimate from rates this measurement assumes
(section 2), to be made again from the first measured throughput of M0.132
and M0.133.

---

## Input and hardware

- The tree: `develop` at `0442d3ba5` (2026-12-23), in the worktree
  `atomos-specification1`.
- The coverage: the `coverage` stage (`ci/run-all.sh coverage`, exit 0,
  875 s) on the build VM `atomos-build12` (64 vCPU, AMD EPYC 9V45, Debian
  13), Rust 1.100.1, cargo-llvm-cov 0.9.1; the fixed tests, without the
  property tests (as the stage measures), continuous counters (decision
  0139). The export: `cargo llvm-cov report --json --summary-only` of the
  stage's own run directory, the build directory's generated sources left
  out, as the stage leaves them out -- 2,225 files of `crates/*/src/`
  measured; and `cargo llvm-cov report --json`, whose segments give, per
  file, the regions whose count is nought on a line whose count is not
  (llvm-cov's line rule: a line is run where a region that begins on it, or
  the one that wraps into it, ran).
- The levels: `docs/specification/README.md`'s table of levels, each file
  at the level of the longest path that holds it.
- The mutants: `ci/mutants-survived.tsv` of the block `serverfinds`
  (commit `b2fa1eda2`, 2026-12-23 06:25, not yet on develop): every
  surviving mutant of the router's one complete pass (2026-12-09 to
  2026-12-13), by file, at that pass's revision.
- The decisions: every line of a critical file's code outside its
  `#[cfg(test)]` module with ` && ` or ` || ` in it (closures' `||` left
  out), one decision a line, its conditions the operators plus one.

## 1. The share

| Level | Files | Lines | Share | Regions | Share | Lines not run | Regions not run | of them on lines that run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| critical | 602 | 198,687 | 37.1 % | 232,441 | 37.8 % | 6,201 | 10,997 | 4,142 |
| major | 1,557 | 321,771 | 60.1 % | 364,300 | 59.3 % | 15,185 | 20,255 | 4,135 |
| minor | 66 | 14,732 | 2.8 % | 17,574 | 2.9 % | 359 | 660 | 272 |

Lines and regions are llvm-cov's: a line of code, not of comments; a
region of code with a counter of its own. A file no test links is in no
row: 215 of the 2,440 files under
`crates/*/src/` (a program's `main.rs` run only by the QEMU tests, code
behind a feature no test enables).

Measured three times: first on the levels the module survey gave, before
any row was written -- 41.7 % of the lines (223,147) and 43.0 % of the
regions (264,277), in 679 files, about 202 work-days; then on the levels as
written, which add the critical areas' own levels of their modules and
raise each module that names a critical requirement in force to critical
(§7a rule 10, read in stage 1) -- 44.0 % of the lines (235,716) and 45.0 %
of the regions (276,550), in 716 files, about 215 work-days, on 0259 §6
read as written; and last on 0259 §6 as amended 2026-12-23, below. The
figures above are the last.

The levels follow 0259 §6 as amended 2026-12-23, the coordinator's reading
of the question this measurement first put: a person's own files are
persistent data (the Text Editor's saves, the Files' operations, the Sound
Recorder's renames), an app's own state between runs (sessions, drafts,
stars, alarms) is major; a gate is a gate of the CI -- atomos-ci and the
rules it runs, the trace and coverage gates -- and the test daemon's answers,
the desktop and hardware test kits, the frame and manual checks and the
scan's verdicts are major. The desktop apps' and models' critical modules
now hold 11,958 critical lines, `atomos-testd`'s and `atomos-scan`'s 0.

## 2. What the depth costs

What every level owes already -- every line, every surviving mutant a task,
every parser fuzzed (§7) -- is not counted. Counted is what rule 11 adds
for critical code alone:

| Depth | Items | Assumed effort | Work-days |
| --- | --- | --- | --- |
| every region | 4,142 regions not run on lines that run | 10 minutes each: one case added to an existing test's partition or fault injection | 86 |
| decision tables with an MC/DC set | 2,675 decisions of 5,674 conditions | 15 minutes each: the table's rows named, the independence pair of each condition added where missing | 84 |
| no surviving mutant | 473 survivors in critical files | 20 minutes each: a test that tells the mutant, or its exclusion with why | 20 |
| **all** | | | **190** |

The rates are this measurement's assumptions, not measurements: no block
has yet closed regions, MC/DC sets or survivors at scale and recorded the
time it took. M0.132's and M0.133's first runs measure them, and this
estimate is then made again from their throughput. Survivors of major code (1,500) and minor
code (33) are tasks at every level (§7) and are not
counted; neither are the survivors of code changed since the pass.

## Conclusion

The critical share sets M0.132's and M0.133's work: about
190 work-days at the stated rates, most of it in decision tables
and regions that line coverage cannot see. Region coverage for critical
code alone, as 0259 §6 decided, costs 4,142 regions; every region
for every level would add 4,407
more (major 4,135, minor
272), the figure M0.132 puts to the
owner.

## Amendment of 2026-12-25: measured again on part 2's levels

Part 2 of M0.129 wrote every other area's requirements, those in rustdoc
alone among them, and raised the table of levels where a module implements
a critical requirement in force (CONTRIBUTING §7a rule 10): 120 rows raised
to critical and 128 rows added, each file and directory directly under
`src/` of a crate that so gained critical code among them. Read on the same
coverage profile as section 1, 51.2 % of the measured lines outside the
tests (273,758 of 535,190) and 51.2 % of the regions (314,636 of 614,315)
are critical, in 810 of 2,225 files, against the 37.1 % and 37.8 % of
section 1, which were measured before the other areas' requirements were
written; 998 of the surviving mutants lie in critical code. Section 2's
cost, made again at its own rates on the same profile: 5,135 critical
regions not run on lines that run, 107 work-days; 3,919 decisions of
8,376 conditions, 122 work-days; the 998 survivors, 42 work-days -- about
**271 work-days** in all, against section 2's 190 (an 8-hour work-day,
as section 2 reckons). Section 2's figure scaled by the critical regions
alone, 190 times 314,636 / 232,441, gives about 257; the items counted give
more, since the newly critical code holds more decisions and survivors
a region than section 1's. The rates remain assumptions until M0.132's
and M0.133's first runs measure them.
