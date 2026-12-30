# 0467 -- Mutation stage 2 by commit: a line and a block, before and after

**Date:** 2026-12-28
**Question:** Stage 2's mutation job judged a block's change since its base
as one change, within one bound of ninety minutes. Since the coordinator's ruling of
2026-12-24, it judges each commit since the base on its own, at its own
tree, within ninety minutes. Since the ruling of 2026-12-27, it also
takes a verdict from the gate's own record, and it judges two commits
side by side where the machine holds them. What does that cost, and what
does it gain, against the driver before? Two cases are measured, each
before and after on one build VM: a fold's line of seventeen commits, and
one block.
**Answer:**

- **The line: refused before; judged after, commit by commit.**
  - The driver before refused the line in **54 s**: its 517 mutants needed
    up to 140 min at eight copies, more than the 90 min the stage may
    take, so they were not
    judged and not passed.
  - The driver after judged it in **3,850 s**. The line has seven commits
    that touch the core: three hold no mutant, and four were run, two
    side by side in eight copies each.
  - Of the four run, two caught every mutant (3 and 195 caught), and their
    verdicts went into the record. One, `aaecc4077ab`, has **a real
    survivor**: `crates/atomos-modules/src/systemd/sayable.rs:432:48`,
    `replace + with - in unsayable_effects`. One, `08b6681a122`, ran past
    the 34 min its mutants were estimated at.
- **The line again, with its record: 3,627 s.** The two verdicts were taken
  and those two commits were not run. The time hardly fell, because the two
  longest commits still ran: one ran past its estimate as before, and
  `aaecc4077ab`, at a higher load, ran past its 58 min where the first run
  had finished it. The record saves the units it holds; it does not make a
  long unit short.
- **The block `aaecc4077ab`: both drivers ran past the same 58-min bound.**
  On one VM (build5), one after the other, each ran past the 3,480 s its
  mutants were estimated at and was ended, so neither judged the block:
  - before: 3,571 s, seven of its eight shards finished;
  - after: 3,551 s, three of its eight shards finished.

  Each copy's baseline tests took 232-268 s before and 635-659 s after.
  The cause of that difference is not established here. The load at the
  starts was 81 for after and 149 for before, so load alone does not
  explain it; it is an open question (below). Both runs found the same
  survivor as the line.**
- **The build VMs were loaded throughout**, at 66 to 336 on 64 cores (the
  load is recorded before and after each run). The baselines show it:
  - in this run, under load, a copy's baseline took 82-142 s to build and
    273-361 s to test;
  - in measurement 0224, on a quieter build VM, it took a fraction of that.

  The bounds are sized for a quiet machine. On a loaded one a unit runs
  past them and fails as unfinished, never passed, so the figures here are
  upper bounds of what a gate waits.

---

## Input

- The driver after: this block's tree, built with `--profile tooling` and
  run as its program.
- The driver before: each case's own tree, run as `cargo xtask ci mutation`.
  For the line that is `0161b42ad3`'s, the stage as mutationeverywhere
  built it. For the block it is `aaecc4077ab`'s.
- **The line:** foldq's, `2290c94b4f..0161b42ad3`, seventeen commits.
- **The block:** `aaecc4077ab` against its parent `9faaee5eeb`, one commit,
  "one manifest a program, and its unit derived from it".
- cargo-mutants 27.1.0, as `ci/tools.tsv` pins it.
- Build VMs of 64 vCPUs and 251 GiB, shared with other lanes' gates:
  `atomos-build15` for the line, `atomos-build5` for the block.

## Method

- **One VM run per case.** The scripts sit beside this document's logs:
  `m6.sh.txt` for the line, `m7.sh.txt` for the block.
- **Setup.** The driver after is built first. Then a clone of the
  repository shares its objects, and each commit's lock files are fetched
  while the network may be reached.
- **The runs.** Each is `ci mutation`, with `ATOMOS_AFFECTED_BASE` set to
  the case's base, under `timeout`:
  - after: an empty record named (`ATOMOS_MUTATION_RECORD`);
  - again: the same record, the verdicts of the run before in it;
  - before: the tree's own driver.

  The plan granted the stage 48 cores, 16 copies. A single unit takes
  eight of them (`MOST_COPIES`), and two units are judged at once.
- **What is recorded:** each run's clock time, its exit, and the load
  before and after it. Each run's log, without cargo's compile lines, is
  printed after it ends.

The logs are in
[0467-mutation-stage-two-by-commit/](0467-mutation-stage-two-by-commit/):
`line-build15.txt`, `block-build5.txt`, `block-after-build5.txt`, and
`block-before-build20-stopped.txt`. The last two are an earlier attempt on
other VMs, kept as said below. Paths of the slot and the account are
written as `<slot>` and `~`.

## Results

### The line, on build15

| Run | Clock | Exit | Load before / after (1-min) | What it said |
| --- | --- | --- | --- | --- |
| before | 54 s | 1 | 72 / 66 | 517 mutants, up to 140 min at 8 copies, past the 90 min: not judged, so not passed |
| after | 3,850 s | 1 | 66 / 260 | 7 commits touch the core. 3 hold no mutant. `0a55f1c0dae` caught 3 (1 unviable) and `aac9ff2b847` caught 195 (36 unviable): both kept in the record. `aaecc4077ab`: 176 caught, 14 unviable, **1 survived**. `08b6681a122` ran past 2,040 s |
| again | 3,627 s | 1 | 260 / 111 | The record held `0a55f1c0dae`'s and `aac9ff2b847`'s verdicts: not run again. `08b6681a122` ran past 2,040 s again. `aaecc4077ab` ran past 3,480 s |

The jobs' processor time was 58,421 s for after and 50,083 s for again.

### The block

On build5, the driver after first, then the driver before:

| Run | Clock | Exit | Load before / after (1-min) | What it said |
| --- | --- | --- | --- | --- |
| after | 3,551 s | 1 | 81 / 149 | `aaecc4077ab`, 8 copies within 58 min: 3 of 8 shards finished (one with the survivor), then cargo-mutants ran past 3,480 s and was ended; no verdict kept. Baseline test 635-659 s a copy |
| before | 3,571 s | 1 | 149 / 98 | The block's lines, 8 copies within 58 min: 7 of 8 shards finished (one with the survivor), then ran past 3,480 s and was ended. Baseline test 232-268 s a copy |

The after run's jobs spent 36,944 s of the processor.

### The earlier attempt, on other VMs

These runs are kept as said; they are not compared, as their VMs differ.

- **Block after, on build5:** 3,583 s at a load of 263-336, exit 1. It ran
  past its 3,480 s bound with eight copies (`block-after-build5.txt`).
  - Each copy's baseline took 286-321 s to build and 440-460 s to test.
  - cargo-mutants then set a mutant's test timeout of 2,200-2,300 s.
- **Block before, on build20:** at a load of 150-200 it ran past two hours
  without ending, and was stopped (`block-before-build20-stopped.txt`). Its
  log stayed on the VM.

## Conclusion

- **Commit by commit, a fold is judged at all.** The driver before refused
  the line in under a minute, because its 517 mutants could not fit its
  ninety minutes; that is the brief's reason for the change. The driver after judged
  it in about an hour, a unit's own bound each, two units at once.
- **The record does what it should.** The two verdicts were taken from it,
  no key was said, and the run judged only what it did not hold. On this
  line it saved little, because the time goes to the two largest commits.
  A fold whose commits passed before saves them all.
- **A loaded machine makes a large unit fail as unfinished.** That was the
  case for `08b6681a122` both times, and for `aaecc4077ab` at the higher
  load. Such a unit is never passed: it is run again on a quieter machine,
  or cut into commits.
- **A gate's limit must hold the stage's own bound.** The bound is two hours
  for each unit; the line's two runs took about an hour each, which the
  vm-gate limit of `cargo xtask ci --bound` plus a margin holds.
- **On one block of one commit the two drivers are alike.** Both judge the
  same change within the same 58-min estimate. On build5 both ran past it,
  so neither verdict is a pass, and both found the same survivor before
  they were ended.
- **What is not answered here:**
  - a quiet machine's figures: every VM was shared with other lanes' gates;
  - the gain of two lanes over one on the same VM: not measured apart;
  - why the block's baseline tests took 635-659 s a copy under the driver
    after and 232-268 s under the driver before, on the same VM an hour
    apart. The copies' environment differs (the driver after sets its own
    home, temporary directory and three build jobs a copy), and so did the
    load. To be measured on a quiet VM, the two drivers alternated.
