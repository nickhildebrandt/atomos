# 0194 -- Stage durations on the build machines, and the bounds of a job's deadline

**Date:** 2026-12-22
**Question:** The CI's driver holds every job to a deadline drawn by
decision 0144's rule (point 4) from its stage's own runs: three times the
most its last five runs took, a floor at the least, a bound where it was
never measured. A test step's bounds are five minutes and half an hour.
Are they right for a whole stage, and if not, what does each stage need,
so that the deadline ends a hung job and never a healthy one?
**Answer:** **A test step's bounds are wrong for a stage.** Replayed over
the 5 608 stage runs eleven build machines recorded, five minutes and half
an hour would have ended 31 of them -- 17 that passed: affected 13 times
(a wide change ran up to 3 918 s, and after five small changes of a few
minutes the deadline was five), coverage, docbuild after five warm runs,
effect. **With each stage's own bounds, the table below, the replay ends
none of the 5 608.** The least room a passing run had below its
deadline was 2.11 times its time (coverage); affected's 2.62, unsafe's
2.60. A first set, a floor of an hour for affected and five minutes for
unsafe, also ended none in this order, but left 1.31 and 1.16 times: a
slow run after five fast ones, in another order, would have been ended.
Each floor is therefore about twice the slowest passing run measured
anywhere, and lies above the deadlines the stage's own tests hold.

| Stages | Floor | Never measured | Slowest passing run | Why |
|---|---|---|---:|---|
| commit, format, lint, secrets, docs, outstanding | 5 min | 30 min | 76 s | nothing compiled: a test step's bounds |
| unsafe, deps | 15 min | 30 min | 347 s, 162 s | nothing compiled, but slow on a loaded machine |
| contract, clippy, docbuild | 30 min | 1 h | 904 s | the workspace compiled, cold after a sweep: docbuild took 418 s after five runs of 100 s at most |
| package | 30 min | 2 h | -- | the `.deb` built and installed in a machine of its own |
| readme | 1 h | 2 h | -- | a Debian 13 booted, atomos built in it |
| coverage | 1 h 15 min | 2 h | 2 136 s | built into its own directory, every test run |
| affected, mechanism | 2 h | 4 h | 3 918 s | as long as the change is wide: 2 746 s after five runs of 782 s at most; mechanism is the widest change; each step holds a deadline of its own, 30 min where never measured |
| flakes | 1 h | 8 h, times the rounds asked over 42 | -- | forty-two rounds of the changed tests |
| mutation | 1 h; 4 days for every file | 8 h; 7 days for every file | -- | the core's 4 576 mutants took 1 h 51 at four at a time ([measurement 0062](0062-mutants-of-the-core.md)); every file's, 2 079 files to the core's 87, about two days at that pace, so four at the least: the core's rounds, three times 1 h 51, would end one at 5 h 33; the router VM's loop took 80 h 33 for them at two at a time |
| effect | 9 h | 10 h | 2 939 s passed, 18 857 s failed | each acceptance test holds its own deadline, up to eight hours where never measured in the release tier, which names a hung test before the stage's floor ends the stage where the test started within the stage's first hour; one whose slot was freed later the stage's deadline may end first, named as the stage with its log |
| measurements | 9 h | 10 h | 644 s, its one run | added after this measurement (roadmap M0.117): the ignored acceptance tests that ask the world outside the host, run as effect runs its tests, after the same release build, in the release tier alone; its rows were passed over in the replay above, and are a stage's in the command's |
| fuzz | 30 min + the campaign | 1 h + the campaign | 555 s | every target built, then fuzzed for the campaign `ATOMOS_FUZZ_SECONDS` asks |

---

## Input

The stage histories every build machine in service kept, both where the
driver keeps them now (`$XDG_STATE_HOME/atomos-ci/<machine>/stages.tsv`)
and where it kept them until 2026-12-22 (`.../atomos/ci/<machine>/`):
atomos-build, -build2, -build3, -build5, -build7 to -build13, read on
2026-12-22 at 11:00 CET with

```sh
for h in atomos-build atomos-build2 atomos-build3 atomos-build5 atomos-build7 \
         atomos-build8 atomos-build9 atomos-build10 atomos-build11 atomos-build12 atomos-build13; do
  timeout 40 ssh -o BatchMode=yes "$h" \
    'cat $HOME/.local/state/atomos/ci/*/stages.tsv $HOME/.local/state/atomos-ci/*/stages.tsv 2>/dev/null' > "$h.tsv"
done
```

5 937 lines, the runs of 2026-12-20 22:01 to 2026-12-22 09:45 UTC; 5 608
of them a stage's run (the rest a whole tier's, or a stage no longer
run). One machine's file, atomos-build5's, is kept beside the deadline
rule's differential test (`crates/atomos-ci/tests/fixtures/deadline/`).

The router VM, the one machine that runs the
fuzzing and mutation loops, keeps no stage history: its loops,
`$HOME/runner/fuzz-loop.sh` and `$HOME/runner/mutants-loop.sh`, run
`cargo mutants` and the fuzzers directly, not through the driver, and
`$XDG_STATE_HOME` holds no `stages.tsv` there. What it says of a stage is
its own log, `$HOME/results/mutants.log`: the last complete run of each of
the 28 parts every file's mutants are cut into took 4 833 minutes together,
80 h 33, at two mutants at a time (read 2026-12-22 at 11:00 UTC). The
bounds of every file's mutants rest on that and on measurement 0062, not
on a run of the stage.

Passing runs per stage and tier, in seconds:

| Tier | Stage | Runs | Median | 95th percentile | Most |
|---|---|---:|---:|---:|---:|
| commit | commit | 447 | 2 | 7 | 27 |
| commit | format | 443 | 8 | 22 | 58 |
| commit | lint | 408 | 13 | 38 | 76 |
| commit | unsafe | 345 | 37 | 161 | 347 |
| commit | deps | 347 | 28 | 91 | 162 |
| commit | secrets | 447 | 2 | 8 | 23 |
| commit | docs | 467 | 8 | 33 | 67 |
| feature | contract | 482 | 187 | 376 | 596 |
| feature | clippy | 482 | 33 | 117 | 197 |
| feature | docbuild | 224 | 450 | 654 | 904 |
| feature | affected | 121 | 1 000 | 2 746 | 3 918 |
| feature | coverage | 169 | 508 | 1 291 | 2 136 |
| none | fuzz | 117 | 305 | 453 | 555 |
| release | effect | 5 | 2 615 | 2 619 | 2 939 |

## The replay

Each machine's file read in order; each run judged against the deadline
the rule draws from the runs before it on the same machine, in the same
tier, of the same stage (`ok` and `hung` counted, as the driver counts
them), and kept after it as the driver keeps it. A run whose time is past
its deadline is one the deadline would have ended. Failed runs are judged
too -- an ended run would have failed sooner, or for another reason --
but counted apart. The program of this first replay, run with
`python3 -I`, is kept below as it ran; the replay is since a command of
the driver, over its own rule and bounds, `cargo xtask deadlines
--replay <stages.tsv>...` (`atomos_ci::deadline::replay`), which says
what each history's deadlines would have ended and the least room each
stage's passing runs had, and fails where they would have ended a run
that passed:

```python
import collections, glob, os
H, M = 3600, 60
FINAL = {**{s: (5*M, 30*M) for s in "commit format lint secrets docs outstanding".split()},
         "unsafe": (15*M, 30*M), "deps": (15*M, 30*M),
         **{s: (30*M, H) for s in "contract clippy docbuild".split()},
         "package": (30*M, 2*H), "readme": (H, 2*H), "coverage": (75*M, 2*H),
         "affected": (2*H, 4*H), "mechanism": (2*H, 4*H), "flakes": (H, 8*H),
         "mutation": (H, 8*H), "effect": (9*H, 10*H), "fuzz": (30*M, H)}
def deadline(prior, floor, unmeasured):
    last = prior[-5:]
    if not last:
        return max(floor, unmeasured)
    most = max([0] + [s for s, r in last])
    ended = max([0] + [s for s, r in last if r != "hung"])
    ceiling = int(3 * ended) if 3 * ended > unmeasured else unmeasured
    return max(min(int(3 * most), ceiling), floor)
for label, bounds in (("uniform", lambda stage: (5*M, 30*M)), ("per stage", FINAL.get)):
    ended, runs = [], 0
    for f in sorted(glob.glob("atomos-build*.tsv")):
        history = collections.defaultdict(list)
        for line in open(f):
            p = line.rstrip("\n").split("\t")
            if len(p) != 6 or p[5].startswith("the ") or p[5] == "measurements":
                continue
            seconds = float(p[3])
            key = (p[1], p[5])
            limit = deadline(history[key], *bounds(p[5]))
            runs += 1
            if seconds > limit:
                ended.append((f, p[1], p[5], seconds, limit, p[4]))
            if p[4] in ("ok", "hung"):
                history[key].append((seconds, p[4]))
    print(label, runs, len(ended), ended)
```

**A test step's bounds for every stage** (five minutes, half an hour)
end 31 runs, 17 of which passed:

| Machine | Tier | Stage | Took (s) | Deadline (s) | Came out |
|---|---|---|---:|---:|---|
| build | feature | docbuild | 418.6 | 300 | ok |
| build | feature | coverage | 1 806.1, 1 897.4, 1 923.1 | 1 800 | failed |
| build | feature | affected | 3 643.2 | 1 800 | ok |
| build | release | effect | 7 517.9, 18 856.7 | 1 800 | failed |
| build2 | feature | affected | 3 130.5 | 1 800 | ok |
| build2 | feature | coverage | 2 135.8 | 1 474 | ok |
| build3 | feature | affected | 3 918.4 | 1 800 | ok |
| build3 | release | coverage | 2 078.5 | 1 800 | failed |
| build5 | feature | affected | 1 814.7 | 1 800 | ok |
| build7 | feature | affected | 2 401.6 | 1 800 | ok |
| build7 | release | effect | 2 859.3 | 1 800 | failed |
| build8 | feature | affected | 2 671.9 | 1 800 | ok |
| build8 | release | effect | 3 385.2, 2 976.2 | 1 800 | failed |
| build8 | release | coverage | 1 984.7 | 1 800 | failed |
| build9 | feature | affected | 2 585.1 | 1 800 | ok |
| build9 | feature | affected | 2 607.8 | 1 800 | failed |
| build9 | release | effect | 2 939.0 | 1 800 | ok |
| build10 | release | effect | 2 867.9 | 1 800 | failed |
| build11 | release | effect | 2 518.9 | 1 800 | ok |
| build11 | feature | affected | 2 752.7 | 1 800 | ok |
| build12 | feature | affected | 3 006.4 | 1 800 | ok |
| build12 | release | effect | 4 361.8 | 1 800 | failed |
| build12 | release | coverage | 2 064.2 | 1 800 | failed |
| build13 | feature | affected | 782.9 | 300 | ok |
| build13 | feature | affected | 2 745.6 | 2 348 | ok |
| build13 | release | coverage | 2 046.3, 1 949.9 | 1 800 | failed |

**Each stage's own bounds** end none. The least room below the deadline
of a passing run, as the deadline over the run's time: coverage 2.11,
docbuild 2.25, unsafe 2.60, affected 2.62, contract 3.02, fuzz 3.24,
lint 3.97, docs 4.48, format 5.15, deps 5.54, clippy 9.14, commit 11.11,
effect 12.25, secrets 12.82.

**Replayed again with the command**, on the same machines' files read
again on 2026-12-22 at 11:30 UTC -- 6 837 lines, the runs up to 11:29
UTC, 6 446 of them a stage's: `cargo xtask deadlines --replay
atomos-build*.tsv` ended none and exited 0. The least room fell for
affected only, to 1.88 (atomos-build2, 3 833 s against the floor's
7 200); the others are as above.

## Conclusion

- The rule is one, decision 0144's, for steps, acceptance tests and jobs
  alike; its bounds are each caller's: a test step's five minutes and
  half an hour are the commit tier's stages' too, and the stages that
  compile or run tests declare their own, as decision 0051 asks of a
  limit -- set where it is declared, an hour or more justified there
  (`atomos_ci::deadline::bounds_of`).
- Stages whose work a person's setting multiplies grow their bounds by
  it: the fuzz campaign (`ATOMOS_FUZZ_SECONDS`) is added, the flakes
  stage's bounds are multiplied by the rounds asked over its 42
  (`ATOMOS_FLAKES_ROUNDS`), and every file's mutants
  (`ATOMOS_MUTATION_SCOPE=all`) are given four days at the least and a
  week where never measured, so that the core's rounds in the history
  never end one. None of the three has a run in the histories read; the
  bounds of every file's mutants are an estimate from measurement 0062
  and the router VM's loop until a round is measured. *Amended
  2026-12-23 (M0.220):* `ATOMOS_MUTATION_SCOPE` is gone; every crate's
  mutants are the continuous job's, a part a run, in no stage, and the
  mutation stage's bounds are two and thirteen hours, behind its own.
- The stage's deadline is the backstop; the first line is the deadline
  each test holds inside the stage, which names it. A test that started
  late in its stage -- an acceptance test whose slot was freed after the
  first hour of effect -- may be ended by the stage's deadline first,
  named as the stage, its log saying which test never ended.
- Two days of history is little. The replay is run again once a month,
  from 2027-01-22, with `cargo xtask deadlines --replay` over every
  build machine's `stages.tsv` (roadmap M0.179), and the bounds lowered
  where the room allows it, never raised past a hang's cost without a run
  that needed it.

## Hardware

The eleven build machines, read on 2026-12-22: each 64 processors,
atomos-build 125 GiB and the ten others 251 GiB, Debian 13 with Linux
6.12.122+deb13-cloud-amd64, several gates on each at once. The replay ran
on the workstation (AMD Ryzen 7 PRO 8700G, Debian 13).
