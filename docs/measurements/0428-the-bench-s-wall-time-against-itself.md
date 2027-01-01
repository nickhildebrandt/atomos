# 0428 -- The bench's wall time against itself

**Date:** 2026-12-26
**Question:** How far apart are two runs of the same version in wall time
on a shared build machine, and what does that make of the owner's 2 %
([decision
0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md),
question 12.1: a wall-clock slowdown above 2 % whose 95 % interval excludes
no change fails stage 3)? How many rounds does a scenario need before its
interval can tell a 2 % slowdown from noise?
**Answer:** **On a build VM one scenario of five resolved the 2 %.** The
office's warm build, measured while the machine's other work kept a median
of 1.5 of 64 threads busy, spread 1.1 % and was resolved at its 24 rounds:
interval ×0.995 to ×1.012. The laptop's cold build, as quiet -- 2.9
threads busy --, spread 8.3 % and did not: its interval, ×0.830 to
×1.079, would need 902 rounds a version. The warm builds of the laptop and
the lobby and the lobby's cold build, while other lanes kept 36 to 57
threads busy, spread 18 % to 32 % and would need 1,154 to 2,776. None was
judged slower. A quiet machine is so not enough for a cold build; the
release machine's own noise is not measured yet, and the wall time's gate
is off until it is (the coordinator, 2026-12-26).

## Input

The tree of this block (standardsbudgetgates) on its first base,
`040ef9a392`, compared with itself: `cargo xtask bench` with both versions
the same checkout, built as a release builds them, on atomos-build20 (64
processors, shared with other lanes' builds and tests), 2026-12-26 16:13 to
18:11 CET. Five scenarios: the cold builds of the laptop desktop and the
lobby, ten rounds a version, and the warm builds of the office, the laptop
desktop and the lobby, 24 rounds a version:

```sh
vm-run.sh <worktree> -- cargo xtask bench --before <worktree> \
  --candidate <worktree> --into <directory> --rounds 10 --warm-rounds 24 \
  --scenario office-warm --scenario laptop-cold --scenario laptop-warm \
  --scenario lobby-cold --scenario lobby-warm
```

The bench's `runs.tsv` -- every run's wall and processor time, the threads
the machine's other work kept busy, the load at its start -- is kept as
`crates/atomos-ci/tests/fixtures/bench/0428-build20-runs.tsv`, and the
table below is atomos-ci's test `measurement_0428_is_what_its_runs_say`
(`cargo test -p atomos-ci --test bench_wall_time`), which computes it
from those runs by `atomos-statistics`' functions, the bench's own, and
holds it: for each scenario the spread of its wall time (`spread_within`:
1.4826 times the median absolute deviation of the log times, each about
its version's own median), the exact 95 % interval of the Hodges-Lehmann
shift between the versions (`compared`), the rounds a version the bench's
second stage would ask for (`Shift::rounds_to_resolve`: the runs times the
square of the half-width over 0.6996 ln 1.02), the seconds the scenario's runs took together, the same
spread and rounds of its processor time, and the spread of each round's
wall-time ratio, the candidate's over the version before's, with the
rounds a paired comparison of those ratios would need, `((1.960 + 0.842)
s / ln 1.02)^2`.

## Results

| Scenario | Rounds a version | Wall, median | Others busy, median | Spread | 95 % interval | Rounds to resolve 2 % | Runs took |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| office, warm | 24 | 11.2 s | 1.5 threads | 1.1 % | ×0.995 – 1.012 | resolved | 573 s |
| laptop, cold | 10 | 82.7 s | 2.9 threads | 8.3 % | ×0.830 – 1.079 | 902 | 1,906 s |
| laptop, warm | 24 | 21.0 s | 36 threads | 18.5 % | ×0.896 – 1.086 | 1,154 | 1,052 s |
| lobby, cold | 10 | 74.2 s | 39 threads | 21.3 % | ×0.919 – 1.302 | 1,580 | 1,487 s |
| lobby, warm | 24 | 14.7 s | 57 threads | 31.5 % | ×0.905 – 1.219 | 2,776 | 720 s |

What would make a scenario resolvable, measured on the same runs:

| Scenario | Processor time, spread | Processor time, rounds to resolve 2 % | Ratio within a round, spread | Paired, rounds for 2 % |
| --- | ---: | ---: | ---: | ---: |
| office, warm | 1.0 % | resolved | 1.8 % | 7 |
| laptop, cold | 2.4 % | 100 | 5.2 % | 54 |
| laptop, warm | 9.5 % | 344 | 14.5 % | 422 |
| lobby, cold | 6.3 % | 374 | 16.2 % | 526 |
| lobby, warm | 18.5 % | 1,070 | 9.7 % | 190 |

The others' threads are the median over the scenario's runs of each run's
own median as the bench read it (`other_threads`); the median load average
at the runs' starts went from 8 for the office's warm build to 102 for the
lobby's.

## Reading

- **The bench's fifty resolve only the quiet warm build here.** At the
  office's noise, 1.1 %, twenty-four rounds bring the interval within the
  2 %. The laptop's cold build was as quiet and spread 8.3 %: a cold build
  varies of itself, so a quiet machine alone does not resolve it. Every
  other scenario asks for hundreds to thousands of rounds a version; the
  bench takes no second stage where the first rounds ask for more than 200
  (fifty could not resolve them), and says the scenario not resolved, a
  skip, never a pass.
- **The gate is off until the release machine is measured.** A release
  held by default by unresolved scenarios, or a standing consent to pass
  them, is not acceptable (the coordinator, 2026-12-26). So every wall row
  is a measurement: the bench counts each wall time against the 2 % and
  says its shift, its runs' spread and the rounds a version that would
  resolve it, and fails nothing by it. This measurement run on
  atomos-build4 as a release runs, with nothing else of the release
  running, decides which scenarios the gate can hold there, and the gate
  comes into force with its table; a lane's slot cannot reach build4
  (`VM_SLOT_HOSTS`), so the release lane takes it, in a window its loop is
  idle (the coordinator, 2026-12-30; roadmap M0.471).
- **What would resolve more.** Processor time, which another lane's load
  touches less, spreads 1 % to 18.5 % here, and resolves the laptop's cold
  build at 100 rounds and the loaded ones at 344 to 1,070: better, not
  enough on a shared machine. A paired order -- each round's ratio judged,
  the drift a round shares cancelled -- brings the quiet cold build from
  8.3 % to 5.2 % and 54 rounds, and the lobby's warm build to 190, but
  not the two others, whose load changed within a round. The bench on
  processors of its own (its cgroup's `cpuset.cpus`) takes away the
  others' threads, the cause of the loaded scenarios' spread; its figure is
  the quiet scenarios', 1.1 % warm and 8.3 % cold, and with a paired order
  1.8 % and 5.2 %: some 7 and 54 rounds a version.
- **False reds.** Where nothing changed, a wall time comes out slower in
  at most one pass in 25 on a noise of 2 %, as the bench's Monte Carlo
  test holds
  (`the_rounds_the_first_stage_asks_for_resolve_a_shift_below_the_least_and_find_one_beyond`),
  and measured again, as the bench does before it fails, in at most one in
  625, the passes taken as independent.
- **What is not measured**: the studio and the office's cold builds and
  `atomos test`, whose runs take minutes each and whose noise this
  machine's load would have hidden as it hid the others'; and the release
  machine's own noise.
