# 0344 -- The samples a sequential judgement needs

**Date:** 2026-12-24
**Question:** How many samples does a claim judged by its 95th
percentile need when it stops as soon as its confidence sequence decides
([decision 0343](../decisions/0343-the-statistics-of-every-measurement.md)),
against the fixed 100 and 300 a latency claim took before, judged by the
nearest rank and the binomial interval -- for the pointer's and the
touchpad's latency, a frame-time claim and the bench's comparison of two
versions -- and are the verdicts the same?
**Answer:** **Where the percentile lies a millisecond or more from its
budget, the sequence decides at 100 to 350 samples at the median and
never wrongly -- in every run but 7 of the pointer's 400 at a millisecond
above, which stayed undecided at 1,000; within half a millisecond of it,
it decides more runs than 300 fixed samples did, partly by taking up to
1,000, and says the rest undecided.** It decided wrongly in at most 3 of
400 runs of a scenario, within its promise of 2.5 % a side. For the bench
it decides nothing the exact interval does not: on the baseline's rounds
the two agree on every scenario, and a slowdown of 10 % takes it 26 rounds
at the median where the bench measures six, so the bench keeps its
interval. For a first frame, resampled from the 20 the laptop's overview
and window switcher measured, the sequence decides at 100 runs within the
budget a millisecond or more away and at 30 to 70 above it, where a batch
of 20 never decides within. Every figure is a simulation on a build VM
that resamples data recorded before -- the laptop's latencies, its first
frames, the bench's rounds -- not a new recording on the hardware.

## How it was measured

On atomos-build3, 2026-12-24, by the two ignored measurement tests of the
block (the tree of the block statistics, base `refs/qa/final-wip-247899385a`):

```
cargo test --locked --release -p atomos-frametrace --test stopping -- --ignored --nocapture
cargo test --locked --release -p atomos-ci --test bench_stopping -- --ignored --nocapture
```

Every draw is seeded (xorshift64* when these runs were taken; since
2026-12-29 the workspace's one seeded stream, `Seeded`, roadmap M3.248,
whose tables differ in their draws from those below), so the tables are
the same on every run; the latency part ran in 1.6 s, the bench part in 0.01 s. The
frame-time part was taken again the same day on atomos-build3, after the
block's review, from the laptop's measured first frames; the latency
table came out the same to the digit.

- **Latency.** The 100 motions each of the pointer and the touchpad that
  the laptop's claims measured on 2026-12-23 (`atomos-frametrace`'s
  `tests/fixtures/i915/*.ns`; the HP EliteBook 650 G10, i915, 60 Hz),
  against FL-8's budget of the laptop's refresh and a millisecond,
  17,655,787 ns. A run draws 1,000 latencies from them at random with
  replacement, the whole moved so that the population's 95th percentile
  lies where the scenario puts it; 400 runs a scenario. The sequential
  rule reads the run as the hardware harness does, in recordings of 50,
  at most 1,000; the fixed rules read its first 100 and its first 300 as
  the harness did before 2026-12-24: the nearest rank's point, decided
  where the binomial 95 % interval lies wholly on one side.
- **Frame time.** The first frame of a passage, gated at its 95th
  percentile against two refreshes of 16.655 ms, 33.31 ms (decision
  0225): the 20 first frames of the overview's and the window switcher's
  runs on the laptop that measurement 0184 took after the review (the
  claims' records of 2026-12-22, `tests/fixtures/i915/first-frames.us`;
  4.2 to 20.4 ms, a 95th percentile of 19.73 ms), drawn with replacement
  and moved as the latency scenarios are; 400 runs a scenario. The
  sequential rule reads after every ten runs, a claim's `--cycles`, at
  most 300; the fixed rules read a batch of 20 and one of 100.
- **The bench.** Measurement 0191's rounds of develop against itself,
  each scenario's processor time a round a version, and 400 simulated
  comparisons of a candidate 10 % slower, each run's time log-normal with
  a spread of 5 %, the processor time's on a loaded build machine (0191's
  CPU spreads lie between 2 % and 14 %). The sequential rule pairs each
  round's two runs -- the pair of the ABBA design, which a drift over the
  bench weighs on alike -- and judges the median of the pairs' logarithms
  of the factor against the least change, at the bench's 99 %.

## Latency

Samples the sequence took (median, 90th percentile, most), its verdicts of
400 runs, and the fixed rules' (decided rightly, decided wrongly, read
rightly by the point):

| Device | p95 against the budget | Sequential: samples | Right | Wrong | Undecided | Fixed 100 | Fixed 300 |
| --- | --- | --- | ---: | ---: | ---: | --- | --- |
| pointer | as measured, +0.52 ms | 1000, 1000, 1000 | 171 | 1 | 228 | 31, 1, 289 | 105, 0, 359 |
| pointer | -3 ms | 100, 100, 100 | 400 | 0 | 0 | 400, 0, 400 | 400, 0, 400 |
| pointer | -1 ms | 100, 100, 100 | 400 | 0 | 0 | 400, 0, 400 | 400, 0, 400 |
| pointer | -0.5 ms | 200, 350, 500 | 400 | 0 | 0 | 148, 0, 400 | 393, 0, 400 |
| pointer | -0.25 ms | 350, 700, 1000 | 392 | 1 | 7 | 57, 0, 396 | 303, 0, 399 |
| pointer | +0.25 ms | 1000, 1000, 1000 | 42 | 3 | 355 | 7, 2, 222 | 36, 1, 298 |
| pointer | +0.5 ms | 1000, 1000, 1000 | 181 | 0 | 219 | 34, 0, 288 | 118, 0, 368 |
| pointer | +1 ms | 350, 750, 1000 | 393 | 0 | 7 | 131, 0, 354 | 295, 0, 396 |
| touchpad | as measured, +0.39 ms | 250, 500, 1000 | 399 | 0 | 1 | 148, 0, 370 | 341, 0, 399 |
| touchpad | -3 ms | 100, 100, 100 | 400 | 0 | 0 | 400, 0, 400 | 400, 0, 400 |
| touchpad | -1 ms | 200, 350, 500 | 400 | 0 | 0 | 139, 0, 399 | 394, 0, 400 |
| touchpad | -0.5 ms | 1000, 1000, 1000 | 39 | 2 | 359 | 5, 0, 319 | 30, 0, 344 |
| touchpad | -0.25 ms | 1000, 1000, 1000 | 47 | 0 | 353 | 5, 0, 307 | 38, 0, 340 |
| touchpad | +0.25 ms | 1000, 1000, 1000 | 165 | 1 | 234 | 36, 1, 274 | 100, 0, 353 |
| touchpad | +0.5 ms | 200, 400, 700 | 400 | 0 | 0 | 214, 0, 389 | 386, 0, 400 |
| touchpad | +1 ms | 150, 250, 450 | 400 | 0 | 0 | 308, 0, 399 | 399, 0, 400 |

What it shows:

- **Far from the budget, sooner.** A millisecond or more from it, the
  sequence decides at 100 samples (the second recording: 98 all within
  decide a 95th percentile) to 350 at the median, never wrongly -- 393 of
  400 runs of the pointer at +1 ms, every run of the other five -- where
  the fixed 300 decided 295 to 400 of 400 runs.
- **Near the budget, more often decided, at a cost the run says.** Within
  half a millisecond, the sequence runs to its most in most runs, and then
  decides more of them than 300 fixed samples did (pointer +0.5 ms: 181
  against 118; touchpad +0.25 ms: 165 against 100), and says the rest
  undecided -- it never reads a decision from a sample too small for it.
  Part of that is its larger most, 1,000 against 300: a fixed 1,000 is not
  in the table, and would decide more than the fixed 300 too, at the
  price of every run taking 1,000 however far from the budget it lies.
  Read by the point, 300 fixed samples were right in 298 to 368 of these
  runs: the point stays the gate's reading where nothing decides
  (decision 0225).
- **The errors stay within the promise.** At most 3 wrong decisions of
  400 in a scenario (pointer +0.25 ms), under the 2.5 % a side the sequence
  promises at any stopping count; the fixed 300 made at most 1, at the
  one count it reads.
- **The shape of the distribution decides as much as the distance.** The
  touchpad's latencies crowd at their 95th percentile -- moved by half a
  millisecond within the budget, 359 runs of 400 stayed undecided at
  1,000 -- where the pointer's spread wider, and the same distance decided
  every run at 200 to 500.
- **The laptop's own claims as measured** lie 0.52 ms (pointer) and
  0.39 ms (touchpad) above the budget: the pointer's claim decides
  `above` in 43 % of runs within 1,000 samples, the touchpad's in all but
  one, at 250 at the median.

## Frame time

Runs the sequence took (median, 90th percentile, most), its verdicts of
400 runs, and the fixed rules' (decided rightly, decided wrongly, read
rightly by the point):

| p95 against the budget | Sequential: runs | Right | Wrong | Undecided | Fixed 20 | Fixed 100 |
| --- | --- | ---: | ---: | ---: | --- | --- |
| as measured, -13.58 ms | 100, 100, 100 | 400 | 0 | 0 | 0, 0, 400 | 400, 0, 400 |
| -3 ms | 100, 100, 100 | 400 | 0 | 0 | 0, 0, 400 | 400, 0, 400 |
| -1 ms | 100, 100, 100 | 400 | 0 | 0 | 0, 0, 400 | 400, 0, 400 |
| -0.5 ms | 300, 300, 300 | 4 | 1 | 395 | 0, 8, 315 | 4, 4, 243 |
| +0.5 ms | 70, 150, 280 | 400 | 0 | 0 | 133, 0, 325 | 360, 0, 397 |
| +1 ms | 70, 150, 290 | 400 | 0 | 0 | 148, 0, 335 | 361, 0, 399 |
| +3 ms | 30, 50, 110 | 400 | 0 | 0 | 302, 0, 393 | 400, 0, 400 |

What it shows:

- **Within the budget, a batch of 20 never decides**, by either interval:
  the binomial interval has no upper bound below 72 runs, the sequence
  none below 98. The sequence decides at the tenth batch, 100 runs,
  wherever every first frame lies within the budget.
- **Above it, the sequence decides sooner than a fixed count and always
  rightly**: half a millisecond above, at 70 runs at the median, where a
  batch of 20 decided 133 of 400 and one of 100 decided 360.
- **Twenty values make a coarse distribution.** At -0.5 ms the
  population's 95th percentile lies within the budget but its largest
  value, 0.69 ms above it, beyond: the share within is exactly 0.95, the
  boundary, where the sequence stays undecided (395 of 400) and errs as
  seldom as it promises (1), and the fixed rules err most (8 of 400 by a
  batch of 20). The frame-time gate itself stays decision 0225's batch
  read by its point (decision 0343, point 5).

## The bench

| Host | Scenario | Rounds | Least | Fixed: verdict, 99 % interval | Sequential: verdict, at pair |
| --- | --- | ---: | ---: | --- | --- |
| atomos-build | office-cold | 6 | 3 % | undecided, x0.883 to 1.049 | undecided |
| atomos-build | office-kernel-update | 6 | 3 % | undecided, x0.919 to 1.069 | undecided |
| atomos-build | office-archive-move | 6 | 3 % | undecided, x0.925 to 1.206 | undecided |
| atomos-build | office-warm | 12 | 10 % | undecided, x0.926 to 1.273 | undecided |
| atomos-build8 | laptop-cold | 6 | 3 % | undecided, x0.890 to 1.058 | undecided |
| atomos-build8 | laptop-warm | 12 | 10 % | same, x0.979 to 1.041 | same, at 10 |
| atomos-build8 | lobby-cold | 6 | 3 % | undecided, x0.852 to 1.099 | undecided |
| atomos-build8 | lobby-warm | 12 | 10 % | undecided, x0.959 to 1.180 | undecided |
| atomos-build8 | lobby-test | 6 | 3 % | undecided, x0.810 to 1.205 | undecided |

The two rules agree on every scenario. Measurement 0191 called eight of
them `same`; by decision 0343's margin only laptop-warm's interval lies
within its least change, and the rest are `undecided`: six rounds of
those scenarios neither show nor rule out a change of 3 %.

**A candidate 10 % slower, in a spread of 5 %:** six rounds a version
found it `slower` in 88 of 400 comparisons; the sequential rule needed 26
pairs at the median and 50 at the 90th percentile. The bench keeps its
exact interval (decision 0279 section 4), and the low power of six rounds
at 99 % against a spread of 5 % is put to the owner beside question 12.1,
the threshold of the A/B regression.

## What it leaves open

- The latency claims' new rule is measured here on resampled laptop
  latencies; a run of `pointer-latency` and `touchpad-latency` on the
  laptop (stage 3, QA's) shows it on the hardware.
- The samples are drawn alike and independently by construction. On the
  laptop each motion's phase is drawn at random, and the claims' 100
  recorded latencies show no order: the correlation of each with the next
  is -0.05 (pointer) and 0.04 (touchpad), and Spearman's of each with its
  place 0.02 and -0.04, all within the 0.2 that two standard errors of
  100 independent values allow. A desktop that slowed over a run (heat, a
  growing scene) would break the assumption: the decision's error bound
  holds even then where every motion, given the ones before it, is no more
  likely on the decided side than the hypothesis rejected allows -- for
  `above`, no more likely beyond the budget than a percentile within it
  allows; for `within`, no more likely at or below it than one above it
  allows -- but the bounds' coverage of one quantile does not.
- A recording's own invalidity, a motion left unanswered and the
  handlers' lateness are not simulated: the resampled runs are all valid
  and all answered. The claims count an unanswered motion beyond the
  budget and drop an invalid recording whole, measuring its motions again
  (decision 0343, point 7).
- Runs of a claim again are combined by their stopped e-values (decision
  0343, point 8); how often that wrongly passes a claim run again until
  it passes is simulated in `atomos-statistics`'s own tests
  (REQ-CI-661), not on the laptop's latencies here.
