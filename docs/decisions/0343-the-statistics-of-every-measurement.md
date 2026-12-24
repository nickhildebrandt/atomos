# 0343 -- The statistics of every measurement: one definition each, and a sequential judgement of a quantile

**Date:** 2026-12-24 · **Status:** proposed; by block statistics
(2026-12-24), for the coordinator's acceptance · **Amends:**
[0225](0225-the-fluidity-harness.md) (every percentile by the eighth
definition; input to latch's interval a confidence sequence; the latency
claims' recordings until decided, their budget, FL-22 per recording, the
unanswered input; an undecided claim run said undecided and its runs
combined -- points 2, 5, 7 and 8); [0263](0263-the-hardware-test-harness.md)
(the verdict `undecided`, point 8) · **Paragraphs:** §5, §5d rule 11 · FL-22 ·
roadmap M0.137, M15.49 · archreview-r20 R20-16, archreview-r22 R22-10 and
its proposal P3 · **Measurement:**
[0344](../measurements/0344-the-samples-a-sequential-judgement-needs.md)

## Context

Speed and latency were judged with three definitions of one statistic:
the CI's judge took a median as the mean of the two middle values, the
fluidity harness by the nearest rank (the lower middle value), and the
bench had a third copy of the first. A latency claim took a fixed count of
samples -- 100 by default, 300 by hand since the cursor plane put FL-8's
95th percentile within a millisecond of its budget -- and was run again
where it did not decide: a look at a fixed-count interval after each run,
which is wrong more often than the interval's confidence says.

## Decision

**One crate, `atomos-statistics`, holds every estimator a measurement is
judged by**, on nothing of this project, a leaf every side of §5 may
reach. The CI's judge, the bench, the fluidity harness, the hardware
harness and the desktop's QEMU measurement say their statistics in it, and
none keeps one of its own.

1. **A sample** is one or more finite values: an empty sample and a NaN
   or an infinity are refused where the sample is made, with the place,
   so that no estimator is asked of them. An integer beyond 2^53 is held as
   the nearest double, a relative error below 2^-53. **A level** -- a
   quantile's, a confidence -- is a probability strictly between nought
   and one, refused where it is made, and where it is compiled when it is
   written as a percentage: no estimator asked at a level can be refused,
   and none answers an impossible state with a default.
2. **A quantile is Hyndman and Fan's eighth definition** (*The American
   Statistician* 50(4), 1996), the one they recommend: approximately
   median-unbiased whatever the distribution. The nearest rank (their
   first) reads the 95th percentile of 100 values as the 95th value, which
   lies about the distribution's 94th percentile: a budget read by it
   passes distributions that do not hold it. The eighth is symmetric (the
   Hodges-Lehmann shift's antisymmetry needs it), and its median is the
   textbook one. A measure kept in whole units is said to the nearest unit,
   a half away from nought.
3. **The spread** is the median absolute deviation scaled by 1.4826.
4. **Two versions are compared** as decision 0279 section 4 says: the
   Hodges-Lehmann shift in the logarithm of time with the exact
   Wilcoxon-Mann-Whitney interval, unchanged. Its verdict has four
   outcomes: `slower` and `faster` where the interval lies wholly beyond
   the least change that counts, `same` only where it lies wholly within
   it either way (an equivalence shown, two one-sided tests), and
   `undecided` where it reaches past it -- which the bench said `same`
   before. The bench's gate still fails on `slower` alone.
5. **A quantile against a budget is judged sequentially**: a confidence
   sequence that holds the quantile at every count of samples at once
   (Howard and Ramdas, *Bernoulli* 28(3), 2022), built from two
   e-processes -- mixtures of the likelihood ratios of a coin against the
   quantile's level, at six alternatives from 1/8 to 4 in the log-odds:
   for the lower bound the coin "at or below the threshold", for the upper
   "below it", so that ties at the quantile fall on the side that keeps
   each hypothesis true -- inverted at every order statistic, its bounds
   the running intersection. The budget is decided `within` the
   first time the sequence's upper bound reaches it and `above` the first
   time its lower bound passes it; each error has a probability of at most
   half of one less the confidence, however long a run goes, and each
   side's evidence gives an always-valid p-value. A gate that judges one
   set of samples once -- the frametrace `latency` command, a batch of an
   animation's runs -- reads the point where the sequence did not decide,
   as decision 0225 has it, and says it did not decide.
6. **This interval replaces the binomial interval of a fixed count** for
   every quantile a measurement bounds (one interval for one statistic):
   it is wider at a fixed count -- 98 samples all within the budget decide
   a 95th percentile, where 72 decided it before -- and holds at whatever
   count a run stops.
7. **The latency claims measure until their samples decide**: in
   recordings of 50 motions, read after each, at most 1,000 by default
   (`--samples` names the most). The recordings of a run are judged as one
   (`atomos_frametrace::latency::Pooled`, which the frametrace `latency`
   command judges its traces by too): one sequence, against a budget fixed
   by the first valid recording that knows the refresh, before any look,
   and a motion no answer was found for counted as beyond the budget, so
   that a run that stops once it decides is not judged on its answered
   motions alone. **FL-22 holds for each recording**, as for each run of an
   animation: a recording whose trace lost events or whose vblank handlers
   ran late is dropped whole, said, and its motions measured again --
   which recordings are dropped depends on the trace's health, never on
   the latencies -- at most three times a run, past which the run is
   invalid; a dropped recording's motions count toward `--samples`.
8. **An undecided run says it is undecided, and a claim's runs are one
   test** (the coordinator's ruling of 2026-12-24 on the block's review):
   a latency claim whose sequence decided is `held` or `failed`; one that
   ran to its most samples undecided is `undecided` -- neither a pass nor
   a failure, ended 75 to be run again -- and is not read by its point,
   which a breach run again would pass. Each run records the two
   e-values it stopped at (at the sample that decided it, or its last),
   the logarithms in thousandths rounded down; `cargo xtask hardware`
   multiplies them with those of the claim's runs before it on the same
   machine and image, read from the trend (`atomos_statistics::Runs`), and
   the decision the product first reaches stands -- `held`, `failed`, or
   undecided still. A stopped e-value is an e-value whatever made the run
   stop, and the product over runs is again a supermartingale, so that a
   claim run again after a red until it passes passes wrongly with a
   probability of at most half of one less the confidence over all its
   runs (simulated: REQ-CI-661). Both always-valid p-values are recorded
   too, in thousandths rounded up; the running maxima behind them are no
   e-values and are not combined.

## Alternatives

- **Keep the nearest rank** for the fluidity harness, whose percentile is
  always a value seen: a second definition beside the judge's and the
  bench's median, and a reading biased low at the levels a budget holds.
- **Interpolate as R's and NumPy's default does** (Hyndman and Fan's
  seventh): its plotting positions are the modes of `F(X_(k))`, and it
  reads the 95th percentile of 100 values at the 95.05th value, about
  the distribution's 94th percentile, as the nearest rank does; the eighth
  is the one Hyndman and Fan recommend.
- **A Beta-binomial mixture** for the e-processes, Howard and Ramdas's
  choice: a conjugate mixture needs the logarithm of the gamma function,
  which the standard library lacks; six alternatives in the log-odds cost
  the logarithm of six in the threshold and need nothing but logarithms
  and exponentials.
- **The sequential rule for the bench as well** (one rule for A/B and for
  budgets): measured on the bench's rounds, it decides nothing the exact
  interval does not, and a slowdown of 10 % in a spread of 5 % takes it
  26 rounds at the median, where the bench measures six (measurement
  0344); decision 0279 section 4 keeps the exact interval for the A/B
  regression.
- **Undecided read by the point** (decision 0225 as it stood): a breach
  run again after a red passes once a point falls within -- in most
  claims within ten runs, measured -- the peeking the sequence removes
  within a run, back between runs.
- **Pooling the vblank handlers over a run's recordings**: fewer runs
  invalid, but a recording with milliseconds of clock error would feed
  its samples to the decision; FL-22 holds per recording instead
  (point 7).

## Consequences

- The bench keeps its fixed ABBA rounds: measured on measurement 0191's
  rounds, the sequential rule decides the same as the exact interval does
  on every scenario, and at a dozen rounds it decides later, not sooner
  (measurement 0344).
- A batch of 20 runs never decides a 95th percentile within its budget by
  either interval: the first frame's gate (decision 0225) reads the point.
- The hardware harness's record has a sixth verdict, `undecided`, which
  the harness's program and `cargo xtask hardware` end with 75; a latency
  claim whose percentile lies near its budget -- the laptop's pointer, some
  half a millisecond above -- may stay undecided over several runs until
  their evidence together decides it, and says so each time.
- The figures every measure of the fluidity harness says move where a
  count is even or a level falls between two ranks; the recorded fixtures'
  expectations were worked again by hand from the traces.
- Measures elsewhere that still keep an estimator of their own -- the
  compositor's pace of a passage, `atomos-testd`'s read costs, the desktop
  testkit's frames' work and three crates' speed tests -- are named in
  roadmap M0.137 for the block that moves them.
