# 0343 -- The statistics of every measurement: one definition each, and a sequential judgement of a quantile

**Date:** 2026-12-24 · **Status:** amended; accepted 2026-12-24 by the
coordinator; by block statistics (2026-12-24) · **Amends:**
[0225](0225-the-fluidity-harness.md) (every percentile by the eighth
definition; input to latch's interval a confidence sequence; the latency
claims' recordings until decided, their budget, FL-22 per recording, the
unanswered input; an undecided claim run said undecided and its runs
combined -- points 2, 5, 7 and 8);
[0263](0263-the-hardware-test-harness.md) (the verdict `undecided`, point
8; the `app-memory` claim's starts judged by the median's sequence, the
amendment of 2026-12-28) · **Paragraphs:** §5, §5d rule 11 · FL-22 ·
roadmap M0.137, M15.49 · archreview-r20 R20-16, archreview-r22 R22-10 and
its proposal P3 · **Measurement:**
[0344](../measurements/0344-the-samples-a-sequential-judgement-needs.md),
[0482](../measurements/0482-the-runs-a-median-held-to-its-bound-needs.md) ·
**Amended by:** the coordinator's ruling of 2026-12-27 (block
onesequentialrule, 2026-12-28, roadmap M0.540: runs held to a bound,
CONTRIBUTING §5d rule 45, judged by point 5's sequence at their median,
the sign test beside it gone) and the coordinator's ruling of 2026-12-28
(review onesequentialrule-1: a fixed set of runs says whether the
sequence decided its point) and the coordinator's brief statisticsusers
(coretech-r4, 2026-12-27; block statisticsusers, 2026-12-28, roadmap
M0.137: the lower and upper quantile for a reading that must lean one
way or equal another's, the compositor's histogram kept, the read costs,
the frames' work and a photo's tones by the eighth) -- the two
amendments at the end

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

## Amended 2026-12-28: one rule decides a measured figure against its limit

*By the coordinator's ruling of 2026-12-27 (block onesequentialrule,
roadmap M0.540; measurement 0482).* Point 6 said this sequence replaces
the binomial interval of a fixed count for every quantile a measurement
bounds; one stood after it all the same. CONTRIBUTING §5d rule 45's sign
test -- from fifteen runs on, after each, the binomial 99 % interval of
the runs' median, up to forty-five, whose median decided -- was a second
copy of the replaced interval in `atomos-frametrace`, with a third
definition of a quantile (the nearest rank), and judged the app-memory
claim and the archive reader's shares. A fixed-count interval looked at
up to 31 times errs more often than one look's half a per cent a side:
worked exactly, 1.5 % a side at the bound itself (measurement 0482).

1. **Runs held to a bound are judged by point 5's judgement at their
   median and 99 %** (`atomos_statistics::BudgetSequence::median_of_runs`):
   after each run, from the first, each wrong decision at most half a per
   cent a side however many runs are looked at -- 0.19 % at the bound
   with the most at forty-five, worked exactly. Ten runs on one side of
   the bound are the fewest that decide (with one on the other side,
   fifteen at the latest, with two nineteen), so that a run or two a load
   moved never decide either way, as the sign test's first look was there
   to ensure.
2. **At the most runs, forty-five** (`MOST_RUNS`), a judgement still
   undecided is judged by its median, Hyndman and Fan's, and says that it
   was not decided -- "undecided at the most runs, judged by its median",
   never as proven. The gates that hold runs to a bound need a verdict at
   their end, as the sign test's did; decision 0343's point 8 -- an
   undecided latency claim is `undecided`, never read by its point --
   stays the latency claims'.
3. **What it costs** (measurement 0482): where every run lies on one side
   -- the common case, a budget kept with room, its breaker far past it --
   ten runs where the sign test took fifteen; where a median lies within
   a few spreads of its bound the sequence decides less often within the
   most, and the median judges more of them, about as often rightly as
   before. Never more than twice the sign test's runs in the common case,
   which the ruling set as the bound for changing the callers.
4. **One definition of a quantile:** the sign test's module,
   `atomos-frametrace`'s `statistics`, is gone with its nearest rank;
   `atomos_testkit::budget::Statistic::Percentile`, an absolute budget's
   tail, is Hyndman and Fan's eighth quantile (`Sample::quantile`), its
   share 1 to 99; the CI's history of test programs and the archive
   reader's spread say their medians and quartiles by `Sample`.
5. **A fixed set of runs says whether the sequence decided its point**
   (the coordinator's ruling of 2026-12-28, review onesequentialrule-1,
   option (b)). Point 5's last sentence holds for every gate that judges
   a fixed set of runs against a bound once: an absolute budget
   (`atomos_testkit::budget::Absolute`) and the budgets of a set count of
   rounds -- argument reading, matching, the names index's search,
   REQ-FIREWALL-6's proof, the picture loader's overhead. Each reads its
   statistic by the one definition of a quantile, runs point 5's
   sequence over the set at that statistic and 99 %
   (`atomos_statistics::BudgetSequence::of_set`), at no run more, and
   says "decided by its 99 % confidence sequence" where the sequence
   decided the point, else "undecided, judged by its point"; it never
   calls a set a pass without those words. A statistic no quantile's
   sequence decides -- the least of the runs, which an absolute budget of
   processor time holds as the work's own cost, or a mean -- is always so
   said. Point 5 is not amended to exempt absolute budgets, although load
   only adds to them (measurement 0427): a 95th percentile of forty runs
   can never be decided at 99 %, and the verdict says so. Taking runs
   until they decide -- some 140 at the 95th percentile, every one within
   -- was not chosen, more than twice the runs such a budget takes.

## Amended 2026-12-28: the readings that lean one way, and what stays outside

*By the coordinator's brief statisticsusers (coretech-r4, 2026-12-27;
block statisticsusers, roadmap M0.137's "Left").* The eighth definition
stays the one quantile a measurement is judged by (REQ-CI-628). Beside it
the crate holds the two quantiles that are values of the sample, for a
reading no gate judges that must lean one way or equal another's: the
compositor's pace and its frame times, and the effect stage's order of
its tests, which must equal `ci/legacy.sh`'s. They are the lower
quantile, the inverse of the empirical distribution function (Hyndman
and Fan's first, the nearest rank), and the upper, the least value more
than the level's share lie at or below (Foellmer and Schied's lower and
upper quantile, *Stochastic Finance*, appendix A.3). Their ranks are
counted by the quotient of rank and count (`Level::lower_rank`,
`Level::upper_rank`), so that a level written as a percentage reads its
exact rank -- `100 * 0.07` is a hair above 7 in doubles, and its ceiling
the 8th (REQ-CI-6149).

- The compositor reads its screen's pace by the **upper median** of its
  last frames: the slower of two middle ones, as a cut costs less than a
  fade the screen cannot show.
- The compositor's frame times are counted in a **histogram** that keeps
  no time, and say a percentile as the upper edge of the bucket of the
  time at the lower quantile's rank: never below what was seen. The
  histogram stays the compositor's: it allocates nothing on the frame
  path, which a sample of every value cannot, and no other user must count
  without keeping its values; a second such user moves it into the crate.
- The effect stage's parts are measured by the **upper median** of a
  test's last five passed runs, as `ci/legacy.sh` orders the stage's tests
  and `atomos-xtask`'s test holds equal, until the stage moves to the
  driver.
- `atomos-testd`'s read costs and its probe's connection time, and the
  desktop testkit's frames' work are measurements, and say their
  percentiles and medians by the eighth definition now;
  the image viewer's automatic correction reads a photo's tones by the
  eighth too, found by selection in linear time
  (`Sample::quantile_of_unordered`), as does its noise estimate's median
  of a photo's finest details -- a quarter of a million tones, up to a
  million details, not sorted for a quantile or three.
