# 0482 -- The runs a median held to its bound needs

**Date:** 2026-12-28
**Question:** CONTRIBUTING §5d rule 45 held runs to a bound -- the archive
reader's shares of speed, the hardware harness's memory of an app's starts
-- by a sign test of their median: from fifteen runs on, after each, the
binomial 99 % interval of the median, a run more while it held the bound,
up to forty-five, whose median decided. Decision 0343's confidence
sequence judges a quantile against a budget at whatever count a run stops.
How often does each rule decide wrongly when it is looked at after every
run, how many runs does each need -- where the sign test needed fifteen,
and at a median 2, 5 and 10 % within its bound -- and what ends a
comparison that stays undecided? Does the sequence cost more than twice
the runs in the common case, the bound the coordinator's ruling of
2026-12-27 set for replacing the sign test?
**Answer:** **The sequence keeps its promise and the sign test did not; in
the common case it needs fewer runs, on average never more than 1.37
times as many anywhere, and its verdicts are right as often.** At the
bound itself the sign test's looks decided wrongly in 1.51 % of
comparisons a side, three times one look's half a per cent; the sequence
in 0.19 %. Every run on one side of the bound decides at ten runs where
the sign test took fifteen; with one run on the other side at fifteen at
the latest, with two at nineteen. Between, where a run lies within the
bound with a probability of 0.7 to 0.85, the sequence takes 23 to 41
runs on average where the sign test took 18 to 34, decides fewer
comparisons itself and leaves more to the median at the most -- and its
verdict, decided or judged by the median, is right as often as the sign
test's to a tenth of a per cent. A comparison still undecided at
forty-five runs is judged by its median and said undecided. The sign
test went (decision 0343's amendment of 2026-12-28).

## How it was measured

Both rules depend on the runs only through how many of them lie at or
below the bound: the sign test's interval leaves the bound where enough
order statistics lie on one side, and the sequence's evidence is a
function of that count alone. So each rule's ending is worked exactly,
not sampled, over the probability `p` that a run lies at or below the
bound: the distribution of that count after each run, the counts a rule
decides at taken out (the test `the_runs_a_median_held_to_its_bound_needs`
of `atomos-statistics`' `tests/sequential.rs`, ignored, a measurement;
`sign_test_decided` writes the sign test out in exact integers, the
sequence is `BudgetSequence::median_of_runs` itself). The exact figures are
held to a Monte Carlo simulation of 4,000 seeded comparisons by the test
`the_runs_characteristic_is_the_simulated_one_and_keeps_its_promise`.
The counts of runs at an effect are simulated: 2,000 seeded comparisons a
scenario, each run's value log-normal about a median 2, 5 or 10 % below
the bound, its spread 5 % (a quiet machine) or 10 % (a share held to one
processor under load: measurement 0343, item 8, quartiles 122 % and 138 %
about 130 %). Run on atomos-build19, 2026-12-28, in the release profile:
`cargo test --locked --release -p atomos-statistics --test sequential --
--ignored --nocapture the_runs_a_median`.

## Exactly, over the share of runs within the bound

Decided within / above, judged by the median at forty-five within /
above, in per cent of comparisons, and the mean count of runs:

| `p` | sign test: decided | by median | runs | sequence: decided | by median | runs |
|---|---|---|---|---|---|---|
| 0.50 | 1.51 / 1.51 | 48.5 / 48.5 | 44.4 | 0.19 / 0.19 | 49.8 / 49.8 | 44.9 |
| 0.55 | 5.50 / 0.34 | 69.5 / 24.6 | 44.0 | 0.73 / 0.05 | 74.3 / 24.9 | 44.8 |
| 0.60 | 15.91 / 0.06 | 75.4 / 8.6 | 42.4 | 2.67 / 0.01 | 88.7 / 8.6 | 44.5 |
| 0.65 | 35.74 / 0.01 | 62.3 / 1.9 | 39.0 | 8.74 / 0.00 | 89.3 / 1.9 | 43.5 |
| 0.70 | 62.10 / 0.00 | 37.7 / 0.2 | 33.9 | 23.43 / 0.00 | 76.3 / 0.2 | 41.2 |
| 0.75 | 85.00 / 0.00 | 15.0 / 0.0 | 27.7 | 48.85 / 0.00 | 51.1 / 0.0 | 36.8 |
| 0.80 | 96.74 / 0.00 | 3.3 / 0.0 | 22.2 | 77.30 / 0.00 | 22.7 / 0.0 | 30.4 |
| 0.85 | 99.73 / 0.00 | 0.3 / 0.0 | 18.3 | 95.03 / 0.00 | 5.0 / 0.0 | 23.3 |
| 0.90 | 100.00 / 0.00 | 0.0 / 0.0 | 16.1 | 99.71 / 0.00 | 0.3 / 0.0 | 17.2 |
| 0.95 | 100.00 / 0.00 | 0.0 / 0.0 | 15.1 | 100.00 / 0.00 | 0.0 / 0.0 | 13.0 |
| 0.99 | 100.00 / 0.00 | 0.0 / 0.0 | 15.0 | 100.00 / 0.00 | 0.0 / 0.0 | 10.5 |
| 1.00 | 100.00 / 0.00 | 0.0 / 0.0 | 15.0 | 100.00 / 0.00 | 0.0 / 0.0 | 10.0 |

At `p` = 0.5 the bound is the median itself, the boundary of both
hypotheses, where every decision is an error: the sign test decided
3.0 % of comparisons, the sequence 0.38 %. For `p` above a half the right
verdict is within: the sign test reached it, decided or by the median, in
75.05 % of comparisons at 0.55 and 91.35 % at 0.6, the sequence in 75.06 %
and 91.35 %; from 0.65 on both in more than 98 %. Where they differ is in
what is called decided: near the bound the sequence decides fewer
comparisons itself and leaves them to the median, said undecided. Its
mean count of runs is at most 1.37 times the sign test's (at 0.8: 30.4
runs against 22.2), and below it from 0.95 on.

## By simulation, at an effect

Runs (mean / median / 90th percentile), the sequence also without a most
(to 1,000 runs), and the comparisons of 2,000 decided within by each:

| spread, effect | sign test | sequence | sequence, no most | decided within: sign test, sequence |
|---|---|---|---|---|
| 5 %, 2 % | 38.7 / 45.0 / 45.0 | 43.6 / 45.0 / 45.0 | 130.3 / 122.0 / 224.0 | 774, 192 |
| 5 %, 5 % | 18.6 / 15.0 / 26.0 | 23.7 / 23.0 / 42.0 | 24.2 / 23.0 / 42.0 | 1989, 1883 |
| 5 %, 10 % | 15.0 / 15.0 / 15.0 | 10.9 / 10.0 / 15.0 | 10.9 / 10.0 / 15.0 | 2000, 2000 |
| 10 %, 2 % | 43.2 / 45.0 / 45.0 | 44.6 / 45.0 / 45.0 | 493.9 / 464.0 / 884.3 | 217, 31 |
| 10 %, 5 % | 34.7 / 39.0 / 45.0 | 41.6 / 45.0 / 45.0 | 83.4 / 74.0 / 148.0 | 1188, 398 |
| 10 %, 10 % | 17.9 / 15.0 / 24.0 | 22.4 / 19.0 / 39.0 | 22.8 / 19.0 / 39.0 | 1993, 1916 |

A median 10 % within its bound in a spread of 5 % -- the common case, a
budget kept with room -- decides at ten runs at the median, where the sign
test took fifteen; in a spread of 10 % the sequence takes 22.4 runs on
average against 17.9. A median 5 % within its bound in a spread of 10 %
is decided within by the sequence in 398 of 2,000 comparisons and by the
sign test in 1,188; the rest of both reach the most and are judged by
their median. Deciding those would take the sequence 83 runs on average
and 148 at the 90th percentile; a median 2 % within its bound, hundreds.

## What follows

- Rule 45's runs are judged by the sequence at their median and 99 %
  (`atomos_statistics::BudgetSequence::median_of_runs`): the hardware
  harness's `app-memory` claim and the archive reader's shares and their
  breakers. The sign test and its module, `atomos-frametrace`'s
  `statistics`, are gone (decision 0343, amended 2026-12-28).
- The most stays forty-five (`MOST_RUNS`). A comparison undecided there
  is judged by its median and says so, "undecided at the most runs,
  judged by its median", never as proven -- as the sign test's median
  decided, but said as what it is. To decide every comparison near the
  bound the sequence would need hundreds of runs (the table's last
  column), which no gate takes.
- Ten runs (`FEWEST_RUNS`) are the fewest that decide: a run or two a load
  moved to the other side never decide either way, which the sign test's
  first look at fifteen was there to ensure.
