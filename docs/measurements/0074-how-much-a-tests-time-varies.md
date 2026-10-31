# 0074 — How much an acceptance test's time varies on one machine

**Date:** 2026-10-31
**Question:** Q-269 asks for no fixed time limit and no line beside a test:
each test's time held to what it took before on the machine it runs on, a
real outlier failing the run. How far does a test's time stray on its own,
what of that is noise and what was a change made on purpose, and where does
a rule that fails a run then sit?
**Answer:** **About a tenth, and a test that strays further has always
grown on purpose.** In the logarithm of their times, the merge tier's tests
lie about 0.1 from their own medians (a robust standard deviation, pooled
across every test); no passing run ever took more than 2.1 times its test's
median. Held to six spreads above its level and a minute, with the level
moving where three runs agree on another, the rule `ci/judge-times.py` holds
would have failed 4 of the 127 merge runs this machine kept, and none of the
testkit's 88.

---

## Input

`target/test-times/acceptance-atomos-cli-qemu.tsv` and
`acceptance-atomos-testkit-qemu.tsv` of this build machine, from round 14's
A1 on: every acceptance test's time of every run, its tier and how it came
out -- 1,975 passing runs of 25 tests in the merge tier, and 425 of 5.

## Method

`python3 -I ci/judge-times.py --replay <history> merge`: every run judged in
order as it would have been then, with the history before it alone.

- Pooled first, a test's time against its own median over every run and every
  test: the logarithm's robust spread (1.4826 times the median absolute
  deviation) is 0.095 -- a tenth, either way, is the noise.
- Against a run-wide factor -- every test's ratio to its median, a run's
  median of them -- to see whether a slow run is a slow machine: it stays
  near 1.0 in every run, so that a test that strays strays alone. The rule
  does without it.
- A rule of a test's median and spread alone (3.5 spreads, a quarter and a
  minute over) would have failed 24 of 127 runs: most of what it found was a
  test that had grown on purpose -- more variants, more claims -- and stayed
  grown, failed run after run until its median moved.

## Results

| Rule | Runs judged | Said | Failed | Runs failed |
| --- | --- | --- | --- | --- |
| median and spread, 3.5 | 1,848 | -- | 30 | 24 of 127 |
| median and spread, 5 | 1,850 | -- | 13 | 12 of 127 |
| level that moves, 6 and a minute | 1,975 | 29 above, 1 moved | 5 | 4 of 127 |

What the last would have failed: a test five runs old that took 238 s
against 177; `a_pairwise_variant_holds_every_claim_it_makes` twice, when it
grew from 176 s to 247 s with the variants it was given, before its level
moved to the new time on the third run; and one run in which two tests took
526 s against 380 and 422 against 287 -- a third more than ever, at once.

## Conclusion

What the rule fails is what nobody meant, or something new in a test that is
then its new time: a test that grows on purpose fails at most twice, and says
why with its level, its spread and how far it is. Q-286 says how, and asks
whether the owner wants it so.
