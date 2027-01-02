# 0437 — A stage's time for the work it did, and how far its line reaches

**Date:** 2026-12-26
**Question:** The commit stage judges each commit since the base, and the
secrets stage reads each file and version the change wrote (decision 0358 as
amended 2026-12-26, roadmap M0.440). Which level judges such a stage's
processor time? Where a run did more work than any run its level holds, or
less, how far may a line through its levels judge it (the coordinator's
ruling of 2026-12-26 on the review of commitperunit, finding 1)?

**Answer:** **The level for the work: the held runs' times by count, never
falling, and the line through them, reaching five spans of the held counts
beyond the most.**
- Each count's time is the median of its pool, after the isotonic regression
  under absolute deviations.
- Between two counts, the level is read on the line through them.
- Below the fewest count, the level is the fewest's level.
- Above the most count, the level lies on the line through the lowest and the
  highest level, never below the highest. This holds up to five times the
  held counts' span (the most less the fewest) above the most.

| Rule | Commit stage, 1,475 runs that judged commits: slow | Secrets stage, 5,188 runs: slow |
| --- | --- | --- |
| One level | 257 | 343 |
| This rule | 7 | 98 |
| A line fitted to every run (Theil-Sen) | 11 | 215 |

Within the reach, the line catches a run five times as slow in 414 of 417
runs. Beyond the reach, it catches 19 of 31; such runs are kept, said
extrapolated, and not judged.

---

## Input

The input is the gates' logs the lanes keep
(`<lane>-gate-<stage>-<time>-<pid>.log`, and the logs of the build
machines' gate runner before it), from 2026-12-22 00:09 to 2026-12-26 19:49.

Only runs that ended with their own summary are read: `ci/run-all.sh ...
exited 0`, `1` or `2`. A run cut short (exit 75, 143) printed none of its
own.

From each log, two stages' rows are read from the run's own summary table.
That is the log's last such table; the affected stage's tests print fixture
tables earlier in the log, with clocks of "3 min 00 s". Times of a minute or
more are read in seconds.
- **The commit stage:** its row `│ commit/messages passed <clock> <processor>
  of the processor`, where the line under the stage's start says `<N>
  commit(s) of ...`. Runs of a staged change are left out: their time was the
  whole tree's `git status`, which the stage reads no more (M0.440).
- **The secrets stage:** its row `│ secrets/scan passed ...` and its count,
  `<N> file(s) and version(s) since ...`.

The rows are kept beside this record, one history per build VM, in the form
of `stages.tsv` (decision 0358). Each row holds:
1. the log's start;
2. the tier;
3. the tree, `-` (unknown);
4. the clock's seconds;
5. `ok`;
6. the stage;
7. the processor's seconds;
8. its count.

There are 6,663 rows on 17 build VMs, `atomos-build2` to `atomos-build24`
(`atomos-build24` holds one):
- the commit stage has 1,475 runs on 16 VMs, of 1 to 237 commits;
- the secrets stage has 5,188 runs on 17 VMs, of 0 to 41,630 files and
  versions. No run of either stage took a minute.

## Hardware

The input comes from the lanes' build VMs. They are Azure machines of one
kind; the runner said 64 cores of `atomos-build3` on 2026-12-26. They ran the
gates of the commit and the feature tiers among other lanes' work, and their
load is part of what a level holds.

The release tier's runs are not in these logs. Its secrets stage reads every
file, so its count grows with the tree by a little each run. That lies just
above its held counts and within a few spans of them. That this holds there is
an argument from the form of the release tier's counts, not a measurement.

## Method

Each history was replayed in its order. A run is judged by the runs before it
on its machine and in its tier alone, and its kept verdict then enters the
history.

**The rule as built, in the repository.** `atomos_ci::judge::replay` runs
over each history and tier, by the processor's time, as the driver judges a
stage:

```text
cargo test --locked -p atomos-ci --lib judge::tests::the_runs_of_measurement_0437_replayed_say_its_figures
```

That test holds the totals below. A second test,
`the_commit_stage_s_runs_on_a_build_vm_replayed_are_held_to_their_commits`,
holds atomos-build20's commit stage per tier.

`cargo xtask judge --replay <history> <tier>` is not the way to reproduce
these figures. It judges a row by the clock's seconds, as the Python judge's
replay did, so over these histories it gives other figures: the clock's,
which no stage is judged by.

**The rules compared.** A replica of the judge in Python, transcribed from
`crates/atomos-ci/src/judge.rs`, gives the comparisons. It reproduces:
- the held runs;
- the log-space median and spread;
- the floor of 0.1 that these histories pool to, since no stage in them is
  judged by one level;
- the margin;
- slow at twice the level.

For the rule as built, the replica gives the repository's figures above. The
rules compared differ only in the level:
- **One level:** the median of the held runs, whatever their count. This was
  the commit stage's judgement before M0.440.
- **Theil-Sen:** a line fitted to the held runs. Its slope is the median of the
  pairwise slopes of runs of different counts. Its start is the median of each
  run's time less the slope times its count.
- **Levels by count, beyond the held counts:**
  - nothing beyond, kept and not judged, as first built;
  - the line through the two highest levels;
  - the median of the pairwise slopes of the levels;
  - the line through the lowest and the highest level, with its ends at any
    pools;
  - the same line with its ends held to pools of at least 2, 3 or 5 runs.

  In every variant, below the fewest count the fewest's level applies, and
  between two counts the line through them.
- **The reach**, counted two ways:
  - in multiples of the most held count;
  - in spans of the held counts beyond the most.

**Slow, and then slow.** The logs hold no tree, so no run here is slow again.
As a proxy for a failure on the second run of the same tree, a slow run whose
next run on the machine was slow too is counted. Since timejudges (roadmap
M0.436), the gate runs a slow stage again at once.

**Caught.** Every run judged was judged once more at five times its time. The
count is of whether that run was then slow.

## Results

Each cell gives the slow runs, those whose next run was slow too in
brackets, then the runs kept new.

| Rule | Commit stage | Secrets stage |
| --- | --- | --- |
| one level | 257 (128), 185 | 343 (90), 232 |
| Theil-Sen line over the runs | 11 (1), 162 | 215 (51), 210 |
| levels by count, nothing beyond | 5 (1), 346 | 75 (7), 789 |
| levels, beyond on the two highest | 25 (9), 164 | 134 (19), 173 |
| levels, beyond on the median pairwise slope | 8 (1), 160 | 106 (9), 165 |
| levels, beyond on the lowest and highest, any reach | 7 (1), 160 | 98 (10), 169 |
| the same, its ends pools of 3 runs or more | 10 (2), 160 | 112 (12), 169 |
| the same, its ends pools of 5 runs or more | 33 (8), 164 | 160 (27), 177 |
| **lowest and highest, reaching five spans** | **7 (1), 160 and 0 extrapolated** | **98 (10), 169 and 31 extrapolated** |

The lines compared above the held counts, at any reach (runs above the held
counts: slow, and five times as slow caught):

| Line | Commit stage | Secrets stage |
| --- | --- | --- |
| through the two highest levels | 21 of 124, 116 of 124 | 48 of 361, 315 of 361 |
| median pairwise slope of the levels | 3 of 109, 108 of 109 | 21 of 351, 338 of 351 |
| through the lowest and the highest level | 2 of 109, 108 of 109 | 13 of 339, 325 of 339 |
| the same, its ends pools of 3 runs or more | 5 of 111, 110 of 111 | 24 of 350, 334 of 350 |

- **The line through the lowest and the highest level** says the fewest slow
  and catches about as many as any.
- **The line through the two highest levels** is the noisiest: a level of one
  or two runs at the top sets its slope.
- **Holding the ends to pools of several runs** moves the top end down to
  counts seen more often. That flattens the line and says more runs slow. The
  largest counts are seldom seen twice.
- **The widest ends:** noise at an end moves the slope by the noise over the
  span between the ends, so the two ends farthest apart move it least.

Runs above the held counts, by how many spans of them they lie beyond the
most, on the chosen line (runs, slow, five times as slow caught):

| Spans beyond | Commit stage | Secrets stage |
| --- | --- | --- |
| up to 0.25 | 61, 0, 60 | 171, 6, 171 |
| up to 0.5 | 14, 0, 14 | 22, 0, 22 |
| up to 1 | 16, 0, 16 | 37, 4, 37 |
| up to 2 | 11, 1, 11 | 32, 2, 32 |
| up to 3 | 4, 1, 4 | 27, 1, 26 |
| up to 5 | 3, 0, 3 | 19, 0, 18 |
| up to 10 | -- | 16, 0, 13 |
| more, or a span of none | -- | 15, 0, 6 |

Up to five spans, the catch stays at 95 % or more in every row (414 of 417 in
all). Beyond five spans it falls to 13 of 16, then 6 of 15.

Counted from nought instead, up to five times the most held count, the secrets
stage is much the same: 300 of 303 caught, 36 extrapolated. The spans measure
the slope's own error: its error grows with the distance over the span it was
read from. A level whose counts lie close together, as a release tier's do,
therefore reaches as little.

Above the held counts and within the reach, a run is more often slow than
within them:

| Stage | Above, within the reach | Within the held counts |
| --- | --- | --- |
| Commit | 2 of 109 | 5 of 1,129 |
| Secrets | 13 of 308 | 71 of 4,376 |

The runs above are the ones that did new, larger work.

Below the held counts, a run five times as slow is caught in:
- the secrets stage: 299 of 304;
- the commit stage: 14 of 77.

The rule holds such a run to the fewest's level, not to what its own work
would take on the line. A run of few commits five times as slow stays under
twice the fewest's level in 60 of the commit stage's 63 misses, and in all 5
of the secrets stage's. The other 3 took 0.1 s or less: five times 0.05 s is
0.25 s, below the margin's three tenths, decision 0358's grain of a history
kept to a tenth.

Within the held counts, a run five times as slow is caught in:
- the secrets stage: 4,376 of 4,376;
- the commit stage: 917 of 1,129. The rest are runs of a tenth or less under
  the same margin.

The repository's replay over the 34 histories judges 6,663 runs:
- 5,703 ok;
- 492 high;
- 105 slow;
- 3 moved;
- 360 new: 329 with too few runs before, and 31 beyond the reach.

Per history:

| VM | commit tier | feature tier |
| --- | --- | --- |
| atomos-build2 | 226: 196 ok, 17 high, 2 slow, 11 new | 170: 146 ok, 9 high, 4 slow, 11 new |
| atomos-build3 | 228: 203 ok, 14 high, 11 new | 161: 136 ok, 8 high, 7 slow, 10 new |
| atomos-build5 | 264: 231 ok, 18 high, 3 slow, 12 new | 155: 135 ok, 7 high, 1 slow, 12 new |
| atomos-build7 | 136: 111 ok, 11 high, 2 slow, 12 new | 81: 62 ok, 8 high, 1 slow, 10 new |
| atomos-build8 | 204: 172 ok, 17 high, 5 slow, 10 new | 130: 107 ok, 6 high, 2 slow, 1 moved, 14 new |
| atomos-build10 | 383: 337 ok, 27 high, 7 slow, 12 new | 197: 170 ok, 13 high, 2 slow, 12 new |
| atomos-build11 | 357: 314 ok, 27 high, 5 slow, 11 new | 167: 131 ok, 18 high, 6 slow, 12 new |
| atomos-build12 | 303: 265 ok, 23 high, 3 slow, 12 new | 134: 115 ok, 7 high, 1 slow, 11 new |
| atomos-build13 | 226: 198 ok, 13 high, 5 slow, 10 new | 142: 121 ok, 8 high, 3 slow, 10 new |
| atomos-build14 | 343: 306 ok, 24 high, 3 slow, 10 new | 199: 177 ok, 9 high, 2 slow, 11 new |
| atomos-build15 | 323: 278 ok, 30 high, 3 slow, 12 new | 193: 172 ok, 9 high, 1 slow, 11 new |
| atomos-build16 | 154: 120 ok, 18 high, 4 slow, 12 new | 53: 40 ok, 2 high, 1 slow, 10 new |
| atomos-build18 | 298: 262 ok, 20 high, 6 slow, 10 new | 183: 155 ok, 14 high, 4 slow, 10 new |
| atomos-build19 | 253: 213 ok, 21 high, 4 slow, 1 moved, 14 new | 155: 130 ok, 12 high, 2 slow, 11 new |
| atomos-build20 | 294: 243 ok, 30 high, 6 slow, 1 moved, 14 new | 135: 101 ok, 19 high, 4 slow, 11 new |
| atomos-build21 | 273: 236 ok, 23 high, 4 slow, 10 new | 142: 120 ok, 10 high, 2 slow, 10 new |
| atomos-build24 | -- | 1: 1 new |

## Conclusion

- **The rule.** A stage whose work is the change's size is judged by its
  levels by count.
  - **Above the most held count**, the line through its lowest and its
    highest level judges it, never below the highest. Of the lines measured,
    it says the fewest slow and catches as many as any.
  - **Below the fewest held count**, the fewest's level judges it. That level
    is a bound: it is not what the run's own work would take.
- **The reach.** The line reaches five spans of the held counts beyond the
  most: up to there it caught 414 of 417 runs five times as slow. Beyond that
  the catch falls to 19 of 31, and such a run is kept, said extrapolated and
  judged by nothing.
- **The release tier.** The release tier's secrets stage grows by a little
  each run, so it lies within its reach and is judged like every other stage.
  This is argued, not measured here.
- **Slow, then slow again.** Before this rule, a secrets run that was slow was
  slow again on the machine's next run in 7 of 75 cases. Under it, that is 10
  of 98; for the commit stage it is 1 of 7.

Check this again when:
- the stages' work changes;
- a machine of another kind joins the gates;
- the release tier's runs are kept.
