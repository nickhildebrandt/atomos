# 0471 -- the forensics of atomos's own testing and landing, 2026-12-21 to 2026-12-27

**Date:** 2026-12-27
**Question:** Where does a finished block's time go between its last line
of code and develop, how often is stage 2 red and by whose cause, how many
of the green proofs prove the tree that lands, and what size of batch and
which queue would land the week's inflow -- the evidence the owner's words
of 2026-12-27 19:53 ("checks as strong as possible and quick landings, by
written processes without exceptions made by hand") and decision
[0424](../decisions/0424-how-a-change-lands.md) rest on?
**Answer:** **Waiting, not proving: a finished block proved itself in a
median 1.7 hours and then waited 41.5 hours for develop, 87 % of its time
after its code was final; and of 1,285 green lane proofs, 18 proved a tree
that reached develop as it was.** Stage 2 was green in 25 % of judged runs,
flat all week; a third to a half of the red runs were red only by causes
several lanes shared, and about one run in five of a good tree was red by
chance tests alone. Nothing bound a landing to a verdict of the landed
tree.

Relates to: decisions [0059](../decisions/0059-the-test-strategy.md),
[0200](../decisions/0200-the-ci-in-rust.md),
[0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md)
§9, [0358](../decisions/0358-what-stops-a-landing.md) and
[0424](../decisions/0424-how-a-change-lands.md); the owner's
D-20261225-0439 and the coordinator's D-20261226-1633.

---

## What was measured

Every stage run the pipeline recorded in the week (14,159), every gate log
(20,592), every job's events from 2026-12-23 (207,969 job ends), the test
lines of 1,836 `affected` jobs, 1,233 lanes' histories and develop's 338
moves. The scripts and tables are the study's (landingdata), kept with the
coordination's records outside the repository.

## Results

1. **From the last line of code to develop:** proving 1.7 h (median);
   waiting after the hand-over 41.5 h (Kaplan-Meier, with the lanes still
   waiting; 6 to 60 h by the day of the hand-over). 87 % of a landed
   block's time after its code was final was waiting.
2. **Stage 2** is green in 25 % of judged runs, flat all week. Of the red
   runs of 2026-12-23 to 2026-12-27, 33 to 48 % are red only by signatures
   several lanes share (566 to 882 VM-hours a week, by the cut), and about
   40 % carry the lane's own.
3. **Proofs that proved what landed:** of 1,285 green block-lane stage-2
   runs, 18 proved a commit that reached develop as it was.
4. **Shared files:** every landing changed files outside `crates/` and
   shared a file with 99 % of the waiting blocks; a landing changed a
   median 590 files; 95 % of blocks edit the roadmap.
5. **Coverage** costs at least 55 % of the jobs' processor time, makes the
   most shared reds and repeats `affected`'s tests; the `affected` job is
   the critical path of 97 % of green runs.
6. **Chance reds:** 14 tests fail by chance at 1 % or more, 32 at 0.5 % or
   more (Wilson intervals in the study's table); together about one stage 2
   in five of a good tree. The large waves were a night of full disks
   (about 3,000 test failures in 10 runs) and base reds carried for 36 to
   104 hours.
7. **Batches and queues:** the best batch size follows the per-block fault
   rate (16 to 32 at 2 %, 8 at 5 %, 4 at 10 %); a serial queue of one-hour
   runs at the week's red rate lands 35 to 65 blocks a day against an
   inflow of about 160.

## Method and limits

Signatures are grouped by their spread over lanes, with the cut's
sensitivity said; waiting is estimated with censoring for the lanes still
waiting; bases are read from the gate records. Job events exist only from
2026-12-23. Per-test durations, ejections and QA's train runs are not in
the records (00-landingrecords builds them).
