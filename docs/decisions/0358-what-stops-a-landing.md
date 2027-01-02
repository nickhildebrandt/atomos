# 0358 -- What stops a landing: the change's own lines, ~~a slowness seen twice~~ a slowness the change brings, a chance red on a list with an end

**Date:** 2026-12-25 · **Status:** amended; accepted: the three rules the owner's
decisions of 2026-12-25 (04:39, D-20261225-0439, D-20261225-0439-2,
D-20261225-0439-3); a fourth -- new work waits while blocks wait to land --
declined by the same answer, new work goes on however many blocks wait;
the mechanism, the numbers it is held to and what it replaces the lane's
(landingrules, roadmap M0.411); on the review of the block, the
coordinator's rulings of 2026-12-25 -- a slow test or stage run again at
once on the same tree by the gate itself, and a gap's row a landing
touches said, lowered after the daily run; **amended 2026-12-28** by
decision 0427: rule 3's slowness seen twice judged by 0424's point 4
alone · **Amends:**
[0200](0200-the-ci-in-rust.md) (the judge's six spreads and a
minute, which no longer fail a run),
[0259](0259-the-test-strategy-requirements-traced-designed-judged.md) §9 (the quarantine's
proof and its bound) · **Amended by:**
[0424](0424-how-a-change-lands.md), 2026-12-28 (rule 3's consequence,
rule 4's past-day stop narrowed, the list honoured through the
landing's verdict, point 2's daily coverage in the tier after the
landing); [0427](0427-quality-assurance-and-integration-as-one-whole.md),
2026-12-28 (rule 3: a test seen slow twice is judged by 0424's point 4
alone); [0438](0438-landing-until-1-0.md), 2026-12-29 (until 1.0,
coverage and the rest proven on `develop` after a landing; a long red
lands with a landed row of the list, the kind 0424 calls `time` among
them, which past its last day fails every gate -- as amended 2027-01-01,
D-20270101-1519, its record the coordination's list of open reds, a
landed row only where the coordinator rules) · **Paragraphs:** §7, §7a rule 15, §10 ·
[`docs/ci.md`](../ci.md#what-stops-a-landing) · requirements REQ-CI-778
to REQ-CI-781

> **Amended 2026-12-28** ([decision 0424](0424-how-a-change-lands.md),
> the coordinator's under the owner's D-20261227-1953-6; the coordinator's
> D-20261226-1633): **what stops a landing is one verdict over the
> landing's runs.** The title's "a slowness seen twice" and rule 3's
> consequence are ended by D-20261226-1633 and made a rule by 0424 point
> 4: rule 3's *definition* of a slowness stands (more than twice its level
> in two runs of one tree); a red by time alone lands with a row of kind
> `time` on `ci/quarantine.tsv` only where develop's own record shows the
> test slow as well, and a slowdown the change alone brings is a red by
> function of that change (01-redcourse builds the record and the kinds).
> Rule 4's list is the one list a landing tolerates, honoured through the
> landing's verdict (`cargo xtask ci land-verdict`, roadmap M0.539): a run
> whose every failure its run classified exits 2, and lands; past its last
> day a row holds only the landings that change the test program's own
> crate -- never its owner's mend, never a revert -- and is never
> extended (0424 point 5; 01-redcourse). Point 2's daily run of the whole
> tree's coverage moves into the tier after the landing, `after-landing`,
> which runs at every move of develop (02-posttier), not a timer on the
> release VM.

> **Amended 2026-12-25** (the coordinator's brief timejudges, roadmap
> M0.436; train F's report of the same day): **below a second, a margin in
> seconds.** Rule 3's "more
> than twice its level, whatever its spread" held a job far below a
> second to a few tenths: train F's runs of its commit stage, one tree
> each, took 0.4 s to 0.8 s of the processor against a level of 0.2 s --
> +0.4 of their own spreads, no slowness of theirs -- and seven failed
> `slow-again`, each by a second run that was measured, the gate's run
> again at once. A time kept in tenths, a job's start and the moment's load
> add a number of seconds, not a share of the level. So a run is more than
> twice its level only where it is also more than its **margin** above
> it: three of the spreads of its level's runs in seconds, never below the
> tenth a history writes a time in, and never above a second. A run more
> than twice a level of a second or more lies more than a second above
> it, so that from a second on the rule stands as written -- twice its
> level, whatever its spread; the owner's words, "only where it takes
> more than twice as long in two runs", hold everywhere, since the margin
> only ever adds a condition to a failure. This is no fixed margin in
> seconds (Alternatives): it is each job's own spread, and decides only
> where twice the level is less than a second. A run that fails says it
> in words that cannot be read as a lack of history: "more than twice its
> level [and its margin above it] in two runs of this tree on this
> machine"; a job with fewer than five runs on the machine since its level
> was set -- a fresh machine, or a level just moved -- is held to none: the
> run is kept, said `new`, and fails nothing. Not settled by
> this: a stage whose work is the change's size -- the commit stage judges
> each commit of the change -- is held to one level whatever the
> number of commits: its own block is roadmap M0.440 (00-commitperunit,
> the coordinator's ruling of 2026-12-25), before the next train's gate.

> **Amended 2026-12-26** (the coordinator's brief commitperunit, roadmap
> M0.440): **a stage whose work is the change's size is judged for that
> work.** The commit stage judges each commit since the base and the
> secrets stage reads each file and version the change wrote, so a train
> of a hundred commits does a hundred times a lane's work. Such a stage
> keeps how many units it did beside its times (an eighth field of
> `stages.tsv`), and rule 3 holds it to its level *for that work*: the
> times its held runs took at each count they did, never falling as the
> work grows (the isotonic regression under absolute deviations), read
> between two counts on the line through them -- a fixed start and a time
> per unit. More than twice that level in two runs of one tree fails, the
> owner's rule for the same work -- twice the stage's time for that work,
> which with a fixed start is more than twice its time per unit. A run of
> less work than its level's runs did is held to the fewest's level -- less
> work never takes more time -- and one of more to the line through its
> lowest and its highest level, never below the highest, up to five spans
> of its held counts (the most less the fewest) above the most; beyond
> that the line is extrapolated too far to
> judge by, and the run is kept, said `new` and judged by nothing, as a
> fresh machine's run is (the coordinator's ruling of 2026-12-26 on the
> review of commitperunit, finding 1; [measurement
> 0437](../measurements/0437-a-stage-s-time-for-its-work.md)). The cause
> the brief named was also not the whole: of the 43 slow-again verdicts of the commit stage in M0.436's replay, every one
> matched to its gate's log (30) was a run that judged no commit but a
> staged change, whose time was the whole working tree's `git status`
> (1.9 s of the processor on a tree a build VM was just given, measured
> 2026-12-26) against levels of runs that judged commits; the stage now
> reads only the language lists' state of the tree, 0.06 s. Replayed over
> the gates' logs of 2026-12-22 to 26 (measurement 0437), the commit stage's
> 1,475 runs of commits on sixteen build VMs were slow 257 times by one
> level and 7 by the level for their work; the secrets stage's 5,188 runs
> 343 and 98 times.

> **Amended 2026-12-27** (the coordinator's brief docsworksized and its
> ruling of 2026-12-28 on the block's review, roadmap M0.532): **the docs
> stage stays under its one level, and is no longer three times as dear.**
> On 2026-12-27 the stage took 12 s to 15 s of the processor on every base
> since develop's landing of the day before, against levels of 4 s to 5 s,
> and failed docs-only blocks by this rule alone. The brief read that as a
> stage whose work grows with the tree, to be judged for the megabytes it
> read as the commit and secrets stages are for theirs. It is not: over
> 4,524 stage-1 logs of 2026-12-23 to 27 the bytes, the Rust bytes and the
> files of the tree explain under a tenth of the stage's spread within one
> set of its rules (R² 0.01 to 0.09); two rules that read every Rust
> file's tokens, added on 2026-12-26 and 27, made it three times as dear.
> They are the lint stage's now, which lexes those tokens once for all its
> rules, and the stage took 5.5 s to 6.4 s again, under twice its levels.
> A count of megabytes would have hidden the slowness itself: the tree
> grows with every landing, so the next base's run lies above every count
> a machine holds -- beyond five spans of them, or of none where its
> twenty runs read one tree, `new` and judged by nothing -- and a rule
> three times as dear on that base, as on 2026-12-26, would have set the
> level the next runs are held to. Replayed through the judge over 4,582
> stage-1 runs on 17 machines, the count said 72 runs `slow` where the one
> level said 141, and neither failed a run there -- but the replay pools
> each machine's runs of every slot, where the gates keep a history for
> each slot, so it compares the two and gives no gate's verdict: the gates
> did refuse firmwarerecord's and languagerecord's blocks.

> **Amended 2026-12-29** (block posttier, roadmap M0.602; the
> coordinator's ruling of 2026-12-29 on its review): **the daily run is
> the after-landing tier.** Point 2's scheduled job `coverage` and every
> "daily run" below are the driver's tier `after-landing`, run on each
> move of `develop` rather than every 24 hours: the whole tree's
> coverage over the newest `develop` in a fresh tree, its gaps lowered
> from that run's measure into the run's directory
> (`ATOMOS_COVERAGE_GAPS=lower`) and a loss failed with its file named,
> said in the attention file with the lanes that touched it and the
> run's log, within a wall of 90 minutes; a run past its wall is cut,
> said, and never the start of the next range
> ([`docs/ci.md`](../ci.md#scheduled-jobs), "Scheduled jobs").

> **Amended 2026-12-31** (the coordinator's ruling on row ec8433eb1b):
> **the secrets stage is held per unit above the most its runs did, and
> its level never moves past twice by itself.** Its cost is a start and a
> time for each file and version it reads -- on atomos-build21's runs of
> 2026-12-30 and 31 about 0.4 s and 1.8 ms; the line's cuts 3 and 4 on
> atomos-build20 took 7.4 s for 4,369 and 13.0 s for 9,476 -- but above the
> most its held runs did, its level lay on the line through its lowest and
> its highest level, flat where a machine's runs before were a lane's: cut
> 4 was held to 5.4 s and failed, and two such runs moved the level to
> 13.5 s, a cut's, which the next small change was held to. Above the most,
> its level now lies on the steeper of that line and its held runs' own
> time a unit, the median of the slopes between every two of them that did
> different work (Sen's estimator), so that a cut is held to what its files
> take; within the held counts its levels stay as amended on 2026-12-26.
> Judging the time beyond the start per file instead was measured and
> refused: over measurement 0437's histories it said 1,878 runs slow where
> the levels say 98, the start's own noise, 1.5 to 5 s, read as a time a
> file; the levels with the steeper line above the most say as many as
> before, and one level fewer moved, by runs more than twice it. More than
> twice the level in two runs of one tree fails, the owner's rule
> unchanged: a scan 2.2 times as slow a file is slow, and slow again on its
> second run, at the most its runs did and at a cut's size, on every tree.
> As the start is in the time, a scan twice as slow a file is more than
> twice its level only where its files take about five times its start --
> about 1,100 files and versions on atomos-build21's figures -- so a lane's
> change of a few hundred cannot show it, and the next cut does. Three
> runs more than twice the level, agreeing, never move it: a slower scan
> stays slow at every run. A rise that is wanted -- a rule the scan is given
> -- comes in one way, a line of the repository reviewed as any change is:
> the time a file the scan is to take and why, the secrets stage's
> `accepted` (`Stage::counted`, `crates/atomos-ci/src/model.rs`), beneath
> which no level lies, never a history left behind or deleted. The commit
> stage is held as before.

## Context

Blocks waited for landing longer than they took to build
(the coordinator's measurement of 2026-12-24 and 2026-12-25). Three causes
stood out, each a gate failing a block for something the block did not
do:

1. **Coverage judged the whole tree.** The coverage stage held every
   file's uncovered lines to its row of `ci/coverage-gaps.tsv`. A file
   whose count rose by a line another block left, or by one a test reached
   by chance in the run before, failed every block whose scope held it,
   whether it touched the file or not; the block that went red was the
   next to land, not the one that lost the line.
2. **One slow run failed the run.** A test's time was failed at six
   spreads and a minute above its level, from one run, on a machine
   twenty gates shared. A loaded host made a block red that had not
   changed the test.
3. **Chance reds had five lists.** The quarantine (decision 0259 §9), the
   coordinator's prose list of known flakes, a list of known failures,
   `known-defects.tsv` and each lane's "Foreign reds" section all named
   reds a gate should not count, each by its own rule and none with an
   end. And the quarantine's own proof read two capture names, not a tree
   without the change, and its security rule read a table header no page
   of the specification has, so it refused every test outside its closed
   set.

## Decision

1. **A landing judges its own lines** (D-20261225-0439). In stage 2, the
   coverage stage judges every line the change adds or alters against its
   base (`git diff --unified=0 --find-renames` from the base the driver
   names, `ATOMOS_AFFECTED_BASE`, and every line of a file not yet
   tracked): each line that the host's measure counts is covered, or
   granted by `ci/coverage-exceptions.tsv` -- a whole file or the lines
   its `lines:` names -- or by `ci/coverage-machines.tsv` where only the
   host's tests ran. A row of `ci/coverage-gaps.tsv` is no grant to a
   change's line: the list is the whole tree's debt, not a licence to add
   to it. No row of the gaps stops a landing: one of a file the change
   touches, short by fewer lines than it allows, is said (unless a test
   reaches the file by its timing), and lowered after the daily run from
   that run's measure (`ATOMOS_COVERAGE_GAPS=write`) -- what the host's
   tests measured of a file at a landing is no whole count, and a row
   lowered by a line another block's test or a test's timing reached
   would fail the daily run as a loss, the first cause again. A source of the
   change no program held is named; a measure of no file fails. The lists
   themselves are held in every scope: one missing or not read, a core of
   no file, a core path on a list, a file on two, a row of the exceptions
   or the machines naming no file fail. The exceptions stay the owner's
   grants.
2. **The whole tree is judged after the landing**, by the stage named
   alone and by stage 3: the scheduled job `coverage` runs `cargo xtask
   ci coverage` over the newest `develop` every 24 hours on the release
   VM (`atomos-build4`), and stage 3 does at each run. The job runs in a
   checkout of its own, brought to the newest `develop` before each run,
   and its unit reports a red run to the coordinator with the files it
   names (`docs/ci.md`, "Scheduled jobs"; the coordinator's to install). A
   loss -- a file short of more lines than its row allows, or short and
   on no list -- is a failure there, named with its file, and is
   reported, not hidden; it gets an owner and is mended within a day. A
   row short by fewer than it allows is a gain, said there and lowered
   from that run's measure by the coordinator, never a failure -- else
   every landing that covered a line would turn the daily run red.
3. ~~**Slowness stops a landing only when seen twice** (D-20261225-0439-2).~~
   **Amended 2026-12-28** (D-20261226-1633; [decision 0424](0424-how-a-change-lands.md)
   point 4): what follows defines a slowness; whether it stops a landing
   is 0424's -- never by itself, a red by function where the change alone
   brings it.
   A test more than twice its level (its time above `2 x level`, by the
   logarithm, never at it, whatever its spread) is said, `slow`; a second
   run **of the same tree** above twice its level fails, `slow-again` --
   judged before three runs that agree move the level, so that a slowness
   seen twice is never taken for the test's new level. The second run is
   the gate's own: a stage that compiles nothing, `slow` in a run whose
   jobs all passed, the driver runs again at once on the same tree, and an
   acceptance test so its stage (`acceptance_again`), each judged with the
   first run kept before it, both times said -- since nothing else runs a
   tree twice on the same host and tier, a lane's stage 2 and the landing's
   run keeping different histories. A tree is git's name
   of the working tree the run gated (`git write-tree` of a copy of the
   index with every file added), which the driver gives the stages as
   `ATOMOS_CI_TREE` and the history keeps in its third column; a run
   outside the driver keeps `-`, which never counts as the same tree. A
   level stays per host -- each machine keeps its own history -- and per
   tier; per features too, since a test program is built with one
   feature set (`atomos_ci::suites`). A level moved by three runs that
   agree is said as before. An absolute deadline of a security or
   real-time property is a claim of a test, not a duration the judge
   reads, and stays as it is; so does stage 1's bound of processor time
   (`ci/stage-one.tsv`), a budget of the stage, not a test's level.
   **Amended 2026-12-28** by [decision 0427](0427-quality-assurance-and-integration-as-one-whole.md),
   its points 10 (a) and 13: a test seen slow twice is judged by
   [decision 0424](0424-how-a-change-lands.md)'s point 4 alone, with
   `ci/quarantine.tsv`'s `time` row its one list; a slowdown the change
   alone brings is a red by function and never lands.
4. **Chance reds go on one list with an end** (D-20261225-0439-3).
   `ci/quarantine.tsv` is that list, and no other: a row names the test
   (crate, program, name, the failure's signature), the evidence that it
   is chance (`failed:` and `runs:` under one `condition:`, `captured:`
   the commit the proof ran on and two runs of it that differ in
   outcome), its owner, the day it entered and its last day -- exactly
   seven days later. A listed test that fails is run again, five times
   in all, and named: its job is quarantined and the run exits 2, never
   0, so that it is never counted silently green. ~~Past its last day
   the row stops landings again (C-LISTS-1's debt).~~ **Amended
   2026-12-28** ([decision 0424](0424-how-a-change-lands.md) point 5):
   past its last day the row holds the landings that change the test
   program's own crate, never its owner's mend nor a revert, and no
   others. **A test of a security property can never be on it**: its
   registry class refuses it -- a guarded crate's, program's or module's
   (C-QUARANTINE-2's closed set) unless its trace names only
   requirements outside security, and any other test whose trace names a
   requirement ~~of the quality `security`~~ *(amended 2027-01-01, the
   coordinator's rulings on archreview-r139 R139-6 and on norms-r15's
   spec-1 (c), D-20261230-1133-10; block neverleftout: whose tests are
   never left out, one predicate, REQ-CI-6277 -- its quality key
   security's or the owner's `integrity`, or its area one of
   `KEPT_AREAS`, as the predicate reads 0259 §9's list and §6's floor)*
   or an id of `REQ-SEC-`/`STD-SEC-` -- and a test whose trace is not
   found or not read whole, since a class unread may be security's. The
   type the driver judges with, `Admitted`, is built only by that
   refusal (`quarantine::admit`), so no row reaches the verdict past it.
   **An entry needs proof on a tree without the change**: the driver
   honours a row only where its proof's commit is of the base's history,
   which no change's own commit is.

## What it replaces

- `ci/coverage.py`, the whole-tree judge of every landing: ported to
  `atomos_ci::coverage` (the scopes) and
  `atomos_conformance::coverage` (the lists and the test code's lines),
  and deleted.
- The judge's failure at six spreads and a minute: gone; the six-spread
  margin, never reached by a run under twice its level, is not kept.
- The history's `commit` column (a short hash of HEAD, which two runs of
  one uncommitted tree shared with every other tree on that commit): the
  tree's name. No history is migrated ([decision 0082](0082-no-compatibility-before-1-0.md)): a row of before
  names a commit where a tree is read, which matches no tree, so that an
  old slow run never makes a new one `slow-again`.
- The other lists of chance reds -- outside this repository, the
  coordinator's to fold into the one table (the lane's report names
  each).

`ci/flakes.py`, which hunts flaky tests in stage 3, stays: it finds
candidates for the list, it is not one.

## Consequences

- A block is held to what it wrote; the whole tree's coverage is held a
  day later, by the job that runs on `develop`, whose failure names the
  file and is mended by its owner within the day.
- A run never fails on one loaded moment of its host; a test truly slower
  fails the gate that found it, by the run again at once on the same tree,
  which costs that gate the slow test's time once more. A stage that
  compiles is said, not failed, until M0.213.
- A change that deletes or narrows a test loses the lines it no longer
  reaches unseen at its landing: they are no lines it adds or alters. The
  daily run finds them as a loss a day later, and their owner mends them
  -- the cost of judging a block by its own lines alone, taken so that no
  block fails for another's line.
- A chance red is named and bounded, never silent: the list says who
  mends it by when, the run that met it exits 2, and on its eighth day it
  fails every gate.
- ~~QA's landing refuses a run that exits 2 and every row of the quarantine
  today; the coordinator decides whether it honours this list.~~
  **Amended 2026-12-28** ([decision 0424](0424-how-a-change-lands.md);
  the coordinator's LP-1 and LP-2 of 2026-12-27 under D-20261227-1953-6):
  the landing honours the list, through the one verdict it moves develop
  by -- a run that exits 2, every failure classified by its run, lands.

## Alternatives not taken

- **The whole tree at each landing with a tolerance** -- a line or two of
  drift allowed: it still fails a block for another's line, only less
  often, and it lets a block lose lines unseen -- as the rule taken does
  where a change deletes or narrows a test (Consequences), which leaves
  them to the daily run without failing anyone else's block.
- **The gaps' rows as grants to a change's lines**: a file on the list
  could take new uncovered code until its count was reached; the list
  would grow in all but its numbers.
- **Slowness judged against a fixed margin in seconds**: one number for a
  test of 50 ms and one of 50 min; the level and twice it hold both.
  (Amended 2026-12-25: below a second, twice the level is held together
  with a margin of the job's own spread in seconds, at most a second --
  no fixed number, and none above a second.)
- **Rerunning a red until it passes**: forbidden by §7a rule 15; a rerun
  here only classifies.
- **Blocking new work while blocks wait** (the fourth rule): declined by
  the owner.
