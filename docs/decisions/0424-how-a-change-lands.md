# 0424 -- How a change lands: one queue on the exact tree, checks where a change can fail them, a red's written course, revert first, and the system's own measure

**Date:** 2026-12-27 · **Status:** amended; accepted: the coordinator's, under the owner's
D-20261227-1953-6 ("the test and landing system is wholly the coordinator's, with leave to
question and change the owner's earlier decisions on it"), on the studies landingdata
(measurement [0471](../measurements/0471-the-forensics-of-atomos-s-own-testing-and-landing.md)),
landingpractice and landingdesign · **Amends:** [0059](0059-the-test-strategy.md) (the tiers;
stage 2 by the lane and by the queue), [0200](0200-the-ci-in-rust.md) ("a stage 2 across
VMs ... not taken": now the feature tier in parts), [0252](0252-folding-a-batch-three-way.md) (the hand fold
goes when the queue stands), [0259](0259-the-test-strategy-requirements-traced-designed-judged.md)
§9 and [0358](0358-what-stops-a-landing.md) (rule 3's consequence, rule 4's past-day stop,
the honouring of the list, the daily coverage's place) · **Amended by:**
[0438](0438-landing-until-1-0.md), 2026-12-29 (until 1.0, the rest proven on `develop` after a
landing; the list's kinds named `flaky` and `landed`) · **Paragraphs:** CONTRIBUTING §7a,
§10 · [`docs/ci.md`](../ci.md), the duty's runbook (01-landingduty) · roadmap
[M0.539](../planning/roadmap/M0.md) (landverdict: every run's events bound to its tree,
`cargo xtask ci land-verdict`, the exit codes) · **Amended by:**
[0427](0427-quality-assurance-and-integration-as-one-whole.md), 2026-12-28 (tier L
gains the count gate's suite and the perturbation stage, its point 12; the
laptop's tier H beside the six, its point 8)

> **Amended 2026-12-29** (block posttier, roadmap M0.602; the coordinator's
> ruling of 2026-12-29 on its review): **P is the driver's tier
> `after-landing`.** Point 2's P, and P wherever this record names it --
> point 5's watch of a mended test for 72 hours among them -- is the tier
> `cargo xtask __after-landing run` judges on each move of `develop`, within
> a wall of 90 minutes, a run past it `cut` and never the start of the next
> range; develop's record its tables (`atomos_ci::after_landing::record`);
> point 7's one bisect engine its bisect unit, `cargo xtask
> __after-landing bisect`, which prepares the culprit's revert as a commit and says it, and
> moves no branch ([`docs/ci.md`](../ci.md#scheduled-jobs), "Scheduled
> jobs").

## Context

In the week to 2026-12-27 (measurement 0471) a finished block proved itself in a median 1.7
hours and then waited 41.5 hours for develop; 87 % of its time after its code was final was
waiting. Three stage-2 runs in four were red, a third to a half of them only by causes several
lanes shared -- base reds carried for 36 to 104 hours, list ratchets, a generated file -- and
about one in five good trees' runs was red by chance tests alone. Of 1,285 green lane proofs,
18 proved a tree that reached develop as it was: trains of 11 to 124 commits were folded by
hand and proven again. Nothing bound a landing to a verdict of the landed tree: train F reached
develop without two jobs of its tier, whose parts had been named by hand. Stage 3 was never
green, so no release has moved since 2026-12-08. Three lists named reds a landing tolerated,
two of them outside the repository, and slow tests were landed by a person's word. The owner
asked (2026-12-27 19:53) for checks as strong as possible and quick landings, by written
processes without exceptions made by hand, broad and structured by class of fault, fast,
parallel and thrifty, never again hours or days stuck in a merge tier.

## Decision

1. **What lands is what was proven.** develop moves only by the landing queue, to the exact
   commit whose tree the queue's run proved, by `cargo xtask ci land-verdict`: a set of runs
   proves a tree for a tier only where each run opened and closed on that tree (git's tree
   name, `ATOMOS_CI_TREE`) and that tier, and the union of their ended jobs covers the tier's
   own plan (`plan::plan`), each job passed or every failure in it classified. Parts of a run
   are derived from the plan, never named by hand. Git's tree name is the one key of a run and
   of what a run measured of its tree (the per-test function map, M0.614); the tree's content
   digest (`atomos-tree-digest`, M15.77) keys what a build is made from, never a run: two keys
   for two things (the coordinator's ruling of 2026-12-29 on citestselect).
   Until 1.0 the proof before a landing is [decision 0438](0438-landing-until-1-0.md)'s
   points 1 and 2: what this point asks of a landing's own tree is asked of the wave's last
   tree, and the rest is proven on develop after it.
2. **Six tiers, placed by what a change can affect.** E (the commit tier, stage 1) and C (the
   feature tier on the lane's tree) are the lane's; L (the same feature tier, in parts, with
   the QEMU acceptance selected by its key, on the candidate tree) is the queue's; P (what no
   single change decides: the whole tree's coverage, every crate's tests over the landed
   range, every corpus, the documents whole) runs after each develop move, and writes develop's
   record of every test's outcome, signature and time; R (the release tier) on
   the newest develop commit whose P is green; N (long fuzzing, whole-tree mutation and
   sanitizers, the long run, the system's measure) nightly. The 2 h compositor soak runs in L for
   the candidates that change the compositor's inputs. A check runs before a change lands
   wherever the change can alter its inputs; selection is by inputs only, never by prediction
   or sampling. A job's verdict on the same inputs (its key) is reused in C and L, never for a
   claim that depends on time or load, never on another machine class, never in R, and only
   once a measure has shown it gains at least 10 % of the tier's time.
3. **The queue** is `cargo xtask land`, run from a build of the newest develop commit whose P is
   green. It builds candidates as develop plus the batches ahead plus its batch, runs up to
   eight at once on eight machines and the QEMU stage on eight more, all serving it alone,
   batches up to B blocks (B by the measured per-block fault rate, 8 until measured, at most 16;
   a change of the toolchain, the workspace or more than 300 files alone), splits a red batch
   into halves in one parallel round, lands halves that are both green each on its own proof,
   ejects the culprit to its lane, never ejects a block for a red that does not reproduce, and
   sends a block that no longer applies back to its lane once to restack. Reverts enter at its
   head. Row lists and locks merge by git merge drivers (`.gitattributes`, run by `cargo xtask
   fold`; a clone without them is refused), the merged lock is judged by the candidate's commit
   tier, derived files are derived on the candidate, and dates are judged at the landing, never
   in stages E and C.
4. **A red's written course**, walked by the machine: a machine's signature (exit 70, 75, 141,
   143, a lost VM, a full disk, the host's out-of-memory record) is run again elsewhere, never
   counted; a timeout (124) is a red unless such a signature stands beside it; a failed test is
   run again on the same tree, five times in all; its failure is **chance** only where develop's
   record holds the same test with the same signature at a rate the run does not exceed (0343's
   anytime-valid test), **base** where it repeats and develop's newest tree fails the same way,
   and **time** only where the test passed, took more than twice its level in two runs, and
   develop's record shows it slow too; anything else is a red by function and never lands. A
   run exits 0 (all passed), 2 (every failure classified) or 1; a skip has its own code. No
   person grants a red, no lane reruns one.
5. **One list.** `ci/quarantine.tsv` holds every red a landing tolerates, of kind `chance` or
   `time`, each with proof, signature, a `row:` number and an owner (its mend brief, started
   first in the hour the row is written) and a last day seven days after entry. A row is a
   commit at the head of the next candidate, never inside the tree its own run proved. It ends
   at its mend's landing; P watches the test for 72 hours after, and a new failure is a new row.
   Past its last day a row holds the landings that change the test program's own crate, never
   the landing of its owner's mend and never a revert, and no others; it is never extended. A
   test of a security property is never on it.
6. **Security tests**, in this order. First: from a security test's failure on develop the
   release pointer stands still until its mend has landed and the test passed every P run for
   24 hours after. Then, once R has judged green once and the owner has been told: a security
   failure develop's record shows with the same signature at a rate the run does not exceed is
   develop's and does not hold another change; it stays in every run, it is a defect of develop
   with an owner and a term in hours, and it is never listed. Every other security failure is
   a red by function.
7. **Revert first.** A red develop is mended by reverting its culprit -- bisected over the landed
   batches and within the batch to the block's commits by the one bisect engine -- at the
   queue's head, proven like any candidate, automatically where red-with and green-without hold
   on one machine over five runs (at most four a day), else proposed to the duty. Unproven work
   is never reverted: meanwhile the release pointer stands and the queue lands past the base
   red. A change of the world is mended forward.
8. **The release pointer** moves only to a commit on which P and R are green, fresh and whole,
   no security test is failing on develop (point 6), every listed test passed again five times,
   and no range holds a known-bad commit not yet reverted; then in waves with health halts.
9. **The duty.** One agent role holds the queue and the green line by `docs/upkeep/landing.md`,
   with a deadline for every wait; the queue, P, R and the duty's session are units whose
   failure starts a recorder and one restart (`OnFailure=`), a second failure within an hour
   the dispatcher's watch; the coordinator hears what the runbook names.
10. **The system's measure.** A daily measure of every run, published weekly against targets
    (handed to landed p50 <= 6 h and p90 <= 14 h; a landing run p50 <= 55 min and p90 <= 70 min; landing runs
    red by no block's fault <= 10 %; develop red <= 2 h per incident; stage 1 <= 60 s of processor; the
    release pointer <= 48 h old), each miss with its written change. Every check is an entry of
    the driver's `JOBS` with its class, its tier (derived by point 2) and its measured cost,
    unique yield and false-red rate; a check enters by the admission rule (CONTRIBUTING §7a)
    and leaves only by a decision.

## Alternatives

- **Trains folded by hand** (today): 41.5 h median wait, proofs thrown away; GitHub replaced
  the same by its queue.
- **A serial full gate** (Rust's bors): about 100 blocks a day at a one-hour gate (landingpractice
  §5), half the inflow.
- **The QEMU acceptance after the landing** (Google, Meta, Chromium): it found real defects in six
  of eleven lines before landing; the owner's rule of 2026-12-06 keeps every kind before.
- **Selection by prediction** (machine-learned test skipping): no gate of atomos skips by a
  prediction.
- **Rerun until green** (OpenStack before 2014, the authors' recheck): let a fault failing half
  the time merge.
- **A row past its last day stops every landing** (0358 rule 4 as written): holds every block
  for a test most of them cannot touch.
- **A flaky security test holds every landing** (D-20261222-2051's letter): holds the queue,
  not the machines; the release pointer holds the machines.
- **Every time red lands** (D-20261226-1633 as a blanket rule): lands a slowdown the change
  itself caused; develop's record decides instead.
- **The soak after the landing**: a machine could take a tree before its soak judged it.
- **The queue as a tool outside the repository**: against 0252's rule that every tool lives
  there; a queue run from the newest P-green build keeps both.
- **A landing on exit 0 only**: every chance red of 32 tests over 0.5 % stops a run that tests
  the whole workspace; classification by evidence is stricter than a rerun and keeps the run
  from ever exiting 0.

## Consequences

- 0358 rule 3 keeps its definition of slowness, and its consequence becomes a time row
  (D-20261226-1633 made a rule); its rule 4's last-day stop is narrowed (point 5); its question
  "whether [QA's landing] honours this list" is answered: it does, through the judge. Its
  point 2's daily coverage job runs in P.
- 0059's stage 2 is the feature tier run by the lane (C) and by the queue (L); its stage 3 is R.
- 0200's "a stage 2 across VMs ... not taken" ends: the tier runs in parts proven by the
  land-verdict.
- 0252's hand fold, the fold lanes, trains, pins as a way to develop, `qa-land.sh` and pipeline.py's
  `stage2-rest` go when the queue stands; the three lists outside the repository
  (`time-debts.tsv`, the prose flake list in the agents' rules, 00-flakemends' rows) are moved
  into `ci/quarantine.tsv` or closed, then deleted.
- The coordinator's standing "only a real exit 0 lands" becomes point 4's 0 or 2. The
  driver's run exits 4 where a check did not run, which outranks 2: 2 says every job ran
  and every failure was classified, and nothing else (landverdict, M0.539).
- 47-testimpact's "reuse never in stage 2 or 3" is amended for stage 2 by point 2.
- D-20261225-0439, -0439-2, -0439-3: recorded in 0358 and amended here; 0439-2's intent (a
  slowdown a change brings is that change's) is kept by point 4's develop record.
- D-20261226-1633's record column, which names `time-debts.tsv` the list, is amended to name
  `ci/quarantine.tsv`, kind `time`.
- The contract job's check that a lane carries a fresh `resolved-features.tsv` becomes a check
  that the candidate's file equals `cargo xtask derive`'s output.
- 0252's owner rule (every tool in the repository) is kept: the queue is an xtask.
- 46-soaksuites' soak in the hand-over moves into L for the candidates it concerns.
