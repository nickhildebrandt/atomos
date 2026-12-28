# 0427 -- Quality assurance and integration as one whole: each check where a change can fail it, on a machine that measures it honestly

**Date:** 2026-12-28 · **Status:** accepted: the coordinator's, under the
owner's D-20261227-1953-6 (2026-12-27 19:53, in translation: "you take
care of that yourself; there you may also question and change decisions of
mine"), on the study qualityconcept. The owner took the concept sketched to
the owner at 03:10, with one correction (2026-12-28 ~03:20, in translation:
"we have only one laptop with real hardware; that does not scale for us"),
registered as D-20261228-0320-5; the study's whole concept, shown to the
owner at 04:52, is the coordinator's under D-20261227-1953-6, and so are
the changes of point 10, made at the study's intake, and the departures of
point 11, each to be shown to the owner by the coordinator, none decided in
the owner's name · **Amends:** [0059](0059-the-test-strategy.md) (the
tiers: what each places, point 14), [0144](0144-test-programs-side-by-side.md)
and [0200](0200-the-ci-in-rust.md) (a test that starts a process runs in a
process of its own), [0279](0279-the-rules-and-checks-of-the-test-strategy.md)
§4 (the count gate: instructions counted by callgrind, the default
performance gate before the landing; wall time measured on the one test
laptop), CONTRIBUTING §5d rule 45 (the same),
[0358](0358-what-stops-a-landing.md) rule 3 (a test seen slow twice: a
red by time, which stops a landing as point 13 reads D-20261226-1633),
draft record 0424's tier L (point 12), D-20261226-1633 (read as point 13
says) · **Paragraphs:** §5d,
§7, §7a, §10 · roadmap M0.78 (the long run)

## Context

The owner asked (2026-12-27 19:53 and 2026-12-28 02:08) for one concept of
testing and landing from the first edit to the machine in the field:
compared with the large projects, the best of each taken, our own rules
overturned where they stand in the way, changes actually landing instead of
red tests piling up, while the checks grow stronger and the tests yield
improvements; security, performance and stability "all three equally
important" (02:08, in translation; the owner's rule D-20261224-1329), said
again because, in translation, "the things I say are no longer heeded at
all". The study qualityconcept answered it on a week of our own evidence:
landingdata's forensics (measurement 0471, to be laid with draft record
0424 by the block landverdict), 468 findings of two and a half weeks
classified by class, finder and the kind of test that should have found
them, and measurements on three build VMs. What it found:

- **The loss is in the way to a check, the waiting, and checks placed where
  they measure nothing honestly.** A crate answers an edit in 0.2 to 30 s on
  a build VM; a block waited a median 41.5 h from hand-over to develop. The
  100 % coverage gate took at least 55 % of the jobs' processor time and was
  the only red job in 541 of 1,338 red stage-2 runs on the days `affected`
  ran beside it. 490 of the 2,266 runs a rule turned red were red only by a
  list or index that repeats a fact the tree holds, and 358 runs only by
  form a program can write.
- **The tests are strong where faults are rare and weak where they are
  many.** 81 of 141 product faults with a known finder were found after
  landing; races in 41 of 53 cases; security faults by reading in 15 of 22,
  never by a generated test. One race class -- a test's child inheriting
  another test's descriptors across a fork -- was mended one instance at a
  time eight times in nine days.
- **Performance had no gate of security's rank.** 24 regressions in three
  weeks, none bisected by a machine; the per-test judge takes three agreeing
  slower runs as a new level and tells nobody; the release tier's bench
  never measured. The shared build VMs have no hardware counters and their
  clocks spread 4 to 9 % under load, while callgrind counted the same
  472,169,566 instructions in six runs of one single-threaded program on
  two VMs under different load.
- **The rules are too large to be followed.** CONTRIBUTING is 964 KB, the
  agents' process rules 139 KB, grown from 63 rules to 312 in six days, one
  rule per slip; every session is told to read both whole.
- **Real hardware is one laptop** (D-20261228-0320-5). Of 17 faults found
  on it or by the owner, about six needed real hardware; the rest were
  environments QEMU can model.

It builds on draft record 0424 (landingdesign: one machine queue on the
exact tree, and the tiers E, C, L, P, R and N), draft record 0412
(upkeepstudy: the admission rule of a check), testbench's claim form
(draft record 0414: a claim declares what it needs), and decisions 0059,
0259 and 0279.

## Decision

1. **A check runs where a change can fail it, on a machine that measures
   it honestly.** Counts -- instructions by callgrind, allocations and
   bytes, system calls, bytes written, steps, image bytes -- on any build
   VM; wall time as a measurement of performance only on quiet hardware,
   which is the one test laptop today (point 10 (a)); physical quantities
   only on the laptop. A check runs before a change lands wherever the
   change can alter its inputs; selection is by inputs, never by
   prediction or sampling.
2. **Tests are organised by fault class, not by incident.** Every fix
   records its fault class, its finder and the kind of test that should
   have found it, and an escape where the finder came later than that kind;
   a weekly escape review per tier adds each escape to the kind of the
   earliest tier that should have seen it. A fix of an escaped fault brings
   its class's remedy -- a generator (a property, a fuzz target, a model, a
   condition of the perturbation stage) that reaches the class in every
   part that has it, or a construction that makes the class
   unrepresentable -- and the instance becomes its seed. A test that starts
   a process runs in a process of its own; the perturbation stage (today's
   flakes rounds: tests run again under load and changed conditions) runs
   on every candidate's changed programs; security verdicts are tested as
   decision tables over whole policies; every outermost reader of untrusted
   input has a raw-bytes fuzz target.
3. **Performance and stability are gated as security is**
   (D-20261224-1329): a count gate before the landing, against the base's
   count of the same key; every level move and change point of the one
   trend store an event, bisected by the landing system's one bisect
   engine; a regression mended, reverted, or accepted with a decision, on
   one list of decided trades (the budgets table's `accepted:` cell, the
   block acceptedlist), never on the list of tolerated reds; and the
   release pointer held while a change point without a decision, a counted
   red, a crash, a leak or a stale long run stands, until the mend has
   landed and held.
4. **A continuous job that stops is a red**: fuzzing whose tree of develop
   is older than 24 hours, a whole mutation sweep older than seven days, a
   long run older than its night (point 10 (d)), and the daily measure
   itself when it stops -- said by the daily measure and held by the
   release pointer.
5. **A fact lives beside the item it describes; anything central is
   generated; a lane writes no derived file.** Indexes, registries and
   lists that repeat what the tree holds are derived, and the rule that
   held the copy goes with it.
6. **Every rule has a way in and a way out.** In: draft record 0412's
   admission rule. Out: every check and process rule carries its not-useful
   rate -- its reds ended by changing the rule, a granted exception or an
   overruling, over all its reds; a rule is on probation from 10 % and is
   decided, kept or switched off, above 25 %; a rule born of an incident is
   reviewed 30 days after it began; a retired rule goes into a removal
   register with its reason. The owner's own rules are never retired this
   way (point 10 (b)). Process prose has a size budget: the rulebook at
   most 150 KB with area rules beside the area, the agents' core at most
   20 KB with annexes by role (point 10 (c)). Nothing is deleted for size
   alone: the reasons move into the decision records the rules cite, and
   area rules beside their area, so that the documentation still explains
   its principles (the owner's rule of 2026-12-14, and Q-339). A rule that
   admits no
   exception is a check, not a sentence, and a rule learned from a slip
   enters only with the tool change that enforces it, or as one dated line
   with an end date.
7. **Work lands as stacks of whole, connected steps** through the machine
   queue, each step building and passing alone and leaving no dead code and
   no second path. No switch and no unwired slice for unfinished work
   (D-20261226-1701); atomos ships from the release pointer, not from
   develop.
8. **Real hardware is the one test laptop** (D-20261228-0320-5). A claim
   goes on it only where (a) its property names a physical quantity no
   virtual device produces -- power, sleep residency, timing bound to a real
   display's refresh, a vendor's driver or firmware behaviour -- and (b) a
   QEMU twin holds everything else it asserts, on every change. Its daily
   set is about 45 minutes, a budget the harness holds like any other: a
   new claim beyond it moves another to the weekly set or proves its place
   by a class of fault that escaped its twin. No claim of a firmware update
   (D-20261228-0320-2: none before 1.0). What one device cannot prove --
   other GPUs, other firmware, other Wi-Fi chips, deep sleep, other panels,
   touchpads and codecs -- is said at each release, in its notes, generated
   from the claims' declared needs. The laptop's daily and weekly sets are
   a tier beside draft record 0424's six, named H (hardware).
9. **The system publishes weekly targets, each miss with a predefined
   change**: escapes (zero a week, each with its class remedy), the
   change-fail rate (its target set after four weeks of baseline), the
   release pointer's moves (at least three a week), continuous jobs fresh,
   performance events without a decision past their day (none), reds by
   copies or by form only (none), the agents' core within its budget, a
   block's own feature-tier run (median at most 30 minutes) and the crates
   it retests (median at most 60), beside draft record 0424's own
   measures.
10. **The coordinator's changes, made at the study's intake** (the
    coordinator's under D-20261227-1953-6, not the owner's words):
    - **(a)** No block rests on a rented or bought measuring machine while
      the owner's open question on a machine only for measuring time (qc-1
      on the coordinator's list) stands. Counts and the one laptop carry
      performance until the owner answers, and point 1's quiet hardware is
      the laptop: no wall time measured on a build VM, `atomos-build4`
      included, is a measurement of performance or a performance gate. The
      per-test judge's verdict of a test seen slow twice, above twice its
      level in two runs of one tree (0358 rule 3), is a red by time of a
      shared machine: a line may land with it, the test kept on the list
      of time debts that is worked through, under D-20261226-1633 as
      point 13 reads it.
    - **(b)** The owner's own rules are never retired by a not-useful rate
      or any other measure: such a rule at probation is shown to the owner.
    - **(c)** The cut of the agents' process rules into a core and annexes
      is the coordinator's act, outside the repository: the agents' working
      rules are held at the pipeline's intake, not in the product's CI
      (0279 §7).
    - **(d)** The long run of at least 36 hours of machine time runs
      nightly in the release tier, as the owner's words of 2026-12-20 in
      roadmap M0.78 say; the study's weekly long run is not taken.
11. **Departures from the owner's rules, each to be shown to the owner by
    the coordinator, none decided in the owner's name:**
    1. From the owner's rule of 2026-12-06 (every applicable test kind on
       every change) and 0059's stage 2: the whole tree's documentation
       build, doctests and corpus replay move from every block's stage 2
       to the tier after the landing (P), within the day, a block keeping
       them over the crates its change reaches (the block kindsbyyield);
       and the release tier's (stage 3's) whole-tree documentation build
       moves to the release pointer's tier.
    2. From the same rule: the laptop runs some hardware claims weekly, not
       on every change -- idle lit and blanked against GNOME, heat, an
       hour asleep, a rollback on the real firmware. The rule is kept for
       every kind a change can fail; the weekly set is forced by the
       owner's own one-machine constraint (D-20261228-0320-5), and each
       such claim has a QEMU twin that runs on every change.
    3. From the owner's 2 % on a slower build (Q-317, the coordinator's
       12.1 of 2026-12-22: the release tier fails a wall-time A/B
       comparison above 2 %): the count gate decides performance before
       the landing, and that A/B comparison moves from the release tier on
       `atomos-build4` to the one laptop, beside the laptop's trend of wall
       time (point 10 (a)).
    4. From Q-583 as answered: its cluster feature gates each name the
       release after which they are removed, and a gate past it is refused
       (the block interfaceledger).
    5. From the flakes rounds over the whole workspace at every gate: the
       perturbation stage runs over each block's and each landing
       candidate's changed programs and, after a landing, over the crates
       the landed range changed (the blocks raceclasses2 and posttier) --
       a selection by inputs, never a sample.
    6. From D-20261226-1633's words: read as point 13 says.
12. **Draft record 0424's tier L gains two parts** beside its QEMU stage,
    its critical path: the count gate's suite over the candidate's changed
    closure (at most 20 minutes) and the perturbation stage over the
    candidate's changed programs (at most 40 minutes), each on a machine
    of its own with its wall budget below the QEMU stage's. A part that
    does not fit is split across machines; L's target (a run's median at
    most 55 minutes) is never raised silently. The landing design's replay
    was not rerun with them; the block landqueue reruns it and builds the
    parts. Draft record 0424 is not a record on develop as this one is
    written: the block that lays it (landverdict) is to write the relation
    into both records.
13. **D-20261226-1633, read** (the coordinator's reading under
    D-20261227-1953-6): its leave to land a line with tests red by time
    only, each kept on a list that is worked through, covers reds of wall
    time or processor time on a shared machine, where a red is no
    evidence. A counted red, a red of the `budgets` stage in the release
    tier, a soak or leak red, a crash, or a laptop A/B comparison found
    worse stops a landing, or the release pointer, like a red by function.
    That keeps both of the owner's sentences: performance equal to
    security, and no more days of waiting on noise.
14. **What the amended records say of it** -- their inverse fields and a
    dated line in each; the substance is written by the blocks that build
    it: 0279 §4 and §5d rule 45 by the block countedsuite; 0144 and 0200
    by the block raceclasses1, which runs each declared test that starts a
    process alone while its program's other tests stay side by side
    (0144's reasons -- one compositor per desktop program, `harness =
    false` targets -- do not apply to such a test); 0358 rule 3 by this
    record (points 10 (a) and 13); 0059's tiers by this record: the count
    gate before the landing, wall time on the laptop alone, the laptop's
    tier H (point 8) and, once machines are in use, a
    tier F (the field: updates delivered in waves that halt on a health
    signal, and update results, rollbacks and crashes the machines report,
    each a finder like any other) beside its stages.

## Alternatives

- **Every check over the whole tree at every gate, as before.** Rejected:
  coverage alone took more than half the jobs' processor time and was the
  only red in two of five red runs on the days the tests ran beside it,
  while a change can fail only what it reaches. Coverage's target stays,
  judged on a change's own lines at the landing and on the whole tree
  after it, within a day (D-20261225-0439).
- **Time gates on the shared build VMs.** Rejected: no hardware counters and
  4 to 9 % spread under load make a red there no evidence; counts are exact
  there.
- **A pool of devices.** Rejected by the owner (D-20261228-0320-5). A machine
  only for measuring time is the owner's open question; this record builds
  on none.
- **Feature switches or unwired slices for large work.** Rejected: an
  interim form (D-20261226-1701), two live paths, and dead code without a
  bound on a moving queue.
- **Selection of tests by their history.** Rejected: the owner's rule
  against sampling, and draft record 0424's selection by inputs only.
- **A process per test for every test** (cargo-nextest). Rejected as 0144
  and 0200 rejected it, and cargo-nextest is not taken: a process per test
  is taken only for tests that start processes, whose race class it ends,
  by the driver's own runner.
- **A rule per slip, written as prose.** Rejected: from 63 rules to 312 in
  six days, among which, the study infers without a measurement on our
  lanes, the owner's words are lost.

## Consequences

The study's order of work becomes the coordinator's queue: before the
repository's move (2026-12-31) the small CI, test-tool and coordination
items, about 12.5 work-days, most in parallel; after it about 56.5
work-days by gain per day, beside the landing design's 22.6. A release's
notes say what one laptop leaves unproven. A performance regression stops
a landing on a counted red, and a laptop A/B comparison found worse holds
the landing or the release pointer; a slow drift of wall time is seen
late while the owner's question on a measuring machine is open. The
release tier's wall-time A/B comparison, which the block
standardsbudgetgates wires, moves to the laptop (point 11.3). Reversing it
costs the blocks that build it; nothing of it changes a format a machine keeps
(decision 0082: no compatibility before 1.0).
