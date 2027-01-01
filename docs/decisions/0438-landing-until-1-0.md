# 0438 -- Landing until 1.0: the quick and the irreparable proven before a landing, the rest on develop after, and the end at 1.0 held by machine

**Date:** 2026-12-29 · **Status:** amended; accepted, the record of the owner's
decision D-20261229-0221 (Nick, dictated in chat, 2026-12-29 02:15,
his first priority, and in his words very, very important never on any
account to forget -- after 1.0 it is strict again), its form the
coordinator's,
written by the block landuntilone · **Amends:**
[0059](0059-the-test-strategy.md) ("`develop` receives only what passed
stage 2", until 1.0), [0358](0358-what-stops-a-landing.md) (what stops a
landing on `develop`, until 1.0), [0424](0424-how-a-change-lands.md) (what
a landing proves before it, until 1.0; its list's kinds `chance` and
`time` named `flaky` and `landed`) · **Grant:** Q-723 (the landed rows of
`ci/quarantine.tsv`) · **Paragraphs:** §7, §9, §10 · roadmap M0.598,
M0.599, M0.616 · requirements REQ-CI-6152, REQ-CI-6153, REQ-CI-6175;
REQ-CI-455 and REQ-CI-781 narrowed to the flaky rows; REQ-CI-6230,
REQ-CI-6231 (point 5 as amended; M0.709) · **Amended by:** the
coordinator's rulings of 2026-12-30 (decisions-r33-1 (a), his word of
14:20; decisions-r33 N1 (a), D-20261230-1927-16), point 5 in place,
2026-12-31

## Context

The owner, 2026-12-29 02:15: the greatest danger now is building on an
old state; changes must get in, and the speed of new building must not
suffer -- do everything that can be done there, without harming the
quality in the long run. That a change has landed while not every test is
green is no problem in itself, if the reds are divided: a test that
repeats quickly is repeated; a long test that is red is taken as
knowledge, the change lands, and a worker of its own delivers the mend
afterwards. This holds until 1.0, the first release; until then
everything is mended. After 1.0 it becomes strict again.

The landing data of 2026-12-21 to 27 (the study landingdata) measured
why: 87 % of a finished block's time was waiting to land, and 458 of 461
finished blocks no longer merged onto `develop` as they were built. The
practice of large projects (the study landingpractice, §4 and §6) splits
the same way: Google, Chromium and LLVM prove a curated part before a
landing and the rest after it, a revert the ordinary remedy; Zuul, bors
and Uber prove the exact tree. The landing design (the study
landingdesign, §3.5 to §3.7) keeps the exact tree and one list of
tolerated reds with an end; this record narrows its tiers for a time and
changes none of its aims. Its record, the coordinator's of 2026-12-27
([decision 0424](0424-how-a-change-lands.md), how a change lands), this
record amends until 1.0, and settles its list's kinds' words: its
`chance` is the kind `flaky`, as the list's rows were built, and its
`time` -- a test a landing lets through too slow -- is of the kind
`landed` (point 5).

The owner's text, what the coordinator settled with QA at 02:40 and
after, and the coordinator's rulings on this block's review (all in the
coordination's `landing-until-1.0.md` and its notes) are the source of
the points below.

The dated sections of those landing rules are rulings that bind beside
this record until 1.0, each registered as its decision: D-20261229-0240,
D-20261230-1133-11, D-20261229-0815, D-20261229-1420, D-20261229-1435,
D-20261229-2143, D-20261230-1201, D-20261229-2015, D-20261230-0143-2,
D-20261230-0240-7, D-20261230-0335, D-20261230-0354, D-20261230-0424-2,
D-20261230-0432, D-20261230-0500, D-20261230-0525, D-20261230-0630-2,
D-20261230-0717, D-20261230-0746, D-20261230-0910, D-20261230-0939-2,
D-20261230-1400, D-20261230-1431, D-20261230-1625, D-20261230-1625-2,
D-20261230-1747, D-20261230-1750, D-20261230-1920-6, D-20261230-2145,
D-20261230-2149, D-20261230-2200.

## Decision

**Until the workspace's version is 1.0** -- `[workspace.package]`'s
`version` in `Cargo.toml`, the version every release is named by -- a
landing on `develop` is proven in two parts:

1. **Before `develop`**, from cut 3 on (the owner, 2026-12-30: adopt
   first, prove after), on the wave's last tree only -- the tree every
   landing taken in it lays together -- side by side on the fixed hosts,
   in about two hours from the cut: the generators, the derived files and
   their fold check, the workspace's clippy with all targets, contract and
   docbuild (decisions-r45 N2), the fuzz targets' check, stage 1 with its
   secrets check -- `develop` is public within minutes, and no revert
   takes a secret back -- and by QEMU the short start set: a machine
   installs, starts, signs a person in, updates and falls back, and keeps
   its data (every row of the coordination's
   `landing-until-1.0.start-set.tsv`, the one list, the landing's word
   naming the rows that did not run or saying that all did); and the
   tests of every security module (`protection`, `signer`, `pcr7`,
   `vault_*`, `sealed`, `floor`, `sandboxed` of `atomos-testkit`) whose
   crate a landing of the wave edits. Every commit's product code building
   (`cargo check --locked --workspace`) runs beside it and does not hold
   it. Evidence green on an earlier tree counts where the change since
   cannot touch what it proved; a run cut by its deadline is no verdict,
   green or red.
2. **After, on `develop`**, from the same hour: affected, the rest of the
   QEMU stage, coverage, the replay, the flakes stage, the count of
   `atomos validate` and stage 3 -- and first of all the tests of the
   security modules reached by a landing only through a shared crate. The
   count (archreview R117-2) is `cargo xtask budget verify
   validate-instructions-reference` on `develop`, one core, against
   `ci/budgets.tsv`'s `validate-instructions-reference`: a landing that raised it by more
   than the noise (0.1 %) says why or is mended, one that crossed the
   bound from below is mended first, and the bound is never raised for
   it. A red there gets its row at once with an owner's lane (point 5);
   the next wave does not wait for it, and a red that turns the other
   lanes' runs red goes before all other work. A real machine (the test
   laptop) takes a `develop` only when that `develop`'s effect stage has
   run whole and no red in it is of installing, choosing a disk,
   starting, updating, falling back, data or security; another sorted red
   with its row does not hold it.
3. **A red before the landing** is sorted. One that repeats alone within
   15 minutes is run five times alone on the same tree and mended if it
   is real: the repetition says what it is and never turns it green. A
   long one lands, with its row in the same act (point 5, as amended
   2027-01-01) and a worker started within the hour.
4. **What never goes in**, wave or not: what does not build or start; a
   loss of a person's data; a security property weakened, or a security
   module red; a secret (`develop` is public); a check weakened to pass;
   a grant only the owner gives that they have not given; an entry marked
   "do not join". A security red `develop` already has stops no other
   change, but no machine gets an image until it is mended.
5. **The one list** (as amended 2027-01-01 below: a landed row only where
   the coordinator rules a check of the repository must know the red). A
   red landed is a row of `ci/quarantine.tsv` of the
   kind `landed` (`kind: landed`), beside the flaky tests' (`kind:
   flaky`): its test, its signature, its sorter's class (`class:
   security` or `class: other`, with one line of reason), for a test of
   no trace by its kind the requirement it verifies (`verifies:`), the commit it
   was first seen on and the run it failed in there (`captured:`), its
   owner's lane, the day it entered, its last day seven days later, and
   its evidence as its why. A test enters once: a second entry under
   another signature needs a decision of its own, named in the row, and a
   term is never extended by a new signature. The tests a landing let
   through too slow are of the same kind. No row
   stands without a worker; a row ends with its mend's landing. Past its
   last day, the change that brought it is taken out, or the row is named
   once a day with the place of its mend and its written mend lands first
   on the line by the landing order. Past its last day a row holds the
   landings that change the test program's own crate, never the landing
   of its owner's mend and never a revert, and no others (0424 point 5).

   **Amended 2026-12-31** (in place, by the block pastdaystop; the
   coordinator's rulings of 2026-12-30: his word of 14:20 on
   decisions-r33-1 (a), and decisions-r33 N1 (a) ruled whole as
   recommended, received 19:27:08, D-20261230-1927-16): the stop of every
   gate by a row past its last day became decision 0424's narrow stop --
   judged at the landing alone, by `cargo xtask __overdue`, never in
   stages 1 and 2, for every kind of row -- and the share of new starts
   given to mends, and the rule that put a past-day row's mend ahead of
   every other work, were withdrawn, since they took from new work against
   the owner's word of 2026-12-29 02:15 and D-20261225-0439-4. The earlier
   sentences of this point stand as they were.

   *(Amended 2027-01-01, D-20270101-1519, the coordinator's ruling on the
   re-lay of processtexts: a red that stands on `develop` is recorded by
   its dated row, with an owner, in the list of open reds the project's
   coordination keeps, in the act that lands or finds it (CONTRIBUTING §7).
   A landed row is entered where the coordinator rules, with that row, that
   a check of the repository itself must know the red -- what such a row
   does is hold the commit that makes 1.0 (C-QUARANTINE-1) and, where it is
   of security, the images (`release request`), read as the base's
   (C-QUARANTINE-2). It cites the open row and is never a second record of
   it; no run honours one. A release -- a published one; an image for the
   test laptop is none -- is held while a row of the coordination's list
   stands, by the release's own act, and by machine while a landed row of
   security does, from 1.0 while any row of either kind does; roadmap
   M0.598's 01-redcourse reads the two lists as one. On that day
   `ci/quarantine.tsv` held no landed row.)*
6. **A `develop` that does not build or start** is mended within the hour,
   or its culprit is taken out at once.
7. **Small and often:** a train lands every prefix of its line that is
   ready, and does not wait for its last block.
8. **It ends at 1.0, by machine** (below). From then on every change is
   gated in full again, as CONTRIBUTING §9 says of the time after 1.0.

What the machine holds:

- **The list.** A landed row is proven by the run it failed in on the
  commit it was first seen on -- never by a flaky test's count -- owned
  by a lane, entered today or before, its last day seven days after its
  entry, its signature in its normal form, its class, where it says one,
  a sort and its why, citing no standing grant but its kind's (Q-723; the
  flaky tests' is Q-643), and kept in the ledger, which only grows: a
  cause enters the list once, and a landed test the ledger holds enters
  again only where the list before held it entered on the same day or
  the row's why names `decision <nnnn>`, a record on the base that names
  the test -- so that no term is extended by a row taken out and entered
  again, nor by a new signature (C-QUARANTINE-1).
- **A landed red of security.** One is: a test traced to a requirement
  of security, whatever its class says -- a trace always counts; a test
  whose trace cannot be read -- not found, not read whole, or naming a
  requirement the specification does not hold -- whatever its class
  says, as a flaky test's is refused (the coordinator's rulings of
  2026-12-30 on the second review of landuntilone); a test of no trace by
  its kind -- a QEMU test, which carries no `Verifies:` line by design --
  whose row names no requirement (`verifies: <id>`), or names one the
  base's specification does not hold, or one of security; else a row
  sorted `class: security`; and a row without a class. A test's class is
  read in the change's tree and, where the base holds the test, in the
  base's, the stricter winning, so that no change traces its own test out
  of security; a test new in the change is read in the change alone; the
  same holds a flaky row. Only a red of
  security holds images; a row sorted `class: other` holds none. (The
  laptop's rule of point 2 is the coordination's, over the effect stage's
  reds, not this list's.)
- **No run honours a landed row**, and none of security lands with the
  change that brings it. The driver reads only the flaky rows of the
  list, and admits only those C-QUARANTINE-2 admits; a landed test fails
  every run it fails, so a landed row takes nothing out of a gate's way.
  It may name a red of security only as the base's -- the security red
  `develop` has, known by its row: C-QUARANTINE-2 refuses a landed row of
  security that the base's list does not hold for the same test and
  cause and that the driver does not find the base's red by its own
  evidence (`History::based`): Git saying the commit it was first seen on
  is in the base's history, and the run it names there -- its directory's
  name beneath `target/ci`, read where the check runs, no file of it
  tracked by the repository, so that no change brings its own evidence --
  opened and closed on that commit's tree, a verdict of its jobs naming
  the test failed. A row's
  word alone shows nothing, so evidence the check cannot read shows
  nothing and the row is refused (the same ruling of 2026-12-30); a run
  on another machine than the check's, and a red of the QEMU stage, whose
  jobs write no verdict naming a test, leave nothing to read there, and
  the refusal says so. A security property the change itself breaks never
  lands (point 4). The evidence's origin is not proven: a job of the same
  run could write a run beneath `target/ci`. That limit is bounded and
  accepted (the same ruling): the release's hold does not read
  `History::based`, so such a row still holds every image, and a landing
  goes on the coordinator's word with the evidence in sight; a store the
  driver alone writes is the provenance work's.
- **The images.** `cargo xtask release request` holds a release while
  the commit's list holds a landed red of security: no machine gets an
  image until it is mended.
- **The end.** From 1.0 -- a version whose first number is 1 or more,
  `1.0.0-nightly.<day>` among them -- C-QUARANTINE-1 refuses every landed
  row, so the commit that makes the version 1.0 cannot stand while one
  does, and no red lands with a row afterwards; and `release request`
  holds every release while the list holds a row of either kind: the
  release of 1.0 and every one after it ships with every known red
  mended. That every stage ran whole and green on the release's exact
  tree is the release lane's to show today -- a release is packaged only
  from stage 3's checkout of its commit (decision 0115) -- and the
  release pointer's to hold by machine (the landing design's block
  02-releasepointer); roadmap M0.599 names both conditions of 1.0. From
  1.0 on every landing runs every stage, held by machine (roadmap M0.616,
  due before the release candidate of 1.0): the part before a landing
  runs in the coordination's pipeline until the start-set job of the
  repository runs it, and that job refuses to serve a landing on a tree
  whose workspace version is 1.0 or later -- from 1.0 a landing runs
  every stage of the feature tier, unnarrowed. The release's own
  checklist names it too (`docs/releases.md`, what is checked before a
  release is published), so that it is not forgotten: the owner's
  explicit wish.

## Alternatives

- **A second list, `ci/open-reds.tsv`**, as the rule's text names it:
  not taken. *(Amended 2027-01-01, D-20270101-1519: a red's record is its
  row in the list of open reds the coordination keeps, outside the
  repository, point 5; the repository makes no second list.)*
  CONTRIBUTING §10 honours no other list of known reds, the
  landing design asks one list with kinds of its own (§3.6), and the
  quarantine's list already has every column the rule names -- test,
  signature, a commit, owner, entry, a term of seven days -- with its
  ledger, its debt core and its grants.
- **A landed row honoured by the driver**, its failure classified and the
  run ending 2: not now. A row written by hand would then turn other
  lanes' reds into a pass; the landing design's red course classifies a
  failure from `develop`'s own evidence instead, and is its own block
  (01-redcourse). Until it is built, a lane names a landed red under its
  foreign reds, by its row.
- **C-QUARANTINE-2 refusing every landed row of security:** not taken. A
  security red `develop` already has would then go unwritten -- forgotten
  -- while the owner's rule wants it known and the images held; a landed
  row exempts nothing. It refuses the one the change brings itself.
- **Every untraced landed red holding the images**, as C-QUARANTINE-2
  reads an untraced flaky test (decision 0358): taken in part, on the
  second review of the block (the coordinator's rulings of 2026-12-30),
  for two cases told apart. A trace that cannot be read -- a function
  found nowhere, a `Verifies:` line not read whole, a requirement the
  specification does not hold -- counts as security's whatever the
  class, as the flaky path reads it: something written is wrong, and an
  id unread may be security's. A test of no trace by its kind -- a QEMU
  test, which carries no `Verifies:` line by design, and most long reds
  are such -- is classed by its row instead: `verifies: <id>` names the
  requirement it verifies, which must be the base's specification's, and
  whose class holds; without it, or with a requirement the base lacks,
  the red counts as security for the release and for the landing. So a
  person who classes a red clears it in one line, and nobody clears it by
  silence; the sorter's word alone, `class: other` on a red nobody traced
  or named, never does, since a check that keeps images from people must
  not rest on a row's word. A guarded part's test untraced counted apart,
  or a third class for installing, starting and data: not taken.
- **A landed test entering again for each new signature:** not taken. An
  assertion's message edited would give a red seven new days; the term
  is never extended, so a second entry needs a decision of its own.
- **Past its last day, holding only the landings that change its test's
  crate** (the landing design §3.6; decision 0424 point 5): not taken for
  a landed row, which expires as the owner's rule of 2026-12-22 has every
  exception expire ("exceptions expire and cannot be forgotten"); 0424
  point 5 narrows it for the flaky rows alone. **Amended 2026-12-31**
  (point 5 as amended, the coordinator's rulings of 2026-12-30): taken
  for every row, of either kind. A row past its last day still ends --
  its change taken out, or it is named each day until its mend lands --
  and is never extended; what it no longer does is stop every gate, the
  landings that cannot touch its test among them.
- **An end by date:** not taken. 1.0 is a version, the release's name; a
  date would end the rule before or after it.

## Consequences

- A change reaches `develop` within the hour its part before the landing
  needs, and the lanes build on the newest state. A red found after the
  landing is `develop`'s, mended by a worker of its own within seven
  days, or the change that brought it is taken out.
- `develop` may hold a known red for up to seven days. A lane's run that
  meets one names it under its foreign reds by its row, until the red
  course classifies it.
- Every release before 1.0 is held while a landed red of security
  stands -- and while a landed red is not sorted, its test's trace
  cannot be read, or its test has no trace by its kind and its row names
  no requirement of the base's outside security, so the sorter writes
  each row's class with the row, and for a QEMU test the requirement it
  verifies, `verifies: <id>`; the release of 1.0, and
  every release after it, is held while any row of either kind stands,
  a quarantined flaky test among them; and the commit that makes the
  version 1.0 fails C-QUARANTINE-1 in its own stage 1 while a landed row
  stands.
- A change that breaks a test of security cannot land with it on the
  list: it is mended first, or, where the sorter finds it of no security,
  sorted `class: other` with its reason -- which a trace to a security
  requirement overrides.
- To reverse it: the kind `landed`, its class, its grant, the release's
  hold and the refusal of a landed red the change brings taken out -- one
  block. After 1.0 nothing is to reverse: the end
  is held by the version.
