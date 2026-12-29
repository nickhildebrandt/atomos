# 0438 -- Landing until 1.0: the quick and the irreparable proven before a landing, the rest on develop after, and the end at 1.0 held by machine

**Date:** 2026-12-29 · **Status:** accepted, the record of the owner's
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
REQ-CI-455 and REQ-CI-781 narrowed to the flaky rows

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

## Decision

**Until the workspace's version is 1.0** -- `[workspace.package]`'s
`version` in `Cargo.toml`, the version every release is named by -- a
landing on `develop` is proven in two parts:

1. **Before the landing**, on the exact tree, side by side, in about an
   hour: every commit's product code builds (`cargo check --locked
   --workspace`), the tip and each prefix's end with all targets; stage 1,
   whose secrets check stays before every landing -- `develop` is public
   within minutes, and no revert takes a secret back; contract, clippy and
   docbuild; affected; and by QEMU the start set -- a machine installs,
   starts, signs a person in, updates and falls back, and keeps its data:
   every row of the coordination's `landing-until-1.0.start-set.tsv`, the
   one list, the landing's word naming the rows that did not run or
   saying that all did -- with the tests the change itself brings or
   names, and the tests of the security modules (`protection`, `signer`,
   `pcr7`, `vault_*`, `sealed`, `floor`, `sandboxed` of `atomos-testkit`)
   whose own crate the change edits. Beside them, the count of `atomos
   validate` (archreview R117-2): `cargo xtask bench --count-validate` on
   the tip, one core, against `ci/budgets.tsv`'s
   `validate-instructions-reference`, and the same command on `develop` on
   the same host beside it. A change that raises the count by more than
   the noise (0.1 %) says why or is mended; one that crosses the bound from
   below does not land. Where `develop` itself stands over the bound, a
   change that does not raise the count lands, and the excess is
   `develop`'s own debt with a carrier; the bound is never raised for it.
   A train's own additions stand beside it. Evidence green on an earlier
   tree counts where the change since cannot touch what it proved; a run
   cut by its deadline is no verdict, green or red.
2. **After the landing**, on `develop`, from the same hour: coverage,
   the replay, the flakes stage, the rest of the QEMU stage and stage 3 --
   and first of all the tests of the security modules reached by the
   change only through a shared crate. This part's narrowed bound: it
   runs within three landings or six hours of the landing, whichever comes
   first. A real machine (the test laptop) takes a `develop` only when
   that `develop`'s effect stage after the landing has run whole and no
   red in it is of installing, choosing a disk, starting, updating,
   falling back, data or security; another sorted red with its row does
   not hold it.
3. **A red before the landing** is sorted. One that repeats alone within
   15 minutes is run five times alone on the same tree and mended if it
   is real: the repetition says what it is and never turns it green. A
   long one lands, with its row in `ci/quarantine.tsv` in the same act
   and a worker started within the hour.
4. **Never lands:** what does not build or start; a loss or damage of
   data; a security property the change itself breaks; a red that would
   make the other lanes' runs red; a check weakened to pass. A security
   red `develop` already has stops no other change, but no machine gets
   an image until it is mended.
5. **The one list.** A red landed is a row of `ci/quarantine.tsv` of the
   kind `landed` (`kind: landed`), beside the flaky tests' (`kind:
   flaky`): its test, its signature, its sorter's class (`class:
   security` or `class: other`, with one line of reason), the commit it
   was first seen on and the run it failed in there (`captured:`), its
   owner's lane, the day it entered, its last day seven days later, and
   its evidence as its why. A test enters once: a second entry under
   another signature needs a decision of its own, named in the row, and a
   term is never extended by a new signature. The tests a landing let
   through too slow are of the same kind. No row
   stands without a worker; a row ends with its mend's landing. Past its
   last day, the change that brought it is taken out or its mend goes
   before all other work, and its row fails every gate as every
   exception past its day does (C-LISTS-1). Over 20 rows, half of all new
   starts are mends.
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
  of security, whatever its class says -- a trace always counts; else a
  row sorted `class: security`; and a row without a class. Only a red of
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
  cause and whose commit it was first seen on is not in the base's
  history, which the driver asks Git of each such commit
  (`History::based`). A security property the change itself breaks never
  lands (point 4).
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
  not taken. CONTRIBUTING §10 honours no other list of known reds, the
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
  reads an untraced flaky test (decision 0358), or a guarded part's test
  untraced, or a third class for installing, starting and data: not taken.
  Most long reds are QEMU tests without a trace, so every nightly would be
  held while the owner holds images only for a red of security; the
  sorter's class says it instead, a trace to a security requirement
  always counts, and a red not sorted counts as security's.
- **A landed test entering again for each new signature:** not taken. An
  assertion's message edited would give a red seven new days; the term
  is never extended, so a second entry needs a decision of its own.
- **Past its last day, holding only the landings that change its test's
  crate** (the landing design §3.6; decision 0424 point 5): not taken for
  a landed row, which expires as the owner's rule of 2026-12-22 has every
  exception expire ("exceptions expire and cannot be forgotten"); 0424
  point 5 narrows it for the flaky rows alone.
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
  stands -- and while a landed red is not sorted, so the sorter writes
  each row's class with the row; the release of 1.0, and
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
