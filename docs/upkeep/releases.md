# Releases: what atomos ships

The runbook of the kind *release* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
point 9, [the maintainers' part](README.md)): each atomos release, from a
green stage 3 to a signed release on the web space, and what it means for
the machines that run atomos. What a release holds, its key and how to
check one is [the releases page](../releases.md); this page is how one is
made and kept.

**atomos is a rolling release** (the owner, 2026-12-27 19:36,
D-20261227-1936-4): the newest version is the one version. There are no
fixed releases, no long-term version and no support period per version.
Every version, a fix or a large change, is signed by the owner himself,
with the release key, by his command, once every test and analysis is
green (D-20261229-1147-8, which supersedes D-20261223-0229's signing by
itself), a security fix is an ordinary update (D-20261222-2237), and a project's machines are mended
by the version their administrators publish.

## Trigger

- **A green stage 3**: every stage of the release tier passed on the
  release VM for one commit of `develop`; the release build follows as
  stage 3's last step.
- **An urgent fix**: an advisory's item that a release must carry within
  its two days ([sources.md](sources.md), the security path).
- **A reported weakness**: a report of a weakness in atomos, by mail to
  the project's one address ([the security policy](../../SECURITY.md)),
  this kind's advisory trigger; its way to the advisory and the release is
  [A reported weakness](#a-reported-weakness).
- **A date**: the release index is about to expire, 30 days after it was
  signed (D-20261227-2253-10, PF5); a minimum path an old machine must
  pass through; the yearly review of the way from a report to its
  advisory, on 31 December, first on 2027-12-31 ([the way reviewed each
  year](#the-way-reviewed-each-year)); the day of [the threat
  model](../threat-model.md)'s next review, named in its head, at most a
  year after its last (CONTRIBUTING §7a rule 13): the coordinator briefs
  the review, which reads every boundary and threat against the decisions,
  rows and code they name, takes up what the last edition left for it, and
  writes the days of this review and of the next.
- **The watch stopped**: its item table older than two of its periods
  stops the next release (the block releasegate).

## Roles

- **Stage 3's loop** on the release VM: runs the release tier on the
  newest `develop`, then the release build.
- **The release lane**: packages what stage 3 tested, writes the request
  into its outbox, checks the answer the owner copies back and lays the
  signed release out ([the release
  lane](../ci.md#a-release-built-once-and-signed-as-tested)).
- **The owner**: signs each version himself, on his own computer, by one
  command, `atomos-release-signer sign`, with the release key, a file he
  keeps (D-20261223-0652-2, D-20261229-1147-8); copies the request and
  the answer and puts the release on the web space; keeps the key and its
  successor ([credentials.md](credentials.md)). No signer runs on the
  test laptop or anywhere else.
- **The owner** also reads every report of a weakness, acknowledges it,
  judges it, agrees its disclosure date with the reporter and alone
  accepts a residual risk (D-20261229-2358-11). He is atomos's one
  maintainer today: where a reported weakness's steps name him, they name
  the maintainer.
- **The coordinator**: judges a red or unjudged run of stage 3 and gives
  its cause an owner; queues a reported weakness's work marked with its
  date and lands it on that date.
- **A mend's lane**: reproduces a reported weakness and mends it on
  `embargo/<lane>`, never on a branch the mirror publishes.
- **The public mirror** (the coordination's `github-mirror.py`, every ten
  minutes): publishes the repository's branches and tags and holds back
  every one that reaches a mend not yet public.

## Before

1. Stage 3 ended 0 for the commit; its run is named.
2. The release VM's host check passed: a run its host check refused is
   unjudged, never green.
3. The release set is a root of the epoch generator: until it is,
   `__release request` holds the signature and ends with 2 (decision 0159's
   gap, [the releases page](../releases.md)).
4. The release tier's `contract` judged the Rust pin current
   (CONTRIBUTING §2).

## Steps

1. **Stage 3**: `cargo xtask publish` on the release VM, on the
   newest `develop`.
2. **The build**: `cargo xtask build release --environment reference
   --tested-by <run> --into ~/.local/state/atomos-release/builds <commit>`
   packages the programs stage 3 tested, compiling nothing; a commit built
   already is not built again.
3. **The signature**: `cargo xtask __release request <commit> <build>
   ~/.local/state/atomos-release/outbox` writes the request -- the
   build's `SHA256SUMS` and statement, its commit -- into the outbox and
   ends 4 while no answer is there. The owner copies it to his own
   computer, signs it there himself with `atomos-release-signer sign
   <place>/request <medium>/release-key`, which checks the request before
   it signs and refuses otherwise, writing nothing, and copies the answer
   back; the lane's next run checks every signature against
   `docs/release-key.pem` ([the releases page](../releases.md#signing-a-release)).
4. **The publication**: the signed release is put on the ordinary web
   space at the owner's provider, where the website and the documentation
   lie, with no server of atomos's behind it (D-20261227-1526-9). The
   publication is the block releasedeploy's, and with it how long the web
   space keeps a release; the static release tree and atomos's own
   advisory feed are the block releasepublish's.
5. **The index**: the release is entered in the signed release index every
   host's `atomos` checks (the block releaseindex, roadmap M2.24); it
   expires 30 days after it is signed (D-20261227-2253-10, PF5). The
   owner signs it again before its 30 days end -- the index's own
   request, `SignIndex`, by his command -- with or without a release in
   between; its renewal, the reminder and the day are the block
   04-releasegate's (its item 4). The index's 48-hour timestamp goes
   (D-20261227-1526-9). *(Amended 2026-12-30, block ownersigns: this step
   called the renewal undecided.)*
6. **The notes**: what changed, from the interface ledger's difference,
   the departures opened and closed, the advisories fixed and the gaps the
   gate recorded (the blocks releasegate and interfaceledger; roadmap
   M2.21); not built, so no release has notes yet.

### A machine that stays behind

A rolling release makes no fix for an older version: the fix is in the
newest, and the way to it is the update.

- **A host's `atomos`** on a person's computer is updated by installing
  the newer release as [the releases page](../releases.md) shows; one
  that stays behind keeps working with what it has and gets no fix until
  it updates.
- **A project's machines** take a new version from their administrators,
  who build it with the newer `atomos` and publish it (`atomos publish`),
  or write it to the installation medium of a machine that takes no push.
  A machine that is not updated runs on with its version, and each
  update's manifest it is handed is held to its own validity.
- **From 1.0**, a version and the one before work together (Q-583), so a
  machine one version behind updates directly; one further behind passes
  through the release a minimum path names, such as the one that installs
  the next signing key (the block releasegate).
- **What every view says**: atomos itself has no end of security
  support, so a view that would say one -- a dashboard's, a status's, a
  finding's -- says how far behind the newest version the machine is, and
  since when: the days between its version and the newest, and the day
  the first version after its own was published (a version is named for
  its commit's day, an image for the moment it was built, Q-325). The
  dashboards' panel is roadmap M7.13's, carried by the block
  dashboardpages; a project's own `due` findings are the block
  projectdues'. [SECURITY.md](../../SECURITY.md#supported-version) says
  the same to whoever reports a weakness.
- **What a law may ask of a product placed on the market** -- the EU
  Cyber Resilience Act's support period (Article 13(8)), its ten-year
  keeping of updates and its reporting -- binds whoever places atomos on
  the market. Whether and how atomos's publication states such a period
  is a question of the publication, the coordinator's; this page promises
  no figure.

### A reported weakness

A weakness of atomos reported to the project is this kind's advisory
trigger: its way ends in atomos's own advisory and the release that
carries the fix, and every step of it is written into the report's record
(Records written). It follows the defect management of IEC 62443-4-1:2018
and the response to vulnerabilities of NIST SP 800-218 (RV.1 and RV.2),
read inside the project.

1. **Arrival**: a report comes by mail to the project's one address
   (`atomos_namespace::ADDRESS`, Q-420; [the security
   policy](../../SECURITY.md)), and the owner reads it
   (D-20261229-2358-11). He opens its record. A weakness made known in
   public -- an issue or a pull request on the mirror, a post -- is public
   already: it takes the security path below at once, without an
   embargo.
2. **Acknowledgement**: the owner answers the reporter from the same
   address within seven days of the arrival.
3. **The mark, before any work**: the coordinator queues the work as a
   brief whose header line `# embargo: <YYYY-MM-DD>` holds the date the
   owner first proposes to the reporter, `pipeline.py brief new <NN> <lane>
   --kind impl --size <days> --embargo <YYYY-MM-DD> --by <who> <body>`
   (with `--start next-slot` for an urgent one, step 7), or marks a queued
   brief with `pipeline.py brief embargo <brief> <YYYY-MM-DD> --by <who>`
   or a batch's `embargo` act (the coordination's pipeline). Its lane then
   starts on `embargo/<lane>`, never on `feat/<lane>`; a lane already
   started on `feat/<lane>` cannot be marked, since that branch is
   mirrored. The brief, like the record, lies outside this repository.
4. **Reproduction**: the lane reproduces the weakness in a throwaway guest
   on a build VM, a QEMU test run by the coordination's `vm-qemu.sh`,
   never on a person's machine or the test laptop. The reproduction becomes
   the mend's first test -- that QEMU test, or a test of the crate that
   shows the same fault --, which fails before the mend and passes after
   it, and stays on the branch until the date.
5. **Scope**: the versions affected, from the first commit that has the
   weakness to the newest, and the machines: the roles, modules and
   settings it needs.
6. **Severity**: a CVSS 4.0 vector of the base metrics, written into the
   record, to be scored by atomos's one CVSS code,
   `atomos_scan::cvss::scored` (`crates/atomos-scan/src/cvss.rs`), never by
   a second scorer. The maintainer's command that scores a vector by it is
   not built: the tools block vectorscore carries it. Until it stands, the
   owner records the vector unscored, and urgency (step 7) is decided by
   whether the weakness is exploited alone.
7. **Verdict**: a weakness of atomos or not, the reporter told why. One
   of a part taken from outside is its upstream's: the reporter is asked
   to report it there, and atomos takes the upstream's fix by [the
   security path of sources.md](sources.md#the-security-path). One of
   atomos is **urgent** when it is exploited or its base score is 9.0 or
   more, the line every finding of atomos is urgent by
   (`atomos_scan::finding::URGENT_SCORE`; the score only once vectorscore
   stands, step 6). Urgency decides when the work starts and which date is
   proposed: an urgent one's lane starts at the next free slot, and the
   date proposed to the reporter is the first day its mend can have passed
   stages 1 and 2; for any other the owner and the reporter agree a later
   date. The date is set as step 9 says. For a reported weakness not yet
   public, urgent or not, the date agreed with the reporter takes the
   place of the security path's two days: the fix lands with its advisory
   on that date, and the release follows at the release loop's next round.
   One public already (step 1) has no agreed date and keeps the two days.
8. **A residual risk**: a weakness left unmended, in part or for a time,
   is accepted only by the owner, with its reason and its end date written
   into the record, never by a lane; at its end date it is mended or
   accepted anew. An exploited weakness with no fix released is put to him
   each time (D-20261223-0556-4); nothing is switched off by itself.
9. **The date**: the disclosure date is agreed with the reporter and
   written into the record. A new date is set by `pipeline.py brief embargo
   <lane> <YYYY-MM-DD> --by <who>` and told to the reporter. No longest
   embargo is set: that is the owner's to decide (asked 2026-12-31).
10. **The mend**, on `embargo/<lane>`: stages 1 and 2 run there as on any
    lane; the build VMs receive a lane's tree by copy, never by a push. The
    mirror never pushes `refs/heads/embargo/*`, nor any branch or tag that
    reaches a commit such a branch reaches and that is not yet public --
    tags on its trees and blobs included; it remembers every embargoed tip
    it saw until that commit is public or gone, so that a branch left on an
    old tip of the mend stays held; `refs/qa/` and `refs/lanes/` are never
    published; the daily bundle on a build VM carries the embargo branches.
    The guard follows reachability, so a copy of the mend -- a cherry-pick,
    a rebase made by hand -- on another branch is not seen: the mend never
    leaves its branch before the date, no part of it goes into another
    lane's work, and it is handed to no train and to no carrier before the
    date. `pipeline.py handed --train` refuses it before the date; a
    hand-over as dropped to a carrier lane is not refused yet (the
    coordinator's tools change of his ruling emb-3), so nobody makes one.
11. **The landing**, on the date, by the security path below.
12. **The advisory**, published with the landing: what the weakness is,
    the versions it affects, its impact, its CVSS 4.0 vector, what to do,
    and the reporter's credit by the name they gave, or no name. Its
    writer and feed are the block releasepublish's, not built.
13. **Closure**: once the release that carries the fix is published and
    the advisory names it, the reporter is told and the record closed.

### The way reviewed each year

On 31 December, the owner and the coordinator read the year's records
and the advisories' table (Records written):

1. **Deadlines**: each report's acknowledgement within seven days, its
   agreed date kept with the advisory published at the landing, the
   release at the release loop's next round, and every residual risk's
   end date, met or missed; a missed one with its cause.
2. **The way**: what the year's reports showed it lacks; a change is a
   change of this runbook, with its reason.
3. **The distributions' list**: atomos is not a member of linux-distros,
   the private list where distributions learn of a weakness before its
   disclosure. Its nine criteria, as withoutdebian's study read them, with
   that study's verdict for atomos (2026-12-23):
   1. an actively maintained distribution: met;
   2. users not limited to the project's own organisation: **fails**;
   3. a public record of at least a year of fixes released within ten days
      of their disclosure: **fails**;
   4. not only a rebuild of another distribution: **fails** while atomos
      builds from Debian's packages;
   5. active in oss-security: open;
   6. the list's policy accepted: open;
   7. able and willing to contribute back: open;
   8. encrypted mail handled: open, since the security policy publishes no
      key to encrypt a report with; it holds once the owner keeps one for
      the list;
   9. vouched for by a member or a long-time participant of oss-security:
      **fails**.

   The advisories' table is the record of criterion 3. The review reads
   each criterion again; when all hold, it puts the application to the
   owner as a question: an act toward the outside, his.

Until the register gives the watch the dated facts of the Release kind
(the blocks upkeepregister and watchall), the date stands in this
runbook's Deadlines, and the review is a brief the coordinator keeps
queued to start on that day (`pipeline.py brief new ... --start
<YYYY-MM-DD>`).

### The security path

1. **The landing**: a fix not yet public -- a reported weakness under its
   embargo -- lands on its agreed date, from `embargo/<lane>`, as any block
   lands, by the coordinator's word; its landing deletes the branch and
   says that stage 3, the release and the advisory follow. A fix of a
   weakness already public lands as any change ([sources.md](sources.md)),
   within its two days, through the emergency profile of a wave once it is
   built (roadmap M24.12).
2. **The advisory**: atomos's own is published with the landing (the
   block releasepublish, not built). From that moment the fix is public,
   and until 1.0 its commit is the newest version ([the security
   policy](../../SECURITY.md#supported-version)).
3. **Stage 3 and the release** follow at the release loop's next round,
   which takes the landed fix's commit before any other; a round under way
   is not ended for it (the coordinator's ruling emb-3, 2026-12-31). That
   the loop takes it first is not built yet: the coordinator's tools change
   of that ruling. A release does not wait for a day of the week.
4. A project's machines take it when their administrators build their
   images with it and publish them (`atomos publish`), or write them to
   the installation medium of a machine that takes no push.

## Checks after

- The release lane's checks of the answer the owner copied back: every
  file the one the lane writes from the same inputs, every signature
  valid against `docs/release-key.pem`, the release key's public half.
- `INSTALL.txt`'s commands, run on a fresh Debian 13 by the release tier.
- A host's `atomos` checks the index (the block releaseindex).
- The release gate (the block releasegate) refuses a release with an
  urgent advisory open without a VEX statement, a credential it relies on
  lapsing within the index's lifetime without a successor, a departure past
  its day, a stale watch, or notes lacking the ledger's difference or a
  recorded gap (decision 0412 point 9); not built.
- For a reported weakness: the mend's first test, its reproduction, red
  before the mend and green after it, in stages 1 and 2 on
  `embargo/<lane>`; the mirror's daily comparison names every ref it holds
  for an embargo as an expected absence, and none of them on the public
  repository.

## Automatic or a person's

From a green stage 3 the build and the request are automatic; the
signature is the owner's own act, by his command at his own computer,
for every version (D-20261229-1147-8), and so are copying the request
and the answer and putting the release on the web space. No signer runs
on the test laptop or anywhere without him. A person's besides: the
owner keeps the key and its successor; the coordinator judges a run that
is red or was not judged. *(Amended 2026-12-30, block ownersigns: until
then this section had the signature made by a signer on the test laptop
without a button pressed, D-20261223-0229, which D-20261229-1147-8
supersedes.)*

A reported weakness is a person's at every step: the owner reads,
acknowledges, judges, agrees the date and accepts a residual risk; the
coordinator marks the brief and lands it. Automatic are the mirror's hold
on everything that reaches the mend and the branch's deletion at the
landing.

## Undo

A published release is not taken back by deleting it: it is marked
withdrawn in the index (the block releaseindex), and the next release
replaces it. On a machine, a version that fails its trial falls back to
the slot before (decision 0067).

A disclosure cannot be taken back. A mend that became public before its
date is told to the reporter at once, and the date moves to that day: the
advisory and the release follow as on the date. An advisory found wrong is
corrected by a new revision of its record, never deleted (the block
releasepublish).

## Records written

- the release's files: `SHA256SUMS`, `CHECKS.txt`, the build's statement,
  each artefact and their signatures ([the releases page](../releases.md));
- the release VM's record of each stage-3 run and of each run it could not
  judge;
- the release index's entry; the notes; atomos's own advisory for a fix;
- the record of each reported weakness, and the advisories' table (below).

### The record of a report

Each report has one record, opened at its arrival: the day it arrived and
its message; the reporter and the credit they asked for; the day it was
acknowledged; the reproduction (its day, the commit and the test); the
versions and machines affected; the CVSS 4.0 vector and its score; the
verdict, with the reason told to the reporter, and whether it is urgent;
each residual risk the owner accepted, with its reason and end date; the
disclosure date agreed, and each change of it; the mend's lane; the
commit that landed the fix; the release that carries it; the advisory;
the day it was closed. It is kept outside this repository and outside
everything mirrored from it, since it holds the weakness before its
disclosure; its place is the owner's to name. After the disclosure the
advisory is its public part.

### The advisories' table

atomos's advisory feed (the block releasepublish, not built) is the one
table of the fixes the security path published: for each advisory, a
weakness of atomos's own or one of a part atomos ships, the day the
weakness became public, the day its fix became public (landed on
`develop`), and the day the release that carries the fix was published,
read from that release's signed record. The days between them are the
public record of fixes that the yearly review reads.

## Signs of failure

- Stage 3 red: its run names the stage and the test; its captures come
  home beside its log.
- Runs unjudged: the release VM's host check refused them, and no stage 3
  was judged at all.
- `__release request` ends with 2: the signature is held, the epoch
  generator's root missing.
- A request the owner has not signed gives way to a newer build's; an
  answer that is no signature of the release stays the commit's answer,
  said by every run, until the owner removes it.
- The owner's command refuses a request, saying why on the terminal and
  writing nothing: today every request, since no stage-3 run answers the
  screen lock's claims under their ids yet (06-lockclient1,
  07-lockclient); a request whose claims are not the ones its statement
  records, or whose place another account may write, always.
- A host's `atomos` refuses the index as expired.
- A report not acknowledged within seven days of its arrival: its record
  shows no acknowledgement.
- An embargo's date that comes while its mend is not ready: the pipeline's
  tick says it once, with the lane's state, in the coordination's
  attention log.
- The mirror says a remembered embargoed commit "IS PUBLIC NOW" before its
  date, in its journal and its `last-run.log`: the mend reached `develop`
  or a published ref early (Undo).
- A residual risk past its end date with no new decision in its record.

## Deadlines

- an urgent fix: released within its two days; for a reported weakness
  under embargo, its landing with the advisory on the agreed date takes
  their place, and its release at the release loop's next round;
- a report: acknowledged within seven days of its arrival; for one under
  embargo, its fix landed with its advisory on the date agreed with the
  reporter, and the release at the release loop's next round (the
  coordinator's ruling emb-3); for one already public, urgent or not,
  which has no agreed date, its fix released within the security path's
  two days (step 7);
- a residual risk: mended or accepted anew by its end date;
- the way reviewed: every year on 31 December, first on 2027-12-31;
- the index: signed again by the owner before it expires, 30 days after
  it was signed (D-20261227-2253-10), with or without a release; the
  reminder and the day are the block 04-releasegate's (its item 4);
- the threat model's review: on or before the day its head names, a year
  after the last review at most (C-THREATS-1);
- none per version: a version is replaced by the next (D-20261227-1936-4).

## Examples

None green yet. Every stage-3 run judged up to 2026-12-25 was red, and
from then the release VM's host check left its runs unjudged: before 1.0
without consequence, from 1.0 decisive, since without a green release no
fix reaches a machine.

No reported weakness has been taken this way yet; the first one written
down is its example.
