# 0412 -- Upkeep: every part keeps its record beside it, one watch turns versions, weaknesses and dates into dated items, one runbook per kind, the clock judged where work lands, checks admitted by class

**Date:** 2026-12-27 · **Status:** amended (2026-12-29, clockonce: PF6 answered (a) by the coordinator, point 6 built); accepted: the design of the study
upkeepstudy (its report of 2026-12-27, kept outside the repository),
taken in by the coordinator's brief upkeeprecord the same day under the
owner's order D-20261227-1526-5 (dictated in chat, 2026-12-27 15:26:
upkeep written down as working processes for everything there is and
everything to come, to the last detail, automated as far as it goes;
checks professional and covering classes of faults, no gate for a single
slip; priority 0), with D-20261224-0130-2 (every component follows the
newest stable version with its fixes: watched, built, all of atomos
tested, migrated where needed, released); the owner's answers to PF2
(D-20261227-1936-4, atomos is a rolling release) and PF4
(D-20261227-1936-5, a successor to the release key), PF1
(D-20261227-2012-4, what atomos does not take over stays an ordinary
dependency from its makers) and PF5 (D-20261227-2253-10, the list of
updates expires after 30 days) written in; PF6 answered (a) by the
coordinator, 2026-12-27 20:45, under D-20261227-1953-6, and point 6
built (clockonce, roadmap M0.610); PF3 open with the owner, the study's
recommendation marked · **Paragraphs:**
§2, §4, §5d, §7a, §8, §10, §13a; [the maintainers' part](../upkeep/README.md)
· roadmap M0.526, M0.527 · **Amends:**
[0125](0125-atomos-syscall.md) (§6's watch reads every part, not only
adopted code and the locks; its date trigger; its items published),
[0279](0279-the-rules-and-checks-of-the-test-strategy.md) (§2: the
admission rule, and a rule's class no longer self-declared),
[0082](0082-no-compatibility-before-1-0.md) (its consequences: the
release notes come from the interface ledger, recorded before 1.0 and
binding from 1.0),
[0147](0147-a-feed-is-current-by-its-content.md) (a scheduled job's
liveness is a dated fact of the watch) · **Amended by:**
D-20261227-1953-6 (the coordinator's answer (a) to PF6, 2026-12-27
20:45, under the owner's leave over the test and landing system; point 6
built 2026-12-29, clockonce, roadmap M0.610), and the coordinator's
ruling of 2026-12-29 10:50 (the landing's rule of point 6, and a revert
let through); 2026-12-30 (block fastlane, roadmap M4.2; the owner's
D-20261230-0003, the study intakecare's finding 10): the intake rule's
fast lane opened only by a rating from a source other than the project,
skipping the waiting alone;
[0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
(2026-12-30: point 11's quote of D-20261224-0130-2: the rehearsal is the
project's test, and the plane takes every release of its line once it
passes)

## Context

The owner, 2026-12-27 15:26 (D-20261227-1526-5): for everything that
exists and everything to come it is written what is to be done, when, and
what to mind for compatibility -- updates of each source, security fixes,
breaking changes, migrations, releases, keys, certificates, dated rows,
hardware -- as working processes to the last detail, automated as far as
it goes; checks professional and covering classes of faults, never a gate
for one slip. He had said the second half before: on 2026-09-25
(`owner-register/words.jsonl:21`, a mechanism excludes the whole class of
fault), on 2026-12-22 04:45 (`:1721`, tests that test one occurrence and
only it are not professional) and 05:29 (`:1754`, registered as
D-20261222-1358: no check that something is not so).

On `develop` (80b8f1d13a8, re-read on 342d21d3e4d) one engine exists: the
intake rule (`atomos-intake`: a release taken a week after it came out,
56 days for a new series, at once for a severe fix) and the daily job
`upstream-watch` (`crates/atomos-watch/src/`, decision 0125's
amendment of 2026-12-26), which reads the upstreams of adopted and
generated crates and both locks, and the dated-row grammar of the CI's
lists (C-LISTS-1, C-LISTS-2). The recipes' `watch:` entries, the base
toolchain, data sets, firmware, keys and certificates, platforms and the
services the project rents are read by nothing; no page says per part
what, when and what to mind; about 48 of some 400 checks guard one slip
(the study's checks strand). How others do it was read for Chromium,
Android, Fuchsia, Google's monorepo, Windows, macOS, Fedora (CoreOS),
RHEL, SUSE, Debian, GNOME, NixOS and Arch, and for the EU Cyber
Resilience Act, NIST SSDF, TUF, OSV and the research on dependency lag
and on static checks (Tricorder, Infer).

## Decision

1. **Seven kinds.** Everything atomos keeps up is a part of one kind:
   *source* (everything taken from outside), *interface* (what atomos
   promises to others), *credential* (a key, certificate or trust anchor
   with a lifetime), *departure* (a dated exception), *release*,
   *platform* (hardware families, host distributions) and *service* (what
   the project runs on or rents). A new kind extends this record first,
   and [the maintainers' part](../upkeep/README.md) with its runbook.
2. **The record beside the part.** Each part carries one typed record in
   the file that already describes it -- a recipe, a crate's manifest, the
   toolchain file, a `Lifetime` beside the code that issues a credential --
   and in a directory `upkeep/` only where a part has no home in the tree;
   public facts only. Its fields: identity (purl, CPE, OSV name, or a Git
   repository and commit), what it follows, its series and that series'
   end, `update` (`automatic` by default; `manual: <reason>` or `static:
   <reason>`, each a departure with a date), `proves` (the claims and tests
   that prove an update), `mind` (typed compatibility points: interface
   rows, stored formats and their migrations, ABI floors, ceilings,
   lockstep groups), `undo` (`revert`, or `one-way: <why>`) and its owner,
   a role. One register reads every record by its existing reader; the
   manual's per-part pages, the watch's work list and the checks are
   generated from it; no second list of any fact. Completeness is held by
   construction: a record without its fields does not parse, and every
   issuing function takes a `Lifetime`, never a number of days (a row of
   `ci/owners.tsv` refuses a bare duration outside the register).
3. **One watch, three triggers, one item.** The upstream watch reads every
   part. A newer version (the intake rule decides), a known weakness (the
   one OSV-based matcher, roadmap M24.10) and a date (an expiry, a
   rotate-by, a series' end, a departure's day, a contract's end, a job's
   last good run) each become a dated work item of
   `atomos_intake::item`. The technology register's look and the module
   pages' recheck are date items of it. The items are published beside the
   watch's state, pulled by the coordination's dashboard and by `cargo
   xtask component show` (no credential of another host on the watch's
   host); an advisory's item stays unpublished while it is embargoed. A
   watcher that stopped is a date item too, and the watch itself is
   watched: the release gate refuses on an item table older than two of
   its periods. Every new feed reader is a parser with a fuzz target.
4. **The roll.** An item of an `automatic` part is carried out without a
   person: one change open per part, prepared by the part's own updater
   with its evidence (the upstream diff, the advisories fixed and brought
   in, the reverse closure, the `proves` claims), gated as any change; a
   red is reverted first and the part made `manual` with a dated item.
   Every other item becomes a brief whose body is its kind's runbook with
   the record's points.
5. **One runbook per kind,** in [`docs/upkeep/`](../upkeep/README.md),
   each with exactly the sections Trigger, Roles, Before, Steps, Checks
   after, Automatic or a person's, Undo, Records written, Signs of
   failure, Deadlines and Examples, in that order (held by C-DOCS-3). A
   step whose tool is not built names its carrier and roadmap row. The
   security path is one section of the sources' and the releases'
   runbooks: a fix is an ordinary atomos update (D-20261222-2237), with a
   drill twice a year.
6. **The clock judges where work lands.** Stages 1 and 2 judge what the
   tree says; a date is judged by `cargo xtask fold check` at the landing,
   by the release tier and by the watch, which opens the carrier's item 14
   days ahead -- the toolchain's rule (CONTRIBUTING §2; the coordinator's
   rulings of 2026-12-23 22:09 and 2026-12-24 11:50) made general. ~~*Subject
   to the owner's answer to PF6: the rule written for his decision
   D-20261224-0210 (CONTRIBUTING §9, item 3) names the contract stage's
   job `contract/obsolete` for a row of `ci/obsolete.tsv` past its day,
   and a choice between that rule and the coordinator's rulings is his.
   Until he answers, C-LISTS-1 judges the lists' days in stage 1 and
   `contract/obsolete` the obsolete rows' as they do today.*~~
   **Amended 2026-12-29** (clockonce, roadmap M0.610): PF6 answered (a),
   below. A debt's day a commit writes is held, in every stage, to no
   earlier than the author's day of that commit and at most three
   calendar months after it (C-LISTS-1; the coordinator's ruling of
   2026-12-29 on coretech-r53, D S-2: a row written on 27 December may end
   on 27 March, in place of 92 days). By the coordinator's ruling of 2026-12-29 10:50, a
   landing brings no debt past its day, and ends at least one where
   `develop` holds some: `cargo xtask validate fold` refuses a pick that does
   either -- a quarantine row counted as every list's until point 5 of
   [0424](0424-how-a-change-lands.md) is built -- but for a pick whose
   change is the exact inverse of a landed commit, judged on the trees,
   which goes first as 0424's point 7 has a revert go; the release tier's
   job `contract/expiry` refuses every debt past its day; and the owner's
   rule that a row of `ci/obsolete.tsv` past its day fails is kept there
   (CONTRIBUTING §10, "The calendar where work lands").
7. **Credentials.** One `Lifetime` type (valid for, renew before, warn
   before; renewal automatic, by a command, or by a ceremony) for every
   credential; one generated page of lifetimes and renewals; a successor
   introduced before its predecessor is retired; a one-way act (a dbx or
   SBAT revocation, a pool's feature upgrade, a raised floor) gated on
   proven recovery; every lifetime tested at its boundaries with the
   clock moved. **The release key has a successor** (the owner,
   D-20261227-1936-5): made in the same ceremony, its fingerprint in every
   release, kept offline in a safe apart from the first, never signing an
   update; it alone revokes the first and names a new one. **The release
   index expires 30 days after it is signed** (the owner,
   D-20261227-2253-10, PF5). How it is renewed in a month without a
   release -- a release at least every 30 days, or the index signed again
   with the one release key -- the owner's answer does not say: it stays
   open, the coordinator's to settle, and is not decided here. The update
   path is as safe as it can be on one ordinary web space (the same
   answer). Of Microsoft's trust anchors
   only what option ROMs need is kept and tracked (Q-323;
   D-20261227-1526-34).
8. **Promises.** One interface ledger records, per release, the
   configuration's keys, the command tree, the settings' definitions, our
   stored formats, the messages of the protocols between machines (roadmap
   M16.17), the module interface and the API surface. One check compares a
   build with the release before it: compatible, deprecating (warned for
   at least one release, its replacement named) or removing (only what
   warned; Q-583's N and N-1). Before 1.0 it reports (decision 0082); from
   1.0 it refuses. The release notes' "what changed" is its difference.
9. **Releases.** atomos is a rolling release (the owner,
   D-20261227-1936-4): the newest version is the one version; there are no
   fixed releases, no long-term version and no support period per version.
   A machine that stays behind gets no fix on its version; its way is the
   newest release, through the release before it where a minimum path
   says so. atomos itself has no end of security support: every view that
   would say one says instead how far behind the newest version a machine
   is, and since when (the dashboards' panel roadmap M7.13's), and
   `SECURITY.md` says the newest version is the one supported and a hole
   is mended in the next. The release gate refuses a release with an
   urgent advisory open without a VEX statement, a credential it relies
   on lapsing within the index's lifetime without a successor, a
   departure past its day, a watch whose item table is stale, or notes
   lacking the ledger's difference or a recorded gap (roadmap M2.21).
   How long the web space keeps a release is the publication's, the
   block releasedeploy's. A support period a law may ask of a product
   placed on the market (the EU Cyber Resilience Act's Article 13(8)),
   its ten-year retention and its reporting bind whoever places atomos on
   the market; whether and how atomos's publication states one is a
   question of the publication, the coordinator's.
10. **Checks are admitted by class** (CONTRIBUTING §7a rule 19). A check
    names the fault class and the requirement or decision it serves, says
    what to do when it fails, keeps false alarms rare, prefers
    construction (a type, one shared component, an owners row) over
    scanning text, and has breakers and passers. A check born of one
    incident is generalised to its class or not added. A rule's class is
    not self-declared: a construction names what it tests; a rule that
    reads literal text is a debt unless it names, per spelling, why no
    construction reaches it (data no type reaches); no rule is exempt by
    its name. The pipeline's own gates and working rules are judged by the
    same rule at the pipeline's intake (decision 0279 §7).
11. **A project's own upkeep** uses the same kinds: its dated facts become
    one finding kind *due* (what, when, its lead, the command that settles
    it) in `validate`, `status` and the health view, asserted by `atomos
    test` with the clock moved; and its upgrade path is proved before a new
    release rolls out: `validate` reads its configuration against the new
    release's interface ledger, and `atomos test` runs its images from the
    current release to the new one (D-20261224-0130-2: "then the person
    tests it on their project").

    **Amended 2026-12-30** ([decision
    0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
    item 11; D-20261229-2350-6, the coordinator's reading of the owner's
    words of 2026-12-29 21:52, "der Administrator muss also nicht
    eingreifen"): by that reading, the rehearsal of the update inside
    `atomos test` is the project's test, and the project's management plane
    takes every release of its line once the rehearsal passes, with no
    administrator act. The quote above stands as the owner's words of
    2026-12-24; what changed is the coordinator's reading of his newer
    ones, not a word of the owner's.

### The owner's questions

Each stands on the owner's one list (offene-fragen.md, 2026-12-27 16:30)
with its earlier decisions; the study's recommendation is marked.

- **PF1, answered** by D-20261227-2012-4 (the owner, 2026-12-27 20:12):
  what atomos does not take over stays an ordinary dependency from its
  makers, with the supply chain secured; it is not laid into the
  monorepo. The study's recommendation (a), every crates.io crate of the
  locks laid into the tree unchanged under a new kind of origin, is
  declined; the crates of both locks stay as they are, watched, judged
  against the advisories and taken by the intake's rule (point 3), and
  what atomos takes over is adopted as CONTRIBUTING §5d rule 47 says. How
  the supply chain is secured is the block dependencypolicy's.
- **PF2, answered** by D-20261227-1936-4: a rolling release (point 9).
- **PF3, open: the project's own machine after 2027-02-28**, when the
  build machines are deleted, for the watch, the gates, stage 3 and the
  release build (absorbs O1 and vm-1). (a) *recommended:* one machine of
  a build VM's size at the owner's; (b) a smaller one; (c) nothing fixed.
- **PF4, answered** by D-20261227-1936-5: the release key's successor
  (point 7).
- **PF5, answered** by D-20261227-2253-10 (the owner, 2026-12-27 22:53):
  the list of updates expires after 30 days (point 7). How it is renewed
  in a month without a release is not in the answer and stays open, the
  coordinator's. The index's 48-hour timestamp goes in any case
  (D-20261227-1526-9: no further key that confirms daily).
- **PF6, ~~open~~ answered (a)** by the coordinator, 2026-12-27 20:45,
  under the owner's D-20261227-1953-6 (the test and landing system wholly
  the coordinator's), keeping the owner's rule that a row past its day
  fails at the landing and in the release tier; built 2026-12-29
  (clockonce, roadmap M0.610): **where the clock judges dates.** (a)
  *recommended:* point 6, at the landing, the release and the watch; (b)
  as today, C-LISTS-1 in stage 1, which on 2027-01-31, 2027-03-22 and
  2027-03-24/25 turns every tree red at once.

## Alternatives

- **A central upkeep database or tracker** (Fedora's Anitya mapping, a
  ticket system): a second list beside the parts; refused for the record
  beside the part, as Debian, Arch, nixpkgs, Flathub, Chromium, Android
  and Fuchsia keep it.
- **One process per source** (a page each for the kernel, OpenSSL, Rust):
  hundreds of pages drifting apart; refused for one runbook per kind with
  the part's facts filled in from its record.
- **Bots that open tickets:** a batch list is about never acted on (Infer:
  about 0 % fixed as a list, over 70 % at review); refused for a roll that
  opens one gated change per part.
- **Keep judging dates in stage 1:** cliff days turn every tree red at
  once; refused for judgement where work lands (point 6): PF6 answered
  (a).
- **A signer that renews the index on the watch's request:** it would be
  the machine that fetches requests D-20261227-1526-9 declined; refused
  for one signing path, the release key's (point 7).
- **Version numbers in our formats for migration** (the research's "state
  version"): refused by Q-535; per-name evolution and roadmap M16's
  migrations instead.

## Consequences

- Decision 0125's watch is extended (recipes, toolchains, data sets,
  platforms, dates, liveness); the `technology-choices` job and C-DOCS-7's
  own clock end in it.
- The about 30 files of departures become one ledger on one type;
  surviving mutants and coverage gaps carry a falling budget, not dates.
- About 48 checks are removed, merged into five class mechanisms
  (dependency policy on the technology table, owned spellings, waits,
  typed list columns, the constructions the rules name) or generalised;
  about 14,000 lines of rule code go. C-CRYPTO-1 stays as the technology
  table's fence.
- The release index's 48-hour timestamp goes (D-20261227-1526-9).
- Roadmap M0.527, a standing row, records upkeep's yearly cost (160-270
  builder-days plus the series transitions) with the lag per kind as its
  measure.
- What it costs to reverse: the runbooks are pages and the admission rule
  a paragraph; the records and the watch are built by the blocks the study
  queued, each reverted alone.

## Amendment of 2026-12-30 (block fastlane; roadmap M4.2; the owner's D-20261230-0003)

Point 3's newer version is due by the intake rule, whose rule 2 took a
release at once where it fixed a severe advisory, whoever rated it. A
maintainer can publish an advisory about their own release on their own
repository, rated critical, and so open that fast lane for the release
they want in (the study intakecare, finding 10). Rule 2 now takes a
release at once only where a source other than the project that released
it rates a fix of it severe: CISA's KEV, NVD's own analysts, or a
numbering authority that is not the project's own. The source of each
rating is part of the finding the rule reads
(`atomos_intake::rule::Finding::severe_by`); NVD's own rating is read
beside a newer one of another source, never displaced by it. A rating
whose source is the project -- its own words, its own numbering
authority, or a forge's (GitHub's, GitLab's), which publishes a hosted
project's maintainers' rating as it stands -- and a database's, GitHub's
advisories' scores among them, count for rule 1's hold alone, and for no
person's alarm either. A record of malicious code in RustSec's database
raises the alarms -- rule 5's person for a release not yet followed and
the ceiling's -- but opens no fast lane (the coordinator's ruling of
2026-12-30 20:55 on the block's review, finding 3, choice (b)). The fast
lane skips the waiting alone: the key's check comes first as for every
release, and the verdict carries the day and the rating's source alone,
no profile and no mark on the version, so that no step after the intake
-- the comparison with the source's tag (roadmap M24.86), the stop of
changed build-time code (06-recipebootstraps, 03-buildtimestop), the
build and its tests -- can read it as leave to skip itself; what reaches
machines is what the owner signs into the release index
(D-20261229-2350-5; the coordinator's ruling simpler-r28 5 (d)). Point
4's roll and point 5's security path are unchanged: a fix is an ordinary
atomos update, quick where the lane is open and a week later where it is
not.
