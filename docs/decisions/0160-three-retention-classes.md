# 0160 -- Three retention classes, and no consumer outlives its class

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-15 by the
owner's voice (about 23:40 to 23:50, gap-audit question Q10), recorded
2026-12-20 by the reconciliation of that day (R-03); built 2026-12-23 by
roadmap M7.51; amended 2026-12-31 by the privacy concept
([below](#amendment-of-2026-12-31-start-points-the-deleted-person-and-a-persons-own-logs)) ·
**Amended by:** [0445](0445-one-privacy-concept-every-kind-of-data-about-a-person-declared-once.md)
(each class a start point; the period `after_deletion`; a person's own
program logs personal detail; an acknowledgement above the European range) ·
**Amends:** [decision 0089](0089-dns-threat-feeds.md)'s refusal lines kept
for the journal's ninety days, [Q-136](../QUESTIONS.md#settled)'s ninety
days as the one figure for everything the journal holds · **Q-row:** Q-562 ·
**Paragraphs:** §6a, §11b, §12d

> **Reopened 2026-12-23** (Nick, voice, 07:20, D-20261223-0720-4): whether
> the newest systemd's own sealing seals the journal well enough is tested
> first (the block systemd263); atomos's own sealer is built only if it
> does not, and then in the most elegant form. Where this record says that
> atomos seals the journal itself (roadmap M4.123), that holds only on
> that condition.

## Context

atomos keeps data about people in several places: flow records, DNS
queries with the client's address, Suricata's alerts with addresses, the
sealed journal, incident records, containment actions, Grafana's trends.
Each feature that keeps something had, or would have had, its own period:
decision 0089 keeps every refusal line, with the client's address, for the
journal's ninety days (Q-136); Q-473 and roadmap M7.6 speak of "the one
`retention:` block", which nothing defined. The network-security gap audit
of 2026-12-15 (research `network-security-gaps.md`, question Q10) asked
for one rule.

The owner's rule, voice, 2026-12-15 about 23:40, as recorded that night:

- every sensitive setting, retention above all, is configurable by the
  user, "because works councils differ";
- defaults come from norms and literature -- BSI, ISO/IEC 27002 8.15,
  the GDPR's Article 5 -- and are consistent across features: no two
  values for information one feature needs from another;
- parameters are bundled, so that nobody sets hundreds.

The coordinator proposed the three classes below the same night; the owner
approved the three-class `retention:` block at about 23:50 and delegated
the exact defaults to the coordinator (on the coordinator's own responsibility), to be
researched from BSI, ISO 27002 and the GDPR with sources.

## Decision

**One `retention:` block in the project, three classes.** Every kind of
data atomos keeps belongs to exactly one class, and each class has one
period, which the project may change:

- **Personal detail** -- flow records, DNS queries and refusals with the
  client's address, intrusion-detection hits with addresses: short, about
  seven days as the proposal of 2026-12-15 put it.
- **Security evidence** -- incidents, containment actions
  ([decision 0161](0161-graded-containment.md)), the audit trail, the
  sealed journal: longer, from the norms. The coordinator's reconciliation
  of 2026-12-16 (A48) puts the journal here at Q-136's ninety days.
- **Anonymous aggregates** -- Grafana's trends and counters with no
  person in them: about thirteen months, so that a year compares with the
  year before.

**An incident holds what belongs to it.** An incident opened by the
incident assistant (decision 0083) or by containment freezes the personal
detail related to it as a legal hold, kept past its class's period until
the incident is closed.

**The build refuses a consumer that outlives its class.** A feature that
needs data longer than its class keeps it -- a dashboard over thirty days
of personal detail kept seven, say -- is an error of `validate`, naming the
feature, the class and the period.

**The defaults are sourced.** The figures above are the proposal of
2026-12-15; the final defaults are the coordinator's, researched with
sources (BSI OPS.1.1.5 and BSI's minimum standard for logging (Mindeststandard zur
Protokollierung),
ISO/IEC 27002:2022 8.15, GDPR Articles 5 and 32) before the block is built,
and each default names its source in the schema's documentation. The
manual states that in Germany a works council co-determines the
introduction of such recording on a company's network (§87(1) no. 6
BetrVG), as decision 0089 already says for the refusal log.

**The record's detail, for the row:** how personal detail is kept apart
from the evidence where both reach the journal (a journal namespace of its
own, or the fields dropped after the shorter period) is M7.51's to measure
and decide; nothing of it is decided here.

## Alternatives

- **A period per feature**, as 0089 and Q-136 had it: hundreds of settings
  and figures that contradict one another for the same data; the owner's
  rule rules it out.
- **Two classes** (personal and anonymous): evidence of an attack would
  then be kept either as briefly as personal detail, losing it before an
  incident is noticed, or as long as the trends, keeping addresses for a
  year.

## Consequences

- Decision 0089's refusal lines, which name a client's address, are
  personal detail: kept for that class's period, not for the journal's
  ninety days (A48), once M7.51 separates them from the evidence -- the
  sealed journal cannot drop single lines by class (Q-439), so until then
  they stay where the journal keeps them. *(Amended 2026-12-22: journald
  seals nothing until atomos's own sealer, roadmap M4.123, which seals the
  journal likewise and takes over its retention, R7; the reason stands.)*
- Q-136's ninety days become the security-evidence class's default for the
  journal, no longer the period of everything it holds.
- Every later feature that keeps data names its class; a new class needs a
  decision of its own.
- Built by roadmap M7.51: the schema, the sourced defaults, the legal hold,
  the build's check and the manual's page with the works-council note.

## Amendment of 2026-12-23: as built (roadmap M7.51)

Built by M7.51 (lane retentionclasses); what the row settled within this
record:

- **The block's words.** `retention` in the project's file, a part, its
  three periods `personal_detail`, `security_evidence` and
  `anonymous_aggregates`, each whole days from `1d` to `3650d`. The
  rulebook's glossary named `retention` a word not to use beside `keep`; it
  is now the block's word. Where the backup's own `keep` belongs is not
  settled here: its home is 03-yamlchoices' (roadmap M3.180; the
  coordinator's ruling of 2026-12-23).
- **Each period a choice** (Q-518, decision 0100): its home the project,
  written where the project keeps a kind of data of its class (D7) and
  refused where it keeps none, a period nothing keeps by doing nothing
  (§11b). Every project keeps its machines' journals, so
  `security_evidence` is written in every one; the other two once their
  keepers are built (M7.69 for the resolver's refusal lines, M7.53 for
  flows, M7.6 for the stores).
- **One value for the journal.** The machine's `journal.keep` (0100's
  choice, per machine) and the security evidence's period were two values
  for one kind of data. The project's survives -- this record puts the
  journal in the class, and the owner's answer of 2026-12-22 to evening
  item 15.3 puts global choices in the project -- and the machine's
  `journal` block is removed, refused at its line naming this record
  (decision 0082). `MaxRetentionSec=` is the evidence's period until the
  sealer applies it by true time (03-sealer, R7).
- **The defaults, sourced** (the coordinator's, as delegated): personal
  detail **7 days** -- the BGH held seven days' keeping of users'
  addresses lawful for finding faults and abuse (III ZR 391/13, 2014), the
  Federal Commissioner for Data Protection recommends seven days for logs
  that name addresses, GDPR Art. 5(1)(c) and (e) keep it at that low end;
  security evidence **90 days** -- the BSI's minimum standard for logging
  and detection (2.1, 2024), with ISO/IEC 27002:2022 8.15 and OPS.1.1.5
  asking for a stated period and naming none; the literature runs to a
  year (PCI DSS 4.0 10.5.1, OMB M-21-31), and ninety days is the German
  norm and the low end data minimisation favours; anonymous aggregates
  **397 days** -- a year and the longest month, so that a month compares
  with the same month a year before; aggregates name nobody (GDPR recital
  26).
- **Every kind of data of exactly one class**, by one function
  (`DataKind::class`): the kinds this record lists, and evening item 7.5's
  answer (b) -- an application's logs and traces personal detail, its
  metrics anonymous aggregates unless it says they carry persons.
- **The hold**: the incident, the kinds of personal detail, whose (every
  client's or named addresses), from when, open until the incident is
  closed; a hold of another class cannot be made. Keepers honour every hold
  through one judgement of an item's age against a true time.
- **The refusal**: a consumer -- whatever reads a kind over a window -- that
  reads further back than its class keeps, or reads a class the project
  keeps no period for, is refused at its window's line
  (`retention-outlived`).
- **Not settled here**: how personal detail is kept apart from the journal.
  The recommendation is a journal namespace of the resolver's, its period
  the personal detail's, applied by true time as the sealer applies the
  evidence's; dropping fields after the shorter period cannot work on a
  sealed or checkpointed journal, whose entries are hashed whole. Measured
  and decided by M7.69: the coordinator accepted the split of this work out
  of M7.51 on 2026-12-23. Until M7.69 lands, the refusal lines stay in the
  journal and are kept for the security evidence's period, and
  `personal_detail` cannot be written; a works agreement's shorter period
  for them cannot be set apart from the evidence's.
- **A copy of the journal is journal** (the coordinator's ruling of
  2026-12-23): wherever a copy is kept -- a machine's snapshots, its site's
  backup at the hub -- it is aged by `security_evidence`, one period per
  class. Not built by M7.51: today the hub keeps a journal's copy for the
  backup's `keep`. Its carrier is M3.180, which settles the backup's
  `keep`. *(Carrier amended 2026-12-31: roadmap M10.12, see the amendment
  of that day below.)*

## Amendment of 2026-12-31: start points, the deleted person, and a person's own logs

By [decision 0445](0445-one-privacy-concept-every-kind-of-data-about-a-person-declared-once.md)
§3 (the privacy concept; the coordinator's ruling D-20261229-2306 on the
study privacyconcept's points, and the answers named below), built by
roadmap M7.117:

- **Each class's period runs from a start point**, declared with each kind
  (ISO/IEC 27555's and DIN 66398's deletion classes, as the study read
  them): `recorded`, from when the item was written, this record's meaning
  until now; `event_ended`, from when its event ended, as an incident's hold
  already works; and `deleted`, from the day a person's account is deleted,
  never from the day it is deactivated. The classes stay three; a start
  point is no class, and "a new class needs a decision of its own" stands.
- **The period `after_deletion`** runs from `deleted`: 30 days by default,
  a period of this record's `retention` block like the three others, which a
  project may change, above 30 days only with the acknowledgement below
  (D-20261229-2343-5 as the coordinator amended it on 2026-12-30, his reading
  of the owner's D-20261229-2343-4, told to him); a site may write it
  shorter, never longer (D-20261229-2152-14, the owner's: retention is set
  per project). The kinds that take it are the person's own content -- her
  home, synchronised settings, personal drive folder, consent table, network
  profiles and caches. Never her account's pseudonymous number, which stays
  and is never given again; and never her name where a record must be kept
  by law or by its owner's rule: there the name stays for that record's own
  period, and nowhere else (D-20261229-2343-5; GDPR Art. 5(1)(e), 17(3)).
  In backups her data age out with the backup's `keep`, and every restore
  applies the erasure before anything is given back.
- **A person's own program logs** (`user-<uid>.journal`, the journal's
  files per person, Q-557) are personal detail, 7 days by default, as
  evening item 7.5's answer (b) classes an application's logs; the rest of
  the journal stays security evidence (D-20261229-2306). This is a forensic
  trade-off, stated: a person's own programs' lines older than a week are
  gone, while what security needs about her -- logins, elevations, access
  decisions -- stays in the system journal for the evidence's period.
- **An acknowledgement above the European range**: `personal_detail` or
  `after_deletion` above 30 days, or `security_evidence` above 365 days, is
  a warning the project acknowledges with its reason, in Q-585's form (the
  French authority's six months to a year for access logs, the BSI's 90
  days) (D-20261229-2306).

## Amendment of 2026-12-31: the backups' days in this block (roadmap M3.180)

Built by M3.180 (lane retentionhome), on the owner's answer of 2026-12-22
to evening item 15.3 ("the journal's days and the backups' days stand in
the project's `retention`") and the coordinator's ruling of 2026-12-23
above, which left the backup's `keep` to M3.180:

- **The backups' period stands in this block**, as `retention.backups`:
  how long a hub keeps a backup, in whole days from the backup's `every` to
  `3650d`, `90d` recommended (a quarter: longer than an intrusion commonly
  goes unseen before the data it encrypted is missed). A choice (Q-518,
  decision 0100), written where a pool of the project holds its site's
  backups and refused where none does, as the backup's `keep` was.
- **It is no fourth class.** This record's classes are of the kinds of
  data atomos keeps; a backup is a copy of whatever a machine holds -- a
  person's files, a service's data, its journal -- and its period says how
  far back a restore reaches, not how long a kind of data is kept. No kind
  of data is a backup (`DataKind::class` is unchanged), and the classes stay
  three; a new class still needs a decision of its own. The block's keys
  are the three classes' periods and the backups' (`retention::Key`).
- **`backup.keep` is removed**, refused at its line naming this record and
  its home ([decision 0082](0082-no-compatibility-before-1-0.md)); the
  hub's thinning reads the one value, `retention.backups`.
- **A copy of the journal is journal** stands as ruled; **its carrier is
  amended** by the coordinator's ruling of 2026-12-31 on this block's
  review (decision 1, option (a)): not M3.180 but roadmap M10.12, carried
  by 03-backuppull, where the hub's thinning, a shell program today, is
  replaced in Rust and judges each dataset by the one thinning function --
  a second path in the shell is not built. M10.12 takes the ageing as a
  condition, with a test on a hub's journal dataset. Until it lands the
  hub keeps a journal's copy for `retention.backups`. Where the security
  evidence is kept fewer than the ninety days -- a works agreement's
  period among such -- the warning below says at the project's line, with
  the days, that the hub keeps a machine's journal longer, and the
  backups' days are among the facts its acknowledgement answers: a works
  agreement must not be believed kept when it is not. A period of ninety
  days or more raises no warning, and nothing says the hub keeps longer;
  M10.12 closes that gap -- its row names the example of a works
  agreement of 120 days with backups of 365 (the coordinator's ruling of
  2026-12-31 13:29 on the second review of M3.180's block, decision 1
  (a)).
- **A period of security evidence below the recommendation warns**: the
  period stays the project's choice, and fewer than the ninety days is a
  weakening held until the project acknowledges it with its reason
  (`security-evidence-kept-short`, held low, as `threat-feed-left-out`
  is) -- a works agreement's period among such reasons (archreview-r103
  R103-17).
