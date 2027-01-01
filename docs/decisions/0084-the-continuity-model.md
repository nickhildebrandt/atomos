# 0084 -- The continuity model: objectives on workloads, context on sites, recommendations derived

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-441 to Q-443); the derivation's formula and its sourced
inputs are the research's, as the owner asked ("researched, not invented");
not built (roadmap M5.23, M5.24, M5.38-M5.41, M10.22) · **Amends:** Q-361 (a
standby site is warm by continuous replication by default, no longer
restored from the newest backup alone), M5.23's written `survives:` (now
derived), [0058](0058-the-backup-role.md) · **Research:**
atomos-coordination `research/continuity-model.md` · **Paragraphs:** §12,
§14 · **Amended by:** [0127](0127-volumes-replicated-by-atomos.md);
[0154](0154-one-taxonomy-of-findings.md); the owner, 2026-12-18 to 20 (Ceph
struck);
[0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
(2026-12-28: the objectives order the healing after a loss; the recovery
point measured and shown, never a ground for starting by itself);
D-20261227-1930 and D-20261227-2253 (the owner, 2026-12-27: where a
majority of the sites remains the system heals itself; nothing on
ordinary storage starts elsewhere by itself after an unplanned failure)

> **Amended 2026-12-28** by
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
> (the owner, D-20261227-1930 and -2253). **The objectives order the
> healing** after a site's loss: `recovery_time` shortest first, each
> workload first at its `minimum_capacity`, along `uses`; what does not fit
> stays down and is named. **`recovery_point` is measured, never a ground
> for starting by itself:** the copies' age is warned of at half, as below,
> and shown in the preview a person sees before a workload on a volume, or
> on a key-value store that keeps its keys without copies of its own, is
> started from an older copy, which atomos never does by itself after an
> unplanned failure (D-20261227-2253); where atomos's PostgreSQL or S3
> takes over by itself between sites, the replication lag it loses is
> measured against it and shown. **The
> feasibility statement** counts a person's time where a person acts,
> measured in the site exercises (roadmap M4.53), "not yet measured" until
> then, and prints what a cut-off writer wrote before its fence -- set
> aside, not lost -- apart from what is lost.

> **Amended 2026-12-20** by [decision 0127](0127-volumes-replicated-by-atomos.md)
> (reconciliation R-44, R-51): **no synchronous replication across sites**
> -- the option below is struck (the owner, voice 2026-12-20 about 03:35 to
> 03:50, F10: "no synchronous variant", only an asynchronous standby that
> can take over; roadmap M5.39 dropped). **Ceph is gone** (owner,
> 2026-12-18, confirmed by voice 2026-12-20; roadmap M5.10): rbd-mirror's
> snapshot mirroring and Ceph's stretch mode describe nothing atomos has;
> across sites the standby is CloudNativePG's replica cluster, atomos S3's
> bucket replication and atomos's own incremental raw sends of the volumes
> that do not replicate themselves (0127). The text below stays for its
> reasons.
>
> **Amended by [0154](0154-one-taxonomy-of-findings.md):** a site's
> `people` is required, never estimated (the owner, 2026-12-20, dependency
> model Q1).
>
> **Amended 2026-12-30** (moveremoval; the owner's D-20261227-1930 and
> D-20261227-2253, in
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)):
> **what the standby takes by itself, and what waits for a
> person.** Where a majority of the sites remains, the stores and every
> workload of the project whose data are in atomos's PostgreSQL or S3 heal
> by themselves at the standby, no person needed (D-20261227-1930: "the
> system heals itself wholly"). A workload on ordinary storage waits for one
> administrator's declaration that its site is out of service
> (D-20261227-2253: "never started from an older copy or a backup by
> itself: it waits for a person"), as do a site's own workloads -- its own
> data written at its site only, or held there by the workload's
> `stays_at:` (standbysite1) -- and everything where no majority remains.
> Inside a site nothing on ordinary storage moves after an unplanned
> failure; a planned move loses nothing ([decision
> 0127](0127-volumes-replicated-by-atomos.md), amended 2026-12-30).

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): the
recommendations count machines, not "servers"; the cited hardware fault
rate is the source's own measurement and stays.

## Context

Q-361 decided how several sites work and M5.23 sketched recovery
objectives on workloads. What was missing was a model in the standards'
own terms, a basis on which atomos may recommend a second machine or a
second site without inventing thresholds, and a decision on how data
crosses between sites. The owner set the frame on 2026-12-14: workloads
carry their importance in the standard terms; the project carries its
context; the analysis derives recommendations from both, with thresholds
researched; replication between sites is chosen in the project, its loss
and caveats stated transparently.

## Decision

**A workload states its objectives in the standards' terms**, as fields of
the workload (Q-396), with no wrapper:

| Field | Term | Standard |
| --- | --- | --- |
| `tolerable_downtime` | maximum tolerable period of disruption (MTPD) | ISO 22301 8.2.2; BSI 200-4 |
| `recovery_time` | recovery time objective (RTO), derived from the MTPD where not written | ISO 22300; BSI 200-4 |
| `recovery_point` | recovery point objective (RPO) | ISO 22300; BSI 200-4 |
| `minimum_access`, `minimum_capacity` | minimum business continuity objective (MBCO) | ISO 22300; ISO/IEC 27031 |
| `confidentiality`, `integrity` | protection need: normal, high, very high | BSI 200-2 §8.2.1 |

Availability's protection need is *derived* from `tolerable_downtime`, as
BSI 200-2 defines it, never written twice. A `recovery_time` above
`tolerable_downtime` is an error. **Modules prefill what they know** -- the
protection need of what they ship (the vault, atomos CA and identity at
very high) and their dependencies -- never an organisation's downtime;
**objectives are inherited along dependencies** by BSI 200-2's maximum
principle. What a workload must survive (`survives:`) and its `replicas`
are derived from these objectives and printed, no longer written.

> **Note (2026-12-29, the coordinator's reading, D-20261229-2222):** BSI
> 200-2 §8.2.1 gives its table of protection-need categories as an example
> an institution adapts. atomos fixes its bounds for availability after
> that example -- more than 24 hours tolerated `normal`, one hour to 24
> `high`, under one hour `very_high` -- and derives the need from
> `tolerable_downtime` by them. The sentence above stands as written.

> **Note (2026-12-30, the coordinator's reading of Q-442,
> D-20261230-1927-8):** BSI 200-4 ch. 7 and ISO 22300:2025 §3.1.58 ask the
> recovery time objective to be shorter than the maximum tolerable period
> of disruption; a `recovery_time` equal to `tolerable_downtime` is an
> error too. The sentence above stands as written.

**The project carries its context**: per site the people who work from it
(`people`), its working hours (`hours`, a weekly time), and its country,
which exists already; the number of sites is derived. A fact without a
conservative value, such as headcount, is never required: when it is
absent, the derivations that need it are off, and `validate` says so in
one line.

**atomos derives two kinds of statement**, each printed with what it rests
on:

- **Feasibility.** What the project can achieve -- the recovery time and
  point achievable, the restore time *measured* by the restore test before
  every publish (Q-386) -- against every stated or inherited objective; an
  objective that cannot be met is a warning that names the cheapest step
  that closes it.
- **Cost.** A measure is recommended only where its expected yearly saving
  exceeds its yearly cost: people × hourly labour cost of the country
  (Eurostat) × yearly server hardware fault rate (8 %, Vishwanath and
  Nagappan, SoCC 2010) × outage hours removed within `hours`, against the
  measure's documented yearly cost. With German labour costs that puts a
  second machine at about 30 people and three machines at about 150 -- the
  owner's examples (10 people: nothing; 50: a second machine) follow, and no
  threshold is a constant in the code.

**Replication between sites is chosen in the project**: a plain restore
from backup, continuous asynchronous replication, or synchronous
replication where it fits. **Continuous asynchronous replication is the
default**, with a recovery point of seconds to minutes: CloudNativePG's
replica cluster at the standby site, rbd-mirror's snapshot mirroring for
Ceph volumes, and the backup copies as before. **Synchronous replication is
an option**, offered where `recovery_point: 0s` is stated or inherited and
the measured p99 round trip between the sites is at most 10 ms; its price
-- writes stop at the primary when the link parts -- is said. atomos
measures the real replication lag, the hubs' newest backup and WAL, and the
round trip, and warns at half the recovery point. Ceph's stretch mode is
excluded: it spans sites and needs a witness (Q-361).

## Alternatives

- **Fixed thresholds** ("a second machine from 50 people"): invented, and
  wrong for every country and every working week but one.
- **Recommendations without stated objectives**: nothing to check them
  against; atomos prints what is achievable instead, and judges nothing.
- **Synchronous replication by default**: a commit pays one round trip
  more, and the BSI's 200 km between data centres means at least 2 ms;
  georedundancy and synchronous replication largely exclude each other.
- **A standby restored from backup alone** (Q-361 as first written):
  hours to recover and a recovery point of the backup interval; it stays
  the choice where a project writes it.

## Consequences

- The documentation explains the terms, the formula, and each replication
  mode's loss and limits openly (decision
  [0087](0087-the-documentation-explains-the-principles.md)).
- The restore time is a measurement, so the recommendations improve as the
  project's data grows and its restore test runs.
- Whether `zfs send` may serve a live standby of a ZFS volume, which
  touches decision 0058, is not decided here; it waits for the backup
  strategy's re-evaluation.
