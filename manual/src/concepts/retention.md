---
type: explanation
area: security
---

# Retention: three classes

An atomos machine keeps data about what happens on it and on its networks,
and some of that data is about people: the addresses of the clients a
resolver answered, the names in a login's journal lines. How long each of
these is kept is a decision with two sides. Kept too briefly, the evidence
of an attack is gone before anyone notices the attack. Kept too long, it
is personal data held without a need, which data protection law forbids.
This page explains how atomos settles the question once for a whole
project: three classes of data, one period for each, and a check that no
feature keeps or reads anything longer than its class allows.

## The three classes

Every kind of data atomos keeps belongs to exactly one class (decision
0160):

| Class | What belongs to it | Recommended |
| --- | --- | --- |
| **Personal detail** (`personal_detail`) | What names a person or a client: DNS queries and refusals with the client's address, flow records, intrusion-detection hits with addresses, an app's own logs and traces | 7 days |
| **Security evidence** (`security_evidence`) | The journal, incidents, containment acts, the audit trail of administrators' acts, the ledgers' records (the velocity brake's decisions) | 90 days |
| **Anonymous aggregates** (`anonymous_aggregates`) | Counters and trends with no person in them: atomos's own metrics, an app's metrics | 397 days |

A class is a promise about the data, not about the program that holds it.
Two features that keep the same kind of data keep it for the same period,
and a feature that reads data from another reads it under the other's
period. Three periods replace what would otherwise be one period per
feature, each with its own figure for the same data.

## Where the periods are written

The periods are written once, in the project's file, `atomos.project.yaml`,
and hold for every machine of the project. `atomos init` writes the block
as `retention:` with one line beneath it, `security_evidence: 90d`, and a
comment that gives the reason. [Your first image](../get-started/first-image.md)
shows the whole project file it writes.

Each period is a choice, like every other choice of
[the configuration language](the-configuration-language.md): nothing fills
it in. `atomos init` writes the recommended period with its
reason, and `atomos validate` refuses a project that does not write one,
showing the line to copy.

A period is written exactly where it applies: where the project keeps a
kind of data of its class. Every machine keeps its journal, so every
project writes `security_evidence`. The other two classes apply once the
project builds something that keeps their kinds apart:

- **Personal detail** applies once the resolver's refusal lines are kept
  apart from the journal, or once flow records are kept. Until then, the
  refusal lines stay in the journal and are kept for the security
  evidence's period, as decision 0160 records.
- **Anonymous aggregates** apply once the project's telemetry stores keep
  metrics.

Before that, a period written for either class is refused at its line. A
period nothing keeps by would look like a protection and do nothing.

## The backups' period

Where a pool of the project holds its site's backups, the block also
writes how long the hub keeps a backup, `backups: 90d`: the owner put the
backups' days in the project's `retention` beside the journal's, so that
one place says every period the project keeps anything for. It is no
fourth class. A backup is a copy of whatever a machine holds -- a person's
files, a database, the journal -- and its period says how far back a
restore reaches, not how long a kind of data is kept. It reaches from the
days between two backups (`backup.every`), since a hub that kept less
would hold no backup in between, to ten years, and ninety days is
recommended: longer than an intrusion commonly goes unseen before the data
it encrypted is missed. The [backups](backups.md) page says what the hub
does with it.

## Where the recommendations come from

The owner's rule is that the defaults come from norms and literature, and
are consistent across features. Each recommendation names its source:

- **Security evidence, 90 days.** The BSI's minimum standard for logging
  and detecting cyber attacks (Mindeststandard zur Protokollierung und
  Detektion von Cyber-Angriffen, version 2.1, 2024) asks that logs relevant
  to detection be kept for ninety days. Attacks are commonly found weeks
  after they began, and ninety days leaves room to look back. ISO/IEC
  27002:2022, control 8.15, asks for a stated retention that serves
  evidence without naming a figure, and the BSI's IT-Grundschutz module
  OPS.1.1.5 (logging) asks for the periods to be set in a logging concept,
  in line with the law. The literature runs to a year. PCI DSS 4.0
  (requirement 10.5.1) and memorandum M-21-31 of the Office of Management
  and Budget of the United States keep logs for twelve months. Ninety days is the
  German norm and the low end that data minimisation favours.
- **Personal detail, 7 days.** The German Federal Court of Justice held
  that a provider may keep the addresses its users had for seven days to
  find and stop faults and abuse (BGH, judgment of July 3, 2014, III ZR
  391/13), and the Federal Commissioner for Data Protection recommends
  seven days for logs that name addresses. The GDPR's data minimisation
  and storage limitation (Article 5(1)(c) and (e)) keep the period at that
  low end; its Article 32 is why detail is kept at all: detecting an
  attack needs it.
- **Anonymous aggregates, 397 days.** Comparing a month with the same
  month a year before needs a year and that month: at most a leap year and
  31 days. Aggregates name nobody, so data protection law does not apply to
  them (GDPR recital 26), and nothing asks for less.

Each period may be set from one day to ten years. A security evidence
period below the ninety days is a weakening: `atomos validate` and the
build hold it as `security-evidence-kept-short`, naming the ninety days
and the BSI's standard, until the project acknowledges it with its reason
in its `acknowledge` -- a works agreement's period is such a reason, and
the acknowledgement keeps it on record.

## The works council

In Germany, a works council co-determines the introduction and use of
technical equipment that can monitor the behaviour or performance of
employees (§87(1) no. 6 of the Works Constitution Act, BetrVG). The
journal, the resolver's refusal log and flow records on a company's
network are such equipment. The periods on this page are recommendations from
norms, not an agreement: a works agreement may set others, and the owner
made every period the project's to set for that reason: works councils
differ. Write the agreed period in the project's `retention`,
and every feature of the class follows it.

One limit stands for now. The resolver's refusal log is personal detail,
but until atomos keeps it apart from the journal, it stays in the journal
and is kept for the security evidence's period. `personal_detail` cannot
be written before then. A works agreement that sets a shorter period for
the refusal log than for the evidence cannot be applied to it yet.
Shortening `security_evidence` to that period would cut every piece of
evidence with it, below what the BSI asks for.

## An incident holds what belongs to it

An incident freezes the personal detail it concerns as a legal hold: the
detail of the clients the incident names, from the time it names, is kept
past its period until the incident is closed. After that, it ages by its
period again, and is gone at the next pass of its keeper. The incident
assistant and containment set the hold; every keeper honours it when it
deletes by age. A hold covers personal detail alone, as decision 0160 says
it.

## No feature outlives its class

A feature that reads a kind of data over a window -- a dashboard over
thirty days of flows, a buffer of a device's metrics, a search over the
refusals -- may not reach further back than its class keeps the data.
atomos refuses one that does, naming the feature, the class and the
period (`retention-outlived`, among the [warnings](../reference/warnings.md)).
The remedy is a shorter window, or a longer period for the class, which
then holds for every kind of it. No feature of the configuration reads
over a window yet: the check is in place, and `atomos validate` applies it
to each such feature as it arrives, the telemetry stores' dashboards and
the flow records among the first.

## What the classes do not cover

The classes are about how long atomos keeps data as data. Some limits of
that are worth knowing:

- **Copies in backups.** A machine's snapshots and its site's backups
  copy its datasets, the journal's among them. The machine keeps its own
  snapshots two weeks, the window from which a single file comes back at
  once; the hub keeps its backups for the backups' own period
  (`retention.backups`, beside the classes and none of them: a backup
  copies whatever a machine holds, and its period says how far back a
  restore reaches). A restore brings the copy back.
  A copy of the journal is journal, and is to be aged by
  `security_evidence` wherever it is kept; until that is built, the hub
  keeps a journal's copy for the backup's period, and where that is the
  longer, a short security evidence's warning says so with the days.
- **Evidence an incident needs longer.** A hold covers personal detail.
  The journal of an incident that lasts longer than the evidence's period
  loses its earliest entries unless the period is longer.
- **Not legal advice.** The recommendations are drawn from norms and
  rulings, and they are atomos's best reading. What a project must keep,
  and may keep, depends on its own legal duties: tax and commercial law,
  a sector's rules, a works agreement.

## Related

- [The configuration language](the-configuration-language.md)
- [Journal integrity](journal-integrity.md)
- [Backups](backups.md)
- [Your first image](../get-started/first-image.md)
