# 0083 -- The incident assistant: a signed record in Git, guided phases, a rebuild from the project

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-436 to Q-439; the feature is the owner's idea); not built
(roadmap M4.42-M4.53) · **Amends:** Q-386 (exercises, not only restores,
run in the simulation alone) · **Amended by:** the owner's voice of
2026-12-22: journals are not sealed until atomos's own sealer (roadmap
M4.123) -- see the amendment at the end; the amendment of 2026-12-25
(M0.129 fix round 1, after Q-564 and decision 0161: a containment opens an
incident by itself);
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27 (an
incident closed by one administrator who holds `full`); the amendment of
2026-12-31 (the standards round norms-r19, finding 5, and
D-20261229-2358-10: the reporting clocks' starting points, the steps
within ISO/IEC 27035-1's phases) · **Research:** atomos-coordination
`research/incident-assistant.md`; the rebuild's order of secrets from
`research/cluster-secrets.md` §4.6 · **Paragraphs:** §6a, §12, §12d

> **Reopened 2026-12-23** (Nick, voice, 07:20, D-20261223-0720-4): whether
> the newest systemd's own sealing seals the journal well enough is tested
> first (the block systemd263); atomos's own sealer is built only if it
> does not, and then in the most elegant form. Where this record says that
> atomos seals the journal itself (roadmap M4.123), that holds only on
> that condition.

## Context

After a break-in into a machine or a cluster, an operator must contain it,
keep the evidence, rebuild and restore, report to authorities within
deadlines, and learn. The norms atomos follows (decision
[0088](0088-the-norms-atomos-follows.md)) ask for that process and for its
proof: ISO/IEC 27001 Annex A 5.24 to 5.28, ISO/IEC 27035's phases, NIST SP
800-61r3 (as a CSF 2.0 profile), IEC 62443-2-1 and 3-3 (auditable events,
recovery to a known secure state), NIS2 Article 23's 24 hours, 72 hours
and one month, the CRA's Article 14 for manufacturers, and GDPR Article 33.
The incident tools on the market (PagerDuty, incident.io, TheHive,
DFIR-IRIS) keep a record they cannot prove unaltered, and none can rebuild,
because none declares the infrastructure. atomos declares all of it.

## Decision

**After a break-in, the standard is a complete rebuild from Git** (F49.2,
as recommended): a new `atomos publish` from the project with fresh images
and the project vault's secrets *regenerated*, not merely re-wrapped --
the old vault stays readable in Git's history -- and data restored from
backups taken before the break-in. The immediate measure comes first:
rotate the keys and cut the machine off. **It is never automatic**: a
person detects the incident and starts it. The documentation states the
preconditions: Git and the build machine are unaffected, and the backups
predate the break-in. *(Amended 2026-12-25: a person starts it, but a
containment of decision 0161 opens one by itself; see below.)*

**`atomos incident` guides the operator through it** with three new verbs
in the command-line standard -- `open`, `record`, `close` -- beside `show`,
`list`, `verify` and `acknowledge`:

- **The record is in the project's Git**, `incidents/<id>/`, one file per
  event, each signed by an administrator's personal key (the scoped machine
  key of Q-381 cannot sign one, so opening is always a person's act) and
  chained to the one before by its digest. `validate` and the Management
  Server's push check refuse any commit that changes or deletes an event;
  every report submitted carries the chain head's digest, an anchor outside
  Git.
- **The phases are ISO/IEC 27035's**: open, assess and decide, contain,
  preserve, rebuild, recover, close and learn. *(Amended 2026-12-31: these
  are atomos's eight steps, not 27035's phases; ISO/IEC 27035-1 names five,
  and each step lies within one of them, two of the five carried by no
  step; see below.)* What atomos can do it does -- isolate a machine (never
  power it off, after RFC 3227), revoke keys, collect evidence, regenerate
  secrets in the order of the chain of trust, build, publish, choose and
  restore the last clean backup, write reports; what only a person can do
  it records. Operational-technology conduits are never cut by atomos: it
  names them, and the plant's procedure decides.
- **Clocks run from the moment of awareness**: NIS2 and Germany's BSIG,
  the CRA and the GDPR, each warned of by every command run in the project
  and exportable as a calendar. *(Amended 2026-12-31: the early warnings,
  the notifications and the GDPR's 72 hours run from awareness; NIS2's and
  the CRA's final reports run from the notification, or, for an actively
  exploited vulnerability under the CRA, from a corrective or mitigating
  measure being available; see below.)*
- **Evidence** is collected in RFC 3227's order of volatility -- a guest's
  memory from its host, a machine's memory, triage, journals, a ZFS
  snapshot sent raw off the machine -- encrypted while it streams, held on
  the backup hub under a hold pruning honours, and its chain of custody
  recorded as events.
- **Reports** are generated from the events alone: NIS2's five, the CRA's
  three, the GDPR's, a final report shaped as a postmortem with an annex
  mapping each section to the norms' clauses, an asset owner's report for
  IEC 62443-2-4, and STIX 2.1 indicators.
- **Closing** needs a second administrator's acknowledgement, and is
  refused while an administrator-supplied secret keeps its old value.
  *(Amended 2026-12-27 by decision 0418: one administrator who holds
  `full` closes, every other one told, and no second acknowledges; see
  below.)*

**Exercises run in the simulation alone** (as recommended): `atomos
incident open --exercise` runs against `atomos test`'s simulation of the
whole infrastructure, never against live machines. There are no exercises
in operation, as there are no restore drills (Q-386).

**Journals are sealed** (as recommended): systemd's Forward Secure Sealing
on every machine, its verification key in the project vault, so that a
journal altered after the fact fails `journalctl --verify`. Debian 13's
systemd 257 has the corrected scheme (after IACR ePrint 2023/867); the copy
in VictoriaLogs stays the stronger evidence. *(Amended 2026-12-22: journald
seals nothing until atomos seals the journal itself; see below.)*

## Alternatives

- **A narrower rotation in place as the default** (cluster-secrets
  question 2 (a)): forged credentials stop, but whatever the attacker left
  inside a cluster stays.
- **An incident service beside the project** (TheHive, DFIR-IRIS, a SaaS):
  a second control plane, its own vulnerabilities, and a record that proves
  nothing.
- **Opening incidents automatically from alerts**: an alert is not a
  decision, and a machine key that could open one could forge one.
  *(Amended 2026-12-25: this holds for every alert but a containment of
  decision 0161, which opens an incident by itself; see below.)*
- **Exercises in operation**: they risk the operation they practise for,
  and the simulation can do everything a live exercise proves.

## Consequences

- An incident leaves a record an auditor can verify end to end, and the
  rebuild is the one atomos can do better than any tool: the project is
  the whole truth.
- The rebuild costs hours of reduced service, measured in stage 3; the
  report states the actual recovery point.
- Authorities' portals (BSI's, ENISA's single reporting platform) have no
  interface: atomos writes the texts and records the submission; a person
  submits.
- Memory acquisition from `/proc/kcore` under `lockdown=integrity` is to
  be verified on the pinned kernel in stage 3, and the hardening must never
  add `kcore=off`.

## Amendments

### 2026-12-22: journals not sealed until atomos's own sealer

journald's Forward Secure Sealing is switched off on every machine
(`Seal=no`; the owner, by voice, 2026-12-22, Q-439 as amended). It broke by
itself -- a sealed file failed its verification after journald restarted,
and under a clock set wrong or stepped back -- and what it proved, a root
intruder could undo within their own epoch. The journals stay to be sealed,
by atomos itself, as checkpoints of its one log engine verified by the
device's public keys, with no key escrowed (roadmap M4.123, a condition of
1.0 without exception); there is no interim sealing of atomos's own.

Until then a machine's journal is **not tamper-evident**, and the incident
assistant's evidence says so of every journal it collects (M4.45): a
journal taken from a machine after a break-in proves nothing about entries
an intruder with root could have changed or removed. What the machine
shipped to the project's receiver before the break-in (decision 0122,
roadmap M7.5) stays as it was there, out of the intruder's reach, and is
the evidence to read first. The escrow of the verification key, and with
it the escrow's place in an incident's evidence, are gone.

### 2026-12-25: a containment opens an incident by itself

M0.129 fix round 1, the review's pair 1. "It is never automatic" (the
owner's voice, 2026-12-14, Q-436) and the rejected alternative "opening
incidents automatically from alerts" are superseded, for a containment, by
decision [0161](0161-graded-containment.md) and Q-564 (the owner's voice,
2026-12-15, about 21:40 to 21:55): every containment is reversible, logged
and opens an incident by itself -- the owner's later word over his earlier
one. The rule now: a person detects an incident and starts it, except that
a containment of decision 0161 opens one by itself; no other alert does.
How that opening is signed or adopted, given that an event is signed only
by an administrator's personal key, is a detail still to be written.

### 2026-12-27: an incident closed by one administrator

[Decision 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the
owner, voice, about 19:12, D-20261227-1912: every act on its actor's
permission alone). **Closing** needs no second administrator's
acknowledgement any more: an incident is closed by one administrator who
holds `full`, signed in its record with what was found and why, and is
still refused while an administrator-supplied secret keeps its old value.
Closing ends the reminder, never the delivery: every other administrator
is told of the incident and of its closing, with who closed it and why.

### 2026-12-31: the reporting clocks' starting points and 27035-1's phases

The standards round norms-r19 (finding 5, carried by the block
incidenttexts) read the decision's sentences on the clocks and the phases
against the texts they name: both claimed more than the texts give, and
this amendment says what holds.

**The clocks.** Not every clock runs from the moment of awareness: the
early warnings and the notifications, the GDPR's among them, do; the final
reports do not.

| Regime | Early warning | Notification | Final report |
| --- | --- | --- | --- |
| NIS2 (Article 23(4)) and § 32 BSIG | 24 h from awareness | 72 h from awareness (24 h for a trust service provider) | one month after the notification; where the incident is still ongoing then, a progress report, and the final report one month after its handling ends |
| CRA, an actively exploited vulnerability (Article 14(2)) | 24 h from awareness | 72 h from awareness | 14 days after a corrective or mitigating measure is available |
| CRA, a severe incident (Article 14(4)) | 24 h from awareness | 72 h from awareness | one month after the notification |
| GDPR (Article 33) | -- | 72 h from awareness of the breach | -- |

Each deadline is the duty of the party its law binds: the CRA's of the
manufacturer, whoever sells a product with atomos (decision
[0088](0088-the-norms-atomos-follows.md) as amended 2026-12-20), NIS2's
and the BSIG's of the entity that runs it, the GDPR's of the controller;
atomos's project reports none of them (D-20261229-2358-10). The assistant
warns its operator of each, naming the party, and submits nothing
(Consequences). Roadmap M4.44 is to build the clocks so; REQ-CLI-125 and
REQ-FLEET-7 say it.

**The phases.** ISO/IEC 27035-1:2023 names five phases -- *plan and
prepare*, *detect and report*, *assess and decide*, *respond* and *learn
lessons* -- and the eight steps of `atomos incident` are atomos's own,
each within one of them: open and assess and decide within *assess and
decide* (the declaration of an incident); contain, preserve, rebuild,
recover and close within *respond* (whose activities in 27035-1 include
the evidence, the recovery and the closing, and whose containment 27035-3
describes); learn within *learn lessons*. No step carries the other two:
*plan and prepare* is the project's `incidents:` block and its readiness
(roadmap M4.43) and the exercises in the simulation (M4.53); *detect and
report* is the monitoring, and decision
[0161](0161-graded-containment.md)'s decoys and scan counters (M5.128,
M5.129), outside the assistant. "The phases are ISO/IEC 27035's" says that
much and no more; REQ-FLEET-6 states the mapping.
