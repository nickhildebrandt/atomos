# 0083 -- The incident assistant: a signed record in Git, guided phases, a rebuild from the project

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-436 to Q-439; the feature is the owner's idea); not built (roadmap
M4.42-M4.53) · **Amends:** Q-386 (exercises, not only restores, run in the
simulation alone) · **Research:** atomos-coordination
`research/incident-assistant.md`; the rebuild's order of secrets from
`research/cluster-secrets.md` §4.6 · **Paragraphs:** §6a, §12, §12d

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
predate the break-in.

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
  preserve, rebuild, recover, close and learn. What atomos can do it does
  -- isolate a machine (never power it off, after RFC 3227), revoke keys,
  collect evidence, regenerate secrets in the order of the chain of trust,
  build, publish, choose and restore the last clean backup, write reports;
  what only a person can do it records. Operational-technology conduits are
  never cut by atomos: it names them, and the plant's procedure decides.
- **Clocks run from the moment of awareness**: NIS2 and Germany's BSIG,
  the CRA and the GDPR, each warned of by every command run in the project
  and exportable as a calendar.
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

**Exercises run in the simulation alone** (as recommended): `atomos
incident open --exercise` runs against `atomos test`'s simulation of the
whole infrastructure, never against live machines. There are no exercises
in operation, as there are no restore drills (Q-386).

**Journals are sealed** (as recommended): systemd's Forward Secure Sealing
on every machine, its verification key in the project vault, so that a
journal altered after the fact fails `journalctl --verify`. Debian 13's
systemd 257 has the corrected scheme (after IACR ePrint 2023/867); the copy
in VictoriaLogs stays the stronger evidence.

## Alternatives

- **A narrower rotation in place as the default** (cluster-secrets
  question 2 (a)): forged credentials stop, but whatever the attacker left
  inside a cluster stays.
- **An incident service beside the project** (TheHive, DFIR-IRIS, a SaaS):
  a second control plane, its own vulnerabilities, and a record that proves
  nothing.
- **Opening incidents automatically from alerts**: an alert is not a
  decision, and a machine key that could open one could forge one.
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
