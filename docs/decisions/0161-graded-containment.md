# 0161 -- Graded containment: freeze and fence, never shut down

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-15 by the owner's voice
(about 21:25 to 22:00), its fine-tuning delegated to the coordinator the
same night; recorded 2026-12-20 by the reconciliation of that day (R-05);
not built. A study of the state of the art comes first (roadmap M5.127),
then the engine (M5.127), the internal decoys (M5.128) and the scan counters
(M5.129) · **Q-row:** Q-564 · **Related:** [decision
0097](0097-the-velocity-brake.md) (the velocity brake), [decision
0083](0083-the-incident-assistant.md) (the incident assistant), Q-436 ·
**Paragraphs:** §6a, §12 · **Amends:** [0097](0097-the-velocity-brake.md)
(the containment engine) · **Amended by:**
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(containment stays outside the register)

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325): **containment stays outside
> the admission register.** A fence or a freeze is an automatic,
> reversible measure, not a decision on a subject's standing, and is never
> an act of the register; it never restricts an administrator's key, a
> plane instance or a revocation.

## Context

atomos filters by lists, by country, by Suricata's signatures and by rate.
None of that answers a device of the project's own that is taken over: a
laptop that scans its network, a server that talks to a controller, a hub
or a CA that an attacker uses. The network-security gap audit of
2026-12-15 (research `network-security-gaps.md`, question Q2) asked how
atomos responds, and decision 0097 already counts "the containment engine
(F25)" among the executors of its brake, with no record of what that
engine is.

The owner's rules, voice, 2026-12-15, as recorded that night:

- **Port scans** are counted and shown in Grafana, never banned
  automatically (about 21:25); Suricata's graduated response, on real
  flows, handles real attacks.
- **A project's own addresses** -- machines, sites, hubs, the cluster --
  are never blocked per se by a list or a country; a captured atomos device
  or cluster must still be containable, by a graded response that weighs
  locking oneself out against the harm.
- A first, cautious model that only alerted on infrastructure was **"too
  timid"** (about 21:30): the response must be complete and cover every
  case, because at night nobody may act for twelve to fourteen hours.
- **No rule depends on the time of day** (about 21:40); the night was only
  an example. The fine-tuning was delegated to the coordinator.
- **Approved** (about 21:55): "I like it" (translated from the German) -- with the instruction to
  verify it against the state of the art (EDR, NDR, automatic containment
  in SOAR, NIST SP 800-61r3, and how CrowdStrike, Darktrace and Fortinet do
  it): where it is weak, and what is missing.
- **Internal honeypots** (about 22:00): yes, on by default for every
  internal network.

## Decision

**Freeze and fence, never shut down.** A device of the project's own that
shows compromise is contained surgically and automatically; nothing is
switched off.

- **Prevention.** Infrastructure -- the Management Server, the CA, the
  backup hubs, cluster members, site links -- always runs with an egress
  allowlist derived from the project.
- **Signals**: Suricata's network signals, a violation of the egress
  allowlist, an anomaly of authentication or administration, and canary
  tokens, among them the decoys below.
- **Thresholds** (the coordinator's, delegated 21:40): a canary's hit
  alone suffices, its false positives being near zero; containing
  infrastructure otherwise takes two independent signals; containing a
  client takes one certain signal. The same rules hold at every hour.
- **What containment does to infrastructure**: its egress fenced to the
  allowlist alone; its privileged acts frozen -- the CA issues nothing new
  and accepts only restricting statements, the Management Server publishes
  nothing, a hub accepts no deletion and no change of retention; a cluster
  member isolated only while quorum remains, never the last one; its
  evidence snapshotted (security evidence, [decision
  0160](0160-three-retention-classes.md)); alerts that escalate.
- **What containment does to a client**: the destination blocked first,
  then a time-limited quarantine of the device that always keeps the
  management plane (the first model of 2026-12-15, which the owner's
  "too timid" widened for infrastructure and never struck for clients).
- **Never cut**: the management plane -- access through the SSH CA and
  the console -- whatever is contained.
- **Reversible, logged, an incident.** Every containment can be released,
  is logged, and opens an incident by itself (decision 0083); a person
  releases it, or rebuilds as Q-436 says. Escalation reaches further
  administrators when nobody acknowledges.
- **Probation.** A new Suricata rule runs alert-only before it may trigger
  containment.
- **A brake against mass self-harm.** When more than a few machines
  trigger at once -- a bad rule update, say -- automatic containment
  pauses and a top alert is raised. The owner made this brake an instance
  of the one velocity brake (2026-12-16 about 08:42, decision 0097); under
  the coordinator's reading of 2026-12-16 (research `velocity-brake.md`),
  containment keeps running beyond it only on signals that cannot be
  spoofed. Decision 0097 counts containment as a response, alerted and
  never blocked by the brake; how the pause and that rule meet is the
  engine's to state when it is built (M5.127).
- **Internal decoys.** Every internal network gets a derived decoy address,
  low-interaction: an nftables rule that logs and signals, no service and
  no daemon. Any connection to one is lateral movement, a canary-grade
  signal that contains the source device. There is no honeypot facing the
  internet. Grafana's panels and a lateral-scan disturbance of `atomos test`
  come with it (M5.128).
- **Port scans** are counted, shown in Grafana and never banned (M5.129).

**First, the state of the art.** The owner's instruction to verify this
model against EDR, NDR, SOAR, NIST SP 800-61r3 and the named products has
not been carried out. It opens M5.127; what it finds amends this record
before the engine is built.

## Alternatives

- **Alert only on infrastructure, contain clients** (the first proposal
  of 2026-12-15): the owner found it too timid -- an attack at night runs
  for half a day before anyone acts.
- **Shut a compromised machine down**: it loses the evidence in memory,
  takes the service with it and hands an attacker a way to stop the
  project by faking signals; fencing keeps the machine reachable for the
  people who investigate it.
- **Ban scanners automatically**: scans are frequent, mostly harmless and
  easily spoofed; a ban list fed by them is a lever for locking out the
  project's own devices.

## Consequences

- Decision 0097's "containment engine (F25)" is this record.
- Every containment is security evidence and is kept as such.
- The derived penetration test (Q-565, roadmap M4.81) proves each level
  of containment, and the protection matrix (M5.69) names the decoys as a
  layer.
- Infrastructure always needs its derived egress allowlist, which roadmap
  M5.124's egress default brings.
