# Specification: replicated volumes

The requirements of atomos's own replication of the volumes that do not
replicate themselves ([decision
0127](../decisions/0127-volumes-replicated-by-atomos.md) as amended
2026-12-30, the crate `atomos-replication`), each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-REPLICATION-<n>`.
REQ-REPLICATION-1, 4, 5, 6 and 9, and 24, are the properties the planned
move's model check holds the shipped decisions to
(`crates/atomos-replication/tests/model.rs`, decision 0127 rule 12 as
amended 2026-12-30): one home at every moment, nothing lost, one generation
more with each new home, pulls from the home alone, no copy received over
writes no snapshot holds, and a move that cannot go on saying where it
stands; a failure of any can lose or silently corrupt a volume's data, so
each is critical (decision 0259, section 6). REQ-REPLICATION-2, 3, 7 and 8
were the in-site Lease's takeover's and are superseded with it
(D-20261226-1644, D-20261227-2253). The rest are what the crate's own
modules decide beneath them -- the timing a Lease is held by, kept for the
stores' Lease of the sites' agreement (D-20261229-2152-7), the
generation's written form, the thinning grid, the interval and the pull's
plan.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-REPLICATION-1 | The replication shall let at most one machine's datasets of a replicated volume say that it is the volume's home at every moment -- through a planned move and every crash, power cut, lost answer and late order -- and stage the volume and run its workload only on its home. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 6, 8 and 12 as amended 2026-12-30; D-20261226-1644 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, state-transition, decision-table, fault-injection |
| REQ-REPLICATION-2 | A successor shall take a volume over only where Kubernetes declared the holder's node lost since the Lease record it takes over was written. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 5 and "What the model check found" (the verdict a property of a record) | superseded by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, decision-table, state-transition, fault-injection |
| REQ-REPLICATION-3 | When a successor's takeover of a volume is applied, its copy shall be as new as the copy of every machine that answered the question it was weighed on, the holder's own aside: the copies weighed are the machines' own answers to a question it asked once its wait was met, never what a watch or a cache held; a machine that answered shall receive nothing of the holder until the takeover can have been applied; and a Lease applied later than that shall be confirmed only by the newest copy, and released by any other. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 5 and its amendment of 2026-12-25, rule 12 and its amendment of 2026-12-25 (the promise) | superseded by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, state-transition, decision-table, partition, boundary, fault-injection |
| REQ-REPLICATION-4 | When a planned move's target takes a volume, the replication shall already hold on it the source's final snapshot, by GUID, as its newest, and no write on the source after it. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 8 as amended 2026-12-30; D-20261226-1644 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, state-transition, decision-table, fault-injection |
| REQ-REPLICATION-5 | The replication shall raise a volume's generation by exactly one with each new home -- the target of a planned move, or a copy started by one administrator's declaration -- and keep it otherwise, a planned move that goes back leaving the source the home at its old generation. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 2 as amended 2026-12-30 | in force | security.integrity | critical | test: exhaustive, property, boundary, partition, state-transition, fault-injection |
| REQ-REPLICATION-6 | The replication shall never pull a copy from a source that is not the home the volume's record names, or that lists a generation below the record's or below the highest the copy has received, and shall set aside whole what the source never had, never rolling it back; a planned move's target shall list a snapshot of the generation it takes a volume in before the record names it, so that no copy is refused by the home the record names. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 8 and 9 as amended 2026-12-30 | in force | security.integrity | critical | test: exhaustive, property, boundary, partition, fault-injection |
| REQ-REPLICATION-7 | When every fault has ended, a machine shall serve the volume again within the time a takeover and its promotion take -- in the model, by the horizon, twenty ticks after the tenth. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 12 (progress) | superseded by [0127](../decisions/0127-volumes-replicated-by-atomos.md), REQ-REPLICATION-24 | reliability.availability | critical | test: exhaustive, property, boundary, state-transition, fault-injection |
| REQ-REPLICATION-8 | The watchdog shall kill only an agent that was frozen or hung since it last pinged: a healthy holder fences itself, and pings again, before the watchdog's deadline. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 4 | superseded by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | reliability.fault-tolerance | critical | test: exhaustive, property, boundary, state-transition, fault-injection |
| REQ-REPLICATION-9 | The replication shall receive no copy over writes no snapshot holds, sealing a planned move's source -- its datasets set read-only and a final snapshot taken -- before it releases the volume, and receiving into no home's datasets. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 6 and 8 as amended 2026-12-30 | in force | security.integrity | critical | test: exhaustive, property, partition, state-transition, fault-injection |
| REQ-REPLICATION-10 | A Lease's timing shall be refused where its reasoning does not hold -- a span nought, a belief no longer than the renewal's period, a watchdog no shorter than the belief beyond a renewal, a stop longer than half the watchdog -- and a timing accepted shall leave real time between a holder's stop and its successor's start at every rate within the drift; no timing shall exist that was not so checked. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 3 | in force | reliability.fault-tolerance | critical | test: boundary, partition, property |
| REQ-REPLICATION-11 | A generation shall be written as two canonical decimal numbers joined by one dot, the site's and the one in the site, and read back by one reader that refuses every other text and every part beyond its most. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 2 | in force | security.integrity | critical | test: boundary, partition, property, syntax; analysis: fuzz target `read_replication_generation` |
| REQ-REPLICATION-12 | A home and its copies shall keep their snapshots by one thinning grid aligned to the epoch -- every snapshot of the last hour, the oldest of each quarter hour of the last day, the oldest of each day of the last fourteen -- the newest and any dated in the future always kept, ages counted from the newest where the clock is later. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 10 | in force | reliability.recoverability | critical | test: boundary, partition, property, fault-injection, metamorphic |
| REQ-REPLICATION-13 | A scope's interval shall be its default, or the recovery point a service asks less the measured transfer, in whole minutes and never below one; a recovery point the transfer leaves no minute for shall be refused with what is achievable, and the worst loss shown shall be the interval plus the transfer. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 11 | in force | reliability.recoverability | major | test: boundary, partition, property |
| REQ-REPLICATION-14 | A copy's pull shall be planned by GUID from both sides' snapshots, in the chain's order of generation and place: incremental from the newest common snapshot with every one between, whole for a seed, and diverged -- set aside whole, never rolled back -- where the copy holds snapshots the home never had; a copy's datasets are received read-only and unmounted, and a copy taken as the home made writable. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 9 | in force | security.integrity | critical | test: partition, boundary, property, metamorphic |
| REQ-REPLICATION-23 | If a source lists a generation above the one the volume's record names its home at, then a copy and the hub shall pull nothing from it, so that the highest generation either keeps is never above a record's. | CONTRIBUTING §12 "A value kept from what others sign is bounded where it is taken"; [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 9; M2.41 | in force | security.integrity | critical | test: boundary, property, scenario |
| REQ-REPLICATION-24 | When every fault has ended, a planned move shall end with the workload running on its home -- the target, or the source again at its old generation; if a planned move cannot go on, then the replication shall leave the workload stopped or running on one machine, and name the step the move reached and the machine it waits for. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 8 and 12 as amended 2026-12-30; D-20261226-1644 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, state-transition, scenario, fault-injection |

## The stale reads (closed 2026-12-30)

The model check's drawn schedules of 2026-12-23 found REQ-REPLICATION-3
broken under stale reads of the copies a successor weighed, and roadmap
M5.181 mended it. Decision 0127's amendment of 2026-12-30
(D-20261226-1644, D-20261227-2253) removed the in-site Lease's takeover
with the crate's `lease` module: nothing on ordinary storage moves by
itself after an unplanned failure, inside a site or between sites.
REQ-REPLICATION-3 is superseded with it, and its known violation and
M5.181 are closed as without object. The account of the fault, its mend and
the schedules written out stays in the repository's history and in
[measurement 0113](../measurements/0113-the-replication-model-check.md),
marked as of the superseded rules; the planned move's model check is
[measurement 0563](../measurements/0563-the-planned-move-model-check.md).
