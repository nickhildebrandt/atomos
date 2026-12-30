# Specification: replicated volumes

The requirements of atomos's own replication of the volumes that do not
replicate themselves ([decision
0127](../decisions/0127-volumes-replicated-by-atomos.md), the crate
`atomos-replication`), each once, with a stable identifier that is never
reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-REPLICATION-<n>`. The first nine are the
properties the model check holds the shipped agent to
(`crates/atomos-replication/tests/model.rs`, decision 0127 rule 12); a
failure of any can lose or silently corrupt a volume's data, so each is
critical (decision 0259, section 6). The rest are what the crate's own
modules decide beneath them -- the timing, the generation's written form,
the thinning grid, the interval and the pull's plan.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-REPLICATION-1 | At every moment at most one machine shall serve a replicated volume, but for a machine resumed from a freeze that outlived its hold, whose workload is stopped in the tick it resumed and whose writes never reach a copy. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 3, 4 and 12, and 13 (the exception) | in force | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, state-transition, boundary, fault-injection |
| REQ-REPLICATION-2 | A successor shall take a volume over only where Kubernetes declared the holder's node lost since the Lease record it takes over was written. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 5 and "What the model check found" (the verdict a property of a record) | in force | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, decision-table, state-transition, fault-injection |
| REQ-REPLICATION-3 | When a successor's takeover of a volume is applied, its copy shall be as new as the copy of every machine that answered the question it was weighed on, the holder's own aside: the copies weighed are the machines' own answers to a question it asked once its wait was met, never what a watch or a cache held; a machine that answered shall receive nothing of the holder until the takeover can have been applied; and a Lease applied later than that shall be confirmed only by the newest copy, and released by any other. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 5 and its amendment of 2026-12-25, rule 12 and its amendment of 2026-12-25 (the promise) | in force | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, state-transition, decision-table, partition, boundary, fault-injection |
| REQ-REPLICATION-4 | When a holder hands a volume over in a drain, the target shall hold the holder's final snapshot. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 8 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, state-transition, fault-injection |
| REQ-REPLICATION-5 | The volume's generation shall rise by exactly one with each new holder and stay with the holder otherwise; a write that does neither shall be refused. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 2 (the admission policy) | in force | security.integrity | critical | test: exhaustive, property, boundary, partition, fault-injection |
| REQ-REPLICATION-6 | A copy shall never pull from a source that lists a generation below the highest it has received; snapshots the source never had are set aside, never rolled back. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 9 | in force | security.integrity | critical | test: exhaustive, property, boundary, partition, fault-injection |
| REQ-REPLICATION-7 | When every fault has ended, a machine shall serve the volume again within the time a takeover and its promotion take -- in the model, by the horizon, twenty ticks after the tenth. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 12 (progress) | in force | reliability.availability | critical | test: exhaustive, property, boundary, state-transition, fault-injection |
| REQ-REPLICATION-8 | The watchdog shall kill only an agent that was frozen or hung since it last pinged: a healthy holder fences itself, and pings again, before the watchdog's deadline. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 4 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, boundary, state-transition, fault-injection |
| REQ-REPLICATION-9 | No copy shall be received over writes no snapshot holds: every stop is followed, and every start begun, by quiescing the volume. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 6 | in force | security.integrity | critical | test: exhaustive, property, partition, state-transition, fault-injection |
| REQ-REPLICATION-10 | A Lease's timing shall be refused where its reasoning does not hold -- a span nought, a belief no longer than the renewal's period, a watchdog no shorter than the belief beyond a renewal, a stop longer than half the watchdog -- and a timing accepted shall leave real time between a holder's stop and its successor's start at every rate within the drift; no timing shall exist that was not so checked. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 3 | in force | reliability.fault-tolerance | critical | test: boundary, partition, property |
| REQ-REPLICATION-11 | A generation shall be written as two canonical decimal numbers joined by one dot, the site's and the one in the site, and read back by one reader that refuses every other text and every part beyond its most. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 2 | in force | security.integrity | critical | test: boundary, partition, property, syntax; analysis: fuzz target `read_replication_generation` |
| REQ-REPLICATION-12 | A holder and its copies shall keep their snapshots by one thinning grid aligned to the epoch -- every snapshot of the last hour, the oldest of each quarter hour of the last day, the oldest of each day of the last fourteen -- the newest and any dated in the future always kept, ages counted from the newest where the clock is later. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 10 | in force | reliability.recoverability | critical | test: boundary, partition, property, fault-injection, metamorphic |
| REQ-REPLICATION-13 | A scope's interval shall be its default, or the recovery point a service asks less the measured transfer, in whole minutes and never below one; a recovery point the transfer leaves no minute for shall be refused with what is achievable, and the worst loss shown shall be the interval plus the transfer. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 11 | in force | reliability.recoverability | major | test: boundary, partition, property |
| REQ-REPLICATION-14 | A copy's pull shall be planned by GUID from both sides' snapshots, in the chain's order of generation and place: incremental from the newest common snapshot with every one between, whole for a seed, and diverged -- set aside whole, never rolled back -- where the copy holds snapshots the holder never had; a copy's datasets are received read-only and unmounted, and a promoted copy made writable. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 9 | in force | security.integrity | critical | test: partition, boundary, property, metamorphic |
| REQ-REPLICATION-23 | If a source lists a generation above the Lease's, then a copy and the hub shall pull nothing from it, so that the highest generation either keeps is never above a Lease's. | CONTRIBUTING §12 "A value kept from what others sign is bounded where it is taken"; [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 9; M2.41 | in force | security.integrity | critical | test: boundary, property, scenario |

## The stale reads

The model check's drawn schedules (roadmap M0.139, 2026-12-23) found
REQ-REPLICATION-3 broken under schedules no single fault or pair of the
exhaustive grid reaches: three of the first two million seeds of
`the_shipped_rules_keep_every_property_through_every_drawn_schedule` and
seven of four million, each of three or four faults. Roadmap M5.181 mends
it (decision 0127, rule 5, amended 2026-12-25).

**The fault, in the protocol.** A takeover weighs two kinds of fact. The
Lease's record and Kubernetes' verdict may be read at any age: a stale
record is fenced by the compare-and-swap, which fails where the record
moved since it was read, and a verdict is one on the record it came with
(REQ-REPLICATION-2). The newest-copy rule is of another kind: it weighs an
absence -- *no* machine reports a newer copy -- and an absence read once is
no absence later. The successor weighed the copies its watches held, at
whatever age a watch that stopped left them, and no write fences them: a
machine silent when the watch last delivered could report a newer copy
for as long as the watch stayed stopped, and the takeover went through
behind it.

**The mend.** The copies are weighed only as the machines answer a
question the successor asks once the Lease's own conditions hold -- each
machine's own word, read from its pool to answer, heard within a
watchdog's interval of asking -- and the compare-and-swap is sent on
hearing them (`atomos_replication::lease`, `Action::Survey`). No copy a
watch or a cache held can reach the rule: a watched view carries no copies
(`View`), and the answers are taken only for the question awaited,
matched by the moment it was asked at. The question and its answers
travel through the cluster's API, as the Lease does, so that a machine
that cannot reach the API is silent to it, as it could take nothing over
itself; the way they travel is the node agent's (roadmap M5.114). Raft's
read index serves a linearizable read in the same order -- only after a
round of answers to a question sent after the read arrived -- but waits
for a majority; this question waits for no machine, since rule 11 lets a
silent one be passed over. etcd's lease-based reads, which trust a clock
instead of a round, are what the successor's watch was. Carrying the
copies' reports on the Lease, so that one compare-and-swap fences both,
was weighed and not taken: a report kept on the Lease outlives its
machine's silence, so rule 11's takeover behind a silent newer copy would
need the silence written there too, and every report and every such entry
would be a write on the one record the holder renews by compare-and-swap.

**An answer is a promise** (rule 12, amended 2026-12-25), as a vote is in
Raft, which grants one per term and keeps to it: between a machine's
answer and the takeover's application, the former holder -- fenced, its
final snapshot taken -- may still serve that snapshot while the Lease
names it, and a copy that received it would be newer than the copy it
answered. So a machine that answers a takeover's question receives nothing
of the holder the question names until a promise's span after its answer
(`Agent::answering`, `Agent::receives_from`): the watchdog's interval
stretched by the drift (`Timing::promise`), which outlasts in real time
the successor's window of a watchdog's interval on any two clocks. A
receive from that holder under way is aborted before the pool is read for
the answer, and every receive is held to the promise as it commits. The
successor promotes on its takeover's own answer only where it hears it
within that window, so that the takeover was applied while every answer
bound its machine; a node agent started anew, which has forgotten its
answers, receives nothing for that span from its start. A takeover whose
answer came later, or not at all, was applied at a moment nobody knows:
like a restart and a handover, it is confirmed only on the machines'
answers to a question of its own, which weighs every copy, the former
holder's among them, and where another's copy is newer the Lease is
released -- left to nobody, one generation on -- for the newest to take at
once, as a Lease nobody held is taken. A copy asked again and again
receives nothing of the holder while successors keep asking: they ask only
while the Lease's own conditions hold and no takeover was applied, once a
watchdog's interval for a question unanswered and again after a refusal,
and a round in which the newest copy hears every answer ends in its
takeover, after which no question names the former holder.

**What remains.** A machine silent when asked is silent to the takeover,
and may come back with a newer copy before the takeover is applied: the
loss rule 11 accepts, as the machine could take nothing over itself. What
the former holder alone holds -- a final snapshot no copy pulled before
it was asked about -- is passed over, as the holder's copy always is. The
answers are asked again, and the takeover waits, where they are lost: the
model's fault of lost answers takes a question's answers as it takes a
write's. The model answers a question within the tick it is asked in and
pulls after the agents acted, before the tick's writes are applied, so a
pull falls between a takeover's answers and its compare-and-swap; it
applies every write within its tick, so a takeover applied after its
promises lapsed, and the release that follows it, are shown by the unit
tests alone.

**The schedules, written out.** A seed names a schedule only at its
commit, so the three below are written out fault by fault, as `Scenario`s
of `tests/model.rs`: they stay the same schedules whatever changes the
draws. The shipped rules keep every property under all three; a successor
that weighs the copies its watches held (the mutant `WatchedCopies`)
breaks REQ-REPLICATION-3 under the first two as the draws found it, and a
copy whose answer promises nothing (the mutant `NoPromise`) under the
third.

Written with single-machine faults alone: the holder `a` is cut off for
good from tick 3 and the copy `c` from 7 to 14, `b` pulls nothing from 1
to 20, and `b`'s watches hold what they held at tick 8 from then on. At
tick 8, `c` is silent and `a`'s node is declared lost; `b` waits the Lease
out on that read. Weighing the copies its watches held, its
compare-and-swap at tick 14 succeeds, because the Lease has not changed,
while `c`, back since tick 14, reports a newer copy than `b`'s ("at tick
14 b took the volume over with an older copy than c's"). Asking, `b` hears
`c`'s newer copy at tick 14 and takes nothing over; `c` takes the volume
over. Where `b`'s clock runs fast, its wait ends at tick 13, while `c` is
still cut off, and it takes the volume over behind a silent copy, as
rule 11 accepts.

```rust
let scenario = Scenario {
    faults: Schedule {
        faults: vec![
            Fault { kind: Kind::Lag, members: Members::of(&[1]), begins: 1, ends: Some(20) },
            Fault { kind: Kind::Partition, members: Members::of(&[2]), begins: 7, ends: Some(14) },
            Fault { kind: Kind::Partition, members: Members::of(&[0]), begins: 3, ends: None },
            Fault { kind: Kind::Stale, members: Members::of(&[1]), begins: 8, ends: None },
        ],
    },
    drain: None,
};
let rates = [Rate::REAL; 3];
```

The first seed found, 95256: `a` frozen from 5 to 27 and again from 7 to
15, `c` frozen for good from 16, and `b`'s watches stale from 26 to 30,
the clocks of `a` 6,434 parts per million slow, `b` at the drift's slow
bound and `c` at its fast one. Weighing what its watches held, `b` breaks
the rule at tick 29: "at tick 29 b took the volume over with an older copy
than a's".

```rust
let scenario = Scenario {
    faults: Schedule {
        faults: vec![
            Fault { kind: Kind::Freeze, members: Members::of(&[0]), begins: 5, ends: Some(27) },
            Fault { kind: Kind::Freeze, members: Members::of(&[2]), begins: 16, ends: None },
            Fault { kind: Kind::Freeze, members: Members::of(&[0]), begins: 7, ends: Some(15) },
            Fault { kind: Kind::Stale, members: Members::of(&[1]), begins: 26, ends: Some(30) },
        ],
    },
    drain: None,
};
let rates = [rate(-6_434), rate(-50_000), rate(50_000)];
```

Written for the promise: `a`'s kubelet silent from tick 1 and its agent
killed, its workload with it, from 2, both for good -- its node declared
lost while its last snapshot, of tick 2, is still on its pool -- `b`
pulling nothing from tick 1 on and `c` nothing from 1 to 14. At tick 14
both waits end and both ask; `c` answers with the copy `b` holds, and its
lag is over in the same tick. Kept to its answer, `c` pulls nothing of `a`,
and whichever takeover is applied first is as new as every answer, at
every bound of the drift. Promising nothing, `c` pulls `a`'s last snapshot
before `b`'s compare-and-swap is applied: "at tick 14 b took the volume
over with an older copy than c's".

```rust
let scenario = Scenario {
    faults: Schedule {
        faults: vec![
            Fault { kind: Kind::Kubelet, members: Members::of(&[0]), begins: 1, ends: None },
            Fault { kind: Kind::Kill, members: Members::of(&[0]), begins: 2, ends: None },
            Fault { kind: Kind::Lag, members: Members::of(&[1]), begins: 1, ends: None },
            Fault { kind: Kind::Lag, members: Members::of(&[2]), begins: 1, ends: Some(14) },
        ],
    },
    drain: None,
};
let rates = [Rate::REAL; 3];
```

**Measured** on atomos-build18, 2026-12-25, the run spread over the
machine's cores by the kit: the crate as staged (its tree 6e7bfa8bf0) with
the drawn schedules' range widened to four million seeds and three tests
that run it for the shipped rules and the two mutants, a delta of the run
alone. The shipped rules kept every property through all 4,000,000
schedules (122,188,388 ticks, 11 s); the mutant that weighs the copies its
watches held broke REQ-REPLICATION-3 first at seed 95256, under the
schedule written out above, as on 2026-12-23, and the mutant whose answers
promise nothing first at seed 263101. The first measurement of the mend,
on the crate before its fix round, counted 838,939,441 ticks over the same
seeds: a few seeds whose runs follow many orders of concurrent writes
weigh in it -- seed 176350 alone, where `a` reads stale for good and wrote
its confirmation at every tick beside the holder's writes, ran 294,935
worlds then and 143 now, its confirmation asking first. Over the first
200,000 seeds the worlds were 6,404,664 then and 6,058,424 now. The gate
keeps its 20,000 seeds.
