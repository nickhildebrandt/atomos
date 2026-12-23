# Specification: replicated volumes

The requirements of atomos's own replication of the volumes that do not
replicate themselves ([decision
0127](../decisions/0127-volumes-replicated-by-atomos.md), the crate
`atomos-replication`), each once, with a stable identifier that is never
reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-REPLICATION-<n>`. These are the nine
properties the model check holds the shipped agent to
(`crates/atomos-replication/tests/model.rs`, decision 0127 rule 12); a
failure of any can lose or silently corrupt a volume's data, so each is
critical (decision 0259, section 6).

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-REPLICATION-1 | At every moment at most one machine shall serve a replicated volume, but for a machine resumed from a freeze that outlived its hold, whose workload is stopped in the tick it resumed and whose writes never reach a copy. | Decision 0127, rules 3, 4 and 12, and 13 (the exception) | In force | Reliability: fault tolerance | Critical | Tests: `the_shipped_rules_keep_every_property_through_every_fault`, `the_shipped_rules_keep_every_property_through_every_drawn_schedule`, `every_rule_taken_away_breaks_what_it_protects`, `a_majority_cut_off_from_the_api_never_takes_the_volume_from_the_holder_left_with_it`, `the_machine_left_with_the_api_takes_the_volume_over_from_a_majority_cut_off`, `a_holder_killed_and_started_anew_seals_its_volume_before_it_serves_again` (atomos-replication, `tests/model.rs`) |
| REQ-REPLICATION-2 | A successor shall take a volume over only where Kubernetes declared the holder's node lost since the Lease record it takes over was written. | Decision 0127, rule 5 and "What the model check found" (the verdict a property of a record) | In force | Reliability: fault tolerance | Critical | Tests: the first three above; `a_majority_cut_off_from_the_api_never_takes_the_volume_from_the_holder_left_with_it`, `the_machine_left_with_the_api_takes_the_volume_over_from_a_majority_cut_off` |
| REQ-REPLICATION-3 | When a successor takes a volume over, its copy shall be as new as every copy a machine reports, the holder's own report aside. | Decision 0127, rule 5 | In force | Reliability: fault tolerance | Critical | Tests: the first three above. **Violated** by stale reads of the reports (roadmap M5.181): see below |
| REQ-REPLICATION-4 | When a holder hands a volume over in a drain, the target shall hold the holder's final snapshot. | Decision 0127, rule 8 | In force | Reliability: fault tolerance | Critical | Tests: the first three above |
| REQ-REPLICATION-5 | The volume's generation shall rise by exactly one with each new holder and stay with the holder otherwise; a write that does neither shall be refused. | Decision 0127, rule 2 (the admission policy) | In force | Security: integrity | Critical | Tests: the first three above |
| REQ-REPLICATION-6 | A copy shall never pull from a source that lists a generation below the highest it has received; snapshots the source never had are set aside, never rolled back. | Decision 0127, rule 9 | In force | Security: integrity | Critical | Tests: the first three above |
| REQ-REPLICATION-7 | When every fault has ended, a machine shall serve the volume again within the time a takeover and its promotion take -- in the model, by the horizon, twenty ticks after the tenth. | Decision 0127, rule 12 (progress) | In force | Reliability: availability | Critical | Tests: the first three above |
| REQ-REPLICATION-8 | The watchdog shall kill only an agent that was frozen or hung since it last pinged: a healthy holder fences itself, and pings again, before the watchdog's deadline. | Decision 0127, rule 4 | In force | Reliability: fault tolerance | Critical | Tests: the first three above |
| REQ-REPLICATION-9 | No copy shall be received over writes no snapshot holds: every stop is followed, and every start begun, by a seal. | Decision 0127, rule 6 | In force | Security: integrity | Critical | Tests: the first three above; `a_holder_killed_and_started_anew_seals_its_volume_before_it_serves_again` |

## Known violation

The model check's drawn schedules (roadmap M0.139, 2026-12-23) found
REQ-REPLICATION-3 broken under schedules no single fault or pair of the
exhaustive grid reaches: three of the first two million seeds of
`the_shipped_rules_keep_every_property_through_every_drawn_schedule` and
seven of four million in all, at the commit that brought the simulation,
each of three or four faults. The gate runs seeds 0 to 19,999, which hold
none of them; the mending is roadmap M5.181, which widens the gate's seeds
past them. A seed names a schedule only at its commit, so the two below
are written out fault by fault, as `Scenario`s of `tests/model.rs` with the
rates they run at: they stay the same schedules whatever changes the
draws. Both were run against the shipped rules on 2026-12-23 at the tree
that brought them, and break property 3 as said.

Written with single-machine faults alone: the holder `a` is cut off for
good from tick 3 and the copy `c` from 7 to 14, `b` pulls nothing from 1
to 20, and `b`'s agent reads what it read at tick 8 from then on. At tick
8, `c` reports no copy and `a`'s node is declared lost; `b` waits the
Lease out on that read, and its compare-and-swap at tick 14 succeeds,
because the Lease has not changed -- while `c`, back since tick 14, reports
a newer copy than `b`'s. The compare-and-swap fences the Lease record, not
the copies' reports rule 5 weighs beside it. At real time's rate on every
clock it breaks at tick 14 ("at tick 14 b took the volume over with an
older copy than c's"); of the eight combinations of the drift's bounds, at
tick 15 where `b` and `c` run slow, and not otherwise.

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

The first seed found, 95256, at that commit: `a` frozen from 5 to 27 and
again from 7 to 15, `c` frozen for good from 16, and `b`'s agent reading
stale from 26 to 30, the clocks of `a` 6,434 parts per million slow, `b`
at the drift's slow bound and `c` at its fast one. It breaks at tick 29:
"at tick 29 b took the volume over with an older copy than a's".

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
