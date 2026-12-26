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

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-REPLICATION-1 | At every moment at most one machine shall serve a replicated volume, but for a machine resumed from a freeze that outlived its hold, whose workload is stopped in the tick it resumed and whose writes never reach a copy. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 3, 4 and 12, and 13 (the exception) | in force | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, state-transition, fault-injection |
| REQ-REPLICATION-2 | A successor shall take a volume over only where Kubernetes declared the holder's node lost since the Lease record it takes over was written. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 5 and "What the model check found" (the verdict a property of a record) | in force | reliability.fault-tolerance | critical | test: exhaustive, property, scenario, fault-injection |
| REQ-REPLICATION-3 | When a successor takes a volume over, its copy shall be as new as every copy a machine reports, the holder's own report aside. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 5 | in force; not met until M5.181 | reliability.fault-tolerance | critical | test: exhaustive, property, fault-injection |
| REQ-REPLICATION-4 | When a holder hands a volume over in a drain, the target shall hold the holder's final snapshot. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 8 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, fault-injection |
| REQ-REPLICATION-5 | The volume's generation shall rise by exactly one with each new holder and stay with the holder otherwise; a write that does neither shall be refused. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 2 (the admission policy) | in force | security.integrity | critical | test: exhaustive, property, fault-injection |
| REQ-REPLICATION-6 | A copy shall never pull from a source that lists a generation below the highest it has received; snapshots the source never had are set aside, never rolled back. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 9 | in force | security.integrity | critical | test: exhaustive, property, fault-injection |
| REQ-REPLICATION-7 | When every fault has ended, a machine shall serve the volume again within the time a takeover and its promotion take -- in the model, by the horizon, twenty ticks after the tenth. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 12 (progress) | in force | reliability.availability | critical | test: exhaustive, property, fault-injection |
| REQ-REPLICATION-8 | The watchdog shall kill only an agent that was frozen or hung since it last pinged: a healthy holder fences itself, and pings again, before the watchdog's deadline. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 4 | in force | reliability.fault-tolerance | critical | test: exhaustive, property, fault-injection |
| REQ-REPLICATION-9 | No copy shall be received over writes no snapshot holds: every stop is followed, and every start begun, by a seal. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 6 | in force | security.integrity | critical | test: exhaustive, property, state-transition, fault-injection |
| REQ-REPLICATION-15 | The node agent shall hand each guard Lease's agent the Lease as it read it, the verdict on its holder's node and the boot clock, and carry out exactly the acts the agent returns, and no other. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 1, 3 and 11 (the agent decides, the host does) | in force | reliability.fault-tolerance | critical | test: state-transition, scenario |
| REQ-REPLICATION-16 | The node agent shall ask its agents at least twice a watchdog interval, at each renewal, and at the first moment past which a holder may hold no more, each on the boot clock. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 4 and 7 | in force | reliability.fault-tolerance | critical | test: property, boundary |
| REQ-REPLICATION-17 | When a holder fences, every guarded pod's control group shall be frozen and killed and found empty within the holder's margin and by the end of the belief the pod ran under, which the holder hands the fence; where it is not, the machine shall be reset with no shutdown; and a pod with no control group yet shall never count as stopped, but be fenced again at every tick until the API says it is gone or bound to another machine. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rules 4 and 6, Consequences (`cgroup.kill`) | in force | security.integrity | critical | test: state-transition, scenario |
| REQ-REPLICATION-18 | When the holding process stops, its watchdog's kill among the ways, the holder's unit shall have the fence stop every pod the holding process recorded as guarded; the records shall outlast the stop, and the next run shall fence each again until the API says it is gone; a run of the fence that fails shall reset the machine; and the fence shall be there while the machine shuts down. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 4, Consequences (`WatchdogSignal=SIGKILL`, the `ExecStopPost=` killer) | in force | security.integrity | critical | test: partition, scenario |
| REQ-REPLICATION-19 | The API server shall refuse a write of a guard Lease that stops it being one, lowers its transitions, raises them by other than one with a new holder or changes them without one, names a holder that is not one of its volume's machines, changes the machines unless the CSI controller writes it, or is a holder's that neither holds it nor takes it; that makes a guard Lease held, or at transitions above none; and a delete of a guard Lease by any but the CSI controller. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 2 (the admission policy); [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md), points 2 and 3 | in force | security.integrity | critical | test: partition, decision-table, scenario |
| REQ-REPLICATION-20 | A holder shall release a guarded pod only to its own machine, taking its own gate away and nothing else; the API server shall refuse any other write of a pod by a holder, any change of the pod's other fields among it. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), Consequences (the scheduling gate, KEP-3838); [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md), point 3 | in force | security.integrity | critical | test: partition, scenario |
| REQ-REPLICATION-21 | The drift a Lease assumes shall be at least the time service's bound on the frequency it steers plus the quartz's own error. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 3 (the bound of drift) | in force | reliability.fault-tolerance | critical | test: boundary |
| REQ-REPLICATION-22 | The fence shall answer the holding process's account alone, and stop only the pods below the pods' slice, each named by its uid. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), Consequences; [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md) | in force | security.integrity | critical | test: partition, state-transition; analysis: fuzz targets `read_holder_fence_request`, `read_holder_machines` |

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
