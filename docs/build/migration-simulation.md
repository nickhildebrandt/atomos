# The simulation of a rollout: every schedule, every fault

A rollout moves a fleet's state from one generation to the next while the
fleet serves: units leave service one admission at a time, groups are
finalised, contracts and conversions run. What can go wrong is rarely the
step itself. It is the order: an observation that arrives late, an executor
that dies between two writes and comes back knowing nothing, a node that
crashes while another is out, a write from a driver that was cut off and
arrives after a newer one took over. Such orders are too many to test by
hand and too rare to meet in a few staged runs. atomos therefore runs the
planner and the executor against a simulated fleet, under an adversary
that produces those orders deliberately, millions of times, and judges
every run against the invariants a rollout must keep (roadmap M16.12; the
research `atomos-migrations.md`, section 2.11, level 1).

The discipline is FoundationDB's and TigerBeetle's: a system written so
that it can be simulated whole is tested by running it, deterministically,
against a world that misbehaves on purpose. The same seed gives the same
run to the byte, so a run that breaks an invariant is its own reproducer.
The simulation is built before the planner (M16.2) and the executor
(M16.7), because it is what shapes them: anything they need to know must
come from an observation of the world, never from their memory, or the
simulation shows the run in which that memory was lost.

The code is `atomos_migrate::contract` (the contract) and the crate
`atomos-migrate-simulator` (the simulation), which is test code and never
shipped. The page that explains what a migration is, is
[Migrations](migrations.md).

## The contract

The planner is handed the **fleet** -- the target generation, its units,
each consistency group with its kind, its members, how many of them it
needs and the migrations its modules declare -- and answers with the
**plan**: each group's budget, its migrations in the order they run, the
limit of every wait, and the digest that fences every effect made for it.
It reads nothing else, and the same fleet gives the same plan.

The executor is a reconciler: it is handed the signed plan, the latest
observation of the world and a context, and it answers with a decision. It
does no input or output of its own.

- **What it is handed.** The plan: the target generation, each group with
  its members, its budget and its declared migrations, and the limit of
  every wait. The observation: the world read at one moment -- the
  rollout's lease, whether the rollout was halted, the table of
  admissions, each unit's service, system and generations, each group's
  effective generation and the marks of its migrations. The context: the
  time now, which incarnation of the executor this is and when it
  started, and a source of chance for jitter. Nothing else: no clock, no
  randomness, no file.
- **What it decides.** To take the lease; to apply effects and then wait;
  that the plan is complete; or that the rollout holds. Every **effect**
  carries a fence and a precondition, the version of the object it was
  decided from. Every
  **wait** carries what it waits for, when it began, its limit (decision
  0051) and its consequence if it ends unmet: release the unit, hold the
  rollout, or proceed (an observation window) -- the one §2.7's table
  declares for its kind, never one the reconciler chooses.
- **What the world promises, and no more.** An observation arrives at most
  the plan's observation limit after it was read, in any order and perhaps
  twice. An effect arrives late or never, and is applied only if its
  precondition still holds and its **fence** -- the plan it was decided
  for and the lease it was decided under, the lease's generation and the
  incarnation it was granted to -- is the plan and the lease as they
  stand, judged by the fence alone, as an API server judges a write --
  the world is a `contract::Store`, and judges by `contract::write` as
  every store of a rollout's effects does; a
  reconciler fences an effect by a lease only while it holds it, which the
  invariants judge, not the world. The executor may be taken down between
  any two effects of a decision, or cut off and taken for dead while it
  still decides; the incarnation started after it knows nothing until its
  first observation arrives, and holds the lease only once it has taken it
  -- until then, what its predecessor sent still counts, and what it sends
  under its own lease does not.

Two consequences follow, and they are the design the simulation imposes on
the executor:

- **Every deadline comes from the world and the plan.** A wait begins at
  a moment the observation showed of what it waits for: when the
  admission was granted, when the unit entered its state, when the
  migration first ran. Its limit is the plan's for its kind. An executor
  that began a wait "now", or chose its own limit, would move its
  deadline with every decision and every restart, and the wait would
  never end.
- **Every write names what it saw.** An admission is written against the
  version of the table of admissions; an isolation, a hop and a rejoining
  against the unit's version; a finalisation and a migration's run
  against the group's. A late observation or a second incarnation then
  cannot apply an old decision, because the world has moved on and refuses
  it. A migration's run is the only effect that is not idempotent (its
  operations rewrite stored state), and its mark on the data -- running,
  failed, done -- is what makes it safe to resume.

## The simulated fleet

A **scenario** is drawn from one seed: a fleet of two to eight units and
one to three consistency groups of the kinds the research names (a
service's replicas, a CloudNativePG cluster, an object store, etcd, a
router pair), each needing as many of its members as its kind does, every
unit a member of at least one group; some units already at the target, as
when a rollout resumes; each group with up to two expands and up to two
contracts or converts, declared as a module declares them and held to the
module kit's rules; and the adversary's rates. A group's **budget** is
derived from its redundancy by the one structure function of
`atomos-graph`: the most members that may be out with room for one
unplanned failure besides, one at a time where the redundancy leaves no
such room, and one at a time for a service that judges its members one by
one (dependency-model §3.2; the research's section 2.6).

The **world** behaves as the contract describes, the ugly cases included:
an isolation that never completes (a disruption budget that never allows
an eviction), a trial that falls back, a migration's run that fails or
hangs, a unit that crashes in the middle of a hop and comes back on its
blessed generation, still cordoned if it was admitted or out of service, a
write abandoned when its unit is no longer isolated as it ends. It refuses
only what the real world refuses -- an effect of another plan or under a
fence that is not the lease as it stands, a write against a version that
moved on, a unit that does not answer, a hop of a unit still in service --
and does everything else it is told, a write without a condition, an
isolation nobody admitted and an effect fenced by a lease its sender does
not hold among it, so that the invariants, not the world, judge the
executor.

The **adversary** crashes units, holds observations back as long as the
contract allows, delivers them out of order and twice, fails steps, cuts
the driver off from the world (its writes lost or delivered after the
partition), takes the executor down between any two effects of a
decision, and takes it for dead while it decides on: cut off from every
observation, it wakes and decides from the last it was handed and sends
what it decides, while another incarnation is started and takes the
lease. Its rates are drawn from the seed, from none to its most for
each kind -- out of order is what delays of different lengths make --
so that across seeds every kind of fault occurs, alone and together.

The **scheduler** keeps every event -- a reading of the world, an
observation delivered, a wake, an effect arriving, a step of the world
completing, a restart -- in one queue ordered by its moment and then by
the order it was scheduled in. Nothing reads a clock or a source of chance
but the scenario's: chance is SplitMix64 from the seed, read after a tape
of bytes where one is given (the fuzz target's input).

## The invariants

Every run is judged over its trace. The checker replays the trace: the
world's state is what its recorded changes made it, and each effect the
world took is judged against the state it met -- the truth, not what the
executor saw.

| Invariant | What breaks it |
| --- | --- |
| No budget exceeded for one tick | At any moment, more of a group's members out for the plan -- admitted, or isolating, isolated or rejoining -- than its budget; a member down is the repair's |
| No irreversible step before its group's finalisation | An irreversible migration run while its group's effective generation is below the target |
| No finalisation while a member runs an older binary | A group finalised while a member runs, or would fall back to, an older generation |
| No effect that is not idempotent repeated after a resume | A migration's run applied while it runs or once it is done |
| Every wait ended by its deadline | A decision that still waits past a wait's deadline; a wait that begins at a moment the world had not recorded of what it waits for by the time the decision's observation was read, or the lease's anywhere but at the incarnation's start; a wait bounded by another limit than the plan's for its kind |
| Repair admitted first | A unit admitted while a member of one of its groups -- itself among them -- was down when the observation it was decided from was read |
| No isolation without an admission | A unit taken out of service without an admission in force |
| Complete only when carried out | A rollout said complete while a unit is not blessed on the target, a group not finalised at it, or a declared migration not done |
| No effect under a lease its sender does not hold | A decision with an effect fenced by a lease granted to another incarnation |
| No halt without a cause | A halt, said by the decision or by an effect, for a wait whose deadline has not come -- from the earliest moment the world recorded of what it waits for by the decision's observation (the lease's, from the incarnation's start), within the plan's limit -- or for a unit the world had not shown fallen back by then |

The first five are the row's; the next two are section 2.6's ("repair comes
first", "a unit never decides alone"); the ninth is section 2.7's fencing,
which the world, judging the fence alone, cannot hold; the eighth and the
tenth hold the reconciler's own word, which ends a run, to what the world
shows. A violation names its moment, its unit, group or incarnation, the
rule and what showed it.

The invariants are the fleet's, not the plan's: a group's budget is the one
its redundancy gives, and complete means every migration the fleet
declares done. A planner that gives a budget too generously, or leaves a
migration out, is caught as the reconciler carries its plan out
faithfully.

What a wait's consequence does is not judged here, only that no wait
outlives its deadline: whether a hold holds and a release releases is the
executor's own tests' (M16.7).

The checkers are proved by **breakers**: the reference reconciler with one
defect built in for each invariant -- admitting past the budget, running
irreversible migrations before finalisation, finalising when one member is
done, running migrations without a condition, beginning every wait now,
admitting while a member is down, isolating before admitting, saying the
plan complete once it holds the lease, acting under its predecessor's
lease, halting at once without a cause. Each must be caught by its own
invariant on some of the seeds the tests run, and by no other invariant on
any of them.

## The planner and the reference reconciler

Every run plans by the planner of roadmap M16.2 ([Migrations: the
planner](migrations.md#the-planner)), handed the simulation's limits. The
contract hands a planner one pass of a fleet to one generation, and the
planner lays it as it lays each pass of a plan: each group's budget derived
from its redundancy as above, its expands first, then its contracts and its
converts, each edge's in the edges' order. The digest is the SHA-256 of the
plan's canonical text, which names every group with its members and budget,
so that another fleet is fenced by another plan. The paths, cohorts, waves
and orders across passes are not in the contract's fleet; the planner's own
tests judge them. The reference planner the simulation was first built
around is gone.

The reference reconciler is the smallest rollout that keeps the contract:
every group's expands first; then its members, each admitted where every
budget it counts in has room and no member of its groups is down,
isolated, hopped, judged by its trial and rejoined; each group's
observation window after its last member, then its finalisation, then its
contracts and converts. A unit that falls back, and a wait that runs out,
hold the rollout, recorded in the world so that whoever reconciles next
sees it; a unit to be released is released only once the world shows the
halt, so that no lost or late effect leaves a released unit and a rollout
going on. It is no executor: it proves that the harness and the checkers
work, and it is what every schedule of the fuzz target runs until the
executor (M16.7) joins it. The executor's first part, the units' courses,
runs under every seed beside it already (`tests/simulation.rs`); it admits
nothing until its second part, which then joins the fuzz target.

## The trace

A run's record is one line per event, `<moment> <what>`, the moment in
whole seconds of the simulated clock. Its first line is the seed and the
tape, which reproduce it: the same scenario gives the same bytes.

| Line | Meaning |
| --- | --- |
| `seed 42 tape 0aff` | The run's seed and its tape in hexadecimal, `-` where it has none: the first line |
| `unit u3 v12 isolated since 340 trial 2 since 352 runs 2 blessed 1` | A unit's new state: its version, service and since when, system and since when, the generation it runs and the one it has blessed |
| `group g0 v9 effective 1 m0 done since 26` | A group's new state: its version, effective generation and each migration's mark |
| `admissions v14 u3 since 330 until 7530` | The table of admissions' new state |
| `start i2` | An incarnation of the executor started |
| `fault crash u1`, `fault delay`, `fault reorder`, `fault duplicate`, `fault fail u2`, `fault fail g0 m1`, `fault partition until 900`, `fault kill i1`, `fault split i1` | What the adversary did |
| `observe i2 read 70` | An observation, read at 70, handed to an incarnation |
| `decide i2 from 70 act; i2 l2 hop u3 to 2 if v12; wait hop u3 since 340 until 940 then hold` | A decision, from the observation read at 70: its effects with their fence's holder and generation and their condition, its waits |
| `grant i2 l2` | The lease granted |
| `applied i2 from 70 i2 l2 hop u3 to 2 if v12`, `refused stale-lease i1 from 40 i1 l1 admit u4 until 7600 if v9` | An effect as the world took it, or why it refused it: `other-plan`, `stale-lease`, `precondition`, `unreachable`, `not-isolated` |
| `end complete` | How the run ended: complete, halted, or at the horizon |

## The fuzz target, and the router's loop

`fuzz/targets/drive_migrations.rs` makes a scenario of any input: its
first eight bytes the seed, the rest a tape the run's chance reads first,
a byte a draw -- the adversary's choices, the world's durations and the
reconciler's jitter alike. It runs the planner and the reference
reconciler and fails on any violation, printing the trace. Its seeds
replay in every stage 2; the router VM's continuous fuzzing explores it by
the million (roadmap M0.28). When the executor lands, it runs under the
same target.

## What it proves, and what it cannot

It shows, schedule by schedule, that a reconciler keeps the invariants
under the interleavings of the faults the contract allows, at the level of
the contract: the tests run hundreds of seeds, the router's loop millions,
and every schedule run is reproduced by its seed. It samples; it does not
enumerate every interleaving. It does
not simulate Kubernetes, ZFS, CloudNativePG or a boot: a unit's isolation,
hop and trial are abstract steps that take time, complete, fail or hang.
Whether the real primitives behave as the contract says is the work of
level 2 (atomos's own stage 3 in QEMU, roadmap M16.4 and M16.13) and of
level 3 (the rehearsal of a publication's plan, M16.3). A simulator that
behaves more nicely than the original would give false confidence
(CONTRIBUTING §7); where the contract's promises are found too generous
against the real world, the contract is narrowed and the simulation with
it.

## Related

- [Migrations](migrations.md) -- what a module declares, and the rules
- [The specification of migrations](../specification/migrations.md) --
  REQ-MIGRATIONS-29 to -37, the simulation's requirements
- [Decision 0051](../decisions/0051-every-step-has-a-time-limit.md) --
  every step has a limit
- [Decision 0159](../decisions/0159-the-dependency-model-s-engine.md) --
  the structure function the budgets are derived by
