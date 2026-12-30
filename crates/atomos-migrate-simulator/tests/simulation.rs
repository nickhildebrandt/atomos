// SPDX-License-Identifier: Apache-2.0

//! The simulation held to its row (roadmap M16.12): the reference keeps
//! every invariant under every schedule, each breaker is caught by its own
//! invariant alone, a plan short of its fleet is caught too, the scheduler
//! is deterministic to the byte, the adversary does every kind of fault,
//! and the world behaves as the contract says it does.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use atomos_migrate::contract::{
    self, Context, Decision, Fleet, Halt, Incarnation, Observation, Plan, Planner, Reconciler,
    Service, System, Unit, UnitState, Waiting,
};
use atomos_migrate::executor::Executor;
use atomos_migrate_simulator::invariants::{Rule, Subject};
use atomos_migrate_simulator::planner::planner;
use atomos_migrate_simulator::reference::{Defect, Reference};
use atomos_migrate_simulator::run::{Simulation, simulate};
use atomos_migrate_simulator::scenario::{Adversary, Scenario, TARGET};
use atomos_migrate_simulator::trace::{Ending, Event, Fault, FaultKind, Refusal};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

/// The seeds every fixed test runs: enough for every fault kind, every
/// group kind and every breaker to come up, few enough for a second.
const SEEDS: u64 = 400;

/// The scenario of `seed`, its adversary at least as harsh as `floor`.
fn harsh(seed: u64, floor: Adversary) -> Scenario {
    let mut scenario = Scenario::generate(seed);
    let drawn = scenario.adversary;
    scenario.adversary = Adversary {
        crash: drawn.crash.max(floor.crash),
        delay: drawn.delay.max(floor.delay),
        duplicate: drawn.duplicate.max(floor.duplicate),
        fail: drawn.fail.max(floor.fail),
        partition: drawn.partition.max(floor.partition),
        kill: drawn.kill.max(floor.kill),
        split: drawn.split.max(floor.split),
    };
    scenario
}

/// Verifies: REQ-MIGRATIONS-36. Technique: property. Oracle: invariant.
#[test]
fn the_reference_breaks_no_invariant_under_any_seed_s_schedule() {
    // The reference is the oracle's own proof: every rule holds of it,
    // whatever the adversary does.
    for seed in 0..SEEDS {
        let simulation = simulate(&Scenario::generate(seed), planner(), Reference::new);
        assert!(
            simulation.violations.is_empty(),
            "seed {seed}: {:?}\n{}",
            simulation.violations,
            simulation.trace
        );
    }
}

/// Verifies: REQ-MIGRATIONS-36. Technique: property. Oracle: invariant.
///
/// The executor of roadmap M16.7 under every seed's adversary breaks no
/// invariant. Its first part admits no unit, so here it is judged on its
/// lease and its halts alone; its second part, which admits, runs it whole.
#[test]
fn the_executor_breaks_no_invariant_under_any_seed_s_schedule() {
    for seed in 0..SEEDS {
        let simulation = simulate(&Scenario::generate(seed), planner(), Executor::new);
        assert!(
            simulation.violations.is_empty(),
            "seed {seed}: {:?}\n{}",
            simulation.violations,
            simulation.trace
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-MIGRATIONS-36. Technique: property. Oracle: invariant.
    #[test]
    fn the_reference_breaks_no_invariant_under_a_drawn_seed_and_tape(
        seed in proptest::num::u64::ANY,
        tape in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
    ) {
        let simulation = simulate(&Scenario::with_tape(seed, tape), planner(), Reference::new);
        prop_assert!(simulation.violations.is_empty(), "{:?}", simulation.violations);
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: property. Oracle: specification.
    #[test]
    fn the_same_seed_gives_the_same_trace_to_the_byte(seed in proptest::num::u64::ANY) {
        let scenario = Scenario::generate(seed);
        let first = simulate(&scenario, planner(), Reference::new);
        let second = simulate(&scenario, planner(), Reference::new);
        prop_assert_eq!(first.trace.to_string(), second.trace.to_string());
        prop_assert_eq!(first.ending, second.ending);
    }
}

proptest! {
    // A run with every kind of fault at its harshest takes longer: a
    // quarter of the cases holds the same property.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-MIGRATIONS-36. Technique: property. Oracle: invariant.
    #[test]
    fn the_reference_breaks_no_invariant_under_the_harshest_adversary(
        seed in proptest::num::u64::ANY,
    ) {
        let floor = Adversary {
            crash: 20, delay: 200, duplicate: 200, fail: 150, partition: 10, kill: 250, split: 10,
        };
        let simulation = simulate(&harsh(seed, floor), planner(), Reference::new);
        prop_assert!(simulation.violations.is_empty(), "{:?}", simulation.violations);
    }
}

/// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
#[test]
fn another_seed_gives_another_schedule() {
    let traces: BTreeSet<String> = (0..20)
        .map(|seed| {
            simulate(&Scenario::generate(seed), planner(), Reference::new)
                .trace
                .to_string()
        })
        .collect();
    assert_eq!(traces.len(), 20);
}

/// Verifies: REQ-MIGRATIONS-35. Technique: combinatorial. Oracle: specification.
#[test]
fn every_kind_of_fault_the_row_names_occurs_across_the_seeds() {
    // The row: crashes nodes, delays observations (late, out of order,
    // twice), fails steps, partitions the driver, kills the executor
    // between any two actions.
    let mut seen = BTreeSet::new();
    for seed in 0..SEEDS {
        seen.extend(
            simulate(&Scenario::generate(seed), planner(), Reference::new)
                .trace
                .fault_kinds(),
        );
    }
    let all: BTreeSet<FaultKind> = FaultKind::ALL.into_iter().collect();
    assert_eq!(seen, all);
}

/// Verifies: REQ-MIGRATIONS-36. Technique: scenario. Oracle: specification.
#[test]
fn without_faults_the_reference_carries_every_plan_out() {
    for seed in 0..SEEDS {
        let scenario = Scenario::generate(seed).without_faults();
        let simulation = simulate(&scenario, planner(), Reference::new);
        assert_eq!(
            simulation.ending,
            Ending::Complete,
            "seed {seed}\n{}",
            simulation.trace
        );
        assert!(simulation.trace.fault_kinds().is_empty(), "seed {seed}");
        let (units, groups) = last_states(&simulation);
        for state in units {
            assert!(
                state.blessed >= TARGET && state.running >= TARGET,
                "seed {seed}: {state:?}"
            );
            assert_eq!(state.service, Service::Serving, "seed {seed}");
        }
        for (group, effective, done) in groups {
            assert_eq!(effective, TARGET, "seed {seed}: g{group}");
            let declared = simulation
                .plan
                .groups
                .iter()
                .find(|plan| plan.group.0 == group)
                .map_or(0, |plan| plan.migrations.len());
            assert_eq!(done, declared, "seed {seed}: g{group}");
        }
    }
}

/// Each unit's last state, and each group's number, effective generation
/// and migrations done, as the trace left them.
fn last_states(
    simulation: &Simulation,
) -> (
    Vec<UnitState>,
    Vec<(u32, atomos_modulekit::migration::names::Generation, usize)>,
) {
    let mut units = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for (_, event) in simulation.trace.events() {
        match event {
            Event::Unit(state) => {
                units.insert(state.unit, *state);
            }
            Event::Group(state) => {
                let done = state
                    .marks
                    .iter()
                    .filter(|mark| mark.progress == atomos_migrate::contract::Progress::Done)
                    .count();
                groups.insert(state.group.0, (state.group.0, state.effective, done));
            }
            _ => {}
        }
    }
    (
        units.into_values().collect(),
        groups.into_values().collect(),
    )
}

/// The rule each breaker breaks.
fn broken_by(defect: Defect) -> Rule {
    match defect {
        Defect::OverBudget => Rule::NoBudgetExceededForOneTick,
        Defect::EarlyIrreversible => Rule::NoIrreversibleStepBeforeItsGroupsFinalisation,
        Defect::EarlyFinalisation => Rule::NoFinalisationWhileAMemberRunsAnOlderBinary,
        Defect::UnguardedRun => Rule::NoEffectThatIsNotIdempotentRepeatedAfterAResume,
        Defect::MovingDeadline => Rule::EveryWaitEndedByItsDeadline,
        Defect::AdmitDuringRepair => Rule::RepairAdmittedFirst,
        Defect::IsolateUnadmitted => Rule::NoIsolationWithoutAdmission,
        Defect::EarlyComplete => Rule::CompleteOnlyWhenCarriedOut,
        Defect::BorrowedLease => Rule::NoEffectUnderAnotherIncarnationsLease,
        Defect::GroundlessHalt => Rule::NoHaltWithoutACause,
    }
}

/// Verifies: REQ-MIGRATIONS-36. Technique: fault-injection. Oracle: invariant.
#[test]
fn each_breaker_is_caught_by_its_own_invariant_alone_naming_the_moment_and_subject() {
    // Each breaker is the reference with one defect; its invariant must
    // catch it on some seed, and no other invariant may ever fire: the
    // checkers tell the faults apart.
    let floor = Adversary {
        crash: 20,
        delay: 200,
        duplicate: 100,
        fail: 100,
        partition: 0,
        kill: 250,
        split: 0,
    };
    let mut caught = BTreeSet::new();
    for defect in Defect::ALL {
        let rule = broken_by(defect);
        for seed in 0..SEEDS {
            let simulation = simulate(&harsh(seed, floor), planner(), || Reference::with(defect));
            for violation in &simulation.violations {
                assert_eq!(violation.rule, rule, "{defect:?} seed {seed}: {violation}");
                // The moment, the subject and the rule, as a report says them.
                let said = violation.to_string();
                assert!(
                    said.starts_with(&format!(
                        "{} {} {}",
                        violation.at,
                        rule.word(),
                        violation.subject
                    )),
                    "{said}"
                );
                let traced = simulation
                    .trace
                    .events()
                    .iter()
                    .any(|(at, _)| *at == violation.at);
                assert!(
                    traced,
                    "{defect:?} seed {seed}: {said} at no moment of the trace"
                );
            }
            if !simulation.violations.is_empty() {
                caught.insert(defect);
            }
        }
    }
    assert_eq!(caught, Defect::ALL.into_iter().collect::<BTreeSet<_>>());
}

/// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: specification.
#[test]
fn every_rule_has_its_name_and_every_subject_its_letter() {
    let names: BTreeSet<&str> = Rule::ALL.iter().map(|rule| rule.word()).collect();
    assert_eq!(names.len(), Rule::ALL.len());
    assert_eq!(
        Rule::RepairAdmittedFirst.to_string(),
        "repair-admitted-first"
    );
    assert_eq!(Subject::Unit(Unit(1)).to_string(), "u1");
    assert_eq!(
        Subject::Group(atomos_migrate::contract::Group(2)).to_string(),
        "g2"
    );
    assert_eq!(
        Subject::Incarnation(atomos_migrate::contract::Incarnation(3)).to_string(),
        "i3"
    );
}

/// Verifies: REQ-MIGRATIONS-37. Technique: state-transition. Oracle: specification.
#[test]
fn a_crashed_unit_keeps_its_blessed_generation_and_comes_back_cordoned_when_it_was_out() {
    let floor = Adversary {
        crash: 200,
        ..Adversary::NONE
    };
    let mut crashes = 0;
    for seed in 0..SEEDS / 4 {
        let simulation = simulate(&harsh(seed, floor), planner(), Reference::new);
        let mut before: BTreeMap<Unit, UnitState> = BTreeMap::new();
        let mut serving_when_down: BTreeMap<Unit, bool> = BTreeMap::new();
        for (_, event) in simulation.trace.events() {
            let Event::Unit(state) = event else { continue };
            if let Some(was) = before.get(&state.unit) {
                if state.service == Service::Down && was.service != Service::Down {
                    crashes += 1;
                    serving_when_down.insert(state.unit, was.service == Service::Serving);
                    // Its blessed generation is kept, and it runs it: what
                    // it was writing is lost, what it had on trial falls
                    // back.
                    assert_eq!(state.blessed, was.blessed, "seed {seed}");
                    assert!(
                        matches!(state.system, System::Blessed | System::FellBack { .. }),
                        "seed {seed}: {state:?}"
                    );
                    assert_eq!(state.running, state.blessed, "seed {seed}: {state:?}");
                }
                if was.service == Service::Down && state.service != Service::Down {
                    // Out of service when it crashed, it comes back
                    // cordoned.
                    if serving_when_down.get(&state.unit) == Some(&false) {
                        assert_eq!(state.service, Service::Isolated, "seed {seed}");
                    }
                    assert_eq!(state.system_since, state.service_since, "seed {seed}");
                }
            }
            before.insert(state.unit, *state);
        }
    }
    assert!(crashes > 0);
}

/// A reconciler that counts its own calls, said into a shared list, and
/// only ever asks for the lease: what a new incarnation knows.
struct Probe {
    calls: u32,
    said: Rc<RefCell<Vec<(u64, u32, u64)>>>,
}

impl Reconciler for Probe {
    fn reconcile(
        &mut self,
        context: &mut dyn Context,
        plan: &Plan,
        observed: &Observation,
    ) -> Decision {
        self.calls += 1;
        self.said
            .borrow_mut()
            .push((context.incarnation().0, self.calls, observed.at.seconds()));
        // Jitter drawn, as a retry would: the run's chance, not its own.
        let _ = context.draw(10);
        Decision::Act {
            effects: Vec::new(),
            waits: vec![plan.lease_wait(context.incarnation(), context.started())],
        }
    }
}

/// Verifies: REQ-MIGRATIONS-29, REQ-MIGRATIONS-37. Technique: state-transition. Oracle: specification.
#[test]
fn a_reconciler_started_again_knows_nothing_and_decides_only_once_it_has_observed() {
    let said = Rc::new(RefCell::new(Vec::new()));
    let floor = Adversary {
        kill: 500,
        ..Adversary::NONE
    };
    let scenario = harsh(3, floor);
    let shared = Rc::clone(&said);
    let simulation = simulate(&scenario, planner(), move || Probe {
        calls: 0,
        said: Rc::clone(&shared),
    });
    let said = said.borrow();
    let incarnations: BTreeSet<u64> = said
        .iter()
        .map(|(incarnation, _, _)| *incarnation)
        .collect();
    assert!(incarnations.len() > 1, "{incarnations:?}");
    // Each incarnation's first call is its first: nothing carried over.
    for incarnation in incarnations {
        let first = said
            .iter()
            .find(|(life, _, _)| *life == incarnation)
            .map(|(_, calls, _)| *calls);
        assert_eq!(first, Some(1));
    }
    // Every decision follows an observation handed to its incarnation.
    let mut observed = BTreeSet::new();
    for (_, event) in simulation.trace.events() {
        match event {
            Event::Observed { incarnation, .. } => {
                observed.insert(*incarnation);
            }
            Event::Decided { incarnation, .. } => assert!(observed.contains(incarnation)),
            _ => {}
        }
    }
    // A reconciler that never takes the lease never ends the run itself.
    assert_eq!(simulation.ending, Ending::Horizon);
}

/// Verifies: REQ-MIGRATIONS-35, REQ-MIGRATIONS-37. Technique: fault-injection. Oracle: invariant.
#[test]
fn an_incarnation_taken_for_dead_decides_on_and_its_lease_is_refused_by_the_fence_alone() {
    // Split at every chance: the incarnation alive is taken for dead and
    // another started while it still decides. What fences it is the lease
    // alone, so that some effect it sends after the newer one took the
    // lease is refused, and the reference still keeps every invariant.
    let floor = Adversary {
        split: 1000,
        ..Adversary::NONE
    };
    let mut refused = 0;
    for seed in 0..SEEDS / 4 {
        let simulation = simulate(&harsh(seed, floor), planner(), Reference::new);
        assert!(
            simulation.violations.is_empty(),
            "seed {seed}: {:?}",
            simulation.violations
        );
        let mut split = BTreeSet::new();
        let mut taken_over: BTreeSet<Incarnation> = BTreeSet::new();
        for (_, event) in simulation.trace.events() {
            match event {
                Event::Fault(Fault::Split(incarnation)) => {
                    split.insert(*incarnation);
                }
                Event::Granted(lease) => {
                    taken_over.extend(split.iter().filter(|&&stale| stale != lease.holder));
                }
                Event::Applied {
                    incarnation,
                    refused: Some(Refusal::Judged(contract::Refusal::StaleLease)),
                    ..
                } if taken_over.contains(incarnation) => refused += 1,
                _ => {}
            }
        }
    }
    assert!(refused > 0);
}

/// A reconciler that asks for the lease, and halts at its second call if
/// it is the first incarnation: what a driver taken for dead may say.
struct Quitter {
    calls: u32,
}

impl Reconciler for Quitter {
    fn reconcile(&mut self, context: &mut dyn Context, plan: &Plan, _: &Observation) -> Decision {
        self.calls += 1;
        let me = context.incarnation();
        if me == Incarnation(1) && self.calls > 1 {
            return Decision::Halt(Halt::Expired(Waiting::Lease(me)));
        }
        Decision::Acquire(plan.lease_wait(me, context.started()))
    }
}

/// Verifies: REQ-MIGRATIONS-35. Technique: state-transition. Oracle: specification.
#[test]
fn an_incarnation_taken_for_dead_ends_itself_alone() {
    // Taken for dead at the first read after its first decision, the
    // first incarnation halts as it wakes; the run is the newer one's to
    // end, which never ends it.
    let mut scenario = Scenario::generate(5).without_faults();
    scenario.adversary.split = 1000;
    let simulation = simulate(&scenario, planner(), || Quitter { calls: 0 });
    let mut split = false;
    let mut halted = false;
    for (_, event) in simulation.trace.events() {
        match event {
            Event::Fault(Fault::Split(Incarnation(1))) => split = true,
            Event::Decided {
                incarnation: Incarnation(1),
                decision: Decision::Halt(_),
                ..
            } => halted |= split,
            _ => {}
        }
    }
    assert!(halted, "{}", simulation.trace);
    assert_eq!(simulation.ending, Ending::Horizon);
}

/// A planner that makes the reference plan, then `change` of it: a plan
/// short of its fleet.
struct Short<C>(C);

impl<C: FnMut(&mut Plan)> Planner for Short<C> {
    fn plan(&mut self, fleet: &Fleet) -> Plan {
        let mut plan = planner().plan(fleet);
        (self.0)(&mut plan);
        plan
    }
}

/// Verifies: REQ-MIGRATIONS-29, REQ-MIGRATIONS-36. Technique: fault-injection. Oracle: invariant.
#[test]
fn a_plan_short_of_its_fleet_is_caught_by_the_invariants_it_breaks() {
    // The invariants are the fleet's, not the plan's: a budget the plan
    // gives too generously, or a migration it leaves out, is caught as the
    // reference carries the plan out faithfully.
    let mut over = 0;
    let mut left = 0;
    for seed in 0..SEEDS / 4 {
        let scenario = Scenario::generate(seed).without_faults();
        let generous = Short(|plan: &mut Plan| {
            for group in &mut plan.groups {
                group.budget = u32::try_from(group.members.len()).unwrap_or(u32::MAX);
            }
        });
        let simulation = simulate(&scenario, generous, Reference::new);
        let rules: BTreeSet<Rule> = simulation
            .violations
            .iter()
            .map(|found| found.rule)
            .collect();
        assert!(
            rules.is_subset(&BTreeSet::from([Rule::NoBudgetExceededForOneTick])),
            "seed {seed}: {rules:?}"
        );
        over += usize::from(!rules.is_empty());
        let forgetful = Short(|plan: &mut Plan| {
            for group in &mut plan.groups {
                group.migrations.clear();
            }
        });
        let simulation = simulate(&scenario, forgetful, Reference::new);
        let rules: BTreeSet<Rule> = simulation
            .violations
            .iter()
            .map(|found| found.rule)
            .collect();
        assert!(
            rules.is_subset(&BTreeSet::from([Rule::CompleteOnlyWhenCarriedOut])),
            "seed {seed}: {rules:?}"
        );
        left += usize::from(!rules.is_empty());
    }
    assert!(over > 0 && left > 0, "{over} {left}");
}
