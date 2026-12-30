// SPDX-License-Identifier: Apache-2.0

//! The executor's tests: each unit's course derived from what the world
//! shows of it, the step and the wait of every stage, every wait's end and
//! its consequence, the halt and the releases after it, and the lease.

use std::num::NonZeroU32;

use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::declaration::{
    Basis, CostModel, Declaration, FailurePolicy, GroupKind, Impact, Migration, MigrationStep,
    Operation, Phase, Reversibility, Scope, Shape, Trigger,
};
use atomos_modulekit::migration::names::{Generation, Name};

use super::Executor;
use crate::contract::{
    Action, Admission, Admissions, Context, Decision, Effect, Fence, Group, GroupPlan, GroupState,
    Halt, Incarnation, Lease, LeaseGeneration, Limits, Moment, Observation, Plan, PlanDigest,
    Precondition, Reconciler, Service, System, Unit, UnitState, Version, Wait, Waiting,
};

/// The generation every unit runs before the plan.
const OLD: Generation = Generation::of(&[1]);

/// The plan's target.
const TARGET: Generation = Generation::of(&[2]);

/// The plan's digest.
const DIGEST: PlanDigest = PlanDigest([3; 32]);

/// The lease the deciding incarnation holds.
const LEASE: Lease = Lease {
    holder: Incarnation(1),
    generation: LeaseGeneration(4),
};

/// When the admissions of the tests were granted.
const ADMITTED: u64 = 50;

/// When the units of the tests entered their service state.
const SERVICE_SINCE: u64 = 100;

/// When the units of the tests' systems entered theirs.
const SYSTEM_SINCE: u64 = 200;

/// The plan's limits: isolation 300 s, hop 1200 s -- shorter than an
/// admission, as the planner's are -- trial 900 s, rejoin 300 s, repair
/// 1200 s, lease 30 s, admission 1800 s -- the grant of the tests
/// recording an earlier end, its own.
fn limits() -> Limits {
    Limits {
        lease: Limit::seconds(30),
        admission: Limit::minutes(30),
        repair: Limit::minutes(20),
        isolation: Limit::minutes(5),
        hop: Limit::minutes(20),
        trial: Limit::minutes(15),
        rejoin: Limit::minutes(5),
        window: Limit::minutes(10),
        observation: Limit::seconds(20),
    }
}

/// An expand of the replicas, of one step.
fn expand() -> Migration {
    let members = NonZeroU32::new(2).unwrap_or(NonZeroU32::MIN);
    let declaration = Declaration {
        from: OLD,
        to: TARGET,
        name: Name::new("widen"),
        trigger: Trigger::Version,
        scope: Scope::Group {
            kind: GroupKind::Replicas,
            members,
        },
        shape: Shape::Collective { exclusive: false },
        phase: Phase::Expand,
        reversibility: Reversibility::Compatible,
        preconditions: Vec::new(),
        steps: vec![MigrationStep {
            operation: Operation::S3Recode,
            limit: Limit::minutes(2),
        }],
        verification: Vec::new(),
        impact: Impact::Pause(CostModel::new(1, 2, Basis::Modelled)),
        on_failure: FailurePolicy::Hold,
    };
    match Migration::declare(Name::new("store"), declaration) {
        Ok(migration) => migration,
        Err(refusal) => panic!("{refusal:?}"),
    }
}

/// The plan: units 0 and 1 in group 0, unit 2 alone in group 1; group 0
/// with one expand where `expands`.
fn plan(expands: bool) -> Plan {
    Plan {
        digest: DIGEST,
        target: TARGET,
        units: vec![Unit(0), Unit(1), Unit(2)],
        groups: vec![
            GroupPlan {
                group: Group(0),
                members: vec![Unit(0), Unit(1)],
                budget: 1,
                migrations: if expands { vec![expand()] } else { Vec::new() },
            },
            GroupPlan {
                group: Group(1),
                members: vec![Unit(2)],
                budget: 1,
                migrations: Vec::new(),
            },
        ],
        limits: limits(),
    }
}

/// Unit `number` serving its old generation.
fn serving(number: u32) -> UnitState {
    UnitState {
        unit: Unit(number),
        version: Version(10 + u64::from(number)),
        service: Service::Serving,
        service_since: Moment::from_seconds(SERVICE_SINCE),
        system: System::Blessed,
        system_since: Moment::from_seconds(SYSTEM_SINCE),
        running: OLD,
        blessed: OLD,
    }
}

/// Unit 0 `service`, its system `system`, its blessed generation
/// `blessed`.
fn unit0(service: Service, system: System, blessed: Generation) -> UnitState {
    UnitState {
        service,
        system,
        blessed,
        running: blessed,
        ..serving(0)
    }
}

/// Unit 0's admission for `plan`.
fn admission(plan: PlanDigest) -> Admission {
    Admission {
        unit: Unit(0),
        plan,
        since: Moment::from_seconds(ADMITTED),
        until: Moment::from_seconds(ADMITTED + 1500),
    }
}

/// The world with unit 0 as `first`, units 1 and 2 serving, unit 0
/// admitted where `admitted`, the lease held by the deciding incarnation.
fn world(first: UnitState, admitted: bool) -> Observation {
    Observation {
        at: Moment::START,
        lease: Some(LEASE),
        halted: None,
        admissions: Admissions {
            version: Version(1),
            held: if admitted {
                vec![admission(DIGEST)]
            } else {
                Vec::new()
            },
        },
        units: vec![first, serving(1), serving(2)],
        groups: [Group(0), Group(1)]
            .into_iter()
            .map(|group| GroupState {
                group,
                version: Version(5),
                effective: OLD,
                marks: Vec::new(),
            })
            .collect(),
    }
}

/// The first incarnation, started at the clock's start, at `now`.
struct At(u64);

impl Context for At {
    fn now(&self) -> Moment {
        Moment::from_seconds(self.0)
    }

    fn incarnation(&self) -> Incarnation {
        LEASE.holder
    }

    fn started(&self) -> Moment {
        Moment::START
    }

    fn draw(&mut self, _: u64) -> u64 {
        0
    }
}

/// The executor's decision for `plan` from `observed` at `now`.
fn decide(plan: &Plan, observed: &Observation, now: u64) -> Decision {
    Executor::new().reconcile(&mut At(now), plan, observed)
}

/// `action` fenced by the plan and the deciding incarnation's lease.
fn fenced(action: Action) -> Effect {
    Effect {
        fence: Fence {
            plan: DIGEST,
            lease: LEASE.generation,
            holder: LEASE.holder,
        },
        action,
    }
}

/// The wait for `waiting` begun at `since`, under the tests' plan.
fn wait(waiting: Waiting, since: u64) -> Wait {
    match plan(false).wait(waiting, Moment::from_seconds(since)) {
        Some(wait) => wait,
        None => panic!("{waiting} has no limit"),
    }
}

/// Unit 0's wait for its hop to begin: from its admission's grant to the
/// end the grant recorded.
fn granted() -> Wait {
    let admission = admission(DIGEST);
    Wait::ending(
        Waiting::Admission(Unit(0)),
        admission.since,
        admission.until,
    )
}

/// Unit 0's version as the tests show it, the condition its steps name.
const AT: Precondition = Precondition::Version(Version(10));

mod course {
    use atomos_modulekit::migration::names::Generation;

    use super::{OLD, TARGET, admission, granted, plan, serving, unit0, wait, world};
    use crate::contract::{
        Mark, Moment, Observation, PlanDigest, Progress, Service, System, Unit, UnitState, Waiting,
    };
    use crate::executor::course::{Course, Deviation};
    use crate::executor::machine::{Event, Inadmissible, Stage};

    /// The stage of unit 0 shown as `first`, admitted where `admitted`, in
    /// `observed` as [`world`] makes it but for `change`, at 120.
    fn stage_in(
        first: UnitState,
        admitted: bool,
        change: impl FnOnce(&mut Observation),
    ) -> Result<Stage, Deviation> {
        let mut observed = world(first, admitted);
        change(&mut observed);
        match Course::of(&plan(false), &observed, Unit(0), Moment::from_seconds(120)) {
            Some(course) => course.map(|course| course.stage()),
            None => panic!("unit 0 not shown"),
        }
    }

    /// The stage of unit 0 shown as `first`, admitted where `admitted`.
    fn stage(first: UnitState, admitted: bool) -> Result<Stage, Deviation> {
        stage_in(first, admitted, |_| {})
    }

    /// Unit 0 isolated, its system `system`, its blessed generation
    /// `blessed`.
    fn isolated(system: System, blessed: Generation) -> UnitState {
        unit0(Service::Isolated, system, blessed)
    }

    /// Verifies: REQ-MIGRATIONS-76. Technique: partition. Oracle: specification.
    ///
    /// One unit of every class of what the world shows -- its service, its
    /// system and the generation it blessed, whether it holds an admission
    /// -- is at the stage those facts imply, by the diagram's own path.
    #[test]
    fn a_unit_s_stage_is_what_the_world_shows_of_it_read_along_the_diagram() {
        let back = |service| unit0(service, System::Blessed, TARGET);
        let cases = [
            (serving(0), false, Stage::Prepared),
            (serving(0), true, Stage::Admitted),
            (
                unit0(Service::Down, System::Blessed, OLD),
                true,
                Stage::Admitted,
            ),
            (
                unit0(Service::Isolating, System::Blessed, OLD),
                true,
                Stage::Isolating,
            ),
            (isolated(System::Blessed, OLD), true, Stage::Isolated),
            (
                isolated(System::Writing { to: TARGET }, OLD),
                true,
                Stage::Migrating,
            ),
            (
                isolated(System::OnTrial { to: TARGET }, OLD),
                true,
                Stage::Verifying,
            ),
            (isolated(System::Blessed, TARGET), true, Stage::Rejoining),
            (back(Service::Rejoining), true, Stage::Rejoining),
            // Blessed and serving again, its admission not yet given back.
            (back(Service::Serving), true, Stage::Rejoining),
            (back(Service::Down), true, Stage::Rejoining),
            (back(Service::Serving), false, Stage::Observed),
            (back(Service::Down), false, Stage::Observed),
            (
                isolated(System::FellBack { from: TARGET }, OLD),
                true,
                Stage::FallenBack,
            ),
            (
                unit0(Service::Serving, System::FellBack { from: TARGET }, OLD),
                false,
                Stage::FallenBack,
            ),
            // Coming back before it migrated, its admission given back.
            (
                unit0(Service::Rejoining, System::Blessed, OLD),
                false,
                Stage::Released,
            ),
            // A fallback of another generation than the target, in an
            // earlier rollout: it runs its blessed generation as before.
            (
                isolated(System::FellBack { from: OLD }, OLD),
                true,
                Stage::Isolated,
            ),
            (
                unit0(Service::Serving, System::FellBack { from: OLD }, OLD),
                false,
                Stage::Prepared,
            ),
        ];
        for (first, admitted, expected) in cases {
            assert_eq!(stage(first, admitted), Ok(expected), "{first:?} {admitted}");
        }
    }

    /// Verifies: REQ-MIGRATIONS-76. Technique: partition. Oracle: specification.
    ///
    /// A unit out of service, writing or on trial without an admission is on
    /// no path of the diagram, whatever its system shows; one writing or
    /// trying another generation than the target is no step of the plan,
    /// admitted or not; one rejoining on its old generation while it holds
    /// its admission skipped its hop and its bless; an admission of another
    /// plan is none; and a unit the observation does not show has no course.
    #[test]
    fn a_unit_the_plan_does_not_account_for_is_a_deviation_and_another_plan_s_admission_none() {
        let unadmitted = [
            unit0(Service::Isolating, System::Blessed, OLD),
            isolated(System::Blessed, OLD),
            isolated(System::Writing { to: TARGET }, OLD),
            isolated(System::OnTrial { to: TARGET }, OLD),
            isolated(System::Blessed, TARGET),
            unit0(Service::Rejoining, System::Blessed, TARGET),
            unit0(Service::Serving, System::OnTrial { to: TARGET }, OLD),
        ];
        for first in unadmitted {
            assert_eq!(
                stage(first, false),
                Err(Deviation::Path(Inadmissible {
                    stage: Stage::Prepared,
                    event: Event::Isolating
                })),
                "{first:?}"
            );
        }
        for system in [System::Writing { to: OLD }, System::OnTrial { to: OLD }] {
            for admitted in [false, true] {
                let deviation = Deviation::Generation {
                    unit: Unit(0),
                    generation: OLD,
                };
                assert_eq!(stage(isolated(system, OLD), admitted), Err(deviation));
                assert_eq!(
                    deviation.to_string(),
                    "u0 tries 1, which the plan does not move it to"
                );
            }
        }
        // Rejoining on the old generation, admitted still: no release the
        // world shows, and no hop and bless before the rejoin -- a path the
        // plan did not take, which no wait would ever end.
        assert_eq!(
            stage(unit0(Service::Rejoining, System::Blessed, OLD), true),
            Err(Deviation::Path(Inadmissible {
                stage: Stage::Admitted,
                event: Event::Rejoined
            }))
        );
        assert_eq!(
            Deviation::from(Inadmissible {
                stage: Stage::Prepared,
                event: Event::Isolating
            })
            .to_string(),
            "a unit prepared does not move on isolating"
        );
        let mut observed = world(serving(0), false);
        observed
            .admissions
            .held
            .push(admission(PlanDigest([9; 32])));
        let at = Moment::from_seconds(120);
        let course = Course::of(&plan(false), &observed, Unit(0), at);
        assert_eq!(
            course
                .and_then(Result::ok)
                .map(|course| (course.stage(), course.admission())),
            Some((Stage::Prepared, None))
        );
        assert_eq!(Course::of(&plan(false), &observed, Unit(7), at), None);
    }

    /// Verifies: REQ-MIGRATIONS-76. Technique: partition. Oracle: specification.
    ///
    /// A unit is prepared once every expand of every group it is a member
    /// of is marked done -- not while one runs, failed or never ran -- and
    /// done once it is back and every group of it is finalised; a group
    /// finalised while the unit still holds its admission leaves it
    /// rejoining.
    #[test]
    fn a_unit_is_prepared_by_its_groups_expands_and_done_by_their_finalisation() {
        let plan = plan(true);
        let at = Moment::from_seconds(120);
        let stage_of = |observed: &Observation, unit| {
            Course::of(&plan, observed, unit, at)
                .and_then(Result::ok)
                .map(|course| course.stage())
        };
        let marked = |progress| {
            let mut observed = world(serving(0), false);
            observed.groups[0].marks.push(Mark {
                migration: 0,
                since: Moment::START,
                progress,
            });
            observed
        };
        let unmarked = world(serving(0), false);
        assert_eq!(stage_of(&unmarked, Unit(0)), Some(Stage::Planned));
        // Unit 2's group has no expand.
        assert_eq!(stage_of(&unmarked, Unit(2)), Some(Stage::Prepared));
        for progress in [Progress::Running, Progress::Failed] {
            assert_eq!(stage_of(&marked(progress), Unit(0)), Some(Stage::Planned));
        }
        assert_eq!(
            stage_of(&marked(Progress::Done), Unit(0)),
            Some(Stage::Prepared)
        );
        // A group the observation lacks prepares nothing.
        let mut lacking = marked(Progress::Done);
        lacking.groups.remove(0);
        assert_eq!(stage_of(&lacking, Unit(0)), Some(Stage::Planned));
        // Back on the target: observed until every group of it is
        // finalised, then done; a group the observation lacks is not.
        let finalised = |observed: &mut Observation| observed.groups[0].effective = TARGET;
        let back = unit0(Service::Serving, System::Blessed, TARGET);
        assert_eq!(stage_in(back, false, |_| {}), Ok(Stage::Observed));
        assert_eq!(stage_in(back, false, finalised), Ok(Stage::Done));
        assert_eq!(
            stage_in(back, false, |observed| {
                finalised(observed);
                observed.groups.remove(0);
            }),
            Ok(Stage::Observed)
        );
        // Admitted still: rejoining, whether its groups are finalised.
        let out = isolated(System::Blessed, TARGET);
        assert_eq!(stage_in(out, true, finalised), Ok(Stage::Rejoining));
        assert_eq!(stage_in(back, true, finalised), Ok(Stage::Rejoining));
    }

    /// Verifies: REQ-MIGRATIONS-74, REQ-MIGRATIONS-76. Technique: boundary. Oracle: specification.
    ///
    /// The wait of every stage that has one begins where the world says it
    /// began and ends its limit later -- the hop's from its own beginning,
    /// the hop's beginning where the admission's grant recorded its end:
    /// before its end and at the second before it the unit stays, at its
    /// end and past it the wait's consequence moves it -- a release before
    /// it migrated, a hold after -- and the course keeps the wait that
    /// ended.
    #[test]
    fn each_stage_s_wait_begins_where_the_world_says_and_moves_the_unit_at_its_end() {
        let unit = Unit(0);
        let cases = [
            (
                serving(0),
                wait(Waiting::Isolation(unit), 50),
                Stage::Admitted,
                Stage::Released,
            ),
            (
                unit0(Service::Down, System::Blessed, OLD),
                wait(Waiting::Isolation(unit), 50),
                Stage::Admitted,
                Stage::Released,
            ),
            (
                unit0(Service::Isolating, System::Blessed, OLD),
                wait(Waiting::Isolation(unit), 50),
                Stage::Isolating,
                Stage::Released,
            ),
            (
                isolated(System::Blessed, OLD),
                granted(),
                Stage::Isolated,
                Stage::Released,
            ),
            (
                isolated(System::Writing { to: TARGET }, OLD),
                wait(Waiting::Hop(unit), 200),
                Stage::Migrating,
                Stage::Held,
            ),
            (
                isolated(System::OnTrial { to: TARGET }, OLD),
                wait(Waiting::Trial(unit), 200),
                Stage::Verifying,
                Stage::Held,
            ),
            (
                isolated(System::Blessed, TARGET),
                wait(Waiting::Rejoin(unit), 200),
                Stage::Rejoining,
                Stage::Held,
            ),
            (
                unit0(Service::Down, System::OnTrial { to: TARGET }, OLD),
                wait(Waiting::Repair(unit), 100),
                Stage::Verifying,
                Stage::Held,
            ),
        ];
        for (first, expected, during, after) in cases {
            let observed = world(first, true);
            let end = expected.until().seconds();
            for (now, stage) in [(end - 1, during), (end, after), (end + 1, after)] {
                let at = Moment::from_seconds(now);
                let course = Course::of(&plan(false), &observed, Unit(0), at).and_then(Result::ok);
                assert_eq!(
                    course.map(|course| (course.stage(), course.wait())),
                    Some((stage, Some(expected))),
                    "{expected} at {now}"
                );
            }
        }
        // Nothing of its own to wait for: before admission, and once back.
        for first in [serving(0), unit0(Service::Serving, System::Blessed, TARGET)] {
            let course = Course::of(&plan(false), &world(first, false), Unit(0), Moment::START)
                .and_then(Result::ok);
            assert_eq!(course.map(|course| course.wait()), Some(None));
        }
    }
}

/// Verifies: REQ-MIGRATIONS-76. Technique: boundary. Oracle: specification.
///
/// An incarnation that does not hold the lease asks for it, from its own
/// start, and holds the rollout once its limit has passed unmet.
#[test]
fn the_lease_is_asked_for_until_its_limit_and_then_holds_the_rollout() {
    let plan = plan(false);
    let mut observed = world(serving(0), true);
    observed.lease = None;
    let asked = Decision::Acquire(plan.lease_wait(LEASE.holder, Moment::START));
    assert_eq!(decide(&plan, &observed, 29), asked);
    for past in [30, 31] {
        assert_eq!(
            decide(&plan, &observed, past),
            Decision::Halt(Halt::Expired(Waiting::Lease(LEASE.holder)))
        );
    }
    // Another incarnation's lease is none of its own.
    observed.lease = Some(Lease {
        holder: Incarnation(2),
        generation: LeaseGeneration(9),
    });
    assert_eq!(decide(&plan, &observed, 29), asked);
}

/// A unit as the world shows it, whether it is admitted, the step asked of
/// it and the wait made for it.
type Step = (UnitState, bool, Option<Action>, Option<Wait>);

/// Unit 0 as the world shows it in every stage, whether it is admitted,
/// the step asked of it and the wait made for it.
fn steps() -> Vec<Step> {
    let mut steps = along();
    steps.extend(aside());
    steps
}

/// Unit 0 along the diagram's line, answering.
fn along() -> Vec<Step> {
    let isolated = |system, blessed| unit0(Service::Isolated, system, blessed);
    let unit = Unit(0);
    vec![
        (serving(0), false, None, None),
        (
            serving(0),
            true,
            Some(Action::Isolate {
                unit,
                precondition: AT,
            }),
            Some(wait(Waiting::Isolation(unit), ADMITTED)),
        ),
        (
            unit0(Service::Isolating, System::Blessed, OLD),
            true,
            None,
            Some(wait(Waiting::Isolation(unit), ADMITTED)),
        ),
        (
            isolated(System::Blessed, OLD),
            true,
            Some(Action::Hop {
                unit,
                to: TARGET,
                precondition: AT,
            }),
            Some(granted()),
        ),
        (
            isolated(System::Writing { to: TARGET }, OLD),
            true,
            None,
            Some(wait(Waiting::Hop(unit), SYSTEM_SINCE)),
        ),
        (
            isolated(System::OnTrial { to: TARGET }, OLD),
            true,
            None,
            Some(wait(Waiting::Trial(unit), SYSTEM_SINCE)),
        ),
        (
            isolated(System::Blessed, TARGET),
            true,
            Some(Action::Rejoin {
                unit,
                precondition: AT,
            }),
            Some(wait(Waiting::Rejoin(unit), SYSTEM_SINCE)),
        ),
        (
            unit0(Service::Isolating, System::Blessed, TARGET),
            true,
            Some(Action::Rejoin {
                unit,
                precondition: AT,
            }),
            Some(wait(Waiting::Rejoin(unit), SYSTEM_SINCE)),
        ),
        (
            unit0(Service::Rejoining, System::Blessed, TARGET),
            true,
            None,
            Some(wait(Waiting::Rejoin(unit), SYSTEM_SINCE)),
        ),
        (
            unit0(Service::Serving, System::Blessed, TARGET),
            false,
            None,
            None,
        ),
    ]
}

/// Unit 0 not answering, off the plan's path, or done with.
fn aside() -> Vec<Step> {
    let isolated = |system, blessed| unit0(Service::Isolated, system, blessed);
    let unit = Unit(0);
    vec![
        // Not answering: nothing asked; before it migrated its stage's own
        // wait goes on, from then on its repair is waited for.
        (
            unit0(Service::Down, System::Blessed, OLD),
            true,
            None,
            Some(wait(Waiting::Isolation(unit), ADMITTED)),
        ),
        (
            unit0(Service::Down, System::OnTrial { to: TARGET }, OLD),
            true,
            None,
            Some(wait(Waiting::Repair(unit), SERVICE_SINCE)),
        ),
        // Out of service, or blessed and isolated, without an admission;
        // trying a generation the plan does not name: nothing asked of it.
        (isolated(System::Blessed, OLD), false, None, None),
        (isolated(System::Blessed, TARGET), false, None, None),
        (isolated(System::Writing { to: OLD }, OLD), true, None, None),
        // Rejoining on its old generation, its admission held still: a
        // path the plan did not take, nothing asked of it.
        (
            unit0(Service::Rejoining, System::Blessed, OLD),
            true,
            None,
            None,
        ),
        // Released and coming back, or fallen back and back: done with.
        (
            unit0(Service::Rejoining, System::Blessed, OLD),
            false,
            None,
            None,
        ),
        (
            unit0(Service::Serving, System::FellBack { from: TARGET }, OLD),
            false,
            None,
            None,
        ),
    ]
}

/// Verifies: REQ-MIGRATIONS-76. Technique: state-transition. Oracle: specification.
///
/// Every stage asks the one step that moves its unit on, fenced by the
/// plan and the lease and written against the version it was decided
/// from, and waits for its end; a stage whose next is the world's or
/// another part's asks nothing; a unit that does not answer is waited for.
#[test]
fn each_stage_asks_its_one_step_under_the_fence_and_waits_for_its_end() {
    let plan = plan(false);
    let cases = steps();
    for (first, admitted, step, waited) in cases {
        let decided = decide(&plan, &world(first, admitted), 120);
        assert_eq!(
            decided,
            Decision::Act {
                effects: step.map(fenced).into_iter().collect(),
                waits: waited.into_iter().collect(),
            },
            "{first:?} {admitted}"
        );
    }
}

/// Verifies: REQ-MIGRATIONS-74, REQ-MIGRATIONS-76. Technique: boundary. Oracle: specification.
///
/// Every wait at its limit: the halt alone, naming the wait, is the
/// decision; one second before, the step and the wait go on.
#[test]
fn a_wait_at_its_limit_halts_the_rollout_alone_naming_it() {
    let plan = plan(false);
    let isolated = |system, blessed| unit0(Service::Isolated, system, blessed);
    let unit = Unit(0);
    let cases = [
        (serving(0), wait(Waiting::Isolation(unit), ADMITTED)),
        (isolated(System::Blessed, OLD), granted()),
        (
            isolated(System::Writing { to: TARGET }, OLD),
            wait(Waiting::Hop(unit), SYSTEM_SINCE),
        ),
        (
            isolated(System::OnTrial { to: TARGET }, OLD),
            wait(Waiting::Trial(unit), SYSTEM_SINCE),
        ),
        (
            isolated(System::Blessed, TARGET),
            wait(Waiting::Rejoin(unit), SYSTEM_SINCE),
        ),
        (
            unit0(Service::Down, System::OnTrial { to: TARGET }, OLD),
            wait(Waiting::Repair(unit), SERVICE_SINCE),
        ),
    ];
    for (first, expected) in cases {
        let observed = world(first, true);
        let end = expected.until().seconds();
        let before = decide(&plan, &observed, end - 1);
        assert!(
            matches!(&before, Decision::Act { waits, .. } if waits == &[expected]),
            "{before:?}"
        );
        for past in [end, end + 1] {
            assert_eq!(
                decide(&plan, &observed, past),
                Decision::Act {
                    effects: vec![fenced(Action::Halt {
                        cause: Halt::Expired(expected.waiting())
                    })],
                    waits: Vec::new(),
                }
            );
        }
    }
    // A unit of the plan the observation does not show: nothing is asked
    // of it, or of anyone.
    let mut missing = world(serving(1), false);
    missing.units.retain(|state| state.unit != Unit(0));
    assert_eq!(
        decide(&plan, &missing, 120),
        Decision::Act {
            effects: Vec::new(),
            waits: Vec::new()
        }
    );
}

/// Verifies: REQ-MIGRATIONS-74. Technique: boundary. Oracle: specification.
///
/// A hop that begins late in its admission -- later than the hop's limit
/// after the unit was isolated, as an effect lost and asked again makes it
/// -- is counted from its own beginning: it migrates on, its wait ending
/// the hop's limit after it began; one second before that end the unit
/// is migrating still, at it and past it held.
#[test]
fn a_hop_begun_late_in_its_admission_is_counted_from_its_own_beginning() {
    let plan = plan(false);
    let unit = Unit(0);
    // Isolated at 100, writing from 1400: past isolation and the hop's
    // limit (1300), inside the admission (until 1550).
    let begun = ADMITTED + 1350;
    let late = UnitState {
        system_since: Moment::from_seconds(begun),
        ..unit0(Service::Isolated, System::Writing { to: TARGET }, OLD)
    };
    assert!(SERVICE_SINCE + plan.limits.hop.duration().as_secs() < begun);
    assert!(begun < admission(DIGEST).until.seconds());
    let observed = world(late, true);
    let expected = wait(Waiting::Hop(unit), begun);
    let end = expected.until().seconds();
    assert_eq!(end, begun + plan.limits.hop.duration().as_secs());
    for now in [begun, begun + 100, end - 1] {
        assert_eq!(
            decide(&plan, &observed, now),
            Decision::Act {
                effects: Vec::new(),
                waits: vec![expected],
            },
            "at {now}"
        );
    }
    for past in [end, end + 1] {
        assert_eq!(
            decide(&plan, &observed, past),
            Decision::Act {
                effects: vec![fenced(Action::Halt {
                    cause: Halt::Expired(Waiting::Hop(unit))
                })],
                waits: Vec::new(),
            },
            "at {past}"
        );
    }
}

/// Verifies: REQ-MIGRATIONS-76. Technique: state-transition. Oracle: specification.
///
/// A unit fallen back by its own assessment halts the rollout; once the
/// world shows the halt, the admission of every unit released or fallen
/// back is given back, and once none is left the rollout holds, under the
/// lease or not.
#[test]
fn a_fallback_halts_and_the_halt_gives_back_what_was_released_then_holds() {
    let plan = plan(false);
    let fell = unit0(Service::Isolated, System::FellBack { from: TARGET }, OLD);
    let mut observed = world(fell, true);
    let cause = Halt::FellBack(Unit(0));
    assert_eq!(
        decide(&plan, &observed, 120),
        Decision::Act {
            effects: vec![fenced(Action::Halt { cause })],
            waits: Vec::new(),
        }
    );
    observed.halted = Some(cause);
    let released = Decision::Act {
        effects: vec![fenced(Action::Release { unit: Unit(0) })],
        waits: Vec::new(),
    };
    assert_eq!(decide(&plan, &observed, 120), released);
    // Its isolation's end passed too, at once: the same release, once.
    let isolating = unit0(Service::Isolating, System::Blessed, OLD);
    let mut expired = world(isolating, true);
    expired.halted = Some(Halt::Expired(Waiting::Isolation(Unit(0))));
    assert_eq!(decide(&plan, &expired, 400), released);
    // Not holding the lease, it asks for it first, within the lease's
    // limit.
    observed.lease = None;
    assert!(matches!(decide(&plan, &observed, 20), Decision::Acquire(_)));
    // Given back: the rollout holds, whoever holds the lease.
    observed.admissions.held.clear();
    assert_eq!(decide(&plan, &observed, 120), Decision::Halt(cause));
    // A unit held keeps its admission: the rollout holds.
    let trial = unit0(Service::Isolated, System::OnTrial { to: TARGET }, OLD);
    let mut held = world(trial, true);
    held.halted = Some(Halt::Expired(Waiting::Trial(Unit(0))));
    assert_eq!(
        decide(&plan, &held, 5000),
        Decision::Halt(Halt::Expired(Waiting::Trial(Unit(0))))
    );
}

mod properties {
    use atomos_modulekit::migration::names::Generation;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

    use super::{LEASE, OLD, TARGET, decide, plan, unit0, world};
    use crate::contract::{
        Action, Decision, Fence, Halt, Moment, Service, System, UnitState, Waiting,
    };

    /// Any service.
    fn service() -> impl Strategy<Value = Service> {
        prop_oneof![
            Just(Service::Serving),
            Just(Service::Isolating),
            Just(Service::Isolated),
            Just(Service::Rejoining),
            Just(Service::Down),
        ]
    }

    /// Either generation.
    fn generation() -> impl Strategy<Value = Generation> {
        prop_oneof![Just(OLD), Just(TARGET)]
    }

    /// Any system, of either generation.
    fn system() -> impl Strategy<Value = System> {
        prop_oneof![
            Just(System::Blessed),
            generation().prop_map(|to| System::Writing { to }),
            generation().prop_map(|to| System::OnTrial { to }),
            generation().prop_map(|from| System::FellBack { from }),
        ]
    }

    /// Unit 0 as the world might show it.
    fn shown() -> impl Strategy<Value = UnitState> {
        (service(), system(), generation(), 0..2000_u64, 0..2000_u64).prop_map(
            |(service, system, blessed, service_since, system_since)| UnitState {
                service_since: Moment::from_seconds(service_since),
                system_since: Moment::from_seconds(system_since),
                ..unit0(service, system, blessed)
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MIGRATIONS-74, REQ-MIGRATIONS-76. Technique: property. Oracle: invariant.
        ///
        /// §2.7, "every wait has a deadline": whatever the world shows of
        /// a unit and whenever the executor decides, every wait it makes
        /// ends after now; every effect is fenced by the plan and the lease
        /// it holds; a unit it isolates, hops or rejoins is admitted; and a
        /// halt names a wait of the plan that has ended, or a fallback, of an
        /// admitted unit. Nothing is ever released here: a release follows a
        /// halt the world shows, which this world never does.
        #[test]
        fn every_wait_ends_by_its_limit_and_every_effect_is_fenced_and_admitted(
            first in shown(),
            admitted in proptest::bool::ANY,
            now in 0..6000_u64,
        ) {
            let plan = plan(false);
            let observed = world(first, admitted);
            let at = Moment::from_seconds(now);
            let decided = decide(&plan, &observed, now);
            let Decision::Act { effects, waits } = &decided else {
                return Err(proptest::test_runner::TestCaseError::fail(format!("{decided:?}")));
            };
            for wait in waits {
                prop_assert!(wait.until() > at, "{wait}");
            }
            let fence = Fence {
                plan: plan.digest,
                lease: LEASE.generation,
                holder: LEASE.holder,
            };
            for effect in effects {
                prop_assert_eq!(effect.fence, fence);
                // Every effect but a halt of the lease names unit 0, the one
                // the world shows apart from units serving and unadmitted:
                // admitted, or holding its admission no more by an exit.
                match effect.action {
                    Action::Isolate { .. } | Action::Hop { .. } | Action::Rejoin { .. } => {
                        prop_assert!(admitted, "{effect:?}");
                    }
                    Action::Halt { cause: Halt::Expired(waiting) } => {
                        // A limit of the plan's, or the admission's own end.
                        let admission = matches!(waiting, Waiting::Admission(_));
                        prop_assert!(plan.limit(waiting).is_some() || admission, "{waiting}");
                        prop_assert!(admitted && waits.is_empty(), "{waiting}");
                    }
                    Action::Halt { cause: Halt::FellBack(_) } => {
                        prop_assert!(admitted);
                        prop_assert_eq!(first.system, System::FellBack { from: TARGET });
                    }
                    _ => {
                        return Err(proptest::test_runner::TestCaseError::fail(format!(
                            "{effect:?}"
                        )));
                    }
                }
            }
        }
    }
}
