// SPDX-License-Identifier: Apache-2.0

//! The planner held to atomos-migrations §2.5 and §2.9, Q-385, Q-472,
//! Q-511, Q-603 and decided.md's breaking-change check: each test's
//! expected plan is derived from those texts, never from the planner's
//! own output.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::application::{
    Application, AutoMigrate, Governance, Holdings, Start, UpdateStrategy,
};
use atomos_modulekit::migration::declaration::{
    Basis, CostModel, Declaration, FailurePolicy, GroupKind, Impact, ImpactClass, MigrationStep,
    Operation, Phase, Reversibility, Scope, Shape, Throttle, Trigger,
};
use atomos_modulekit::migration::names::{Generation, Identifier, Name};
use atomos_modulekit::migration::rules::{Compatibility, Denied, Floor, Mixed, Refused, Skipping};
use atomos_modulekit::migration::vector::Vector;
use atomos_modulekit::migration::{Component, Migrations};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, proptest};

use super::approval::{Approval, Binding, Breaking};
use super::budget::{Need, Proportion};
use super::path::{Edge, MigrationName, Missing};
use super::plan::{Act, Instance, Membership, Plan, Reason, Stage, Subject};
use super::{
    Change, Consistency, Declared, Machine, Observed, Place, Refusal, Release, Role, Target,
    compose,
};
use crate::contract::{Group, Unit};

/// The component every test moves, unless it says another.
pub(super) const STORE: Name = Name::new("store");

/// A pause, as a model says it.
const PAUSE: Impact = Impact::Pause(CostModel::new(1, 30, Basis::Modelled));

/// An outage, as a model says it.
const OUTAGE: Impact = Impact::Outage(CostModel::new(1, 30, Basis::Modelled));

/// Rules of a component: its skipping and its window, no floor, nothing
/// denied.
pub(super) const fn rules(skipping: Skipping, mixed: Mixed) -> Compatibility {
    Compatibility {
        skipping,
        floors: &[],
        denied: &[],
        mixed,
        source: "a test's",
    }
}

/// A migration of `STORE` from `from` to `to` named `name`, in `phase`,
/// run as `shape`: its other fields those that phase and shape need.
fn migration(from: u32, to: u32, name: &'static str, phase: Phase, shape: Shape) -> Declaration {
    let (reversibility, impact, on_failure, operations): (_, _, _, &[Operation]) =
        match (phase, shape) {
            (Phase::Expand, _) => (
                Reversibility::Compatible,
                PAUSE,
                FailurePolicy::Revert,
                &[Operation::ImageHop],
            ),
            (Phase::Contract { .. }, _) => (
                Reversibility::Irreversible,
                PAUSE,
                FailurePolicy::Hold,
                &[Operation::SqlApply {
                    table: Identifier::new("store_migrations"),
                }],
            ),
            (Phase::Convert, Shape::Background(_)) => (
                Reversibility::Irreversible,
                PAUSE,
                FailurePolicy::Hold,
                &[Operation::S3Recode],
            ),
            (Phase::Convert, _) => (
                Reversibility::Snapshotted,
                OUTAGE,
                FailurePolicy::Restore,
                &[Operation::ZfsSnapshot, Operation::ZpoolRaiseCompatibility],
            ),
        };
    Declaration {
        from: Generation::of(&[from]),
        to: Generation::of(&[to]),
        name: Name::new(name),
        trigger: Trigger::Version,
        scope: Scope::Group {
            kind: GroupKind::Replicas,
            members: NonZeroU32::MIN,
        },
        shape,
        phase,
        reversibility,
        preconditions: Vec::new(),
        steps: operations
            .iter()
            .map(|&operation| MigrationStep {
                operation,
                limit: Limit::minutes(10),
            })
            .collect(),
        verification: Vec::new(),
        impact,
        on_failure,
    }
}

/// An expand of `from` to `to`, rolled.
pub(super) fn expand(from: u32, to: u32, name: &'static str) -> Declaration {
    migration(from, to, name, Phase::Expand, Shape::Rolling)
}

/// A contract of `from` to `to`, online.
fn contract(from: u32, to: u32, name: &'static str) -> Declaration {
    migration(
        from,
        to,
        name,
        Phase::Contract { completes: None },
        Shape::Collective { exclusive: false },
    )
}

/// A conversion of `from` to `to`, every member stopped.
pub(super) fn convert(from: u32, to: u32, name: &'static str) -> Declaration {
    migration(
        from,
        to,
        name,
        Phase::Convert,
        Shape::Collective { exclusive: true },
    )
}

/// A background conversion of `from` to `to`.
fn background(from: u32, to: u32, name: &'static str) -> Declaration {
    let throttle = Throttle {
        batch: NonZeroU32::MIN,
        interval: NonZeroU32::MIN,
    };
    migration(from, to, name, Phase::Convert, Shape::Background(throttle))
}

/// The module `kit` declaring `component`.
pub(super) fn declared(components: Vec<Component>) -> BTreeMap<&'static str, Migrations> {
    let migrations = components
        .into_iter()
        .fold(Migrations::new(), Migrations::component);
    [("kit", migrations)].into()
}

/// `STORE` of `compatibility`, declaring `migrations`.
pub(super) fn store(compatibility: Compatibility, migrations: Vec<Declaration>) -> Component {
    migrations
        .into_iter()
        .fold(Component::new(STORE, compatibility), Component::migration)
}

/// The vector of `STORE` at `generation`.
pub(super) fn at(generation: u32) -> Vector {
    Vector::new().with(STORE, Generation::of(&[generation]))
}

/// The release of version `version` carrying `STORE` at `generation`.
pub(super) fn release(version: &str, generation: u32) -> Release {
    Release {
        version: version.to_owned(),
        carries: at(generation),
    }
}

/// A unit alone at the site `a`, in no cluster, not the plane's.
pub(super) fn alone() -> Place {
    Place {
        site: "a".to_owned(),
        cluster: None,
        role: Role::Alone,
        plane: false,
    }
}

/// The machine `unit`, running version `version`, `STORE` at
/// `generation`, at `place`.
pub(super) fn machine(unit: u32, version: &str, generation: u32, place: Place) -> Machine {
    Machine {
        unit: Unit(unit),
        version: version.to_owned(),
        running: at(generation),
        bindings: BTreeSet::new(),
        place,
    }
}

/// The group `group` of `kind` holding `STORE`, effective at
/// `generation`, of `members`.
pub(super) fn group(group: u32, kind: GroupKind, generation: u32, members: &[u32]) -> Consistency {
    Consistency {
        group: Group(group),
        need: match kind {
            GroupKind::Replicas => Need::Replicas {
                minimum_capacity: Proportion::thousandths(500).expect("a share"),
            },
            GroupKind::DatabaseCluster => Need::DatabaseCluster,
            GroupKind::ObjectStore => Need::ObjectStore,
            GroupKind::Etcd => Need::Etcd,
            GroupKind::RouterPair => Need::RouterPair,
        },
        component: STORE,
        members: members.iter().map(|&unit| Unit(unit)).collect(),
        effective: Generation::of(&[generation]),
        primary: None,
    }
}

/// The target of `releases`, an administrators' publication.
pub(super) fn target(releases: Vec<Release>) -> Target<'static> {
    Target {
        releases,
        ..Target::default()
    }
}

/// The plan for `observed` and `target` under `modules`, or why none.
fn planned(
    observed: &Observed,
    target: &Target<'_>,
    modules: &BTreeMap<&'static str, Migrations>,
) -> Result<Plan, Refusal> {
    compose(observed, target, Declared::new(modules))
}

/// The versions each cohort stops at, by its first unit.
fn stops(plan: &Plan) -> Vec<(Unit, Vec<String>)> {
    plan.routes()
        .iter()
        .map(|route| (route.cohort, route.stops.clone()))
        .collect()
}

/// The place of the instance of `subject` doing `act`, the first where
/// several passes have one.
fn place_of(plan: &Plan, subject: &Subject, act: impl Fn(&Act) -> bool) -> Option<usize> {
    plan.instances()
        .iter()
        .position(|instance| instance.subject == *subject && act(&instance.act))
}

/// The place of `unit`'s hop to `version`.
fn hop_of(plan: &Plan, unit: u32, version: &str) -> usize {
    place_of(
        plan,
        &Subject::Unit(Unit(unit)),
        |act| matches!(act, Act::Hop { version: to } if to == version),
    )
    .unwrap_or_else(|| panic!("u{unit} takes {version}"))
}

/// Verifies: REQ-MIGRATIONS-57. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_one_step_component_stops_at_every_generation_and_a_free_one_skips_them() {
    // Boundary over the generations skipped: none, one, two. Oracle:
    // update-compatibility section 3.2 -- one-step passes every published
    // generation; free goes straight to the target where nothing is
    // declared between.
    let releases = |count: u32| {
        (1..=count)
            .map(|generation| release(&format!("v{generation}"), generation))
            .collect::<Vec<_>>()
    };
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    for (count, one_step) in [
        (2, &["v2"][..]),
        (3, &["v2", "v3"][..]),
        (4, &["v2", "v3", "v4"][..]),
    ] {
        let modules = declared(vec![store(
            rules(Skipping::OneStep, Mixed::n_minus(1)),
            vec![],
        )]);
        let plan = planned(&observed, &target(releases(count)), &modules).expect("a plan");
        assert_eq!(
            stops(&plan),
            [(Unit(0), one_step.iter().map(|&v| v.to_owned()).collect())],
            "{count}"
        );
        let modules = declared(vec![store(
            rules(Skipping::Free, Mixed::n_minus(1)),
            vec![],
        )]);
        let plan = planned(&observed, &target(releases(count)), &modules).expect("a plan");
        assert_eq!(
            stops(&plan),
            [(Unit(0), vec![format!("v{count}")])],
            "{count}"
        );
    }
}

/// Verifies: REQ-MIGRATIONS-57. Technique: partition. Oracle: specification.
#[test]
fn a_path_takes_every_declared_edge_unless_a_direct_one_is_declared() {
    // §2.5 "Version skips": composition is the declared edges'
    // concatenation, no squash unless a module declares the direct edge.
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0])],
    };
    let ladder = target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]);
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let chained = declared(vec![store(
        free,
        vec![expand(1, 2, "widen"), expand(2, 3, "deepen")],
    )]);
    let plan = planned(&observed, &ladder, &chained).expect("a plan");
    assert_eq!(
        stops(&plan),
        [(Unit(0), vec!["v2".to_owned(), "v3".to_owned()])]
    );
    // Each edge's expand is one instance of the group, in the edges' order.
    let widen = place_of(
        &plan,
        &Subject::Group(Group(0)),
        |act| matches!(act, Act::Expand(m) if m.name == Name::new("widen")),
    );
    let deepen = place_of(
        &plan,
        &Subject::Group(Group(0)),
        |act| matches!(act, Act::Expand(m) if m.name == Name::new("deepen")),
    );
    let (Some(widen), Some(deepen)) = (widen, deepen) else {
        panic!("both expands are planned: {}", plan.canonical());
    };
    assert!(plan.after(deepen, widen));
    // The direct edge declared and tested: one stop.
    let direct = declared(vec![store(
        free,
        vec![
            expand(1, 2, "widen"),
            expand(2, 3, "deepen"),
            expand(1, 3, "leap"),
        ],
    )]);
    let plan = planned(&observed, &ladder, &direct).expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v3".to_owned()])]);
}

/// Verifies: REQ-MIGRATIONS-57, REQ-MIGRATIONS-58. Technique: partition. Oracle: specification.
#[test]
fn a_denied_generation_is_never_a_stop_and_a_one_step_road_ends_before_it() {
    // §2.3's step rules: a free component steps over a denied generation;
    // a one-step one cannot, and the target is refused naming the
    // advisory; a denied target is refused alike.
    const DENIED: &[Denied] = &[Denied {
        generation: Generation::of(&[2]),
        advisory: "upstream: 2 corrupts on upgrade",
    }];
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    let ladder = target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]);
    let free = Compatibility {
        denied: DENIED,
        ..rules(Skipping::Free, Mixed::n_minus(1))
    };
    let plan = planned(&observed, &ladder, &declared(vec![store(free, vec![])])).expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v3".to_owned()])]);
    let one_step = Compatibility {
        denied: DENIED,
        ..rules(Skipping::OneStep, Mixed::n_minus(1))
    };
    let refused = planned(&observed, &ladder, &declared(vec![store(one_step, vec![])]));
    assert_eq!(
        refused,
        Err(Refusal::Unreachable(Box::new(Edge {
            component: STORE,
            from: Generation::of(&[1]),
            to: Generation::of(&[2]),
            missing: Missing::Rule(Refused::Denied(DENIED[0])),
        })))
    );
    let to_denied = target(vec![release("v1", 1), release("v2", 2)]);
    let refused = planned(&observed, &to_denied, &declared(vec![store(free, vec![])]));
    assert_eq!(
        refused.map_err(|refusal| refusal.to_string()),
        Err(
            "no path reaches the target: store has no edge from 1 to 2: 2 is denied: upstream: \
             2 corrupts on upgrade"
                .to_owned()
        )
    );
}

/// Verifies: REQ-MIGRATIONS-58. Technique: partition. Oracle: specification.
#[test]
fn every_refusal_names_what_no_plan_can_be_made_of() {
    const FLOORS: &[Floor] = &[Floor {
        to: Generation::of(&[3]),
        at_least: Generation::of(&[2]),
    }];
    // Partition of the refusals: no release; a group naming a unit the
    // fleet does not have; a unit named twice; a unit ahead of the target;
    // an edge below a floor; an edge that crosses a declared migration.
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let modules = declared(vec![store(free, vec![])]);
    let one = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    assert_eq!(
        planned(&one, &target(Vec::new()), &modules),
        Err(Refusal::NoRelease)
    );
    let ladder = target(vec![release("v1", 1), release("v2", 2)]);
    let stranger = Observed {
        groups: vec![group(0, GroupKind::Replicas, 1, &[0, 7])],
        ..one.clone()
    };
    assert_eq!(
        planned(&stranger, &ladder, &modules),
        Err(Refusal::Unknown(Unit(7)))
    );
    let twice = Observed {
        machines: vec![machine(0, "v1", 1, alone()), machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    assert_eq!(
        planned(&twice, &ladder, &modules),
        Err(Refusal::Unknown(Unit(0)))
    );
    let ahead = Observed {
        machines: vec![machine(0, "v3", 1, alone())],
        groups: Vec::new(),
    };
    assert_eq!(
        planned(&ahead, &ladder, &modules),
        Err(Refusal::Ahead {
            unit: Unit(0),
            running: "v3".to_owned(),
            target: "v2".to_owned(),
        })
    );
    let floored = Compatibility {
        floors: FLOORS,
        ..free
    };
    let past_floor = target(vec![release("v1", 1), release("v3", 3)]);
    assert_eq!(
        planned(&one, &past_floor, &declared(vec![store(floored, vec![])])),
        Err(Refusal::Unreachable(Box::new(Edge {
            component: STORE,
            from: Generation::of(&[1]),
            to: Generation::of(&[3]),
            missing: Missing::Rule(Refused::BelowFloor(FLOORS[0])),
        })))
    );
    // The declared migration spans 1 to 3; a target of 2 splits it.
    let spanning = declared(vec![store(free, vec![expand(1, 3, "leap")])]);
    let refused = planned(&one, &ladder, &spanning);
    assert!(
        matches!(
            &refused,
            Err(Refusal::Unreachable(edge))
                if matches!(&edge.missing, Missing::Crosses(m) if m.name == Name::new("leap"))
        ),
        "{refused:?}"
    );
    assert!(
        refused
            .map_err(|refusal| refusal.to_string())
            .err()
            .is_some_and(|said| said.contains("crosses the migration store/1->3/leap")),
    );
}

/// The fleet of two replicas `u0`, `u1` of one group, at generation 1.
pub(super) fn pair(
    compatibility: Compatibility,
    migrations: Vec<Declaration>,
) -> (Observed, BTreeMap<&'static str, Migrations>) {
    (
        Observed {
            machines: vec![machine(0, "v1", 1, alone()), machine(1, "v1", 1, alone())],
            groups: vec![group(0, GroupKind::Replicas, 1, &[0, 1])],
        },
        declared(vec![store(compatibility, migrations)]),
    )
}

/// Verifies: REQ-MIGRATIONS-59. Technique: partition. Oracle: specification.
#[test]
fn a_group_rolls_within_its_window_and_otherwise_stops_whole_with_the_other_path_shown() {
    // §2.5 point 2's partition: a single machine; a group within n-minus 1;
    // a group two generations apart; a group of mixed none.
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let ladder = target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]);
    // A single machine has no window: straight to the target.
    let single = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    let plan = planned(&single, &ladder, &declared(vec![store(free, vec![])])).expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v3".to_owned()])]);
    assert!(plan.routes()[0].shorter.is_none());
    // A group within its window: rolled, no member stopped.
    let (observed, modules) = pair(free, vec![]);
    let near = target(vec![release("v1", 1), release("v2", 2)]);
    let plan = planned(&observed, &near, &modules).expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v2".to_owned()])]);
    assert!(place_of(&plan, &Subject::Group(Group(0)), |act| *act == Act::Stop).is_none());
    // Two generations apart: two invisible passes, the one exclusive pass
    // shown beside them with its outage.
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    let route = &plan.routes()[0];
    assert_eq!(route.stops, ["v2", "v3"]);
    assert!(route.exclusive.iter().all(BTreeSet::is_empty));
    assert_eq!(
        route.shorter,
        Some((vec!["v3".to_owned()], vec![BTreeSet::from([Group(0)])]))
    );
    // Mixed none: no two members on two generations, so every pass stops
    // the whole group, an outage, and runs by no automatic update.
    let (observed, modules) = pair(rules(Skipping::Free, Mixed::None), vec![]);
    let plan = planned(&observed, &near, &modules).expect("a plan");
    let stop = place_of(&plan, &Subject::Group(Group(0)), |act| *act == Act::Stop)
        .expect("the group stopped");
    let start = place_of(&plan, &Subject::Group(Group(0)), |act| *act == Act::Start)
        .expect("the group started");
    for unit in [0, 1] {
        let hop = hop_of(&plan, unit, "v2");
        assert!(plan.after(hop, stop) && plan.after(start, hop), "{unit}");
    }
    assert_eq!(plan.instances()[stop].impact, Some(ImpactClass::Outage));
    assert!(matches!(
        plan.approval(),
        Approval::Administrators(breaking) if breaking.contains(&Breaking::Outage(Subject::Group(Group(0))))
    ));
}

/// Verifies: REQ-MIGRATIONS-60. Technique: partition. Oracle: specification.
#[test]
fn a_group_expands_before_it_moves_and_contracts_and_converts_after_it_is_finalised() {
    // §2.5 point 3: expand before the roll's first unit -- here the
    // group's own members; every machine of the fleet in
    // `a_group_s_first_expands_lead_the_whole_roll` --; contract and
    // convert after the group's finalisation; background after the
    // finalisation that introduced the form.
    let (observed, modules) = pair(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![
            expand(1, 2, "widen"),
            contract(1, 2, "narrow"),
            convert(2, 3, "rewrite"),
            background(3, 4, "recode"),
        ],
    );
    let ladder = target(vec![
        release("v1", 1),
        release("v2", 2),
        release("v3", 3),
        release("v4", 4),
    ]);
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    let of_group = |act: &dyn Fn(&Act) -> bool| {
        place_of(&plan, &Subject::Group(Group(0)), act).expect("planned")
    };
    let widen = of_group(&|act| matches!(act, Act::Expand(_)));
    let narrow = of_group(&|act| matches!(act, Act::Contract(_)));
    let rewrite = of_group(&|act| matches!(act, Act::Convert(_)));
    let recode = of_group(&|act| matches!(act, Act::Background(_)));
    let finalised = |generation: u32| {
        of_group(
            &|act| matches!(act, Act::Finalise { generation: at, .. } if *at == Generation::of(&[generation])),
        )
    };
    for unit in [0, 1] {
        let hop = hop_of(&plan, unit, "v2");
        assert!(plan.after(hop, widen), "the expand first");
        assert!(plan.after(finalised(2), hop), "finalised after the last");
        // The next pass after all of the one before.
        assert!(plan.after(hop_of(&plan, unit, "v3"), narrow));
    }
    assert!(plan.after(narrow, finalised(2)));
    assert!(plan.after(rewrite, finalised(3)));
    assert!(plan.after(recode, finalised(4)));
    assert!(plan.instances()[narrow].irreversible && plan.instances()[recode].irreversible);
    assert!(!plan.instances()[widen].irreversible);
}

/// A machine at `site` in the cluster `k`, doing `role`, the plane's where
/// `plane` says.
pub(super) fn placed(site: &str, role: Role, plane: bool) -> Place {
    Place {
        site: site.to_owned(),
        cluster: Some("k".to_owned()),
        role,
        plane,
    }
}

/// Verifies: REQ-MIGRATIONS-61. Technique: partition. Oracle: specification.
#[test]
fn a_cluster_moves_its_servers_first_its_primary_last_and_its_plane_after_the_rest() {
    // Kubernetes' version skew policy (servers before agents); §2.5 point
    // 4 (a database cluster's primary last, after a switchover); Q-472 and
    // Q-511 (the plane's machines a wave of their own, the last).
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let observed = Observed {
        machines: vec![
            machine(0, "v1", 1, placed("a", Role::Server, false)),
            machine(1, "v1", 1, placed("a", Role::Agent, false)),
            machine(2, "v1", 1, placed("a", Role::Agent, false)),
            machine(3, "v1", 1, placed("a", Role::Agent, true)),
        ],
        groups: vec![
            Consistency {
                primary: Some(Unit(1)),
                ..group(0, GroupKind::DatabaseCluster, 1, &[0, 1, 2])
            },
            group(1, GroupKind::Replicas, 1, &[2, 3]),
        ],
    };
    let ladder = target(vec![release("v1", 1), release("v2", 2)]);
    let plan = planned(&observed, &ladder, &declared(vec![store(free, vec![])])).expect("a plan");
    let [server, primary, agent, plane] = [0, 1, 2, 3].map(|unit| hop_of(&plan, unit, "v2"));
    assert!(plan.after(agent, server) && plan.after(primary, server) && plan.after(plane, server));
    let switchover = place_of(&plan, &Subject::Group(Group(0)), |act| {
        *act == Act::Switchover
    })
    .expect("a switchover");
    assert!(plan.after(switchover, server) && plan.after(switchover, agent));
    assert!(plan.after(primary, switchover));
    for other in [server, primary, agent] {
        assert!(plan.after(plane, other));
    }
    // A primary that is a server: the cluster's agents first and the
    // primary last contradict each other, and no plan is made.
    let contradicting = Observed {
        groups: vec![Consistency {
            primary: Some(Unit(0)),
            ..group(0, GroupKind::DatabaseCluster, 1, &[0, 1])
        }],
        machines: vec![
            machine(0, "v1", 1, placed("a", Role::Server, false)),
            machine(1, "v1", 1, placed("a", Role::Agent, false)),
        ],
    };
    let refused = planned(
        &contradicting,
        &ladder,
        &declared(vec![store(free, vec![])]),
    );
    // The refusal says the cycle, each step with why it is there.
    let Err(Refusal::Contradictory(contradiction)) = refused else {
        panic!("a contradiction: {refused:?}");
    };
    let said = contradiction.to_string();
    assert!(
        said.contains(" after ") && said.contains("(servers-first)"),
        "{said}"
    );
}

/// Verifies: REQ-MIGRATIONS-61. Technique: partition. Oracle: specification.
#[test]
fn the_sites_move_in_their_order_and_the_plane_s_cohorts_last() {
    // Q-385 (sites in order) and Q-511 (the plane last): cohorts of their
    // own -- one machine each -- in waves.
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let at_site = |site: &str, plane: bool| Place {
        site: site.to_owned(),
        cluster: None,
        role: Role::Alone,
        plane,
    };
    let observed = Observed {
        machines: vec![
            machine(0, "v1", 1, at_site("b", false)),
            machine(1, "v1", 1, at_site("a", false)),
            machine(2, "v1", 1, at_site("a", true)),
            machine(3, "v1", 1, at_site("c", false)),
        ],
        groups: Vec::new(),
    };
    let ladder = Target {
        sites: vec!["a".to_owned(), "b".to_owned()],
        ..target(vec![release("v1", 1), release("v2", 2)])
    };
    let plan = planned(&observed, &ladder, &declared(vec![store(free, vec![])])).expect("a plan");
    let [b, a, plane, unnamed] = [0, 1, 2, 3].map(|unit| hop_of(&plan, unit, "v2"));
    // a, then b, then a site the target does not name, then the plane.
    assert!(plan.after(b, a) && plan.after(unnamed, b) && plan.after(plane, unnamed));
    assert!(
        plan.instances()
            .iter()
            .any(|instance| instance.act == Act::Wave)
    );
    // Within one pass, sites in order too.
    let together = Observed {
        machines: vec![
            machine(0, "v1", 1, at_site("b", false)),
            machine(1, "v1", 1, at_site("a", false)),
        ],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0, 1])],
    };
    let plan = planned(&together, &ladder, &declared(vec![store(free, vec![])])).expect("a plan");
    assert!(plan.after(hop_of(&plan, 0, "v2"), hop_of(&plan, 1, "v2")));
    assert!(
        plan.edges()
            .iter()
            .any(|(_, _, why)| *why == Reason::SiteOrder)
    );
}

/// Verifies: REQ-MIGRATIONS-62. Technique: partition. Oracle: specification.
#[test]
fn an_automatic_update_runs_by_itself_only_without_a_new_binding_an_outage_or_a_convert() {
    // decided.md's list: a new network needing a port, a new pool, a new
    // vault secret, a changed partitioning; and §2.9's addition: an outage
    // or a convert.
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let mut observed = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0])],
    };
    observed.machines[0].bindings = BTreeSet::from([
        Binding::Port("lan".to_owned()),
        Binding::Partitioning("gpt-a".to_owned()),
    ]);
    let quiet = declared(vec![store(free, vec![expand(1, 2, "widen")])]);
    let automatic = |bindings: BTreeSet<Binding>| Target {
        automatic: true,
        bindings: BTreeMap::from([(Unit(0), bindings)]),
        ..target(vec![release("v1", 1), release("v2", 2)])
    };
    let same = observed.machines[0].bindings.clone();
    assert_eq!(
        planned(&observed, &automatic(same.clone()), &quiet).map(|plan| plan.approval().clone()),
        Ok(Approval::Automatic)
    );
    for new in [
        Binding::Port("dmz".to_owned()),
        Binding::Pool("tank".to_owned()),
        Binding::Vault("database-password".to_owned()),
        Binding::Partitioning("gpt-b".to_owned()),
    ] {
        let mut needed = same.clone();
        needed.insert(new.clone());
        assert_eq!(
            planned(&observed, &automatic(needed), &quiet).map(|plan| plan.approval().clone()),
            Ok(Approval::Administrators(BTreeSet::from([
                Breaking::NewBinding {
                    unit: Unit(0),
                    binding: new,
                }
            ])))
        );
    }
    let converting = declared(vec![store(free, vec![convert(1, 2, "rewrite")])]);
    let approval = planned(&observed, &automatic(same.clone()), &converting)
        .map(|plan| plan.approval().clone());
    assert_eq!(
        approval,
        Ok(Approval::Administrators(BTreeSet::from([
            Breaking::Outage(Subject::Group(Group(0))),
            Breaking::Convert(Subject::Group(Group(0))),
        ])))
    );
    // A publication by the administrators says so.
    let published = target(vec![release("v1", 1), release("v2", 2)]);
    assert_eq!(
        planned(&observed, &published, &quiet).map(|plan| plan.approval().clone()),
        Ok(Approval::Administrators(BTreeSet::from([
            Breaking::Published
        ])))
    );
    for (breaking, said) in [
        (Breaking::Published, "the administrators publish it"),
        (
            Breaking::NewBinding {
                unit: Unit(0),
                binding: Binding::Pool("tank".to_owned()),
            },
            "u0 needs the pool tank, which it does not bind",
        ),
        (
            Breaking::NewBinding {
                unit: Unit(0),
                binding: Binding::Port("dmz".to_owned()),
            },
            "u0 needs a port on the network dmz, which it does not bind",
        ),
        (
            Breaking::NewBinding {
                unit: Unit(0),
                binding: Binding::Vault("key".to_owned()),
            },
            "u0 needs the vault entry key, which it does not bind",
        ),
        (
            Breaking::NewBinding {
                unit: Unit(0),
                binding: Binding::Partitioning("gpt-b".to_owned()),
            },
            "u0 needs the partitioning gpt-b, which it does not bind",
        ),
        (
            Breaking::Outage(Subject::Application("wiki".to_owned())),
            "it takes the application wiki down",
        ),
        (Breaking::Outage(Subject::Fleet), "it takes the fleet down"),
        (
            Breaking::Convert(Subject::Unit(Unit(2))),
            "it converts the data of u2",
        ),
    ] {
        assert_eq!(breaking.to_string(), said);
    }
}

/// The plan of the application `wiki`'s change under `governance`, served
/// by `instances`, keeping `holdings`, on a fleet of nothing.
fn changed(governance: Governance<'_>, instances: u32, holdings: Holdings) -> Plan {
    let modules = declared(vec![store(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![],
    )]);
    let target = Target {
        changes: vec![Change {
            application: "wiki".to_owned(),
            governance,
            instances: NonZeroU32::new(instances).unwrap_or(NonZeroU32::MIN),
            holdings,
        }],
        ..target(vec![release("v1", 1)])
    };
    planned(&Observed::default(), &target, &modules).expect("a plan")
}

/// What the plan does to the application `wiki`, in order.
fn replaced(plan: &Plan) -> Vec<&Instance> {
    plan.instances()
        .iter()
        .filter(|instance| instance.subject == Subject::Application("wiki".to_owned()))
        .collect()
}

/// Verifies: REQ-MIGRATIONS-63. Technique: partition. Oracle: specification.
#[test]
fn a_foreign_image_is_changed_by_its_strategy_its_snapshot_first() {
    // Q-603: one instance at a time is a rolling pause, all stopped an
    // outage, one instance alone an outage; a snapshot of its volumes and
    // database always first; never invisible.
    let both = Holdings {
        volumes: true,
        database: true,
    };
    let plan = changed(Governance::Foreign(UpdateStrategy::OneAtATime), 3, both);
    let wiki = replaced(&plan);
    assert_eq!(
        wiki.iter()
            .map(|instance| &instance.act)
            .collect::<Vec<_>>(),
        [
            &Act::Snapshot {
                volumes: true,
                database: true
            },
            &Act::Replace {
                strategy: Some(UpdateStrategy::OneAtATime),
                instance: Some(1)
            },
            &Act::Replace {
                strategy: Some(UpdateStrategy::OneAtATime),
                instance: Some(2)
            },
            &Act::Replace {
                strategy: Some(UpdateStrategy::OneAtATime),
                instance: Some(3)
            },
        ]
    );
    assert!(
        wiki[1..]
            .iter()
            .all(|instance| instance.impact == Some(ImpactClass::Pause))
    );
    let snapshot = place_of(&plan, &Subject::Application("wiki".to_owned()), |act| {
        matches!(act, Act::Snapshot { .. })
    })
    .expect("a snapshot");
    for (place, instance) in plan.instances().iter().enumerate() {
        if matches!(instance.act, Act::Replace { .. }) {
            assert!(plan.after(place, snapshot));
        }
    }
    let plan = changed(Governance::Foreign(UpdateStrategy::StopAll), 3, both);
    assert_eq!(
        replaced(&plan)[1].act,
        Act::Replace {
            strategy: Some(UpdateStrategy::StopAll),
            instance: None
        }
    );
    assert_eq!(replaced(&plan)[1].impact, Some(ImpactClass::Outage));
    let alone = changed(Governance::Foreign(UpdateStrategy::OneAtATime), 1, both);
    assert_eq!(replaced(&alone)[1].impact, Some(ImpactClass::Outage));
    // Keeping nothing, nothing to snapshot.
    let nothing = Holdings {
        volumes: false,
        database: false,
    };
    let plan = changed(Governance::Foreign(UpdateStrategy::StopAll), 2, nothing);
    assert_eq!(replaced(&plan).len(), 1);
    // A module's contract replaces the strategy: an application that
    // migrates unavoidably is stopped whole, one that does not by its
    // module's migrations alone.
    let unavoidable =
        Application::new(Name::new("wiki"), Start::Migrates(AutoMigrate::Unavoidable));
    let plan = changed(Governance::Module(&unavoidable), 2, both);
    assert_eq!(
        replaced(&plan)[1].act,
        Act::Replace {
            strategy: None,
            instance: None
        }
    );
    let migrates_never = Application::new(Name::new("wiki"), Start::Plain);
    assert_eq!(
        replaced(&changed(Governance::Module(&migrates_never), 2, both)),
        Vec::<&Instance>::new()
    );
}

/// Verifies: REQ-MIGRATIONS-56. Technique: partition. Oracle: approved.
#[test]
fn a_plan_is_written_as_its_form_says() {
    // Oracle: the form in the plan module's documentation, written out by
    // hand for the smallest plan with a route, an expand, a hop and a
    // finalisation.
    let (mut observed, modules) = pair(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![expand(1, 2, "widen")],
    );
    observed.machines.truncate(1);
    observed.groups[0].members.truncate(1);
    let plan = planned(
        &observed,
        &target(vec![release("v1", 1), release("v2", 2)]),
        &modules,
    )
    .expect("a plan");
    assert_eq!(
        plan.canonical(),
        "atomos-migration-plan\n\
         approval\tadministrators\n\
         breaking\tthe administrators publish it\n\
         route\tu0\tv2\n\
         group\tg0\t1\tu0\n\
         instances\t3\n\
         pass\tu0\t0\tunit\tu0\thop\tv2\t-\treversible\n\
         pass\tu0\t0\tgroup\tg0\texpand\tstore/1->2/widen\tpause\treversible\n\
         pass\tu0\t0\tgroup\tg0\tfinalise\tstore\t2\t-\tirreversible\n\
         edges\t2\n\
         0\t1\texpand-first\n\
         2\t0\tfinalise-last\n"
    );
}

/// Verifies: REQ-MIGRATIONS-64. Technique: partition. Oracle: specification.
#[test]
fn an_accepted_outage_is_signed_with_the_plan_its_budget_the_whole_group() {
    // Q-607: the administrators accept an outage of g0; Q-480: an outage
    // is theirs to sign. The plan states it, and its digest changes.
    let (observed, modules) = pair(rules(Skipping::Free, Mixed::n_minus(1)), vec![]);
    let to_v2 = target(vec![release("v1", 1), release("v2", 2)]);
    let kept = planned(&observed, &to_v2, &modules).expect("a plan");
    let accepted = planned(
        &observed,
        &Target {
            accepted: BTreeSet::from([Group(0)]),
            ..to_v2.clone()
        },
        &modules,
    )
    .expect("a plan");
    assert_eq!(kept.accepted(), BTreeSet::new());
    assert_eq!(accepted.accepted(), BTreeSet::from([Group(0)]));
    assert_eq!(
        accepted.groups(),
        [Membership {
            group: Group(0),
            members: vec![Unit(0), Unit(1)],
            budget: Some(2),
            accepted: true,
        }]
    );
    assert!(
        accepted
            .canonical()
            .contains("group\tg0\t2\tu0\tu1\naccepted\tg0\n"),
        "{}",
        accepted.canonical()
    );
    assert!(!kept.canonical().contains("accepted"));
    assert_ne!(accepted.digest(), kept.digest());
    assert!(matches!(
        accepted.approval(),
        Approval::Administrators(breaking)
            if breaking.contains(&Breaking::Outage(Subject::Group(Group(0))))
    ));
    // An outage of a group the fleet does not have is refused.
    let stranger = planned(
        &observed,
        &Target {
            accepted: BTreeSet::from([Group(7)]),
            ..to_v2
        },
        &modules,
    )
    .expect_err("no such group");
    assert_eq!(stranger, Refusal::UnknownGroup(Group(7)));
    assert_eq!(
        stranger.to_string(),
        "the outage of g7 is accepted, and the fleet has no such group"
    );
}

/// A fleet drawn for a property: up to six machines at generation 1 or 2
/// of `STORE`, versions `v1` or `v2` to match, in groups of their own
/// drawing. The orders a property's fleet asks never contradict: unit 0
/// is the cluster's one server, the others its agents or alone; units 0
/// to 2 are at the site `a`, the rest at `b`; the plane's is the last
/// unit, where it has one; a database cluster's primary is its last
/// member, so that it is at its group's last site.
pub(super) fn any_fleet() -> impl Strategy<Value = Observed> {
    proptest::collection::vec((proptest::bool::ANY, proptest::bool::ANY), 1..=6)
        .prop_flat_map(|units| {
            let count = u32::try_from(units.len()).unwrap_or(1);
            let groups = proptest::collection::vec(
                (
                    proptest::collection::btree_set(0..count, 1..=units.len()),
                    proptest::bool::ANY,
                ),
                0..=3,
            );
            (Just(units), groups, proptest::bool::ANY)
        })
        .prop_map(|(units, groups, plane)| {
            let last = units.len().saturating_sub(1);
            Observed {
                machines: units
                    .iter()
                    .enumerate()
                    .map(|(index, &(ahead, member))| {
                        let unit = u32::try_from(index).unwrap_or(0);
                        let (version, generation) = if ahead { ("v2", 2) } else { ("v1", 1) };
                        let role = match (index, member) {
                            (0, _) => Role::Server,
                            (_, true) => Role::Agent,
                            (_, false) => Role::Alone,
                        };
                        machine(
                            unit,
                            version,
                            generation,
                            Place {
                                site: if index < 3 { "a" } else { "b" }.to_owned(),
                                cluster: (role != Role::Alone).then(|| "k".to_owned()),
                                role,
                                plane: plane && index == last,
                            },
                        )
                    })
                    .collect(),
                groups: groups
                    .into_iter()
                    .enumerate()
                    .map(|(number, (members, database))| {
                        let members: Vec<u32> = members.into_iter().collect();
                        Consistency {
                            primary: database
                                .then(|| members.last().copied().map(Unit))
                                .flatten(),
                            ..group(
                                u32::try_from(number).unwrap_or(0),
                                if database {
                                    GroupKind::DatabaseCluster
                                } else {
                                    GroupKind::Replicas
                                },
                                1,
                                &members,
                            )
                        }
                    })
                    .collect(),
            }
        })
}

/// The declarations every property plans under: a chain over four
/// generations with a migration of every phase and shape, of a component
/// of `mixed`.
pub(super) fn chain(mixed: Mixed) -> BTreeMap<&'static str, Migrations> {
    declared(vec![store(
        rules(Skipping::Free, mixed),
        vec![
            expand(1, 2, "widen"),
            contract(1, 2, "narrow"),
            convert(2, 3, "rewrite"),
            expand(3, 4, "deepen"),
            background(3, 4, "recode"),
        ],
    )])
}

/// [`chain`]'s declarations, written in the reverse order.
fn chain_reversed(mixed: Mixed) -> BTreeMap<&'static str, Migrations> {
    declared(vec![store(
        rules(Skipping::Free, mixed),
        vec![
            background(3, 4, "recode"),
            expand(3, 4, "deepen"),
            convert(2, 3, "rewrite"),
            contract(1, 2, "narrow"),
            expand(1, 2, "widen"),
        ],
    )])
}

/// The ladder every property plans along, two foreign applications
/// changing with it.
pub(super) fn ladder() -> Target<'static> {
    let change = |application: &str, strategy| Change {
        application: application.to_owned(),
        governance: Governance::Foreign(strategy),
        instances: NonZeroU32::MIN.saturating_add(1),
        holdings: Holdings {
            volumes: true,
            database: false,
        },
    };
    Target {
        changes: vec![
            change("wiki", UpdateStrategy::OneAtATime),
            change("chat", UpdateStrategy::StopAll),
        ],
        sites: vec!["a".to_owned(), "b".to_owned()],
        ..target(vec![
            release("v1", 1),
            release("v2", 2),
            release("v3", 3),
            release("v4", 4),
        ])
    }
}

/// The mixed windows a property draws.
fn any_mixed() -> impl Strategy<Value = Mixed> {
    proptest::prop_oneof![
        Just(Mixed::None),
        Just(Mixed::n_minus(1)),
        Just(Mixed::n_minus(2))
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-MIGRATIONS-56. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_plan_is_the_same_to_the_byte_in_whatever_order_its_fleet_is_handed(
        observed in any_fleet(),
        mixed in any_mixed(),
        seed in proptest::num::u64::ANY,
    ) {
        // Metamorphic relation: reordering the machines, the groups, their
        // members, the releases, the applications that change and the
        // declarations changes no byte (§2.5: the same state and target
        // give the same plan).
        let modules = chain(mixed);
        let first = planned(&observed, &ladder(), &modules);
        let again = planned(&observed, &ladder(), &modules);
        prop_assert_eq!(&first, &again);
        prop_assert!(first.is_ok(), "{:?}", first);
        let mut shuffled = observed.clone();
        let rotate = |length: usize| usize::try_from(seed % (length.max(1) as u64)).unwrap_or(0);
        let by = rotate(shuffled.machines.len());
        shuffled.machines.rotate_left(by);
        shuffled.machines.reverse();
        shuffled.groups.reverse();
        for group in &mut shuffled.groups {
            group.members.reverse();
        }
        let mut reordered = ladder();
        reordered.releases.reverse();
        reordered.changes.reverse();
        let second = planned(&shuffled, &reordered, &chain_reversed(mixed));
        prop_assert_eq!(
            first.as_ref().map(Plan::canonical),
            second.as_ref().map(Plan::canonical)
        );
        if let (Ok(one), Ok(other)) = (&first, &second) {
            prop_assert_eq!(one.digest(), other.digest());
        }
    }

    /// Verifies: REQ-MIGRATIONS-57, REQ-MIGRATIONS-60. Technique: property. Oracle: invariant.
    #[test]
    fn every_plan_takes_declared_edges_and_finalises_before_anything_irreversible(
        observed in any_fleet(),
        mixed in any_mixed(),
    ) {
        // Invariants of §2.3 and §2.5: every expand before each hop of its
        // group's members in its pass and after everything of its group's
        // passes before, a group's first expands before every hop of the
        // roll; every irreversible migration after
        // its group's finalisation; every finalisation after its group's
        // members' hops; the stops' generations each a declared edge's.
        // The fleets drawn ask no order that contradicts another, so a plan
        // is always made: none passes by being refused.
        let plan = planned(&observed, &ladder(), &chain(mixed));
        prop_assert!(plan.is_ok(), "{:?}", plan);
        let Ok(plan) = plan else {
            return Ok(());
        };
        let members: BTreeMap<Group, &Vec<Unit>> = observed
            .groups
            .iter()
            .map(|group| (group.group, &group.members))
            .collect();
        for (place, instance) in plan.instances().iter().enumerate() {
            let Subject::Group(group) = instance.subject else {
                continue;
            };
            let in_pass = |other: &Instance| other.stage == instance.stage;
            let hops: Vec<usize> = plan
                .instances()
                .iter()
                .enumerate()
                .filter(|(_, other)| {
                    in_pass(other)
                        && matches!(&other.subject, Subject::Unit(unit) if members[&group].contains(unit))
                        && matches!(other.act, Act::Hop { .. })
                })
                .map(|(at, _)| at)
                .collect();
            let finalised = plan.instances().iter().position(|other| {
                in_pass(other)
                    && other.subject == instance.subject
                    && matches!(other.act, Act::Finalise { .. })
            });
            match &instance.act {
                Act::Expand(_) => {
                    for &hop in &hops {
                        prop_assert!(plan.after(hop, place), "{}", plan.canonical());
                    }
                    // A group's first expands lead the roll: before every
                    // hop of every machine.
                    if matches!(instance.stage, Stage::Pass { pass: 0, .. }) {
                        for (hop, other) in plan.instances().iter().enumerate() {
                            if matches!(other.act, Act::Hop { .. }) {
                                prop_assert!(plan.after(hop, place), "{}", plan.canonical());
                            }
                        }
                    }
                    // The next pass after all of the one before.
                    let Stage::Pass { cohort, pass } = instance.stage else {
                        continue;
                    };
                    for (earlier, other) in plan.instances().iter().enumerate() {
                        if other.subject == instance.subject
                            && matches!(other.stage, Stage::Pass { cohort: of, pass: before } if of == cohort && before < pass)
                        {
                            prop_assert!(plan.after(place, earlier), "{}", plan.canonical());
                        }
                    }
                }
                Act::Contract(_) | Act::Convert(_) | Act::Background(_) => {
                    let finalised = finalised.ok_or_else(|| {
                        proptest::test_runner::TestCaseError::fail(plan.canonical())
                    })?;
                    prop_assert!(plan.after(place, finalised), "{}", plan.canonical());
                }
                Act::Finalise { .. } => {
                    for &hop in &hops {
                        prop_assert!(plan.after(place, hop), "{}", plan.canonical());
                    }
                }
                _ => {}
            }
        }
        for route in plan.routes() {
            for pair in route.stops.windows(2) {
                // Free skipping over declared edges: no stop jumps an edge
                // the chain declares (1-2, 2-3, 3-4), so stops are one
                // generation apart.
                prop_assert_eq!(pair[1].trim_start_matches('v').parse::<u32>().ok(),
                    pair[0].trim_start_matches('v').parse::<u32>().ok().map(|at| at + 1));
            }
        }
    }

    /// Verifies: REQ-MIGRATIONS-63. Technique: property. Oracle: invariant.
    #[test]
    fn no_instance_of_a_foreign_image_stops_before_its_snapshot(
        instances in 1_u32..6,
        stop_all in proptest::bool::ANY,
        volumes in proptest::bool::ANY,
        database in proptest::bool::ANY,
    ) {
        // Q-603: "a snapshot ... always first"; the plan shows the chosen
        // strategy and its class, never invisible.
        let strategy = if stop_all { UpdateStrategy::StopAll } else { UpdateStrategy::OneAtATime };
        let plan = changed(Governance::Foreign(strategy), instances, Holdings { volumes, database });
        let snapshot = place_of(&plan, &Subject::Application("wiki".to_owned()), |act| {
            matches!(act, Act::Snapshot { .. })
        });
        prop_assert_eq!(snapshot.is_some(), volumes || database);
        for (place, instance) in plan.instances().iter().enumerate() {
            if let Act::Replace { strategy: planned, .. } = instance.act {
                prop_assert_eq!(planned, Some(strategy));
                prop_assert!(instance.impact.is_some_and(|class| class != ImpactClass::Invisible));
                if let Some(snapshot) = snapshot {
                    prop_assert!(plan.after(place, snapshot));
                }
            }
        }
    }
}

/// Verifies: REQ-MIGRATIONS-56. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of every instance's and reason's words, written out by hand"
)]
fn each_instance_and_reason_is_written_with_its_own_words() {
    // Partition over the stages, subjects and acts the canonical form
    // writes, and a project's text escaped.
    let name = MigrationName {
        component: STORE,
        from: Generation::of(&[1]),
        to: Generation::of(&[2]),
        name: Name::new("widen"),
    };
    let cases = [
        (
            Stage::Wave {
                plane: true,
                site: (1, "b\tc".to_owned()),
            },
            Subject::Fleet,
            Act::Wave,
            "wave\tplane\t1\tb\\tc\tfleet\twave\t-\treversible",
        ),
        (
            Stage::Wave {
                plane: false,
                site: (0, "a\\\n".to_owned()),
            },
            Subject::Fleet,
            Act::Wave,
            "wave\tfleet\t0\ta\\\\\\n\tfleet\twave\t-\treversible",
        ),
        (
            Stage::Workload,
            Subject::Application("wiki".to_owned()),
            Act::Snapshot {
                volumes: false,
                database: true,
            },
            "workload\tapplication\twiki\tsnapshot\t-\tdatabase\t-\treversible",
        ),
        (
            Stage::Workload,
            Subject::Application("wiki".to_owned()),
            Act::Snapshot {
                volumes: true,
                database: false,
            },
            "workload\tapplication\twiki\tsnapshot\tvolumes\t-\t-\treversible",
        ),
        (
            Stage::Workload,
            Subject::Application("wiki".to_owned()),
            Act::Replace {
                strategy: None,
                instance: Some(2),
            },
            "workload\tapplication\twiki\treplace\tunavoidable\t2\t-\treversible",
        ),
        (
            Stage::Pass {
                cohort: Unit(0),
                pass: 1,
            },
            Subject::Group(Group(3)),
            Act::Contract(name),
            "pass\tu0\t1\tgroup\tg3\tcontract\tstore/1->2/widen\t-\treversible",
        ),
        (
            Stage::Pass {
                cohort: Unit(0),
                pass: 1,
            },
            Subject::Group(Group(3)),
            Act::Convert(name),
            "pass\tu0\t1\tgroup\tg3\tconvert\tstore/1->2/widen\t-\treversible",
        ),
        (
            Stage::Pass {
                cohort: Unit(0),
                pass: 1,
            },
            Subject::Group(Group(3)),
            Act::Background(name),
            "pass\tu0\t1\tgroup\tg3\tbackground\tstore/1->2/widen\t-\treversible",
        ),
        (
            Stage::Pass {
                cohort: Unit(0),
                pass: 1,
            },
            Subject::Group(Group(3)),
            Act::Stop,
            "pass\tu0\t1\tgroup\tg3\tstop\t-\treversible",
        ),
        (
            Stage::Pass {
                cohort: Unit(0),
                pass: 1,
            },
            Subject::Group(Group(3)),
            Act::Start,
            "pass\tu0\t1\tgroup\tg3\tstart\t-\treversible",
        ),
        (
            Stage::Pass {
                cohort: Unit(0),
                pass: 1,
            },
            Subject::Group(Group(3)),
            Act::Switchover,
            "pass\tu0\t1\tgroup\tg3\tswitchover\t-\treversible",
        ),
    ];
    for (stage, subject, act, written) in cases {
        let instance = Instance {
            stage,
            subject,
            act,
            impact: None,
            irreversible: false,
        };
        assert_eq!(instance.to_string(), written);
    }
    let words: Vec<&str> = [
        Reason::ExpandFirst,
        Reason::EdgeOrder,
        Reason::Stopped,
        Reason::Moved,
        Reason::FinaliseLast,
        Reason::AfterFinalisation,
        Reason::NextPass,
        Reason::ServersFirst,
        Reason::ReplicasFirst,
        Reason::SwitchoverFirst,
        Reason::PlaneLast,
        Reason::SiteOrder,
        Reason::WaveOrder,
        Reason::SnapshotFirst,
        Reason::OneAtATime,
    ]
    .iter()
    .map(|reason| reason.word())
    .collect();
    assert_eq!(
        words,
        [
            "expand-first",
            "edge-order",
            "stopped",
            "moved",
            "finalise-last",
            "after-finalisation",
            "next-pass",
            "servers-first",
            "replicas-first",
            "switchover-first",
            "plane-last",
            "site-order",
            "wave-order",
            "snapshot-first",
            "one-at-a-time"
        ]
    );
    assert_eq!(Reason::PlaneLast.to_string(), "plane-last");
}

/// Verifies: REQ-MIGRATIONS-55, REQ-MIGRATIONS-57. Technique: partition. Oracle: specification.
#[test]
fn a_component_a_unit_does_not_run_or_no_module_declares_holds_no_step_back() {
    // Partition of what a release carries: a declared component every unit
    // runs (STORE); a declared one a unit does not run (a machine without a
    // pool carries no OpenZFS); one no module declares, which no rule
    // governs; and a group holding that one.
    const POOLS: Name = Name::new("pools");
    const LOOSE: Name = Name::new("loose");
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let modules = declared(vec![store(free, vec![]), Component::new(POOLS, free)]);
    let carrying = |version: &str, generation: u32| Release {
        version: version.to_owned(),
        carries: at(generation)
            .with(POOLS, Generation::of(&[generation]))
            .with(LOOSE, Generation::of(&[generation])),
    };
    let mut loose = machine(0, "v1", 1, alone());
    loose.running = loose.running.with(LOOSE, Generation::of(&[1]));
    let observed = Observed {
        machines: vec![loose, machine(1, "v1", 1, alone())],
        groups: vec![
            group(0, GroupKind::Replicas, 1, &[0, 1]),
            Consistency {
                component: LOOSE,
                ..group(1, GroupKind::Replicas, 1, &[0, 1])
            },
        ],
    };
    let plan = planned(
        &observed,
        &target(vec![carrying("v1", 1), carrying("v2", 2)]),
        &modules,
    )
    .expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v2".to_owned()])]);
    // The group of the undeclared component is moved by its members' hops
    // and finalises nothing.
    assert!(
        place_of(&plan, &Subject::Group(Group(1)), |act| matches!(
            act,
            Act::Finalise { .. }
        ))
        .is_none()
    );
    assert!(
        place_of(&plan, &Subject::Group(Group(0)), |act| matches!(
            act,
            Act::Finalise { .. }
        ))
        .is_some()
    );
}

/// Verifies: REQ-MIGRATIONS-56, REQ-MIGRATIONS-59. Technique: partition. Oracle: specification.
#[test]
fn a_plan_s_text_says_its_approval_its_exclusive_passes_and_the_shorter_path() {
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    // The shorter path, two generations at once with the group stopped.
    let (observed, modules) = pair(free, vec![]);
    let ladder = target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]);
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    let text = plan.canonical();
    assert!(
        text.contains("\nroute\tu0\tv2\tv3\nshorter\tu0\tv3\nshorter-exclusive\tu0\t0\tg0\n"),
        "{text}"
    );
    // Every pass exclusive under mixed none.
    let (observed, modules) = pair(rules(Skipping::Free, Mixed::None), vec![]);
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    let text = plan.canonical();
    assert!(
        text.contains("\nroute\tu0\tv3\nexclusive\tu0\t0\tg0\n"),
        "{text}"
    );
    // An automatic update that breaks nothing.
    let alone = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    let automatic = Target {
        automatic: true,
        ..target(vec![release("v1", 1), release("v2", 2)])
    };
    let plan = planned(&alone, &automatic, &modules).expect("a plan");
    assert!(
        plan.canonical()
            .starts_with("atomos-migration-plan\napproval\tautomatic\nroute\t")
    );
    // A unit's hop comes after nothing of its own.
    let hop = hop_of(&plan, 0, "v2");
    assert!(!plan.after(hop, hop));
    assert_eq!(
        Breaking::Outage(Subject::Group(Group(4))).to_string(),
        "it takes g4 down"
    );
}

/// Verifies: REQ-MIGRATIONS-57, REQ-MIGRATIONS-59. Technique: partition. Oracle: specification.
#[test]
fn a_release_that_carries_less_or_goes_back_is_a_stop_only_where_every_step_holds() {
    // Partition of the ladder's releases: one that carries the group's
    // component, one that carries none of it, and one whose other
    // component stands below an earlier release's -- a step back, which no
    // path takes (Q-383: versions only go forward).
    const POOLS: Name = Name::new("pools");
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let modules = declared(vec![store(free, vec![]), Component::new(POOLS, free)]);
    let (observed, _) = pair(free, vec![]);
    let pools = |generation: u32| Vector::new().with(POOLS, Generation::of(&[generation]));
    let ladder = target(vec![
        release("v1", 1),
        Release {
            version: "v2".to_owned(),
            carries: pools(5),
        },
        Release {
            version: "v3".to_owned(),
            carries: at(2).with(POOLS, Generation::of(&[6])),
        },
        Release {
            version: "v4".to_owned(),
            carries: at(3).with(POOLS, Generation::of(&[3])),
        },
    ]);
    // From v2 or v3 the pools would go back; from where the units run --
    // which carry no pools -- they do not, so the target is one pass, two
    // generations of the group's component at once: every member stopped.
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v4".to_owned()])]);
    assert_eq!(plan.routes()[0].exclusive, [BTreeSet::from([Group(0)])]);
    // A release that carries the generation the units run: a step that
    // stays, which every rule admits.
    let same = target(vec![release("v1", 1), release("v2", 1)]);
    let one_step = declared(vec![store(rules(Skipping::OneStep, Mixed::None), vec![])]);
    let plan = planned(&observed, &same, &one_step).expect("a plan");
    assert_eq!(stops(&plan), [(Unit(0), vec!["v2".to_owned()])]);
}

/// Verifies: REQ-MIGRATIONS-60. Technique: partition. Oracle: specification.
#[test]
fn a_group_left_unfinalised_is_finalised_and_one_that_moves_no_form_is_only_moved() {
    // Partition of a group's part of a pass: members that already run the
    // release and a group still effective below it -- finalised, nothing
    // else; members that move while the release carries none of the
    // group's component -- moved, nothing finalised; a pass that lays
    // nothing of a group; and two edges' expands crossed at once, in the
    // edges' order.
    const POOLS: Name = Name::new("pools");
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let modules = declared(vec![
        store(free, vec![expand(1, 2, "widen"), expand(2, 3, "deepen")]),
        Component::new(POOLS, free),
    ]);
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone()), machine(1, "v2", 2, alone())],
        groups: vec![
            group(0, GroupKind::Replicas, 1, &[0, 1]),
            Consistency {
                component: POOLS,
                ..group(1, GroupKind::Replicas, 1, &[1])
            },
        ],
    };
    // The unit at v2 runs the stop already; the pools' group is carried
    // by no release.
    let plan = planned(
        &observed,
        &target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]),
        &modules,
    )
    .expect("a plan");
    assert_eq!(
        stops(&plan),
        [(Unit(0), vec!["v2".to_owned(), "v3".to_owned()])]
    );
    assert!(
        place_of(&plan, &Subject::Group(Group(1)), |act| matches!(
            act,
            Act::Finalise { .. }
        ))
        .is_none()
    );
    // Alone, effective below what its members run: finalised first.
    let behind = Observed {
        machines: vec![machine(0, "v2", 2, alone())],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0])],
    };
    let plan = planned(
        &behind,
        &target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]),
        &declared(vec![store(free, vec![])]),
    )
    .expect("a plan");
    let finalised = place_of(&plan, &Subject::Group(Group(0)), |act| {
        matches!(act, Act::Finalise { generation, .. } if *generation == Generation::of(&[3]))
    })
    .expect("finalised at 3");
    assert!(plan.after(finalised, hop_of(&plan, 0, "v3")));
    let still = planned(
        &behind,
        &target(vec![release("v1", 1), release("v2", 2)]),
        &declared(vec![store(free, vec![])]),
    )
    .expect("a plan");
    assert_eq!(
        still
            .instances()
            .iter()
            .map(|instance| instance.act.clone())
            .collect::<Vec<_>>(),
        [Act::Finalise {
            component: STORE,
            generation: Generation::of(&[2])
        }]
    );
    // Effective 1, running 2, to 3: both edges' expands, in order.
    let both = planned(
        &behind,
        &target(vec![release("v1", 1), release("v3", 3)]),
        &modules,
    )
    .expect("a plan");
    let [widen, deepen] = ["widen", "deepen"].map(|name| {
        place_of(
            &both,
            &Subject::Group(Group(0)),
            |act| matches!(act, Act::Expand(m) if m.name == Name::new(name)),
        )
        .expect("expanded")
    });
    assert!(both.after(deepen, widen) && !both.after(widen, deepen));
}

/// Verifies: REQ-MIGRATIONS-62. Technique: decision-table. Oracle: specification.
#[test]
fn an_update_waits_for_its_administrators_for_each_condition_alone_and_for_none_runs_by_itself() {
    // The decision of four conditions -- not automatic, a new binding, an
    // outage, a convert -- in every one of its sixteen rows: the MC/DC set
    // is the row of none and the four rows of one, each pair differing in
    // its one condition and in the outcome.
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone())],
        groups: Vec::new(),
    };
    let convert = MigrationName {
        component: STORE,
        from: Generation::of(&[1]),
        to: Generation::of(&[2]),
        name: Name::new("rewrite"),
    };
    for row in 0_u8..16 {
        let (published, bound, stopped, converted) =
            (row & 1 != 0, row & 2 != 0, row & 4 != 0, row & 8 != 0);
        let target = Target {
            automatic: !published,
            bindings: BTreeMap::from([(
                Unit(0),
                BTreeSet::from_iter(bound.then(|| Binding::Pool("tank".to_owned()))),
            )]),
            ..target(vec![release("v1", 1)])
        };
        let instance = |act: Act, impact: Option<ImpactClass>| Instance {
            stage: Stage::Workload,
            subject: Subject::Group(Group(0)),
            act,
            impact,
            irreversible: false,
        };
        let mut instances = vec![instance(Act::Start, Some(ImpactClass::Pause))];
        if stopped {
            instances.push(instance(Act::Stop, Some(ImpactClass::Outage)));
        }
        if converted {
            instances.push(instance(Act::Convert(convert), None));
        }
        let mut expected = BTreeSet::new();
        if published {
            expected.insert(Breaking::Published);
        }
        if bound {
            expected.insert(Breaking::NewBinding {
                unit: Unit(0),
                binding: Binding::Pool("tank".to_owned()),
            });
        }
        if stopped {
            expected.insert(Breaking::Outage(Subject::Group(Group(0))));
        }
        if converted {
            expected.insert(Breaking::Convert(Subject::Group(Group(0))));
        }
        let expected = if expected.is_empty() {
            Approval::Automatic
        } else {
            Approval::Administrators(expected)
        };
        assert_eq!(
            super::approval::decide(&observed, &target, &instances),
            expected,
            "row {row}"
        );
    }
}

/// Verifies: REQ-MIGRATIONS-60. Technique: partition. Oracle: specification.
#[test]
fn an_exclusive_pass_expands_only_after_the_pass_before_it_is_finalised() {
    // §2.5 point 3 and §2.8: the next pass after all of the one before,
    // its expands among it, where every pass stops the whole group.
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone()), machine(1, "v1", 1, alone())],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0, 1])],
    };
    let plan = planned(&observed, &ladder(), &chain(Mixed::None)).expect("a plan");
    assert_eq!(
        stops(&plan),
        [(
            Unit(0),
            vec!["v2".to_owned(), "v3".to_owned(), "v4".to_owned()]
        )]
    );
    assert_eq!(
        plan.groups(),
        [Membership {
            group: Group(0),
            members: vec![Unit(0), Unit(1)],
            // Two replicas needing one: one at a time (§2.6) -- in every
            // pass but its exclusive ones, whose lines the plan states.
            budget: Some(1),
            accepted: false,
        }]
    );
    let group = Subject::Group(Group(0));
    let deepen = place_of(
        &plan,
        &group,
        |act| matches!(act, Act::Expand(migration) if migration.name == Name::new("deepen")),
    )
    .expect("the expand of the last pass");
    let finalised = place_of(&plan, &group, |act| {
        *act == Act::Finalise {
            component: STORE,
            generation: Generation::of(&[3]),
        }
    })
    .expect("the finalisation of the pass before");
    let rewrite = place_of(&plan, &group, |act| matches!(act, Act::Convert(_)))
        .expect("the convert of the pass before");
    assert!(plan.after(deepen, finalised) && plan.after(deepen, rewrite));
    for unit in [0, 1] {
        assert!(plan.after(deepen, hop_of(&plan, unit, "v3")));
    }
}

/// Verifies: REQ-MIGRATIONS-61. Technique: partition. Oracle: specification.
#[test]
fn an_agent_follows_its_cluster_s_servers_whatever_cohort_each_moves_in() {
    // Kubernetes' version skew policy: a kubelet is never newer than its
    // API server -- also where no group joins them into one cohort, and
    // not at all where the server already runs the target.
    let free = declared(vec![store(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![],
    )]);
    let ladder = target(vec![release("v1", 1), release("v2", 2)]);
    let apart = Observed {
        machines: vec![
            machine(0, "v1", 1, placed("a", Role::Server, false)),
            machine(1, "v1", 1, placed("a", Role::Agent, false)),
        ],
        groups: Vec::new(),
    };
    let plan = planned(&apart, &ladder, &free).expect("a plan");
    assert_eq!(stops(&plan).len(), 2);
    assert!(plan.after(hop_of(&plan, 1, "v2"), hop_of(&plan, 0, "v2")));
    let ahead = Observed {
        machines: vec![
            machine(0, "v2", 2, placed("a", Role::Server, false)),
            machine(1, "v1", 1, placed("a", Role::Agent, false)),
        ],
        groups: Vec::new(),
    };
    let plan = planned(&ahead, &ladder, &free).expect("a plan");
    assert_eq!(plan.instances().len(), 1);
    // The same in one group, a step after it: the agent catches up to the
    // server's version without waiting for the server's next hop, which
    // waits for the group's finalisation and so for the agent.
    let together = Observed {
        groups: vec![group(0, GroupKind::Replicas, 1, &[0, 1])],
        ..ahead
    };
    let further = target(vec![release("v1", 1), release("v2", 2), release("v3", 3)]);
    let one_step = declared(vec![store(
        rules(Skipping::OneStep, Mixed::n_minus(2)),
        vec![],
    )]);
    let plan = planned(&together, &further, &one_step).expect("a plan");
    assert!(plan.after(hop_of(&plan, 0, "v3"), hop_of(&plan, 1, "v2")));
    // A primary the fleet does not hold is refused as a member is.
    let stranger = Observed {
        groups: vec![Consistency {
            primary: Some(Unit(9)),
            ..group(0, GroupKind::DatabaseCluster, 1, &[0, 1])
        }],
        ..apart
    };
    assert_eq!(
        planned(&stranger, &ladder, &free),
        Err(Refusal::Unknown(Unit(9)))
    );
}

/// Verifies: REQ-MIGRATIONS-57. Technique: partition. Oracle: specification.
#[test]
fn a_member_ahead_of_its_group_is_not_moved_back_while_the_others_catch_up() {
    // A member replaced with a newer image while its group lags: one step
    // at a time, the one behind passes every generation, the one ahead
    // takes only what is newer than it runs (a step back is no step).
    let observed = Observed {
        machines: vec![machine(0, "v1", 1, alone()), machine(1, "v3", 3, alone())],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0, 1])],
    };
    let ladder = target(vec![
        release("v1", 1),
        release("v2", 2),
        release("v3", 3),
        release("v4", 4),
    ]);
    let modules = declared(vec![store(
        rules(Skipping::OneStep, Mixed::n_minus(2)),
        vec![],
    )]);
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    assert_eq!(
        stops(&plan),
        [(
            Unit(0),
            vec!["v2".to_owned(), "v3".to_owned(), "v4".to_owned()]
        )]
    );
    let hops = |unit: u32| {
        plan.instances()
            .iter()
            .filter_map(|instance| match &instance.act {
                Act::Hop { version } if instance.subject == Subject::Unit(Unit(unit)) => {
                    Some(version.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(hops(0), ["v2", "v3", "v4"]);
    assert_eq!(hops(1), ["v4"]);
}

/// Verifies: REQ-MIGRATIONS-60. Technique: partition. Oracle: specification.
#[test]
fn a_group_s_first_expands_lead_the_whole_roll() {
    // §2.5 point 3, the coordinator's ruling of 2026-12-25: every
    // component's expand before the first unit of the roll -- also a
    // machine outside the group, in another cohort and an earlier site's
    // wave; an expand is compatible with the generation before it.
    let free = rules(Skipping::Free, Mixed::n_minus(1));
    let observed = Observed {
        machines: vec![
            machine(0, "v1", 1, placed("b", Role::Alone, false)),
            machine(1, "v1", 1, placed("b", Role::Alone, false)),
            machine(2, "v1", 1, alone()),
        ],
        groups: vec![group(0, GroupKind::Replicas, 1, &[0, 1])],
    };
    let ladder = Target {
        sites: vec!["a".to_owned(), "b".to_owned()],
        ..target(vec![release("v1", 1), release("v2", 2)])
    };
    let modules = declared(vec![store(free, vec![expand(1, 2, "widen")])]);
    let plan = planned(&observed, &ladder, &modules).expect("a plan");
    let widen = place_of(&plan, &Subject::Group(Group(0)), |act| {
        matches!(act, Act::Expand(_))
    })
    .expect("the group's expand");
    for unit in [0, 1, 2] {
        assert!(plan.after(hop_of(&plan, unit, "v2"), widen), "u{unit}");
    }
    // The wave of site b still follows site a's.
    assert!(plan.after(hop_of(&plan, 0, "v2"), hop_of(&plan, 2, "v2")));
}
