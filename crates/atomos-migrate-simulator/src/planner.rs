// SPDX-License-Identifier: Apache-2.0

//! The planner every run plans by: the planner of roadmap M16.2 as the
//! contract names it ([`Composer`]), handed the simulation's limits. The
//! contract hands a planner one pass of a fleet to one generation, so what
//! a run judges is how the planner lays a pass -- each group's migrations
//! in their order, its finalisation, its budget, its digest; the paths,
//! cohorts, waves and orders across passes, which the contract's fleet
//! does not carry, are judged by the planner's own tests.
//!
//! The planner's schedule runs under the harness too (roadmap M16.2, part
//! 2): a scenario's fleet laid in time by
//! [`schedule`](atomos_migrate::planner::schedule::schedule), each unit
//! admitted for its window, and the admissions replayed through the
//! invariants -- no budget exceeded for one tick, each group's budget the
//! simulation's own, from the group as it is.

use atomos_migrate::planner::Composer;

use crate::scenario::LIMITS;

/// The planner, bounding every wait by the simulation's limits.
#[must_use]
pub fn planner() -> Composer {
    Composer { limits: LIMITS }
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{Planner, Unit};
    use atomos_migrate::planner::budget;
    use atomos_modulekit::migration::declaration::Phase;

    use super::planner;
    use crate::invariants::{Rule, Violation, check};
    use crate::scenario::{LIMITS, Scenario};
    use crate::trace::{Event, Trace};

    /// The scenario's fleet as the planner observes it: every unit alone
    /// at one site running `v1`, each group of the kind it is and needing
    /// what it needs, the share of a service's replicas written so.
    fn observed(scenario: &Scenario) -> atomos_migrate::planner::Observed {
        use atomos_migrate::planner::budget::{Need, Proportion};
        use atomos_migrate::planner::{Consistency, Machine, Observed, Place, Role};
        use atomos_modulekit::migration::declaration::GroupKind;
        use atomos_modulekit::migration::names::{Generation, Name};
        use atomos_modulekit::migration::vector::Vector;
        Observed {
            machines: scenario
                .fleet
                .units
                .iter()
                .map(|&unit| Machine {
                    unit,
                    version: "v1".to_owned(),
                    running: Vector::new(),
                    bindings: std::collections::BTreeSet::new(),
                    place: Place {
                        site: "a".to_owned(),
                        cluster: None,
                        role: Role::Alone,
                        plane: false,
                    },
                })
                .collect(),
            groups: scenario
                .fleet
                .groups
                .iter()
                .map(|shape| {
                    let members = shape.member_count();
                    let share = u16::try_from(u64::from(shape.needed) * 1000 / u64::from(members))
                        .unwrap_or(1000);
                    let need = match shape.kind {
                        GroupKind::Replicas => Need::Replicas {
                            minimum_capacity: Proportion::thousandths(share)
                                .or(Proportion::thousandths(1000))
                                .expect("none past the whole"),
                        },
                        GroupKind::DatabaseCluster => Need::DatabaseCluster,
                        GroupKind::ObjectStore => Need::ObjectStore,
                        GroupKind::Etcd => Need::Etcd,
                        GroupKind::RouterPair => Need::RouterPair,
                    };
                    Consistency {
                        group: shape.group,
                        need,
                        component: Name::new("undeclared"),
                        members: shape.members.clone(),
                        effective: Generation::of(&[1]),
                        primary: None,
                    }
                })
                .collect(),
        }
    }

    /// Each unit's window of the schedule of `scenario` back from
    /// `deadline`, replayed as the admissions a rollout grants, through
    /// the invariants: what they find.
    fn replayed(scenario: &Scenario, deadline: Option<u64>, all_at_once: bool) -> Vec<Violation> {
        use atomos_migrate::contract::Moment;
        use atomos_migrate::planner::cost::Costs;
        use atomos_migrate::planner::plan::{Act, Subject};
        use atomos_migrate::planner::schedule::{Conditions, schedule};
        use atomos_migrate::planner::{Declared, Release, Target, compose};
        use atomos_modulekit::migration::vector::Vector;
        let observed = observed(scenario);
        let modules = std::collections::BTreeMap::new();
        let release = |version: &str| Release {
            version: version.to_owned(),
            carries: Vector::new(),
        };
        let target = Target {
            releases: vec![release("v1"), release("v2")],
            ..Target::default()
        };
        let plan = compose(&observed, &target, Declared::new(&modules)).expect("a plan");
        let conditions = Conditions {
            deadline: deadline.map(Moment::from_seconds),
            ..Conditions::default()
        };
        let costs = Costs::declared(LIMITS, Declared::new(&modules));
        let timetable = schedule(&plan, &observed, &costs, &conditions).expect("a timetable");
        // Every window's start and end, in order: at each, the admissions
        // held then.
        let windows: Vec<(Unit, u64, u64)> = plan
            .instances()
            .iter()
            .zip(timetable.spans())
            .filter_map(
                |(instance, span)| match (&instance.act, &instance.subject) {
                    (Act::Hop { .. }, Subject::Unit(unit)) => Some(if all_at_once {
                        (*unit, 0, 1)
                    } else {
                        (*unit, span.start.seconds(), span.end.seconds())
                    }),
                    _ => None,
                },
            )
            .collect();
        judged(scenario, &windows)
    }

    /// The `windows` -- each unit out from when to when -- replayed as
    /// the admissions a rollout grants, through the simulation's
    /// invariants: what they find.
    fn judged(scenario: &Scenario, windows: &[(Unit, u64, u64)]) -> Vec<Violation> {
        use atomos_migrate::contract::{Admission, Admissions, Moment, Version};
        let contract = planner().plan(&scenario.fleet);
        let mut moments: Vec<u64> = windows
            .iter()
            .flat_map(|&(_, start, end)| [start, end])
            .collect();
        moments.sort_unstable();
        moments.dedup();
        let mut trace = Trace::new();
        for (version, &at) in moments.iter().enumerate() {
            let held = windows
                .iter()
                .filter(|&&(_, start, end)| start <= at && at < end)
                .map(|&(unit, start, end)| Admission {
                    unit,
                    plan: contract.digest,
                    since: Moment::from_seconds(start),
                    until: Moment::from_seconds(end),
                })
                .collect();
            trace.record(
                Moment::from_seconds(at),
                Event::Admissions(Admissions {
                    version: Version(u64::try_from(version).unwrap_or(0)),
                    held,
                }),
            );
        }
        check(scenario, &contract, &trace)
    }

    /// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-67. Technique: property. Oracle: specification.
    #[test]
    fn the_planner_s_schedule_exceeds_no_budget_of_the_simulation_for_one_tick() {
        // §2.6 and Q-607 judged by the simulation's own budgets, each from
        // its group as it is: no schedule, back from a deadline or from
        // now, admits more of a group than its budget at any moment.
        for seed in 0..200 {
            let scenario = Scenario::generate(seed);
            for deadline in [None, Some(100_000), Some(10)] {
                let found = replayed(&scenario, deadline, false);
                assert!(
                    found.is_empty(),
                    "seed {seed}, deadline {deadline:?}: {found:?}"
                );
            }
        }
        // The breaker: every unit admitted at once is caught, so the
        // harness judges what it is handed.
        let caught = (0..200).any(|seed| {
            replayed(&Scenario::generate(seed), None, true)
                .iter()
                .any(|violation| violation.rule == Rule::NoBudgetExceededForOneTick)
        });
        assert!(caught);
    }

    /// The name of the one component the whole plans declare.
    const STORE: atomos_modulekit::migration::names::Name =
        atomos_modulekit::migration::names::Name::new("store");

    /// `STORE` at `generation`.
    fn at(generation: u32) -> atomos_modulekit::migration::vector::Vector {
        use atomos_modulekit::migration::names::Generation;
        atomos_modulekit::migration::vector::Vector::new()
            .with(STORE, Generation::of(&[generation]))
    }

    /// The scenario's fleet with its groups' state declared as one
    /// component no two generations of which run side by side -- every
    /// group of two or more moves in an exclusive pass -- its units at two
    /// sites, and the module that declares it.
    fn declared(
        scenario: &Scenario,
    ) -> (
        atomos_migrate::planner::Observed,
        std::collections::BTreeMap<&'static str, atomos_modulekit::migration::Migrations>,
    ) {
        use atomos_modulekit::migration::rules::{Compatibility, Mixed, Skipping};
        use atomos_modulekit::migration::{Component, Migrations};
        let mut observed = observed(scenario);
        for (index, machine) in observed.machines.iter_mut().enumerate() {
            machine.running = at(1);
            machine.place.site = ["a", "b"][index % 2].to_owned();
        }
        for group in &mut observed.groups {
            group.component = STORE;
        }
        let compatibility = Compatibility {
            skipping: Skipping::Free,
            floors: &[],
            denied: &[],
            mixed: Mixed::None,
            source: "the simulation's",
        };
        let modules = std::collections::BTreeMap::from([(
            "kit",
            Migrations::new().component(Component::new(STORE, compatibility)),
        )]);
        (observed, modules)
    }

    /// Each site's cap: the most members at it of the groups that share
    /// members with one another, which are stopped together -- what an
    /// exclusive pass needs out at once, and no more.
    fn caps(
        observed: &atomos_migrate::planner::Observed,
    ) -> std::collections::BTreeMap<String, std::num::NonZeroU32> {
        use std::collections::BTreeSet;
        let site = |unit: &Unit| {
            observed
                .machines
                .iter()
                .find(|machine| machine.unit == *unit)
                .map_or("", |machine| machine.place.site.as_str())
        };
        // The groups joined where they share a member.
        let mut joined: Vec<BTreeSet<Unit>> = Vec::new();
        for group in &observed.groups {
            let mut members: BTreeSet<Unit> = group.members.iter().copied().collect();
            joined.retain(|other| {
                let apart = other.is_disjoint(&members);
                if !apart {
                    members.extend(other);
                }
                apart
            });
            joined.push(members);
        }
        let mut caps = std::collections::BTreeMap::new();
        for name in ["a", "b"] {
            let most = joined
                .iter()
                .map(|members| members.iter().filter(|unit| site(unit) == name).count())
                .max()
                .unwrap_or(1);
            let most = u32::try_from(most).unwrap_or(u32::MAX);
            caps.insert(
                name.to_owned(),
                std::num::NonZeroU32::new(most).unwrap_or(std::num::NonZeroU32::MIN),
            );
        }
        caps
    }

    /// A hold of a plan laid in time: the units out, from when to when,
    /// and the group an exclusive pass stops.
    type Hold = (Vec<Unit>, u64, u64, Option<atomos_migrate::contract::Group>);

    /// Each hold of `plan` laid as `timetable`: a hop of its own, or an
    /// exclusive pass's members from its stop's start to its start's end,
    /// with the group it stops.
    fn holds(
        plan: &atomos_migrate::planner::plan::Plan,
        timetable: &atomos_migrate::planner::schedule::Timetable,
    ) -> Vec<Hold> {
        use atomos_migrate::planner::plan::{Act, Subject};
        let instances = plan.instances();
        let spans = timetable.spans();
        let mut holds = Vec::new();
        let mut inside = std::collections::BTreeSet::new();
        for (stop, instance) in instances.iter().enumerate() {
            let (Act::Stop, Subject::Group(group)) = (&instance.act, &instance.subject) else {
                continue;
            };
            let hops: Vec<usize> = plan
                .edges()
                .iter()
                .filter(|&&(_, earlier, _)| earlier == stop)
                .map(|&(later, ..)| later)
                .filter(|&later| matches!(instances[later].act, Act::Hop { .. }))
                .collect();
            let end = instances
                .iter()
                .position(|other| {
                    other.act == Act::Start
                        && other.stage == instance.stage
                        && other.subject == instance.subject
                })
                .map_or(spans[stop].end, |start| spans[start].end);
            let units = hops
                .iter()
                .filter_map(|&hop| instances[hop].subject.unit())
                .collect();
            inside.extend(hops);
            holds.push((
                units,
                spans[stop].start.seconds(),
                end.seconds(),
                Some(*group),
            ));
        }
        for (place, instance) in instances.iter().enumerate() {
            if let (Act::Hop { .. }, Subject::Unit(unit)) = (&instance.act, &instance.subject)
                && !inside.contains(&place)
            {
                holds.push((
                    vec![*unit],
                    spans[place].start.seconds(),
                    spans[place].end.seconds(),
                    None,
                ));
            }
        }
        holds
    }

    /// Each unit of `holds` out from when to when.
    fn windows(holds: &[Hold]) -> Vec<(Unit, u64, u64)> {
        holds
            .iter()
            .flat_map(|(units, start, end, _)| units.iter().map(move |&unit| (unit, *start, *end)))
            .collect()
    }

    /// What the simulation's invariants find of `holds` replayed, but a
    /// group's breach of its budget that is the outage of its own
    /// exclusive passes ([`own_passes`]) or one the administrators
    /// accepted (`accepted`).
    fn unspared(
        scenario: &Scenario,
        holds: &[Hold],
        accepted: &std::collections::BTreeSet<atomos_migrate::contract::Group>,
    ) -> Vec<Violation> {
        use crate::invariants::Subject as Judged;

        judged(scenario, &windows(holds))
            .into_iter()
            .filter(|violation| {
                let Judged::Group(group) = violation.subject else {
                    return true;
                };
                !(violation.rule == Rule::NoBudgetExceededForOneTick
                    && (accepted.contains(&group)
                        || own_passes(scenario, holds, group, violation.at.seconds())))
            })
            .collect()
    }

    /// Whether the breach of `group`'s budget the invariant reports at
    /// `at` is the outage of its own exclusive passes in `holds`, whole: a
    /// pass of the group runs at `at`, the group is over its budget at the
    /// first moment from `at` on, and from then until it is back within
    /// its budget every member out is one its running passes stop. The
    /// invariant reports a group once, as it goes over, so a member the
    /// passes do not stop, out beside them, is found whenever it leaves.
    fn own_passes(
        scenario: &Scenario,
        holds: &[Hold],
        group: atomos_migrate::contract::Group,
        at: u64,
    ) -> bool {
        use std::collections::BTreeSet;

        let windows = windows(holds);
        let mut moments: Vec<u64> = windows
            .iter()
            .flat_map(|&(_, start, end)| [start, end])
            .collect();
        moments.sort_unstable();
        moments.dedup();
        let passing = |moment: u64| -> BTreeSet<Unit> {
            holds
                .iter()
                .filter(|&&(_, start, end, stops)| {
                    stops == Some(group) && start <= moment && moment < end
                })
                .flat_map(|(units, ..)| units.iter().copied())
                .collect()
        };
        scenario.group(group).is_some_and(|shape| {
            let budget = budget::of(shape);
            let over = |out: &BTreeSet<Unit>| u32::try_from(out.len()).unwrap_or(u32::MAX) > budget;
            let mut breach = moments
                .iter()
                .filter(|&&moment| moment >= at)
                .map(|&moment| {
                    let out: BTreeSet<Unit> = windows
                        .iter()
                        .filter(|&&(unit, start, end)| {
                            start <= moment && moment < end && shape.members.contains(&unit)
                        })
                        .map(|&(unit, ..)| unit)
                        .collect();
                    (out, passing(moment))
                })
                .peekable();
            !passing(at).is_empty()
                && breach.peek().is_some_and(|(out, _)| over(out))
                && breach
                    .take_while(|(out, _)| over(out))
                    .all(|(out, passing)| out.is_subset(&passing))
        })
    }

    /// A whole plan of `scenario` laid back from `deadline` and replayed:
    /// the fleet [`declared`], its sites capped by [`caps`], the outages
    /// the budgets refuse accepted -- each one a pass of another group
    /// takes beyond its budget. Answers what the simulation's invariants
    /// find but what [`unspared`] spares, the moments a capped site had too
    /// many out, and how many passes and accepted outages the plan had.
    fn whole(
        scenario: &Scenario,
        deadline: Option<u64>,
    ) -> (Vec<Violation>, Vec<u64>, usize, usize) {
        use std::collections::BTreeSet;

        use atomos_migrate::contract::Moment;
        use atomos_migrate::planner::cost::Costs;
        use atomos_migrate::planner::schedule::{Conditions, Constraint, Unplannable, schedule};
        use atomos_migrate::planner::{Declared, Release, Target, compose};

        let (observed, modules) = declared(scenario);
        let caps = caps(&observed);
        let conditions = Conditions {
            deadline: deadline.map(Moment::from_seconds),
            caps: caps.clone(),
            ..Conditions::default()
        };
        let costs = Costs::declared(LIMITS, Declared::new(&modules));
        let release = |version: &str, generation| Release {
            version: version.to_owned(),
            carries: at(generation),
        };
        let mut accepted = BTreeSet::new();
        let (plan, timetable) = loop {
            let target = Target {
                releases: vec![release("v1", 1), release("v2", 2)],
                accepted: accepted.clone(),
                ..Target::default()
            };
            let plan = compose(&observed, &target, Declared::new(&modules)).expect("a plan");
            let laid = schedule(&plan, &observed, &costs, &conditions);
            let Err(Unplannable::Refused { refused, .. }) = &laid else {
                break (plan, laid.expect("a timetable"));
            };
            let before = accepted.len();
            accepted.extend(refused.iter().filter_map(|constraint| match constraint {
                Constraint::Budget(group) => Some(*group),
                _ => None,
            }));
            assert!(accepted.len() > before, "refused by {refused:?} alone");
        };
        let holds = holds(&plan, &timetable);
        let windows = windows(&holds);
        let found = unspared(scenario, &holds, &accepted);
        // Every moment, no capped site has more out than its cap.
        let site = |unit: Unit| {
            observed
                .machines
                .iter()
                .find(|machine| machine.unit == unit)
                .map_or("", |machine| machine.place.site.as_str())
        };
        let crowded = windows
            .iter()
            .map(|&(_, start, _)| start)
            .filter(|&moment| {
                caps.iter().any(|(name, cap)| {
                    let out: BTreeSet<Unit> = windows
                        .iter()
                        .filter(|&&(unit, start, end)| {
                            start <= moment && moment < end && site(unit) == name
                        })
                        .map(|&(unit, ..)| unit)
                        .collect();
                    u32::try_from(out.len()).unwrap_or(u32::MAX) > cap.get()
                })
            })
            .collect();
        let passes = holds.iter().filter(|hold| hold.3.is_some()).count();
        (found, crowded, passes, accepted.len())
    }

    /// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-67, REQ-MIGRATIONS-69. Technique: property. Oracle: specification.
    #[test]
    fn a_whole_plan_of_exclusive_passes_caps_and_accepted_outages_keeps_the_simulation_s_budgets() {
        // §2.6, Q-607 and Q-385 judged by the simulation's own budgets: no
        // moment has a group out beyond its budget but the members its own
        // exclusive passes stop, which the plan states, or an outage the
        // administrators accepted; no capped site has more out than its
        // cap.
        let (mut passes, mut accepted) = (0, 0);
        for seed in 0..200 {
            let scenario = Scenario::generate(seed);
            for deadline in [None, Some(100_000), Some(10)] {
                let (found, crowded, laid, lifted) = whole(&scenario, deadline);
                assert!(
                    found.is_empty(),
                    "seed {seed}, deadline {deadline:?}: {found:?}"
                );
                assert!(
                    crowded.is_empty(),
                    "seed {seed}, deadline {deadline:?}: {crowded:?}"
                );
                passes += laid;
                accepted += lifted;
            }
        }
        // The harness met what it is for: passes, and outages accepted.
        assert!(
            passes > 0 && accepted > 0,
            "{passes} passes, {accepted} accepted"
        );
    }

    /// Verifies: REQ-MIGRATIONS-64. Technique: boundary. Oracle: specification.
    #[test]
    fn a_group_s_own_pass_spares_only_the_members_it_stops_itself() {
        // G {u0, u2, u3}, an etcd of three: one out at a time. Its
        // exclusive pass stops u0 and u2, 0..100 -- the plan's own outage,
        // which the simulation reports as it goes over and the harness
        // spares. A planner that lets u3 hop alone meanwhile, 10..20, is
        // caught, though the simulation reported the group only at 0.
        use atomos_migrate::contract::{FleetGroup, Group};
        use atomos_modulekit::migration::declaration::GroupKind;

        use crate::invariants::Subject as Judged;

        let mut scenario = Scenario::generate(0).without_faults();
        let members = vec![Unit(0), Unit(2), Unit(3)];
        scenario.units = members
            .iter()
            .map(|&unit| (unit, crate::scenario::SOURCE))
            .collect();
        scenario.fleet.units.clone_from(&members);
        scenario.fleet.groups = vec![FleetGroup {
            group: Group(0),
            kind: GroupKind::Etcd,
            members,
            needed: 2,
            migrations: Vec::new(),
        }];
        assert_eq!(budget::of(&scenario.fleet.groups[0]), 1);
        let pass: Hold = (vec![Unit(0), Unit(2)], 0, 100, Some(Group(0)));
        let alone = |start, end| -> Hold { (vec![Unit(3)], start, end, None) };
        let none = std::collections::BTreeSet::new();
        // The pass alone: reported, and spared.
        let reported = judged(&scenario, &windows(std::slice::from_ref(&pass)));
        assert_eq!(
            reported
                .iter()
                .map(|violation| (violation.at.seconds(), violation.subject, violation.rule))
                .collect::<Vec<_>>(),
            [(0, Judged::Group(Group(0)), Rule::NoBudgetExceededForOneTick)]
        );
        assert_eq!(unspared(&scenario, std::slice::from_ref(&pass), &none), []);
        // u3 after the pass: within the budget again.
        assert_eq!(
            unspared(&scenario, &[pass.clone(), alone(100, 110)], &none),
            []
        );
        // The breaker: u3 beside the pass. The simulation reports the
        // group once, at 0; the harness finds u3 at 10 in that breach.
        let beside = [pass.clone(), alone(10, 20)];
        assert_eq!(judged(&scenario, &windows(&beside)), reported);
        let caught = unspared(&scenario, &beside, &none);
        assert_eq!(caught, reported);
        // u3 first, the pass beginning beside it: caught at the pass's
        // start.
        let caught = unspared(
            &scenario,
            &[alone(0, 50), (pass.0.clone(), 10, 100, pass.3)],
            &none,
        );
        assert_eq!(
            caught
                .iter()
                .map(|violation| violation.at.seconds())
                .collect::<Vec<_>>(),
            [10]
        );
        // A breach is the pass's only where a pass of the group runs at its
        // moment and the group is over its budget then: not at 200, after
        // everything, nor at 0 where a pass of u0 alone is within it.
        assert!(own_passes(
            &scenario,
            std::slice::from_ref(&pass),
            Group(0),
            0
        ));
        assert!(!own_passes(
            &scenario,
            std::slice::from_ref(&pass),
            Group(0),
            200
        ));
        let lone: Hold = (vec![Unit(0)], 0, 100, Some(Group(0)));
        assert!(!own_passes(&scenario, &[lone], Group(0), 0));
        // The outage accepted: spared whole.
        assert_eq!(
            unspared(
                &scenario,
                &beside,
                &std::collections::BTreeSet::from([Group(0)])
            ),
            []
        );
    }

    /// Verifies: REQ-MIGRATIONS-30, REQ-MIGRATIONS-34. Technique: property. Oracle: specification.
    #[test]
    fn the_plan_is_its_fleet_s_with_derived_budgets_and_expands_first() {
        for seed in 0..200 {
            let fleet = Scenario::generate(seed).fleet;
            let plan = planner().plan(&fleet);
            assert_eq!(plan.target, fleet.target, "seed {seed}");
            assert_eq!(plan.units, fleet.units, "seed {seed}");
            assert_eq!(plan.limits, LIMITS, "seed {seed}");
            assert_eq!(plan.groups.len(), fleet.groups.len(), "seed {seed}");
            for (shape, group) in fleet.groups.iter().zip(&plan.groups) {
                assert_eq!(group.group, shape.group, "seed {seed}");
                assert_eq!(group.members, shape.members, "seed {seed}");
                assert_eq!(group.budget, budget::of(shape), "seed {seed}");
                assert_eq!(
                    group.migrations.len(),
                    shape.migrations.len(),
                    "seed {seed}"
                );
                let expands: Vec<bool> = group
                    .migrations
                    .iter()
                    .map(|migration| migration.declaration().phase == Phase::Expand)
                    .collect();
                assert!(
                    expands.windows(2).all(|pair| pair[0] >= pair[1]),
                    "seed {seed}"
                );
            }
        }
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_contract_declared_first_is_planned_after_the_expands() {
        let mut fleet = Scenario::generate(1).fleet;
        let Some(group) = fleet
            .groups
            .iter_mut()
            .find(|group| group.migrations.len() >= 2)
        else {
            panic!("a group of seed 1 declares two migrations");
        };
        group.migrations.reverse();
        let declared: Vec<Phase> = group
            .migrations
            .iter()
            .map(|migration| migration.declaration().phase)
            .collect();
        let name = group.group;
        let plan = planner().plan(&fleet);
        let planned: Vec<Phase> = plan.group(name).map_or_else(Vec::new, |group| {
            group
                .migrations
                .iter()
                .map(|migration| migration.declaration().phase)
                .collect()
        });
        // Oracle: section 2.5 point 3 -- the expands first, then the
        // contracts, then the converts.
        let rank = |phase: &Phase| match phase {
            Phase::Expand => 0,
            Phase::Contract { .. } => 1,
            Phase::Convert => 2,
        };
        let mut expected = declared;
        expected.sort_by_key(rank);
        assert_eq!(planned, expected);
    }

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn the_same_fleet_is_fenced_by_the_same_digest_and_another_by_another() {
        let fleet = Scenario::generate(3).fleet;
        assert_eq!(
            planner().plan(&fleet).digest,
            planner().plan(&fleet.clone()).digest
        );
        let mut other = fleet.clone();
        other.units.push(Unit(99));
        assert_ne!(planner().plan(&fleet).digest, planner().plan(&other).digest);
    }
}
