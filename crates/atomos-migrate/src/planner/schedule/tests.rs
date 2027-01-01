// SPDX-License-Identifier: Apache-2.0

//! The schedule held to Q-607 and atomos-migrations §2.6: each expected
//! timetable is worked out by hand from those texts -- the budget first,
//! back from the deadline less its reserve and each unit's repair time,
//! the shortest first -- never read from the schedule's own output.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::Migrations;
use atomos_modulekit::migration::declaration::{
    Basis, CostModel, Declaration, GroupKind, Impact as DeclaredImpact, ImpactClass, Scope,
};
use atomos_modulekit::migration::names::Name;
use atomos_modulekit::migration::rules::{Mixed, Skipping};
use proptest::prelude::*;

use super::{
    Conditions, Constraint, Hold, Laid, Margin, Rules, Shortage, Span, Timetable, Unplannable,
    Verdict, Window, schedule,
};
use crate::contract::{Group, Limits, Moment, Unit};
use crate::planner::budget::{Need, Proportion, Redundancy, derive};
use crate::planner::cost::{Costs, Estimate, Source};
use crate::planner::impact::{Impact, Service, impacts};
use crate::planner::plan::{Act, Instance, Plan, Reason, Subject};
use crate::planner::tests::{
    alone, any_fleet, chain, convert, declared, expand, ladder, machine, pair, release, rules,
    store, target,
};
use crate::planner::{Consistency, Declared, Observed, Target, compose};

/// The limits a host hands the planner.
const LIMITS: Limits = Limits {
    lease: Limit::seconds(30),
    admission: Limit::minutes(30),
    repair: Limit::minutes(20),
    isolation: Limit::minutes(5),
    hop: Limit::minutes(5),
    trial: Limit::minutes(15),
    rejoin: Limit::minutes(5),
    window: Limit::minutes(10),
    observation: Limit::seconds(20),
};

/// The declarations: `STORE`, free, a window of one generation, no
/// migration.
fn modules() -> BTreeMap<&'static str, Migrations> {
    declared(vec![store(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![],
    )])
}

/// `members` machines alone at the site `a`, at `v1`, the first `grouped`
/// of them a group 0 of `need`.
fn fleet(need: Need, members: u32, grouped: u32) -> Observed {
    Observed {
        machines: (0..members)
            .map(|unit| machine(unit, "v1", 1, alone()))
            .collect(),
        groups: (grouped > 0)
            .then(|| Consistency {
                group: Group(0),
                need,
                component: crate::planner::tests::STORE,
                members: (0..grouped).map(Unit).collect(),
                effective: atomos_modulekit::migration::names::Generation::of(&[1]),
                primary: None,
            })
            .into_iter()
            .collect(),
    }
}

/// The plan moving `observed` from `v1` to `v2`.
fn plan(observed: &Observed, modules: &BTreeMap<&'static str, Migrations>) -> Plan {
    accepting(observed, modules, BTreeSet::new())
}

/// The same, the outages of `accepted` accepted.
fn accepting(
    observed: &Observed,
    modules: &BTreeMap<&'static str, Migrations>,
    accepted: BTreeSet<Group>,
) -> Plan {
    compose(
        observed,
        &Target {
            accepted,
            ..target(vec![release("v1", 1), release("v2", 2)])
        },
        Declared::new(modules),
    )
    .expect("a plan")
}

/// Every unit of `units` with an isolated window of up to `window` and a
/// repair of up to `repair` seconds, as the rehearsal measured them.
fn costs(units: impl IntoIterator<Item = u32>, window: u64, repair: u64) -> Costs {
    let modules = modules();
    units.into_iter().fold(
        Costs::declared(LIMITS, Declared::new(&modules)),
        |costs, unit| {
            costs
                .with_window(
                    Unit(unit),
                    Estimate::new(window / 2, window, Source::Rehearsal).expect("a range"),
                )
                .with_repair(
                    Unit(unit),
                    Estimate::new(0, repair, Source::Rehearsal).expect("a range"),
                )
        },
    )
}

/// The hop of `unit` in `plan`: its place.
fn hop(plan: &Plan, unit: u32) -> usize {
    plan.instances()
        .iter()
        .position(|instance| {
            instance.subject == Subject::Unit(Unit(unit)) && matches!(instance.act, Act::Hop { .. })
        })
        .expect("a hop")
}

/// Each of `units`' hop's span, in seconds.
fn hops(plan: &Plan, timetable: &Timetable, units: &[u32]) -> Vec<(u64, u64)> {
    units
        .iter()
        .map(|&unit| {
            let span = timetable.spans()[hop(plan, unit)];
            (span.start.seconds(), span.end.seconds())
        })
        .collect()
}

/// The most of `spans` that overlap at once.
fn most_at_once(spans: &[(u64, u64)]) -> usize {
    spans
        .iter()
        .map(|&(at, _)| {
            spans
                .iter()
                .filter(|&&(start, end)| start <= at && at < end)
                .count()
        })
        .max()
        .unwrap_or(0)
}

/// Conditions planned at 0 with `deadline`, held back `reserve`.
fn by(deadline: Option<u64>, reserve: u64) -> Conditions {
    Conditions {
        deadline: deadline.map(Moment::from_seconds),
        reserve,
        ..Conditions::default()
    }
}

/// Verifies: REQ-MIGRATIONS-67, REQ-MIGRATIONS-64. Technique: partition. Oracle: specification.
#[test]
fn a_deadline_is_met_by_starting_early_enough_and_no_budget_is_exceeded() {
    // Five replicas needing one (budget three: four spare, one kept for a
    // failure), windows of 1000 s, repairs of 100 s, a deadline at
    // 100,000 s held back 500 s. By hand, back from 99,500 less each
    // repair: three windows end at 99,400, from 98,400; two more end where
    // those began, from 97,400 -- the shortest first, by their places.
    let replicas = Need::Replicas {
        minimum_capacity: Proportion::NONE,
    };
    let observed = fleet(replicas, 5, 5);
    let modules = modules();
    let plan = plan(&observed, &modules);
    let costs = costs(0..5, 1000, 100);
    let timetable =
        schedule(&plan, &observed, &costs, &by(Some(100_000), 500)).expect("a timetable");
    assert_eq!(timetable.verdict(), &Verdict::Met { slack: 97_400 });
    let mut spans = hops(&plan, &timetable, &[0, 1, 2, 3, 4]);
    spans.sort_unstable();
    assert_eq!(
        spans,
        [
            (97_400, 98_400),
            (97_400, 98_400),
            (98_400, 99_400),
            (98_400, 99_400),
            (98_400, 99_400)
        ]
    );
    assert_eq!(most_at_once(&spans), 3);
    // The bound: the work of five windows over a budget of three, 1667 s;
    // the plan's 2100 s back from its end, 433 s above it.
    assert_eq!((timetable.bound(), timetable.gap()), (1667, 433));
    // The finalisation waits its observation window after the last.
    let finalise = plan
        .instances()
        .iter()
        .position(|instance| matches!(instance.act, Act::Finalise { .. }))
        .expect("a finalisation");
    assert_eq!(
        timetable.spans()[finalise],
        Span {
            start: Moment::from_seconds(99_400),
            end: Moment::from_seconds(100_000)
        }
    );
    assert_eq!(
        timetable.estimates()[hop(&plan, 0)],
        Estimate::new(500, 1000, Source::Rehearsal).expect("a range")
    );
    // Without a deadline: from now, the shortest total.
    let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
    assert_eq!(timetable.verdict(), &Verdict::Shortest);
    let mut spans = hops(&plan, &timetable, &[0, 1, 2, 3, 4]);
    spans.sort_unstable();
    assert_eq!(
        spans,
        [(0, 1000), (0, 1000), (0, 1000), (1000, 2000), (1000, 2000)]
    );
    // The finalisation's observation window after the last: 2600 s, the
    // bound the budget's 1667 s.
    assert_eq!((timetable.bound(), timetable.gap()), (1667, 933));
}

/// Verifies: REQ-MIGRATIONS-68. Technique: partition. Oracle: specification.
#[test]
fn a_real_shortage_names_the_deadline_and_the_budget_that_blocks() {
    // An etcd of three, one at a time: three windows of 1000 s and a
    // repair of 100 s need 3100 s before a deadline at 2500 s -- 600 s
    // before now. Lifting its budget would end it; the alarm names it.
    let observed = fleet(Need::Etcd, 3, 3);
    let modules = modules();
    let plan = plan(&observed, &modules);
    let costs = costs(0..3, 1000, 100);
    let timetable = schedule(&plan, &observed, &costs, &by(Some(2500), 0)).expect("a timetable");
    assert_eq!(
        timetable.verdict(),
        &Verdict::Short(Shortage {
            overrun: Some(600),
            conflict: vec![Constraint::Deadline, Constraint::Budget(Group(0))],
            blocking: vec![Group(0)],
        })
    );
    // The plan shown is the shortest from now, the budget still kept.
    let spans = hops(&plan, &timetable, &[0, 1, 2]);
    assert_eq!(most_at_once(&spans), 1, "{spans:?}");
    assert_eq!(spans.iter().map(|&(_, end)| end).max(), Some(3000));
    // During each window the etcd of three tolerates no further failure.
    assert!(
        timetable
            .margins()
            .iter()
            .all(|margin| margin.group == Group(0) && margin.out == 1 && !margin.tolerates_another),
        "{:?}",
        timetable.margins()
    );
    // The administrators accept the outage: its budget lifted, the
    // deadline met, and the group's class an outage.
    let accepted = accepting(&observed, &modules, BTreeSet::from([Group(0)]));
    let timetable =
        schedule(&accepted, &observed, &costs, &by(Some(2500), 0)).expect("a timetable");
    assert_eq!(timetable.verdict(), &Verdict::Met { slack: 1400 });
    let impact = impacts(&accepted, &timetable, &observed, Declared::new(&modules))
        .of(&Service::Group(Group(0)));
    assert_eq!(impact.class, ImpactClass::Outage);
    assert_eq!(impact.outages, 1, "three windows at once, one outage");
}

/// Verifies: REQ-MIGRATIONS-68. Technique: partition. Oracle: specification.
#[test]
fn two_independent_budgets_each_short_alone_are_both_named() {
    // Two etcds of three, each one at a time: each needs 3000 s, the two
    // side by side, against a deadline at 2500 s. Lifting either alone
    // leaves the other short: the alarm names both, and accepting both
    // outages, not one, meets the deadline.
    let mut observed = fleet(Need::Etcd, 6, 3);
    let second = Consistency {
        group: Group(1),
        members: (3..6).map(Unit).collect(),
        ..observed.groups[0].clone()
    };
    observed.groups.push(second);
    let modules = modules();
    let costs = costs(0..6, 1000, 0);
    let short = |accepted: &[u32]| {
        let plan = accepting(
            &observed,
            &modules,
            accepted.iter().copied().map(Group).collect(),
        );
        schedule(&plan, &observed, &costs, &by(Some(2500), 0))
            .expect("a timetable")
            .verdict()
            .clone()
    };
    let both = |groups: &[u32]| Shortage {
        overrun: Some(500),
        conflict: std::iter::once(Constraint::Deadline)
            .chain(groups.iter().map(|&group| Constraint::Budget(Group(group))))
            .collect(),
        blocking: groups.iter().copied().map(Group).collect(),
    };
    assert_eq!(short(&[]), Verdict::Short(both(&[0, 1])));
    assert_eq!(short(&[0]), Verdict::Short(both(&[1])));
    assert_eq!(short(&[1]), Verdict::Short(both(&[0])));
    assert_eq!(short(&[0, 1]), Verdict::Met { slack: 1500 });
}

/// Verifies: REQ-MIGRATIONS-68. Technique: boundary. Oracle: specification.
#[test]
fn a_deadline_no_budget_holds_back_conflicts_alone() {
    // One machine alone: its window of 1000 s and repair of 100 s end
    // 100 s past a deadline at 1000 s -- nothing else refused it.
    let observed = fleet(Need::Etcd, 1, 0);
    let modules = modules();
    let plan = plan(&observed, &modules);
    let costs = costs(0..1, 1000, 100);
    let short = schedule(&plan, &observed, &costs, &by(Some(1000), 0)).expect("a timetable");
    assert_eq!(
        short.verdict(),
        &Verdict::Short(Shortage {
            overrun: Some(100),
            conflict: vec![Constraint::Deadline],
            blocking: Vec::new(),
        })
    );
    // Boundary: 100 s more and it starts now, with no slack.
    let met = schedule(&plan, &observed, &costs, &by(Some(1100), 0)).expect("a timetable");
    assert_eq!(met.verdict(), &Verdict::Met { slack: 0 });
    assert_eq!(hops(&plan, &met, &[0]), [(0, 1000)]);
}

/// Verifies: REQ-MIGRATIONS-69. Technique: partition. Oracle: specification.
#[test]
fn a_window_holds_the_whole_isolation_and_an_exploited_finding_overrides_it() {
    let observed = fleet(Need::Etcd, 1, 0);
    let modules = modules();
    let plan = plan(&observed, &modules);
    let costs = costs(0..1, 1000, 0);
    let windowed = |windows: &[(u64, u64)], deadline| Conditions {
        windows: BTreeMap::from([(
            Unit(0),
            windows
                .iter()
                .map(|&(from, until)| Window {
                    from: Moment::from_seconds(from),
                    until: Moment::from_seconds(until),
                })
                .collect(),
        )]),
        ..by(deadline, 0)
    };
    // Two windows before the deadline at 10,000: the later is too short
    // for the 1000 s; the earlier holds it, as late as it can.
    let two = windowed(&[(2000, 3500), (5000, 5500)], Some(10_000));
    let timetable = schedule(&plan, &observed, &costs, &two).expect("a timetable");
    assert_eq!(hops(&plan, &timetable, &[0]), [(2500, 3500)]);
    assert_eq!(timetable.verdict(), &Verdict::Met { slack: 2500 });
    // An exploited finding overrides the windows: as late as the deadline.
    let exploited = Conditions {
        exploited: true,
        ..two.clone()
    };
    let timetable = schedule(&plan, &observed, &costs, &exploited).expect("a timetable");
    assert_eq!(hops(&plan, &timetable, &[0]), [(9000, 10_000)]);
    // Without a deadline: the first window that holds it.
    let timetable =
        schedule(&plan, &observed, &costs, &windowed(&[(2000, 3500)], None)).expect("a timetable");
    assert_eq!(hops(&plan, &timetable, &[0]), [(2000, 3000)]);
    // Only a window after the deadline: the deadline and that window
    // conflict, and the plan shows the window.
    let late = windowed(&[(20_000, 30_000)], Some(10_000));
    let timetable = schedule(&plan, &observed, &costs, &late).expect("a timetable");
    assert_eq!(
        timetable.verdict(),
        &Verdict::Short(Shortage {
            overrun: None,
            conflict: vec![Constraint::Deadline, Constraint::Window(Unit(0))],
            blocking: Vec::new(),
        })
    );
    assert_eq!(hops(&plan, &timetable, &[0]), [(20_000, 21_000)]);
    // No window from now on holds it at all.
    let never = windowed(&[(0, 500), (600, 900)], None);
    let refused = schedule(&plan, &observed, &costs, &never).expect_err("no window holds it");
    assert_eq!(
        refused,
        Unplannable::Window {
            unit: Unit(0),
            seconds: 1000
        }
    );
    assert_eq!(
        refused.to_string(),
        "no maintenance window of u0 from now on holds its isolated window of 1000 s"
    );
}

/// Verifies: REQ-MIGRATIONS-67, REQ-MIGRATIONS-68. Technique: partition. Oracle: specification.
#[test]
fn a_site_s_cap_holds_its_machines_back_and_can_be_what_conflicts() {
    // Four machines alone at `a`, one at a time by its cap.
    let observed = fleet(Need::Etcd, 4, 0);
    let modules = modules();
    let plan = plan(&observed, &modules);
    let costs = costs(0..4, 1000, 0);
    let capped = |deadline| Conditions {
        caps: BTreeMap::from([("a".to_owned(), NonZeroU32::MIN)]),
        ..by(Some(deadline), 0)
    };
    let timetable = schedule(&plan, &observed, &costs, &capped(5000)).expect("a timetable");
    assert_eq!(timetable.verdict(), &Verdict::Met { slack: 1000 });
    assert_eq!(most_at_once(&hops(&plan, &timetable, &[0, 1, 2, 3])), 1);
    assert_eq!(timetable.bound(), 4000);
    let timetable = schedule(&plan, &observed, &costs, &capped(3500)).expect("a timetable");
    assert_eq!(
        timetable.verdict(),
        &Verdict::Short(Shortage {
            overrun: Some(500),
            conflict: vec![Constraint::Deadline, Constraint::Cap("a".to_owned())],
            blocking: Vec::new(),
        })
    );
}

/// Verifies: REQ-MIGRATIONS-68. Technique: partition. Oracle: specification.
#[test]
fn an_exclusive_pass_its_site_s_cap_never_lets_out_cannot_be_planned() {
    // An exclusive pass of both machines at `a`, capped at one: no moment
    // ever lets them out together, deadline or none.
    let (observed, modules) = pair(rules(Skipping::Free, Mixed::None), vec![]);
    let plan = plan(&observed, &modules);
    let costs = costs(0..2, 1000, 0);
    for deadline in [None, Some(100_000)] {
        let refused = schedule(
            &plan,
            &observed,
            &costs,
            &Conditions {
                caps: BTreeMap::from([("a".to_owned(), NonZeroU32::MIN)]),
                ..by(deadline, 0)
            },
        )
        .expect_err("never together");
        assert_eq!(
            refused,
            Unplannable::Refused {
                units: vec![Unit(0), Unit(1)],
                refused: vec![Constraint::Cap("a".to_owned())],
            }
        );
        assert_eq!(
            refused.to_string(),
            "u0, u1 can never leave together: the cap of the site a refuses them with nothing \
             else out"
        );
    }
    assert_eq!(
        [
            Constraint::Deadline,
            Constraint::Budget(Group(0)),
            Constraint::Window(Unit(1)),
        ]
        .map(|constraint| constraint.to_string()),
        ["the deadline", "the budget of g0", "the windows of u1"]
    );
}

/// Verifies: REQ-MIGRATIONS-65. Technique: boundary. Oracle: specification.
#[test]
fn every_window_says_whether_its_groups_tolerate_one_more_failure() {
    // An etcd of five: one out, one more failure tolerated; the trial is
    // in the window the plan states.
    let observed = fleet(Need::Etcd, 5, 5);
    let modules = modules();
    let plan = plan(&observed, &modules);
    let costs = costs(0..5, 1080, 0);
    let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
    assert_eq!(
        timetable.margins()[0],
        Margin {
            unit: Unit(0),
            group: Group(0),
            out: 1,
            tolerates_another: true,
            window: Estimate::new(540, 1080, Source::Rehearsal).expect("a range"),
            span: Span {
                start: Moment::from_seconds(0),
                end: Moment::from_seconds(1080)
            },
        }
    );
    assert_eq!(timetable.margins().len(), 5);
    // A unit of no group states none.
    let observed = fleet(Need::Etcd, 2, 0);
    let timetable =
        schedule(&plan_of(&observed), &observed, &costs, &by(None, 0)).expect("a timetable");
    assert_eq!(timetable.margins(), []);
}

/// The plan of `observed` under [`modules`].
fn plan_of(observed: &Observed) -> Plan {
    plan(observed, &modules())
}

/// Verifies: REQ-MIGRATIONS-69. Technique: partition. Oracle: specification
/// (decision 0078: a staged manifest expired at its window's start is
/// pushed again first).
#[test]
fn an_expired_staged_manifest_is_pushed_again_and_one_still_valid_is_not() {
    let observed = fleet(Need::Etcd, 2, 0);
    let plan = plan_of(&observed);
    let costs = costs(0..2, 1000, 0);
    let conditions = Conditions {
        staged: BTreeMap::from([
            (Unit(0), Moment::from_seconds(9000)),
            (Unit(1), Moment::from_seconds(9001)),
            (Unit(7), Moment::from_seconds(0)),
        ]),
        ..by(Some(10_000), 0)
    };
    let timetable = schedule(&plan, &observed, &costs, &conditions).expect("a timetable");
    // Both windows from 9000; the staged manifest expiring at 9000 is
    // expired at the window's start (decision 0078), the other not; a unit
    // the plan does not move is neither.
    assert_eq!(
        hops(&plan, &timetable, &[0, 1]),
        [(9000, 10_000), (9000, 10_000)]
    );
    assert_eq!(timetable.repush(), [Unit(0)]);
}

/// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-66. Technique: partition. Oracle: specification.
#[test]
fn an_exclusive_pass_is_one_outage_from_its_stop_to_its_start() {
    // Mixed none: both replicas stopped, moved together, started again.
    let (observed, modules) = pair(rules(Skipping::Free, Mixed::None), vec![]);
    let plan = plan(&observed, &modules);
    let costs = costs(0..2, 1000, 0);
    let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
    let place = |act: Act| {
        plan.instances()
            .iter()
            .position(|instance| instance.act == act)
            .expect("in the plan")
    };
    let (stop, start) = (place(Act::Stop), place(Act::Start));
    // By hand: the stop up to its isolation's 300 s, both hops at once
    // after it, the start up to its rejoining's 300 s.
    assert_eq!(
        timetable.spans()[stop],
        Span {
            start: Moment::from_seconds(0),
            end: Moment::from_seconds(300)
        }
    );
    assert_eq!(hops(&plan, &timetable, &[0, 1]), [(300, 1300), (300, 1300)]);
    assert_eq!(timetable.spans()[start].end, Moment::from_seconds(1600));
    let impact = impacts(&plan, &timetable, &observed, Declared::new(&modules))
        .of(&Service::Group(Group(0)));
    assert_eq!(impact.class, ImpactClass::Outage);
    assert_eq!(impact.outages, 1);
    // From the stop to the start: at least the longest hop's 500 s, the
    // stop and start measured by nothing; at most the 1600 s laid.
    assert_eq!(impact.estimate, Estimate::new(500, 1600, Source::Declared));
}

/// Verifies: REQ-MIGRATIONS-67. Technique: metamorphic. Oracle: specification.
#[test]
fn the_fleet_handed_in_another_order_gives_the_same_timetable() {
    let replicas = Need::Replicas {
        minimum_capacity: Proportion::thousandths(500).expect("a share"),
    };
    let observed = fleet(replicas, 6, 4);
    let costs = costs(0..6, 700, 50);
    let conditions = by(Some(50_000), 1000);
    let timetable =
        schedule(&plan_of(&observed), &observed, &costs, &conditions).expect("a timetable");
    let mut reordered = observed.clone();
    reordered.machines.reverse();
    reordered.groups[0].members.reverse();
    let again =
        schedule(&plan_of(&reordered), &reordered, &costs, &conditions).expect("a timetable");
    assert_eq!(timetable, again);
}

/// Each hold of `plan` laid as `timetable`: the units out, from when to
/// when -- a hop's unit for its span, an exclusive pass's members from its
/// stop's start to its start's end -- and the group a pass stops whole.
type Held = (Vec<Unit>, u64, u64, Option<Subject>);

/// The holds of `plan` laid as `timetable`.
fn holds(plan: &Plan, timetable: &Timetable) -> Vec<Held> {
    let spans = timetable.spans();
    let mut held = Vec::new();
    let mut inside = BTreeSet::new();
    for (stop, instance) in plan.instances().iter().enumerate() {
        if instance.act != Act::Stop {
            continue;
        }
        let members: Vec<usize> = plan
            .edges()
            .iter()
            .filter(|&&(_, earlier, _)| earlier == stop)
            .map(|&(later, ..)| later)
            .filter(|&later| matches!(plan.instances()[later].act, Act::Hop { .. }))
            .collect();
        let end = plan
            .instances()
            .iter()
            .position(|other| {
                other.act == Act::Start
                    && other.stage == instance.stage
                    && other.subject == instance.subject
            })
            .map_or(spans[stop].end, |start| spans[start].end);
        let units = members
            .iter()
            .filter_map(|&at| match plan.instances()[at].subject {
                Subject::Unit(unit) => Some(unit),
                _ => None,
            })
            .collect();
        inside.extend(members);
        held.push((
            units,
            spans[stop].start.seconds(),
            end.seconds(),
            Some(instance.subject.clone()),
        ));
    }
    for (place, instance) in plan.instances().iter().enumerate() {
        if let (Act::Hop { .. }, Subject::Unit(unit)) = (&instance.act, &instance.subject)
            && !inside.contains(&place)
        {
            held.push((
                vec![*unit],
                spans[place].start.seconds(),
                spans[place].end.seconds(),
                None,
            ));
        }
    }
    held
}

/// Oracle §2.6 and Q-607, the budget first, over `plan` laid as
/// `timetable`: [`budgets_kept_by`] its holds.
fn budgets_kept(
    observed: &Observed,
    plan: &Plan,
    timetable: &Timetable,
    spared: &BTreeSet<Group>,
) -> Result<(), TestCaseError> {
    budgets_kept_by(&observed.groups, &holds(plan, timetable), spared)
}

/// Oracle §2.6 and Q-607, the budget first: at every moment a hold of
/// `held` begins, each group of `groups` but those of `spared` has no more
/// members out than the budget §2.6's need gives it -- a member counted
/// once whichever holds keep it out. Its own exclusive pass is the plan's
/// outage, beyond the budget: while it runs, the moment is spared only
/// where every member out is one the group's running passes stop
/// themselves.
fn budgets_kept_by(
    groups: &[Consistency],
    held: &[Held],
    spared: &BTreeSet<Group>,
) -> Result<(), TestCaseError> {
    for group in groups.iter().filter(|group| !spared.contains(&group.group)) {
        let members: BTreeSet<Unit> = group.members.iter().copied().collect();
        let count = u32::try_from(members.len()).expect("a count");
        let budget = derive(group.need.kind(), count, group.need.of(count));
        let own = Some(Subject::Group(group.group));
        for &(_, at, ..) in held {
            let running = |&&(_, start, end, _): &&Held| start <= at && at < end;
            let out: BTreeSet<Unit> = held
                .iter()
                .filter(running)
                .flat_map(|(units, ..)| units.iter().copied())
                .filter(|unit| members.contains(unit))
                .collect();
            let passing: BTreeSet<Unit> = held
                .iter()
                .filter(running)
                .filter(|(.., stops)| *stops == own)
                .flat_map(|(units, ..)| units.iter().copied())
                .collect();
            prop_assert!(
                u32::try_from(out.len()).expect("a count") <= budget || out.is_subset(&passing),
                "{:?} out of {:?} at {at}, budget {budget}, its pass stopping {:?}",
                out,
                group.group,
                passing
            );
        }
    }
    Ok(())
}

/// The units each exclusive pass of `plan` stops.
fn passes(plan: &Plan) -> Vec<Vec<Unit>> {
    plan.instances()
        .iter()
        .enumerate()
        .filter(|(_, instance)| instance.act == Act::Stop)
        .map(|(stop, _)| {
            plan.edges()
                .iter()
                .filter(|&&(_, earlier, _)| earlier == stop)
                .filter_map(|&(later, ..)| match plan.instances()[later] {
                    Instance {
                        act: Act::Hop { .. },
                        subject: Subject::Unit(unit),
                        ..
                    } => Some(unit),
                    _ => None,
                })
                .collect()
        })
        .collect()
}

/// The plan of `observed` to `target` laid under `conditions`: where the
/// budgets refuse units with nothing else out, the plan composed again
/// with the groups that refuse accepted as outages -- each, by §2.6, a
/// group an exclusive pass takes more members of than its budget lets out.
fn laid(
    observed: &Observed,
    target: &Target<'_>,
    declared: Declared<'_>,
    costs: &Costs,
    conditions: &Conditions,
) -> Result<(Plan, Timetable), TestCaseError> {
    let mut accepted = BTreeSet::new();
    for _ in 0..=observed.groups.len() {
        let target = Target {
            accepted: accepted.clone(),
            ..target.clone()
        };
        let plan = compose(observed, &target, declared).map_err(|refusal| {
            TestCaseError::fail(format!("composed once: {}", atomos_error::said(&refusal)))
        })?;
        let refused = match schedule(&plan, observed, costs, conditions) {
            Ok(timetable) => return Ok((plan, timetable)),
            Err(Unplannable::Refused { refused, .. }) => refused,
            Err(other) => return Err(TestCaseError::fail(other.to_string())),
        };
        let passes = passes(&plan);
        for constraint in refused {
            let Constraint::Budget(group) = constraint else {
                return Err(TestCaseError::fail(format!("{constraint} with no cap")));
            };
            let consistency = observed
                .groups
                .iter()
                .find(|consistency| consistency.group == group)
                .expect("an observed group");
            let count = u32::try_from(consistency.members.len()).expect("a count");
            let budget = derive(consistency.need.kind(), count, consistency.need.of(count));
            let beyond = passes.iter().any(|units| {
                let members = units
                    .iter()
                    .filter(|unit| consistency.members.contains(unit))
                    .count();
                u32::try_from(members).expect("a count") > budget
            });
            prop_assert!(beyond, "{group} refuses no pass beyond its budget {budget}");
            accepted.insert(group);
        }
    }
    Err(TestCaseError::fail(
        "refused with every refusing group accepted",
    ))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-67, REQ-MIGRATIONS-68. Technique: property. Oracle: specification.
    #[test]
    fn no_schedule_exceeds_a_budget_and_a_met_deadline_is_met_within_its_repairs(
        observed in any_fleet(),
        mixed in prop_oneof![Just(Mixed::n_minus(1)), Just(Mixed::None)],
        deadline in proptest::option::of(0..20_000u64),
        reserve in 0..2000u64,
        window in 1..1500u64,
        repair in 0..500u64,
    ) {
        let modules = chain(mixed);
        if compose(&observed, &ladder(), Declared::new(&modules)).is_err() {
            return Ok(());
        }
        let costs = (0..6).fold(Costs::declared(LIMITS, Declared::new(&modules)), |costs, unit| {
            costs
                .with_window(Unit(unit), Estimate::new(window / 2, window, Source::Rehearsal).expect("a range"))
                .with_repair(Unit(unit), Estimate::new(0, repair, Source::Ledger).expect("a range"))
        });
        let conditions = by(deadline, reserve);
        let (plan, timetable) = laid(&observed, &ladder(), Declared::new(&modules), &costs, &conditions)?;
        budgets_kept(&observed, &plan, &timetable, &plan.accepted())?;
        let held = holds(&plan, &timetable);
        match timetable.verdict() {
            // Oracle Q-607: a slack not negative meets the deadline, each
            // unit back by the deadline less the reserve and its repair.
            Verdict::Met { slack } => {
                let end = deadline.expect("a deadline").saturating_sub(reserve);
                for (_, start, finish, _) in &held {
                    prop_assert!(finish + repair <= end, "{finish} and {repair} past {end}");
                    prop_assert!(*start >= *slack);
                }
                // Oracle: the bound is a lower bound of the run laid back,
                // whose makespan is what the slack leaves before the end.
                let makespan = end - slack;
                prop_assert!(timetable.bound() <= makespan);
                prop_assert_eq!(timetable.gap(), makespan - timetable.bound());
            }
            Verdict::Short(shortage) => {
                let deadline = deadline.expect("a deadline");
                prop_assert_eq!(shortage.conflict.first(), Some(&Constraint::Deadline));
                prop_assert!(shortage.overrun.is_none_or(|overrun| overrun > 0));
                // Oracle Q-607, exactly when the slack is negative: the
                // deadline moved on by the overrun is met with nothing to
                // spare, one second less still short.
                if let Some(overrun) = shortage.overrun
                    && deadline >= reserve
                {
                    let moved = |deadline| Conditions {
                        deadline: Some(Moment::from_seconds(deadline)),
                        ..conditions.clone()
                    };
                    let met = schedule(&plan, &observed, &costs, &moved(deadline + overrun))
                        .expect("planned before");
                    prop_assert_eq!(met.verdict(), &Verdict::Met { slack: 0 });
                    let short = schedule(&plan, &observed, &costs, &moved(deadline + overrun - 1))
                        .expect("planned before");
                    prop_assert!(matches!(short.verdict(), Verdict::Short(_)));
                }
            }
            Verdict::Shortest => prop_assert!(deadline.is_none()),
        }
        if !matches!(timetable.verdict(), Verdict::Met { .. }) {
            // Laid from now: the bound is a lower bound of its makespan.
            let makespan = timetable
                .spans()
                .iter()
                .map(|span| span.end.seconds())
                .max()
                .unwrap_or(0);
            prop_assert!(timetable.bound() <= makespan);
            prop_assert_eq!(timetable.gap(), makespan - timetable.bound());
        }
        // Determinism: the fleet handed in reverse gives the same.
        let mut reversed = observed.clone();
        reversed.machines.reverse();
        reversed.groups.reverse();
        let again = compose(&reversed, &Target { accepted: plan.accepted(), ..ladder() }, Declared::new(&modules)).expect("a plan");
        prop_assert_eq!(&schedule(&again, &reversed, &costs, &conditions).expect("no window"), &timetable);
    }
}

/// Verifies: REQ-MIGRATIONS-66. Technique: partition. Oracle: specification.
#[test]
fn a_single_instance_s_window_is_its_pause_and_a_replicated_service_s_is_invisible() {
    // A database cluster of one: its window is its pause, bounded by the
    // window's range; five replicas lose nothing.
    let single = fleet(Need::DatabaseCluster, 1, 1);
    let modules = modules();
    let plan = plan(&single, &modules);
    let costs = costs(0..5, 1000, 0);
    let timetable = schedule(&plan, &single, &costs, &by(None, 0)).expect("a timetable");
    let impact =
        impacts(&plan, &timetable, &single, Declared::new(&modules)).of(&Service::Group(Group(0)));
    assert_eq!(
        impact,
        Impact {
            class: ImpactClass::Pause,
            estimate: Estimate::new(500, 1000, Source::Rehearsal),
            outages: 0,
        }
    );
    let replicas = fleet(
        Need::Replicas {
            minimum_capacity: Proportion::NONE,
        },
        5,
        5,
    );
    let plan = plan_of(&replicas);
    let timetable = schedule(&plan, &replicas, &costs, &by(None, 0)).expect("a timetable");
    let impacts = impacts(&plan, &timetable, &replicas, Declared::new(&modules));
    assert_eq!(impacts.of(&Service::Group(Group(0))), Impact::INVISIBLE);
    assert_eq!(
        impacts.of(&Service::Application("wiki".to_owned())),
        Impact::INVISIBLE
    );
    assert_eq!(impacts.iter().count(), 1);
}

/// Verifies: REQ-MIGRATIONS-66. Technique: partition. Oracle: specification.
#[test]
fn a_migration_s_impact_is_its_declared_class_and_range_and_an_application_s_its_strategy_s() {
    // Two replicas expanding as a pause the module models at 1 to 30 s;
    // two foreign applications, one a stop of all, an outage.
    let (observed, modules) = pair(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![expand(1, 2, "widen")],
    );
    let changed = crate::planner::Target {
        changes: ladder().changes,
        ..target(vec![release("v1", 1), release("v2", 2)])
    };
    let plan = compose(&observed, &changed, Declared::new(&modules)).expect("a plan");
    let costs = Costs::declared(LIMITS, Declared::new(&modules));
    let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
    let impacts = impacts(&plan, &timetable, &observed, Declared::new(&modules));
    assert_eq!(
        impacts.of(&Service::Group(Group(0))),
        Impact {
            class: ImpactClass::Pause,
            estimate: Estimate::new(1, 30, Source::Modelled),
            outages: 0,
        }
    );
    let chat = impacts.of(&Service::Application("chat".to_owned()));
    assert_eq!((chat.class, chat.outages), (ImpactClass::Outage, 1));
    // The replacement's range: up to the admission's limit, declared.
    assert_eq!(chat.estimate, Some(Estimate::declared(1800)));
    let wiki = impacts.of(&Service::Application("wiki".to_owned()));
    let declared_class = plan
        .instances()
        .iter()
        .find(|instance| instance.subject == Subject::Application("wiki".to_owned()))
        .and_then(|instance| instance.impact);
    assert_eq!(
        Some(wiki.class),
        declared_class
            .filter(|class| *class != ImpactClass::Invisible)
            .or(Some(wiki.class))
    );
    assert_eq!(impacts.iter().count(), 3);
    // The expand's run: up to its one step's limit, ten minutes.
    let expand = plan
        .instances()
        .iter()
        .position(|instance| matches!(instance.act, Act::Expand(_)))
        .expect("an expand");
    assert_eq!(timetable.estimates()[expand], Estimate::declared(600));
}

/// Verifies: REQ-MIGRATIONS-66. Technique: partition. Oracle: specification.
#[test]
fn a_conversion_is_its_own_outage_and_an_invisible_migration_adds_none() {
    let impact = |mixed: Mixed, declaration: Declaration| {
        let (observed, modules) = pair(rules(Skipping::Free, mixed), vec![declaration]);
        let plan = compose(
            &observed,
            &target(vec![release("v1", 1), release("v2", 2)]),
            Declared::new(&modules),
        )
        .expect("a plan");
        assert!(
            plan.instances()
                .iter()
                .any(|instance| matches!(instance.act, Act::Expand(_) | Act::Convert(_))),
            "the migration is planned: {}",
            plan.canonical()
        );
        let costs = Costs::declared(LIMITS, Declared::new(&modules));
        let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
        impacts(&plan, &timetable, &observed, Declared::new(&modules)).of(&Service::Group(Group(0)))
    };
    // A conversion runs on its own, after the pass and the finalisation:
    // its declared outage, 1 to 30 s, beside the pass's from its stop to
    // its start -- two outages, the pass's the longer.
    let alone = impact(Mixed::n_minus(1), convert(1, 2, "rewrite"));
    assert_eq!(
        alone,
        Impact {
            class: ImpactClass::Outage,
            estimate: Estimate::new(1, 30, Source::Modelled),
            outages: 1,
        }
    );
    let passed = impact(Mixed::None, convert(1, 2, "rewrite"));
    assert_eq!((passed.class, passed.outages), (ImpactClass::Outage, 2));
    assert_eq!(passed.estimate, Estimate::new(0, 2400, Source::Declared));
    let invisible = Declaration {
        impact: DeclaredImpact::Invisible {
            claim: Name::new("widen-under-load"),
        },
        // Proven under load: a scope another member serves beside.
        scope: Scope::Group {
            kind: GroupKind::Replicas,
            members: NonZeroU32::MIN.saturating_add(1),
        },
        ..expand(1, 2, "widen")
    };
    assert_eq!(impact(Mixed::n_minus(1), invisible), Impact::INVISIBLE);
    // The held members are read from the hops' subjects.
    assert_eq!(Subject::Unit(Unit(3)).unit(), Some(Unit(3)));
    assert_eq!(Subject::Group(Group(0)).unit(), None);
}

/// Verifies: REQ-MIGRATIONS-66, REQ-MIGRATIONS-67. Technique: partition. Oracle: specification.
#[test]
fn a_migration_s_run_is_measured_declared_or_up_to_the_admission_s_limit() {
    let (observed, modules) = pair(
        rules(Skipping::Free, Mixed::n_minus(1)),
        vec![expand(1, 2, "widen")],
    );
    let plan = compose(
        &observed,
        &target(vec![release("v1", 1), release("v2", 2)]),
        Declared::new(&modules),
    )
    .expect("a plan");
    let expand = plan
        .instances()
        .iter()
        .find(|instance| matches!(instance.act, Act::Expand(_)))
        .expect("an expand");
    let Act::Expand(migration) = expand.act.clone() else {
        unreachable!("found as an expand")
    };
    // Declared: its one step's ten minutes.
    let declared = Costs::declared(LIMITS, Declared::new(&modules));
    assert_eq!(declared.of(expand), Estimate::declared(600));
    // A wave's start takes nothing: it orders, it waits for nothing.
    let wave = Instance {
        stage: expand.stage.clone(),
        subject: Subject::Fleet,
        act: Act::Wave,
        impact: None,
        irreversible: false,
    };
    assert_eq!(declared.of(&wave), Estimate::declared(0));
    // Nothing measured of a unit: its window up to its isolation, hop,
    // trial and rejoining, its repair up to the repair's limit.
    assert_eq!(declared.window(Unit(0)), Estimate::declared(1800));
    assert_eq!(declared.repair(Unit(0)), Estimate::declared(1200));
    // Measured in the rehearsal: what was measured.
    let rehearsed = Estimate::measured([40, 25, 70], Source::Rehearsal).expect("samples");
    assert_eq!(
        declared.with_migration(migration, rehearsed).of(expand),
        Estimate::new(25, 70, Source::Rehearsal).expect("a range")
    );
    // Declared by no module the costs know: up to the admission's limit.
    let unknown = BTreeMap::new();
    let none = Costs::declared(LIMITS, Declared::new(&unknown));
    assert_eq!(none.of(expand), Estimate::declared(1800));
    // A module's measured model rests on the claim that measured it.
    let claim = Name::new("widen-under-load");
    let model = CostModel::new(5, 9, Basis::Measured { claim });
    assert_eq!(
        Estimate::of(model),
        Estimate::new(5, 9, Source::Stage3 { claim }).expect("a range")
    );
    assert_eq!(Estimate::new(9, 5, Source::Rehearsal), None);
}

/// Verifies: REQ-MIGRATIONS-66, REQ-MIGRATIONS-71. Technique: partition. Oracle: specification.
#[test]
fn a_machine_s_own_ledger_measures_its_isolated_windows() {
    // Two blessed hops isolated for 900 s and 1500 s; one never said to
    // leave service and one still open are no window.
    use atomos_machine_ledger::{Ended, Hop, Version};
    let hop = |isolated, ended| Hop {
        version: Version::new("v2").expect("a version"),
        manifest: [0; 32],
        written: 0,
        isolated,
        trial: Some(1),
        ended,
        conversions: Vec::new(),
    };
    let hops = [
        hop(Some(100), Ended::Blessed(1000)),
        hop(Some(200), Ended::Blessed(1700)),
        hop(None, Ended::Blessed(5)),
        hop(Some(1), Ended::Open),
    ];
    assert_eq!(
        Estimate::isolated(&hops),
        Estimate::new(900, 1500, Source::Ledger)
    );
    assert_eq!(Estimate::isolated(&hops[2..]), None);
}

/// The dependency-model lab's 20-unit instance (roadmap M3.109;
/// `research/dependency-model-lab/results/sched-small.json`, its
/// generator `core/src/sched.rs`): each unit's duration, its repair
/// time, and the resources it holds one of while it runs.
const LAB_UNITS: [(u64, u64, &[u32]); 20] = [
    (347, 240, &[2, 3, 2301]),
    (683, 507, &[2, 2301]),
    (448, 702, &[2, 2301]),
    (454, 207, &[7, 2301]),
    (925, 732, &[7, 2301]),
    (1141, 134, &[842, 876, 1967, 2112, 2301]),
    (666, 188, &[696, 1162, 1824, 2301]),
    (247, 332, &[882, 1266, 1613, 1972, 2101, 2301]),
    (1489, 373, &[378, 1449, 1563, 2301]),
    (
        986,
        153,
        &[225, 289, 421, 838, 1162, 1324, 1523, 1816, 2301],
    ),
    (921, 284, &[319, 356, 421, 651, 701, 933, 1322, 2301]),
    (406, 297, &[31, 67, 103, 115, 139, 161, 165, 169, 181, 2301]),
    (1105, 176, &[103, 145, 161, 165, 177, 2301]),
    (278, 294, &[923, 1523, 2301]),
    (385, 60, &[1266, 1473, 1551, 1559, 2301]),
    (451, 269, &[31, 2301]),
    (302, 262, &[923, 2301]),
    (553, 613, &[13, 2301]),
    (1395, 220, &[61, 2301]),
    (1357, 357, &[127, 2301]),
];

/// What there is of each resource the instance's units hold.
const LAB_CAPS: [(u32, u32); 50] = [
    (2, 1),
    (3, 2),
    (7, 1),
    (13, 1),
    (31, 1),
    (61, 2),
    (67, 1),
    (103, 2),
    (115, 1),
    (127, 2),
    (139, 1),
    (145, 2),
    (161, 4),
    (165, 4),
    (169, 4),
    (177, 4),
    (181, 4),
    (225, 1),
    (289, 1),
    (319, 1),
    (356, 1),
    (378, 7),
    (421, 6),
    (651, 2),
    (696, 2),
    (701, 1),
    (838, 7),
    (842, 6),
    (876, 1),
    (882, 2),
    (923, 1),
    (933, 6),
    (1162, 8),
    (1266, 7),
    (1322, 2),
    (1324, 2),
    (1449, 2),
    (1473, 1),
    (1523, 8),
    (1551, 7),
    (1559, 2),
    (1563, 7),
    (1613, 1),
    (1816, 1),
    (1824, 10),
    (1967, 10),
    (1972, 1),
    (2101, 2),
    (2112, 2),
    (2301, 12),
];

/// The instance's site resource: every unit holds one of it.
const LAB_SITE: u32 = 2301;

/// Each unit, by its place, before another.
const LAB_ORDER: [(usize, usize); 58] = [
    (0, 3),
    (0, 4),
    (0, 5),
    (0, 6),
    (0, 7),
    (0, 8),
    (0, 9),
    (0, 10),
    (0, 11),
    (0, 12),
    (0, 13),
    (0, 14),
    (1, 3),
    (1, 4),
    (1, 5),
    (1, 6),
    (1, 7),
    (1, 8),
    (1, 9),
    (1, 10),
    (1, 11),
    (1, 12),
    (1, 13),
    (1, 14),
    (2, 3),
    (2, 4),
    (2, 5),
    (2, 6),
    (2, 7),
    (2, 8),
    (2, 9),
    (2, 10),
    (2, 11),
    (2, 12),
    (2, 13),
    (2, 14),
    (3, 5),
    (3, 6),
    (3, 7),
    (3, 8),
    (3, 9),
    (3, 10),
    (3, 11),
    (3, 12),
    (3, 13),
    (3, 14),
    (4, 5),
    (4, 6),
    (4, 7),
    (4, 8),
    (4, 9),
    (4, 10),
    (4, 11),
    (4, 12),
    (4, 13),
    (4, 14),
    (15, 11),
    (16, 13),
];

/// The instance's deadline and the reserve held back before it, in
/// seconds.
const LAB_DEADLINE: u64 = 8181;
/// The reserve held back before the deadline.
const LAB_RESERVE: u64 = 1800;
/// CP-SAT's optimal makespan of the instance, proven (the lab's
/// `results/cpsat.txt`: OPTIMAL, bound equal, 12 of 12 runs).
const LAB_OPTIMAL_MAKESPAN: u64 = 4346;
/// CP-SAT's optimal sum, over the units, of what each ends before its
/// latest end laid back from the deadline (the same runs).
const LAB_OPTIMAL_SLACK: u64 = 13_399;
/// The lab's lower bound of the makespan: the critical path and each
/// resource's work over what there is of it (`lb` in the instance).
const LAB_BOUND: u64 = 3097;
/// The list heuristic's distance above the lower bound the lab accepted,
/// in hundredths of a percent, on its 2,500-unit instance: 20,993 s
/// against a proven 20,864 s, 0.62 % (CP-SAT's best 20,899 s).
const LAB_ACCEPTED_GAP: u64 = 62;

/// The lab's instance as the schedule reads it: its edges, its budgets and
/// its site's cap.
type Lab = (
    Vec<(usize, usize, Reason)>,
    Redundancy,
    BTreeMap<String, NonZeroU32>,
);

/// The instance laid as the schedule lays a plan: each unit one hold of a
/// unit of its own at one site, the site resource that site's cap, each
/// other resource a group whose budget is what there is of it -- made by
/// the structure function from members that never move beside the
/// units, never by hand.
fn lab() -> Lab {
    let edges = LAB_ORDER
        .iter()
        .map(|&(earlier, later)| (later, earlier, Reason::NextPass))
        .collect();
    let mut groups = Vec::new();
    for &(resource, cap) in &LAB_CAPS {
        if resource == LAB_SITE {
            continue;
        }
        let mut members: Vec<Unit> = (0..LAB_UNITS.len())
            .filter(|&place| LAB_UNITS[place].2.contains(&resource))
            .map(|place| Unit(u32::try_from(place).expect("a place")))
            .collect();
        // Budget = members - needed - 1: enough members that one is needed.
        let count = members.len().max(usize::try_from(cap).expect("a cap") + 2);
        for spare in members.len()..count {
            members.push(Unit(
                10_000 + resource * 16 + u32::try_from(spare).expect("a spare"),
            ));
        }
        let count = u32::try_from(count).expect("a count");
        let needed = count - cap - 1;
        let thousandths =
            u16::try_from(u64::from(needed) * 1000 / u64::from(count)).expect("a share");
        groups.push(Consistency {
            group: Group(resource),
            need: Need::Replicas {
                minimum_capacity: Proportion::thousandths(thousandths).expect("a share"),
            },
            component: crate::planner::tests::STORE,
            members,
            effective: atomos_modulekit::migration::names::Generation::of(&[1]),
            primary: None,
        });
    }
    let redundancy = Redundancy::of(&groups, &BTreeSet::new());
    for &(resource, cap) in &LAB_CAPS {
        if resource != LAB_SITE {
            assert_eq!(redundancy.budget(Group(resource)), Some(cap), "{resource}");
        }
    }
    let site = LAB_CAPS
        .iter()
        .find(|&&(resource, _)| resource == LAB_SITE)
        .map(|&(_, cap)| NonZeroU32::new(cap).expect("a cap"))
        .expect("the site");
    (edges, redundancy, BTreeMap::from([("d".to_owned(), site)]))
}

/// `spans` keep the instance's order, and no moment has more of a resource
/// held than there is of it.
fn lab_feasible(spans: &[(u64, u64)]) {
    for &(earlier, later) in &LAB_ORDER {
        assert!(
            spans[earlier].1 <= spans[later].0,
            "{earlier} before {later}"
        );
    }
    for &(resource, cap) in &LAB_CAPS {
        for &(moment, _) in spans {
            let held = (0..LAB_UNITS.len())
                .filter(|&place| LAB_UNITS[place].2.contains(&resource))
                .filter(|&place| spans[place].0 <= moment && moment < spans[place].1)
                .count();
            assert!(
                held <= usize::try_from(cap).expect("a cap"),
                "{resource} at {moment}"
            );
        }
    }
}

/// The list core the schedule runs, laid over the lab's instance directly:
/// its units, orders and resources as holds, edges, budgets and a cap.
fn lab_laid(edges: &[(usize, usize, Reason)]) -> Laid<'_> {
    let units = (0..LAB_UNITS.len())
        .map(|place| Unit(u32::try_from(place).expect("a place")))
        .collect::<Vec<_>>();
    Laid {
        edges,
        durations: LAB_UNITS.iter().map(|unit| unit.0).collect(),
        units: units.iter().map(|&unit| BTreeSet::from([unit])).collect(),
        holds: units
            .iter()
            .enumerate()
            .map(|(place, &unit)| Hold {
                open: place,
                close: place,
                units: vec![unit],
                waives: None,
            })
            .collect(),
        sites: units.iter().map(|&unit| (unit, "d".to_owned())).collect(),
    }
}

/// Verifies: REQ-MIGRATIONS-67, REQ-MIGRATIONS-72. Technique: differential. Oracle: reference.
#[test]
fn the_shortest_run_of_the_lab_s_instance_is_feasible_and_cp_sat_s_optimum() {
    let (edges, redundancy, caps) = lab();
    let laid = lab_laid(&edges);
    let rules = Rules {
        redundancy: &redundancy,
        caps: &caps,
        relaxed: BTreeSet::new(),
    };
    let conditions = Conditions {
        caps: caps.clone(),
        ..Conditions::default()
    };
    let (spans, bound, makespan) = laid.forward(&rules, &conditions).expect("laid");
    let spans: Vec<(u64, u64)> = spans
        .iter()
        .map(|span| (span.start.seconds(), span.end.seconds()))
        .collect();
    lab_feasible(&spans);
    // The bound is the lab's own: the critical path and each resource's
    // work over what there is of it -- never above the optimum.
    assert_eq!(bound, LAB_BOUND);
    // No feasible run is shorter than the optimum; the lab's critical-path
    // list reached it, and so does this one.
    assert!(
        makespan * 10_000 <= LAB_OPTIMAL_MAKESPAN * (10_000 + LAB_ACCEPTED_GAP),
        "{makespan}"
    );
    assert_eq!(makespan, LAB_OPTIMAL_MAKESPAN);
}

/// Verifies: REQ-MIGRATIONS-67. Technique: differential. Oracle: reference.
#[test]
fn the_run_back_from_the_lab_s_deadline_is_feasible_and_cp_sat_s_optimum() {
    let (edges, redundancy, caps) = lab();
    let laid = lab_laid(&edges);
    let rules = Rules {
        redundancy: &redundancy,
        caps: &caps,
        relaxed: BTreeSet::new(),
    };
    let conditions = Conditions {
        caps: caps.clone(),
        ..Conditions::default()
    };
    let end = LAB_DEADLINE - LAB_RESERVE;
    let releases: Vec<u64> = LAB_UNITS.iter().map(|unit| unit.1).collect();
    let (spans, bound, makespan, refused) = laid
        .backward(&rules, &conditions, end, &releases)
        .expect("laid");
    assert!(makespan <= end, "{makespan}");
    let spans: Vec<(u64, u64)> = spans
        .iter()
        .map(|span| (span.start.seconds(), span.end.seconds()))
        .collect();
    lab_feasible(&spans);
    let slack: u64 = spans
        .iter()
        .zip(&LAB_UNITS)
        .map(|(&(_, finish), &(_, repair, _))| {
            (end - repair)
                .checked_sub(finish)
                .expect("ends by its latest end")
        })
        .sum();
    // Its resources held units back, as the lab's do.
    assert_eq!(
        refused,
        BTreeSet::from([Constraint::Budget(Group(2)), Constraint::Budget(Group(7))])
    );
    assert!(bound <= makespan, "{bound}");
    // No run back from the deadline leaves less than the optimum; the
    // lab's shortest-first list reached it, and so does this one.
    assert!(slack >= LAB_OPTIMAL_SLACK, "{slack}");
    assert_eq!(slack, LAB_OPTIMAL_SLACK);
}

/// The groups `A` {u0, u1}, `B` {u0, u2} and `C` {u0, u3}, replicas half
/// of which serve: one at a time each.
fn twice_held_groups() -> Redundancy {
    let group = |number: u32, members: [u32; 2]| Consistency {
        group: Group(number),
        need: Need::Replicas {
            minimum_capacity: Proportion::thousandths(500).expect("a share"),
        },
        component: crate::planner::tests::STORE,
        members: members.into_iter().map(Unit).collect(),
        effective: atomos_modulekit::migration::names::Generation::of(&[1]),
        primary: None,
    };
    Redundancy::of(
        &[group(0, [0, 1]), group(1, [0, 2]), group(2, [0, 3])],
        &BTreeSet::new(),
    )
}

/// u0 stopped by the exclusive passes of `A` (its stop at place 0, its
/// start at 2) and of `B` (1 and 3) at once, its one hop at 4 between
/// them, and a hop of u3 at 5 alone, each instance taking `durations`
/// and ordered by `edges`.
fn twice_held(edges: &[(usize, usize, Reason)], durations: [u64; 6]) -> Laid<'_> {
    let pass = |open: usize, close: usize, group: u32| Hold {
        open,
        close,
        units: vec![Unit(0)],
        waives: Some(Group(group)),
    };
    Laid {
        edges,
        durations: durations.to_vec(),
        units: [0, 0, 0, 0, 0, 3]
            .map(|unit| BTreeSet::from([Unit(unit)]))
            .to_vec(),
        holds: vec![
            pass(0, 2, 0),
            pass(1, 3, 1),
            Hold {
                open: 5,
                close: 5,
                units: vec![Unit(3)],
                waives: None,
            },
        ],
        sites: BTreeMap::new(),
    }
}

/// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-67. Technique: boundary. Oracle: specification.
#[test]
fn a_unit_two_passes_stop_is_out_until_the_last_of_them_starts_it_again() {
    // A member of two groups that move in exclusive passes: u0, of A, B
    // and C, is stopped by A's pass and B's at once. A's
    // ends first; u0 is out until B's has ended too, so u3's hop -- C's
    // other member -- waits for it: C keeps one member out at a time.
    let redundancy = twice_held_groups();
    let caps = BTreeMap::new();
    let rules = Rules {
        redundancy: &redundancy,
        caps: &caps,
        relaxed: BTreeSet::new(),
    };
    // From now: both stops at 0, the hop 10..110, A started 110..120, B
    // 110..310; u3's hop waits for A's start and, by C, for B's: 310..360.
    let forward = [
        (4, 0, Reason::Stopped),
        (4, 1, Reason::Stopped),
        (2, 4, Reason::Moved),
        (3, 4, Reason::Moved),
        (5, 2, Reason::NextPass),
    ];
    let laid = twice_held(&forward, [10, 10, 10, 200, 100, 50]);
    let (spans, _, makespan) = laid.forward(&rules, &Conditions::default()).expect("laid");
    let seconds: Vec<(u64, u64)> = spans
        .iter()
        .map(|span| (span.start.seconds(), span.end.seconds()))
        .collect();
    assert_eq!(
        seconds,
        [
            (0, 10),
            (0, 10),
            (110, 120),
            (110, 310),
            (10, 110),
            (310, 360)
        ]
    );
    assert_eq!(makespan, 360);
    // Back from 1000, the mirror: both starts end at 1000, the hop
    // 890..990, A stopped 880..890, B 690..890; u3's hop, before A's stop,
    // ends by B's: 640..690.
    let backward = [
        (4, 0, Reason::Stopped),
        (4, 1, Reason::Stopped),
        (2, 4, Reason::Moved),
        (3, 4, Reason::Moved),
        (0, 5, Reason::NextPass),
    ];
    let laid = twice_held(&backward, [10, 200, 10, 10, 100, 50]);
    let (spans, _, makespan, refused) = laid
        .backward(&rules, &Conditions::default(), 1000, &[0; 6])
        .expect("laid");
    let seconds: Vec<(u64, u64)> = spans
        .iter()
        .map(|span| (span.start.seconds(), span.end.seconds()))
        .collect();
    assert_eq!(
        seconds,
        [
            (880, 890),
            (690, 890),
            (990, 1000),
            (990, 1000),
            (890, 990),
            (640, 690)
        ]
    );
    assert_eq!(makespan, 360);
    assert_eq!(refused, BTreeSet::from([Constraint::Budget(Group(2))]));
}

/// Verifies: REQ-MIGRATIONS-65. Technique: boundary. Oracle: specification.
#[test]
fn a_member_two_passes_stop_counts_once_in_a_window_s_margin() {
    // u3's hop 50..100 inside both passes' 0..120 and 0..310: of C's
    // members u0 and u3 are out -- two, though two holds keep u0 out. u0
    // has a window in each pass, from its stop to its start, with a margin
    // for each of its groups: of A and B it alone is out, of C u3 joins it
    // at 50.
    let edges = [];
    let durations = [10, 10, 10, 10, 100, 50];
    let laid = twice_held(&edges, durations);
    let at = |start: u64, end: u64| Span {
        start: Moment::from_seconds(start),
        end: Moment::from_seconds(end),
    };
    let spans = [
        at(0, 10),
        at(0, 10),
        at(110, 120),
        at(110, 310),
        at(10, 110),
        at(50, 100),
    ];
    let costs = costs([3], 50, 0);
    let estimates = durations.map(Estimate::declared);
    // u0's window in a pass: nothing measured of it, its stop or its start
    // -- from nothing up to the pass's span, by the limits.
    let margin = |unit: u32, group: u32, out: u32, window: Estimate, span: Span| Margin {
        unit: Unit(unit),
        group: Group(group),
        out,
        tolerates_another: false,
        window,
        span,
    };
    let (by_a, by_b) = (Estimate::declared(120), Estimate::declared(310));
    assert_eq!(
        laid.margins(&spans, &twice_held_groups(), &costs, &estimates),
        [
            margin(0, 0, 1, by_a, at(0, 120)),
            margin(0, 0, 1, by_b, at(0, 310)),
            margin(0, 1, 1, by_a, at(0, 120)),
            margin(0, 1, 1, by_b, at(0, 310)),
            margin(0, 2, 2, by_a, at(0, 120)),
            margin(0, 2, 2, by_b, at(0, 310)),
            margin(
                3,
                2,
                2,
                Estimate::new(25, 50, Source::Rehearsal).expect("a range"),
                at(50, 100)
            ),
        ]
    );
}

/// Verifies: REQ-MIGRATIONS-64. Technique: boundary. Oracle: specification.
#[test]
fn the_budget_oracle_catches_a_schedule_held_to_a_budget_one_higher() {
    // The property's oracle is sharp: two replicas, half of which serve,
    // have a budget of one; laid with their outage accepted -- a budget of
    // two, one higher -- both hop at once, which the oracle judging the
    // group by its own budget refuses, naming the group; held to its
    // budget, they hop one after the other and the oracle passes.
    let observed = fleet(
        Need::Replicas {
            minimum_capacity: Proportion::thousandths(500).expect("a share"),
        },
        2,
        2,
    );
    let modules = modules();
    let costs = costs(0..2, 1000, 0);
    let conditions = by(None, 0);
    let kept = plan(&observed, &modules);
    let timetable = schedule(&kept, &observed, &costs, &conditions).expect("a timetable");
    assert_eq!(hops(&kept, &timetable, &[0, 1]), [(0, 1000), (1000, 2000)]);
    assert!(budgets_kept(&observed, &kept, &timetable, &BTreeSet::new()).is_ok());
    let lifted = accepting(&observed, &modules, BTreeSet::from([Group(0)]));
    let timetable = schedule(&lifted, &observed, &costs, &conditions).expect("a timetable");
    assert_eq!(hops(&lifted, &timetable, &[0, 1]), [(0, 1000), (0, 1000)]);
    let Err(TestCaseError::Fail(caught)) =
        budgets_kept(&observed, &lifted, &timetable, &BTreeSet::new())
    else {
        panic!("two out, budget one, passed");
    };
    // prop_assert! says where it failed after its message.
    assert!(
        caught.message().starts_with(
            "{Unit(0), Unit(1)} out of Group(0) at 0, budget 1, its pass stopping {} at "
        ),
        "{}",
        caught.message()
    );
}

/// Verifies: REQ-MIGRATIONS-67. Technique: boundary. Oracle: specification.
#[test]
fn a_hop_two_passes_stop_keeps_the_windows_of_every_unit_either_holds() {
    // u0 a member of A {u0, u1} and B {u0, u2}, every pass exclusive, A's
    // outage accepted so that both passes may hold u0 at once. Only u1 --
    // A's alone -- has windows: 0..1300 and 10,000..20,000. Both stops
    // run 0..300 (isolation's 300 s); u1's hop, 1000 s, fits 300..1300;
    // u0's, 1500 s, runs while A holds u1 out, so it waits for u1's second
    // window: 10,000..11,500. u2's hop, of B alone, has no window to keep.
    let observed = Observed {
        machines: (0..3).map(|unit| machine(unit, "v1", 1, alone())).collect(),
        groups: [(0, [0, 1]), (1, [0, 2])]
            .into_iter()
            .map(|(number, members)| Consistency {
                group: Group(number),
                need: Need::Replicas {
                    minimum_capacity: Proportion::thousandths(500).expect("a share"),
                },
                component: crate::planner::tests::STORE,
                members: members.into_iter().map(Unit).collect(),
                effective: atomos_modulekit::migration::names::Generation::of(&[1]),
                primary: None,
            })
            .collect(),
    };
    let modules = declared(vec![store(rules(Skipping::Free, Mixed::None), vec![])]);
    let plan = accepting(&observed, &modules, BTreeSet::from([Group(0)]));
    let costs = costs(0..3, 1000, 0).with_window(
        Unit(0),
        Estimate::new(750, 1500, Source::Rehearsal).expect("a range"),
    );
    let window = |from: u64, until: u64| Window {
        from: Moment::from_seconds(from),
        until: Moment::from_seconds(until),
    };
    let conditions = Conditions {
        windows: BTreeMap::from([(Unit(1), vec![window(0, 1300), window(10_000, 20_000)])]),
        ..by(None, 0)
    };
    let timetable = schedule(&plan, &observed, &costs, &conditions).expect("a timetable");
    assert_eq!(
        hops(&plan, &timetable, &[0, 1, 2]),
        [(10_000, 11_500), (300, 1300), (300, 1300)]
    );
}

/// The group `G` {u0, u2, u3}, an etcd of three: one out at a time.
fn three_held() -> Consistency {
    crate::planner::tests::group(0, GroupKind::Etcd, 1, &[0, 2, 3])
}

/// Verifies: REQ-MIGRATIONS-64. Technique: boundary. Oracle: specification.
#[test]
fn the_budget_oracle_spares_a_group_s_own_pass_only_for_the_members_it_stops() {
    // G's exclusive pass stops u0 and u2, 0..100: two out, its budget one,
    // the plan's own outage. A planner that lets u3 hop alone meanwhile
    // has all three out, one the pass does not stop: the oracle catches it
    // at u3's start and names the pass's members. Before the pass or after
    // it, u3 alone is within the budget.
    let groups = [three_held()];
    let pass: Held = (
        vec![Unit(0), Unit(2)],
        0,
        100,
        Some(Subject::Group(Group(0))),
    );
    let alone = |start: u64, end: u64| -> Held { (vec![Unit(3)], start, end, None) };
    let none = BTreeSet::new();
    assert!(budgets_kept_by(&groups, std::slice::from_ref(&pass), &none).is_ok());
    assert!(budgets_kept_by(&groups, &[pass.clone(), alone(100, 110)], &none).is_ok());
    let Err(TestCaseError::Fail(caught)) =
        budgets_kept_by(&groups, &[pass.clone(), alone(10, 20)], &none)
    else {
        panic!("u3 out beside G's pass, passed");
    };
    assert!(
        caught.message().starts_with(
            "{Unit(0), Unit(2), Unit(3)} out of Group(0) at 10, budget 1, its pass stopping \
             {Unit(0), Unit(2)} at "
        ),
        "{}",
        caught.message()
    );
    // u3 out first, the pass beginning beside it: caught at the pass's
    // start.
    let late: Held = (vec![Unit(0), Unit(2)], 10, 100, pass.3.clone());
    let Err(TestCaseError::Fail(caught)) = budgets_kept_by(&groups, &[alone(0, 50), late], &none)
    else {
        panic!("G's pass beside u3, passed");
    };
    assert!(
        caught.message().starts_with(
            "{Unit(0), Unit(2), Unit(3)} out of Group(0) at 10, budget 1, its pass stopping \
             {Unit(0), Unit(2)} at "
        ),
        "{}",
        caught.message()
    );
    // An outage the administrators accepted is spared whole.
    assert!(budgets_kept_by(&groups, &[pass, alone(10, 20)], &BTreeSet::from([Group(0)])).is_ok());
}

/// The edges of one exclusive pass laid as [`one_pass`] lays it, of
/// `stopped` members: their hops after its stop, its start after them.
fn pass_edges(stopped: usize) -> Vec<(usize, usize, Reason)> {
    (2..2 + stopped)
        .flat_map(|hop| [(hop, 0, Reason::Stopped), (1, hop, Reason::Moved)])
        .collect()
}

/// One exclusive pass of group 0 and the lone hops of its other members,
/// ordered by `edges`, each instance taking `durations`: its stop at place
/// 0, its start at 1, the hops of `stopped` after them, then the hops of
/// `lone`, one a place.
fn one_pass<'e>(
    edges: &'e [(usize, usize, Reason)],
    stopped: &[Unit],
    lone: &[Unit],
    durations: Vec<u64>,
) -> Laid<'e> {
    let held: BTreeSet<Unit> = stopped.iter().copied().collect();
    let units = std::iter::repeat_n(held, 2 + stopped.len())
        .chain(lone.iter().map(|&unit| BTreeSet::from([unit])))
        .collect();
    let holds = std::iter::once(Hold {
        open: 0,
        close: 1,
        units: stopped.to_vec(),
        waives: Some(Group(0)),
    })
    .chain(lone.iter().enumerate().map(|(at, &unit)| Hold {
        open: 2 + stopped.len() + at,
        close: 2 + stopped.len() + at,
        units: vec![unit],
        waives: None,
    }))
    .collect();
    Laid {
        edges,
        durations,
        units,
        holds,
        sites: BTreeMap::new(),
    }
}

/// The holds of a run of [`one_pass`]'s `laid` as the oracle reads them:
/// the pass from its stop's start to its start's end, each lone hop for
/// its span.
fn one_pass_held(laid: &Laid<'_>, spans: &[Span]) -> Vec<Held> {
    laid.holds
        .iter()
        .map(|hold| {
            (
                hold.units.clone(),
                spans[hold.open].start.seconds(),
                spans[hold.close].end.seconds(),
                hold.waives.map(Subject::Group),
            )
        })
        .collect()
}

/// Each span of `spans` in seconds.
fn seconds_of(spans: &[Span]) -> Vec<(u64, u64)> {
    spans
        .iter()
        .map(|span| (span.start.seconds(), span.end.seconds()))
        .collect()
}

/// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-67. Technique: boundary. Oracle: specification.
#[test]
fn an_exclusive_pass_waits_while_a_member_of_its_group_is_away_on_a_hop_of_its_own() {
    // G's pass stops u0 and u2 (its stop at place 0, its start at 1, their
    // hops at 2 and 3); u3, G's third member, hops alone at 4. The pass is
    // spared G's budget for u0 and u2 alone (REQ-MIGRATIONS-64, the
    // coordinator's ruling of 2026-12-30): while u3 is away it waits.
    let redundancy = Redundancy::of(&[three_held()], &BTreeSet::new());
    let caps = BTreeMap::new();
    let rules = Rules {
        redundancy: &redundancy,
        caps: &caps,
        relaxed: BTreeSet::new(),
    };
    let edges = pass_edges(2);
    let (stopped, lone) = ([Unit(0), Unit(2)], [Unit(3)]);
    // From now, u3's hop of 1000 s the longest way, so first: the pass
    // stops, moves and starts u0 and u2 once it is back, 1000..1120.
    let laid = one_pass(&edges, &stopped, &lone, vec![10, 10, 100, 100, 1000]);
    let (spans, _, makespan) = laid.forward(&rules, &Conditions::default()).expect("laid");
    assert_eq!(
        seconds_of(&spans),
        [
            (1000, 1010),
            (1110, 1120),
            (1010, 1110),
            (1010, 1110),
            (0, 1000)
        ]
    );
    assert_eq!(makespan, 1120);
    // The narrowed oracle passes what the planner laid.
    assert!(
        budgets_kept_by(
            &[three_held()],
            &one_pass_held(&laid, &spans),
            &BTreeSet::new()
        )
        .is_ok()
    );
    // Back from 1000, where the start takes the members out: u3's hop of
    // 5 s, the shortest, first, 995..1000; the start waits for it,
    // 985..995, the hops 885..985, the stop 875..885 -- G's budget what
    // held the start back.
    let laid = one_pass(&edges, &stopped, &lone, vec![10, 10, 100, 100, 5]);
    let (spans, _, makespan, refused) = laid
        .backward(&rules, &Conditions::default(), 1000, &[0; 5])
        .expect("laid");
    assert_eq!(
        seconds_of(&spans),
        [(875, 885), (985, 995), (885, 985), (885, 985), (995, 1000)]
    );
    assert_eq!(makespan, 125);
    assert_eq!(refused, BTreeSet::from([Constraint::Budget(Group(0))]));
    assert!(
        budgets_kept_by(
            &[three_held()],
            &one_pass_held(&laid, &spans),
            &BTreeSet::new()
        )
        .is_ok()
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-67. Technique: property. Oracle: specification.
    #[test]
    fn a_pass_waiting_for_its_group_s_lone_hops_always_ends_both_ways(
        members in 2u32..7,
        stopping in 1usize..7,
        etcd in any::<bool>(),
        durations in proptest::collection::vec(1u64..500, 8),
        orders in proptest::collection::vec(0u8..3, 6),
    ) {
        // An exclusive pass of a group of two to six, an etcd or replicas
        // half of which serve, stopping some of its members, the others
        // hopping alone -- each before the pass, after it or as it may.
        // Laid from now and back from the end, every run ends (no plan is
        // held for ever) and the narrowed oracle passes it.
        let units: Vec<Unit> = (0..members).map(Unit).collect();
        let (stopped, lone) = units.split_at(stopping.min(units.len()));
        let kind = if etcd { GroupKind::Etcd } else { GroupKind::Replicas };
        let group = crate::planner::tests::group(0, kind, 1, &(0..members).collect::<Vec<_>>());
        let redundancy = Redundancy::of(std::slice::from_ref(&group), &BTreeSet::new());
        let caps = BTreeMap::new();
        let rules = Rules { redundancy: &redundancy, caps: &caps, relaxed: BTreeSet::new() };
        let mut edges = pass_edges(stopped.len());
        for (at, order) in orders.iter().take(lone.len()).enumerate() {
            let place = 2 + stopped.len() + at;
            match order {
                1 => edges.push((0, place, Reason::NextPass)),
                2 => edges.push((place, 1, Reason::NextPass)),
                _ => {}
            }
        }
        let places = 2 + units.len();
        let durations = durations[..places].to_vec();
        let end: u64 = durations.iter().sum();
        let laid = one_pass(&edges, stopped, lone, durations);
        let (spans, _, makespan) = laid
            .forward(&rules, &Conditions::default())
            .map_err(|refused| TestCaseError::fail(atomos_error::said(&refused)))?;
        prop_assert!(makespan <= end);
        budgets_kept_by(std::slice::from_ref(&group), &one_pass_held(&laid, &spans), &BTreeSet::new())?;
        let (spans, _, makespan, _) = laid
            .backward(&rules, &Conditions::default(), end, &vec![0; places])
            .map_err(|refused| TestCaseError::fail(atomos_error::said(&refused)))?;
        prop_assert!(makespan <= end);
        budgets_kept_by(std::slice::from_ref(&group), &one_pass_held(&laid, &spans), &BTreeSet::new())?;
    }
}

/// Verifies: REQ-MIGRATIONS-65, REQ-MIGRATIONS-66. Technique: partition. Oracle: specification.
#[test]
fn a_unit_moved_inside_an_exclusive_pass_has_a_margin_for_every_group_of_its() {
    // G {u0, u1}, mixed none, moves in one exclusive pass: the stop 0..300,
    // both hops 300..1300, the start 1300..1600. u0 is also H's, a group of
    // one whose state no release carries, which no pass stops. Each member
    // is out from G's stop to its start: at least its window's 500 s, the
    // stop and start measured by nothing, at most the 1600 s laid -- the
    // limits' range. Of G both are out, of H u0; neither tolerates one more
    // failure.
    let (mut observed, modules) = pair(rules(Skipping::Free, Mixed::None), vec![]);
    observed.groups.push(Consistency {
        component: Name::new("cache"),
        ..crate::planner::tests::group(1, GroupKind::DatabaseCluster, 1, &[0])
    });
    let costs = costs(0..2, 1000, 0);
    let plan = plan(&observed, &modules);
    let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
    let window = Estimate::new(500, 1600, Source::Declared).expect("a range");
    let span = Span {
        start: Moment::from_seconds(0),
        end: Moment::from_seconds(1600),
    };
    let margin = |unit: u32, group: u32, out: u32| Margin {
        unit: Unit(unit),
        group: Group(group),
        out,
        tolerates_another: false,
        window,
        span,
    };
    assert_eq!(
        timetable.margins(),
        [margin(0, 0, 2), margin(0, 1, 1), margin(1, 0, 2)]
    );
    // H is paused for u0's window; G's members' windows are its own pass's
    // outage, counted once.
    let effects = impacts(&plan, &timetable, &observed, Declared::new(&modules));
    assert_eq!(
        effects.of(&Service::Group(Group(1))),
        Impact {
            class: ImpactClass::Pause,
            estimate: Some(window),
            outages: 0,
        }
    );
    assert_eq!(effects.of(&Service::Group(Group(0))).outages, 1);
    // G's outage accepted: its members' windows inside its own pass are
    // that pass's outage, counted once.
    let accepted = accepting(&observed, &modules, BTreeSet::from([Group(0)]));
    let timetable = schedule(&accepted, &observed, &costs, &by(None, 0)).expect("a timetable");
    let of_g = impacts(&accepted, &timetable, &observed, Declared::new(&modules))
        .of(&Service::Group(Group(0)));
    assert_eq!((of_g.class, of_g.outages), (ImpactClass::Outage, 1));
}

/// Verifies: REQ-MIGRATIONS-65, REQ-MIGRATIONS-66. Technique: boundary. Oracle: specification.
#[test]
fn a_pass_keeps_its_members_out_for_its_longest_hop_at_least() {
    // The stop and start by their limits alone, two hops of 500..1000 and
    // 800..1600 s: the start waits for both, so the members are out at
    // least the longer hop's 800 s, at most the 2200 s laid, by the limits.
    let at = |start: u64, end: u64| Span {
        start: Moment::from_seconds(start),
        end: Moment::from_seconds(end),
    };
    let range = |least, most, source| Estimate::new(least, most, source).expect("a range");
    let hops = [
        range(500, 1000, Source::Ledger),
        range(800, 1600, Source::Rehearsal),
    ];
    assert_eq!(
        super::outage(
            Estimate::declared(300),
            Estimate::declared(300),
            hops,
            at(0, 2200)
        ),
        range(800, 2200, Source::Declared)
    );
    // Measured stop and start add their least; the weakest source, the
    // rehearsal's, is what it rests on.
    assert_eq!(
        super::outage(
            range(100, 300, Source::Ledger),
            range(50, 300, Source::Rehearsal),
            hops,
            at(0, 2200)
        ),
        range(950, 2200, Source::Rehearsal)
    );
    // A span shorter than that least, handed by hand, bounds it.
    assert_eq!(
        super::outage(
            range(100, 300, Source::Ledger),
            range(50, 300, Source::Ledger),
            hops,
            at(0, 900)
        ),
        range(900, 900, Source::Rehearsal)
    );
}

/// Verifies: REQ-MIGRATIONS-66. Technique: boundary. Oracle: specification.
#[test]
fn an_accepted_outage_another_pass_extends_over_its_own_is_one_outage() {
    // u0 of A {u0, u1} and B {u0, u2}, every pass exclusive, both outages
    // accepted. Both stops 0..300; u1's hop takes 5000 s, the others 1000:
    // A's pass runs 0..5600, B's 0..1600. u0's window in A's pass keeps B
    // below what it needs until 5600, beyond B's own pass: B's outage from
    // its stop runs on through A's -- one outage, its longest bound A's.
    let observed = Observed {
        machines: (0..3).map(|unit| machine(unit, "v1", 1, alone())).collect(),
        groups: vec![
            crate::planner::tests::group(0, GroupKind::Replicas, 1, &[0, 1]),
            crate::planner::tests::group(1, GroupKind::Replicas, 1, &[0, 2]),
        ],
    };
    let modules = declared(vec![store(rules(Skipping::Free, Mixed::None), vec![])]);
    let plan = accepting(&observed, &modules, BTreeSet::from([Group(0), Group(1)]));
    let costs = costs(0..3, 1000, 0).with_window(
        Unit(1),
        Estimate::new(2500, 5000, Source::Rehearsal).expect("a range"),
    );
    let timetable = schedule(&plan, &observed, &costs, &by(None, 0)).expect("a timetable");
    assert_eq!(
        hops(&plan, &timetable, &[0, 1, 2]),
        [(300, 1300), (300, 5300), (300, 1300)]
    );
    let effects = impacts(&plan, &timetable, &observed, Declared::new(&modules));
    let through_a = Estimate::new(2500, 5600, Source::Declared);
    assert_eq!(
        effects.of(&Service::Group(Group(1))),
        Impact {
            class: ImpactClass::Outage,
            estimate: through_a,
            outages: 1,
        }
    );
    assert_eq!(
        effects.of(&Service::Group(Group(0))),
        Impact {
            class: ImpactClass::Outage,
            estimate: through_a,
            outages: 1,
        }
    );
}
