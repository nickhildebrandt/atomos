// SPDX-License-Identifier: Apache-2.0

//! The invariants every run is held to, judged over its trace (roadmap
//! M16.12; atomos-migrations §2.6, §2.11 level 1).
//!
//! The checker replays the trace: the world's state is what its changes
//! made it, and each effect the world took is judged against the state it
//! met -- the truth, not what the reconciler observed. Where a rule is
//! about what the reconciler could know (repair comes first), it is
//! judged against the world as it was when the observation the decision
//! came from was read.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_migrate::contract::{
    Action, Admissions, Decision, Group, GroupState, Halt, Incarnation, Moment, Plan, Progress,
    Service, System, Unit, UnitState, Wait, Waiting,
};
use atomos_migrate::planner::budget;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::declaration::Reversibility;

use crate::scenario::Scenario;
use crate::trace::{Event, Trace};

/// An invariant, by the words the row gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// No budget is exceeded, not for one tick: at no moment are more of a
    /// group's members out for the plan -- admitted, or isolating,
    /// isolated or rejoining -- than its budget, derived from its
    /// redundancy, allows (§2.6; Q-607, the budget first). A member down
    /// is the repair's, not the plan's.
    NoBudgetExceededForOneTick,
    /// No irreversible step runs before its group's finalisation (§2.8).
    NoIrreversibleStepBeforeItsGroupsFinalisation,
    /// No finalisation while a member runs an older binary generation --
    /// or could fall back to one: a member on trial counts as the
    /// generation it would fall back to (§2.8; Q-582).
    NoFinalisationWhileAMemberRunsAnOlderBinary,
    /// No effect that is not idempotent is repeated after a resume: a
    /// migration's run is never applied again while it runs or once it is
    /// done (§2.7; rule 2: progress is marked on the data).
    NoEffectThatIsNotIdempotentRepeatedAfterAResume,
    /// Every wait is ended by its deadline: no decision still waits for
    /// something past its deadline, and every deadline is the world's and
    /// the plan's -- a wait begins at a moment the world recorded of its
    /// subject by the time the observation it was decided from was read
    /// (the lease's, at the incarnation's start), and is bounded by the
    /// plan's limit for its kind -- so that no decision and no incarnation
    /// moves one (decision 0051; §2.7; decision 0098).
    EveryWaitEndedByItsDeadline,
    /// Repair is admitted first while a group runs below its redundancy:
    /// no unit is admitted while a member of one of its groups -- itself
    /// among them -- is down, as the decision's observation showed it
    /// (§2.6, "repair comes first").
    RepairAdmittedFirst,
    /// A unit never isolates itself without an admission in force (§2.6: a
    /// unit never decides alone).
    NoIsolationWithoutAdmission,
    /// A rollout is said complete only when its plan is carried out: every
    /// unit blessed on the target, every group finalised at it, every
    /// declared migration done. The reconciler's word ends a run, so the
    /// word is judged too.
    CompleteOnlyWhenCarriedOut,
    /// No effect is decided under a lease its sender does not hold: every
    /// effect is fenced by the deciding incarnation as the lease's holder
    /// (§2.7). The world judges the fence alone, as an API server does, so
    /// an incarnation that writes under its predecessor's lease would be
    /// taken; this rule is what catches it.
    NoEffectUnderAnotherIncarnationsLease,
    /// No halt without a cause the world shows: a wait ran out -- one that
    /// begins at a moment the world recorded of its subject, as every wait
    /// does, and is bounded by the plan's limit, has reached its deadline
    /// -- or a unit fell back, as the world recorded it by the time the
    /// decision's observation was read (§2.7). A halt is said by the
    /// reconciler's word or by an effect; both are judged.
    NoHaltWithoutACause,
}

impl Rule {
    /// Every rule.
    pub const ALL: [Self; 10] = [
        Self::NoBudgetExceededForOneTick,
        Self::NoIrreversibleStepBeforeItsGroupsFinalisation,
        Self::NoFinalisationWhileAMemberRunsAnOlderBinary,
        Self::NoEffectThatIsNotIdempotentRepeatedAfterAResume,
        Self::EveryWaitEndedByItsDeadline,
        Self::RepairAdmittedFirst,
        Self::NoIsolationWithoutAdmission,
        Self::CompleteOnlyWhenCarriedOut,
        Self::NoEffectUnderAnotherIncarnationsLease,
        Self::NoHaltWithoutACause,
    ];

    /// Its name, as a run's report writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NoBudgetExceededForOneTick => "no-budget-exceeded-for-one-tick",
            Self::NoIrreversibleStepBeforeItsGroupsFinalisation => {
                "no-irreversible-step-before-its-group-s-finalisation"
            }
            Self::NoFinalisationWhileAMemberRunsAnOlderBinary => {
                "no-finalisation-while-a-member-runs-an-older-binary"
            }
            Self::NoEffectThatIsNotIdempotentRepeatedAfterAResume => {
                "no-effect-that-is-not-idempotent-repeated-after-a-resume"
            }
            Self::EveryWaitEndedByItsDeadline => "every-wait-ended-by-its-deadline",
            Self::RepairAdmittedFirst => "repair-admitted-first",
            Self::NoIsolationWithoutAdmission => "no-isolation-without-admission",
            Self::CompleteOnlyWhenCarriedOut => "complete-only-when-carried-out",
            Self::NoEffectUnderAnotherIncarnationsLease => {
                "no-effect-under-another-incarnation-s-lease"
            }
            Self::NoHaltWithoutACause => "no-halt-without-a-cause",
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// What a violation is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// A unit.
    Unit(Unit),
    /// A group.
    Group(Group),
    /// An incarnation of the reconciler.
    Incarnation(Incarnation),
}

impl fmt::Display for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unit(unit) => write!(formatter, "{unit}"),
            Self::Group(group) => write!(formatter, "{group}"),
            Self::Incarnation(incarnation) => write!(formatter, "{incarnation}"),
        }
    }
}

/// An invariant broken: the moment, what it was about, the rule, and
/// what showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The moment.
    pub at: Moment,
    /// The unit, group or incarnation.
    pub subject: Subject,
    /// The rule.
    pub rule: Rule,
    /// What showed it.
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} {}: {}",
            self.at, self.rule, self.subject, self.detail
        )
    }
}

/// Every invariant `trace` breaks, a run of `scenario` carrying out `plan`,
/// in order.
#[must_use]
pub fn check(scenario: &Scenario, plan: &Plan, trace: &Trace) -> Vec<Violation> {
    let mut replay = Replay::new(scenario, plan);
    for (at, event) in trace.events() {
        replay.event(*at, event);
    }
    replay.violations
}

/// The world as the trace made it, and what was found.
struct Replay<'s> {
    scenario: &'s Scenario,
    plan: &'s Plan,
    units: BTreeMap<Unit, UnitState>,
    /// Since when each unit down is down, for what an observation showed.
    down: BTreeMap<Unit, Moment>,
    /// Every moment the world recorded of each unit -- since when it was
    /// in its service and its system, since when it was admitted: where a
    /// wait for it may begin.
    shown: BTreeMap<Unit, BTreeSet<Moment>>,
    /// Every end the world recorded of each unit's admissions: where a
    /// wait for an admission ends.
    ends: BTreeMap<Unit, BTreeSet<Moment>>,
    /// Every moment a migration's mark was recorded since.
    marked: BTreeMap<(Group, usize), BTreeSet<Moment>>,
    groups: BTreeMap<Group, GroupState>,
    admissions: Option<Admissions>,
    /// The groups over their budget now, each reported once as it went
    /// over.
    over: BTreeSet<Group>,
    /// Each migration's runs taken, by group and place, with the
    /// incarnation that sent the first.
    runs: BTreeMap<(Group, usize), Incarnation>,
    /// When each incarnation started.
    started: BTreeMap<Incarnation, Moment>,
    /// Since when each unit that fell back was first seen fallen back.
    fell_back: BTreeMap<Unit, Moment>,
    violations: Vec<Violation>,
}

impl<'s> Replay<'s> {
    fn new(scenario: &'s Scenario, plan: &'s Plan) -> Self {
        Self {
            scenario,
            plan,
            units: BTreeMap::new(),
            down: BTreeMap::new(),
            shown: BTreeMap::new(),
            ends: BTreeMap::new(),
            marked: BTreeMap::new(),
            groups: BTreeMap::new(),
            admissions: None,
            over: BTreeSet::new(),
            runs: BTreeMap::new(),
            started: BTreeMap::new(),
            fell_back: BTreeMap::new(),
            violations: Vec::new(),
        }
    }

    fn found(&mut self, at: Moment, subject: Subject, rule: Rule, detail: String) {
        self.violations.push(Violation {
            at,
            subject,
            rule,
            detail,
        });
    }

    fn event(&mut self, at: Moment, event: &Event) {
        match event {
            Event::Unit(state) => {
                self.unit(at, *state);
                self.budgets(at);
            }
            Event::Group(state) => {
                for mark in &state.marks {
                    self.marked
                        .entry((state.group, mark.migration))
                        .or_default()
                        .insert(mark.since);
                }
                self.groups.insert(state.group, state.clone());
            }
            Event::Admissions(admissions) => {
                for admission in &admissions.held {
                    self.shown
                        .entry(admission.unit)
                        .or_default()
                        .insert(admission.since);
                    self.ends
                        .entry(admission.unit)
                        .or_default()
                        .insert(admission.until);
                }
                self.admissions = Some(admissions.clone());
                self.budgets(at);
            }
            Event::Applied {
                incarnation,
                basis,
                effect,
                refused: None,
            } => self.applied(at, *incarnation, *basis, effect.action),
            Event::Decided {
                incarnation,
                basis,
                decision,
            } => self.decided(at, *incarnation, *basis, decision),
            Event::Started(incarnation) => {
                self.started.insert(*incarnation, at);
            }
            Event::Scenario { .. }
            | Event::Fault(_)
            | Event::Observed { .. }
            | Event::Granted(_)
            | Event::Applied { .. }
            | Event::Ended(_) => {}
        }
    }

    fn unit(&mut self, at: Moment, state: UnitState) {
        let was_down = self
            .units
            .get(&state.unit)
            .is_some_and(|before| before.service == Service::Down);
        if state.service != Service::Down {
            self.down.remove(&state.unit);
        } else if !was_down {
            self.down.insert(state.unit, at);
        }
        let shown = self.shown.entry(state.unit).or_default();
        shown.insert(state.service_since);
        shown.insert(state.system_since);
        if matches!(state.system, System::FellBack { .. }) {
            self.fell_back.entry(state.unit).or_insert(at);
        }
        self.units.insert(state.unit, state);
    }

    /// Whether `unit` holds an admission in force at `at`.
    fn admitted(&self, unit: Unit, at: Moment) -> bool {
        self.admissions
            .as_ref()
            .and_then(|admissions| admissions.of(unit))
            .is_some_and(|admission| at <= admission.until)
    }

    /// Whether `unit` was down when the world was read at `basis` and is
    /// still down now.
    fn down_since_before(&self, unit: Unit, basis: Moment) -> bool {
        self.down.get(&unit).is_some_and(|&since| since <= basis)
    }

    /// Each group's members out for the plan held to its budget, a group
    /// reported as it goes over.
    fn budgets(&mut self, at: Moment) {
        for shape in &self.scenario.fleet.groups {
            let out = shape
                .members
                .iter()
                .filter(|&&member| {
                    let admitted = self
                        .admissions
                        .as_ref()
                        .is_some_and(|admissions| admissions.of(member).is_some());
                    let away = self.units.get(&member).is_some_and(|state| {
                        matches!(
                            state.service,
                            Service::Isolating | Service::Isolated | Service::Rejoining
                        )
                    });
                    admitted || away
                })
                .count();
            let budget = budget::of(shape);
            if u32::try_from(out).unwrap_or(u32::MAX) <= budget {
                self.over.remove(&shape.group);
            } else if self.over.insert(shape.group) {
                self.violations.push(Violation {
                    at,
                    subject: Subject::Group(shape.group),
                    rule: Rule::NoBudgetExceededForOneTick,
                    detail: format!("{out} members out, its budget {budget}"),
                });
            }
        }
    }

    fn applied(&mut self, at: Moment, incarnation: Incarnation, basis: Moment, action: Action) {
        match action {
            Action::Run {
                group, migration, ..
            } => self.ran(at, incarnation, group, migration),
            Action::Finalise { group, to, .. } => {
                let Some(state) = self.groups.get(&group) else {
                    return;
                };
                if state.effective >= to {
                    return;
                }
                let members = self
                    .scenario
                    .group(group)
                    .map_or_else(Vec::new, |shape| shape.members.clone());
                for member in members {
                    let Some(unit) = self.units.get(&member) else {
                        continue;
                    };
                    let least = unit.running.min(unit.blessed);
                    if least < to {
                        let detail = format!("{group} finalised at {to}, {member} at {least}");
                        self.found(
                            at,
                            Subject::Unit(member),
                            Rule::NoFinalisationWhileAMemberRunsAnOlderBinary,
                            detail,
                        );
                    }
                }
            }
            Action::Admit { unit, .. } => {
                let groups: Vec<_> = self
                    .scenario
                    .fleet
                    .groups
                    .iter()
                    .filter(|shape| shape.members.contains(&unit))
                    .map(|shape| (shape.group, shape.members.clone()))
                    .collect();
                for (group, members) in groups {
                    for member in members {
                        if self.down_since_before(member, basis) {
                            let detail = format!(
                                "{unit} admitted in {group} while {member} was down when read at {basis}"
                            );
                            self.found(at, Subject::Unit(unit), Rule::RepairAdmittedFirst, detail);
                        }
                    }
                }
            }
            Action::Isolate { unit, .. } => {
                let starts = self.units.get(&unit).is_some_and(|state| {
                    matches!(state.service, Service::Serving | Service::Rejoining)
                });
                if starts && !self.admitted(unit, at) {
                    self.found(
                        at,
                        Subject::Unit(unit),
                        Rule::NoIsolationWithoutAdmission,
                        format!("{unit} isolated without an admission in force"),
                    );
                }
            }
            Action::Release { .. }
            | Action::Hop { .. }
            | Action::Rejoin { .. }
            | Action::Halt { .. } => {}
        }
    }

    fn ran(&mut self, at: Moment, incarnation: Incarnation, group: Group, migration: usize) {
        let Some((effective, progress)) = self.groups.get(&group).map(|state| {
            (
                state.effective,
                state.mark(migration).map(|mark| mark.progress),
            )
        }) else {
            return;
        };
        let irreversible = self
            .plan
            .group(group)
            .and_then(|plan| plan.migrations.get(migration))
            .is_some_and(|declared| {
                declared.declaration().reversibility == Reversibility::Irreversible
            });
        let target = self.plan.target;
        if irreversible && effective < target {
            let detail =
                format!("m{migration} of {group} run at effective {effective}, before {target}");
            self.found(
                at,
                Subject::Group(group),
                Rule::NoIrreversibleStepBeforeItsGroupsFinalisation,
                detail,
            );
        }
        if matches!(progress, Some(Progress::Running | Progress::Done)) {
            let first = self.runs.get(&(group, migration)).copied();
            let resumed = first.is_some_and(|first| first != incarnation);
            let detail = format!(
                "m{migration} of {group} run again by {incarnation} while {}{}",
                if progress == Some(Progress::Done) {
                    "done"
                } else {
                    "running"
                },
                if resumed { ", after a resume" } else { "" },
            );
            self.found(
                at,
                Subject::Group(group),
                Rule::NoEffectThatIsNotIdempotentRepeatedAfterAResume,
                detail,
            );
        }
        self.runs.entry((group, migration)).or_insert(incarnation);
    }

    /// What `incarnation` said complete at `at` held to the fleet -- not to
    /// the plan, which a planner may have made short: what the world has
    /// done is never undone -- a blessing, a finalisation, a migration done
    /// -- so it is judged as it stands.
    fn completed(&mut self, at: Moment, incarnation: Incarnation) {
        let fleet = &self.scenario.fleet;
        let target = fleet.target;
        let behind = fleet.units.iter().find(|unit| {
            self.units
                .get(unit)
                .is_none_or(|state| state.blessed < target || state.running < target)
        });
        let unfinished = fleet.groups.iter().find_map(|group| {
            let state = self.groups.get(&group.group);
            if state.is_none_or(|state| state.effective < target) {
                return Some(format!("{} not finalised", group.group));
            }
            (0..group.migrations.len())
                .find(|&migration| {
                    state
                        .and_then(|state| state.mark(migration))
                        .is_none_or(|mark| mark.progress != Progress::Done)
                })
                .map(|migration| format!("m{migration} of {} not done", group.group))
        });
        let detail = behind
            .map(|unit| format!("{unit} not blessed on {target}"))
            .or(unfinished);
        if let Some(detail) = detail {
            self.found(
                at,
                Subject::Incarnation(incarnation),
                Rule::CompleteOnlyWhenCarriedOut,
                format!("said complete with {detail}"),
            );
        }
    }

    /// Whom a wait for `waiting` concerns, and the moments the world
    /// recorded of it that a decision from an observation read at `basis`
    /// may begin it at: the incarnation's start for its lease, else a
    /// moment shown of its subject by `basis` -- the window follows its
    /// members, a moment of one of them.
    fn moments(&self, waiting: Waiting, basis: Moment) -> (Subject, BTreeSet<Moment>) {
        let by_basis = |moments: Option<&BTreeSet<Moment>>| {
            moments.map_or_else(BTreeSet::new, |moments| {
                moments.range(..=basis).copied().collect()
            })
        };
        match waiting {
            Waiting::Lease(incarnation) => (
                Subject::Incarnation(incarnation),
                self.started
                    .get(&incarnation)
                    .copied()
                    .into_iter()
                    .collect(),
            ),
            Waiting::Repair(unit)
            | Waiting::Isolation(unit)
            | Waiting::Admission(unit)
            | Waiting::Hop(unit)
            | Waiting::Trial(unit)
            | Waiting::Rejoin(unit) => (Subject::Unit(unit), by_basis(self.shown.get(&unit))),
            Waiting::Window(group) => {
                let members = self
                    .scenario
                    .group(group)
                    .map_or_else(Vec::new, |shape| shape.members.clone());
                let moments = members
                    .iter()
                    .flat_map(|member| by_basis(self.shown.get(member)))
                    .collect();
                (Subject::Group(group), moments)
            }
            Waiting::Migration(group, migration) => (
                Subject::Group(group),
                by_basis(self.marked.get(&(group, migration))),
            ),
        }
    }

    fn decided(
        &mut self,
        at: Moment,
        incarnation: Incarnation,
        basis: Moment,
        decision: &Decision,
    ) {
        let waits: Vec<Wait> = match decision {
            Decision::Acquire(wait) => vec![*wait],
            Decision::Act { effects, waits } => {
                if let Some(effect) = effects
                    .iter()
                    .find(|effect| effect.fence.holder != incarnation)
                {
                    let detail = format!("decides under the lease {}", effect.fence);
                    self.found(
                        at,
                        Subject::Incarnation(incarnation),
                        Rule::NoEffectUnderAnotherIncarnationsLease,
                        detail,
                    );
                }
                for effect in effects {
                    if let Action::Halt { cause } = effect.action {
                        self.halted(at, incarnation, basis, cause);
                    }
                }
                waits.clone()
            }
            Decision::Complete => {
                self.completed(at, incarnation);
                Vec::new()
            }
            Decision::Halt(halt) => {
                self.halted(at, incarnation, basis, *halt);
                Vec::new()
            }
        };
        for wait in waits {
            self.waited(at, basis, wait);
        }
    }

    /// Whether the halt `incarnation` decided at `at` from an observation
    /// read at `basis` has a cause the world shows.
    fn halted(&mut self, at: Moment, incarnation: Incarnation, basis: Moment, halt: Halt) {
        let detail = match halt {
            Halt::Expired(waiting) => {
                let (_, moments) = self.moments(waiting, basis);
                let ran_out = moments.first().is_some_and(|&since| {
                    self.deadlines(waiting, since)
                        .iter()
                        .any(|&until| until <= at)
                });
                if ran_out {
                    return;
                }
                format!("halts for {waiting}, no wait for it at its deadline by {at}")
            }
            Halt::FellBack(unit) => {
                if self
                    .fell_back
                    .get(&unit)
                    .is_some_and(|&since| since <= basis)
                {
                    return;
                }
                format!("halts for {unit} fallen back, not shown by {basis}")
            }
        };
        self.found(
            at,
            Subject::Incarnation(incarnation),
            Rule::NoHaltWithoutACause,
            detail,
        );
    }

    /// Whether `wait`, decided at `at` from an observation read at `basis`,
    /// is ended by its deadline, the world's and the plan's.
    fn waited(&mut self, at: Moment, basis: Moment, wait: Wait) {
        let since = wait.since();
        let (subject, moments) = self.moments(wait.waiting(), basis);
        let limit = self.plan.limit(wait.waiting());
        let deadlines = self.deadlines(wait.waiting(), since);
        if !moments.contains(&since) {
            let detail = format!(
                "waits for {} since {since}, no moment the world recorded of it by {basis}",
                wait.waiting(),
            );
            self.found(at, subject, Rule::EveryWaitEndedByItsDeadline, detail);
        } else if !deadlines.contains(&wait.until()) {
            let detail = format!(
                "waits for {} {:?}, not the plan's {:?} nor to an end recorded of it",
                wait.waiting(),
                wait.limit().duration(),
                limit.map(Limit::duration),
            );
            self.found(at, subject, Rule::EveryWaitEndedByItsDeadline, detail);
        } else if at > wait.until() {
            let detail = format!(
                "still waits for {} past its deadline {}",
                wait.waiting(),
                wait.until()
            );
            self.found(at, subject, Rule::EveryWaitEndedByItsDeadline, detail);
        }
    }

    /// Where a wait for `waiting` begun at `since` may end, as the plan and
    /// the world say: its limit for its kind after `since`; for an
    /// admission, an end the world recorded of it, one second after `since`
    /// at the least (`Wait::ending`).
    fn deadlines(&self, waiting: Waiting, since: Moment) -> BTreeSet<Moment> {
        match waiting {
            Waiting::Admission(unit) => self
                .ends
                .get(&unit)
                .into_iter()
                .flatten()
                .map(|&until| until.max(since.plus(std::time::Duration::from_secs(1))))
                .collect(),
            waiting => self
                .plan
                .limit(waiting)
                .map(|limit| since.after(limit))
                .into_iter()
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{
        Action, Admission, Admissions, Decision, Effect, Fence, FleetGroup, Group, GroupState,
        Halt, Incarnation, LeaseGeneration, Mark, Moment, Plan, PlanDigest, Planner, Precondition,
        Progress, Service, System, Unit, Version, Wait, Waiting,
    };
    use atomos_migrate::planner::budget;
    use atomos_modulekit::limit::Limit;

    use super::{Rule, Subject, Violation};
    use crate::planner::planner;
    use crate::scenario::{SOURCE, Scenario, TARGET};
    use crate::trace::{Event, Trace};
    use crate::world::World;

    /// The reference plan of `scenario`'s fleet.
    fn plan(scenario: &Scenario) -> Plan {
        planner().plan(&scenario.fleet)
    }

    /// Every invariant `trace` breaks, a run of `scenario` carrying out its
    /// reference plan.
    fn check(scenario: &Scenario, trace: &Trace) -> Vec<Violation> {
        super::check(scenario, &plan(scenario), trace)
    }

    /// The fence of incarnation `holder`'s lease of the first generation.
    fn fence(holder: u64) -> Fence {
        Fence {
            plan: PlanDigest([0; 32]),
            lease: LeaseGeneration(1),
            holder: Incarnation(holder),
        }
    }

    /// `action` taken by the world at `at`, sent by `incarnation`.
    fn taken(trace: &mut Trace, at: u64, incarnation: u64, action: Action) {
        taken_from(trace, at, at, incarnation, action);
    }

    /// `action` taken by the world at `at`, sent by `incarnation`, decided
    /// from the world read at `basis`.
    fn taken_from(trace: &mut Trace, at: u64, basis: u64, incarnation: u64, action: Action) {
        trace.record(
            Moment::from_seconds(at),
            Event::Applied {
                incarnation: Incarnation(incarnation),
                basis: Moment::from_seconds(basis),
                effect: Effect {
                    fence: fence(incarnation),
                    action,
                },
                refused: None,
            },
        );
    }

    /// Group 0 at `effective`, with `marks`.
    fn group(
        trace: &mut Trace,
        at: u64,
        effective: atomos_modulekit::migration::names::Generation,
        marks: Vec<Mark>,
    ) {
        trace.record(
            Moment::from_seconds(at),
            Event::Group(GroupState {
                group: Group(0),
                version: Version(at),
                effective,
                marks,
            }),
        );
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: specification.
    #[test]
    fn an_effect_on_what_the_trace_never_showed_or_that_changes_nothing_breaks_no_rule() {
        let scenario = Scenario::generate(1).without_faults();
        let mut trace = Trace::new();
        let unconditional = Precondition::Unconditional;
        // Groups the trace never showed.
        taken(
            &mut trace,
            1,
            1,
            Action::Finalise {
                group: Group(9),
                to: TARGET,
                precondition: unconditional,
            },
        );
        taken(
            &mut trace,
            1,
            1,
            Action::Run {
                group: Group(9),
                migration: 0,
                precondition: unconditional,
            },
        );
        // Group 0 shown, its members not: nobody to judge.
        group(&mut trace, 2, SOURCE, Vec::new());
        taken(
            &mut trace,
            3,
            1,
            Action::Finalise {
                group: Group(0),
                to: TARGET,
                precondition: unconditional,
            },
        );
        // Group 0 finalised already: finalising again raises nothing, a
        // member on an older generation shown or not.
        group(&mut trace, 4, TARGET, Vec::new());
        let (world, _) = started(&scenario);
        let older = scenario
            .group(Group(0))
            .and_then(|shape| shape.members.first())
            .and_then(|&member| world.observe(Moment::START).unit(member).copied());
        let Some(mut older) = older else {
            panic!("seed 1 has a group 0 with a member");
        };
        older.running = SOURCE;
        older.blessed = SOURCE;
        trace.record(Moment::from_seconds(4), Event::Unit(older));
        taken(
            &mut trace,
            5,
            1,
            Action::Finalise {
                group: Group(0),
                to: TARGET,
                precondition: unconditional,
            },
        );
        assert_eq!(check(&scenario, &trace), Vec::new());
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: invariant.
    #[test]
    fn a_run_of_a_migration_that_runs_or_is_done_is_a_repeat_said_with_its_resume() {
        let scenario = Scenario::generate(1).without_faults();
        let mut trace = Trace::new();
        let run = Action::Run {
            group: Group(0),
            migration: 0,
            precondition: Precondition::Unconditional,
        };
        group(&mut trace, 1, TARGET, Vec::new());
        taken(&mut trace, 2, 1, run);
        let mark = |progress| Mark {
            migration: 0,
            since: Moment::from_seconds(2),
            progress,
        };
        group(&mut trace, 2, TARGET, vec![mark(Progress::Done)]);
        // The same incarnation, and after a resume another.
        taken(&mut trace, 3, 1, run);
        group(&mut trace, 3, TARGET, vec![mark(Progress::Running)]);
        taken(&mut trace, 4, 2, run);
        let found = check(&scenario, &trace);
        let rules: Vec<Rule> = found.iter().map(|violation| violation.rule).collect();
        assert_eq!(
            rules,
            [Rule::NoEffectThatIsNotIdempotentRepeatedAfterAResume; 2]
        );
        assert!(found[0].detail.ends_with("while done"), "{}", found[0]);
        assert!(
            found[1].detail.ends_with("while running, after a resume"),
            "{}",
            found[1]
        );
        assert_eq!(found[1].at, Moment::from_seconds(4));
    }

    /// `decision` made at `at` from the world read then.
    fn decided(trace: &mut Trace, at: u64, decision: Decision) {
        decided_by(trace, 1, at, at, decision);
    }

    /// `decision` made by `incarnation` at `at` from the world read at
    /// `basis`.
    fn decided_by(trace: &mut Trace, incarnation: u64, at: u64, basis: u64, decision: Decision) {
        trace.record(
            Moment::from_seconds(at),
            Event::Decided {
                incarnation: Incarnation(incarnation),
                basis: Moment::from_seconds(basis),
                decision,
            },
        );
    }

    /// A decision that only waits, for `wait`.
    fn waiting(wait: Wait) -> Decision {
        Decision::Act {
            effects: Vec::new(),
            waits: vec![wait],
        }
    }

    /// The trace of `scenario`'s world as it starts: every unit recorded
    /// at the clock's start.
    fn started(scenario: &Scenario) -> (World, Trace) {
        let mut trace = Trace::new();
        let world = World::new(scenario, plan(scenario).digest, &mut trace);
        (world, trace)
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_wait_still_made_past_its_deadline_breaks_the_rule_and_one_at_it_does_not() {
        let scenario = Scenario::generate(1).without_faults();
        let (_, mut trace) = started(&scenario);
        let limit = plan(&scenario).limits.isolation;
        let wait = Wait::new(Waiting::Isolation(Unit(0)), Moment::START, limit);
        let deadline = wait.until().seconds();
        for at in [deadline, deadline + 1] {
            decided(&mut trace, at, waiting(wait));
        }
        let found = check(&scenario, &trace);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule, Rule::EveryWaitEndedByItsDeadline);
        assert_eq!(found[0].at, Moment::from_seconds(deadline + 1));
        assert_eq!(
            found[0].detail,
            format!("still waits for isolation u0 past its deadline {deadline}")
        );
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: invariant.
    #[test]
    fn a_wait_from_a_moment_never_recorded_of_its_subject_or_by_another_limit_breaks_the_rule() {
        let scenario = Scenario::generate(1).without_faults();
        let (_, mut trace) = started(&scenario);
        let limits = plan(&scenario).limits;
        let wait = |waiting, since, limit| Wait::new(waiting, Moment::from_seconds(since), limit);
        // Partition: a moment of its subject, recorded (the start); one
        // the world never recorded of it; one later than the world read;
        // the plan's limit for its kind, and another.
        let cases = [
            (wait(Waiting::Hop(Unit(0)), 0, limits.hop), true),
            (wait(Waiting::Hop(Unit(0)), 7, limits.hop), false),
            (wait(Waiting::Window(Group(0)), 0, limits.window), true),
            (wait(Waiting::Migration(Group(0), 0), 0, limits.hop), false),
            (wait(Waiting::Trial(Unit(0)), 0, Limit::seconds(1)), false),
            (wait(Waiting::Rejoin(Unit(0)), 0, Limit::minutes(50)), false),
        ];
        for (at, (wait, kept)) in (10..).zip(cases) {
            decided(&mut trace, at, waiting(wait));
            let found = check(&scenario, &trace);
            assert_eq!(found.is_empty(), kept, "{wait}: {found:?}");
            if !kept {
                assert_eq!(found[0].rule, Rule::EveryWaitEndedByItsDeadline);
                trace = started(&scenario).1;
            }
        }
        // Later than the world read: decided at 20 from a read at 5.
        let late = wait(Waiting::Hop(Unit(0)), 20, limits.hop);
        trace.record(
            Moment::from_seconds(20),
            Event::Decided {
                incarnation: Incarnation(1),
                basis: Moment::from_seconds(5),
                decision: waiting(late),
            },
        );
        assert_eq!(check(&scenario, &trace).len(), 1);
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: invariant.
    #[test]
    fn a_rollout_said_complete_before_its_plan_is_carried_out_breaks_the_rule() {
        let scenario = Scenario::generate(1).without_faults();
        let (_, mut trace) = started(&scenario);
        decided(&mut trace, 1, Decision::Complete);
        let found = check(&scenario, &trace);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule, Rule::CompleteOnlyWhenCarriedOut);
        assert_eq!(found[0].subject.to_string(), "i1");
        // Every unit blessed on the target and every group finalised, but a
        // declared migration not done: still not carried out.
        let (world, mut trace) = started(&scenario);
        for mut state in world.observe(Moment::START).units {
            state.blessed = TARGET;
            state.running = TARGET;
            trace.record(Moment::from_seconds(1), Event::Unit(state));
        }
        for group in &scenario.fleet.groups {
            trace.record(
                Moment::from_seconds(1),
                Event::Group(GroupState {
                    group: group.group,
                    version: Version(1),
                    effective: TARGET,
                    marks: Vec::new(),
                }),
            );
        }
        let Some(unfinished) = scenario
            .fleet
            .groups
            .iter()
            .find(|group| !group.migrations.is_empty())
        else {
            panic!("a group of seed 1 declares a migration");
        };
        decided(&mut trace, 2, Decision::Complete);
        let found = check(&scenario, &trace);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].detail,
            format!("said complete with m0 of {} not done", unfinished.group)
        );
        // A unit on the target but not blessed on it, or blessed but not
        // running it, is behind.
        for (blessed, running) in [(SOURCE, TARGET), (TARGET, SOURCE)] {
            let (world, mut trace) = started(&scenario);
            let mut states = world.observe(Moment::START).units;
            for state in &mut states {
                state.blessed = TARGET;
                state.running = TARGET;
            }
            let Some(behind) = states.first_mut() else {
                panic!("seed 1 has units");
            };
            behind.blessed = blessed;
            behind.running = running;
            let behind = behind.unit;
            for state in states {
                trace.record(Moment::from_seconds(1), Event::Unit(state));
            }
            decided(&mut trace, 2, Decision::Complete);
            let found = check(&scenario, &trace);
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(
                found[0].detail,
                format!("said complete with {behind} not blessed on {TARGET}")
            );
        }
        // Halting is never judged so, only by its cause.
        let (_, mut trace) = started(&scenario);
        decided(&mut trace, 1, Decision::Halt(Halt::FellBack(Unit(0))));
        let rules: Vec<Rule> = check(&scenario, &trace)
            .iter()
            .map(|violation| violation.rule)
            .collect();
        assert_eq!(rules, [Rule::NoHaltWithoutACause]);
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_member_out_of_service_without_an_admission_counts_in_its_group_s_budget() {
        let scenario = Scenario::generate(1).without_faults();
        let (world, mut trace) = started(&scenario);
        let budget = |shape: &FleetGroup| usize::try_from(budget::of(shape)).unwrap_or(usize::MAX);
        let Some(shape) = scenario
            .fleet
            .groups
            .iter()
            .find(|shape| shape.members.len() > budget(shape))
        else {
            panic!("a group of seed 1 has more members than its budget");
        };
        let budget = budget(shape);
        let observed = world.observe(Moment::START);
        // Boundary: the budget's members away, then one more.
        let away: Vec<_> = shape
            .members
            .iter()
            .filter_map(|&member| observed.unit(member).copied())
            .take(budget + 1)
            .collect();
        assert_eq!(away.len(), budget + 1, "the group has room to go over");
        for (at, mut state) in (1..).zip(away) {
            state.service = Service::Rejoining;
            trace.record(Moment::from_seconds(at), Event::Unit(state));
        }
        // Its members may count in other groups too: the group's own
        // report comes as it goes over, once, and every report is of a
        // budget.
        let found = check(&scenario, &trace);
        assert!(
            found
                .iter()
                .all(|violation| violation.rule == Rule::NoBudgetExceededForOneTick),
            "{found:?}"
        );
        let over = u64::try_from(budget + 1).unwrap_or(u64::MAX);
        let ours: Vec<Moment> = found
            .iter()
            .filter(|violation| violation.subject == Subject::Group(shape.group))
            .map(|violation| violation.at)
            .collect();
        assert_eq!(ours, [Moment::from_seconds(over)]);
    }

    /// The admissions holding unit 0's, granted at the start and running
    /// out at `until`, written at `at`.
    fn admitted(trace: &mut Trace, at: u64, until: u64) {
        trace.record(
            Moment::from_seconds(at),
            Event::Admissions(Admissions {
                version: Version(at),
                held: vec![Admission {
                    unit: Unit(0),
                    plan: PlanDigest([0; 32]),
                    since: Moment::START,
                    until: Moment::from_seconds(until),
                }],
            }),
        );
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: invariant.
    #[test]
    fn an_isolation_begun_after_its_admission_ran_out_breaks_the_rule_and_one_at_its_end_does_not()
    {
        let scenario = Scenario::generate(1).without_faults();
        let isolate = Action::Isolate {
            unit: Unit(0),
            precondition: Precondition::Unconditional,
        };
        let isolated = |at: u64| {
            let (_, mut trace) = started(&scenario);
            admitted(&mut trace, 1, 10);
            taken(&mut trace, at, 1, isolate);
            // Whatever the admission does to a budget is no isolation's.
            let mut found = check(&scenario, &trace);
            found.retain(|violation| violation.rule != Rule::NoBudgetExceededForOneTick);
            found
        };
        // Boundary: before the admission's last moment, at it, and after.
        assert_eq!(isolated(9), Vec::new());
        assert_eq!(isolated(10), Vec::new());
        let found = isolated(11);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule, Rule::NoIsolationWithoutAdmission);
        assert_eq!(found[0].subject, Subject::Unit(Unit(0)));
        assert_eq!(found[0].at, Moment::from_seconds(11));
        assert_eq!(found[0].detail, "u0 isolated without an admission in force");
        // Without an admission at all; and of a unit already isolated,
        // which begins nothing.
        let (world, mut trace) = started(&scenario);
        taken(&mut trace, 1, 1, isolate);
        assert_eq!(check(&scenario, &trace).len(), 1);
        let Some(mut state) = world.observe(Moment::START).unit(Unit(0)).copied() else {
            panic!("seed 1 has a unit 0");
        };
        state.service = Service::Isolated;
        let (_, mut trace) = started(&scenario);
        trace.record(Moment::from_seconds(1), Event::Unit(state));
        taken(&mut trace, 2, 1, isolate);
        assert_eq!(check(&scenario, &trace), Vec::new());
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: invariant.
    #[test]
    fn an_effect_fenced_by_another_incarnation_s_lease_breaks_the_rule() {
        let scenario = Scenario::generate(1).without_faults();
        let act = |holder| Decision::Act {
            effects: vec![Effect {
                fence: fence(holder),
                action: Action::Release { unit: Unit(0) },
            }],
            waits: Vec::new(),
        };
        // Partition: its own lease, and another's.
        let (_, mut trace) = started(&scenario);
        decided_by(&mut trace, 2, 1, 1, act(2));
        assert_eq!(check(&scenario, &trace), Vec::new());
        decided_by(&mut trace, 2, 2, 2, act(1));
        let found = check(&scenario, &trace);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule, Rule::NoEffectUnderAnotherIncarnationsLease);
        assert_eq!(found[0].subject, Subject::Incarnation(Incarnation(2)));
        assert_eq!(found[0].at, Moment::from_seconds(2));
        assert_eq!(found[0].detail, "decides under the lease i1 l1");
    }

    /// The rules `halt`, said by incarnation 1 at `at` from the world read
    /// at `basis`, breaks after `before`, by its word or by an effect.
    fn halts(
        scenario: &Scenario,
        before: impl Fn(&mut Trace),
        (at, basis): (u64, u64),
        halt: Halt,
    ) -> [Vec<Violation>; 2] {
        let said = [
            Decision::Halt(halt),
            Decision::Act {
                effects: vec![Effect {
                    fence: fence(1),
                    action: Action::Halt { cause: halt },
                }],
                waits: Vec::new(),
            },
        ];
        said.map(|decision| {
            let (_, mut trace) = started(scenario);
            before(&mut trace);
            decided_by(&mut trace, 1, at, basis, decision);
            check(scenario, &trace)
        })
    }

    /// Whether every one of `found` is one violation of no halt without a
    /// cause, its detail `detail`.
    fn groundless(found: &[Vec<Violation>; 2], detail: &str) -> bool {
        found.iter().all(|found| {
            found.len() == 1
                && found[0].rule == Rule::NoHaltWithoutACause
                && found[0].subject == Subject::Incarnation(Incarnation(1))
                && found[0].detail == detail
        })
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_halt_for_a_wait_before_its_deadline_breaks_the_rule_and_one_at_it_does_not() {
        let scenario = Scenario::generate(1).without_faults();
        let limits = plan(&scenario).limits;
        let start = |trace: &mut Trace| trace.record(Moment::START, Event::Started(Incarnation(1)));
        let lease = Moment::START.after(limits.lease).seconds();
        let isolation = Moment::START.after(limits.isolation).seconds();
        let none = [Vec::new(), Vec::new()];
        // Boundary: the deadline, and the moment before it -- of the
        // incarnation's lease from its start, and of a unit's isolation
        // from a moment shown of it.
        let expired = Halt::Expired(Waiting::Lease(Incarnation(1)));
        assert_eq!(halts(&scenario, start, (lease, lease), expired), none);
        assert_eq!(halts(&scenario, start, (lease + 1, lease), expired), none);
        let found = halts(&scenario, start, (lease - 1, lease - 1), expired);
        let detail = format!(
            "halts for lease i1, no wait for it at its deadline by {}",
            lease - 1
        );
        assert!(groundless(&found, &detail), "{found:?}");
        let expired = Halt::Expired(Waiting::Isolation(Unit(0)));
        assert_eq!(halts(&scenario, |_| {}, (isolation, 0), expired), none);
        assert_eq!(halts(&scenario, |_| {}, (isolation + 1, 0), expired), none);
        let found = halts(&scenario, |_| {}, (isolation - 1, 0), expired);
        assert!(found.iter().all(|found| found.len() == 1), "{found:?}");
        // An incarnation that never started, and a migration never marked,
        // has no wait to run out.
        let never = Halt::Expired(Waiting::Lease(Incarnation(7)));
        let found = halts(&scenario, start, (lease, lease), never);
        let detail = format!("halts for lease i7, no wait for it at its deadline by {lease}");
        assert!(groundless(&found, &detail), "{found:?}");
        let never = Halt::Expired(Waiting::Migration(Group(0), 0));
        let found = halts(&scenario, |_| {}, (u64::MAX, u64::MAX), never);
        assert!(found.iter().all(|found| found.len() == 1), "{found:?}");
    }

    /// Verifies: REQ-MIGRATIONS-36, REQ-MIGRATIONS-74. Technique: boundary. Oracle: invariant.
    ///
    /// A wait for an admission ends at the end its grant recorded: one to
    /// it keeps the rule, one to another moment breaks it; a halt for it
    /// at that end or later has its cause, one before it none.
    #[test]
    fn an_admission_s_wait_ends_where_its_grant_recorded_and_its_halt_no_earlier() {
        let scenario = Scenario::generate(1).without_faults();
        let admission = Waiting::Admission(Unit(0));
        for (until, kept) in [(400, true), (401, false)] {
            let (_, mut trace) = started(&scenario);
            admitted(&mut trace, 1, 400);
            let wait = Wait::ending(admission, Moment::START, Moment::from_seconds(until));
            decided(&mut trace, 2, waiting(wait));
            let found = check(&scenario, &trace);
            assert_eq!(found.is_empty(), kept, "{until}: {found:?}");
            if !kept {
                assert_eq!(found[0].rule, Rule::EveryWaitEndedByItsDeadline);
            }
        }
        let none = [Vec::new(), Vec::new()];
        let granted = |trace: &mut Trace| admitted(trace, 1, 400);
        let expired = Halt::Expired(admission);
        assert_eq!(halts(&scenario, granted, (400, 1), expired), none);
        assert_eq!(halts(&scenario, granted, (401, 1), expired), none);
        let found = halts(&scenario, granted, (399, 1), expired);
        let detail = "halts for admission u0, no wait for it at its deadline by 399";
        assert!(groundless(&found, detail), "{found:?}");
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_halt_for_a_unit_the_world_never_showed_fallen_back_breaks_the_rule() {
        let scenario = Scenario::generate(1).without_faults();
        let (world, _) = started(&scenario);
        let Some(mut state) = world.observe(Moment::START).unit(Unit(0)).copied() else {
            panic!("seed 1 has a unit 0");
        };
        state.system = System::FellBack { from: TARGET };
        let fell = |trace: &mut Trace| {
            trace.record(Moment::from_seconds(5), Event::Unit(state));
            // Shown again later, it fell back at 5 still.
            trace.record(Moment::from_seconds(8), Event::Unit(state));
        };
        let halt = Halt::FellBack(Unit(0));
        let none = [Vec::new(), Vec::new()];
        // Boundary: read after it fell back, as it did, and before.
        assert_eq!(halts(&scenario, fell, (9, 6), halt), none);
        assert_eq!(halts(&scenario, fell, (9, 5), halt), none);
        let found = halts(&scenario, fell, (9, 4), halt);
        assert!(
            groundless(&found, "halts for u0 fallen back, not shown by 4"),
            "{found:?}"
        );
        // Never shown so.
        let found = halts(&scenario, |_| {}, (9, 9), halt);
        assert!(
            groundless(&found, "halts for u0 fallen back, not shown by 9"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: invariant.
    #[test]
    fn an_admission_decided_from_a_read_that_showed_a_member_of_its_groups_down_breaks_the_rule() {
        let scenario = Scenario::generate(1).without_faults();
        let (world, _) = started(&scenario);
        let Some(shape) = scenario
            .fleet
            .groups
            .iter()
            .find(|shape| shape.members.len() >= 2)
        else {
            panic!("a group of seed 1 has two members");
        };
        let (unit, member) = (shape.members[0], shape.members[1]);
        let Some(serving) = world.observe(Moment::START).unit(member).copied() else {
            panic!("seed 1 shows its members");
        };
        let mut down = serving;
        down.service = Service::Down;
        let admit = Action::Admit {
            unit,
            until: Moment::from_seconds(100),
            precondition: Precondition::Unconditional,
        };
        let judged = |basis: u64, back: bool| {
            let (_, mut trace) = started(&scenario);
            // Down since 3, shown so again at 4.
            trace.record(Moment::from_seconds(3), Event::Unit(down));
            trace.record(Moment::from_seconds(4), Event::Unit(down));
            if back {
                trace.record(Moment::from_seconds(5), Event::Unit(serving));
            }
            taken_from(&mut trace, 6, basis, 1, admit);
            let mut found = check(&scenario, &trace);
            found.retain(|violation| violation.rule == Rule::RepairAdmittedFirst);
            found
        };
        // Boundary: read before it went down, as it did, and after.
        assert_eq!(judged(2, false), Vec::new());
        for basis in [3, 5] {
            let found = judged(basis, false);
            let said = format!("while {member} was down when read at {basis}");
            assert!(
                !found.is_empty()
                    && found.iter().all(|violation| {
                        violation.subject == Subject::Unit(unit)
                            && violation.detail.ends_with(&said)
                    }),
                "{found:?}"
            );
        }
        // Back in service by the time the admission is taken: repaired.
        assert_eq!(judged(3, true), Vec::new());
    }
}
