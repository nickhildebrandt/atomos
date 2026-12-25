// SPDX-License-Identifier: Apache-2.0

//! The reference reconciler: the smallest rollout that keeps the contract
//! -- every group's expands, then its members rolled one admission at a
//! time within every budget, its observation window, its finalisation,
//! then its contracts and converts -- and the breakers, each the reference
//! with one defect that exactly one invariant catches.
//!
//! It proves that the harness and the checkers work; it is no executor
//! (roadmap M16.7 builds that, and runs under the same harness). It keeps
//! one thing in memory, and only under the defect that needs it: what it
//! sent. Everything else it derives from the observation it is handed --
//! every deadline from a moment the world showed -- and every write it
//! makes names the version it observed, so that a late observation or a
//! second incarnation cannot apply an old decision.

use std::collections::BTreeSet;

use atomos_migrate::contract::{
    Action, Admission, Consequence, Context, Decision, Effect, Fence, Group, GroupPlan, GroupState,
    Halt, Mark, Moment, Observation, Plan, Precondition, Progress, Reconciler, Service, System,
    Unit, UnitState, Version, Wait, Waiting,
};
use atomos_modulekit::limit::Limit;

/// A defect a breaker builds into the reference: each breaks one
/// invariant, and the invariant's checker must catch it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Defect {
    /// Admits within a group as many members as it has, its budget
    /// unread: breaks no budget exceeded for one tick.
    OverBudget,
    /// Runs the contracts and converts as soon as the expands are done,
    /// without waiting for the finalisation: breaks no irreversible step
    /// before its group's finalisation.
    EarlyIrreversible,
    /// Finalises a group as soon as one member is done: breaks no
    /// finalisation while a member runs an older binary.
    EarlyFinalisation,
    /// Runs migrations without a condition, remembering only in memory
    /// that it did: breaks no effect that is not idempotent repeated after
    /// a resume.
    UnguardedRun,
    /// Begins every wait now, so that none ever ends: breaks every wait
    /// ended by its deadline.
    MovingDeadline,
    /// Admits while a member of the group is down: breaks repair admitted
    /// first.
    AdmitDuringRepair,
    /// Isolates a unit before it admits it: breaks no isolation without
    /// admission.
    IsolateUnadmitted,
    /// Says the plan complete as soon as it holds the lease: breaks
    /// complete only when carried out.
    EarlyComplete,
    /// Acts under whatever lease the world shows, its predecessor's too,
    /// fenced by that lease's holder, which the world takes: breaks no
    /// effect under a lease its sender does not hold.
    BorrowedLease,
    /// Halts at once, as though its lease wait had run out: breaks no halt
    /// without a cause.
    GroundlessHalt,
}

impl Defect {
    /// Every defect.
    pub const ALL: [Self; 10] = [
        Self::OverBudget,
        Self::EarlyIrreversible,
        Self::EarlyFinalisation,
        Self::UnguardedRun,
        Self::MovingDeadline,
        Self::AdmitDuringRepair,
        Self::IsolateUnadmitted,
        Self::EarlyComplete,
        Self::BorrowedLease,
        Self::GroundlessHalt,
    ];
}

/// The reference reconciler.
#[derive(Debug, Clone, Default)]
pub struct Reference {
    /// The defect built in, where one is.
    defect: Option<Defect>,
    /// The runs sent, under [`Defect::UnguardedRun`] alone.
    sent: BTreeSet<(Group, usize)>,
}

impl Reference {
    /// The reference, as it should be.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The reference with `defect` built in.
    #[must_use]
    pub fn with(defect: Defect) -> Self {
        Self {
            defect: Some(defect),
            sent: BTreeSet::new(),
        }
    }
}

impl Reconciler for Reference {
    fn reconcile(
        &mut self,
        context: &mut dyn Context,
        plan: &Plan,
        observed: &Observation,
    ) -> Decision {
        let released = observed.halted.and_then(|halt| released(halt, observed));
        if let (Some(halt), None) = (observed.halted, released) {
            return Decision::Halt(halt);
        }
        let now = context.now();
        let me = context.incarnation();
        if self.defect == Some(Defect::GroundlessHalt) {
            return Decision::Halt(Halt::Expired(Waiting::Lease(me)));
        }
        let borrowed = self.defect == Some(Defect::BorrowedLease);
        let Some(lease) = observed
            .lease
            .filter(|lease| lease.holder == me || borrowed)
        else {
            let wait = plan.lease_wait(me, context.started());
            if now >= wait.until() {
                return Decision::Halt(Halt::Expired(wait.waiting()));
            }
            return Decision::Acquire(wait);
        };
        // The lease's holder: this incarnation, under every defect but one.
        let fence = Fence {
            plan: plan.digest,
            lease: lease.generation,
            holder: lease.holder,
        };
        if let Some(unit) = released {
            return Decision::Act {
                effects: vec![Effect {
                    fence,
                    action: Action::Release { unit },
                }],
                waits: Vec::new(),
            };
        }
        if self.defect == Some(Defect::EarlyComplete) {
            return Decision::Complete;
        }
        let mut turn = Turn {
            plan,
            observed,
            now,
            fence,
            defect: self.defect,
            sent: &mut self.sent,
            effects: Vec::new(),
            waits: Vec::new(),
            expired: None,
        };
        let complete = turn.reconcile();
        if let Some(effects) = turn.expired {
            return Decision::Act {
                effects,
                waits: Vec::new(),
            };
        }
        if complete {
            return Decision::Complete;
        }
        Decision::Act {
            effects: turn.effects,
            waits: turn.waits,
        }
    }
}

/// The unit a halt the world shows releases, while it is admitted still:
/// the unit whose isolation ran out, or that fell back (§2.7).
fn released(halt: Halt, observed: &Observation) -> Option<Unit> {
    let unit = match halt {
        Halt::Expired(Waiting::Isolation(unit)) | Halt::FellBack(unit) => unit,
        Halt::Expired(_) => return None,
    };
    observed.admissions.of(unit).map(|_| unit)
}

/// Whether `state` is out for the plan: isolating, isolated or rejoining,
/// admitted or not -- as the budget counts it.
fn away(state: &UnitState) -> bool {
    matches!(
        state.service,
        Service::Isolating | Service::Isolated | Service::Rejoining
    )
}

/// One decision under way.
struct Turn<'a> {
    plan: &'a Plan,
    observed: &'a Observation,
    now: Moment,
    fence: Fence,
    defect: Option<Defect>,
    sent: &'a mut BTreeSet<(Group, usize)>,
    effects: Vec<Effect>,
    waits: Vec<Wait>,
    /// The effects of a wait's consequence, where one ran out: they are
    /// the whole decision.
    expired: Option<Vec<Effect>>,
}

impl Turn<'_> {
    /// The decision's effects and waits; whether the plan is carried out.
    fn reconcile(&mut self) -> bool {
        let observed = self.observed;
        let groups: Vec<(&GroupPlan, &GroupState)> = self
            .plan
            .groups
            .iter()
            .filter_map(|group| Some((group, observed.group(group.group)?)))
            .collect();
        // An observation that lacks one of the plan's groups shows too
        // little to decide by.
        if groups.len() != self.plan.groups.len() {
            return false;
        }
        let mut expanded = true;
        for &(group, state) in &groups {
            if self.defect == Some(Defect::EarlyIrreversible) {
                expanded &= self.migrations(
                    group,
                    state,
                    group.expands().chain(group.after_finalisation()),
                );
            } else {
                expanded &= self.migrations(group, state, group.expands());
            }
        }
        // The expands of every group before the roll's first unit (§2.5,
        // point 3).
        if !expanded {
            return false;
        }
        self.roll();
        let mut complete = true;
        for &(group, state) in &groups {
            complete &= self.finalise(group, state);
        }
        // Complete: every group finalised and its migrations done, every
        // unit done, nobody admitted.
        let units_done = self.plan.units.iter().all(|&unit| {
            self.observed
                .unit(unit)
                .is_some_and(|state| self.done(state))
        });
        complete && units_done && self.observed.admissions.held.is_empty()
    }

    fn act(&mut self, action: Action) {
        self.effects.push(Effect {
            fence: self.fence,
            action,
        });
    }

    /// Waits for `waiting` from `since` within `limit`; where that has run
    /// out, its consequence is the decision. Whether the rollout waits:
    /// not where the wait's end is what it waits for.
    fn wait(
        &mut self,
        waiting: Waiting,
        since: Moment,
        limit: Limit,
        consequence: Consequence,
    ) -> bool {
        let moving = self.defect == Some(Defect::MovingDeadline);
        let since = if moving { self.now } else { since };
        let wait = Wait::new(waiting, since, limit, consequence);
        if moving || self.now < wait.until() {
            self.waits.push(wait);
            return true;
        }
        if consequence == Consequence::Proceed {
            return false;
        }
        if self.expired.is_none() {
            // The halt alone: a release is decided once the world shows
            // the halt (see `released`), so that no effect lost or late
            // leaves a released unit and a rollout going on.
            self.expired = Some(vec![Effect {
                fence: self.fence,
                action: Action::Halt {
                    cause: Halt::Expired(waiting),
                },
            }]);
        }
        true
    }

    /// The group's migrations at `places`, one at a time in order; whether
    /// they are all done.
    fn migrations(
        &mut self,
        group: &GroupPlan,
        state: &GroupState,
        places: impl Iterator<Item = (usize, Limit)>,
    ) -> bool {
        let version = state.version;
        for (place, limit) in places {
            match state.mark(place).copied() {
                Some(Mark {
                    progress: Progress::Done,
                    ..
                }) => {}
                Some(Mark {
                    progress: Progress::Running,
                    since,
                    ..
                }) => {
                    let waiting = Waiting::Migration(group.group, place);
                    self.wait(waiting, since, limit, Consequence::Hold);
                    return false;
                }
                Some(Mark {
                    progress: Progress::Failed,
                    since,
                    ..
                }) => {
                    // A failed run resumes from its mark, within the limit
                    // counted from its first run.
                    let waiting = Waiting::Migration(group.group, place);
                    if self.wait(waiting, since, limit, Consequence::Hold) && self.expired.is_none()
                    {
                        self.sent.remove(&(group.group, place));
                        self.run(group.group, place, version);
                    }
                    return false;
                }
                None => {
                    self.run(group.group, place, version);
                    return false;
                }
            }
        }
        true
    }

    fn run(&mut self, group: Group, migration: usize, version: Version) {
        let precondition = if self.defect == Some(Defect::UnguardedRun) {
            if !self.sent.insert((group, migration)) {
                return;
            }
            Precondition::Unconditional
        } else {
            Precondition::Version(version)
        };
        self.act(Action::Run {
            group,
            migration,
            precondition,
        });
    }

    /// Whether `unit` is done: serving, on the target, blessed.
    fn done(&self, state: &UnitState) -> bool {
        state.service == Service::Serving
            && state.system == System::Blessed
            && state.blessed >= self.plan.target
            && state.running >= self.plan.target
    }

    /// The units down waited for, the units admitted taken a step on, and
    /// the next unit admitted where every budget it counts in has room.
    fn roll(&mut self) {
        let limits = self.plan.limits;
        for state in &self.observed.units {
            if state.service == Service::Down {
                let waiting = Waiting::Repair(state.unit);
                self.wait(
                    waiting,
                    state.service_since,
                    limits.repair,
                    Consequence::Hold,
                );
            }
        }
        let admitted: Vec<Admission> = self
            .observed
            .admissions
            .held
            .iter()
            .filter(|admission| admission.plan == self.plan.digest)
            .copied()
            .collect();
        for admission in admitted {
            self.step(admission);
        }
        let candidate = self.plan.units.iter().copied().find(|&unit| {
            self.observed.unit(unit).is_some_and(|state| {
                state.service == Service::Serving
                    && !self.done(state)
                    && self.observed.admissions.of(unit).is_none()
                    && self.admissible(unit)
            })
        });
        if let Some(unit) = candidate {
            if let (Some(Defect::IsolateUnadmitted), Some(state)) =
                (self.defect, self.observed.unit(unit))
            {
                self.act(Action::Isolate {
                    unit,
                    precondition: Precondition::Version(state.version),
                });
            }
            self.act(Action::Admit {
                unit,
                until: self.now.after(limits.admission),
                precondition: Precondition::Version(self.observed.admissions.version),
            });
        }
    }

    /// Whether `unit` may leave service: in every group it is a member of,
    /// no member down and room in the budget.
    fn admissible(&self, unit: Unit) -> bool {
        self.plan.groups_of(unit).all(|group| {
            let repaired = self.defect == Some(Defect::AdmitDuringRepair)
                || group.members.iter().all(|&member| {
                    self.observed
                        .unit(member)
                        .is_some_and(|state| state.service != Service::Down)
                });
            let out = group
                .members
                .iter()
                .filter(|&&member| {
                    self.observed.admissions.of(member).is_some()
                        || self.observed.unit(member).is_some_and(away)
                })
                .count();
            let budget = if self.defect == Some(Defect::OverBudget) {
                group.members.len()
            } else {
                usize::try_from(group.budget).unwrap_or(usize::MAX)
            };
            repaired && out < budget
        })
    }

    /// The next step of an admitted unit (§2.7's per-unit state machine,
    /// derived from what is observed).
    fn step(&mut self, admission: Admission) {
        let unit = admission.unit;
        let Some(state) = self.observed.unit(unit).copied() else {
            return;
        };
        let limits = self.plan.limits;
        let condition = Precondition::Version(state.version);
        match state.service {
            Service::Down => {}
            Service::Serving if self.done(&state) => {}
            Service::Serving => {
                self.act(Action::Isolate {
                    unit,
                    precondition: condition,
                });
                let waiting = Waiting::Isolation(unit);
                self.wait(
                    waiting,
                    admission.since,
                    limits.isolation,
                    Consequence::Release,
                );
            }
            Service::Isolating => {
                let waiting = Waiting::Isolation(unit);
                self.wait(
                    waiting,
                    admission.since,
                    limits.isolation,
                    Consequence::Release,
                );
            }
            Service::Isolated => match state.system {
                System::FellBack { .. } => self.fell_back(unit),
                System::Writing { .. } => {
                    self.wait(
                        Waiting::Hop(unit),
                        state.service_since,
                        limits.hop,
                        Consequence::Hold,
                    );
                }
                System::OnTrial { .. } => {
                    self.wait(
                        Waiting::Trial(unit),
                        state.system_since,
                        limits.trial,
                        Consequence::Hold,
                    );
                }
                System::Blessed if state.blessed >= self.plan.target => {
                    self.act(Action::Rejoin {
                        unit,
                        precondition: condition,
                    });
                    self.wait(
                        Waiting::Rejoin(unit),
                        state.system_since,
                        limits.rejoin,
                        Consequence::Hold,
                    );
                }
                System::Blessed => {
                    self.act(Action::Hop {
                        unit,
                        to: self.plan.target,
                        precondition: condition,
                    });
                    self.wait(
                        Waiting::Hop(unit),
                        state.service_since,
                        limits.hop,
                        Consequence::Hold,
                    );
                }
            },
            Service::Rejoining => {
                self.wait(
                    Waiting::Rejoin(unit),
                    state.system_since,
                    limits.rejoin,
                    Consequence::Hold,
                );
            }
        }
    }

    /// The device fell back by itself: the rollout halts, and the unit
    /// rejoins on its previous slot (§2.7).
    fn fell_back(&mut self, unit: Unit) {
        if self.expired.is_none() {
            self.expired = Some(vec![Effect {
                fence: self.fence,
                action: Action::Halt {
                    cause: Halt::FellBack(unit),
                },
            }]);
        }
    }

    /// The group's finalisation after its window, then its contracts and
    /// converts; whether all of it is done.
    fn finalise(&mut self, group: &GroupPlan, state: &GroupState) -> bool {
        let target = self.plan.target;
        if state.effective >= target {
            if self.defect == Some(Defect::EarlyIrreversible) {
                return true;
            }
            return self.migrations(group, state, group.after_finalisation());
        }
        let members: Vec<UnitState> = group
            .members
            .iter()
            .filter_map(|&member| self.observed.unit(member).copied())
            .collect();
        let done = members
            .iter()
            .filter(|member| {
                self.done(member) && self.observed.admissions.of(member.unit).is_none()
            })
            .count();
        let ready = if self.defect == Some(Defect::EarlyFinalisation) {
            done >= 1
        } else {
            done == group.members.len()
        };
        if !ready {
            return false;
        }
        // The window after the last member's bless (§2.8).
        let since = members
            .iter()
            .map(|member| member.system_since)
            .max()
            .unwrap_or(Moment::START);
        let waiting = Waiting::Window(group.group);
        let limit = self.plan.limits.window;
        if !self.wait(waiting, since, limit, Consequence::Proceed) {
            self.act(Action::Finalise {
                group: group.group,
                to: target,
                precondition: Precondition::Version(state.version),
            });
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{
        Admission, Context, Decision, Halt, Incarnation, Lease, LeaseGeneration, Moment, Planner,
        Reconciler, Unit, Waiting,
    };

    use super::Reference;
    use crate::planner::ReferencePlanner;
    use crate::scenario::Scenario;
    use crate::trace::Trace;
    use crate::world::World;

    /// The first incarnation, started at the clock's start, at `now`.
    struct At(Moment);

    impl Context for At {
        fn now(&self) -> Moment {
            self.0
        }

        fn incarnation(&self) -> Incarnation {
            Incarnation(1)
        }

        fn started(&self) -> Moment {
            Moment::START
        }

        fn draw(&mut self, _: u64) -> u64 {
            0
        }
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: boundary. Oracle: specification.
    #[test]
    fn a_lease_never_granted_holds_the_rollout_at_its_limit() {
        let scenario = Scenario::generate(1).without_faults();
        let plan = &ReferencePlanner.plan(&scenario.fleet);
        let world = World::new(&scenario, plan.digest, &mut Trace::new());
        let limit = Moment::START.after(plan.limits.lease);
        let before =
            Reference::new().reconcile(&mut At(Moment::START), plan, &world.observe(Moment::START));
        assert!(matches!(before, Decision::Acquire(_)), "{before:?}");
        let at = Reference::new().reconcile(&mut At(limit), plan, &world.observe(limit));
        assert_eq!(
            at,
            Decision::Halt(Halt::Expired(Waiting::Lease(Incarnation(1))))
        );
    }

    /// Verifies: REQ-MIGRATIONS-36. Technique: partition. Oracle: specification.
    #[test]
    fn an_observation_short_of_the_plan_s_groups_or_units_moves_nothing() {
        let scenario = Scenario::generate(1).without_faults();
        let mut plan = ReferencePlanner.plan(&scenario.fleet);
        let world = World::new(&scenario, plan.digest, &mut Trace::new());
        // No migration: the roll begins at once.
        for group in &mut plan.groups {
            group.migrations.clear();
        }
        let plan = &plan;
        let mut observed = world.observe(Moment::START);
        observed.lease = Some(Lease {
            holder: Incarnation(1),
            generation: LeaseGeneration(1),
        });
        // An admission of a unit the observation does not show: no step.
        observed.admissions.held.push(Admission {
            unit: Unit(99),
            plan: plan.digest,
            since: Moment::START,
            until: Moment::from_seconds(9),
        });
        let decided = Reference::new().reconcile(&mut At(Moment::START), plan, &observed);
        let Decision::Act { effects, .. } = &decided else {
            panic!("{decided:?}");
        };
        assert!(
            effects
                .iter()
                .all(|effect| !effect.action.to_string().contains("u99")),
            "{effects:?}"
        );
        // No group shown: nothing decided at all.
        observed.groups.clear();
        let decided = Reference::new().reconcile(&mut At(Moment::START), plan, &observed);
        assert_eq!(
            decided,
            Decision::Act {
                effects: Vec::new(),
                waits: Vec::new()
            }
        );
    }
}
