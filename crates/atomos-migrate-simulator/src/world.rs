// SPDX-License-Identifier: Apache-2.0

//! The simulated fleet: the truth the reconciler observes late and changes
//! only through effects, and the adversary's way into it.
//!
//! It behaves as the world the contract describes, ugly cases included
//! (CONTRIBUTING §7: a simulator models what the original does): an
//! isolation that never completes, a trial that falls back, a migration's
//! run that fails or hangs, a unit that crashes mid-hop and comes back on
//! its blessed generation, still cordoned. It refuses only what the real
//! world refuses: an effect of another plan or under a fence that is not
//! the lease as it stands, judged by the fence alone (fencing), a write
//! against a version that moved on (optimistic concurrency), a unit that
//! does not answer, and a hop of a unit still in service, which the
//! device's own updater refuses. Everything else it does as it is told --
//! a write without a condition, an isolation nobody admitted, an effect
//! fenced by a lease its sender does not hold -- so that the invariants,
//! not the world, judge the reconciler.

use atomos_migrate::contract::{
    Action, Admission, Admissions, Effect, Group, GroupState, Halt, Incarnation, Judged, Lease,
    LeaseGeneration, Mark, Moment, Observation, PlanDigest, Progress, Service, Standing, Store,
    System, Unit, UnitState, Version,
};
use atomos_modulekit::migration::names::Generation;

use crate::entropy::Entropy;
use crate::scenario::{Adversary, Scenario, Timing};
use crate::trace::{Event, Fault, Refusal, Trace};

/// Something the world does by itself, later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pending {
    /// A unit's isolation completes.
    Isolated(Unit, u64),
    /// A unit's next generation is written and started on trial.
    Written(Unit, u64, Generation),
    /// A unit's trial ends: blessed, or fallen back.
    Judged(Unit, u64, Generation, bool),
    /// A unit's rejoining completes.
    Rejoined(Unit, u64),
    /// A migration's run ends: done, or failed.
    Ran(Group, usize, bool),
    /// A crashed unit comes back.
    Restarted(Unit, u64),
}

/// One unit's truth beside what is observed of it.
#[derive(Debug, Clone, Copy)]
struct Truth {
    /// What is observed of it.
    state: UnitState,
    /// Its life: raised with every crash, so that what it had begun
    /// before does not complete after.
    epoch: u64,
    /// Whether it was out of service when it crashed: it comes back
    /// cordoned.
    cordoned: bool,
}

/// The simulated fleet.
#[derive(Debug, Clone)]
pub(crate) struct World {
    /// The plan the world was given, whose effects alone it applies.
    plan: PlanDigest,
    /// The rollout's lease.
    lease: Option<Lease>,
    /// Why the rollout holds, where it was halted.
    halted: Option<Halt>,
    /// The table of admissions.
    admissions: Admissions,
    /// Every unit.
    units: Vec<Truth>,
    /// Every group.
    groups: Vec<GroupState>,
    /// The last version given to any object.
    version: u64,
    /// The world's times.
    timing: Timing,
    /// The adversary's rates.
    adversary: Adversary,
}

impl World {
    /// The world `scenario` starts with, given the plan fenced by `plan`:
    /// every unit serving its blessed generation, every group at the
    /// generation before the target, no lease, no admission. Each is
    /// recorded in `trace`.
    pub(crate) fn new(scenario: &Scenario, plan: PlanDigest, trace: &mut Trace) -> Self {
        let mut world = Self {
            plan,
            lease: None,
            halted: None,
            admissions: Admissions {
                version: Version(0),
                held: Vec::new(),
            },
            units: Vec::new(),
            groups: Vec::new(),
            version: 0,
            timing: scenario.timing,
            adversary: scenario.adversary,
        };
        for &(unit, generation) in &scenario.units {
            let version = world.next_version();
            world.units.push(Truth {
                state: UnitState {
                    unit,
                    version,
                    service: Service::Serving,
                    service_since: Moment::START,
                    system: System::Blessed,
                    system_since: Moment::START,
                    running: generation,
                    blessed: generation,
                },
                epoch: 0,
                cordoned: false,
            });
        }
        for shape in &scenario.fleet.groups {
            let version = world.next_version();
            world.groups.push(GroupState {
                group: shape.group,
                version,
                effective: crate::scenario::SOURCE,
                marks: Vec::new(),
            });
        }
        for truth in &world.units {
            trace.record(Moment::START, Event::Unit(truth.state));
        }
        for group in &world.groups {
            trace.record(Moment::START, Event::Group(group.clone()));
        }
        trace.record(Moment::START, Event::Admissions(world.admissions.clone()));
        world
    }

    /// The world read at `now`.
    pub(crate) fn observe(&self, now: Moment) -> Observation {
        Observation {
            at: now,
            lease: self.lease,
            halted: self.halted,
            admissions: self.admissions.clone(),
            units: self.units.iter().map(|truth| truth.state).collect(),
            groups: self.groups.clone(),
        }
    }

    /// The units, for the adversary to choose from.
    pub(crate) fn unit_count(&self) -> u64 {
        u64::try_from(self.units.len()).unwrap_or(0)
    }

    /// A version no object had.
    fn next_version(&mut self) -> Version {
        self.version += 1;
        Version(self.version)
    }

    /// The lease asked for by `holder`: taken from whoever held it, under
    /// a newer generation, or kept where `holder` holds it already.
    pub(crate) fn acquire(&mut self, now: Moment, holder: Incarnation, trace: &mut Trace) {
        if self.lease.is_some_and(|lease| lease.holder == holder) {
            return;
        }
        let generation = LeaseGeneration(self.lease.map_or(1, |lease| lease.generation.0 + 1));
        let lease = Lease { holder, generation };
        self.lease = Some(lease);
        trace.record(now, Event::Granted(lease));
    }

    /// `effect`, sent by `incarnation` from the world read at `basis`,
    /// taken at `now` or refused, as the world does -- the record of it
    /// first, then each change it makes; what the world will do of it by
    /// itself is returned, each with its moment. The world judges it as
    /// every store does ([`write`](atomos_migrate::contract::write)).
    pub(crate) fn apply(
        &mut self,
        now: Moment,
        sent: (Incarnation, Moment),
        effect: Effect,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let written = atomos_migrate::contract::write(
            &mut Arrival {
                world: self,
                now,
                sent,
                entropy,
                trace,
            },
            effect,
        );
        written.unwrap_or_else(|refused| {
            let (incarnation, basis) = sent;
            trace.record(
                now,
                Event::Applied {
                    incarnation,
                    basis,
                    effect,
                    refused: Some(refused),
                },
            );
            Vec::new()
        })
    }

    /// The truth of `unit`, a copy.
    fn found(&self, unit: Unit) -> Option<Truth> {
        self.units
            .iter()
            .find(|truth| truth.state.unit == unit)
            .copied()
    }

    /// The truth of `unit`.
    fn truth(&mut self, unit: Unit) -> Option<&mut Truth> {
        self.units.iter_mut().find(|truth| truth.state.unit == unit)
    }

    /// A change of `unit`'s state by `change`, under a new version,
    /// recorded.
    fn change(
        &mut self,
        now: Moment,
        unit: Unit,
        trace: &mut Trace,
        change: impl FnOnce(&mut Truth),
    ) {
        let version = self.next_version();
        if let Some(truth) = self.truth(unit) {
            change(truth);
            truth.state.version = version;
            trace.record(now, Event::Unit(truth.state));
        }
    }

    /// The admissions changed by `change`, under a new version, recorded.
    fn change_admissions(
        &mut self,
        now: Moment,
        trace: &mut Trace,
        change: impl FnOnce(&mut Vec<Admission>),
    ) {
        let version = self.next_version();
        change(&mut self.admissions.held);
        self.admissions.version = version;
        trace.record(now, Event::Admissions(self.admissions.clone()));
    }

    fn admit(
        &mut self,
        now: Moment,
        unit: Unit,
        until: Moment,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        if self.admissions.of(unit).is_some() {
            return Vec::new();
        }
        let plan = self.plan;
        self.change_admissions(now, trace, |held| {
            held.push(Admission {
                unit,
                plan,
                since: now,
                until,
            });
            held.sort_by_key(|admission| admission.unit);
        });
        // The admission is the unit's too: a write against the unit as it
        // was before it is refused.
        self.change(now, unit, trace, |_| {});
        Vec::new()
    }

    fn release(
        &mut self,
        now: Moment,
        unit: Unit,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        if self.admissions.of(unit).is_none() {
            return Vec::new();
        }
        self.change_admissions(now, trace, |held| {
            held.retain(|admission| admission.unit != unit);
        });
        let out = self
            .units
            .iter()
            .find(|truth| truth.state.unit == unit)
            .map(|truth| (truth.state.service, truth.epoch));
        if let Some((Service::Isolating | Service::Isolated, epoch)) = out {
            self.change(now, unit, trace, |truth| {
                truth.state.service = Service::Rejoining;
                truth.state.service_since = now;
            });
            let done = now.plus(seconds(entropy, self.timing.rejoin));
            return vec![(done, Pending::Rejoined(unit, epoch))];
        }
        self.change(now, unit, trace, |_| {});
        Vec::new()
    }

    fn isolate(
        &mut self,
        now: Moment,
        unit: Unit,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let Some(truth) = self.found(unit) else {
            return Vec::new();
        };
        if !matches!(truth.state.service, Service::Serving | Service::Rejoining) {
            return Vec::new();
        }
        self.change(now, unit, trace, |truth| {
            truth.state.service = Service::Isolating;
            truth.state.service_since = now;
        });
        if entropy.chance(self.adversary.fail) {
            // A drain that never ends: a disruption budget that never
            // allows an eviction (§2.7's table).
            trace.record(now, Event::Fault(Fault::Fail(unit)));
            return Vec::new();
        }
        let done = now.plus(seconds(entropy, self.timing.isolation));
        vec![(done, Pending::Isolated(unit, truth.epoch))]
    }

    fn hop(
        &mut self,
        now: Moment,
        unit: Unit,
        to: Generation,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let Some(truth) = self.found(unit) else {
            return Vec::new();
        };
        let busy = matches!(
            truth.state.system,
            System::Writing { .. } | System::OnTrial { .. }
        );
        if busy || truth.state.blessed >= to {
            return Vec::new();
        }
        self.change(now, unit, trace, |truth| {
            truth.state.system = System::Writing { to };
            truth.state.system_since = now;
        });
        let done = now.plus(seconds(entropy, self.timing.hop));
        vec![(done, Pending::Written(unit, truth.epoch, to))]
    }

    fn rejoin(
        &mut self,
        now: Moment,
        unit: Unit,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let Some(truth) = self.found(unit) else {
            return Vec::new();
        };
        if !matches!(truth.state.service, Service::Isolating | Service::Isolated) {
            return Vec::new();
        }
        self.change(now, unit, trace, |truth| {
            truth.state.service = Service::Rejoining;
            truth.state.service_since = now;
        });
        let done = now.plus(seconds(entropy, self.timing.rejoin));
        vec![(done, Pending::Rejoined(unit, truth.epoch))]
    }

    fn finalise(
        &mut self,
        now: Moment,
        group: Group,
        to: Generation,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let version = self.next_version();
        let raised = self
            .groups
            .iter_mut()
            .find(|state| state.group == group && state.effective < to);
        if let Some(state) = raised {
            state.effective = to;
            state.version = version;
            trace.record(now, Event::Group(state.clone()));
        }
        Vec::new()
    }

    fn run(
        &mut self,
        now: Moment,
        group: Group,
        migration: usize,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let version = self.next_version();
        let Some(state) = self.groups.iter_mut().find(|state| state.group == group) else {
            return Vec::new();
        };
        // Run on any mark, the world runs it: on a failed one it resumes;
        // on one that runs or is done, it does its work a second time.
        match state
            .marks
            .iter_mut()
            .find(|mark| mark.migration == migration)
        {
            Some(mark) => mark.progress = Progress::Running,
            None => state.marks.push(Mark {
                migration,
                since: now,
                progress: Progress::Running,
            }),
        }
        state.version = version;
        trace.record(now, Event::Group(state.clone()));
        let failed = entropy.chance(self.adversary.fail);
        if failed {
            trace.record(now, Event::Fault(Fault::FailRun(group, migration)));
        }
        if failed && entropy.chance(500) {
            // A run that hangs: it never ends by itself.
            return Vec::new();
        }
        let done = now.plus(seconds(entropy, self.timing.run));
        vec![(done, Pending::Ran(group, migration, !failed))]
    }

    /// `unit` crashed at `now`: down, what it had begun lost, its blessed
    /// generation kept; it comes back on its own, still cordoned where it
    /// was out of service.
    pub(crate) fn crash(
        &mut self,
        now: Moment,
        unit: Unit,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let admitted = self.admissions.of(unit).is_some();
        let Some(truth) = self
            .units
            .iter()
            .find(|truth| truth.state.unit == unit)
            .copied()
        else {
            return Vec::new();
        };
        if truth.state.service == Service::Down {
            return Vec::new();
        }
        trace.record(now, Event::Fault(Fault::Crash(unit)));
        self.change(now, unit, trace, |truth| {
            truth.cordoned = admitted || truth.state.service != Service::Serving;
            truth.epoch += 1;
            truth.state.service = Service::Down;
            truth.state.service_since = now;
            match truth.state.system {
                System::Writing { .. } => {
                    // The write is lost; it runs what it had.
                    truth.state.system = System::Blessed;
                    truth.state.system_since = now;
                }
                System::OnTrial { to } => {
                    // A crash on trial: its boot counting falls back.
                    truth.state.system = System::FellBack { from: to };
                    truth.state.system_since = now;
                    truth.state.running = truth.state.blessed;
                }
                System::Blessed | System::FellBack { .. } => {}
            }
        });
        let back = now.plus(seconds(entropy, self.timing.down));
        vec![(back, Pending::Restarted(unit, truth.epoch + 1))]
    }

    /// What the world does by itself at `now`: `pending` completes, unless
    /// the unit it belongs to crashed since it began.
    pub(crate) fn complete(
        &mut self,
        now: Moment,
        pending: Pending,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        let alive = |world: &Self, unit: Unit, epoch: u64| {
            world
                .units
                .iter()
                .any(|truth| truth.state.unit == unit && truth.epoch == epoch)
        };
        // A step completes only where its unit still takes it.
        let taking = |world: &Self, unit: Unit, epoch: u64, service: Service| {
            world.units.iter().any(|truth| {
                truth.state.unit == unit && truth.epoch == epoch && truth.state.service == service
            })
        };
        match pending {
            Pending::Isolated(unit, epoch) if taking(self, unit, epoch, Service::Isolating) => {
                self.change(now, unit, trace, |truth| {
                    truth.state.service = Service::Isolated;
                    truth.state.service_since = now;
                });
                Vec::new()
            }
            Pending::Written(unit, epoch, to) if alive(self, unit, epoch) => {
                let isolated = taking(self, unit, epoch, Service::Isolated);
                self.written(now, (unit, epoch, to), isolated, entropy, trace)
            }
            Pending::Judged(unit, epoch, to, blessed) if alive(self, unit, epoch) => {
                self.change(now, unit, trace, |truth| {
                    truth.state.system_since = now;
                    if blessed {
                        truth.state.system = System::Blessed;
                        truth.state.blessed = to;
                    } else {
                        truth.state.system = System::FellBack { from: to };
                        truth.state.running = truth.state.blessed;
                    }
                });
                Vec::new()
            }
            Pending::Rejoined(unit, epoch) if taking(self, unit, epoch, Service::Rejoining) => {
                self.change(now, unit, trace, |truth| {
                    truth.state.service = Service::Serving;
                    truth.state.service_since = now;
                    truth.cordoned = false;
                });
                if self.admissions.of(unit).is_some() {
                    self.change_admissions(now, trace, |held| {
                        held.retain(|admission| admission.unit != unit);
                    });
                }
                Vec::new()
            }
            Pending::Restarted(unit, epoch) if alive(self, unit, epoch) => {
                self.change(now, unit, trace, |truth| {
                    truth.state.service = if truth.cordoned {
                        Service::Isolated
                    } else {
                        Service::Serving
                    };
                    truth.state.service_since = now;
                    // Its system started again: what it runs, it runs
                    // since now.
                    truth.state.system_since = now;
                });
                Vec::new()
            }
            Pending::Ran(group, migration, done) => {
                self.ran(now, (group, migration), done, trace);
                Vec::new()
            }
            Pending::Isolated(..)
            | Pending::Written(..)
            | Pending::Judged(..)
            | Pending::Rejoined(..)
            | Pending::Restarted(..) => Vec::new(),
        }
    }

    /// A unit's write of `to` ended: started on trial where the unit is
    /// isolated still; abandoned where it left isolation before, the unit
    /// running what it had.
    fn written(
        &mut self,
        now: Moment,
        (unit, epoch, to): (Unit, u64, Generation),
        isolated: bool,
        entropy: &mut Entropy,
        trace: &mut Trace,
    ) -> Vec<(Moment, Pending)> {
        if !isolated {
            self.change(now, unit, trace, |truth| {
                truth.state.system = System::Blessed;
                truth.state.system_since = now;
            });
            return Vec::new();
        }
        self.change(now, unit, trace, |truth| {
            truth.state.system = System::OnTrial { to };
            truth.state.system_since = now;
            truth.state.running = to;
        });
        let fails = entropy.chance(self.adversary.fail);
        if fails {
            trace.record(now, Event::Fault(Fault::Fail(unit)));
        }
        let judged = now.plus(seconds(entropy, self.timing.trial));
        vec![(judged, Pending::Judged(unit, epoch, to, !fails))]
    }

    /// A migration's run ended, `done` or failed: its mark says so, where
    /// it is running still.
    fn ran(
        &mut self,
        now: Moment,
        (group, migration): (Group, usize),
        done: bool,
        trace: &mut Trace,
    ) {
        let version = self.next_version();
        let mark = self
            .groups
            .iter_mut()
            .find(|state| state.group == group)
            .and_then(|state| {
                let running = state.marks.iter_mut().find(|mark| {
                    mark.migration == migration && mark.progress == Progress::Running
                })?;
                running.progress = if done {
                    Progress::Done
                } else {
                    Progress::Failed
                };
                state.version = version;
                Some(state.clone())
            });
        if let Some(state) = mark {
            trace.record(now, Event::Group(state));
        }
    }
}

/// A duration from `range`, in seconds.
fn seconds(entropy: &mut Entropy, (low, high): (u64, u64)) -> std::time::Duration {
    std::time::Duration::from_secs(entropy.between(low, high))
}

/// An effect arriving at the world: the world as the store the simulated
/// reconciler's effects are written to, judged as every store judges them.
struct Arrival<'w> {
    /// The world.
    world: &'w mut World,
    /// When the effect arrives.
    now: Moment,
    /// Who sent it, from the world read when.
    sent: (Incarnation, Moment),
    /// The run's chance.
    entropy: &'w mut Entropy,
    /// The run's record.
    trace: &'w mut Trace,
}

impl Store for Arrival<'_> {
    type Applied = Vec<(Moment, Pending)>;
    type Error = Refusal;

    fn standing(&self) -> Standing {
        // The lease fences by the fence alone, as an API server judges a
        // write: the generation granted last and its holder. Who sent the
        // effect, the world cannot know; what an older incarnation sent
        // under the lease it held counts until a newer one takes it.
        Standing {
            plan: self.world.plan,
            lease: self.world.lease,
        }
    }

    /// The version of the object `action` names: a unit that does not
    /// answer, or a group the world lacks, refuses it; a hop of a unit in
    /// service at the version it names is refused as one not isolated.
    fn version(&self, action: Action) -> Result<Option<Version>, Refusal> {
        let world = &*self.world;
        let unit = |subject: Unit| {
            world
                .units
                .iter()
                .find(|truth| truth.state.unit == subject)
                .map(|truth| truth.state)
                .filter(|state| state.service != Service::Down)
                .ok_or(Refusal::Unreachable)
        };
        let group = |subject: Group| {
            world
                .groups
                .iter()
                .find(|state| state.group == subject)
                .map(|state| Some(state.version))
                .ok_or(Refusal::Unreachable)
        };
        match action {
            Action::Release { .. } | Action::Halt { .. } => Ok(None),
            Action::Admit { .. } => Ok(Some(world.admissions.version)),
            Action::Isolate { unit: subject, .. } | Action::Rejoin { unit: subject, .. } => {
                unit(subject).map(|state| Some(state.version))
            }
            Action::Hop {
                unit: subject,
                precondition,
                ..
            } => unit(subject).and_then(|state| {
                if precondition.holds(state.version) && state.service != Service::Isolated {
                    Err(Refusal::NotIsolated)
                } else {
                    Ok(Some(state.version))
                }
            }),
            Action::Finalise { group: subject, .. } | Action::Run { group: subject, .. } => {
                group(subject)
            }
        }
    }

    fn apply(&mut self, judged: Judged) -> Result<Self::Applied, Refusal> {
        let effect = judged.effect();
        let (incarnation, basis) = self.sent;
        let (now, world, entropy, trace) = (
            self.now,
            &mut *self.world,
            &mut *self.entropy,
            &mut *self.trace,
        );
        trace.record(
            now,
            Event::Applied {
                incarnation,
                basis,
                effect,
                refused: None,
            },
        );
        Ok(match effect.action {
            Action::Admit { unit, until, .. } => world.admit(now, unit, until, trace),
            Action::Release { unit } => world.release(now, unit, entropy, trace),
            Action::Isolate { unit, .. } => world.isolate(now, unit, entropy, trace),
            Action::Hop { unit, to, .. } => world.hop(now, unit, to, entropy, trace),
            Action::Rejoin { unit, .. } => world.rejoin(now, unit, entropy, trace),
            Action::Finalise { group, to, .. } => world.finalise(now, group, to, trace),
            Action::Halt { cause } => {
                world.halted = world.halted.or(Some(cause));
                Vec::new()
            }
            Action::Run {
                group, migration, ..
            } => world.run(now, group, migration, entropy, trace),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{
        self, Action, Effect, Fence, Group, Halt, Incarnation, LeaseGeneration, Moment, PlanDigest,
        Planner, Precondition, Service, System, Unit, Version,
    };

    use super::{Pending, World};
    use crate::entropy::Entropy;
    use crate::planner::planner;
    use crate::scenario::{Scenario, TARGET};
    use crate::trace::{Event, Refusal, Trace};

    /// The digest of the planner's plan for `scenario`.
    fn digest(scenario: &Scenario) -> PlanDigest {
        planner().plan(&scenario.fleet).digest
    }

    /// A world without faults, its lease held by the first incarnation.
    fn world() -> (Scenario, World, Trace, Entropy) {
        let scenario = Scenario::generate(1).without_faults();
        let mut trace = Trace::new();
        let mut world = World::new(&scenario, digest(&scenario), &mut trace);
        world.acquire(Moment::START, Incarnation(1), &mut trace);
        (scenario, world, trace, Entropy::new(1))
    }

    /// `action`, fenced by the scenario's plan and the first incarnation's
    /// lease of generation `lease`.
    fn fenced(scenario: &Scenario, lease: u64, action: Action) -> Effect {
        fenced_by(scenario, 1, lease, action)
    }

    /// `action`, fenced by the scenario's plan and the lease of generation
    /// `lease` held by incarnation `holder`.
    fn fenced_by(scenario: &Scenario, holder: u64, lease: u64, action: Action) -> Effect {
        Effect {
            fence: Fence {
                plan: digest(scenario),
                lease: LeaseGeneration(lease),
                holder: Incarnation(holder),
            },
            action,
        }
    }

    /// How the world took the last effect: why it refused it, or none.
    fn taken(trace: &Trace) -> Option<Refusal> {
        trace
            .events()
            .iter()
            .rev()
            .find_map(|(_, event)| match event {
                Event::Applied { refused, .. } => Some(*refused),
                _ => None,
            })?
    }

    /// `unit`'s version as the world has it.
    fn version(world: &World, unit: Unit) -> Version {
        world
            .found(unit)
            .map_or(Version(0), |truth| truth.state.version)
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn the_world_refuses_another_plan_and_a_unit_or_group_it_does_not_know() {
        let (scenario, mut world, mut trace, mut entropy) = world();
        let now = Moment::from_seconds(5);
        let mut apply = |world: &mut World, effect: Effect, trace: &mut Trace| {
            world.apply(now, (Incarnation(1), now), effect, &mut entropy, trace);
            taken(trace)
        };
        // Another plan.
        let other = Effect {
            fence: Fence {
                plan: PlanDigest([0xff; 32]),
                lease: LeaseGeneration(1),
                holder: Incarnation(1),
            },
            action: Action::Release { unit: Unit(0) },
        };
        assert_eq!(
            apply(&mut world, other, &mut trace),
            Some(Refusal::Judged(contract::Refusal::OtherPlan))
        );
        // A unit or group the world does not know.
        for action in [
            Action::Isolate {
                unit: Unit(99),
                precondition: Precondition::Unconditional,
            },
            Action::Rejoin {
                unit: Unit(99),
                precondition: Precondition::Unconditional,
            },
            Action::Hop {
                unit: Unit(99),
                to: TARGET,
                precondition: Precondition::Unconditional,
            },
            Action::Finalise {
                group: Group(99),
                to: TARGET,
                precondition: Precondition::Unconditional,
            },
            Action::Run {
                group: Group(99),
                migration: 0,
                precondition: Precondition::Unconditional,
            },
        ] {
            let effect = fenced(&scenario, 1, action);
            assert_eq!(
                apply(&mut world, effect, &mut trace),
                Some(Refusal::Unreachable),
                "{action}"
            );
        }
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn the_world_refuses_a_version_moved_on_a_hop_in_service_and_a_unit_down_alone() {
        let (scenario, mut world, mut trace, mut entropy) = world();
        let now = Moment::from_seconds(5);
        let mut apply = |world: &mut World, effect: Effect, trace: &mut Trace| {
            world.apply(now, (Incarnation(1), now), effect, &mut entropy, trace);
            taken(trace)
        };
        let unit = Unit(0);
        let current = version(&world, unit);
        // A hop of a unit in service, written against its version; and one
        // written against another, which the version refuses first.
        let hop = |precondition| Action::Hop {
            unit,
            to: TARGET,
            precondition,
        };
        let effect = fenced(&scenario, 1, hop(Precondition::Version(current)));
        assert_eq!(
            apply(&mut world, effect, &mut trace),
            Some(Refusal::NotIsolated)
        );
        let effect = fenced(&scenario, 1, hop(Precondition::Version(Version(9999))));
        assert_eq!(
            apply(&mut world, effect, &mut trace),
            Some(Refusal::Judged(contract::Refusal::Precondition))
        );
        // An admission against a table that moved on.
        let admit = Action::Admit {
            unit,
            until: Moment::from_seconds(99),
            precondition: Precondition::Version(Version(9999)),
        };
        assert_eq!(
            apply(&mut world, fenced(&scenario, 1, admit), &mut trace),
            Some(Refusal::Judged(contract::Refusal::Precondition))
        );
        // A release and a halt are never refused under the newest lease.
        let release = fenced(&scenario, 1, Action::Release { unit });
        assert_eq!(apply(&mut world, release, &mut trace), None);
        let halt = Action::Halt {
            cause: Halt::FellBack(unit),
        };
        assert_eq!(
            apply(&mut world, fenced(&scenario, 1, halt), &mut trace),
            None
        );
        assert_eq!(world.observe(now).halted, Some(Halt::FellBack(unit)));
        // A unit down does not answer.
        let back = world.crash(now, unit, &mut Entropy::new(2), &mut trace);
        assert_eq!(back.len(), 1);
        let isolate = Action::Isolate {
            unit,
            precondition: Precondition::Unconditional,
        };
        assert_eq!(
            apply(&mut world, fenced(&scenario, 1, isolate), &mut trace),
            Some(Refusal::Unreachable)
        );
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn the_lease_fences_by_its_generation_granted_and_its_holder_alone() {
        let (scenario, mut world, mut trace, mut entropy) = world();
        let now = Moment::from_seconds(5);
        let release =
            |holder, lease| fenced_by(&scenario, holder, lease, Action::Release { unit: Unit(0) });
        // The world judges the fence, never who sent it: every effect here
        // is sent by the third incarnation, which holds nothing.
        let mut sent = |world: &mut World, effect: Effect, trace: &mut Trace| {
            world.apply(now, (Incarnation(3), now), effect, &mut entropy, trace);
            taken(trace)
        };
        // The first incarnation holds generation 1. Its holder with another
        // generation, and another holder with its generation, are refused.
        assert_eq!(
            sent(&mut world, release(1, 2), &mut trace),
            Some(Refusal::Judged(contract::Refusal::StaleLease))
        );
        assert_eq!(
            sent(&mut world, release(2, 1), &mut trace),
            Some(Refusal::Judged(contract::Refusal::StaleLease))
        );
        assert_eq!(sent(&mut world, release(1, 1), &mut trace), None);
        // The second takes the lease; its holder asking again changes
        // nothing.
        world.acquire(now, Incarnation(2), &mut trace);
        let events = trace.events().len();
        world.acquire(now, Incarnation(2), &mut trace);
        assert_eq!(trace.events().len(), events);
        // The first's fence, under either generation, is refused now; the
        // second's under the first generation too; the lease as it stands
        // is taken.
        assert_eq!(
            sent(&mut world, release(1, 1), &mut trace),
            Some(Refusal::Judged(contract::Refusal::StaleLease))
        );
        assert_eq!(
            sent(&mut world, release(1, 2), &mut trace),
            Some(Refusal::Judged(contract::Refusal::StaleLease))
        );
        assert_eq!(
            sent(&mut world, release(2, 1), &mut trace),
            Some(Refusal::Judged(contract::Refusal::StaleLease))
        );
        assert_eq!(sent(&mut world, release(2, 2), &mut trace), None);
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn the_world_refuses_everything_before_any_lease_was_granted() {
        let scenario = Scenario::generate(1).without_faults();
        let mut trace = Trace::new();
        let mut world = World::new(&scenario, digest(&scenario), &mut trace);
        let effect = fenced(&scenario, 1, Action::Release { unit: Unit(0) });
        world.apply(
            Moment::START,
            (Incarnation(1), Moment::START),
            effect,
            &mut Entropy::new(1),
            &mut trace,
        );
        assert_eq!(
            taken(&trace),
            Some(Refusal::Judged(contract::Refusal::StaleLease))
        );
    }

    /// A world with its trace and its chance, for steps that must change
    /// nothing.
    struct Bench {
        world: World,
        trace: Trace,
        entropy: Entropy,
    }

    impl Bench {
        fn new() -> Self {
            let (_, world, trace, entropy) = world();
            Self {
                world,
                trace,
                entropy,
            }
        }

        /// Takes `step`, holding that it records nothing and leaves nothing
        /// for the world to do later.
        fn unchanged(
            &mut self,
            step: impl FnOnce(&mut World, &mut Trace, &mut Entropy) -> Vec<(Moment, Pending)>,
        ) {
            let events = self.trace.events().len();
            let pending = step(&mut self.world, &mut self.trace, &mut self.entropy);
            assert_eq!(pending, Vec::new());
            assert_eq!(self.trace.events().len(), events);
        }
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_on_a_unit_or_group_the_world_does_not_know_records_nothing() {
        let mut bench = Bench::new();
        let now = Moment::from_seconds(5);
        let stranger = Unit(99);
        bench.unchanged(|world, trace, entropy| world.isolate(now, stranger, entropy, trace));
        bench.unchanged(|world, trace, entropy| world.hop(now, stranger, TARGET, entropy, trace));
        bench.unchanged(|world, trace, entropy| world.rejoin(now, stranger, entropy, trace));
        bench.unchanged(|world, trace, entropy| world.run(now, Group(99), 0, entropy, trace));
        bench.unchanged(|world, trace, entropy| world.crash(now, stranger, entropy, trace));
        bench.unchanged(|world, trace, _| {
            world.change(now, stranger, trace, |_| {});
            Vec::new()
        });
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_write_ended_on_a_unit_out_of_isolation_is_abandoned_and_never_tried() {
        let (_, mut world, mut trace, mut entropy) = world();
        let now = Moment::from_seconds(5);
        let unit = Unit(0);
        world.admit(now, unit, Moment::from_seconds(9999), &mut trace);
        for (at, pending) in world.isolate(now, unit, &mut entropy, &mut trace) {
            world.complete(at, pending, &mut entropy, &mut trace);
        }
        let written = world.hop(now, unit, TARGET, &mut entropy, &mut trace);
        assert_eq!(written.len(), 1);
        // Rejoined before its write ended.
        for (at, pending) in world.rejoin(now, unit, &mut entropy, &mut trace) {
            world.complete(at, pending, &mut entropy, &mut trace);
        }
        for (at, pending) in written {
            let judged = world.complete(at, pending, &mut entropy, &mut trace);
            assert_eq!(judged, Vec::new());
        }
        let state = world.found(unit).map(|truth| truth.state);
        assert_eq!(state.map(|state| state.service), Some(Service::Serving));
        assert_eq!(state.map(|state| state.system), Some(System::Blessed));
        assert_eq!(
            state.map(|state| state.running),
            Some(crate::scenario::SOURCE)
        );
    }

    /// Verifies: REQ-MIGRATIONS-32, REQ-MIGRATIONS-37. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_step_a_unit_s_state_does_not_take_records_nothing() {
        let mut bench = Bench::new();
        let now = Moment::from_seconds(5);
        let unit = Unit(0);
        // A unit serving: rejoined already, released with no admission.
        bench.unchanged(|world, trace, entropy| world.rejoin(now, unit, entropy, trace));
        bench.unchanged(|world, trace, entropy| world.release(now, unit, entropy, trace));
        // A finalisation that raises nothing.
        bench.unchanged(|world, trace, _| {
            world.finalise(now, Group(0), crate::scenario::SOURCE, trace)
        });
        // An admission held already.
        bench
            .world
            .admit(now, unit, Moment::from_seconds(99), &mut bench.trace);
        bench.unchanged(|world, trace, _| world.admit(now, unit, Moment::from_seconds(99), trace));
        // Isolated: isolating again, and hopping while it writes.
        for (at, pending) in bench
            .world
            .isolate(now, unit, &mut bench.entropy, &mut bench.trace)
        {
            bench
                .world
                .complete(at, pending, &mut bench.entropy, &mut bench.trace);
        }
        assert_eq!(
            bench.world.found(unit).map(|truth| truth.state.service),
            Some(Service::Isolated)
        );
        bench.unchanged(|world, trace, entropy| world.isolate(now, unit, entropy, trace));
        let written = bench
            .world
            .hop(now, unit, TARGET, &mut bench.entropy, &mut bench.trace);
        assert_eq!(written.len(), 1);
        bench.unchanged(|world, trace, entropy| world.hop(now, unit, TARGET, entropy, trace));
        // Down, it crashes no further; what it began is not completed.
        bench
            .world
            .crash(now, unit, &mut bench.entropy, &mut bench.trace);
        bench.unchanged(|world, trace, entropy| world.crash(now, unit, entropy, trace));
        for (at, pending) in written {
            bench.unchanged(|world, trace, entropy| world.complete(at, pending, entropy, trace));
        }
        assert_eq!(
            bench.world.found(unit).map(|truth| truth.state.system),
            Some(System::Blessed)
        );
        // An isolation or a rejoining that completes for a unit no longer
        // isolating or rejoining, and a run's end with no run under way,
        // change nothing.
        let alive = bench.world.found(unit).map_or(0, |truth| truth.epoch);
        for pending in [
            Pending::Rejoined(unit, alive),
            Pending::Isolated(unit, alive),
            Pending::Ran(Group(0), 0, true),
        ] {
            bench.unchanged(|world, trace, entropy| world.complete(now, pending, entropy, trace));
        }
        assert_eq!(
            bench.world.found(unit).map(|truth| truth.state.service),
            Some(Service::Down)
        );
    }
}
