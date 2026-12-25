// SPDX-License-Identifier: Apache-2.0

//! The scheduler: one run of a reconciler against the simulated fleet, the
//! adversary in between, every event in one deterministic order.
//!
//! Events wait in one queue ordered by their moment and then by the order
//! they were scheduled in, so that two at the same moment always run in
//! the same order and the same scenario gives the same trace to the byte
//! (the deterministic simulation of `FoundationDB` and `TigerBeetle`,
//! atomos-migrations §2.11 level 1). Nothing reads a clock or a source of chance
//! but the scenario's.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use atomos_migrate::contract::{
    Context, Decision, Effect, Incarnation, Moment, Observation, Plan, Planner, Reconciler, Wait,
};

use crate::entropy::Entropy;
use crate::invariants::{self, Violation};
use crate::scenario::Scenario;
use crate::trace::{Ending, Event, Fault, Trace};
use crate::world::{Pending, World};

/// A run's result.
#[derive(Debug, Clone)]
pub struct Simulation {
    /// The plan the planner made, which the reconcilers carried out.
    pub plan: Plan,
    /// Its record.
    pub trace: Trace,
    /// How it ended.
    pub ending: Ending,
    /// Every invariant it broke, each at its moment.
    pub violations: Vec<Violation>,
}

/// What the scheduler runs, each at its moment.
#[derive(Debug, Clone)]
enum Item {
    /// The world is read for the driver, and the adversary acts.
    Read,
    /// An observation reaches the driver.
    Deliver(Observation),
    /// An incarnation's wait ends.
    Wake(Incarnation),
    /// An effect reaches the world.
    Arrive {
        /// Who sent it.
        incarnation: Incarnation,
        /// When the world it was decided from was read.
        basis: Moment,
        /// The effect.
        effect: Effect,
    },
    /// A request for the lease reaches the world.
    Ask(Incarnation),
    /// The world does something by itself.
    World(Pending),
    /// A reconciler taken down starts again.
    Restart,
}

/// The queue: items by moment, then by the order they were scheduled.
#[derive(Debug, Default)]
struct Queue {
    heap: BinaryHeap<Reverse<(Moment, u64, Slot)>>,
    items: Vec<Option<Item>>,
}

/// An item's place in the queue's store: what the heap orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Slot(usize);

impl Queue {
    /// `item` at `at`.
    fn push(&mut self, at: Moment, item: Item) {
        let slot = Slot(self.items.len());
        let order = u64::try_from(slot.0).unwrap_or(u64::MAX);
        self.items.push(Some(item));
        self.heap.push(Reverse((at, order, slot)));
    }

    /// The next item and its moment.
    fn pop(&mut self) -> Option<(Moment, Item)> {
        let Reverse((at, _, slot)) = self.heap.pop()?;
        let item = self.items.get_mut(slot.0)?.take()?;
        Some((at, item))
    }
}

/// One life of the reconciler.
#[derive(Debug)]
struct Life<R> {
    incarnation: Incarnation,
    started: Moment,
    reconciler: R,
    /// The newest observation it was handed, which a wake hands it again:
    /// the driver's transport keeps it, not the reconciler.
    newest: Option<Observation>,
    /// When its newest decision asked to be woken: a decision replaces
    /// the wake of every one before it, so that one wake is pending at a
    /// time.
    wake: Option<Moment>,
    /// Whether it was taken for dead and another started: it lives on,
    /// handed no observation, waking and deciding from its newest.
    cut_off: bool,
}

/// The context a reconciler is handed: the simulated clock, its life, and
/// the run's chance.
struct Handed<'a> {
    now: Moment,
    incarnation: Incarnation,
    started: Moment,
    entropy: &'a mut Entropy,
}

impl Context for Handed<'_> {
    fn now(&self) -> Moment {
        self.now
    }

    fn incarnation(&self) -> Incarnation {
        self.incarnation
    }

    fn started(&self) -> Moment {
        self.started
    }

    fn draw(&mut self, bound: u64) -> u64 {
        self.entropy.below(bound)
    }
}

/// `scenario` run: `planner` plans for its fleet, and a reconciler
/// `start` makes at every start carries the plan out -- a new one each
/// time, so that an incarnation knows only what it observes (decision
/// 0098). Every invariant is judged over the trace.
pub fn simulate<P: Planner, R: Reconciler, F: FnMut() -> R>(
    scenario: &Scenario,
    mut planner: P,
    start: F,
) -> Simulation {
    let plan = planner.plan(&scenario.fleet);
    let mut run = Running::new(scenario, plan, start);
    let ending = run.run();
    let Running { trace, plan, .. } = run;
    let violations = invariants::check(scenario, &plan, &trace);
    Simulation {
        plan,
        trace,
        ending,
        violations,
    }
}

/// A run under way.
struct Running<'s, R, F> {
    scenario: &'s Scenario,
    plan: Plan,
    start: F,
    entropy: Entropy,
    world: World,
    trace: Trace,
    queue: Queue,
    life: Option<Life<R>>,
    /// The incarnations taken for dead that live on.
    stale: Vec<Life<R>>,
    incarnations: u64,
    /// Until when the driver is cut off.
    partition: Moment,
    /// How the reconciler ended the run, where it did.
    ended: Option<Ending>,
}

impl<'s, R: Reconciler, F: FnMut() -> R> Running<'s, R, F> {
    fn new(scenario: &'s Scenario, plan: Plan, start: F) -> Self {
        let mut trace = Trace::new();
        // The first line reproduces the run.
        trace.record(
            Moment::START,
            Event::Scenario {
                seed: scenario.seed,
                tape: scenario.tape.clone(),
            },
        );
        let world = World::new(scenario, plan.digest, &mut trace);
        let mut queue = Queue::default();
        queue.push(Moment::START, Item::Restart);
        queue.push(Moment::START, Item::Read);
        Self {
            scenario,
            plan,
            start,
            entropy: Entropy::with_tape(scenario.seed, scenario.tape.clone()),
            world,
            trace,
            queue,
            life: None,
            stale: Vec::new(),
            incarnations: 0,
            partition: Moment::START,
            ended: None,
        }
    }

    /// The run to its end: the reconciler's word, or the horizon. What is
    /// under way when the reconciler ends it -- effects in flight, the
    /// world's own steps -- still happens, and is judged.
    fn run(&mut self) -> Ending {
        while let Some((at, item)) = self.queue.pop() {
            if at > self.scenario.horizon {
                break;
            }
            let draining = self.ended.is_some();
            match item {
                Item::Read if !draining => self.read(at),
                Item::Deliver(observation) if !draining => self.deliver(at, &observation),
                Item::Wake(incarnation) if !draining => self.wake(at, incarnation),
                Item::Restart if !draining => self.restart(at),
                Item::Arrive {
                    incarnation,
                    basis,
                    effect,
                } => {
                    let pending = self.world.apply(
                        at,
                        (incarnation, basis),
                        effect,
                        &mut self.entropy,
                        &mut self.trace,
                    );
                    self.schedule(pending);
                }
                Item::Ask(incarnation) => self.world.acquire(at, incarnation, &mut self.trace),
                Item::World(pending) => {
                    let more = self
                        .world
                        .complete(at, pending, &mut self.entropy, &mut self.trace);
                    self.schedule(more);
                }
                Item::Read | Item::Deliver(_) | Item::Wake(_) | Item::Restart => {}
            }
        }
        let ending = self.ended.unwrap_or(Ending::Horizon);
        let at = self.scenario.horizon.min(self.last_moment());
        self.trace.record(at, Event::Ended(ending));
        ending
    }

    /// The moment of the trace's last event.
    fn last_moment(&self) -> Moment {
        self.trace
            .events()
            .last()
            .map_or(Moment::START, |(at, _)| *at)
    }

    fn schedule(&mut self, pending: Vec<(Moment, Pending)>) {
        for (at, pending) in pending {
            self.queue.push(at, Item::World(pending));
        }
    }

    /// The world read for the driver; the adversary crashes a unit, cuts
    /// the driver off, or takes it for dead; the next read scheduled.
    fn read(&mut self, at: Moment) {
        let adversary = self.scenario.adversary;
        // One at a time is taken for dead, once it has decided something.
        if self.stale.is_empty() {
            let entropy = &mut self.entropy;
            let taken = self
                .life
                .take_if(|life| life.newest.is_some() && entropy.chance(adversary.split));
            if let Some(life) = taken {
                self.split(at, life);
            }
        }
        if self.entropy.chance(adversary.crash) {
            let unit = self.entropy.below(self.world.unit_count());
            let unit = atomos_migrate::contract::Unit(u32::try_from(unit).unwrap_or(0));
            let back = self
                .world
                .crash(at, unit, &mut self.entropy, &mut self.trace);
            self.schedule(back);
        }
        if at >= self.partition && self.entropy.chance(adversary.partition) {
            let length = self.entropy.between(
                self.scenario.timing.partition.0,
                self.scenario.timing.partition.1,
            );
            self.partition = at.plus(std::time::Duration::from_secs(length));
            self.trace
                .record(at, Event::Fault(Fault::Partition(self.partition)));
        }
        if at >= self.partition {
            let observation = self.world.observe(at);
            let late = self.plan.limits.observation.duration().as_secs();
            let delay = if self.entropy.chance(adversary.delay) {
                self.trace.record(at, Event::Fault(Fault::Delay));
                late
            } else {
                self.entropy
                    .below(self.scenario.timing.observation_delay + 1)
            };
            if self.entropy.chance(adversary.duplicate) {
                self.trace.record(at, Event::Fault(Fault::Duplicate));
                let again = self.entropy.between(delay, late);
                self.queue.push(
                    at.plus(std::time::Duration::from_secs(again)),
                    Item::Deliver(observation.clone()),
                );
            }
            self.queue.push(
                at.plus(std::time::Duration::from_secs(delay)),
                Item::Deliver(observation),
            );
        }
        let period = std::time::Duration::from_secs(self.scenario.timing.period);
        self.queue.push(at.plus(period), Item::Read);
    }

    /// An observation handed to the incarnation alive, which decides.
    fn deliver(&mut self, at: Moment, observation: &Observation) {
        let Some(mut life) = self.life.take() else {
            return;
        };
        if life
            .newest
            .as_ref()
            .is_some_and(|newest| newest.at > observation.at)
        {
            self.trace.record(at, Event::Fault(Fault::Reorder));
        } else {
            life.newest = Some(observation.clone());
        }
        self.trace.record(
            at,
            Event::Observed {
                incarnation: life.incarnation,
                read: observation.at,
            },
        );
        self.decide(at, life, observation);
    }

    /// The incarnation alive is taken for dead -- cut off, its supervisor
    /// sees nothing of it -- and another is started; it lives on, handed
    /// no observation, deciding from its newest whenever it wakes (§2.7:
    /// the driver partitioned; what fences it is the lease alone).
    fn split(&mut self, at: Moment, mut life: Life<R>) {
        self.trace
            .record(at, Event::Fault(Fault::Split(life.incarnation)));
        life.cut_off = true;
        self.stale.push(life);
        let back = self.entropy.between(
            self.scenario.timing.restart.0,
            self.scenario.timing.restart.1,
        );
        self.queue
            .push(at.plus(std::time::Duration::from_secs(back)), Item::Restart);
    }

    /// An incarnation's wait ended: it decides again from the newest it
    /// was handed -- the incarnation alive, or one taken for dead.
    fn wake(&mut self, at: Moment, incarnation: Incarnation) {
        let current = self
            .life
            .as_ref()
            .is_some_and(|life| life.incarnation == incarnation);
        let life = if current {
            self.life.take()
        } else {
            let place = self
                .stale
                .iter()
                .position(|life| life.incarnation == incarnation);
            place.map(|place| self.stale.swap_remove(place))
        };
        let Some(life) = life else {
            return;
        };
        // The wake of one that has observed nothing yet, or of a decision
        // a newer one replaced, finds nobody to decide.
        match life.newest.clone() {
            Some(observation) if life.wake == Some(at) => {
                self.decide(at, life, &observation);
            }
            _ => self.keep(life),
        }
    }

    /// `life` back where it lives: alive, or among those taken for dead.
    fn keep(&mut self, life: Life<R>) {
        if life.cut_off {
            self.stale.push(life);
        } else {
            self.life = Some(life);
        }
    }

    /// A new incarnation starts, knowing nothing.
    fn restart(&mut self, at: Moment) {
        self.incarnations += 1;
        let incarnation = Incarnation(self.incarnations);
        self.trace.record(at, Event::Started(incarnation));
        self.life = Some(Life {
            incarnation,
            started: at,
            reconciler: (self.start)(),
            newest: None,
            wake: None,
            cut_off: false,
        });
    }

    /// The incarnation `life` decides from `observation`; its decision is
    /// carried out, and the adversary may take it down between any two of
    /// its effects -- else it lives on.
    fn decide(&mut self, at: Moment, mut life: Life<R>, observation: &Observation) {
        let incarnation = life.incarnation;
        let mut handed = Handed {
            now: at,
            incarnation,
            started: life.started,
            entropy: &mut self.entropy,
        };
        let decision = life
            .reconciler
            .reconcile(&mut handed, &self.plan, observation);
        self.trace.record(
            at,
            Event::Decided {
                incarnation,
                basis: observation.at,
                decision: decision.clone(),
            },
        );
        life.wake = None;
        match decision {
            Decision::Acquire(wait) => {
                if let Some(arrives) = self.send(at) {
                    self.queue.push(arrives, Item::Ask(incarnation));
                }
                let wake = wait.until().max(at.plus(SECOND));
                life.wake = Some(wake);
                self.queue.push(wake, Item::Wake(incarnation));
            }
            Decision::Act { effects, waits } => {
                let killed = self.entropy.chance(self.scenario.adversary.kill).then(|| {
                    self.entropy
                        .below(u64::try_from(effects.len()).unwrap_or(0) + 1)
                });
                for (sent, effect) in effects.into_iter().enumerate() {
                    if killed.is_some_and(|after| u64::try_from(sent).unwrap_or(u64::MAX) >= after)
                    {
                        break;
                    }
                    if let Some(arrives) = self.send(at) {
                        self.queue.push(
                            arrives,
                            Item::Arrive {
                                incarnation,
                                basis: observation.at,
                                effect,
                            },
                        );
                    }
                }
                if killed.is_some() {
                    self.trace
                        .record(at, Event::Fault(Fault::Kill(incarnation)));
                    // One taken for dead has been replaced already.
                    if !life.cut_off {
                        let back = self.entropy.between(
                            self.scenario.timing.restart.0,
                            self.scenario.timing.restart.1,
                        );
                        self.queue
                            .push(at.plus(std::time::Duration::from_secs(back)), Item::Restart);
                    }
                    return;
                }
                if let Some(until) = waits.iter().map(Wait::until).min() {
                    let wake = until.max(at.plus(SECOND));
                    life.wake = Some(wake);
                    self.queue.push(wake, Item::Wake(incarnation));
                }
            }
            // One taken for dead ends itself alone: the run is the
            // incarnation alive's to end.
            Decision::Complete | Decision::Halt(_) if life.cut_off => return,
            Decision::Complete => self.ended = Some(Ending::Complete),
            Decision::Halt(_) => self.ended = Some(Ending::Halted),
        }
        self.keep(life);
    }

    /// When something the driver sends at `at` reaches the world: late, or
    /// -- cut off -- after the partition, or never.
    fn send(&mut self, at: Moment) -> Option<Moment> {
        let delay = std::time::Duration::from_secs(
            self.entropy.below(self.scenario.timing.effect_delay + 1),
        );
        if at < self.partition {
            // Cut off: lost, or held until the partition heals.
            return self.entropy.chance(500).then(|| self.partition.plus(delay));
        }
        Some(at.plus(delay))
    }
}

/// One second: the least a wake comes after a decision, so that a
/// reconciler that waits for what has passed is asked again, not at once
/// for ever.
const SECOND: std::time::Duration = std::time::Duration::from_secs(1);
