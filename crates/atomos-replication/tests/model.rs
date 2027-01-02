// SPDX-License-Identifier: Apache-2.0

//! The model check of a planned move (decision 0127 rule 8 and rule 12, as
//! amended 2026-12-30; the owner's D-20261226-1644: "stop, last snapshot
//! copied, start elsewhere, nothing lost"; proof by fault injection, his
//! addendum of 2026-12-20).
//!
//! Three machines: `a`, the home of a workload's two volumes and the
//! move's source; `b`, its target; and `c`, a copy that pulls from
//! whichever machine the volumes' record names, by [`copies::plan`]. Two
//! executors carry the move out at once, each a program that reads the
//! record, gives the shipped [`Move`]'s order to the machine it names,
//! hands it the answer and records what it answers by compare-and-swap;
//! each gives the move up ([`Move::abandon`]) once the record stood still
//! for [`BOUND`] ticks or a person cancels it. The target decides a take and
//! a renouncement by the shipped [`Target::decide`]. The workload runs where
//! its placement is, writing its volumes; a home snapshots them every
//! [`SNAPSHOT_EVERY`] ticks.
//!
//! **Each tick**, both executors read the record as it stands at the tick's
//! start and act on that read, in the order the scenario names: both give
//! the same order, which a machine carries out as often as it comes, and
//! the second's compare-and-swap fails where the first's moved the record.
//!
//! **The faults**, on one machine or one executor, from a tick for a span
//! or for good:
//!
//! - *crash*: the machine is without power: its workload stops, what it
//!   wrote to its datasets stays, and it answers nothing;
//! - *torn*: as a crash, but the power goes in the middle of the first
//!   order the machine carries out in the tick it begins at, after its
//!   first volume's write and before its second's;
//! - *partition*: the machine is cut off from the executors and the other
//!   machines, while it and its workload run on;
//! - *lost answers*: the machine carries out what it is told, and its
//!   answers are lost;
//! - *full*: the machine has no room for the volumes and the workload, and
//!   answers the check so;
//! - *kill*: an executor dies, and is started anew, knowing nothing, when
//!   the fault ends;
//! - *pause*: an executor is frozen with what it read, and gives its order
//!   of that read once it runs again -- a message that arrives late;
//! - *cancel*: a person cancels the move through an executor, which gives
//!   it up at once.
//!
//! A fault of an executor's kind on the third member holds both executors.
//! A torn take falls between the first volume's properties and its first
//! snapshot where it begins at an odd tick, and between the two volumes
//! where it begins at an even one.
//!
//! **What is explored, exhaustively:** every single fault on every machine
//! or executor, beginning at each tick a move and its way back pass through
//! and lasting each span or for good; every pair of faults on a coarser
//! grid; each under both orders of the executors. **And what is drawn, by
//! seed**
//! ([`atomos_testkit::simulation`]): schedules of up to [`MOST_FAULTS`]
//! faults, half of them over by [`SETTLED`].
//!
//! **What must hold:**
//!
//! 1. *one home*: at every moment at most one machine's datasets of a
//!    volume say home; the workload runs on at most one machine, and only
//!    on one whose datasets of every volume say home and are writable;
//! 2. *nothing lost*: a machine takes a volume only while its newest
//!    snapshot is the former home's newest and the former home holds no
//!    write after it;
//! 3. *one more home, one more generation*: a take writes the former home's
//!    generation and one, and a source made the home again keeps its own;
//! 4. *pulls from the home alone*: a copy never receives a snapshot of a
//!    generation below the highest it has received -- kept by the shipped
//!    plan's own refusal ([`copies::plan`]), which no rule of the move's
//!    stands in for, so no mutant here breaks it;
//! 5. *never over writes no snapshot holds*: no machine is asked to receive
//!    into datasets that are a home's, and a source releases only datasets
//!    that hold no write after their newest snapshot;
//! 6. *the move says where it stands*: the workload runs only on the one
//!    machine the recorded step's [`Move::standstill`] names, or nowhere;
//! 7. *progress*: where every fault has ended by [`SETTLED`], the move is
//!    over at the horizon -- placed or returned -- the workload running on
//!    the home, and a move that went back left the source the home at its
//!    old generation;
//! 8. *the copy follows the home*: the copy's pull from the home the record
//!    names, where it reaches it, is never refused.
//!
//! **And each rule is needed**: every [`Mutant`] takes one away -- the
//! release before the take, the final snapshot awaited, the target's word
//! before the way back, the take before the placement, the take's first
//! snapshot, the order fenced by the record's version -- and the explorer
//! finds the property it protects broken. The final snapshot is awaited
//! twice, by the move before it records *pulled* and by the target before
//! it takes: either alone keeps property 2, and the mutant takes both away.
//!
//! **An order is fenced by the record's version**: an executor gives each
//! order with the version of the record it read, a machine carries out no
//! order of an older version than one it carried out already -- a version it
//! keeps beside the volumes. So an order an executor frozen long ago gives
//! late changes nothing that moved on without it: a source the move went
//! back to is sealed, released or stopped by no late order. The placement
//! is written without a second check of the record: with the fence, the
//! explorer and the draws find nothing broken without one.

use std::collections::BTreeMap;
use std::ops::Range;

use atomos_replication::copies::{self, Pull, Snapshot, Source};
use atomos_replication::generation::{self, Generation};
use atomos_replication::home::Home;
use atomos_replication::moves::{
    Abandon, Answer, Fence, Move, Order, Read, Standing, Step, Taking, Target, Write,
};
use atomos_testkit::simulation::{self, Draws, Failure, Fault, Members, Schedule, Seed, Space};

/// How many ticks the model runs: a move, a bound and a way back, and
/// more.
const HORIZON: u32 = 40;
/// The tick by which every fault of a run has ended for property 7 to hold
/// it: time enough after it for a bound and a way back.
const SETTLED: u32 = 20;
/// How many ticks an executor waits with the record unmoved before it gives
/// the move up.
const BOUND: u32 = 6;
/// How many ticks a home takes between its snapshots.
const SNAPSHOT_EVERY: u32 = 3;
/// The machines: the source, the target and a copy.
const NAMES: [&str; 3] = ["a", "b", "c"];
/// The source.
const SOURCE: usize = 0;
/// The target.
const TARGET: usize = 1;
/// The copy.
const COPY: usize = 2;
/// The executors.
const EXECUTORS: usize = 2;
/// The workload's volumes.
const VOLUMES: [&str; 2] = ["data", "logs"];
/// The ticks a single fault may begin at: every step of a move, its bound
/// and its way back.
const BEGINNINGS: std::ops::RangeInclusive<u32> = 1..=24;
/// How long a single fault lasts: `None` for good.
const SPANS: [Option<u32>; 6] = [Some(1), Some(2), Some(3), Some(5), Some(8), None];
/// Where each fault of a pair begins, on the coarse grid.
const COARSE_BEGINNINGS: [u32; 7] = [1, 3, 5, 6, 7, 9, 11];
/// How long each fault of a pair lasts, on the coarse grid.
const COARSE_SPANS: [Option<u32>; 4] = [Some(1), Some(3), Some(8), None];
/// How many faults a drawn schedule has at most.
const MOST_FAULTS: usize = 4;
/// The seeds every run of the tests draws.
const SEEDS: Range<u64> = 0..20_000;

/// A fault's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Crash,
    Torn,
    Partition,
    Lost,
    Full,
    Kill,
    Pause,
    Cancel,
}

/// Every kind, and the sets of members a fault of it holds: one machine,
/// or one executor -- the third member both executors.
const KINDS: &[(Kind, &[usize])] = &[
    (Kind::Crash, &[1]),
    (Kind::Torn, &[1]),
    (Kind::Partition, &[1]),
    (Kind::Lost, &[1]),
    (Kind::Full, &[1]),
    (Kind::Kill, &[1]),
    (Kind::Pause, &[1]),
    (Kind::Cancel, &[1]),
];

/// The rules the model runs: the shipped ones, or one taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mutant {
    /// The shipped rules.
    Shipped,
    /// The target takes the volumes before the source released them.
    TakeBeforeRelease,
    /// *Pulled* recorded without the target holding the final snapshots,
    /// and the target taking whatever it holds.
    FinalNotAwaited,
    /// The way back from *released* without the target's word.
    BackWithoutTarget,
    /// The placement given before the take.
    PlaceBeforeTake,
    /// The take answered without its first snapshot.
    NoFirstSnapshot,
    /// An order carried out however late it comes.
    Unfenced,
}

/// A run's faults and the order its executors act in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scenario {
    faults: Schedule<Kind>,
    first: usize,
}

atomos_error::error! {
    /// A broken property: its number, and what broke it.
    #[error("property {property} broken at tick {tick}: {what}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Broken {
        property: u8,
        tick: u32,
        what: String,
    }
}

atomos_error::error! {
    /// A broken property, with the scenario it broke in.
    #[error("{broken}, under {scenario:?}")]
    #[derive(Debug)]
    struct Found {
        broken: Broken,
        scenario: Box<Scenario>,
    }
}

/// One volume's datasets on one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dataset {
    standing: Standing,
    generation: Generation,
    writable: bool,
    written: bool,
    chain: Vec<Snapshot>,
    highest: Generation,
}

impl Dataset {
    /// The newest snapshot's GUID.
    fn newest(&self) -> Option<u64> {
        self.chain.last().map(|snapshot| snapshot.guid())
    }
}

/// One machine.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Machine {
    volumes: BTreeMap<&'static str, Dataset>,
    running: bool,
}

/// One executor's memory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Executor {
    /// What it read when it was frozen, and the record's version then.
    frozen: Option<(Move, u64)>,
    /// Whether it gives the move up.
    abandoning: bool,
}

/// The whole model at one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
struct World {
    tick: u32,
    machines: [Machine; 3],
    record: Move,
    version: u64,
    moved_at: u32,
    placement: Option<usize>,
    executors: [Executor; EXECUTORS],
    guids: u64,
    torn: [bool; 3],
    fences: [Fence; 3],
}

/// The machine of `name`.
fn index(name: &str) -> usize {
    NAMES
        .iter()
        .position(|named| *named == name)
        .expect("a machine of the model")
}

/// Generation `in_site` at the first site.
fn generation(in_site: u32) -> Generation {
    generation::read(&format!("0.{in_site}")).expect("a generation")
}

/// The world at tick nought: `a` the home of both volumes at 0.1, running
/// the workload, with a snapshot of each; `b` and `c` holding nothing.
fn start() -> World {
    let first = Home::read(NAMES[SOURCE], generation(1)).expect("a home");
    let mut guids = 0;
    let home = |guids: &mut u64| {
        *guids += 1;
        Dataset {
            standing: Standing::Home,
            generation: generation(1),
            writable: true,
            written: false,
            chain: vec![Snapshot::read(generation(1), 1, *guids).expect("a snapshot")],
            highest: generation(1),
        }
    };
    let empty = Dataset {
        standing: Standing::Copy,
        generation: Generation::FIRST,
        writable: false,
        written: false,
        chain: Vec::new(),
        highest: Generation::FIRST,
    };
    let source = Machine {
        volumes: VOLUMES
            .iter()
            .map(|&volume| (volume, home(&mut guids)))
            .collect(),
        running: true,
    };
    let other = Machine {
        volumes: VOLUMES
            .iter()
            .map(|&volume| (volume, empty.clone()))
            .collect(),
        running: false,
    };
    World {
        tick: 0,
        machines: [source, other.clone(), other],
        record: Move::asked(NAMES[TARGET], VOLUMES.map(|volume| (volume, &first))).expect("a move"),
        version: 0,
        moved_at: 0,
        placement: Some(SOURCE),
        executors: Default::default(),
        guids,
        torn: [false; 3],
        fences: [Fence::default(); 3],
    }
}

/// One run: a scenario under a mutant.
struct Run<'a> {
    mutant: Mutant,
    scenario: &'a Scenario,
}

impl Run<'_> {
    /// Whether a fault of `kind` holds member `member` at `tick`.
    fn holds(&self, kind: Kind, member: usize, tick: u32) -> bool {
        self.scenario.faults.holds(kind, member, tick)
    }

    /// Whether a fault of `kind` holds executor `executor` at `tick`: on
    /// it, or on both.
    fn holds_executor(&self, kind: Kind, executor: usize, tick: u32) -> bool {
        self.holds(kind, executor, tick) || self.holds(kind, EXECUTORS, tick)
    }

    /// Whether machine `machine` is without power at `tick`.
    fn down(&self, world: &World, machine: usize) -> bool {
        self.holds(Kind::Crash, machine, world.tick)
            || self.holds(Kind::Torn, machine, world.tick) && world.torn[machine]
    }

    /// Whether an executor reaches machine `machine` at `tick`.
    fn reaches(&self, world: &World, machine: usize) -> bool {
        !self.down(world, machine) && !self.holds(Kind::Partition, machine, world.tick)
    }

    /// Runs the scenario to the horizon, `seen` handed every world: the
    /// first property broken, if any.
    fn run(&self, seen: &mut dyn FnMut(&World)) -> Result<(), Broken> {
        let mut world = start();
        seen(&world);
        while world.tick < HORIZON {
            world.tick += 1;
            self.step(&mut world)?;
            seen(&world);
        }
        self.settled(&world)
    }

    /// One tick of the world.
    fn step(&self, world: &mut World) -> Result<(), Broken> {
        for machine in 0..NAMES.len() {
            if !self.holds(Kind::Torn, machine, world.tick) {
                world.torn[machine] = false;
            }
            if self.down(world, machine) {
                world.machines[machine].running = false;
            }
        }
        self.work(world);
        let read = (world.record.clone(), world.version);
        let copy_read = world.record.clone();
        for turn in 0..EXECUTORS {
            let executor = (self.scenario.first + turn) % EXECUTORS;
            self.execute(world, executor, &read)?;
        }
        self.pull_copy(world, &copy_read)?;
        Self::check(world)
    }

    /// The workload and the homes' snapshots.
    fn work(&self, world: &mut World) {
        if let Some(placed) = world.placement
            && !self.down(world, placed)
        {
            world.machines[placed].running = true;
        }
        for machine in 0..NAMES.len() {
            if self.down(world, machine) {
                continue;
            }
            let running = world.machines[machine].running;
            let snapshotting = world.tick.is_multiple_of(SNAPSHOT_EVERY);
            for dataset in world.machines[machine].volumes.values_mut() {
                if running && dataset.writable {
                    dataset.written = true;
                }
                if snapshotting && dataset.writable && dataset.written {
                    world.guids += 1;
                    snapshot(dataset, world.guids);
                }
            }
        }
    }

    /// Executor `executor`'s turn, on the record as `read` at the tick's
    /// start.
    fn execute(
        &self,
        world: &mut World,
        executor: usize,
        read: &(Move, u64),
    ) -> Result<(), Broken> {
        if self.holds_executor(Kind::Kill, executor, world.tick) {
            world.executors[executor] = Executor::default();
            return Ok(());
        }
        if self.holds_executor(Kind::Pause, executor, world.tick) {
            let memory = &mut world.executors[executor];
            if memory.frozen.is_none() {
                memory.frozen = Some(read.clone());
            }
            return Ok(());
        }
        let late = world.executors[executor].frozen.take();
        let cancelled = self.scenario.faults.faults.iter().any(|fault| {
            fault.kind == Kind::Cancel
                && (fault.members.contains(executor) || fault.members.contains(EXECUTORS))
                && fault.begins == world.tick
        });
        if cancelled || world.tick.saturating_sub(world.moved_at) >= BOUND {
            world.executors[executor].abandoning = true;
        }
        let abandoning = world.executors[executor].abandoning;
        if let Some((moved, version)) = late {
            self.act(world, &moved, version, abandoning)?;
        }
        self.act(world, &read.0, read.1, abandoning)
    }

    /// An executor's act on the record `moved` it read at `version`.
    fn act(
        &self,
        world: &mut World,
        moved: &Move,
        version: u64,
        abandoning: bool,
    ) -> Result<(), Broken> {
        if moved.over() {
            return Ok(());
        }
        let order = if abandoning {
            match moved.abandon() {
                Abandon::Record(back) => {
                    Self::record(world, version, back);
                    return Ok(());
                }
                Abandon::Ask(renounce) => {
                    if self.mutant == Mutant::BackWithoutTarget {
                        if let Some(back) = moved.heard(&Answer::Renounced) {
                            Self::record(world, version, back);
                        }
                        return Ok(());
                    }
                    renounce
                }
                Abandon::Refused => moved.order(),
            }
        } else {
            moved.order()
        };
        let taking = Taking {
            target: moved.target(),
            finals: moved.finals(),
            generations: moved.volumes(),
        };
        match (&order, self.mutant) {
            (Order::Release { .. }, Mutant::TakeBeforeRelease) => {
                self.deliver(world, &Order::Take(taking), version)?;
            }
            (Order::Take(_), Mutant::PlaceBeforeTake) => {
                let place = Order::Place {
                    target: moved.target(),
                };
                self.deliver(world, &place, version)?;
            }
            _ => {}
        }
        let answer = self.deliver(world, &order, version)?;
        let answer = match (answer, self.mutant) {
            (Some(Answer::Holds { .. }), Mutant::FinalNotAwaited) => Some(Answer::Holds {
                newest: moved.finals().clone(),
            }),
            (answer, _) => answer,
        };
        if let Some(next) = answer.and_then(|answer| moved.heard(&answer)) {
            Self::record(world, version, next);
        }
        Ok(())
    }

    /// The compare-and-swap of the record: `next` where it still stands at
    /// `version`.
    fn record(world: &mut World, version: u64, next: Move) {
        if world.version == version {
            world.record = next;
            world.version += 1;
            world.moved_at = world.tick;
        }
    }

    /// `order`, given at the record's `version`, carried out on the machine
    /// it names, where it is reached and has carried out no order of a
    /// later version: its answer, where it gets back. Every moment after it
    /// is held to properties 1 and 6.
    fn deliver(
        &self,
        world: &mut World,
        order: &Order<'_>,
        version: u64,
    ) -> Result<Option<Answer>, Broken> {
        let machine = match order {
            Order::Check { .. } => {
                let answered = [SOURCE, TARGET].into_iter().all(|machine| {
                    self.reaches(world, machine) && !self.holds(Kind::Lost, machine, world.tick)
                });
                let room = !self.holds(Kind::Full, TARGET, world.tick);
                return Ok(answered.then_some(Answer::Checked { room }));
            }
            Order::Seed { target, .. } | Order::Pull { target, .. } | Order::Place { target } => {
                index(target)
            }
            Order::Take(taking) | Order::Renounce(taking) => index(taking.target),
            Order::Stop { source }
            | Order::Seal { source }
            | Order::Release { source }
            | Order::Reinstate { source }
            | Order::PlaceBack { source } => index(source),
            Order::Nothing => return Ok(None),
        };
        if !self.reaches(world, machine) {
            return Ok(None);
        }
        if !world.fences[machine].admits(version) && self.mutant != Mutant::Unfenced {
            return Ok(None);
        }
        let answer = self.carry_out(world, machine, order)?;
        Self::check(world)?;
        Ok(answer.filter(|_| !self.holds(Kind::Lost, machine, world.tick)))
    }

    /// Whether the machine's power goes now, in the middle of an order: a
    /// torn fault begun this tick, not yet spent.
    fn tears(&self, world: &mut World, machine: usize) -> bool {
        let tearing = !world.torn[machine]
            && self.scenario.faults.faults.iter().any(|fault| {
                fault.kind == Kind::Torn
                    && fault.members.contains(machine)
                    && fault.begins == world.tick
            });
        if tearing {
            world.torn[machine] = true;
            world.machines[machine].running = false;
        }
        tearing
    }

    /// `order` carried out on `machine`, volume by volume.
    fn carry_out(
        &self,
        world: &mut World,
        machine: usize,
        order: &Order<'_>,
    ) -> Result<Option<Answer>, Broken> {
        match order {
            Order::Seed { .. } => {
                let homes = world.record.home_of();
                let reached = self.pull_all(world, machine, SOURCE, &homes)?;
                Ok(reached.then_some(Answer::Seeded))
            }
            Order::Pull { .. } => {
                let homes = world.record.home_of();
                self.pull_all(world, machine, SOURCE, &homes)?;
                let newest = world.machines[machine]
                    .volumes
                    .iter()
                    .filter_map(|(volume, dataset)| Some(((*volume).to_owned(), dataset.newest()?)))
                    .collect();
                Ok(Some(Answer::Holds { newest }))
            }
            Order::Stop { .. } => {
                world.placement = None;
                world.machines[machine].running = false;
                Ok(Some(Answer::Unstaged))
            }
            Order::Seal { .. } => {
                let mut finals = BTreeMap::new();
                for (count, volume) in VOLUMES.iter().enumerate() {
                    if count == 1 && self.tears(world, machine) {
                        return Ok(None);
                    }
                    let dataset = world.machines[machine]
                        .volumes
                        .get_mut(volume)
                        .expect("a volume");
                    if dataset.writable {
                        world.guids += 1;
                        snapshot(dataset, world.guids);
                    }
                    dataset.writable = false;
                    finals.insert((*volume).to_owned(), dataset.newest().expect("sealed"));
                }
                Ok(Some(Answer::Sealed { finals }))
            }
            Order::Release { .. } => {
                for (count, volume) in VOLUMES.iter().enumerate() {
                    if count == 1 && self.tears(world, machine) {
                        return Ok(None);
                    }
                    let dataset = world.machines[machine]
                        .volumes
                        .get_mut(volume)
                        .expect("a volume");
                    if dataset.written {
                        return Err(broken(
                            world,
                            5,
                            format!("{volume} released with a write no snapshot holds"),
                        ));
                    }
                    dataset.standing = Standing::Released;
                }
                Ok(Some(Answer::Released))
            }
            Order::Take(_) | Order::Renounce(_) => self.take(world, machine, order),
            Order::Place { .. } | Order::PlaceBack { .. } => {
                world.placement = Some(machine);
                world.machines[machine].running = true;
                Ok(Some(if machine == SOURCE {
                    Answer::PlacedBack
                } else {
                    Answer::Placed
                }))
            }
            Order::Reinstate { .. } => {
                for (count, volume) in VOLUMES.iter().enumerate() {
                    if count == 1 && self.tears(world, machine) {
                        return Ok(None);
                    }
                    let dataset = world.machines[machine]
                        .volumes
                        .get_mut(volume)
                        .expect("a volume");
                    dataset.standing = Standing::Home;
                    dataset.writable = true;
                }
                Ok(Some(Answer::Reinstated))
            }
            Order::Check { .. } | Order::Nothing => Ok(None),
        }
    }

    /// A take or a renouncement on the target, by the shipped decision.
    fn take(
        &self,
        world: &mut World,
        machine: usize,
        order: &Order<'_>,
    ) -> Result<Option<Answer>, Broken> {
        let (Order::Take(taking) | Order::Renounce(taking)) = order else {
            return Ok(None);
        };
        let read: BTreeMap<String, Read> = world.machines[machine]
            .volumes
            .iter()
            .map(|(volume, dataset)| {
                let newest = if self.mutant == Mutant::FinalNotAwaited {
                    taking.finals.get(*volume).copied()
                } else {
                    dataset.newest()
                };
                let read = Read {
                    standing: dataset.standing,
                    generation: dataset.generation,
                    newest,
                };
                ((*volume).to_owned(), read)
            })
            .collect();
        let decided = Target::decide(order, &read);
        let tear = if world.tick.is_multiple_of(2) { 2 } else { 1 };
        for (count, (volume, write)) in decided.writes.iter().enumerate() {
            if count == tear && self.tears(world, machine) {
                return Ok(None);
            }
            let source = world.machines[SOURCE].volumes[volume.as_str()].clone();
            let dataset = world.machines[machine]
                .volumes
                .get_mut(volume.as_str())
                .expect("a volume");
            match *write {
                Write::Take { generation } => {
                    if dataset.newest() != source.newest() || source.written {
                        return Err(broken(
                            world,
                            2,
                            format!("{volume} taken without the former home's newest"),
                        ));
                    }
                    let written = source.generation.to_string();
                    let (site, in_site) = written.split_once('.').expect("a written generation");
                    let in_site: u64 = in_site.parse().expect("a generation in the site");
                    let one_on = generation::read(&format!("{site}.{}", in_site + 1));
                    if one_on.ok() != Some(generation) {
                        return Err(broken(
                            world,
                            3,
                            format!(
                                "{volume} taken at {generation}, not one on from {}",
                                source.generation
                            ),
                        ));
                    }
                    dataset.standing = Standing::Home;
                    dataset.generation = generation;
                    dataset.writable = true;
                }
                Write::Snapshot => {
                    if self.mutant != Mutant::NoFirstSnapshot {
                        world.guids += 1;
                        snapshot(dataset, world.guids);
                    }
                }
                Write::Renounce { last } => dataset.standing = Standing::Renounced { last },
            }
        }
        Ok(decided.answer)
    }

    /// Every volume pulled by `machine` from `from`, the record naming the
    /// homes `homes`: whether `from` was reached.
    fn pull_all(
        &self,
        world: &mut World,
        machine: usize,
        from: usize,
        homes: &(String, BTreeMap<String, Generation>),
    ) -> Result<bool, Broken> {
        if !self.reaches(world, from) {
            return Ok(false);
        }
        for volume in VOLUMES {
            Self::pull(world, machine, from, volume, homes)?;
        }
        Ok(true)
    }

    /// `volume` pulled by `machine` from `from` by the shipped plan.
    fn pull(
        world: &mut World,
        machine: usize,
        from: usize,
        volume: &'static str,
        homes: &(String, BTreeMap<String, Generation>),
    ) -> Result<(), Broken> {
        if world.machines[machine].volumes[volume].standing == Standing::Home {
            return Err(broken(
                world,
                5,
                format!("{} asked to receive {volume} into its home", NAMES[machine]),
            ));
        }
        let served = world.machines[from].volumes[volume].clone();
        let listed = served
            .chain
            .last()
            .map_or(Generation::FIRST, |newest| newest.generation());
        let home = Home::read(&homes.0, homes.1[volume]).expect("a home");
        let source = Source::answered(NAMES[from], listed, &served.chain, &home);
        let dataset = world.machines[machine]
            .volumes
            .get_mut(volume)
            .expect("a volume");
        let pull = match copies::plan(&source, &dataset.chain, dataset.highest) {
            Ok(pull) => pull,
            Err(refusal) if machine == COPY => {
                return Err(broken(
                    world,
                    8,
                    format!(
                        "the copy's pull of {volume} from {} refused: {}",
                        NAMES[from],
                        atomos_error::said(&refusal)
                    ),
                ));
            }
            Err(_) => return Ok(()),
        };
        let received = match pull {
            Pull::Current => return Ok(()),
            Pull::Whole { to } => vec![to],
            Pull::Incremental { from, to } => served
                .chain
                .iter()
                .copied()
                .filter(|snapshot| *snapshot > from && *snapshot <= to)
                .collect(),
            Pull::Diverged { common, to, .. } => {
                dataset
                    .chain
                    .retain(|snapshot| common.is_some_and(|common| *snapshot <= common));
                served
                    .chain
                    .iter()
                    .copied()
                    .filter(|snapshot| {
                        common.is_none_or(|common| *snapshot > common) && *snapshot <= to
                    })
                    .collect()
            }
        };
        if received
            .iter()
            .any(|snapshot| snapshot.generation() < dataset.highest)
        {
            return Err(broken(
                world,
                4,
                format!("{} received {volume} below its highest", NAMES[machine]),
            ));
        }
        dataset.chain.extend(received);
        dataset.highest = dataset.highest.max(listed);
        dataset.generation = dataset.highest;
        Ok(())
    }

    /// The copy's pull of every volume from the home the record `read`
    /// names.
    fn pull_copy(&self, world: &mut World, read: &Move) -> Result<(), Broken> {
        if !self.reaches(world, COPY) {
            return Ok(());
        }
        let homes = read.home_of();
        self.pull_all(world, COPY, index(&homes.0), &homes)
            .map(|_| ())
    }

    /// Properties 1 and 6 at the tick's end.
    fn check(world: &World) -> Result<(), Broken> {
        for volume in VOLUMES {
            let homes: Vec<&str> = (0..NAMES.len())
                .filter(|&machine| {
                    world.machines[machine].volumes[volume].standing == Standing::Home
                })
                .map(|machine| NAMES[machine])
                .collect();
            if homes.len() > 1 {
                return Err(broken(world, 1, format!("{volume}'s home is {homes:?}")));
            }
        }
        let running: Vec<usize> = (0..NAMES.len())
            .filter(|&machine| world.machines[machine].running)
            .collect();
        if running.len() > 1 {
            return Err(broken(
                world,
                1,
                format!("the workload runs on {running:?}"),
            ));
        }
        let (home, generations) = world.record.home_of();
        for &machine in &running {
            if world.machines[machine]
                .volumes
                .iter()
                .any(|(volume, dataset)| {
                    let read = Read {
                        standing: dataset.standing,
                        generation: dataset.generation,
                        newest: dataset.newest(),
                    };
                    let record = Home::read(&home, generations[*volume]).expect("a home");
                    !read.stages(NAMES[machine], &record) || !dataset.writable
                })
            {
                return Err(broken(
                    world,
                    1,
                    format!(
                        "the workload runs on {}, which is no writable home the record names",
                        NAMES[machine]
                    ),
                ));
            }
            let standstill = world.record.standstill();
            if standstill.workload != Some(NAMES[machine]) {
                return Err(broken(
                    world,
                    6,
                    format!(
                        "the workload runs on {} at {:?}, where the move says {:?}",
                        NAMES[machine], standstill.step, standstill.workload
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Property 7 at the horizon, where every fault ended by [`SETTLED`].
    fn settled(&self, world: &World) -> Result<(), Broken> {
        if self
            .scenario
            .faults
            .ended()
            .is_none_or(|ended| ended > SETTLED)
        {
            return Ok(());
        }
        if !world.record.over() {
            return Err(broken(
                world,
                7,
                format!("the move stands at {:?}", world.record.step()),
            ));
        }
        let (home, generations) = world.record.home_of();
        let home = index(&home);
        if !world.machines[home].running {
            return Err(broken(
                world,
                7,
                format!("the workload does not run on its home {}", NAMES[home]),
            ));
        }
        for (volume, dataset) in &world.machines[home].volumes {
            if dataset.standing != Standing::Home || generations[*volume] != dataset.generation {
                return Err(broken(
                    world,
                    7,
                    format!(
                        "{volume} on {} is no home at {}",
                        NAMES[home], generations[*volume]
                    ),
                ));
            }
        }
        if matches!(world.record.step(), Step::Back { .. }) && home != SOURCE {
            return Err(broken(
                world,
                7,
                "a move gone back left another home".to_owned(),
            ));
        }
        Ok(())
    }
}

/// The home and generations a record names, owned.
trait HomeOf {
    fn home_of(&self) -> (String, BTreeMap<String, Generation>);
}

impl HomeOf for Move {
    fn home_of(&self) -> (String, BTreeMap<String, Generation>) {
        let (home, generations) = self.home();
        (
            home.to_owned(),
            generations
                .into_iter()
                .map(|(volume, generation)| (volume.to_owned(), generation))
                .collect(),
        )
    }
}

/// A new snapshot of `dataset`, of GUID `guid`.
fn snapshot(dataset: &mut Dataset, guid: u64) {
    let sequence = dataset
        .chain
        .last()
        .map_or(1, |newest| newest.sequence() + 1);
    dataset
        .chain
        .push(Snapshot::read(dataset.generation, sequence, guid).expect("a snapshot"));
    dataset.written = false;
}

/// Property `property` broken at the world's tick.
fn broken(world: &World, property: u8, what: String) -> Broken {
    Broken {
        property,
        tick: world.tick,
        what,
    }
}

/// The space of faults.
fn space() -> Space<Kind> {
    Space::new(KINDS, NAMES.len(), HORIZON, MOST_FAULTS).expect("a sound space")
}

/// Every scenario the exhaustive exploration runs: every single fault,
/// then every pair on the coarse grid, each under both orders of the
/// executors.
fn scenarios() -> Vec<Scenario> {
    let placements = space().placements();
    let mut scenarios = vec![
        Scenario {
            faults: Schedule::default(),
            first: 0,
        },
        Scenario {
            faults: Schedule::default(),
            first: 1,
        },
    ];
    for &(kind, members) in &placements {
        for begins in BEGINNINGS {
            for span in SPANS {
                for first in 0..EXECUTORS {
                    scenarios.push(Scenario {
                        faults: Schedule {
                            faults: vec![fault(kind, members, begins, span)],
                        },
                        first,
                    });
                }
            }
        }
    }
    let coarse: Vec<Fault<Kind>> = placements
        .iter()
        .flat_map(|&(kind, members)| {
            COARSE_BEGINNINGS.iter().flat_map(move |&begins| {
                COARSE_SPANS
                    .iter()
                    .map(move |&span| fault(kind, members, begins, span))
            })
        })
        .collect();
    for (at, one) in coarse.iter().enumerate() {
        for other in &coarse[at + 1..] {
            for first in 0..EXECUTORS {
                scenarios.push(Scenario {
                    faults: Schedule {
                        faults: vec![*one, *other],
                    },
                    first,
                });
            }
        }
    }
    scenarios
}

/// A fault of `kind` on `members` from `begins` for `span`.
fn fault(kind: Kind, members: Members, begins: u32, span: Option<u32>) -> Fault<Kind> {
    Fault {
        kind,
        members,
        begins,
        ends: span.map(|span| begins + span),
    }
}

/// The scenarios this build explores under `mutant`, with each of `kept`:
/// how many ticks, or the first broken property and its scenario's index.
fn explore(mutant: Mutant, kept: &[usize]) -> Result<simulation::Explored, (Broken, usize)> {
    let scenarios = scenarios();
    simulation::explore(&scenarios, kept, |scenario| {
        let run = Run { mutant, scenario };
        let mut ticks = 0;
        run.run(&mut |_| ticks += 1).map(|()| ticks)
    })
    .map_err(|(index, broken)| (broken, index))
}

/// The scenario `seed` draws: up to [`MOST_FAULTS`] faults, half of the
/// runs settled by [`SETTLED`], and the executors' order.
fn drawn(seed: Seed) -> Scenario {
    let mut draws = Draws::of(seed);
    let mut space = space();
    if draws.below(2) == 0 {
        space = space.settled_by(SETTLED).expect("within the horizon");
    }
    let faults = space.draw(&mut draws);
    Scenario {
        faults,
        first: draws.below(EXECUTORS),
    }
}

/// The scenario of each seed this build runs under `mutant`, with each of
/// `kept`: how many ticks, or the first seed whose run broke a property.
fn simulated(mutant: Mutant, kept: &[Seed]) -> Result<usize, Failure<Found>> {
    simulation::simulate(SEEDS, kept, |seed| {
        let scenario = drawn(seed);
        let run = Run {
            mutant,
            scenario: &scenario,
        };
        let mut ticks = 0;
        run.run(&mut |_| ticks += 1)
            .map(|()| ticks)
            .map_err(|broken| Found {
                broken,
                scenario: Box::new(scenario),
            })
    })
}

/// Each rule taken away, the property the exhaustive exploration finds it
/// breaking first, and the scenario it breaks it in first, by its index:
/// the case the build measured for coverage keeps among its share.
const MUTANTS: [(Mutant, u8, usize); 6] = [
    (Mutant::TakeBeforeRelease, 1, 0),
    (Mutant::FinalNotAwaited, 2, 50),
    (Mutant::BackWithoutTarget, 1, 368),
    (Mutant::PlaceBeforeTake, 1, 0),
    (Mutant::NoFirstSnapshot, 8, 0),
    // A seed given late, by an executor frozen before the target took the
    // volumes, has it pull into the datasets it took.
    (Mutant::Unfenced, 5, 5205),
];

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-9, REQ-REPLICATION-24. Technique: exhaustive, fault-injection. Oracle: invariant.
#[test]
fn the_shipped_rules_keep_every_property_through_every_fault() {
    let explored = explore(Mutant::Shipped, &[]).unwrap_or_else(|(broken, index)| {
        panic!("{broken} under scenario {index}, {:?}", scenarios()[index])
    });
    assert_eq!(explored.of, scenarios().len(), "{explored}");
    assert_eq!(
        explored.ran,
        simulation::explored(explored.of, &[]).len(),
        "{explored}"
    );
    assert!(
        explored.counted >= explored.ran * usize::try_from(HORIZON).expect("small"),
        "{} ticks",
        explored.counted
    );
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-9, REQ-REPLICATION-24, REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_shipped_rules_keep_every_property_through_every_drawn_schedule() {
    let ticks = simulated(Mutant::Shipped, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seeds = if std::env::var_os(simulation::SEED_VARIABLE).is_some() {
        1
    } else {
        let run = simulation::seeds_run(SEEDS);
        run.end - run.start
    };
    let seeds = usize::try_from(seeds).expect("small");
    assert!(
        ticks >= seeds * usize::try_from(HORIZON).expect("small"),
        "{ticks} ticks of {seeds} seeds"
    );
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-4. Technique: exhaustive, fault-injection. Oracle: invariant.
#[test]
fn every_rule_taken_away_breaks_what_it_protects() {
    let found: Vec<(Mutant, u8, usize)> = MUTANTS
        .iter()
        .map(|&(mutant, _, first)| match explore(mutant, &[first]) {
            Ok(explored) => panic!("{mutant:?} broke nothing, {explored}"),
            Err((broken, index)) => (mutant, broken.property, index),
        })
        .collect();
    assert_eq!(found, MUTANTS);
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-24. Technique: scenario, fault-injection. Oracle: specification -- the target's renouncement binds it: a take an executor frozen at *released* gives after the move went back is refused, and the source stays the one home.
#[test]
fn a_take_that_arrives_after_the_target_renounced_makes_no_second_home() {
    // The target cut off from the take's tick until the bound has passed
    // and a while after; one executor frozen with its take from that tick
    // on, giving it once both are over.
    let scenario = Scenario {
        faults: Schedule {
            faults: vec![
                fault(Kind::Partition, Members::of(&[TARGET]), 7, Some(10)),
                fault(Kind::Pause, Members::of(&[0]), 7, Some(12)),
            ],
        },
        first: 0,
    };
    let mut worlds = Vec::new();
    let run = Run {
        mutant: Mutant::Shipped,
        scenario: &scenario,
    };
    assert_eq!(run.run(&mut |world| worlds.push(world.clone())), Ok(()));
    let last = worlds.last().expect("a world");
    assert!(last.record.over(), "{:?}", last.record.step());
    // Without the target's word, the late take is carried out on a target
    // that renounced nothing, behind a source that is the home again and
    // wrote on: a copy taken without the home's newest, as a second home.
    let mutant = Run {
        mutant: Mutant::BackWithoutTarget,
        scenario: &scenario,
    };
    assert_eq!(
        mutant.run(&mut |_| {}).map_err(|broken| broken.property),
        Err(2)
    );
}

/// Verifies: REQ-REPLICATION-24. Technique: scenario, fault-injection. Oracle: specification -- a target cut off for good after the source released the volumes leaves the move standing at *released*, naming the target, the workload stopped.
#[test]
fn a_move_whose_target_never_answers_after_the_release_stays_stopped_and_names_it() {
    let scenario = Scenario {
        faults: Schedule {
            faults: vec![fault(Kind::Partition, Members::of(&[TARGET]), 7, None)],
        },
        first: 0,
    };
    let mut last = None;
    let run = Run {
        mutant: Mutant::Shipped,
        scenario: &scenario,
    };
    assert_eq!(run.run(&mut |world| last = Some(world.clone())), Ok(()));
    let last = last.expect("a world");
    let standstill = last.record.standstill();
    assert_eq!(standstill.waits_for, Some(NAMES[TARGET]));
    assert_eq!(standstill.workload, None);
    assert!(last.machines.iter().all(|machine| !machine.running));
    assert_eq!(
        last.record.step(),
        Step::Forward(atomos_replication::moves::Stage::Released)
    );
}

/// Checks that the drawn schedules find `mutant` breaking `property` first
/// at seed `first`.
fn the_drawn_schedules_find(mutant: Mutant, first: u64, property: u8) {
    assert!(
        MUTANTS.iter().any(|&(listed, _, _)| listed == mutant),
        "every mutant tested is listed"
    );
    match simulated(mutant, &[Seed(first)]) {
        Ok(ticks) => panic!("{mutant:?} broke nothing in {ticks} ticks"),
        Err(error) => {
            let broken = match &error {
                Failure::Seed { seed, cause, .. } => Some((seed.0, cause.broken.property)),
                _ => None,
            };
            assert_eq!(
                broken,
                Some((first, property)),
                "{mutant:?}: {}",
                atomos_error::said(&error)
            );
        }
    }
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_take_before_the_release() {
    the_drawn_schedules_find(Mutant::TakeBeforeRelease, 2, 1);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_final_snapshot_not_awaited() {
    the_drawn_schedules_find(Mutant::FinalNotAwaited, 1390, 2);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_way_back_without_the_target_s_word() {
    the_drawn_schedules_find(Mutant::BackWithoutTarget, 10, 1);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_placement_before_the_take() {
    the_drawn_schedules_find(Mutant::PlaceBeforeTake, 2, 1);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_take_without_its_first_snapshot() {
    the_drawn_schedules_find(Mutant::NoFirstSnapshot, 2, 8);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_an_order_carried_out_late() {
    the_drawn_schedules_find(Mutant::Unfenced, 331, 5);
}
