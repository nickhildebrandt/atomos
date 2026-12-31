// SPDX-License-Identifier: Apache-2.0

//! The model check of a site's cluster restarting into versions published
//! to its servers (decision 0148, amended 2026-12-26; roadmap M5.244,
//! M0.139): the shipped admission, renewal and rejoin of
//! [`atomos_etcd::turn`], each look by [`atomos_etcd::turn::looked_once`],
//! the one step the updater's units wait by, on three voters of one etcd,
//! two of which two administrators publish to, time in ticks and faults
//! from [`atomos_testkit::simulation`].
//!
//! [`tests/turns.rs`](turns.rs) follows every order of the two admissions'
//! single questions, without time -- finer than this model's tick, whose
//! units each ask a whole look; this model adds time and the faults: what
//! a member's etcd answers, its raft streams' view of the others, the
//! turn's lease running out, and the machines stopping, starting and
//! failing on their own.
//!
//! **The world.** A tick is [`LOOKED_AGAIN`], the pause between two looks
//! of a wait: each unit that waits looks once a tick. Each machine runs
//! k3s's member of etcd; a member answers its own units while its machine
//! runs and k3s does. Its view of another member -- whether its raft
//! streams reach it, `reached` -- holds while the other is reached, and
//! is lost [`DETECTED`] ticks after it no longer is, etcd's five seconds of
//! a stream's timeout; at once where the other stops cleanly, which closes
//! its connections. A transaction and a lease's grant are applied where
//! the member asked reaches another -- a majority of three -- and
//! linearizably, one after the other in the order the units ask them; a
//! lease runs out [`HELD_FOR`] after its grant, on the cluster's clock.
//! Where two or more units look in one tick, every order of them is
//! followed.
//!
//! **What the world leaves out**, each an assumption of the model's: a
//! lease runs out on time whatever etcd's leader does (etcd extends the
//! leases at a change of leader, which only makes the turn last longer);
//! a stream sees another gone after the same [`DETECTED`] ticks each time;
//! a member back answers at once and every other reaches it at once; and a
//! member resumed after a pause sees gone at once what was gone for longer
//! than the streams' timeout, its deadlines run on its clock.
//!
//! **A publication** to a server writes its version and leaves the reason
//! to start again: the admission asks, at most [`WITHIN`]. Admitted, the
//! machine stops -- its etcd answers for [`STOPPING`] ticks more -- and
//! starts again in [`BOOTING`]: there the renewal asks, and the boot is
//! marked good on the [`MARKED_GOOD`]th tick of the start, or -- where the
//! scenario says the version falls back -- its trial is started out of, a
//! restart admitted as any (REQ-UPDATE-238); the rejoin asks at every
//! start once the boot is marked good. Refused, the machine runs on. Every server runs
//! the renewal and the rejoin at every start, the one not published to too.
//!
//! **The faults**, of one member -- or, for a link, of two -- from a tick
//! until a tick or for good:
//!
//! - *crash*: the machine off -- a power cut, a kernel's panic -- and
//!   started again when the fault ends: a voter's loss and its return. A
//!   machine that had a version written starts it on trial;
//! - *freeze*: the machine paused whole, its clock running on: nothing of
//!   it runs, and nothing reaches its etcd;
//! - *k3s down*: its etcd takes no connection while the machine runs --
//!   k3s restarting, or failing;
//! - *partition*: the member cut off from the others, which still reach
//!   each other;
//! - *link*: two members cut off from each other alone, each still
//!   reaching the third.
//!
//! **What is explored, exhaustively:** every single fault on every
//! member, side or link, beginning at each of [`BEGINNINGS`] and lasting
//! each of [`spans`] or for good, with the two publications at once, a
//! tick apart and twenty apart, each version marked good; and with the
//! first published version falling back; every pair of faults on a
//! coarser grid, the publications at once; and [`late_start`]. **And what
//! is drawn, by seed:** schedules of up to
//! [`MOST_FAULTS`] faults of the kinds a seed enables, the publications'
//! moments and the trials' verdicts -- half of them over by [`SETTLED`].
//! A failure names its seed and the commit; `ATOMOS_SIMULATION_SEED` set
//! to the seed runs it alone again. The build measured for coverage runs a
//! drawn share of both on one thread, each rule taken away's first breach
//! kept among it ([`simulation::explore`]): coverage needs the lines they
//! reach, and the plain build explores every case.
//!
//! A pause the lease does not outlast -- a server frozen for longer than
//! what is left of the turn's half hour between its admission and its
//! etcd's stop -- lets another member take the turn while it decides: the
//! lease's own assumption (`atomos_etcd::turn`'s module documentation),
//! held as a boundary of its own
//! (`the_turn_outlasts_a_pause_of_its_holder_whose_stop_precedes_the_next_look_after_its_lease`),
//! so that every freeze explored and drawn here is shorter than
//! [`LONGEST_PAUSE`].
//!
//! **What must hold** -- the first two at every tick:
//!
//! 1. *One restart at a time*: of the voters away -- their etcd answering
//!    nobody -- at most one is away by a restart of atomos's and by
//!    nothing else (REQ-UPDATE-248, REQ-UPDATE-231, REQ-UPDATE-232,
//!    REQ-UPDATE-238): a voter a fault keeps away already is taken by
//!    nothing more;
//! 2. *the quorum lost only by what no look could see*: where no two
//!    members reach each other -- the cluster without a majority --
//!    each voter that a restart of atomos's keeps away was admitted on
//!    a look that a fault on another member began after, or within
//!    [`DETECTED`] ticks before, and that keeps it away still -- holding,
//!    or its crash's machine starting (REQ-UPDATE-249, REQ-UPDATE-231: the
//!    restart waits until its member reaches more than half of the
//!    others; a member's streams see a fault five seconds late, and
//!    nothing sees a fault after the look);
//! 3. *both go, in turn*: without a fault, each publication ends with its
//!    machine back in its cluster -- the version marked good, or fallen
//!    back from -- the turn free and every member answering; refused,
//!    after waiting its bound for a turn the other held, only where a
//!    version fell back and its trial's start out of held the turn longer
//!    (REQ-UPDATE-231);
//! 4. *every wait ends*: where every fault ended by [`SETTLED`], each
//!    publication has ended at the horizon -- back, fallen back, or
//!    refused -- every member answers, every member reaches every other,
//!    and the turn is free: given back or run out (REQ-UPDATE-239);
//! 5. *the turn held through a trial*, at every tick: from a member's
//!    renewal of the turn at its start until its rejoin ends, the turn is
//!    that member's, however long the start took
//!    (REQ-UPDATE-239; [`late_start`] is a start that ends shortly before
//!    the admission's lease runs out, so that the renewal alone holds the
//!    turn through the trial).
//!
//! The link fault breaks the second property by design: a member's own
//! view says nothing of whether the others reach each other
//! (`atomos_etcd::quorum`'s module documentation; decision 0148, amended
//! 2026-12-26), and REQ-UPDATE-231 asks no more: a member that reaches
//! both others restarts, and the two cut from each other are left without
//! a majority. A restart admitted while a link is cut is held to the other
//! properties alone.
//!
//! **The known violation** (`docs/specification/updates.md`; roadmap
//! M5.274): a restart admitted for its voter down -- its etcd taking no
//! connection at every look of its wait, admitted without the turn and
//! without a look at the others (decision 0148, amended 2026-12-26) --
//! takes a voter where its k3s answers again before the machine is back.
//! Until it is mended, the first two properties pass such a restart over
//! at the moments it takes a voter and count them -- such a restart only,
//! taken once no fault keeps its voter away, and beside it only another
//! such or a restart whose look saw its voter answering again, before its
//! stop was seen; the quorum's loss only where they are away together
//! (`the_known_violation_is_a_voter_down_whose_k3s_answers_again_before_its_stop`
//! holds that this pass, and no other, covers its schedule, and that the
//! schedule breaks the first property without it); a mutant of
//! the rule that its voter be down at every look of the wait, not at the
//! first only, breaks nothing the pass does not cover, and is not among
//! them until the mending.
//!
//! **And each rule is needed**: every [`Mutant`] takes one rule away --
//! the turn, the transaction that takes it, the look at the others, the
//! admission of a restart into a version written and of a trial's start
//! out of it, the turn's lease, its renewal at a start, its giving back
//! by the rejoin -- and the explorer finds the property it protects
//! broken. The admission before roadmap M5.244, which waited for nothing,
//! is [`Mutant::Unadmitted`].

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::ops::{Range, RangeInclusive};
use std::time::Duration;

use atomos_etcd::answers::{Member, Members, Transacted};
use atomos_etcd::quorum::LOOKED_AGAIN;
use atomos_etcd::turn::{
    Admission, Admitted, HELD_FOR, Looked, Rejoin, Renewal, Renewed, WITHIN, looked_once,
};
use atomos_etcd::{Error, Etcd, Expected, Keys, Then};
use atomos_testkit::exploration::{Rare, Reached};
use atomos_testkit::simulation::{
    self, Clock, Draws, Explored, Failure, Fault, Schedule, Seed, Space, orders,
};

use common::voters::id;

/// The model's time: a tick is the pause between two looks of a wait.
const CLOCK: Clock = Clock::new(Duration::ZERO, LOOKED_AGAIN);
/// The members: 0 and 1 are published to, 2 is not.
const MEMBERS: usize = 3;
/// How many members are published to.
const PUBLISHED: usize = 2;
/// How many ticks a run lasts: two restarts, a trial started out of and a
/// turn's lease run out after the last fault, with room.
const HORIZON: u32 = 1_500;
/// The tick by which every fault of a run has ended for property 4 to hold
/// it: a lease put again at a start after it runs out by the horizon.
const SETTLED: u32 = 400;
/// The tick the first publication begins at.
const START: u32 = 10;
/// How many ticks a member's streams take to see another gone that did not
/// stop cleanly: etcd's five seconds, rounded up to ticks.
const DETECTED: u32 = 3;
/// How many ticks a machine admitted takes to stop its etcd: the reboot's
/// shutdown, k3s among the first units it stops.
const STOPPING: u32 = 3;
/// How many ticks a machine takes from its etcd's stop to its etcd
/// answering again.
const BOOTING: u32 = 45;
/// The tick of a start, its first counted, on which its boot is marked
/// good, or its trial started out of.
const MARKED_GOOD: u32 = 15;
/// The longest pause explored or drawn, in ticks: ten minutes, a third of
/// the turn's lease.
const LONGEST_PAUSE: u32 = 300;
/// The ticks a single fault begins at: every tick around the publications'
/// beginnings, then coarser, through the first restart, the second, and a
/// trial started out of.
const BEGINNINGS: [u32; 22] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 20, 30, 45, 60, 90, 120, 180, 240, 360,
];
/// The spans of a single fault: each tick through a few looks, then every
/// fourth through a wait's bound and a restart, then longer.
fn spans() -> impl Iterator<Item = u32> {
    (1..=8)
        .chain((12..=260).step_by(4))
        .chain([300, 450, 600, 900, 1_000])
}
/// Where each fault of a pair begins, on the coarse grid.
const COARSE_BEGINNINGS: [u32; 4] = [2, 10, 40, 120];
/// How long each fault of a pair lasts, on the coarse grid: `None` for
/// good.
const COARSE_SPANS: [Option<u32>; 4] = [Some(3), Some(60), Some(125), None];
/// How far apart the two publications begin, in ticks, in the exhaustive
/// exploration: at once, a look apart, and a restart apart.
const OFFSETS: [u32; 3] = [0, 1, 20];
/// How many faults a drawn schedule has at most: twice the pairs'.
const MOST_FAULTS: usize = 4;
/// The seeds every run of the tests draws.
const SEEDS: Range<u64> = 0..20_000;
/// The ticks a drawn publication begins at.
const DRAWN_STARTS: RangeInclusive<u32> = 1..=200;

/// A kind of fault: each of the module's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    /// The machine off, started again when the fault ends.
    Crash,
    /// The machine paused whole.
    Freeze,
    /// Its etcd takes no connection while the machine runs.
    EtcdDown,
    /// The member cut off from the others.
    Partition,
    /// Two members cut off from each other alone.
    Link,
}

/// One rule taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mutant {
    /// The shipped rules, all of them.
    Shipped,
    /// Every transaction says it held, and the key is never kept: the
    /// turn as if it were not there.
    Turnless,
    /// A transaction compares with the key as the tick began and puts
    /// after: a publication read half-written, its comparison and its put
    /// two steps another's fall between. The brief's planted fault, read
    /// as the turn's transaction: a version read half-written by one
    /// machine's readers, and a version older or unpublished taken, are
    /// the writer's and its store's, left to the models of one machine
    /// (roadmap M0.31, M0.32), not built.
    HalfWritten,
    /// The member's view counts every other voter reached: no look at
    /// the others.
    NoLook,
    /// The machine starts again into a version written at once, waiting
    /// for nothing: the rule before roadmap M5.244, where only `atomos
    /// publish` waited, and only for the machine before marked good.
    Unadmitted,
    /// A trial's start out of the version written is not admitted, as
    /// before decision 0148's amendment of 2026-12-26.
    UnadmittedFallback,
    /// The turn is put under a lease that never runs out.
    Leaseless,
    /// The renewal says it put the turn again, and puts nothing: the
    /// admission's lease is all the turn has.
    Renewless,
    /// The rejoin says it gave the turn back, and deletes nothing: the
    /// turn is kept until its lease runs out.
    Ungiven,
    /// Not a rule of the turn's but of the model's world: a clean stop is
    /// seen as a crash is, the others' streams losing it only after their
    /// timeout -- a stale view, which the known violation's pass must not
    /// cover (`the_known_violation_s_pass_covers_no_look_after_a_clean_stop`).
    StaleStop,
}

/// A machine's power.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Power {
    /// Running.
    Running,
    /// Admitted, stopping: its etcd answers for the ticks left.
    Stopping(u32),
    /// Starting: its etcd answers once the ticks left are over.
    Booting(u32),
    /// Off, while a crash holds it.
    Off,
}

/// How a restart under way was admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum How {
    /// Its turn held and the others keeping the quorum, at the tick.
    Kept(u32),
    /// Its own etcd took no connection at every look; once its etcd
    /// stopped, the tick from which no other member's look counts its
    /// voter: the stop's own, where it was clean, which closes its
    /// connections, or [`DETECTED`] ticks after a crash.
    Down(Option<u32>),
    /// Not asked: a mutant's.
    Unasked,
}

/// Where a publication to a member is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Course {
    /// Not published to, or not yet.
    None,
    /// Under way.
    Going,
    /// Its version marked good and its rejoin ended.
    Back,
    /// Its version started out of, and the version before marked good.
    FellBack,
    /// Its restart not admitted within the bound; whether another member
    /// held the turn as it was refused.
    Refused(bool),
    /// Its trial's start out of not admitted within the bound: the version
    /// on trial runs on, not marked good (REQ-UPDATE-238).
    KeptOnTrial,
}

/// A wait of a unit's: what it asks, and the tick it began at.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Unit<W> {
    waiting: W,
    since: u32,
}

/// The version a machine runs, and the course of a version written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    /// It runs a version marked good, and no other is written.
    Settled,
    /// A version is written, not yet started: it runs the version before,
    /// and starts the version written at its next start.
    Written,
    /// It runs the version written, on trial: a start runs it again.
    OnTrial,
    /// On trial, its start out of under way -- asking, or admitted: the
    /// start it is admitted to runs the version before.
    FallingBack,
}

/// One server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Machine {
    power: Power,
    slot: Slot,
    publication: Course,
    /// The admission asking; whether it admits a trial's start out of.
    admission: Option<(Unit<Admission>, bool)>,
    renewal: Option<Unit<Renewal>>,
    rejoin: Option<Unit<Rejoin>>,
    /// The ticks until the start is marked good or its trial started out
    /// of.
    trial: Option<u32>,
    /// The restart of atomos's under way, until its etcd answers again.
    restart: Option<How>,
    /// Whether its renewal put the turn again at this start, and its
    /// rejoin has not ended yet: property 5's span.
    renewed: bool,
    /// How many ticks each other member has not been reached.
    unreached: [u32; MEMBERS],
    /// Whether its etcd answered at the tick before.
    answered: bool,
}

impl Machine {
    fn running() -> Self {
        Self {
            power: Power::Running,
            slot: Slot::Settled,
            publication: Course::None,
            admission: None,
            renewal: None,
            rejoin: None,
            trial: None,
            restart: None,
            renewed: false,
            unreached: [0; MEMBERS],
            answered: true,
        }
    }
}

/// The world's state at a tick.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    machines: [Machine; MEMBERS],
    /// The turn, where a member holds it.
    turn: Option<Turn>,
    /// The turn as the tick began, for the half-written mutant.
    turn_before: Option<Turn>,
}

/// The turn as etcd keeps it: its holder, by its place, and the tick the
/// lease it is put under runs out at.
///
/// A lease is named to the units by the tick it runs out at: two grants
/// that run out at one tick are one lease to everything the model asks of
/// it, so that two states that differ only in a grant no turn is put under
/// are one state, followed once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Turn {
    holder: usize,
    ends: u32,
}

/// What a run explores: the faults, the publications' beginnings and
/// whether each version falls back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scenario {
    faults: Schedule<Kind>,
    starts: [u32; PUBLISHED],
    falls_back: [bool; PUBLISHED],
}

/// A property broken, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Broken {
    property: u8,
    tick: u32,
    what: String,
}

/// What a drawn seed's run found.
#[derive(Debug, thiserror::Error)]
#[error("property {}: {} at tick {}, under {scenario:?}", broken.property, broken.what, broken.tick)]
struct Found {
    broken: Broken,
    scenario: Box<Scenario>,
}

/// The turn's value for `member`, as `atomos_etcd::turn` writes it.
fn whose(member: usize) -> Vec<u8> {
    format!("{:x}", id(member)).into_bytes()
}

/// The member whose turn's value `value` is ([`whose`]).
///
/// # Panics
///
/// Where it is no member's: the shipped units put their own member's value
/// alone.
fn holder(value: &[u8]) -> usize {
    (0..MEMBERS)
        .find(|&member| whose(member) == value)
        .expect("a member's own value put")
}

/// One run: a mutant on a scenario.
struct Run<'a> {
    mutant: Mutant,
    scenario: &'a Scenario,
    /// Whether the known violation is passed over: false for the run that
    /// shows it broken.
    excusing: bool,
    /// How many times the known violation was passed over: once for each
    /// state followed at each tick it held in.
    excused: Cell<u32>,
    /// The faults as they hold at a tick, read once a tick.
    holding: Cell<Option<Holding>>,
    /// Every order of each number of units that look in one tick, made
    /// once a run: [`orders`] of it, at its place.
    orders: RefCell<Vec<Vec<Vec<usize>>>>,
    /// Where the rare states every state reaches are counted, where they
    /// are.
    reached: Option<&'a Reached<Turned>>,
}

/// What the faults hold at a tick: each kind's members, and the members a
/// partition or a link keeps apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holding {
    tick: u32,
    held: [[bool; MEMBERS]; KINDS],
    apart: [[bool; MEMBERS]; MEMBERS],
}

/// How many kinds of fault there are.
const KINDS: usize = 5;

impl Kind {
    /// The kind's place among the kinds.
    fn index(self) -> usize {
        match self {
            Kind::Crash => 0,
            Kind::Freeze => 1,
            Kind::EtcdDown => 2,
            Kind::Partition => 3,
            Kind::Link => 4,
        }
    }
}

impl<'a> Run<'a> {
    fn of(mutant: Mutant, scenario: &'a Scenario) -> Self {
        Self {
            mutant,
            scenario,
            excusing: true,
            excused: Cell::new(0),
            holding: Cell::new(None),
            orders: RefCell::new(Vec::new()),
            reached: None,
        }
    }

    /// The run, each state's rare states counted in `reached`.
    fn counting(self, reached: &'a Reached<Turned>) -> Self {
        Self {
            reached: Some(reached),
            ..self
        }
    }

    /// The shipped rules on `scenario`, the known violation not passed
    /// over.
    fn strict(scenario: &'a Scenario) -> Self {
        Self {
            excusing: false,
            ..Self::of(Mutant::Shipped, scenario)
        }
    }

    /// What the faults hold at `tick`, read once a tick.
    fn holding(&self, tick: u32) -> Holding {
        if let Some(holding) = self.holding.get()
            && holding.tick == tick
        {
            return holding;
        }
        let faults = &self.scenario.faults;
        let held = std::array::from_fn(|index| {
            let kind = [
                Kind::Crash,
                Kind::Freeze,
                Kind::EtcdDown,
                Kind::Partition,
                Kind::Link,
            ][index];
            std::array::from_fn(|member| faults.holds(kind, member, tick))
        });
        let apart = std::array::from_fn(|from| {
            std::array::from_fn(|to| {
                faults.apart(Kind::Partition, from, to, tick)
                    || faults.faults.iter().any(|fault| {
                        fault.kind == Kind::Link
                            && fault.holds_at(tick)
                            && fault.members.contains(from)
                            && fault.members.contains(to)
                    })
            })
        });
        let holding = Holding { tick, held, apart };
        self.holding.set(Some(holding));
        holding
    }

    fn holds(&self, kind: Kind, member: usize, tick: u32) -> bool {
        self.holding(tick).held[kind.index()][member]
    }

    /// Whether `member`'s etcd answers at `tick`.
    fn answering(&self, state: &World, member: usize, tick: u32) -> bool {
        matches!(
            state.machines[member].power,
            Power::Running | Power::Stopping(_)
        ) && !self.holds(Kind::EtcdDown, member, tick)
    }

    /// Whether `member` is paused at `tick`.
    fn frozen(&self, member: usize, tick: u32) -> bool {
        self.holds(Kind::Freeze, member, tick)
    }

    /// Whether `from`'s etcd reaches `to`'s at `tick`, and is reached.
    fn reach(&self, state: &World, from: usize, to: usize, tick: u32) -> bool {
        from != to
            && [from, to]
                .iter()
                .all(|&member| self.answering(state, member, tick) && !self.frozen(member, tick))
            && !self.holding(tick).apart[from][to]
    }

    /// Whether a majority of the members reach each other at `tick`.
    fn quorate(&self, state: &World, tick: u32) -> bool {
        (0..MEMBERS).any(|from| (0..MEMBERS).any(|to| self.reach(state, from, to, tick)))
    }

    /// Whether `member`'s etcd commits what it is asked at `tick`.
    fn commits(&self, state: &World, member: usize, tick: u32) -> bool {
        (0..MEMBERS).any(|to| self.reach(state, member, to, tick))
    }

    /// Whether a fault keeps `member` away at `tick`.
    fn kept_away(&self, member: usize, tick: u32) -> bool {
        [Kind::Crash, Kind::Freeze, Kind::EtcdDown]
            .iter()
            .any(|&kind| self.holds(kind, member, tick))
    }

    /// The state at tick nought: every machine running, every member
    /// reaching every other.
    fn start() -> World {
        World {
            machines: std::array::from_fn(|_| Machine::running()),
            turn: None,
            turn_before: None,
        }
    }

    /// Runs from the start to the horizon, every order of the units that
    /// look in one tick followed: how many states it followed -- each
    /// state at each tick it was stepped from, a stretch in which nothing
    /// is under way one -- or the first property broken.
    fn run(&self) -> Result<usize, Broken> {
        let mut states = vec![Self::start()];
        let mut tick = 0;
        let mut followed = 0;
        while tick < HORIZON {
            followed += states.len();
            if let [state] = states.as_mut_slice()
                && let Some(until) = self.idle_until(state, tick)
            {
                self.passed(state, tick, until);
                tick = until;
                continue;
            }
            tick += 1;
            let mut next = Vec::with_capacity(states.len());
            for state in states {
                self.ticked(state, tick, &mut next);
            }
            if next.len() > 1 {
                // The states two orders or two histories lead to alike are
                // followed once: a handful a tick, compared as they are.
                let mut unique: Vec<World> = Vec::with_capacity(next.len());
                for state in next {
                    if !unique.contains(&state) {
                        unique.push(state);
                    }
                }
                next = unique;
            }
            for state in &next {
                self.held(state, tick)?;
            }
            states = next;
        }
        for state in &states {
            self.ended(state)?;
        }
        Ok(followed)
    }

    /// Where nothing of `state` is under way after `tick` -- every machine
    /// running, no unit waiting, no start counting to its end -- the last
    /// tick before the next that changes anything: a fault's beginning or
    /// end, a publication's beginning, the turn's lease running out, or the
    /// horizon. Until then each tick is the one before, but for the
    /// members' views, which [`Run::passed`] runs on.
    fn idle_until(&self, state: &World, tick: u32) -> Option<u32> {
        let idle = state.machines.iter().all(|machine| {
            machine.power == Power::Running
                && machine.admission.is_none()
                && machine.renewal.is_none()
                && machine.rejoin.is_none()
                && machine.trial.is_none()
                && machine.restart.is_none()
        });
        if !idle {
            return None;
        }
        let faults = self
            .scenario
            .faults
            .faults
            .iter()
            .flat_map(|fault| [Some(fault.begins), fault.ends])
            .flatten();
        let starts = (0..PUBLISHED)
            .filter(|&member| state.machines[member].publication == Course::None)
            .map(|member| self.scenario.starts[member]);
        let lease = state.turn.map(|turn| turn.ends);
        let next = faults
            .chain(starts)
            .chain(lease)
            .filter(|&at| at > tick)
            .min()
            .unwrap_or(HORIZON + 1)
            .min(HORIZON + 1);
        (next > tick + 2).then_some(next - 1)
    }

    /// `state` run on from `tick` to `until`, where [`Run::idle_until`]
    /// said nothing changes but the members' views.
    fn passed(&self, state: &mut World, tick: u32, until: u32) {
        let ticks = until - tick;
        let reached: [[bool; MEMBERS]; MEMBERS] = std::array::from_fn(|from| {
            std::array::from_fn(|to| self.reach(state, from, to, until))
        });
        for (member, machine) in state.machines.iter_mut().enumerate() {
            if machine.answered {
                for to in 0..MEMBERS {
                    machine.unreached[to] = if reached[member][to] {
                        0
                    } else {
                        machine.unreached[to].saturating_add(ticks).min(DETECTED)
                    };
                }
            }
        }
    }

    /// The states one tick leads to from `state`, pushed onto `after`.
    fn ticked(&self, mut state: World, tick: u32, after: &mut Vec<World>) {
        state.turn_before = state.turn;
        self.powered(&mut state, tick);
        self.begun(&mut state, tick);
        let lookers = self.lookers(&state, tick);
        if lookers.len() < 2 {
            for &looker in &lookers {
                state = self.looking(state, looker, tick);
            }
            self.settled(&mut state, tick);
            after.push(state);
            return;
        }
        let first = after.len();
        let mut made = self.orders.borrow_mut();
        let have = made.len();
        made.extend((have..=lookers.len()).map(orders));
        for order in &made[lookers.len()] {
            let mut ordered = state.clone();
            for &index in order {
                ordered = self.looking(ordered, lookers[index], tick);
            }
            self.settled(&mut ordered, tick);
            if !after[first..].contains(&ordered) {
                after.push(ordered);
            }
        }
    }

    /// Each machine's power at `tick`: a crash's beginning and end, a stop
    /// and a start running on where the machine is not paused, and what a
    /// start begins.
    fn powered(&self, state: &mut World, tick: u32) {
        for member in 0..MEMBERS {
            let crashed = self.holds(Kind::Crash, member, tick);
            let frozen = self.frozen(member, tick);
            let machine = &mut state.machines[member];
            match machine.power {
                _ if crashed => {
                    if machine.power != Power::Off {
                        // A trial's start out of not yet admitted is lost
                        // with the machine: it starts the version on trial
                        // again, and its trial runs anew.
                        if machine.restart.is_none() && machine.slot == Slot::FallingBack {
                            machine.slot = Slot::OnTrial;
                        }
                        machine.power = Power::Off;
                        stopped(machine, tick + DETECTED);
                        machine.renewed = false;
                        machine.admission = None;
                        machine.renewal = None;
                        machine.rejoin = None;
                        machine.trial = None;
                    }
                }
                Power::Off => machine.power = Power::Booting(BOOTING),
                _ if frozen => {}
                Power::Running => {}
                Power::Stopping(left) if left > 1 => machine.power = Power::Stopping(left - 1),
                Power::Stopping(_) => {
                    machine.power = Power::Booting(BOOTING);
                    stopped(machine, tick);
                    // A clean stop closes its connections: every other
                    // member sees it gone at once.
                    if self.mutant != Mutant::StaleStop {
                        for other in &mut state.machines {
                            other.unreached[member] = DETECTED;
                        }
                    }
                }
                Power::Booting(left) if left > 1 => machine.power = Power::Booting(left - 1),
                Power::Booting(_) => {
                    // Started: the version written on trial, unless this
                    // is the trial's start out of it.
                    machine.power = Power::Running;
                    machine.slot = match machine.slot {
                        Slot::FallingBack | Slot::Settled => Slot::Settled,
                        Slot::Written | Slot::OnTrial => Slot::OnTrial,
                    };
                    machine.renewal = Some(Unit {
                        waiting: Renewal::default(),
                        since: tick,
                    });
                    machine.trial = Some(MARKED_GOOD);
                }
            }
        }
    }

    /// A publication's beginning, a trial's end, at `tick`.
    fn begun(&self, state: &mut World, tick: u32) {
        for member in 0..MEMBERS {
            if self.frozen(member, tick) || state.machines[member].power != Power::Running {
                continue;
            }
            if member < PUBLISHED
                && state.machines[member].publication == Course::None
                && tick >= self.scenario.starts[member]
            {
                let machine = &mut state.machines[member];
                machine.publication = Course::Going;
                machine.slot = Slot::Written;
                if self.mutant == Mutant::Unadmitted {
                    stopping(machine, How::Unasked);
                } else {
                    machine.admission = Some((
                        Unit {
                            waiting: Admission::default(),
                            since: tick,
                        },
                        false,
                    ));
                }
                continue;
            }
            let falls_back = member < PUBLISHED && self.scenario.falls_back[member];
            let machine = &mut state.machines[member];
            match machine.trial {
                Some(left) if left > 1 => machine.trial = Some(left - 1),
                Some(_) => {
                    machine.trial = None;
                    if machine.slot == Slot::OnTrial && falls_back {
                        machine.slot = Slot::FallingBack;
                        if self.mutant == Mutant::UnadmittedFallback {
                            stopping(machine, How::Unasked);
                        } else {
                            machine.admission = Some((
                                Unit {
                                    waiting: Admission::default(),
                                    since: tick,
                                },
                                true,
                            ));
                        }
                    } else {
                        // Marked good: the version written, or the one
                        // before after a trial started out of.
                        if machine.slot == Slot::OnTrial {
                            machine.slot = Slot::Settled;
                        }
                        machine.rejoin = Some(Unit {
                            waiting: Rejoin::default(),
                            since: tick,
                        });
                    }
                }
                None => {}
            }
        }
    }

    /// The units that look at `tick`: each that waits, on a machine that
    /// runs and is not paused, a member and its unit (0 the admission, 1
    /// the renewal, 2 the rejoin).
    fn lookers(&self, state: &World, tick: u32) -> Vec<(usize, u8)> {
        let mut lookers = Vec::new();
        for (member, machine) in state.machines.iter().enumerate() {
            if machine.power != Power::Running || self.frozen(member, tick) {
                continue;
            }
            for (unit, waits) in [
                machine.admission.is_some(),
                machine.renewal.is_some(),
                machine.rejoin.is_some(),
            ]
            .into_iter()
            .enumerate()
            {
                if waits {
                    lookers.push((member, u8::try_from(unit).expect("small")));
                }
            }
        }
        lookers
    }

    /// `state` after the unit `(member, unit)` looked once at `tick`.
    fn looking(&self, state: World, (member, unit): (usize, u8), tick: u32) -> World {
        let cell = RefCell::new(state);
        let seen = OwnMember {
            run: self,
            state: &cell,
            at: member,
            unit,
            tick,
        };
        // The clock a wait reads once its look's questions are asked: a
        // tick's questions take no time of the model's.
        let waited = |since: u32| CLOCK.real(tick).saturating_sub(CLOCK.real(since));
        match unit {
            0 => {
                // A unit an earlier one of the tick ended -- its machine
                // admitted and stopping -- looks no more.
                let taken = cell.borrow_mut().machines[member].admission.take();
                let Some((mut asking, trial)) = taken else {
                    return cell.into_inner();
                };
                match looked_once(&mut asking.waiting, &seen, &|| waited(asking.since), WITHIN) {
                    Looked::Done(admitted) | Looked::Bound(Ok(admitted)) => {
                        let how = if admitted == Admitted::Down {
                            How::Down(None)
                        } else {
                            How::Kept(tick)
                        };
                        stopping(&mut cell.borrow_mut().machines[member], how);
                    }
                    Looked::Waits => {
                        cell.borrow_mut().machines[member].admission = Some((asking, trial));
                    }
                    Looked::Bound(Err(_)) => {
                        let _ = asking.waiting.given_back(&seen);
                        let mut state = cell.borrow_mut();
                        let elsewhere = state.turn.is_some_and(|turn| turn.holder != member);
                        let machine = &mut state.machines[member];
                        // Whatever it held of the turn it gave back.
                        machine.renewed = false;
                        if trial {
                            // The version on trial runs on, not marked
                            // good (REQ-UPDATE-238).
                            machine.slot = Slot::OnTrial;
                            machine.publication = Course::KeptOnTrial;
                        } else {
                            // The version stays written, for the next
                            // start to take (REQ-UPDATE-231: the machine
                            // stays).
                            machine.publication = Course::Refused(elsewhere);
                        }
                    }
                }
            }
            1 => {
                let taken = cell.borrow_mut().machines[member].renewal.take();
                let Some(mut asking) = taken else {
                    return cell.into_inner();
                };
                match looked_once(&mut asking.waiting, &seen, &|| waited(asking.since), WITHIN) {
                    Looked::Waits => cell.borrow_mut().machines[member].renewal = Some(asking),
                    Looked::Done(renewed) | Looked::Bound(Ok(renewed)) => {
                        // Property 5's span runs to the rejoin's end: a
                        // renewal after it -- its etcd answering late, the
                        // rejoin short at its bound -- holds the turn until
                        // its lease runs out, as a rejoin short leaves it.
                        let machine = &mut cell.borrow_mut().machines[member];
                        let rejoining = machine.trial.is_some()
                            || machine.rejoin.is_some()
                            || machine.admission.is_some();
                        machine.renewed = renewed == Renewed::Held && rejoining;
                    }
                    Looked::Bound(Err(_)) => {}
                }
            }
            _ => {
                let taken = cell.borrow_mut().machines[member].rejoin.take();
                let Some(mut asking) = taken else {
                    return cell.into_inner();
                };
                if looked_once(&mut asking.waiting, &seen, &|| waited(asking.since), WITHIN)
                    == Looked::Waits
                {
                    cell.borrow_mut().machines[member].rejoin = Some(asking);
                } else {
                    // Back in its cluster, or short at the bound: a
                    // publication whose version was marked good has ended,
                    // and the turn is no longer the renewal's to hold.
                    let mut state = cell.borrow_mut();
                    let machine = &mut state.machines[member];
                    machine.renewed = false;
                    if machine.publication == Course::Going && machine.slot == Slot::Settled {
                        machine.publication = Course::Back;
                    }
                }
            }
        }
        cell.into_inner()
    }

    /// The end of `tick`: a lease run out, each member's view of the
    /// others, and the restarts whose etcd answers again.
    fn settled(&self, state: &mut World, tick: u32) {
        if let Some(turn) = state.turn
            && turn.ends <= tick
            && self.quorate(state, tick)
        {
            state.turn = None;
        }
        let reached: [[bool; MEMBERS]; MEMBERS] =
            std::array::from_fn(|from| std::array::from_fn(|to| self.reach(state, from, to, tick)));
        for member in 0..MEMBERS {
            let answering = self.answering(state, member, tick);
            let machine = &mut state.machines[member];
            if answering && !machine.answered {
                // A member that starts sees reached what is reached now.
                for to in 0..MEMBERS {
                    machine.unreached[to] = if reached[member][to] { 0 } else { DETECTED };
                }
            } else if answering {
                // A paused member reaches nothing, and its streams' read
                // deadlines run on its clock: resumed, it sees gone at once
                // what was gone for longer than the timeout.
                for to in 0..MEMBERS {
                    machine.unreached[to] = if reached[member][to] {
                        0
                    } else {
                        (machine.unreached[to] + 1).min(DETECTED)
                    };
                }
            }
            if !answering {
                // A member that does not answer sees nothing: its streams
                // start anew with it.
                machine.unreached = [DETECTED; MEMBERS];
            }
            machine.answered = answering;
            if answering && machine.power == Power::Running {
                machine.restart = None;
            }
        }
    }

    /// Properties 1, 2 and 5 at `tick`.
    fn held(&self, state: &World, tick: u32) -> Result<(), Broken> {
        if let Some(reached) = self.reached {
            counted(state, reached);
        }
        let taken: Vec<usize> = (0..MEMBERS)
            .filter(|&member| {
                state.machines[member].restart.is_some()
                    && !self.answering(state, member, tick)
                    && !self.kept_away(member, tick)
            })
            .collect();
        // The known violation (`docs/specification/updates.md`, roadmap
        // M5.274): a restart admitted for its voter down takes it where no
        // fault keeps it away any more -- its k3s answering again before
        // the machine stopped, or before it is back -- though the
        // admission took it for taken already, and looked at no other.
        // Passed over, and counted, until the mending takes it away: such
        // a restart, and beside it another such, or a restart whose look
        // could count its voter answering again -- judged before no look
        // could: before a clean stop, or within the streams' timeout after
        // a crash. Any other restart beside it counts it.
        let stop = |member: usize| match state.machines[member].restart {
            Some(How::Down(gone)) if self.excusing => Some(gone.unwrap_or(tick)),
            _ => None,
        };
        let saw = |member: usize, gone: u32| {
            matches!(
                state.machines[member].restart,
                Some(How::Kept(judged)) if judged < gone
            )
        };
        let down: Vec<usize> = taken
            .iter()
            .copied()
            .filter(|&member| {
                stop(member).is_some_and(|stopped| {
                    taken.iter().all(|&other| {
                        other == member || saw(other, stopped) || stop(other).is_some()
                    })
                })
            })
            .collect();
        let taking: Vec<usize> = taken
            .iter()
            .copied()
            .filter(|member| !down.contains(member))
            .collect();
        if !down.is_empty() && (taken.len() > 1 || !self.quorate(state, tick)) {
            self.excused.set(self.excused.get() + 1);
        }
        if taking.len() > 1 {
            return Err(Broken {
                property: 1,
                tick,
                what: format!("members {taking:?} away by restarts at once, besides {down:?}"),
            });
        }
        Self::renewed_held(state, tick)?;
        if self.quorate(state, tick) {
            return Ok(());
        }
        for &member in &taking {
            // The quorum lost with a voter of the known violation away, by
            // a restart that saw it answering: the case the first property
            // passed over.
            let beside = down
                .iter()
                .any(|&other| stop(other).is_some_and(|stopped| saw(member, stopped)));
            // A fault on another member that began too late for the look
            // to see it -- after it, or within the streams' timeout before
            // -- and keeps it away still: holding, or its crash's machine
            // not started yet.
            let seen_late = |judged: u32| {
                self.scenario.faults.faults.iter().any(|fault| {
                    fault.begins + DETECTED > judged
                        && fault.begins <= tick
                        && (fault.holds_at(tick)
                            || (fault.kind == Kind::Crash
                                && (0..MEMBERS).any(|crashed| {
                                    fault.members.contains(crashed)
                                        && matches!(
                                            state.machines[crashed].power,
                                            Power::Off | Power::Booting(_)
                                        )
                                })))
                        && (0..MEMBERS)
                            .any(|other| other != member && fault.members.contains(other))
                })
            };
            // A look while a link is cut: a member's own view says nothing
            // of whether the two others reach each other.
            let linked = |judged: u32| {
                self.scenario
                    .faults
                    .faults
                    .iter()
                    .any(|fault| fault.kind == Kind::Link && fault.holds_at(judged))
            };
            let blameless = beside
                || match state.machines[member].restart {
                    Some(How::Kept(judged)) => seen_late(judged) || linked(judged),
                    _ => false,
                };
            if !blameless {
                return Err(Broken {
                    property: 2,
                    tick,
                    what: format!(
                        "the quorum lost while member {member} is away by its restart, {:?}",
                        state.machines[member].restart
                    ),
                });
            }
        }
        Ok(())
    }

    /// Property 5 at `tick`: the turn is each renewed member's.
    fn renewed_held(state: &World, tick: u32) -> Result<(), Broken> {
        for (member, machine) in state.machines.iter().enumerate() {
            let own = state.turn.is_some_and(|turn| turn.holder == member);
            if machine.renewed && !own {
                return Err(Broken {
                    property: 5,
                    tick,
                    what: format!(
                        "member {member} renewed the turn, and it is {:?}",
                        state.turn.map(|turn| turn.holder)
                    ),
                });
            }
        }
        Ok(())
    }

    /// Properties 3 and 4 at the horizon.
    fn ended(&self, state: &World) -> Result<(), Broken> {
        let faultless = self.scenario.faults.faults.is_empty();
        let settled = self
            .scenario
            .faults
            .ended()
            .is_some_and(|ended| ended <= SETTLED);
        if !faultless && !settled {
            return Ok(());
        }
        let property = if faultless { 3 } else { 4 };
        let broken = |what: String| {
            Err(Broken {
                property,
                tick: HORIZON,
                what,
            })
        };
        if let Some(turn) = state.turn {
            return broken(format!(
                "the turn held by member {} at the horizon",
                turn.holder
            ));
        }
        for (member, machine) in state.machines.iter().enumerate() {
            if !self.answering(state, member, HORIZON) {
                return broken(format!("member {member} not answering at the horizon"));
            }
            if machine.admission.is_some() || machine.renewal.is_some() || machine.rejoin.is_some()
            {
                return broken(format!("member {member} still waits at the horizon"));
            }
            for to in 0..MEMBERS {
                if to != member && !self.reach(state, member, to, HORIZON) {
                    return broken(format!("member {member} does not reach {to}"));
                }
            }
            // Without a fault each ends as its version does -- or refused
            // after waiting its bound for a turn the other held through a
            // trial started out of.
            let falls = member < PUBLISHED && self.scenario.falls_back[member];
            let any_falls = self.scenario.falls_back.contains(&true);
            let ended = match machine.publication {
                Course::None => member >= PUBLISHED,
                Course::Going => false,
                Course::Back => !faultless || !falls,
                Course::FellBack => !faultless || falls,
                Course::Refused(elsewhere) => !faultless || (any_falls && elsewhere),
                Course::KeptOnTrial => !faultless,
            };
            if !ended {
                return broken(format!(
                    "member {member}'s publication ended {:?}",
                    machine.publication
                ));
            }
        }
        Ok(())
    }
}

/// `machine`'s etcd stopped, so that no other member's look counts it from
/// `gone` on: noted for a restart admitted for its voter down.
fn stopped(machine: &mut Machine, gone: u32) {
    if machine.restart == Some(How::Down(None)) {
        machine.restart = Some(How::Down(Some(gone)));
    }
}

/// `machine` admitted, `how`: stopping, its units ended.
fn stopping(machine: &mut Machine, how: How) {
    machine.power = Power::Stopping(STOPPING);
    machine.restart = Some(how);
    machine.renewed = false;
    machine.admission = None;
    machine.renewal = None;
    machine.rejoin = None;
    machine.trial = None;
    if machine.slot == Slot::FallingBack {
        machine.publication = Course::FellBack;
    }
}

/// The member at `at`'s own etcd, over the world's state at `tick`, as
/// its unit `unit` asks it ([`Run::lookers`]).
struct OwnMember<'a> {
    run: &'a Run<'a>,
    state: &'a RefCell<World>,
    at: usize,
    unit: u8,
    tick: u32,
}

impl OwnMember<'_> {
    /// What a question that changes the cluster is answered where it
    /// cannot be committed.
    fn uncommitted(&self) -> Result<(), Error> {
        let state = self.state.borrow();
        if self.run.commits(&state, self.at, self.tick) {
            Ok(())
        } else {
            Err(Error::Unreached("no quorum".to_owned()))
        }
    }
}

impl Etcd for OwnMember<'_> {
    fn members(&self) -> Result<Option<Members>, Error> {
        let state = self.state.borrow();
        if !self.run.answering(&state, self.at, self.tick) {
            return Ok(None);
        }
        Ok(Some(Members {
            answering: id(self.at),
            members: (0..MEMBERS)
                .map(|member| Member {
                    id: id(member),
                    learner: false,
                })
                .collect(),
        }))
    }

    fn reached(&self) -> Result<BTreeSet<u64>, Error> {
        let state = self.state.borrow();
        let machine = &state.machines[self.at];
        Ok((0..MEMBERS)
            .filter(|&other| {
                other != self.at
                    && (self.run.mutant == Mutant::NoLook || machine.unreached[other] < DETECTED)
            })
            .map(id)
            .collect())
    }
}

impl Keys for OwnMember<'_> {
    fn granted(&self, seconds: u64) -> Result<i64, Error> {
        self.uncommitted()?;
        let ticks = u32::try_from(seconds.div_ceil(LOOKED_AGAIN.as_secs())).expect("small");
        let ends = if self.run.mutant == Mutant::Leaseless {
            u32::MAX
        } else {
            self.tick + ticks
        };
        Ok(i64::from(ends))
    }

    fn compared(&self, _: &str, expected: &Expected, then: &Then) -> Result<Transacted, Error> {
        self.uncommitted()?;
        let mut state = self.state.borrow_mut();
        if self.run.mutant == Mutant::Turnless {
            return Ok(Transacted {
                succeeded: true,
                value: None,
            });
        }
        let compared_with = if self.run.mutant == Mutant::HalfWritten {
            &state.turn_before
        } else {
            &state.turn
        };
        let held = compared_with.map(|turn| turn.holder);
        let holds = match expected {
            Expected::Absent => held.is_none(),
            Expected::Holding(value) => held == Some(holder(value)),
        };
        if !holds {
            return Ok(Transacted {
                succeeded: false,
                value: held.map(whose),
            });
        }
        // The renewal's put and the rejoin's delete, compared as they are
        // and written nowhere.
        let unwritten = matches!(
            (self.run.mutant, self.unit, then),
            (Mutant::Renewless, 1, Then::Put { .. }) | (Mutant::Ungiven, 2, Then::Delete)
        );
        if unwritten {
            return Ok(Transacted {
                succeeded: true,
                value: None,
            });
        }
        state.turn = match then {
            Then::Put { value, lease } => Some(Turn {
                holder: holder(value),
                ends: u32::try_from(*lease).expect("a lease granted"),
            }),
            Then::Delete => None,
        };
        Ok(Transacted {
            succeeded: true,
            value: None,
        })
    }
}

/// The faults the model meets: each kind on one member -- a partition's
/// side of one, which is the same cut as the side of the other two -- and
/// a link between two.
fn space() -> Space<Kind> {
    const ONE: &[usize] = &[1];
    const TWO: &[usize] = &[2];
    Space::new(
        &[
            (Kind::Crash, ONE),
            (Kind::Freeze, ONE),
            (Kind::EtcdDown, ONE),
            (Kind::Partition, ONE),
            (Kind::Link, TWO),
        ],
        MEMBERS,
        HORIZON,
        MOST_FAULTS,
    )
    .expect("a sound space")
}

/// `fault` as the model explores it: a pause no longer than
/// [`LONGEST_PAUSE`].
fn bounded(mut fault: Fault<Kind>) -> Option<Fault<Kind>> {
    if fault.kind == Kind::Freeze {
        let longest = fault.begins + LONGEST_PAUSE;
        if fault.ends.is_none_or(|ends| ends > longest) {
            return None;
        }
    }
    if fault.ends.is_some_and(|ends| ends > HORIZON) {
        fault.ends = None;
    }
    Some(fault)
}

/// A scenario of `faults`, the second publication `offset` ticks after
/// the first, the first version falling back where `falls`.
fn of(faults: Vec<Fault<Kind>>, offset: u32, falls: bool) -> Scenario {
    Scenario {
        faults: Schedule { faults },
        starts: [START, START + offset],
        falls_back: [falls, false],
    }
}

/// Every scenario explored.
fn scenarios() -> Vec<Scenario> {
    let space = space();
    let mut singles = Vec::new();
    for (kind, members) in space.placements() {
        for begins in BEGINNINGS {
            for ends in spans().map(|span| Some(begins + span)).chain([None]) {
                singles.extend(bounded(Fault {
                    kind,
                    members,
                    begins,
                    ends,
                }));
            }
        }
    }
    let mut scenarios = Vec::new();
    for (offset, falls) in OFFSETS
        .iter()
        .map(|&offset| (offset, false))
        .chain([(0, true)])
    {
        scenarios.push(of(Vec::new(), offset, falls));
        for fault in &singles {
            scenarios.push(of(vec![*fault], offset, falls));
        }
    }
    let mut grid = Vec::new();
    for (kind, members) in space.placements() {
        for begins in COARSE_BEGINNINGS {
            for span in COARSE_SPANS {
                grid.extend(bounded(Fault {
                    kind,
                    members,
                    begins,
                    ends: span.map(|span| begins + span),
                }));
            }
        }
    }
    for (index, first) in grid.iter().enumerate() {
        for second in &grid[index + 1..] {
            if first.kind != second.kind || first.members != second.members {
                scenarios.push(of(vec![*first, *second], 0, false));
            }
        }
    }
    scenarios.push(late_start());
    scenarios
}

/// The turn's lease in ticks.
fn lease_ticks() -> u32 {
    u32::try_from(HELD_FOR.as_secs() / LOOKED_AGAIN.as_secs()).expect("small")
}

/// A start that ends shortly before the lease its admission took runs out:
/// member 0, admitted at tick [`START`], is off from the next tick until
/// its etcd answers again half a trial before the lease's end, so that its
/// trial and rejoin outlast that lease, the turn held by the renewal alone.
fn late_start() -> Scenario {
    let answers = START + lease_ticks() - MARKED_GOOD / 2;
    of(
        vec![Fault {
            kind: Kind::Crash,
            members: atomos_testkit::simulation::Members::of(&[0]),
            begins: START + 1,
            ends: Some(answers - BOOTING),
        }],
        0,
        false,
    )
}

/// Explores the scenarios this build runs under `mutant`
/// ([`simulation::explore`]: every one on every core, or in the build
/// measured for coverage a drawn share with each of `kept`, on one thread):
/// how many ran, of how many, and how many states they followed together;
/// or the first property broken -- the first in the scenarios' order -- the
/// scenario's index and the scenario.
fn explore(mutant: Mutant, kept: &[usize]) -> Result<Explored, (Broken, usize, Scenario)> {
    let scenarios = scenarios();
    simulation::explore(&scenarios, kept, |scenario| Run::of(mutant, scenario).run())
        .map_err(|(index, broken)| (broken, index, scenarios[index].clone()))
}

/// How many scenarios the exhaustive exploration runs: the faultless run
/// and each single fault, for each of the four pairs of beginnings and
/// verdicts; each pair of faults on the coarse grid; the late start.
const EXPLORED: usize = 124_565;

/// The scenario `seed` draws: half the seeds' faults over by [`SETTLED`],
/// every pause shorter than [`LONGEST_PAUSE`] by a fourth of it, so that
/// four on one member stay within it; the publications' beginnings, and
/// each version marked good or, a time in four, falling back.
fn drawn(seed: Seed) -> Scenario {
    let mut draws = Draws::of(seed);
    let mut space = space();
    if draws.below(2) == 0 {
        space = space.settled_by(SETTLED).expect("within the horizon");
    }
    let mut faults = space.draw(&mut draws);
    for fault in &mut faults.faults {
        if fault.kind == Kind::Freeze {
            let longest = fault.begins + LONGEST_PAUSE / 4;
            fault.ends = Some(fault.ends.map_or(longest, |ends| ends.min(longest)));
        }
    }
    let starts = std::array::from_fn(|_| draws.within(DRAWN_STARTS));
    let falls_back = std::array::from_fn(|_| draws.below(4) == 0);
    Scenario {
        faults,
        starts,
        falls_back,
    }
}

/// The rare states the drawn schedules must reach (roadmap M0.25,
/// `atomos_testkit::exploration`): the ends of a publication's course a
/// run reaches only sometimes, each counted on every state a run holds to
/// its properties -- a schedule under which every version came back has
/// explored nothing of a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turned {
    /// Both publications' versions marked good and their rejoins ended.
    BothBack,
    /// A version started out of, the version before marked good.
    FellBack,
    /// A restart refused within the bound while another member held the
    /// turn.
    RefusedBesideAHolder,
    /// A restart refused within the bound with no turn held.
    RefusedAlone,
    /// A trial's start out of not admitted: the version on trial runs on.
    KeptOnTrial,
    /// A machine off while its publication's course is under way.
    OffMidCourse,
}

impl Rare for Turned {
    const ALL: &'static [Self] = &[
        Self::BothBack,
        Self::FellBack,
        Self::RefusedBesideAHolder,
        Self::RefusedAlone,
        Self::KeptOnTrial,
        Self::OffMidCourse,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::BothBack => "both-back",
            Self::FellBack => "fell-back",
            Self::RefusedBesideAHolder => "refused-beside-a-holder",
            Self::RefusedAlone => "refused-alone",
            Self::KeptOnTrial => "kept-on-trial",
            Self::OffMidCourse => "off-mid-course",
        }
    }
}

/// The rare states `state` holds, counted in `reached`.
fn counted(state: &World, reached: &Reached<Turned>) {
    let courses = || state.machines.iter().map(|machine| machine.publication);
    reached.sometimes(
        Turned::BothBack,
        courses().filter(|course| *course == Course::Back).count() == PUBLISHED,
    );
    reached.sometimes(
        Turned::FellBack,
        courses().any(|course| course == Course::FellBack),
    );
    reached.sometimes(
        Turned::RefusedBesideAHolder,
        courses().any(|course| course == Course::Refused(true)),
    );
    reached.sometimes(
        Turned::RefusedAlone,
        courses().any(|course| course == Course::Refused(false)),
    );
    reached.sometimes(
        Turned::KeptOnTrial,
        courses().any(|course| course == Course::KeptOnTrial),
    );
    reached.sometimes(
        Turned::OffMidCourse,
        state
            .machines
            .iter()
            .any(|machine| machine.power == Power::Off && machine.publication == Course::Going),
    );
}

/// Runs the scenario of each seed of [`SEEDS`] this build runs
/// ([`simulation::seeds_run`]) under `mutant` -- or the one
/// `ATOMOS_SIMULATION_SEED` names -- on the build's threads, each state's
/// rare states counted in `reached`: how many seeds ran, or the first seed
/// whose run broke a property.
fn simulated(mutant: Mutant, reached: &Reached<Turned>) -> Result<usize, Failure<Found>> {
    simulation::simulate(SEEDS, &[], |seed| {
        let scenario = drawn(seed);
        Run::of(mutant, &scenario)
            .counting(reached)
            .run()
            .map(|_| 1)
            .map_err(|broken| Found {
                broken,
                scenario: Box::new(scenario.clone()),
            })
    })
}

/// Each rule taken away, the property the exhaustive exploration finds it
/// breaks first, and the scenario it breaks it in first, by its index in
/// the scenarios' order: the case the build measured for coverage keeps
/// among its share, so that it finds the same first breach
/// ([`simulation::explore`]).
const MUTANTS: [(Mutant, u8, usize); 8] = [
    (Mutant::Turnless, 1, 0),
    (Mutant::HalfWritten, 1, 0),
    (Mutant::NoLook, 2, 1),
    (Mutant::Unadmitted, 1, 0),
    (Mutant::UnadmittedFallback, 2, 77_488),
    (Mutant::Leaseless, 4, 580),
    (Mutant::Renewless, 5, 124_564),
    (Mutant::Ungiven, 3, 0),
];

/// Verifies: REQ-UPDATE-248, REQ-UPDATE-249, REQ-UPDATE-231, REQ-UPDATE-232, REQ-UPDATE-238, REQ-UPDATE-239. Technique: exhaustive, fault-injection. Oracle: invariant.
#[test]
fn the_shipped_turn_keeps_every_property_through_every_fault() {
    let explored = explore(Mutant::Shipped, &[]).unwrap_or_else(|(broken, index, scenario)| {
        panic!(
            "property {}: {} at tick {}, under scenario {index}, {scenario:?}",
            broken.property, broken.what, broken.tick
        )
    });
    assert_eq!(explored.of, EXPLORED, "{explored}");
    assert_eq!(explored.ran, simulation::explored(EXPLORED, &[]).len());
    assert!(
        explored.counted >= explored.ran,
        "{explored}: {} states",
        explored.counted
    );
}

/// Verifies: REQ-UPDATE-248, REQ-UPDATE-249, REQ-UPDATE-231, REQ-UPDATE-232, REQ-UPDATE-238, REQ-UPDATE-239. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_shipped_turn_keeps_every_property_through_every_drawn_schedule() {
    let reached = Reached::default();
    let ran = simulated(Mutant::Shipped, &reached)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seeds = if std::env::var_os(simulation::SEED_VARIABLE).is_some() {
        1
    } else {
        let run = simulation::seeds_run(SEEDS);
        run.end - run.start
    };
    assert_eq!(ran, usize::try_from(seeds).expect("small"));
    // The gate's whole range reaches every rare state; a part of it of
    // more than one seed reaches one at the least, or explored nothing; a
    // seed run again alone is held to the properties alone.
    let unreached = reached.unreached();
    if seeds == SEEDS.end - SEEDS.start {
        assert_eq!(unreached, Vec::new(), "{:?}", reached.counted());
    } else if seeds > 1 {
        assert!(
            unreached.len() < Turned::ALL.len(),
            "the drawn schedules reached none of their rare states: {:?}",
            reached.counted()
        );
    }
}

/// Verifies: REQ-UPDATE-248, REQ-UPDATE-249, REQ-UPDATE-231, REQ-UPDATE-232, REQ-UPDATE-238, REQ-UPDATE-239. Technique: exhaustive, fault-injection. Oracle: invariant.
#[test]
fn every_rule_taken_away_breaks_what_it_protects() {
    // Each mutant's first breach, all of them found before any is compared,
    // so that a model changed says every breach that moved at once; a
    // mutant that breaks nothing fails at once.
    let found: Vec<(Mutant, u8, usize)> = MUTANTS
        .iter()
        .map(|&(mutant, _, first)| match explore(mutant, &[first]) {
            Ok(explored) => panic!("{mutant:?} broke nothing in {explored}"),
            Err((broken, index, _)) => (mutant, broken.property, index),
        })
        .collect();
    assert_eq!(found, MUTANTS);
}

/// The known violation written out (`docs/specification/updates.md`,
/// REQ-UPDATE-248): the first schedule the exhaustive exploration found
/// it in. Member 0's k3s is down from tick 3 to tick 131, so that its
/// admission, begun at tick 10, finds its etcd taking no connection at
/// every look until its bound at tick 130 and is admitted for its voter
/// down; member 1's, begun at tick 30, holds the turn and waits for member
/// 0. k3s answers again at tick 131, before member 0 stops at tick 133:
/// member 1 sees it reached, is admitted at tick 132, and stops at tick
/// 135, while member 0 starts.
fn returned_before_its_stop() -> Scenario {
    of(
        vec![Fault {
            kind: Kind::EtcdDown,
            members: atomos_testkit::simulation::Members::of(&[0]),
            begins: 3,
            ends: Some(131),
        }],
        20,
        false,
    )
}

/// Verifies: REQ-UPDATE-248. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn the_known_violation_is_a_voter_down_whose_k3s_answers_again_before_its_stop() {
    // Until roadmap M5.274 mends it, the exploration passes over a restart
    // admitted for its voter down once its etcd answered again: this
    // schedule is held to every other property, and the pass is what
    // covers it -- no other rule.
    let scenario = returned_before_its_stop();
    let run = Run::of(Mutant::Shipped, &scenario);
    assert_eq!(run.run().map(|_| ()), Ok(()));
    assert!(run.excused.get() > 0, "the violation was not met");
    // Not passed over, it breaks the first property as member 1 stops,
    // member 0 still starting.
    assert_eq!(
        Run::strict(&scenario)
            .run()
            .map_err(|broken| (broken.property, broken.tick)),
        Err((1, 135))
    );
    // The same schedule with member 0's k3s down until after it is back
    // -- its voter down for all of the restart, the admission's premise --
    // is passed over at no tick.
    let mut held = returned_before_its_stop();
    held.faults.faults[0].ends = Some(200);
    let run = Run::of(Mutant::Shipped, &held);
    assert_eq!(run.run().map(|_| ()), Ok(()));
    assert_eq!(run.excused.get(), 0);
}

/// Verifies: REQ-UPDATE-248. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn the_known_violation_s_pass_covers_no_look_after_a_clean_stop() {
    // Member 0's k3s answers again a tick later than in the violation's
    // schedule, at tick 132, its last tick before its etcd stops cleanly
    // at tick 133. Under the shipped world member 1's look at tick 133
    // sees it gone -- the stop closed its connections -- and waits for it:
    // nothing to pass over. A stale view that still counts member 0 at
    // that look admits member 1 on the very tick of the stop: no look the
    // pass covers, as no look of the shipped world counts a voter after
    // its clean stop -- the first property broken as member 1 stops.
    let mut scenario = returned_before_its_stop();
    scenario.faults.faults[0].ends = Some(132);
    let shipped = Run::of(Mutant::Shipped, &scenario);
    assert_eq!(shipped.run().map(|_| ()), Ok(()));
    assert_eq!(shipped.excused.get(), 0);
    assert_eq!(
        Run::of(Mutant::StaleStop, &scenario)
            .run()
            .map_err(|broken| (broken.property, broken.tick)),
        Err((1, 136))
    );
}

/// Verifies: REQ-UPDATE-248, REQ-UPDATE-231. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn the_turn_outlasts_a_pause_of_its_holder_whose_stop_precedes_the_next_look_after_its_lease() {
    // Member 0 is admitted at its first look, at tick START, the turn
    // under a lease granted then, and is paused from the next tick, before
    // its etcd stops. Member 1's publication begins two ticks after the
    // lease ran out -- once the lease's expiry is applied and a look
    // later. Where member 0's etcd stops before that look, member 1 finds
    // it gone and waits; where it is still stopping, member 1 counts it,
    // takes the lapsed turn and goes too: the lease's own assumption, the
    // pause's bound at half an hour (`atomos_etcd::turn`).
    let lease = lease_ticks();
    let lapsed = START + lease;
    let second = lapsed + 2;
    for pause in (lease - 8)..=(lease + 8) {
        let scenario = Scenario {
            faults: Schedule {
                faults: vec![Fault {
                    kind: Kind::Freeze,
                    members: atomos_testkit::simulation::Members::of(&[0]),
                    begins: START + 1,
                    ends: Some(START + 1 + pause),
                }],
            },
            starts: [START, second],
            falls_back: [false, false],
        };
        // Its etcd stops after the ticks of its stop left once it resumes.
        let stops = START + 1 + pause + STOPPING - 1;
        let held = Run::of(Mutant::Shipped, &scenario).run().map(|_| ());
        if stops <= second {
            assert_eq!(held, Ok(()), "a pause of {pause} ticks");
        } else {
            assert_eq!(
                held.map_err(|broken| broken.property),
                Err(1),
                "a pause of {pause} ticks"
            );
        }
    }
}
