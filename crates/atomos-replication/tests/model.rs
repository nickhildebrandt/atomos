// SPDX-License-Identifier: Apache-2.0

//! The model check of a replicated volume's Lease (replication-review §2.4,
//! RP-5; the owner's addendum of 2026-12-20: proof by fault injection).
//!
//! Three machines, `a`, `b` and `c`, hold copies of one volume; `a` holds it
//! at the start. Each runs the shipped [`Agent`], which this harness feeds
//! what its node agent would read -- the Lease from an API server that
//! applies compare-and-swaps and the admission policy, Kubernetes' verdict
//! on each node, the copies the machines report -- and whose actions it
//! carries out: writes sent, applied and answered; workloads fenced,
//! promoted, stopped and restarted; the watchdog pinged or not; copies
//! pulled by [`copies::plan`].
//!
//! **The faults.** Without a fault, every write a reachable machine sends
//! is applied at the tick's end and answered at the next, every copy pulls
//! what its holder has -- after the agents acted in the tick, before its
//! writes are applied, so that a pull falls between a question's answers
//! and the compare-and-swap weighed on them -- and a stop takes one tick.
//! The agents started before the run, long enough that their start binds
//! nothing at its beginning; one started anew in it does. Every agent's
//! watchdog is systemd's, on the machine's boot clock: an agent not pinged
//! for its interval is killed, its workload with it, and started anew --
//! quiescing its volume first -- when it can run. A fault changes that for
//! one machine -- a partition for one or two -- from a tick for a span
//! or for good:
//!
//! - *partition*: cut off from the API and from every machine on the
//!   other side -- one machine, or a majority of two, which still reach
//!   each other. The machines meet only through the API and the pulls, and
//!   a copy reads the Lease from the API before it pulls: a majority's side
//!   is two machines cut off at once;
//! - *freeze*: frozen whole, its clock running on -- a paused virtual
//!   machine;
//! - *stall*: its agent hung while its workload and kubelet run on
//!   (`SIGSTOP`); its watchdog kills it, and systemd starts it anew when
//!   the stall ends;
//! - *kill*: its agent killed, its workload with it, and started anew by
//!   systemd when the fault ends -- a crash, an out-of-memory kill;
//! - *lag*: its copy pulls nothing;
//! - *lost answers*: its writes are applied and its questions answered,
//!   the answers lost;
//! - *a silent kubelet*: its node reports nothing to Kubernetes, which
//!   declares it lost, while its agent reaches the API;
//! - *stale reads*: its node agent's watches hold what they held as the
//!   fault began -- a watch that stopped, a cache a restart lists from --
//!   while its writes, and its questions to the machines, still reach
//!   them;
//! - *step*: its wall clock jumps ahead or back -- for the mutant that
//!   reads one. The shipped agent is handed the boot clock's moments
//!   alone ([`Moment`]): a step of the wall clock never reaches it, and
//!   what the boot clock does -- run at its rate, jump ahead after a
//!   pause -- is the drift and the freeze.
//!
//! **What is explored, exhaustively:** every single fault of every kind, on
//! every machine or side, beginning at each of the first eight ticks and
//! lasting each span to the horizon or for good, under every combination of
//! clock rates at the drift's bound, slow or fast; every pair of faults on
//! a coarser grid of beginnings and spans, under the four combinations that
//! put a holder and a successor at opposite bounds; every drain to either
//! copy beginning at each of the first eight ticks, alone and with each
//! fault of the coarse grid. Where two machines write in one tick, every
//! order the API may apply them in is followed.
//!
//! **And what is drawn, by seed** ([`atomos_testkit::simulation`]):
//! schedules of up to [`MOST_FAULTS`] faults of the kinds a seed enables,
//! beginning and ending at any tick, with a drain or without, every clock
//! at a rate of its own within the drift's bound -- half of them over by
//! [`SETTLED`], for property 7. A failure names its seed and the commit;
//! `ATOMOS_SIMULATION_SEED` set to the seed runs it alone again. The build
//! measured for coverage runs a drawn share of both on one thread, each
//! rule taken away's first breach kept among it ([`simulation::explore`],
//! [`simulation::simulate`]): coverage needs the lines they reach, and the
//! plain build explores every case.
//!
//! **What must hold** -- all but the seventh at every tick:
//!
//! 1. *One writer*: at most one machine's workload runs or is stopping --
//!    but for a machine resumed from a freeze that outlived its hold,
//!    whose workload is being stopped in the tick it resumed and whose
//!    writes never reach the volume (property 6);
//! 2. *no needless failover*: a takeover is applied only where Kubernetes
//!    declared the holder's node lost since the record taken over was
//!    written -- a successor may act on a verdict its watch delivered
//!    late, never on one about an earlier record;
//! 3. *no older copy promoted*: a takeover's copy is as new, when it is
//!    applied, as the copy of every machine that answered the question it
//!    was weighed on -- one silent then is passed over, decision 0127's
//!    rule 11;
//! 4. *a drain loses nothing*: a handover's target holds the holder's final
//!    snapshot;
//! 5. *the token only rises*: a transition that does not raise the
//!    generation by exactly one is refused, as the admission policy does;
//! 6. *stale writes stay out*: no copy pulls from a source that lists a
//!    generation below the highest it has received -- decision 0127's
//!    rule 9: a copy that holds snapshots the holder never had sets them
//!    aside and is received anew, from a holder of a higher generation;
//! 7. *progress*: where every fault has ended by [`SETTLED`], a machine
//!    serves the volume at the horizon;
//! 8. *no healthy agent killed*: the watchdog kills only an agent frozen or
//!    hung since its last ping -- a holder fences itself, and pings again,
//!    before the watchdog's deadline;
//! 9. *never `zfs receive -F`*: no copy receives over writes no snapshot
//!    holds -- the fenced final snapshot, taken after every stop and at
//!    every start, keeps them, and what a holder never had is set aside.
//!
//! **And each rule is needed**: every [`Mutant`] takes one rule away -- the
//! self-fence, the fence a watchdog's time before the belief's end (with
//! the pings to the end, or without), the quiescing at a start and at a fence,
//! the node verdict, the expiry wait, the boot clock, the drift and
//! margins, the compare-and-swap, the admission policy with it, the
//! confirmation at start, the fencing token on the data path, the
//! newest-copy rule, the pulled final snapshot, the `renewTime` that makes
//! every write a change, the check of an answered version -- and the
//! explorer finds the property it protects broken; the copies weighed only
//! as the machines answer the successor's own question, which a stale read
//! of the watches would otherwise supply, break it in the schedules the
//! draws found, written out; and the promise each answer gives, without
//! which a copy pulls between its answer and the takeover weighed on it,
//! in a schedule of four faults written out.
//!
//! **What a read is.** A read of the watches -- the Lease and the verdict
//! -- is of the tick's state, or of what they held when a stale-read fault
//! began. The machines' answers to an agent's question about their copies
//! are their own word, each read from its pool when it answers, within the
//! tick it is asked in, each machine's agent told first
//! ([`Agent::answering`]); a copy pulls only what its agent lets it
//! ([`Agent::receives_from`]): a stale read is of a watch or a cache, never
//! of an answer.
//!
//! The API applies a write by compare-and-swap and the admission policy,
//! and a write that changes nothing is a no-op answered with the version
//! the record had, as the API server's is; the node agent's `renewTime`
//! makes every write of the shipped rules a change.

use std::collections::VecDeque;
use std::ops::Range;
use std::time::Duration;

use atomos_replication::clock::Moment;
use atomos_replication::copies::{self, Snapshot, Source};
use atomos_replication::generation::{Generation, Transitions};
use atomos_replication::lease::{Action, Agent, Answer, Record, State, Survey, View};
use atomos_replication::timing::{Drift, Spans, Timing};
use atomos_testkit::simulation::{
    self, Clock, Draws, Explored, Failure, Fault, Members, Rate, Schedule, Seed, Space, Step,
    orders,
};

/// The model's real time: a tick is half a second, and the machines have
/// been up for 100 s at tick nought.
const CLOCK: Clock = Clock::new(Duration::from_secs(100), Duration::from_millis(500));
/// How many ticks the model runs: fifteen seconds, two Leases and more.
const HORIZON: u32 = 30;
/// The machines.
const NAMES: [&str; 3] = ["a", "b", "c"];
/// The tick by which every fault of a run has ended for property 7 to
/// hold it: time enough after it for a takeover and its promotion.
const SETTLED: u32 = 10;
/// How many ticks a node's kubelet may be silent before Kubernetes
/// declares its node lost.
const VERDICT: u32 = 4;
/// How many ticks the holder takes between its snapshots.
const SNAPSHOT_EVERY: u32 = 2;
/// The drift the model's timing allows for, and every clock runs at, slow
/// or fast, in parts per million.
const DRIFT: u32 = 50_000;
/// How far a stepped wall clock jumps, ahead or back.
const STEP: Duration = Duration::from_secs(4);
/// The ticks a fault may begin at: two renewals' worth, every phase of
/// the renewals and the snapshots.
const BEGINNINGS: std::ops::RangeInclusive<u32> = 1..=8;
/// Where each fault of a pair begins, on the coarse grid.
const COARSE_BEGINNINGS: [u32; 6] = [1, 3, 5, 7, 9, 11];
/// How long each fault of a pair lasts, on the coarse grid: `None` for
/// good.
const COARSE_SPANS: [Option<u32>; 5] = [Some(2), Some(5), Some(10), Some(20), None];
/// How many faults a drawn schedule has at most: twice the pairs'.
const MOST_FAULTS: usize = 4;
/// The seeds every run of the tests draws: each schedule a few runs of the
/// model's step, and enough of them for every kind of fault to meet every
/// other many times over.
const SEEDS: Range<u64> = 0..20_000;
/// The sizes of a partition's side: one machine, or a majority of the
/// three.
const SIDES: &[usize] = &[1, 2];
/// The size of every other fault's set: one machine.
const ONE: &[usize] = &[1];

/// The model's timing: the standard's shape at a scale the explorer covers
/// -- a Lease of 6 s renewed every 2 s, margins of half a second, a
/// watchdog of 2 s and a drift of 5 %, fifty times the standard's. A stop
/// takes one tick: the holder's margin. The margins are as narrow as the
/// ticks allow, so that a rule taken away shows within the horizon.
fn spans() -> Spans {
    Spans {
        duration: Duration::from_secs(6),
        renewal: Duration::from_secs(2),
        holder_margin: Duration::from_millis(500),
        successor_margin: Duration::from_millis(500),
        watchdog: Duration::from_secs(2),
        drift: Drift::parts_per_million(DRIFT).expect("below a million"),
    }
}

/// One rule taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mutant {
    /// The shipped rules, all of them.
    Shipped,
    /// A holder that may hold no more keeps its workload running.
    NoSelfFence,
    /// The holder holds, and pings, to its belief's end, and fences itself
    /// only then: the review's rule.
    PingToTheEnd,
    /// The holder fences itself at its belief's end, its pings stopped a
    /// watchdog's time before.
    LateFence,
    /// A restarted agent promotes, confirms and pulls without quiescing its
    /// volume first.
    NoQuiesceAtStart,
    /// A fence stops the workload but takes no final snapshot.
    NoQuiesceAtFence,
    /// A successor takes over without Kubernetes' verdict on the node.
    NoVerdict,
    /// The successors wait out a Lease of 2 s, the holder renews one of 6.
    ShorterWait,
    /// The agents read a wall clock, which a step moves.
    WallClock,
    /// No drift allowed for, and margins of a nanosecond: client-go's rule.
    Naive,
    /// The API applies a write whatever the record's version -- the
    /// admission policy still in force.
    NoCompareAndSwap,
    /// The API applies a write whatever the record's version and whatever
    /// generation it writes: neither the compare-and-swap nor the policy.
    Unguarded,
    /// A starting agent the Lease names promotes before it confirmed.
    PromoteUnconfirmed,
    /// A copy pulls from whoever serves, believing what it lists.
    PullFromAnyone,
    /// A successor weighs no copy but its own.
    OwnCopyOnly,
    /// A drain's target is taken to hold the final snapshot once asked.
    HandOverUnpulled,
    /// A successor weighs the copies its node agent last read -- what a
    /// watch that stopped, or a cache, still holds -- not the machines'
    /// answers to its own question.
    WatchedCopies,
    /// An answer promises nothing: a copy receives from the holder a
    /// takeover's question named while the takeover weighed on its answer
    /// is still on its way -- and at once after its agent started.
    NoPromise,
    /// The node agent writes no `renewTime`: a write that changes nothing
    /// is one the API server leaves as it was, answered with the version
    /// it had.
    NoRenewTime,
    /// No `renewTime`, and an answer with the version a write expected
    /// believed all the same.
    NoOpBelieved,
}

/// A kind of fault: each of the module's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Partition,
    Freeze,
    Stall,
    Kill,
    Lag,
    LostAnswers,
    Stale,
    Kubelet,
    StepAhead,
    StepBack,
}

/// What a run lets happen: its faults, and a drain to a target at a tick.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Scenario {
    faults: Schedule<Kind>,
    drain: Option<(u32, usize)>,
}

/// What a machine's workload does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Workload {
    Stopped,
    Running,
    /// Stopping, for the drain (`true`) or a kill.
    Stopping(bool),
}

/// One machine.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fact of the machine's the faults set apart: no state among them"
)]
struct Node {
    agent: Agent,
    /// Its clock's rate, against real time.
    rate: Rate,
    /// Its agent was killed -- by the watchdog, or a kill -- and is
    /// started anew when it can run.
    killed: bool,
    /// The answer its last write gets, and when that write was sent.
    pending: Option<(Moment, Answer)>,
    workload: Workload,
    /// The generation its workload was promoted in.
    promoted: u32,
    /// Its copy's newest snapshot: the volume's, where it serves.
    newest: Option<Snapshot>,
    /// The highest generation its copy received.
    highest: Generation,
    /// When it last pinged its watchdog, by its own clock.
    pinged: Moment,
    /// The tick its kubelet last reported.
    posted: u32,
    /// Resumed from a freeze that outlived its hold.
    zombie: bool,
    /// The final snapshot a drain asked it to pull.
    to_pull: Option<Snapshot>,
    /// The machines that answered the question whose answers it heard
    /// last: the copies its takeover is held to (property 3).
    weighed: Vec<usize>,
    /// Its workload stopped for a drain, which its agent is yet to hear.
    drain_stopped: bool,
    /// Frozen at the tick before: to tell a resumption.
    was_frozen: bool,
    /// What its node agent's watches held as a stale-read fault began.
    cached: Option<View>,
    /// The copies it had last read then: what the mutant that weighs no
    /// answers weighs.
    cached_copies: Option<Survey>,
    /// Its volume holds writes no snapshot holds.
    dirty: bool,
    /// Frozen or hung since it last pinged: a watchdog's kill is its due.
    disturbed: bool,
    /// Its agent was started anew and has not quiesced its volume yet.
    restarted: bool,
    /// The end of its belief as its agent last held it.
    belief_end: Option<Moment>,
    /// The mutants' fence, put off to the belief's end.
    late_fence: Option<Moment>,
}

/// The Lease on the API server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lease {
    holder: Option<usize>,
    transitions: u32,
    version: u32,
}

/// Everything at one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
struct World {
    tick: u32,
    lease: Lease,
    /// Kubernetes declared the holder's node lost since the Lease was last
    /// written.
    declared: bool,
    nodes: [Node; 3],
}

/// A write sent in a tick, applied at its end.
#[derive(Debug, Clone)]
struct Sent {
    node: usize,
    at: Moment,
    expected: String,
    record: Record,
    /// The machines that answered the question its machine heard last.
    weighed: Vec<usize>,
}

/// What a run broke.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Broken {
    property: u8,
    what: String,
}

/// What a drawn schedule broke, and the schedule: a seed's failure.
#[derive(Debug, thiserror::Error)]
#[error("property {}: {} under {scenario:?} at rates {rates:?}", broken.property, broken.what)]
struct Found {
    broken: Broken,
    scenario: Box<Scenario>,
    rates: [Rate; 3],
}

/// The run's fixed parts: its rule and its faults.
struct Run<'a> {
    mutant: Mutant,
    scenario: &'a Scenario,
}

impl Run<'_> {
    fn holds(&self, kind: Kind, node: usize, tick: u32) -> bool {
        self.scenario.faults.holds(kind, node, tick)
    }

    /// Whether `node` is on a partition's side, cut off from the API.
    fn partitioned(&self, node: usize, tick: u32) -> bool {
        self.holds(Kind::Partition, node, tick)
    }

    fn frozen(&self, node: usize, tick: u32) -> bool {
        self.holds(Kind::Freeze, node, tick)
    }

    fn stalled(&self, node: usize, tick: u32) -> bool {
        self.holds(Kind::Stall, node, tick)
    }

    fn killed(&self, node: usize, tick: u32) -> bool {
        self.holds(Kind::Kill, node, tick)
    }

    /// Whether `node` can reach the API at `tick`.
    fn reachable(&self, node: usize, tick: u32) -> bool {
        !self.partitioned(node, tick) && !self.frozen(node, tick)
    }

    /// Whether `first` and `second` reach each other at `tick`: neither
    /// frozen, and no partition between them.
    fn connected(&self, first: usize, second: usize, tick: u32) -> bool {
        !self.frozen(first, tick)
            && !self.frozen(second, tick)
            && !self
                .scenario
                .faults
                .apart(Kind::Partition, first, second, tick)
    }

    /// Whether `node`'s agent reports its copy at `tick`: one hung or
    /// killed reports nothing.
    fn reports(&self, node: usize, tick: u32) -> bool {
        self.reachable(node, tick) && !self.stalled(node, tick) && !self.killed(node, tick)
    }

    /// The timing machine `node` runs by.
    ///
    /// Both mutants' timings are sound by [`Timing::new`]'s own reasoning --
    /// client-go's allows no drift and margins of a nanosecond, which
    /// nothing in a single timing refuses, and the shorter wait is a timing
    /// of its own -- so they are made as every timing is: what breaks is
    /// the reasoning's premise, a drift bounded, or one timing for every
    /// machine of a volume.
    fn timing(&self, node: usize) -> Timing {
        let mut chosen = spans();
        if self.mutant == Mutant::Naive {
            chosen.drift = Drift::parts_per_million(0).expect("nought");
            chosen.holder_margin = Duration::from_nanos(1);
            chosen.successor_margin = Duration::from_nanos(1);
        }
        if self.mutant == Mutant::ShorterWait && node != 0 {
            chosen.duration = Duration::from_secs(2);
            chosen.renewal = Duration::from_millis(250);
            chosen.holder_margin = Duration::from_millis(250);
            chosen.watchdog = Duration::from_millis(600);
        }
        Timing::new(chosen).expect("a sound timing")
    }

    /// Machine `node`'s moment in `world`: its boot clock at its rate -- a
    /// wall clock, stepped ahead or back, where the mutant reads one.
    fn now(&self, world: &World, node: usize) -> Moment {
        let booted = Run::boot(world, node);
        if self.mutant != Mutant::WallClock {
            return booted;
        }
        let step = match (
            self.holds(Kind::StepAhead, node, world.tick),
            self.holds(Kind::StepBack, node, world.tick),
        ) {
            (true, false) => Step::Ahead(STEP),
            (false, true) => Step::Back(STEP),
            _ => return booted,
        };
        Moment::since_boot(CLOCK.stepped(world.tick, world.nodes[node].rate, step))
    }

    /// Machine `node`'s boot clock in `world`, at its rate: systemd's
    /// watchdog's, whatever the agent reads.
    fn boot(world: &World, node: usize) -> Moment {
        Moment::since_boot(CLOCK.reading(world.tick, world.nodes[node].rate))
    }

    /// Whether Kubernetes declared `node`'s node lost in `world`.
    fn lost(world: &World, node: usize) -> bool {
        world.tick - world.nodes[node].posted >= VERDICT
    }

    /// The Lease as an agent reads it.
    fn record(world: &World) -> Record {
        lease(
            world.lease.holder.map(|holder| NAMES[holder]),
            world.lease.transitions,
            &world.lease.version.to_string(),
        )
    }

    /// What `node`'s node agent's watches hold in `world`.
    fn view(&self, world: &World) -> View {
        let holder_lost = self.mutant == Mutant::NoVerdict
            || world
                .lease
                .holder
                .is_some_and(|holder| Run::lost(world, holder));
        View::watched(Run::record(world), holder_lost)
    }

    /// The machines that answer in `world` when `node`'s agent asks for
    /// their copies: itself, and each other that reports.
    fn answering(&self, world: &World, node: usize) -> Vec<usize> {
        (0..3)
            .filter(|&other| other == node || self.reports(other, world.tick))
            .collect()
    }

    /// The machines' answers in `world` when `node`'s agent asks for their
    /// copies: its own, and each other's that reports -- the mutant's its
    /// own alone.
    fn survey(&self, world: &World, node: usize) -> Survey {
        let answering = self.answering(world, node).into_iter();
        let weighed =
            answering.filter(|&other| other == node || self.mutant != Mutant::OwnCopyOnly);
        Survey::answered(weighed.map(|other| {
            (
                NAMES[other],
                match world.nodes[other].to_pull {
                    Some(last) if self.mutant == Mutant::HandOverUnpulled => Some(last),
                    _ => world.nodes[other].newest,
                },
            )
        }))
        .expect("each machine once")
    }

    /// The world at the start: `a` holds the volume at generation 1, `b`
    /// and `c` hold copies of its first snapshot; the clocks run at `rates`.
    fn start(&self, rates: [Rate; 3]) -> World {
        let first = Snapshot::read(
            Generation::of_lease(0, Transitions::new(1).expect("a Lease counts so far")),
            1,
            1,
        )
        .expect("the first snapshot");
        let mut world = World {
            tick: 0,
            lease: Lease {
                holder: Some(0),
                transitions: 1,
                version: 1,
            },
            declared: false,
            nodes: std::array::from_fn(|node| Node {
                agent: Agent::new(NAMES[node], 0, self.timing(node)),
                rate: rates[node],
                killed: false,
                pending: None,
                workload: Workload::Stopped,
                promoted: 0,
                newest: Some(first),
                highest: first.generation(),
                pinged: Moment::default(),
                posted: 0,
                zombie: false,
                to_pull: None,
                weighed: Vec::new(),
                drain_stopped: false,
                was_frozen: false,
                cached: None,
                cached_copies: None,
                dirty: false,
                disturbed: false,
                restarted: false,
                belief_end: None,
                late_fence: None,
            }),
        };
        for node in 0..3 {
            let now = self.now(&world, node);
            let view = self.view(&world);
            // The agents started before the run, long enough before it
            // that their start binds nothing at its beginning.
            let started = Moment::since_boot(
                now.uptime()
                    .checked_sub(self.timing(node).promise())
                    .expect("the run begins well after the boot"),
            );
            let state = &mut world.nodes[node];
            // At the start no clock is stepped: the boot clock's moment.
            state.pinged = now;
            assert_eq!(
                state.agent.tick(started),
                vec![Action::Quiesce, Action::Ping]
            );
            state.agent.quiesced();
            let actions = state.agent.observed(&view, now);
            if node == 0 {
                assert_eq!(
                    actions,
                    vec![Action::Survey { from: None }],
                    "a asks the machines before it confirms the Lease that names it"
                );
                let answers = Survey::answered(NAMES.iter().map(|&name| (name, Some(first))))
                    .expect("each machine once");
                assert_eq!(state.agent.surveyed(now, &answers, now).len(), 1);
                let written = lease(Some("a"), 1, "2");
                assert_eq!(
                    state.agent.answered(now, &Answer::Written(written), now),
                    vec![Action::Promote {
                        generation: first.generation()
                    }]
                );
                state.workload = Workload::Running;
                state.promoted = 1;
                world.lease.version = 2;
            } else {
                assert!(actions.is_empty(), "{} is a copy", NAMES[node]);
            }
        }
        world
    }

    /// Runs from `world` to the horizon, every order of concurrent writes
    /// followed, each world stepped to shown to `observe` -- the run's
    /// history, in the order it was stepped: or what broke.
    fn run(&self, mut world: World, observe: &mut dyn FnMut(&World)) -> Result<(), Broken> {
        while world.tick < HORIZON {
            let mut next = self.step(world)?;
            world = next.pop().expect("at least one world");
            observe(&world);
            for other in next {
                observe(&other);
                self.run(other, observe)?;
            }
        }
        self.progress(&world)
    }

    /// Property 7: progress -- where every fault ended by [`SETTLED`], a
    /// machine serves the volume at the horizon.
    fn progress(&self, world: &World) -> Result<(), Broken> {
        let settled = self
            .scenario
            .faults
            .ended()
            .is_some_and(|ended| ended <= SETTLED);
        let serving = (0..3).any(|node| world.nodes[node].workload == Workload::Running);
        if settled && !serving {
            return Err(Broken {
                property: 7,
                what: format!("nobody serves the volume at tick {}", world.tick),
            });
        }
        Ok(())
    }

    /// The worlds a tick after `world`: one, or one per order of the writes
    /// sent in it.
    fn step(&self, mut world: World) -> Result<Vec<World>, Broken> {
        world.tick += 1;
        let tick = world.tick;
        if let Some((when, target)) = self.scenario.drain
            && when == tick
            && world.nodes[0].agent.holds().is_some()
        {
            let now = self.now(&world, 0);
            let asked = world.nodes[0]
                .agent
                .drain(NAMES[target], Duration::from_secs(3), now);
            if asked.is_ok_and(|actions| actions == vec![Action::Stop]) {
                world.nodes[0].workload = Workload::Stopping(true);
            }
        }
        self.environment(&mut world);
        world.declared |= world
            .lease
            .holder
            .is_some_and(|holder| Run::lost(&world, holder));
        let mut sent = Vec::new();
        for node in 0..3 {
            self.machine(&mut world, node, &mut sent);
        }
        // The copies pull after the agents answered and asked, before the
        // writes they sent are applied.
        self.pulls(&mut world)?;
        let mut worlds = Vec::new();
        for order in orders(sent.len()) {
            let mut after = world.clone();
            for &index in &order {
                self.apply(&mut after, &sent[index])?;
            }
            self.watchdog(&mut after)?;
            self.one_writer(&after)?;
            worlds.push(after);
        }
        Ok(worlds)
    }

    /// What happens around the agents in a tick: a resumed machine is told
    /// apart, each kubelet that reaches the API reports, a workload asked to
    /// stop has stopped, a serving workload snapshots its volume.
    fn environment(&self, world: &mut World) {
        let tick = world.tick;
        let lease = world.lease;
        for (node, state) in world.nodes.iter_mut().enumerate() {
            let frozen = self.frozen(node, tick);
            let partitioned = self.partitioned(node, tick);
            if state.was_frozen && !frozen {
                let serving = state.workload != Workload::Stopped;
                state.zombie =
                    serving && (lease.holder != Some(node) || lease.transitions != state.promoted);
            }
            state.was_frozen = frozen;
            if frozen {
                continue;
            }
            if !partitioned && !self.holds(Kind::Kubelet, node, tick) {
                state.posted = tick;
            }
            match state.workload {
                Workload::Stopping(drained) => {
                    // It wrote until it stopped.
                    state.workload = Workload::Stopped;
                    state.zombie = false;
                    state.drain_stopped = drained;
                    state.dirty = true;
                }
                Workload::Running if tick.is_multiple_of(SNAPSHOT_EVERY) => {
                    state.newest = Some(taken(node, state.newest, state.promoted));
                    state.dirty = false;
                }
                Workload::Running => state.dirty = true,
                Workload::Stopped => {}
            }
        }
    }

    /// The copies pull: each that reaches the API -- whose Lease it reads
    /// first -- and its source, and does not lag, pulls what the source has
    /// -- the shipped copy from the Lease's holder alone, planned by
    /// [`copies::plan`]; the mutant's from whoever serves and it reaches,
    /// believing what it lists.
    fn pulls(&self, world: &mut World) -> Result<(), Broken> {
        let tick = world.tick;
        for copy in 0..3 {
            let now = self.now(world, copy);
            let state = &world.nodes[copy];
            let idle = state.workload == Workload::Stopped
                && matches!(
                    state.agent.state(),
                    State::Copy { .. }
                        | State::Surveying { .. }
                        | State::Confirming { .. }
                        | State::Acquiring { .. }
                );
            if !idle || !self.reachable(copy, tick) || self.holds(Kind::Lag, copy, tick) {
                continue;
            }
            let believed = self.mutant == Mutant::PullFromAnyone;
            let source = if believed {
                (0..3).find(|&source| {
                    source != copy
                        && world.nodes[source].workload != Workload::Stopped
                        && self.connected(copy, source, tick)
                })
            } else {
                world.lease.holder.filter(|&holder| holder != copy)
            };
            let Some(source) = source else {
                continue;
            };
            // What its answers promised: nothing of the holder they named.
            if self.mutant != Mutant::NoPromise && !state.agent.receives_from(NAMES[source], now) {
                continue;
            }
            let from = &world.nodes[source];
            let Some(newest) = from.newest else {
                continue;
            };
            if !self.connected(copy, source, tick) || state.newest == Some(newest) {
                continue;
            }
            let listed = Generation::of_lease(
                0,
                Transitions::new(from.promoted).expect("a Lease counts so far"),
            );
            let lease = Generation::of_lease(
                0,
                Transitions::new(world.lease.transitions).expect("a Lease counts so far"),
            );
            let own: Vec<Snapshot> = state.newest.into_iter().collect();
            // The Lease as the copy read it before it asked; the mutant's
            // copy believes what the source lists instead.
            let read = if believed {
                self::lease(Some(NAMES[source]), listed.in_site(), "believed")
            } else {
                self::lease(
                    world.lease.holder.map(|holder| NAMES[holder]),
                    lease.in_site(),
                    &world.lease.version.to_string(),
                )
            };
            let snapshots = [newest];
            let planned = copies::plan(
                &Source::answered(NAMES[source], listed, &snapshots, &read, 0),
                &own,
                if believed {
                    Generation::FIRST
                } else {
                    state.highest
                },
            );
            if planned.is_err() {
                continue;
            }
            if listed < state.highest {
                return Err(Broken {
                    property: 6,
                    what: format!(
                        "at tick {tick} {} pulled from {}, which lists generation {listed}, after it held {}",
                        NAMES[copy], NAMES[source], state.highest
                    ),
                });
            }
            if world.nodes[copy].dirty {
                return Err(Broken {
                    property: 9,
                    what: format!(
                        "at tick {tick} {} received over writes no snapshot holds",
                        NAMES[copy]
                    ),
                });
            }
            let state = &mut world.nodes[copy];
            state.newest = Some(newest);
            state.highest = state.highest.max(newest.generation());
            if state.to_pull == Some(newest) {
                state.to_pull = None;
            }
        }
        Ok(())
    }

    /// Machine `node`'s agent acts on what it is told, reads and the time;
    /// its writes go to `sent`, the rest is carried out.
    fn machine(&self, world: &mut World, node: usize, sent: &mut Vec<Sent>) {
        let tick = world.tick;
        if self.killed(node, tick) && !self.frozen(node, tick) && !world.nodes[node].killed {
            killed(&mut world.nodes[node]);
        }
        if self.frozen(node, tick) || self.stalled(node, tick) || self.killed(node, tick) {
            world.nodes[node].disturbed = true;
            return;
        }
        let now = self.now(world, node);
        let actions = self.decided(world, node, now);
        self.carry_out(world, node, now, actions, sent);
    }

    /// What machine `node`'s agent decides at `now`: on what it is told
    /// first -- a stop or a fence done, a write answered -- then on what it
    /// reads and the time.
    fn decided(&self, world: &mut World, node: usize, now: Moment) -> Vec<Action> {
        let tick = world.tick;
        if world.nodes[node].killed {
            // systemd starts the agent again once it can run: it begins anew.
            let restarted = &mut world.nodes[node];
            restarted.killed = false;
            restarted.restarted = true;
            restarted.pending = None;
            restarted.agent = Agent::new(NAMES[node], 0, self.timing(node));
        }
        let current = self.view(world);
        let reachable = self.reachable(node, tick);
        let reads_stale = self.holds(Kind::Stale, node, tick);
        let booted = Run::boot(world, node);
        let copies = (reads_stale && world.nodes[node].cached_copies.is_none())
            .then(|| self.survey(world, node));
        let state = &mut world.nodes[node];
        let view = if reads_stale {
            if let Some(copies) = copies {
                state.cached_copies = Some(copies);
            }
            state.cached.get_or_insert(current).clone()
        } else {
            state.cached = None;
            state.cached_copies = None;
            current
        };
        if let Some(end) = state.late_fence {
            // The mutants' holder runs on, pinging or not, to its belief's end.
            if now >= end {
                state.late_fence = None;
                state.workload = Workload::Stopping(false);
            } else if self.mutant == Mutant::PingToTheEnd {
                state.pinged = booted;
                state.disturbed = false;
            }
        }
        let mut actions = Vec::new();
        if state.workload == Workload::Stopped
            && matches!(state.agent.state(), State::Fencing { .. })
        {
            actions.extend(state.agent.stopped());
        }
        if state.drain_stopped {
            state.drain_stopped = false;
            actions.extend(state.agent.stopped());
        }
        if let Some((at, answer)) = state.pending.take() {
            actions.extend(state.agent.answered(at, &answer, now));
        }
        if reachable {
            let was_copy = matches!(
                state.agent.state(),
                State::Starting | State::Copy { .. } | State::Surveying { .. }
            );
            let observed = state.agent.observed(&view, now);
            if self.mutant == Mutant::PromoteUnconfirmed
                && was_copy
                && view.record().holder() == Some(NAMES[node])
            {
                actions.push(Action::Promote {
                    generation: view.record().generation(0),
                });
            }
            actions.extend(observed);
        }
        state.belief_end = match state.agent.state() {
            State::Holding(held) => Some(held.belief_end),
            _ => None,
        };
        actions.extend(state.agent.tick(now));
        actions
    }

    /// Carries out machine `node`'s `actions` at `now`: its writes go to
    /// `sent`.
    fn carry_out(
        &self,
        world: &mut World,
        node: usize,
        now: Moment,
        actions: Vec<Action>,
        sent: &mut Vec<Sent>,
    ) {
        let booted = Run::boot(world, node);
        let mut queue: VecDeque<Action> = actions.into();
        while let Some(action) = queue.pop_front() {
            let state = &mut world.nodes[node];
            match action {
                Action::Write { expected, record } => sent.push(Sent {
                    node,
                    at: now,
                    expected,
                    record,
                    weighed: state.weighed.clone(),
                }),
                Action::Promote { generation } => {
                    state.workload = Workload::Running;
                    state.promoted = generation.in_site();
                    state.zombie = false;
                }
                Action::Fence { .. } => {
                    let late = matches!(self.mutant, Mutant::PingToTheEnd | Mutant::LateFence);
                    if late && state.workload == Workload::Running && state.belief_end.is_some() {
                        state.late_fence = state.belief_end;
                    } else if self.mutant != Mutant::NoSelfFence {
                        if state.workload == Workload::Stopped {
                            queue.extend(state.agent.stopped());
                        } else {
                            state.workload = Workload::Stopping(false);
                        }
                    }
                }
                Action::Quiesce => {
                    let skipped = (self.mutant == Mutant::NoQuiesceAtStart && state.restarted)
                        || (self.mutant == Mutant::NoQuiesceAtFence && !state.restarted);
                    if state.dirty && !skipped {
                        state.newest = Some(taken(node, state.newest, state.promoted));
                        state.dirty = false;
                    }
                    state.restarted = false;
                    state.agent.quiesced();
                }
                Action::Ping => {
                    state.pinged = booted;
                    state.disturbed = false;
                }
                Action::Snapshot => {
                    let last = taken(node, state.newest, state.promoted);
                    state.newest = Some(last);
                    state.dirty = false;
                    for more in state.agent.snapshotted(last).into_iter().rev() {
                        queue.push_front(more);
                    }
                }
                Action::Pull { target, snapshot } => {
                    let target = NAMES
                        .iter()
                        .position(|name| *name == target)
                        .expect("a machine");
                    world.nodes[target].to_pull = Some(snapshot);
                }
                Action::Restart => {
                    state.workload = Workload::Running;
                    for other in &mut world.nodes {
                        other.to_pull = None;
                    }
                }
                Action::Demote { .. } => {
                    for other in &mut world.nodes {
                        other.to_pull = None;
                    }
                }
                Action::Survey { from } => {
                    // The machines answer within the tick, as a read sees
                    // the tick's state, each promising first; the tick's
                    // pulls come after, before its writes are applied. The
                    // mutant's node agent answers from what it last read
                    // instead, where its watches stopped.
                    let answering = self.answering(world, node);
                    for &other in &answering {
                        let at = self.now(world, other);
                        world.nodes[other].agent.answering(from.as_deref(), at);
                    }
                    if self.holds(Kind::LostAnswers, node, world.tick) {
                        // Answered, and the answers lost: the agent asks
                        // again once they can no longer come in time.
                        continue;
                    }
                    let survey = match &world.nodes[node].cached_copies {
                        Some(cached) if self.mutant == Mutant::WatchedCopies => cached.clone(),
                        _ => self.survey(world, node),
                    };
                    world.nodes[node].weighed = answering;
                    let more = world.nodes[node].agent.surveyed(now, &survey, now);
                    for more in more.into_iter().rev() {
                        queue.push_front(more);
                    }
                }
                Action::Stop => unreachable!("a drain's stop is asked as the drain begins"),
            }
        }
    }

    /// The API applies a write sent in the tick, if its machine reaches it:
    /// by compare-and-swap and the admission policy; a takeover and a
    /// handover held to properties 2 to 4 as they are applied.
    fn apply(&self, world: &mut World, sent: &Sent) -> Result<(), Broken> {
        let node = sent.node;
        let tick = world.tick;
        if !self.reachable(node, tick) {
            world.nodes[node].pending = Some((sent.at, Answer::Lost));
            return Ok(());
        }
        let holder = sent.record.holder().map(|holder| {
            NAMES
                .iter()
                .position(|name| *name == holder)
                .expect("a machine")
        });
        let current = world.lease;
        let written = sent.record.transitions();
        let unversioned = matches!(self.mutant, Mutant::NoCompareAndSwap | Mutant::Unguarded);
        let versioned = unversioned || sent.expected == current.version.to_string();
        // Property 5, the admission policy: the generation never falls, rises
        // by exactly one with the holder, and stays with it.
        let admitted = if holder == current.holder {
            written == current.transitions
        } else {
            Some(written) == current.transitions.checked_add(1)
        };
        if !admitted && self.mutant == Mutant::Unguarded {
            return Err(Broken {
                property: 5,
                what: format!(
                    "at tick {tick} {} wrote generation {} over {} without raising it by one",
                    NAMES[node], written, current.transitions
                ),
            });
        }
        if !versioned || !admitted {
            world.nodes[node].pending = Some((sent.at, Answer::Conflict));
            return Ok(());
        }
        // A release leaves the Lease to nobody: no takeover to hold to the
        // properties, and nobody promoted.
        if holder != current.holder
            && let Some(new) = holder
        {
            if current.holder == Some(node) {
                let (target, last) = (world.nodes[new].newest, world.nodes[node].newest);
                if target != last {
                    return Err(Broken {
                        property: 4,
                        what: format!(
                            "at tick {tick} {} handed the volume to {}, which holds {target:?}, not {last:?}",
                            NAMES[node], NAMES[new]
                        ),
                    });
                }
            } else {
                if let Some(old) = current.holder
                    && !world.declared
                {
                    return Err(Broken {
                        property: 2,
                        what: format!(
                            "at tick {tick} {} took the volume from {}, whose node was not declared lost",
                            NAMES[new], NAMES[old]
                        ),
                    });
                }
                // Held to the copies of the machines that answered its
                // question, as they are when it is applied: one silent then
                // is passed over, the loss decision 0127's rule 11 accepts.
                let mine = world.nodes[new].newest;
                if let Some(&other) = sent.weighed.iter().find(|&&other| {
                    other != new
                        && Some(other) != current.holder
                        && world.nodes[other].newest > mine
                }) {
                    return Err(Broken {
                        property: 3,
                        what: format!(
                            "at tick {tick} {} took the volume over with an older copy than {}'s",
                            NAMES[new], NAMES[other]
                        ),
                    });
                }
            }
        }
        let unchanged = holder == current.holder && written == current.transitions;
        let no_op = unchanged && matches!(self.mutant, Mutant::NoRenewTime | Mutant::NoOpBelieved);
        if !no_op {
            world.declared = false;
            world.lease = Lease {
                holder,
                transitions: written,
                version: current.version + 1,
            };
        }
        let answer = if self.holds(Kind::LostAnswers, node, tick) {
            Answer::Lost
        } else if no_op && self.mutant == Mutant::NoOpBelieved {
            // The agent's check of the answered version taken away: the
            // answer is believed as though it had moved the record.
            Answer::Written(lease(
                world.lease.holder.map(|holder| NAMES[holder]),
                world.lease.transitions,
                &format!("{}+", world.lease.version),
            ))
        } else {
            Answer::Written(Run::record(world))
        };
        world.nodes[node].pending = Some((sent.at, answer));
        Ok(())
    }

    /// A hung agent's watchdog: systemd kills the agent, and with it the
    /// workload, once it has not been pinged for its unit's `WatchdogSec=`.
    fn watchdog(&self, world: &mut World) -> Result<(), Broken> {
        for node in 0..3 {
            let now = Run::boot(world, node);
            let watchdog = self.timing(node).watchdog();
            let tick = world.tick;
            let state = &mut world.nodes[node];
            if self.frozen(node, tick) || state.killed || now.since(state.pinged) < watchdog {
                continue;
            }
            // Property 8: the watchdog kills only an agent that was frozen
            // or hung since it last pinged, never a healthy one.
            if !state.disturbed {
                return Err(Broken {
                    property: 8,
                    what: format!(
                        "at tick {tick} the watchdog killed {}'s healthy agent",
                        NAMES[node]
                    ),
                });
            }
            killed(state);
        }
        Ok(())
    }

    /// Property 1: one writer -- a machine resumed from a freeze that
    /// outlived its hold aside.
    fn one_writer(&self, world: &World) -> Result<(), Broken> {
        let serving: Vec<&str> = (0..3)
            .filter(|&node| {
                let state = &world.nodes[node];
                state.workload != Workload::Stopped
                    && !self.frozen(node, world.tick)
                    && !(state.zombie && matches!(state.workload, Workload::Stopping(_)))
            })
            .map(|node| NAMES[node])
            .collect();
        if serving.len() > 1 {
            return Err(Broken {
                property: 1,
                what: format!(
                    "{} serve the volume at once at tick {}",
                    serving.join(" and "),
                    world.tick
                ),
            });
        }
        Ok(())
    }
}

/// A machine's agent killed -- by its watchdog, or a crash -- and its
/// workload with it: systemd starts the agent anew once it can run.
fn killed(state: &mut Node) {
    state.killed = true;
    state.late_fence = None;
    if state.workload == Workload::Running {
        state.workload = Workload::Stopping(false);
    }
}

/// The snapshot machine `node` takes in generation `in_site` after
/// `newest`, its GUID made of all three.
fn taken(node: usize, newest: Option<Snapshot>, in_site: u32) -> Snapshot {
    let sequence = newest.map_or(1, |newest| newest.sequence() + 1);
    Snapshot::read(
        Generation::of_lease(0, Transitions::new(in_site).expect("a Lease counts so far")),
        sequence,
        (u64::try_from(node).expect("small") << 40) | (u64::from(in_site) << 20) | sequence,
    )
    .expect("a place and a GUID")
}

/// The Lease as the API server answers it: naming `holder`, at
/// `transitions`, of version `version`.
fn lease(holder: Option<&str>, transitions: u32, version: &str) -> Record {
    Record::read(
        holder,
        Some(i32::try_from(transitions).expect("an int32")),
        version,
    )
    .expect("a Lease")
}

/// The faults a run under `mutant` meets: each kind of the module's list
/// on one machine, a partition's side of one machine or of a majority --
/// and the steps of a wall clock for the mutant that reads one.
fn space(mutant: Mutant) -> Space<Kind> {
    let mut kinds: Vec<(Kind, &[usize])> = vec![
        (Kind::Partition, SIDES),
        (Kind::Freeze, ONE),
        (Kind::Stall, ONE),
        (Kind::Kill, ONE),
        (Kind::Lag, ONE),
        (Kind::LostAnswers, ONE),
        (Kind::Stale, ONE),
        (Kind::Kubelet, ONE),
    ];
    if mutant == Mutant::WallClock {
        kinds.extend([(Kind::StepAhead, ONE), (Kind::StepBack, ONE)]);
    }
    Space::new(&kinds, NAMES.len(), HORIZON, MOST_FAULTS).expect("a sound space")
}

/// Every single fault: each kind on each machine or side, from each tick
/// of [`BEGINNINGS`], for each span to the horizon or for good.
fn singles(space: &Space<Kind>) -> Vec<Fault<Kind>> {
    let mut faults = Vec::new();
    for (kind, members) in space.placements() {
        for begins in BEGINNINGS {
            faults.extend(
                (begins + 1..=HORIZON)
                    .map(Some)
                    .chain([None])
                    .map(|ends| Fault {
                        kind,
                        members,
                        begins,
                        ends,
                    }),
            );
        }
    }
    faults
}

/// The coarse grid of faults pairs are made of.
fn coarse(space: &Space<Kind>) -> Vec<Fault<Kind>> {
    let mut faults = Vec::new();
    for (kind, members) in space.placements() {
        for begins in COARSE_BEGINNINGS {
            for span in COARSE_SPANS {
                faults.push(Fault {
                    kind,
                    members,
                    begins,
                    ends: span.map(|span| begins + span),
                });
            }
        }
    }
    faults
}

/// A clock's rate, `parts` per million off real time's.
fn rate(parts: i64) -> Rate {
    Rate::parts_per_million(parts).expect("within a million")
}

/// Every combination of the three clocks' rates at the drift's bound.
fn every_rate() -> Vec<[Rate; 3]> {
    let bound = i64::from(DRIFT);
    (0..8u8)
        .map(|combination| {
            std::array::from_fn(|node| {
                rate(if combination >> node & 1 == 1 {
                    bound
                } else {
                    -bound
                })
            })
        })
        .collect()
}

/// The rates that put a holder and its successors at opposite bounds: `a`
/// against `b` and `c`, and `b` against `c`.
fn opposed_rates() -> Vec<[Rate; 3]> {
    let (slow, fast) = (rate(-i64::from(DRIFT)), rate(i64::from(DRIFT)));
    vec![
        [slow, fast, fast],
        [fast, slow, slow],
        [slow, slow, fast],
        [fast, fast, slow],
    ]
}

/// A scenario of `faults` alone.
fn of(faults: Vec<Fault<Kind>>) -> Scenario {
    Scenario {
        faults: Schedule { faults },
        drain: None,
    }
}

/// Every scenario explored, with the rates it is run under.
fn scenarios(mutant: Mutant) -> Vec<(Scenario, Vec<[Rate; 3]>)> {
    let space = space(mutant);
    let mut scenarios = vec![(Scenario::default(), every_rate())];
    for fault in singles(&space) {
        scenarios.push((of(vec![fault]), every_rate()));
    }
    let grid = coarse(&space);
    for (index, first) in grid.iter().enumerate() {
        for second in &grid[index + 1..] {
            if first.kind == second.kind && first.members == second.members {
                continue;
            }
            scenarios.push((of(vec![*first, *second]), opposed_rates()));
        }
    }
    for when in BEGINNINGS {
        for target in 1..3 {
            for fault in std::iter::once(None).chain(grid.iter().copied().map(Some)) {
                scenarios.push((
                    Scenario {
                        faults: Schedule {
                            faults: fault.into_iter().collect(),
                        },
                        drain: Some((when, target)),
                    },
                    opposed_rates(),
                ));
            }
        }
    }
    scenarios
}

/// Explores the scenarios this build runs under `mutant`
/// ([`simulation::explore`]: every one on every core, or in the build
/// measured for coverage a drawn share with each of `kept`, on one thread):
/// what ran -- its count the worlds stepped to -- and how many runs, a
/// scenario's at each of its rates; or the first property broken -- the
/// first in the scenarios' order, as one thread would find it -- the
/// scenario's index and the scenario.
fn explore(mutant: Mutant, kept: &[usize]) -> Result<(Explored, usize), (Broken, usize, Scenario)> {
    let scenarios = scenarios(mutant);
    let runs = simulation::explored(scenarios.len(), kept)
        .into_iter()
        .map(|index| scenarios[index].1.len())
        .sum();
    simulation::explore(&scenarios, kept, |(scenario, rates)| {
        let run = Run { mutant, scenario };
        let mut ticks = 0;
        // Ordering: Relaxed -- only the index's own value is read, and a stale
        // one only runs a schedule more; what was broken comes back by join.
        for &rates in rates {
            // Ordering: Relaxed -- the minimum is atomic and only its
            // own value is read; the broken run is returned by join.
            run.run(run.start(rates), &mut |_| ticks += 1)?;
        }
        Ok(ticks)
    })
    .map(|explored| (explored, runs))
    .map_err(|(index, broken)| (broken, index, scenarios[index].0.clone()))
}

/// The scenario and the rates `seed` draws for a run under `mutant`: half
/// the seeds' faults over by [`SETTLED`]; a drain in a quarter of them, at
/// a tick of [`BEGINNINGS`]; each clock at a bound of the drift, or
/// anywhere within it.
fn drawn(mutant: Mutant, seed: Seed) -> (Scenario, [Rate; 3]) {
    let mut draws = Draws::of(seed);
    let mut space = space(mutant);
    if draws.below(2) == 0 {
        space = space.settled_by(SETTLED).expect("within the horizon");
    }
    let faults = space.draw(&mut draws);
    let drain = if draws.below(4) == 0 {
        Some((draws.within(BEGINNINGS), 1 + draws.below(2)))
    } else {
        None
    };
    let bound = i64::from(DRIFT);
    let rates = std::array::from_fn(|_| {
        rate(match draws.below(4) {
            0 => -bound,
            1 => bound,
            _ => i64::from(draws.within(0..=2 * DRIFT)) - bound,
        })
    });
    (Scenario { faults, drain }, rates)
}

/// Runs the scenario of each seed of [`SEEDS`] this build runs
/// ([`simulation::seeds_run`]), with each of `kept`, under `mutant` -- or
/// the one `ATOMOS_SIMULATION_SEED` names -- on the build's threads: how
/// many ticks, or the first seed whose run broke a property.
fn simulated(mutant: Mutant, kept: &[Seed]) -> Result<usize, Failure<Found>> {
    simulation::simulate(SEEDS, kept, |seed| {
        let (scenario, rates) = drawn(mutant, seed);
        let run = Run {
            mutant,
            scenario: &scenario,
        };
        let mut ticks = 0;
        let outcome = run.run(run.start(rates), &mut |_| ticks += 1);
        outcome.map(|()| ticks).map_err(|broken| Found {
            broken,
            scenario: Box::new(scenario),
            rates,
        })
    })
}

/// The history of the shipped rules' run on the scenario `seed` draws:
/// every world stepped to, in order, and how the run ended.
fn history(seed: Seed) -> (Vec<World>, Result<(), Broken>) {
    let (scenario, rates) = drawn(Mutant::Shipped, seed);
    let run = Run {
        mutant: Mutant::Shipped,
        scenario: &scenario,
    };
    let mut history = Vec::new();
    let ended = run.run(run.start(rates), &mut |world| history.push(world.clone()));
    (history, ended)
}

/// Each rule taken away, the property the exhaustive exploration finds it
/// breaks first -- and the drawn schedules too, where they find it -- and
/// the scenario it breaks it in first, by its index in the scenarios'
/// order: the case the build measured for coverage keeps among its share,
/// so that it finds the same first breach ([`simulation::explore`]).
///
/// The fresh answers a successor weighs ([`Mutant::WatchedCopies`]) and the
/// promise each answer gives ([`Mutant::NoPromise`]) are not among them:
/// taking either away breaks property 3 only under three faults or four at
/// once, which neither the grid nor the gate's draws reach, and the
/// schedules written out hold those rules
/// (`a_successor_weighing_the_copies_its_watches_held_...`,
/// `a_copy_that_receives_between_its_answer_and_the_takeover_...`).
const MUTANTS: [(Mutant, u8, usize); 17] = [
    // Without its own fence the holder still stops a watchdog's time
    // after its last ping, by the belief's end: the kill of a healthy
    // agent is what breaks.
    (Mutant::NoSelfFence, 8, 4),
    (Mutant::PingToTheEnd, 1, 8331),
    (Mutant::LateFence, 8, 4),
    (Mutant::NoQuiesceAtStart, 9, 1285),
    (Mutant::NoQuiesceAtFence, 9, 13),
    (Mutant::NoVerdict, 2, 1919),
    (Mutant::ShorterWait, 1, 5),
    (Mutant::WallClock, 1, 9729),
    (Mutant::Naive, 1, 8326),
    (Mutant::NoCompareAndSwap, 2, 7147),
    (Mutant::Unguarded, 5, 13),
    (Mutant::PromoteUnconfirmed, 1, 8669),
    (Mutant::PullFromAnyone, 6, 1289),
    (Mutant::OwnCopyOnly, 3, 11_965),
    (Mutant::HandOverUnpulled, 4, 322_106),
    (Mutant::NoRenewTime, 7, 0),
    (Mutant::NoOpBelieved, 1, 5101),
];

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-2, REQ-REPLICATION-3, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-7, REQ-REPLICATION-8, REQ-REPLICATION-9. Technique: exhaustive, fault-injection. Oracle: invariant.
#[test]
fn the_shipped_rules_keep_every_property_through_every_fault() {
    let (explored, runs) =
        explore(Mutant::Shipped, &[]).unwrap_or_else(|(broken, index, scenario)| {
            panic!(
                "property {}: {} under scenario {index}, {scenario:?}",
                broken.property, broken.what
            )
        });
    assert_eq!(explored.of, scenarios(Mutant::Shipped).len(), "{explored}");
    assert_eq!(
        explored.ran,
        simulation::explored(explored.of, &[]).len(),
        "{explored}"
    );
    // Every scenario at each of its rates: more than a hundred thousand
    // runs, a share of them in the build measured for coverage.
    let least = if explored.whole() {
        100_000
    } else {
        100_000 / simulation::COVERAGE_SHARE
    };
    assert!(runs > least, "{runs} runs");
    assert!(
        explored.counted >= runs * usize::try_from(HORIZON).expect("small"),
        "{} ticks",
        explored.counted
    );
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-2, REQ-REPLICATION-3, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-7, REQ-REPLICATION-8, REQ-REPLICATION-9. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_shipped_rules_keep_every_property_through_every_drawn_schedule() {
    let ticks = simulated(Mutant::Shipped, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Every seed ran to the horizon: all of them, or the one the variable
    // names.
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

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-2, REQ-REPLICATION-3, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-7, REQ-REPLICATION-8, REQ-REPLICATION-9. Technique: exhaustive, fault-injection. Oracle: invariant.
#[test]
fn every_rule_taken_away_breaks_what_it_protects() {
    // Each mutant's first breach, all of them found before any is compared,
    // so that a model changed says every breach that moved at once; a
    // mutant that breaks nothing fails at once.
    let found: Vec<(Mutant, u8, usize)> = MUTANTS
        .iter()
        .map(|&(mutant, _, first)| match explore(mutant, &[first]) {
            Ok((explored, runs)) => panic!("{mutant:?} broke nothing in {runs} runs, {explored}"),
            Err((broken, index, _)) => (mutant, broken.property, index),
        })
        .collect();
    assert_eq!(found, MUTANTS);
}

/// Checks that the drawn schedules find `mutant` breaking the property
/// [`MUTANTS`] names for it first at seed `first`, saying the whole
/// failure -- its seed, its test and the commit -- where they find another
/// or none. The build measured for coverage runs `first` beside its share
/// of the seeds ([`simulation::simulate`]), so that both builds find it
/// alike.
fn the_drawn_schedules_find(mutant: Mutant, first: u64) {
    let (_, property, _) = MUTANTS
        .into_iter()
        .find(|&(listed, _, _)| listed == mutant)
        .expect("every mutant tested is listed");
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

// A test per rule taken away, each running that rule's simulation alone,
// so that a failing seed's test, named exactly and run with
// `ATOMOS_SIMULATION_SEED`, runs the one simulation that failed.
//
// Two rules taken away are not among them: they break only at an exact
// tick -- pings to the belief's end where the holder is cut off from tick
// 1 and hung from tick 11, its clock slow and its successor's fast (140 of
// the exhaustive grid's 334,601 scenarios), and client-go's rule likewise
// at the drift's bounds. The grid holds them; a seed's ticks and rates,
// drawn uniformly, meet them in tens of thousands of seeds, not in the
// gate's.

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_holder_without_its_own_fence() {
    the_drawn_schedules_find(Mutant::NoSelfFence, 6);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_late_fence() {
    the_drawn_schedules_find(Mutant::LateFence, 6);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_restart_without_quiescing() {
    the_drawn_schedules_find(Mutant::NoQuiesceAtStart, 274);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_fence_without_quiescing() {
    the_drawn_schedules_find(Mutant::NoQuiesceAtFence, 100);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_takeover_without_the_verdict() {
    the_drawn_schedules_find(Mutant::NoVerdict, 6);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_shorter_wait_than_the_lease() {
    the_drawn_schedules_find(Mutant::ShorterWait, 97);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_stepped_wall_clock() {
    the_drawn_schedules_find(Mutant::WallClock, 3324);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_writes_without_compare_and_swap() {
    the_drawn_schedules_find(Mutant::NoCompareAndSwap, 1615);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_unguarded_writes() {
    the_drawn_schedules_find(Mutant::Unguarded, 58);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_promotion_before_confirming() {
    the_drawn_schedules_find(Mutant::PromoteUnconfirmed, 6);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_pull_from_anyone() {
    the_drawn_schedules_find(Mutant::PullFromAnyone, 90);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_successor_weighing_its_own_copy_only() {
    the_drawn_schedules_find(Mutant::OwnCopyOnly, 686);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_handover_to_an_unpulled_target() {
    the_drawn_schedules_find(Mutant::HandOverUnpulled, 67);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_writes_without_renew_time() {
    the_drawn_schedules_find(Mutant::NoRenewTime, 1);
}

/// Verifies: REQ-SIMULATION-2, REQ-SIMULATION-3. Technique: property, fault-injection. Oracle: invariant.
#[test]
fn the_drawn_schedules_find_a_no_op_answer_believed() {
    the_drawn_schedules_find(Mutant::NoOpBelieved, 20);
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-2. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn a_majority_cut_off_from_the_api_never_takes_the_volume_from_the_holder_left_with_it() {
    let scenario = of(vec![Fault {
        kind: Kind::Partition,
        members: Members::of(&[1, 2]),
        begins: 2,
        ends: None,
    }]);
    let run = Run {
        mutant: Mutant::Shipped,
        scenario: &scenario,
    };
    let mut holders = Vec::new();
    let mut last = None;
    run.run(run.start([Rate::REAL; 3]), &mut |world| {
        holders.push(world.lease.holder);
        last = Some(world.nodes.each_ref().map(|node| node.workload));
    })
    .unwrap_or_else(|broken| panic!("property {}: {}", broken.property, broken.what));
    assert!(
        holders.iter().all(|&holder| holder == Some(0)),
        "{holders:?}"
    );
    assert_eq!(
        last,
        Some([Workload::Running, Workload::Stopped, Workload::Stopped])
    );
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-2. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn the_machine_left_with_the_api_takes_the_volume_over_from_a_majority_cut_off() {
    let scenario = of(vec![Fault {
        kind: Kind::Partition,
        members: Members::of(&[0, 1]),
        begins: 2,
        ends: None,
    }]);
    let run = Run {
        mutant: Mutant::Shipped,
        scenario: &scenario,
    };
    let mut last = None;
    run.run(run.start([Rate::REAL; 3]), &mut |world| {
        last = Some((
            world.lease.holder,
            world.nodes.each_ref().map(|node| node.workload),
        ));
    })
    .unwrap_or_else(|broken| panic!("property {}: {}", broken.property, broken.what));
    assert_eq!(
        last,
        Some((
            Some(2),
            [Workload::Stopped, Workload::Stopped, Workload::Running]
        ))
    );
}

/// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-9. Technique: state-transition, fault-injection. Oracle: specification.
#[test]
fn a_holder_killed_and_started_anew_quiesces_its_volume_before_it_serves_again() {
    let scenario = of(vec![Fault {
        kind: Kind::Kill,
        members: Members::of(&[0]),
        begins: 3,
        ends: Some(4),
    }]);
    let run = Run {
        mutant: Mutant::Shipped,
        scenario: &scenario,
    };
    let mut seen = Vec::new();
    run.run(run.start([Rate::REAL; 3]), &mut |world| {
        let holder = &world.nodes[0];
        seen.push((
            world.tick,
            world.lease.holder,
            holder.workload,
            holder.dirty,
            holder.newest,
        ));
    })
    .unwrap_or_else(|broken| panic!("property {}: {}", broken.property, broken.what));
    assert!(
        seen.iter().all(|&(_, holder, ..)| holder == Some(0)),
        "a crash shorter than the Lease leaves it where it was: {seen:?}"
    );
    let at = |tick| {
        seen.iter()
            .find(|seen| seen.0 == tick)
            .expect("every tick stepped")
    };
    assert_eq!(at(3).2, Workload::Stopping(false), "killed with its agent");
    let again = seen
        .iter()
        .position(|seen| seen.0 > 3 && seen.2 == Workload::Running)
        .expect("it serves again");
    let (_, _, workload, dirty, newest) = seen[again - 1];
    assert_eq!(workload, Workload::Stopped);
    assert!(!dirty, "quiesced before it serves: {seen:?}");
    assert!(
        newest > at(2).4,
        "the quiescing snapshots what it wrote until the kill"
    );
}

/// The schedule the drawn seeds found REQ-REPLICATION-3 broken under
/// before a successor weighed only fresh answers, written out fault by
/// fault with single-machine faults alone
/// (`docs/specification/replication.md`): the holder `a` cut off for good
/// from tick 3, the copy `c` -- the newest -- from 7 to 14, `b` pulling
/// nothing from 1 to 20, and `b`'s node agent reading what its watches held
/// at tick 8 from then on.
fn stale_while_the_newest_copy_was_cut_off() -> Scenario {
    of(vec![
        Fault {
            kind: Kind::Lag,
            members: Members::of(&[1]),
            begins: 1,
            ends: Some(20),
        },
        Fault {
            kind: Kind::Partition,
            members: Members::of(&[2]),
            begins: 7,
            ends: Some(14),
        },
        Fault {
            kind: Kind::Partition,
            members: Members::of(&[0]),
            begins: 3,
            ends: None,
        },
        Fault {
            kind: Kind::Stale,
            members: Members::of(&[1]),
            begins: 8,
            ends: None,
        },
    ])
}

/// The first seed the draws found it under, 95256 at the commit that
/// brought the simulation, written out the same way with its rates: `a`
/// frozen from 5 to 27 and again from 7 to 15, `c` frozen for good from
/// 16, `b`'s node agent reading stale from 26 to 30.
fn the_first_seed_found() -> (Scenario, [Rate; 3]) {
    let scenario = of(vec![
        Fault {
            kind: Kind::Freeze,
            members: Members::of(&[0]),
            begins: 5,
            ends: Some(27),
        },
        Fault {
            kind: Kind::Freeze,
            members: Members::of(&[2]),
            begins: 16,
            ends: None,
        },
        Fault {
            kind: Kind::Freeze,
            members: Members::of(&[0]),
            begins: 7,
            ends: Some(15),
        },
        Fault {
            kind: Kind::Stale,
            members: Members::of(&[1]),
            begins: 26,
            ends: Some(30),
        },
    ]);
    (scenario, [rate(-6_434), rate(-50_000), rate(50_000)])
}

/// Runs `scenario` at `rates` under `mutant`: every holder the Lease named
/// in the worlds stepped to, and how the run ended.
fn holders(
    mutant: Mutant,
    scenario: &Scenario,
    rates: [Rate; 3],
) -> (Vec<usize>, Result<(), Broken>) {
    let run = Run { mutant, scenario };
    let mut named = Vec::new();
    let ended = run.run(run.start(rates), &mut |world| {
        if let Some(holder) = world.lease.holder
            && !named.contains(&holder)
        {
            named.push(holder);
        }
    });
    (named, ended)
}

/// Verifies: REQ-REPLICATION-3. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn a_successor_whose_watch_stopped_takes_no_volume_over_behind_a_newer_copy() {
    let scenario = stale_while_the_newest_copy_was_cut_off();
    // At real time's rate `b`'s wait ends at tick 14, as `c` is back: the
    // newest copy's machine takes the volume over, and the lagging one,
    // reading stale, never.
    let (named, ended) = holders(Mutant::Shipped, &scenario, [Rate::REAL; 3]);
    ended.unwrap_or_else(|broken| panic!("property {}: {}", broken.property, broken.what));
    assert_eq!(named, vec![0, 2]);
    // At every bound of the drift no property breaks: where `b`'s clock runs
    // fast its wait ends while `c` is still cut off, and `b` takes over
    // behind a silent copy, as rule 11 of decision 0127 accepts.
    for rates in every_rate() {
        let (_, ended) = holders(Mutant::Shipped, &scenario, rates);
        ended.unwrap_or_else(|broken| {
            panic!(
                "property {}: {} at rates {rates:?}",
                broken.property, broken.what
            )
        });
    }
    let (scenario, rates) = the_first_seed_found();
    let (_, ended) = holders(Mutant::Shipped, &scenario, rates);
    ended.unwrap_or_else(|broken| panic!("property {}: {}", broken.property, broken.what));
}

/// Verifies: REQ-REPLICATION-3. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn a_successor_weighing_the_copies_its_watches_held_takes_the_volume_over_behind_a_newer_one() {
    let (_, ended) = holders(
        Mutant::WatchedCopies,
        &stale_while_the_newest_copy_was_cut_off(),
        [Rate::REAL; 3],
    );
    assert_eq!(
        ended,
        Err(Broken {
            property: 3,
            what: "at tick 14 b took the volume over with an older copy than c's".to_owned(),
        })
    );
    let (scenario, rates) = the_first_seed_found();
    let (_, ended) = holders(Mutant::WatchedCopies, &scenario, rates);
    assert_eq!(
        ended,
        Err(Broken {
            property: 3,
            what: "at tick 29 b took the volume over with an older copy than a's".to_owned(),
        })
    );
}

/// A copy that answers a takeover's question, its lag over the moment it
/// answers: `a`'s kubelet silent from tick 1 and its agent killed, its
/// workload with it, from 2, both for good -- its last snapshot, of tick
/// 2, on its pool, which the copies may still pull; `b` lagging for good,
/// `c` until tick 14, when the successors' waits end and both ask.
fn answered_while_the_holder_still_served() -> Scenario {
    of(vec![
        Fault {
            kind: Kind::Kubelet,
            members: Members::of(&[0]),
            begins: 1,
            ends: None,
        },
        Fault {
            kind: Kind::Kill,
            members: Members::of(&[0]),
            begins: 2,
            ends: None,
        },
        Fault {
            kind: Kind::Lag,
            members: Members::of(&[1]),
            begins: 1,
            ends: None,
        },
        Fault {
            kind: Kind::Lag,
            members: Members::of(&[2]),
            begins: 1,
            ends: Some(14),
        },
    ])
}

/// Verifies: REQ-REPLICATION-3. Technique: scenario, fault-injection. Oracle: specification.
///
/// `c` answers `b`'s question with the copy `b` holds too, and its lag is
/// over in the same tick: kept to its answer, it pulls nothing of `a`
/// until the takeover weighed on it is applied, at every bound of the
/// drift; the copy `a` holds alone is the holder's, passed over.
#[test]
fn an_answer_keeps_its_machine_from_the_holder_until_the_takeover_is_applied() {
    let scenario = answered_while_the_holder_still_served();
    for rates in every_rate() {
        let (named, ended) = holders(Mutant::Shipped, &scenario, rates);
        ended.unwrap_or_else(|broken| {
            panic!(
                "property {}: {} at rates {rates:?}",
                broken.property, broken.what
            )
        });
        assert!(
            named.contains(&1) || named.contains(&2),
            "a successor takes the volume over at rates {rates:?}"
        );
    }
}

/// Verifies: REQ-REPLICATION-3. Technique: scenario, fault-injection. Oracle: specification.
///
/// The breaker: an answer that promises nothing lets `c` pull `a`'s last
/// snapshot between its answer and `b`'s compare-and-swap, which is then
/// applied behind it.
#[test]
fn a_copy_that_receives_between_its_answer_and_the_takeover_leaves_it_behind() {
    let (_, ended) = holders(
        Mutant::NoPromise,
        &answered_while_the_holder_still_served(),
        [Rate::REAL; 3],
    );
    assert_eq!(
        ended,
        Err(Broken {
            property: 3,
            what: "at tick 14 b took the volume over with an older copy than c's".to_owned(),
        })
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIMULATION-1. Technique: property. Oracle: relation.
    #[test]
    fn a_seed_draws_the_same_history_twice(seed in proptest::prelude::any::<u64>()) {
        proptest::prop_assert_eq!(history(Seed(seed)), history(Seed(seed)));
    }
}
