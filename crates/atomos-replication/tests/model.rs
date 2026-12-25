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
//! what its holder has, and a stop takes one tick. Every agent's watchdog
//! is systemd's, on the machine's boot clock: an agent not pinged for its
//! interval is killed, its workload with it, and started anew -- sealing
//! its volume first -- when it can run. A fault changes that
//! for one machine, from a tick for a span or for good:
//!
//! - *partition*: cut off from the API and the other machines;
//! - *freeze*: frozen whole, its clock running on -- a paused virtual
//!   machine;
//! - *stall*: its agent hung while its workload and kubelet run on
//!   (`SIGSTOP`); its watchdog kills it, and systemd starts it anew when
//!   the stall ends;
//! - *lag*: its copy pulls nothing;
//! - *lost answers*: its writes are applied, their answers lost;
//! - *a silent kubelet*: its node reports nothing to Kubernetes, which
//!   declares it lost, while its agent reaches the API;
//! - *stale reads*: its agent reads what it read as the fault began -- a
//!   watch that stopped, a cache a restart lists from -- while its writes
//!   still reach the API;
//! - *step*: its wall clock jumps -- for the mutant that reads one.
//!
//! **What is explored, exhaustively:** every single fault of every kind, on
//! every machine, beginning at each of the first eight ticks and lasting
//! each span to the horizon or for good, under every combination of clock
//! rates at the drift's bound, slow or fast; every pair of faults on a
//! coarser grid of beginnings and spans, under the four combinations that
//! put a holder and a successor at opposite bounds; every drain to either
//! copy beginning at each of the first eight ticks, alone and with each
//! fault of the coarse grid. Where two machines write in one tick, every
//! order the API may apply them in is followed.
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
//! 3. *no older copy promoted*: a takeover's copy is as new as every copy a
//!    machine reports;
//! 4. *a drain loses nothing*: a handover's target holds the holder's final
//!    snapshot;
//! 5. *the token only rises*: a transition that does not raise the
//!    generation by exactly one is refused, as the admission policy does;
//! 6. *stale writes stay out*: no copy pulls a generation below one it
//!    already holds;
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
//! the pings to the end, or without), the seal at a start and at a fence,
//! the node verdict, the expiry wait, the boot clock, the drift and
//! margins, the compare-and-swap, the admission policy with it, the
//! confirmation at start, the fencing token on the data path, the
//! newest-copy rule, the pulled final snapshot, the `renewTime` that makes
//! every write a change, the check of an answered version -- and the
//! explorer finds the property it protects broken.
//!
//! The API applies a write by compare-and-swap and the admission policy,
//! and a write that changes nothing is a no-op answered with the version
//! the record had, as the API server's is; the node agent's `renewTime`
//! makes every write of the shipped rules a change.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use atomos_replication::clock::Moment;
use atomos_replication::copies::{self, Snapshot, Source};
use atomos_replication::generation::Generation;
use atomos_replication::lease::{Action, Agent, Answer, Record, Reported, State, View};
use atomos_replication::timing::{Drift, Timing};

/// A tick of the model's real time, in milliseconds.
const TICK: u64 = 500;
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
/// How far a stepped wall clock jumps, in milliseconds.
const STEP: u64 = 4_000;
/// The ticks a fault may begin at: two renewals' worth, every phase of
/// the renewals and the snapshots.
const BEGINNINGS: std::ops::RangeInclusive<u32> = 1..=8;
/// Where each fault of a pair begins, on the coarse grid.
const COARSE_BEGINNINGS: [u32; 6] = [1, 3, 5, 7, 9, 11];
/// How long each fault of a pair lasts, on the coarse grid: `None` for
/// good.
const COARSE_SPANS: [Option<u32>; 5] = [Some(2), Some(5), Some(10), Some(20), None];

/// The model's timing: the standard's shape at a scale the explorer covers
/// -- a Lease of 6 s renewed every 2 s, margins of half a second, a
/// watchdog of 2 s and a drift of 5 %, fifty times the standard's. A stop
/// takes one tick: the holder's margin. The margins are as narrow as the
/// ticks allow, so that a rule taken away shows within the horizon.
fn timing() -> Timing {
    Timing {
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
    /// A restarted agent promotes, confirms and pulls without sealing its
    /// volume first.
    NoSealAtStart,
    /// A fence stops the workload but takes no final snapshot.
    NoSealAtFence,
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
    /// The node agent writes no `renewTime`: a write that changes nothing
    /// is one the API server leaves as it was, answered with the version
    /// it had.
    NoRenewTime,
    /// No `renewTime`, and an answer with the version a write expected
    /// believed all the same.
    NoOpBelieved,
}

/// A fault of one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Partition,
    Freeze,
    Stall,
    Lag,
    LostAnswers,
    Stale,
    Kubelet,
    Step,
}

/// A fault planned: its kind, its machine, the tick it begins at and the
/// tick it ends at, if it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Planned {
    kind: Fault,
    node: usize,
    begins: u32,
    ends: Option<u32>,
}

/// What a run lets happen: its faults, and a drain to a target at a tick.
#[derive(Debug, Clone, Default)]
struct Schedule {
    faults: Vec<Planned>,
    drain: Option<(u32, usize)>,
}

impl Schedule {
    /// Whether a fault of `kind` holds `node` at `tick`.
    fn holds(&self, kind: Fault, node: usize, tick: u32) -> bool {
        self.faults.iter().any(|fault| {
            fault.kind == kind
                && fault.node == node
                && fault.begins <= tick
                && fault.ends.is_none_or(|ends| tick < ends)
        })
    }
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
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fact of the machine's the faults set apart: no state among them"
)]
struct Node {
    agent: Agent,
    /// Its clock's rate, against real time: 1 + this millionth.
    rate: i64,
    /// Its agent was killed by the watchdog: started anew when it can run.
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
    /// Its workload stopped for a drain, which its agent is yet to hear.
    drain_stopped: bool,
    /// Frozen at the tick before: to tell a resumption.
    was_frozen: bool,
    /// What its agent read as a stale-read fault began.
    cached: Option<View>,
    /// Its volume holds writes no snapshot holds.
    dirty: bool,
    /// Frozen or hung since it last pinged: a watchdog's kill is its due.
    disturbed: bool,
    /// Its agent was started anew and has not sealed yet.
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
#[derive(Debug, Clone)]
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
}

/// What a run broke.
#[derive(Debug)]
struct Broken {
    property: u8,
    what: String,
}

/// The run's fixed parts: its rule and its faults.
struct Run<'a> {
    mutant: Mutant,
    schedule: &'a Schedule,
}

impl Run<'_> {
    fn partitioned(&self, node: usize, tick: u32) -> bool {
        self.schedule.holds(Fault::Partition, node, tick)
    }

    fn frozen(&self, node: usize, tick: u32) -> bool {
        self.schedule.holds(Fault::Freeze, node, tick)
    }

    fn stalled(&self, node: usize, tick: u32) -> bool {
        self.schedule.holds(Fault::Stall, node, tick)
    }

    /// Whether `node` can reach the API and the others at `tick`.
    fn reachable(&self, node: usize, tick: u32) -> bool {
        !self.partitioned(node, tick) && !self.frozen(node, tick)
    }

    /// Whether `node`'s agent reports its copy at `tick`.
    fn reports(&self, node: usize, tick: u32) -> bool {
        self.reachable(node, tick) && !self.stalled(node, tick)
    }

    /// The timing machine `node` runs by.
    fn timing(&self, node: usize) -> Timing {
        let mut chosen = timing();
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
        chosen
    }

    /// Machine `node`'s moment in `world`: its boot clock at its rate -- a
    /// wall clock, stepped, where the mutant reads one.
    fn now(&self, world: &World, node: usize) -> Moment {
        let stepped =
            self.mutant == Mutant::WallClock && self.schedule.holds(Fault::Step, node, world.tick);
        Run::boot(world, node).later_by(Duration::from_millis(if stepped { STEP } else { 0 }))
    }

    /// Machine `node`'s boot clock in `world`, at its rate: systemd's
    /// watchdog's, whatever the agent reads.
    fn boot(world: &World, node: usize) -> Moment {
        let real = 100_000 + u64::from(world.tick) * TICK;
        let rate = u64::try_from(1_000_000 + world.nodes[node].rate).expect("positive");
        Moment::since_boot(Duration::from_millis(real * rate / 1_000_000))
    }

    /// Whether Kubernetes declared `node`'s node lost in `world`.
    fn lost(world: &World, node: usize) -> bool {
        world.tick - world.nodes[node].posted >= VERDICT
    }

    /// The Lease as an agent reads it.
    fn record(world: &World) -> Record {
        Record {
            holder: world.lease.holder.map(|holder| NAMES[holder].to_owned()),
            transitions: world.lease.transitions,
            version: world.lease.version.to_string(),
        }
    }

    /// What `node`'s agent reads in `world`.
    fn view(&self, world: &World, node: usize) -> View {
        let holder_lost = self.mutant == Mutant::NoVerdict
            || world
                .lease
                .holder
                .is_some_and(|holder| Run::lost(world, holder));
        let copies = (0..3)
            .filter(|&other| {
                other == node
                    || (self.mutant != Mutant::OwnCopyOnly && self.reports(other, world.tick))
            })
            .map(|other| Reported {
                machine: NAMES[other].to_owned(),
                newest: match world.nodes[other].to_pull {
                    Some(last) if self.mutant == Mutant::HandOverUnpulled => Some(last),
                    _ => world.nodes[other].newest,
                },
            })
            .collect();
        View {
            record: Run::record(world),
            holder_lost,
            copies,
        }
    }

    /// The world at the start: `a` holds the volume at generation 1, `b`
    /// and `c` hold copies of its first snapshot; the clocks run at `rates`.
    fn start(&self, rates: [i64; 3]) -> World {
        let first = Snapshot {
            generation: Generation {
                site: 0,
                in_site: 1,
            },
            sequence: 1,
            guid: 1,
        };
        let mut world = World {
            tick: 0,
            lease: Lease {
                holder: Some(0),
                transitions: 1,
                version: 1,
            },
            declared: false,
            nodes: std::array::from_fn(|node| Node {
                agent: Agent::new(NAMES[node], 0, self.timing(node)).expect("a sound timing"),
                rate: rates[node],
                killed: false,
                pending: None,
                workload: Workload::Stopped,
                promoted: 0,
                newest: Some(first),
                highest: first.generation,
                pinged: Moment::default(),
                posted: 0,
                zombie: false,
                to_pull: None,
                drain_stopped: false,
                was_frozen: false,
                cached: None,
                dirty: false,
                disturbed: false,
                restarted: false,
                belief_end: None,
                late_fence: None,
            }),
        };
        for node in 0..3 {
            let now = self.now(&world, node);
            let view = self.view(&world, node);
            let state = &mut world.nodes[node];
            // At the start no clock is stepped: the boot clock's moment.
            state.pinged = now;
            assert_eq!(state.agent.tick(now), vec![Action::Seal, Action::Ping]);
            state.agent.sealed();
            let actions = state.agent.observed(&view, now);
            if node == 0 {
                assert_eq!(actions.len(), 1, "a confirms the Lease that names it");
                let written = Record {
                    holder: Some("a".to_owned()),
                    transitions: 1,
                    version: "2".to_owned(),
                };
                assert_eq!(
                    state.agent.answered(now, &Answer::Written(written), now),
                    vec![Action::Promote {
                        generation: first.generation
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
    /// followed: how many ticks were stepped, or what broke.
    fn run(&self, mut world: World) -> Result<usize, Broken> {
        let mut stepped = 0;
        while world.tick < HORIZON {
            let mut next = self.step(world)?;
            stepped += 1;
            world = next.pop().expect("at least one world");
            for other in next {
                stepped += self.run(other)?;
            }
        }
        self.progress(&world)?;
        Ok(stepped)
    }

    /// Property 7: progress -- where every fault ended by [`SETTLED`], a
    /// machine serves the volume at the horizon.
    fn progress(&self, world: &World) -> Result<(), Broken> {
        let settled = self
            .schedule
            .faults
            .iter()
            .all(|fault| fault.ends.is_some_and(|ends| ends <= SETTLED));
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
        if let Some((when, target)) = self.schedule.drain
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
        self.pulls(&mut world)?;
        let mut sent = Vec::new();
        for node in 0..3 {
            self.machine(&mut world, node, &mut sent);
        }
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
            if !partitioned && !self.schedule.holds(Fault::Kubelet, node, tick) {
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

    /// The copies pull: each that can reach its source and does not lag
    /// pulls what the source has -- the shipped copy from the Lease's holder
    /// alone, planned by [`copies::plan`]; the mutant's from whoever serves,
    /// believing what it lists.
    fn pulls(&self, world: &mut World) -> Result<(), Broken> {
        let tick = world.tick;
        for copy in 0..3 {
            let state = &world.nodes[copy];
            let idle = state.workload == Workload::Stopped
                && matches!(
                    state.agent.state(),
                    State::Copy { .. } | State::Acquiring { .. }
                );
            if !idle || !self.reachable(copy, tick) || self.schedule.holds(Fault::Lag, copy, tick) {
                continue;
            }
            let believed = self.mutant == Mutant::PullFromAnyone;
            let source = if believed {
                (0..3).find(|&source| {
                    source != copy
                        && world.nodes[source].workload != Workload::Stopped
                        && self.reachable(source, tick)
                })
            } else {
                world.lease.holder.filter(|&holder| holder != copy)
            };
            let Some(source) = source else {
                continue;
            };
            let from = &world.nodes[source];
            let Some(newest) = from.newest else {
                continue;
            };
            if !self.reachable(source, tick) || state.newest == Some(newest) {
                continue;
            }
            let listed = Generation {
                site: 0,
                in_site: from.promoted,
            };
            let lease = Generation {
                site: 0,
                in_site: world.lease.transitions,
            };
            let own: Vec<Snapshot> = state.newest.into_iter().collect();
            let planned = copies::plan(
                &Source {
                    machine: NAMES[source],
                    holder: if believed {
                        Some(NAMES[source])
                    } else {
                        world.lease.holder.map(|holder| NAMES[holder])
                    },
                    lease: if believed { listed } else { lease },
                    listed,
                    snapshots: &[newest],
                },
                &own,
                if believed {
                    Generation::default()
                } else {
                    state.highest
                },
            );
            if planned.is_err() {
                continue;
            }
            if newest.generation < state.highest {
                return Err(Broken {
                    property: 6,
                    what: format!(
                        "at tick {tick} {} pulled generation {} from {} after it held {}",
                        NAMES[copy], newest.generation, NAMES[source], state.highest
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
            state.highest = state.highest.max(newest.generation);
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
        if self.frozen(node, tick) || self.stalled(node, tick) {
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
            restarted.agent =
                Agent::new(NAMES[node], 0, self.timing(node)).expect("a sound timing");
        }
        let current = self.view(world, node);
        let reachable = self.reachable(node, tick);
        let reads_stale = self.schedule.holds(Fault::Stale, node, tick);
        let booted = Run::boot(world, node);
        let state = &mut world.nodes[node];
        let view = if reads_stale {
            state.cached.get_or_insert(current).clone()
        } else {
            state.cached = None;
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
            let was_copy = matches!(state.agent.state(), State::Starting | State::Copy { .. });
            let observed = state.agent.observed(&view, now);
            if self.mutant == Mutant::PromoteUnconfirmed
                && was_copy
                && view.record.holder.as_deref() == Some(NAMES[node])
            {
                actions.push(Action::Promote {
                    generation: Generation {
                        site: 0,
                        in_site: view.record.transitions,
                    },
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
                }),
                Action::Promote { generation } => {
                    state.workload = Workload::Running;
                    state.promoted = generation.in_site;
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
                Action::Seal => {
                    let skipped = (self.mutant == Mutant::NoSealAtStart && state.restarted)
                        || (self.mutant == Mutant::NoSealAtFence && !state.restarted);
                    if state.dirty && !skipped {
                        state.newest = Some(taken(node, state.newest, state.promoted));
                        state.dirty = false;
                    }
                    state.restarted = false;
                    state.agent.sealed();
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
        let holder = sent.record.holder.as_deref().map(|holder| {
            NAMES
                .iter()
                .position(|name| *name == holder)
                .expect("a machine")
        });
        let current = world.lease;
        let unversioned = matches!(self.mutant, Mutant::NoCompareAndSwap | Mutant::Unguarded);
        let versioned = unversioned || sent.expected == current.version.to_string();
        // Property 5, the admission policy: the generation never falls, rises
        // by exactly one with the holder, and stays with it.
        let admitted = if holder == current.holder {
            sent.record.transitions == current.transitions
        } else {
            Some(sent.record.transitions) == current.transitions.checked_add(1)
        };
        if !admitted && self.mutant == Mutant::Unguarded {
            return Err(Broken {
                property: 5,
                what: format!(
                    "at tick {tick} {} wrote generation {} over {} without raising it by one",
                    NAMES[node], sent.record.transitions, current.transitions
                ),
            });
        }
        if !versioned || !admitted {
            world.nodes[node].pending = Some((sent.at, Answer::Conflict));
            return Ok(());
        }
        if holder != current.holder {
            let new = holder.expect("a takeover names its machine");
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
                let mine = world.nodes[new].newest;
                if let Some(other) = (0..3).find(|&other| {
                    other != new
                        && Some(other) != current.holder
                        && self.reports(other, tick)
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
        let unchanged = holder == current.holder && sent.record.transitions == current.transitions;
        let no_op = unchanged && matches!(self.mutant, Mutant::NoRenewTime | Mutant::NoOpBelieved);
        if !no_op {
            world.declared = false;
            world.lease = Lease {
                holder,
                transitions: sent.record.transitions,
                version: current.version + 1,
            };
        }
        let answer = if self.schedule.holds(Fault::LostAnswers, node, tick) {
            Answer::Lost
        } else if no_op && self.mutant == Mutant::NoOpBelieved {
            // The agent's check of the answered version taken away: the
            // answer is believed as though it had moved the record.
            let mut believed = Run::record(world);
            believed.version = format!("{}+", world.lease.version);
            Answer::Written(believed)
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
            let watchdog = self.timing(node).watchdog;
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
            state.killed = true;
            state.late_fence = None;
            if state.workload == Workload::Running {
                state.workload = Workload::Stopping(false);
            }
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

/// The snapshot machine `node` takes in generation `in_site` after
/// `newest`, its GUID made of all three.
fn taken(node: usize, newest: Option<Snapshot>, in_site: u32) -> Snapshot {
    let sequence = newest.map_or(1, |newest| newest.sequence + 1);
    Snapshot {
        generation: Generation { site: 0, in_site },
        sequence,
        guid: (u64::try_from(node).expect("small") << 40) | (u64::from(in_site) << 20) | sequence,
    }
}

/// Every order `count` writes may be applied in.
fn orders(count: usize) -> Vec<Vec<usize>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    (0..count)
        .flat_map(|first| {
            orders(count - 1).into_iter().map(move |rest| {
                let mut order = vec![first];
                order.extend(
                    rest.into_iter()
                        .map(|index| if index >= first { index + 1 } else { index }),
                );
                order
            })
        })
        .collect()
}

/// The fault kinds a run under `mutant` plans.
fn kinds(mutant: Mutant) -> Vec<Fault> {
    let mut kinds = vec![
        Fault::Partition,
        Fault::Freeze,
        Fault::Stall,
        Fault::Lag,
        Fault::LostAnswers,
        Fault::Stale,
        Fault::Kubelet,
    ];
    if mutant == Mutant::WallClock {
        kinds.push(Fault::Step);
    }
    kinds
}

/// Every single fault: each kind on each machine, from each tick of
/// [`BEGINNINGS`], for each span to the horizon or for good.
fn singles(mutant: Mutant) -> Vec<Planned> {
    let mut faults = Vec::new();
    for kind in kinds(mutant) {
        for node in 0..3 {
            for begins in BEGINNINGS {
                faults.extend(
                    (begins + 1..=HORIZON)
                        .map(Some)
                        .chain([None])
                        .map(|ends| Planned {
                            kind,
                            node,
                            begins,
                            ends,
                        }),
                );
            }
        }
    }
    faults
}

/// The coarse grid of faults pairs are made of.
fn coarse(mutant: Mutant) -> Vec<Planned> {
    let mut faults = Vec::new();
    for kind in kinds(mutant) {
        for node in 0..3 {
            for begins in COARSE_BEGINNINGS {
                for span in COARSE_SPANS {
                    faults.push(Planned {
                        kind,
                        node,
                        begins,
                        ends: span.map(|span| begins + span),
                    });
                }
            }
        }
    }
    faults
}

/// Every combination of the three clocks' rates at the drift's bound.
fn every_rate() -> Vec<[i64; 3]> {
    let bound = i64::from(DRIFT);
    (0..8u8)
        .map(|combination| {
            std::array::from_fn(|node| {
                if combination >> node & 1 == 1 {
                    bound
                } else {
                    -bound
                }
            })
        })
        .collect()
}

/// The rates that put a holder and its successors at opposite bounds: `a`
/// against `b` and `c`, and `b` against `c`.
fn opposed_rates() -> Vec<[i64; 3]> {
    let bound = i64::from(DRIFT);
    vec![
        [-bound, bound, bound],
        [bound, -bound, -bound],
        [-bound, -bound, bound],
        [bound, bound, -bound],
    ]
}

/// Every schedule explored, with the rates it is run under.
fn schedules(mutant: Mutant) -> Vec<(Schedule, Vec<[i64; 3]>)> {
    let mut schedules = vec![(Schedule::default(), every_rate())];
    for fault in singles(mutant) {
        schedules.push((
            Schedule {
                faults: vec![fault],
                drain: None,
            },
            every_rate(),
        ));
    }
    let grid = coarse(mutant);
    for (index, first) in grid.iter().enumerate() {
        for second in &grid[index + 1..] {
            if first.kind == second.kind && first.node == second.node {
                continue;
            }
            schedules.push((
                Schedule {
                    faults: vec![*first, *second],
                    drain: None,
                },
                opposed_rates(),
            ));
        }
    }
    for when in BEGINNINGS {
        for target in 1..3 {
            for fault in std::iter::once(None).chain(grid.iter().copied().map(Some)) {
                schedules.push((
                    Schedule {
                        faults: fault.into_iter().collect(),
                        drain: Some((when, target)),
                    },
                    opposed_rates(),
                ));
            }
        }
    }
    schedules
}

/// Explores every schedule under `mutant`, on every core: how many runs and
/// ticks, or the first property broken -- the first in the schedules'
/// order, as one thread would find it -- and the schedule that broke it.
fn explore(mutant: Mutant) -> Result<(usize, usize), (Broken, Schedule)> {
    let schedules = schedules(mutant);
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    // The lowest index of a schedule found broken: no thread runs one past it.
    let first_broken = AtomicUsize::new(usize::MAX);
    let outcomes: Vec<Result<(usize, usize), (usize, Broken)>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|thread| {
                let (schedules, first_broken) = (&schedules, &first_broken);
                scope.spawn(move || {
                    let (mut runs, mut ticks) = (0, 0);
                    for (index, (schedule, rates)) in
                        schedules.iter().enumerate().skip(thread).step_by(threads)
                    {
                        // Ordering: Relaxed -- only the index's own value is read, and a stale
                        // one only runs a schedule more; what was broken comes back by join.
                        if index > first_broken.load(Ordering::Relaxed) {
                            break;
                        }
                        let run = Run { mutant, schedule };
                        for &rates in rates {
                            match run.run(run.start(rates)) {
                                Ok(stepped) => {
                                    runs += 1;
                                    ticks += stepped;
                                }
                                Err(broken) => {
                                    // Ordering: Relaxed -- the minimum is atomic and only its
                                    // own value is read; the broken run is returned by join.
                                    first_broken.fetch_min(index, Ordering::Relaxed);
                                    return Err((index, broken));
                                }
                            }
                        }
                    }
                    Ok((runs, ticks))
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("a worker finishes"))
            .collect()
    });
    let mut totals = (0, 0);
    let mut first: Option<(usize, Broken)> = None;
    for outcome in outcomes {
        match outcome {
            Ok((runs, ticks)) => {
                totals.0 += runs;
                totals.1 += ticks;
            }
            Err((index, broken)) => {
                if first.as_ref().is_none_or(|(earliest, _)| index < *earliest) {
                    first = Some((index, broken));
                }
            }
        }
    }
    match first {
        None => Ok(totals),
        Some((index, broken)) => Err((broken, schedules[index].0.clone())),
    }
}

#[test]
fn the_shipped_rules_keep_every_property_through_every_fault() {
    let (runs, ticks) = explore(Mutant::Shipped).unwrap_or_else(|(broken, schedule)| {
        panic!(
            "property {}: {} under {schedule:?}",
            broken.property, broken.what
        )
    });
    assert!(runs > 100_000, "{runs} runs");
    assert!(
        ticks >= runs * usize::try_from(HORIZON).expect("small"),
        "{ticks} ticks"
    );
}

#[test]
fn every_rule_taken_away_breaks_what_it_protects() {
    for (mutant, property) in [
        // Without its own fence the holder still stops a watchdog's time
        // after its last ping, by the belief's end: the kill of a healthy
        // agent is what breaks.
        (Mutant::NoSelfFence, 8),
        (Mutant::PingToTheEnd, 1),
        (Mutant::LateFence, 8),
        (Mutant::NoSealAtStart, 9),
        (Mutant::NoSealAtFence, 9),
        (Mutant::NoVerdict, 2),
        (Mutant::ShorterWait, 1),
        (Mutant::WallClock, 1),
        (Mutant::Naive, 1),
        (Mutant::NoCompareAndSwap, 2),
        (Mutant::Unguarded, 5),
        (Mutant::PromoteUnconfirmed, 1),
        (Mutant::PullFromAnyone, 6),
        (Mutant::OwnCopyOnly, 3),
        (Mutant::HandOverUnpulled, 4),
        (Mutant::NoRenewTime, 7),
        (Mutant::NoOpBelieved, 1),
    ] {
        match explore(mutant) {
            Ok((runs, _)) => panic!("{mutant:?} broke nothing in {runs} runs"),
            Err((broken, schedule)) => {
                assert_eq!(
                    broken.property, property,
                    "{mutant:?}: {} under {schedule:?}",
                    broken.what
                );
            }
        }
    }
}

#[test]
fn concurrent_writes_are_applied_in_every_order() {
    assert_eq!(orders(0), vec![Vec::<usize>::new()]);
    assert_eq!(orders(2), vec![vec![0, 1], vec![1, 0]]);
    let three = orders(3);
    assert_eq!(three.len(), 6);
    assert!(three.contains(&vec![2, 0, 1]));
}
