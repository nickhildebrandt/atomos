// SPDX-License-Identifier: Apache-2.0

//! The node agent's part in a volume's Lease: one [`Agent`] per volume on
//! every machine that holds a copy of it (replication-review §2.4.2).
//!
//! The agent decides; it does nothing itself. It is handed what the node
//! agent read -- the Lease, Kubernetes' verdict on the holder's node, the
//! newest copy each machine reports -- the answer to each write it asked
//! for, and the boot clock's moments, and answers with [`Action`]s: a
//! compare-and-swap of the Lease, the workload fenced or promoted, the
//! watchdog pinged. So the program around it is input and output alone,
//! and every rule here is tested -- and model-checked, the crate's
//! `tests/model.rs` -- without a cluster.
//!
//! **Holding.** A holder renews every [`Timing::renewal`], each renewal a
//! compare-and-swap on the record it last saw, and believes it holds until
//! [`Timing::belief_end`] of the last renewal it sent that succeeded. It
//! holds, and pings its watchdog, only while that belief lasts the
//! watchdog's time more ([`Timing::holds`]); the moment it may hold no more
//! -- or it sees the record name another -- it fences itself
//! ([`Action::Fence`]): the workload killed, then the volume sealed
//! ([`Action::Seal`]), its final snapshot taken of whatever was written,
//! and it becomes a copy. It fences a watchdog's time before the belief
//! ends so that the watchdog never kills it healthy, and the seal is its
//! own. A renewal it could not tell the answer of, or that met another
//! record, buys nothing and is never repeated blind: the next record it
//! reads says whether the record is still its own. A record of an older
//! generation than its own is a stale read, and changes nothing.
//!
//! **Taking over** ([`may_take_over`]), only where all hold: Kubernetes has
//! declared the holder's node lost (the Lease alone never fails a volume
//! over: an API that stalls a holder's renewals would otherwise cost an
//! interval's data); the agent has itself seen the record unchanged for
//! [`Timing::takeover_wait`]; its copy is the newest any machine reports;
//! and its compare-and-swap succeeds, naming it and raising the generation
//! by one, which the admission policy on the Lease enforces.
//!
//! **Starting.** An agent that starts mounts nothing, and seals the volume
//! before anything else: a machine whose agent the watchdog killed, its
//! workload with it, keeps what it wrote since its last snapshot in a
//! snapshot of its own, so that the copy it becomes is never received over
//! writes nobody snapshotted (`zfs receive -F` is never needed: a tail a
//! holder never had is set aside, [`crate::copies`]). Then it reads the
//! Lease: one that names another makes it a copy; one that names it --
//! after a restart, a takeover whose answer was lost, or a handover to it
//! -- is confirmed by a compare-and-swap before anything is promoted.
//!
//! **Moments.** Every moment handed in is the boot clock's: a write's is
//! read before its request leaves, a read's after its response arrived, so
//! that a belief starts no later and a record's age no earlier than the
//! truth.
//!
//! **Draining** ([`Agent::drain`]): the workload stopped, a final snapshot
//! taken and pulled by the target, and the Lease handed to it in one
//! compare-and-swap with the generation raised -- no expiry waited for, and
//! nothing lost. The target sees the Lease name it and confirms it as a
//! starting agent does. A drain that does not reach the handover within
//! its bound starts the workload again where it was.

use std::time::Duration;

use crate::clock::Moment;
use crate::copies::Snapshot;
use crate::generation::{Generation, MOST_IN_SITE};
use crate::timing::{Timing, Unsound};

/// The Lease, as the agent read or would write it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    /// The machine that holds the volume, its `holderIdentity`; none
    /// before anybody held it.
    pub holder: Option<String>,
    /// How often the holder changed, its `leaseTransitions`: the
    /// generation in the site.
    pub transitions: u32,
    /// Its `resourceVersion`, which a compare-and-swap names.
    pub version: String,
}

/// What a machine of the volume reports of its copy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reported {
    /// The machine.
    pub machine: String,
    /// The newest snapshot its copy holds; none where it holds none.
    pub newest: Option<Snapshot>,
}

/// What the agent read in one look.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct View {
    /// The Lease.
    pub record: Record,
    /// Whether Kubernetes declared the holder's node lost: `NotReady` or
    /// unreachable, and the workload's toleration past.
    pub holder_lost: bool,
    /// What each machine that answered reports of its copy, this one's
    /// among them; a machine that did not answer is not among them.
    pub copies: Vec<Reported>,
}

/// The answer to a write the agent asked for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Answer {
    /// The write succeeded: the record as written.
    Written(Record),
    /// The record was another than the one the write named.
    Conflict,
    /// No answer came within the request's bound: the write may or may not
    /// have succeeded.
    Lost,
}

/// What the agent asks the node agent to do.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    /// Write `record` over the Lease, if its `resourceVersion` is still
    /// `expected`, with the Lease's `renewTime` set to the wall clock's now
    /// so that no write leaves the record as it was; the moment it was
    /// asked at, read before the request leaves, is the one handed back
    /// with its answer.
    Write {
        /// The version the write names.
        expected: String,
        /// The record written.
        record: Record,
    },
    /// Make this copy the volume: its key loaded, its datasets set as
    /// [`crate::copies::promoted`] says, the generation recorded and a
    /// snapshot taken, and the workload let start here.
    Promote {
        /// The generation it is promoted in.
        generation: Generation,
    },
    /// Stop holding: the workload's cgroup killed and the kill confirmed
    /// -- the machine reset where it is not. [`Agent::stopped`] says when
    /// the workload is stopped.
    Fence {
        /// The generation it held in.
        generation: Generation,
    },
    /// Seal the volume: its datasets set read-only, and a snapshot taken
    /// where anything was written since the newest -- the fenced final
    /// snapshot. [`Agent::sealed`] says when it is done.
    Seal,
    /// Ping the watchdog.
    Ping,
    /// The drain: let the workload stop.
    Stop,
    /// The drain: take the final snapshot; [`Agent::snapshotted`] says
    /// which.
    Snapshot,
    /// The drain: ask the target to pull its copy now.
    Pull {
        /// The machine that is to hold the volume.
        target: String,
        /// The final snapshot it is to hold.
        snapshot: Snapshot,
    },
    /// The drain did not reach its handover in time: start the workload
    /// again here.
    Restart,
    /// The drain handed the volume over: this machine's datasets become a
    /// copy's, as [`crate::copies::received`] says.
    Demote {
        /// The generation it held in.
        generation: Generation,
    },
}

/// Why an agent does not take a volume over.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Kubernetes has not declared the holder's node lost.
    #[error("the holder {holder}'s node is not declared lost")]
    HolderNotLost {
        /// The holder.
        holder: String,
    },
    /// The record has not been seen unchanged long enough.
    #[error("the Lease was seen unchanged for {seen:?} of the {wait:?} a takeover waits")]
    NotExpired {
        /// How long it was seen unchanged.
        seen: Duration,
        /// How long a takeover waits.
        wait: Duration,
    },
    /// This machine holds no copy.
    #[error("this machine holds no copy of the volume")]
    NoCopy,
    /// Another machine reports a newer copy.
    #[error("{machine} reports a newer copy")]
    NewerCopy {
        /// The machine.
        machine: String,
    },
    /// The Lease counts no further holder ([`MOST_IN_SITE`]).
    #[error("the Lease has counted its most transitions")]
    Exhausted,
}

/// Whether `machine` may take over the volume `view` describes, having
/// seen its record unchanged for `unchanged`: the record it would write if
/// so.
///
/// A Lease that names nobody -- a volume nobody held yet -- is taken by the
/// machine with the newest copy without a wait; the holder's own report is
/// never weighed, as its copy is the volume.
///
/// # Errors
///
/// The first [`Refusal`] that holds, in the order the module lists them.
pub fn may_take_over(
    timing: &Timing,
    machine: &str,
    view: &View,
    unchanged: Duration,
) -> Result<Record, Refusal> {
    let holder = view.record.holder.as_deref();
    if let Some(holder) = holder {
        if !view.holder_lost {
            return Err(Refusal::HolderNotLost {
                holder: holder.to_owned(),
            });
        }
        if unchanged < timing.takeover_wait() {
            return Err(Refusal::NotExpired {
                seen: unchanged,
                wait: timing.takeover_wait(),
            });
        }
    }
    let mine = view
        .copies
        .iter()
        .find(|reported| reported.machine == machine)
        .and_then(|reported| reported.newest)
        .ok_or(Refusal::NoCopy)?;
    if let Some(newer) = view.copies.iter().find(|reported| {
        Some(reported.machine.as_str()) != holder
            && reported.newest.is_some_and(|newest| newest > mine)
    }) {
        return Err(Refusal::NewerCopy {
            machine: newer.machine.clone(),
        });
    }
    if view.record.transitions >= MOST_IN_SITE {
        return Err(Refusal::Exhausted);
    }
    Ok(Record {
        holder: Some(machine.to_owned()),
        transitions: view.record.transitions + 1,
        version: view.record.version.clone(),
    })
}

/// Why a drain cannot begin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undrainable {
    /// This machine does not hold the volume.
    #[error("this machine does not hold the volume")]
    NotHolding,
    /// A drain is under way.
    #[error("a drain to {target} is under way")]
    Draining {
        /// Its target.
        target: String,
    },
    /// The target is this machine.
    #[error("a volume is not drained to the machine that holds it")]
    ToItself,
}

/// Where an agent is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum State {
    /// Started, nothing mounted: the volume not sealed yet.
    Starting,
    /// The volume being sealed, after a start or a fence.
    Sealing,
    /// A copy holder, watching the Lease.
    Copy {
        /// The record it last saw, and since when by its clock.
        seen: Option<Seen>,
    },
    /// A takeover or a confirmation written, its answer awaited.
    Acquiring {
        /// When it was sent.
        sent: Moment,
        /// The record's version it was written over.
        expected: String,
    },
    /// The holder.
    Holding(Held),
    /// Fencing itself: the workload being stopped.
    Fencing {
        /// The generation it held in.
        generation: Generation,
    },
}

/// A record seen unchanged since a moment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Seen {
    /// The record's version.
    pub version: String,
    /// When this agent first saw it.
    pub since: Moment,
}

/// What a holder knows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Held {
    /// The generation it holds in.
    pub generation: Generation,
    /// The version of the record it last knew as its own; none where a
    /// write's answer left it unsure, until it reads the record again.
    pub version: Option<String>,
    /// Until when it believes it holds.
    pub belief_end: Moment,
    /// When it last sent a renewal.
    pub last_sent: Moment,
    /// A write of its own awaiting its answer, if one is.
    pub waiting: Option<Outstanding>,
    /// The drain under way, if one is.
    pub drain: Option<Drain>,
}

/// A holder's write awaiting its answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Outstanding {
    /// When it was asked for.
    pub sent: Moment,
    /// The record's version it was written over.
    pub expected: String,
}

/// A drain under way.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Drain {
    /// The machine that is to hold the volume.
    pub target: String,
    /// How far it got.
    pub phase: Phase,
    /// When it began.
    pub since: Moment,
    /// How long it may take to reach its handover.
    pub within: Duration,
}

/// How far a drain got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// The workload asked to stop.
    Stopping,
    /// The final snapshot asked for.
    Snapshotting,
    /// The target asked to pull the final snapshot.
    Pulling(Snapshot),
    /// The Lease's handover written.
    Handing(Snapshot),
}

/// The agent of one volume on one machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Agent {
    machine: String,
    site: u32,
    timing: Timing,
    state: State,
}

impl Agent {
    /// An agent of `machine` at the site of token `site`, holding the Lease
    /// by `timing`; it starts as [`State::Starting`].
    ///
    /// # Errors
    ///
    /// [`Unsound`] where the timing is not one a Lease can safely be held
    /// by ([`Timing::check`]).
    pub fn new(machine: &str, site: u32, timing: Timing) -> Result<Agent, Unsound> {
        timing.check()?;
        Ok(Agent {
            machine: machine.to_owned(),
            site,
            timing,
            state: State::Starting,
        })
    }

    /// The machine it is the agent of.
    #[must_use]
    pub fn machine(&self) -> &str {
        &self.machine
    }

    /// Where it is.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The generation it believes it holds the volume in, if it does.
    #[must_use]
    pub fn holds(&self) -> Option<Generation> {
        match &self.state {
            State::Holding(held) => Some(held.generation),
            _ => None,
        }
    }

    /// Whether `record` names this agent's machine.
    fn names_me(&self, record: &Record) -> bool {
        record.holder.as_deref() == Some(self.machine.as_str())
    }

    /// The node agent read `view` at `now`.
    pub fn observed(&mut self, view: &View, now: Moment) -> Vec<Action> {
        let record = &view.record;
        if self.state == State::Starting {
            self.state = State::Sealing;
            return vec![Action::Seal];
        }
        if self.names_me(record) && matches!(self.state, State::Copy { .. }) {
            // A restart, a takeover whose answer was lost, or a handover to
            // this machine: confirmed before anything is promoted.
            self.state = State::Acquiring {
                sent: now,
                expected: record.version.clone(),
            };
            return vec![Action::Write {
                expected: record.version.clone(),
                record: record.clone(),
            }];
        }
        match &mut self.state {
            State::Copy { .. } => self.watched(view, now),
            State::Starting | State::Sealing | State::Acquiring { .. } | State::Fencing { .. } => {
                Vec::new()
            }
            State::Holding(held) => {
                if record.transitions < held.generation.in_site() {
                    // A stale read: the admission policy only ever raises
                    // the generation.
                    return Vec::new();
                }
                let mine = record.holder.as_deref() == Some(self.machine.as_str())
                    && record.transitions == held.generation.in_site();
                if mine {
                    held.version = Some(record.version.clone());
                    return handed_or_pulled(held, &view.copies, now);
                }
                let generation = held.generation;
                if handed(held, record) {
                    self.state = State::Copy { seen: None };
                    return vec![Action::Demote { generation }];
                }
                // Another holds the volume, or the record moved on: stop.
                self.state = State::Fencing { generation };
                vec![Action::Fence { generation }]
            }
        }
    }

    /// A copy, or a starting agent, read a record that names another or
    /// nobody: the record's age by this agent's clock, and the takeover
    /// where it may.
    fn watched(&mut self, view: &View, now: Moment) -> Vec<Action> {
        let record = &view.record;
        let since = match &self.state {
            State::Copy { seen: Some(seen) } if seen.version == record.version => seen.since,
            _ => now,
        };
        self.state = State::Copy {
            seen: Some(Seen {
                version: record.version.clone(),
                since,
            }),
        };
        match may_take_over(&self.timing, &self.machine, view, now.since(since)) {
            Ok(written) => {
                self.state = State::Acquiring {
                    sent: now,
                    expected: record.version.clone(),
                };
                vec![Action::Write {
                    expected: record.version.clone(),
                    record: written,
                }]
            }
            Err(_) => Vec::new(),
        }
    }

    /// The write sent at `sent` was answered with `answer`, heard at `now`.
    ///
    /// A write answered with the version it was written over changed
    /// nothing -- the API server leaves a record written as it was
    /// untouched, and answers success -- and is taken for a conflict: only
    /// a write that moved the version is one a successor saw, and only it
    /// buys belief. (The node agent writes the Lease's `renewTime` with
    /// every write, so that none is unchanged.) An acquisition answered
    /// when less than a watchdog's interval of the belief it bought is left
    /// -- the machine frozen or its agent hung between the write and its
    /// answer -- promotes nothing: the agent watches again, and confirms
    /// anew where the Lease still names it.
    pub fn answered(&mut self, sent: Moment, answer: &Answer, now: Moment) -> Vec<Action> {
        let names_me = matches!(answer, Answer::Written(record) if self.names_me(record));
        let believed = self.timing.holds(self.timing.belief_end(sent), now);
        // The generation a written record names; none beyond what a Lease
        // counts, which promotes nothing.
        let promoted = match answer {
            Answer::Written(record) => Generation::of_lease(self.site, record.transitions),
            Answer::Conflict | Answer::Lost => None,
        };
        match &mut self.state {
            State::Acquiring {
                sent: acquiring,
                expected,
            } if *acquiring == sent => match (answer, promoted) {
                (Answer::Written(record), Some(generation))
                    if names_me && believed && record.version != *expected =>
                {
                    self.state = State::Holding(Held {
                        generation,
                        version: Some(record.version.clone()),
                        belief_end: self.timing.belief_end(sent),
                        last_sent: sent,
                        waiting: None,
                        drain: None,
                    });
                    vec![Action::Promote { generation }]
                }
                _ => {
                    self.state = State::Copy { seen: None };
                    Vec::new()
                }
            },
            State::Holding(held)
                if held
                    .waiting
                    .as_ref()
                    .is_some_and(|outstanding| outstanding.sent == sent) =>
            {
                let expected = held.waiting.take().map(|outstanding| outstanding.expected);
                match answer {
                    Answer::Written(record) if Some(&record.version) == expected.as_ref() => {
                        held.version = None;
                        Vec::new()
                    }
                    Answer::Written(record)
                        if names_me && record.transitions == held.generation.in_site() =>
                    {
                        held.version = Some(record.version.clone());
                        held.belief_end = held.belief_end.max(self.timing.belief_end(sent));
                        // A renewal written after a handover whose answer
                        // was lost: the handover was not applied, and never
                        // will be, as the version moved on. The drain pulls
                        // again, within its bound.
                        if let Some(drain) = &mut held.drain
                            && let Phase::Handing(last) = drain.phase
                        {
                            drain.phase = Phase::Pulling(last);
                        }
                        Vec::new()
                    }
                    Answer::Written(record) => {
                        // The handover written: the target holds it now.
                        let generation = held.generation;
                        if handed(held, record) {
                            self.state = State::Copy { seen: None };
                            vec![Action::Demote { generation }]
                        } else {
                            self.state = State::Fencing { generation };
                            vec![Action::Fence { generation }]
                        }
                    }
                    Answer::Conflict | Answer::Lost => {
                        held.version = None;
                        Vec::new()
                    }
                }
            }
            _ => Vec::new(),
        }
    }

    /// Time passed: it is `now`.
    ///
    /// The node agent calls it at every renewal's time and at the belief's
    /// end ([`Held::belief_end`]), each on a timer of `CLOCK_BOOTTIME`, and
    /// between them at least twice a watchdog's interval, as
    /// `sd_watchdog_enabled(3)` asks: the holder's margin covers the
    /// workload's stop, not a tick that came late.
    pub fn tick(&mut self, now: Moment) -> Vec<Action> {
        let State::Holding(held) = &mut self.state else {
            return match self.state {
                State::Starting => {
                    self.state = State::Sealing;
                    vec![Action::Seal, Action::Ping]
                }
                // The workload being killed: the watchdog's deadline, a
                // watchdog's time after a ping that left a watchdog's time
                // of belief, is the backstop of a fence that hangs.
                State::Fencing { .. } => Vec::new(),
                _ => vec![Action::Ping],
            };
        };
        if !self.timing.holds(held.belief_end, now) {
            let generation = held.generation;
            self.state = State::Fencing { generation };
            return vec![Action::Fence { generation }];
        }
        let mut actions = Vec::new();
        if let Some(drain) = &held.drain
            && !matches!(drain.phase, Phase::Handing(_))
            && now.since(drain.since) > drain.within
        {
            held.drain = None;
            actions.push(Action::Restart);
        }
        if held.waiting.is_none()
            && now.since(held.last_sent) >= self.timing.renewal
            && let Some(version) = &held.version
        {
            actions.push(Action::Write {
                expected: version.clone(),
                record: Record {
                    holder: Some(self.machine.clone()),
                    transitions: held.generation.in_site(),
                    version: version.clone(),
                },
            });
            held.last_sent = now;
            held.waiting = Some(Outstanding {
                sent: now,
                expected: version.clone(),
            });
        }
        actions.push(Action::Ping);
        actions
    }

    /// The seal asked for is done: the datasets read-only, the final
    /// snapshot taken where anything was written. The agent is a copy from
    /// now.
    pub fn sealed(&mut self) {
        if self.state == State::Sealing {
            self.state = State::Copy { seen: None };
        }
    }

    /// Begins a drain of the volume to `target` at `now`, to reach its
    /// handover `within` that long.
    ///
    /// # Errors
    ///
    /// [`Undrainable`] where this machine does not hold the volume, a
    /// drain is under way, or the target is this machine.
    pub fn drain(
        &mut self,
        target: &str,
        within: Duration,
        now: Moment,
    ) -> Result<Vec<Action>, Undrainable> {
        if target == self.machine {
            return Err(Undrainable::ToItself);
        }
        let State::Holding(held) = &mut self.state else {
            return Err(Undrainable::NotHolding);
        };
        if let Some(drain) = &held.drain {
            return Err(Undrainable::Draining {
                target: drain.target.clone(),
            });
        }
        held.drain = Some(Drain {
            target: target.to_owned(),
            phase: Phase::Stopping,
            since: now,
            within,
        });
        Ok(vec![Action::Stop])
    }

    /// The workload stopped: a drain's, or a fence's -- which seals the
    /// volume next.
    pub fn stopped(&mut self) -> Vec<Action> {
        if let State::Fencing { .. } = self.state {
            self.state = State::Sealing;
            return vec![Action::Seal];
        }
        match self.drain_in(Phase::Stopping) {
            Some(drain) => {
                drain.phase = Phase::Snapshotting;
                vec![Action::Snapshot]
            }
            None => Vec::new(),
        }
    }

    /// The drain's final snapshot is `snapshot`.
    pub fn snapshotted(&mut self, snapshot: Snapshot) -> Vec<Action> {
        match self.drain_in(Phase::Snapshotting) {
            Some(drain) => {
                drain.phase = Phase::Pulling(snapshot);
                vec![Action::Pull {
                    target: drain.target.clone(),
                    snapshot,
                }]
            }
            None => Vec::new(),
        }
    }

    /// The drain under way, where it is in `phase`.
    fn drain_in(&mut self, phase: Phase) -> Option<&mut Drain> {
        match &mut self.state {
            State::Holding(Held {
                drain: Some(drain), ..
            }) if drain.phase == phase => Some(drain),
            _ => None,
        }
    }
}

/// Whether `record` is the handover `held`'s drain wrote: the drain's
/// target, one generation on.
fn handed(held: &Held, record: &Record) -> bool {
    held.drain.as_ref().is_some_and(|drain| {
        matches!(drain.phase, Phase::Handing(_))
            && record.holder.as_deref() == Some(drain.target.as_str())
            && Some(record.transitions) == held.generation.taken_over().map(Generation::in_site)
    })
}

/// A holder that read its own record: where its drain's target reports the
/// final snapshot pulled, the Lease handed to it -- or written again, where
/// an earlier handover's answer was lost and the record is still its own.
fn handed_or_pulled(held: &mut Held, copies: &[Reported], now: Moment) -> Vec<Action> {
    let Some(drain) = &mut held.drain else {
        return Vec::new();
    };
    let (Phase::Pulling(last) | Phase::Handing(last)) = drain.phase else {
        return Vec::new();
    };
    let pulled = copies
        .iter()
        .any(|reported| reported.machine == drain.target && reported.newest == Some(last));
    let (Some(version), Some(next), None, true) = (
        &held.version,
        held.generation.taken_over(),
        &held.waiting,
        pulled,
    ) else {
        return Vec::new();
    };
    drain.phase = Phase::Handing(last);
    held.waiting = Some(Outstanding {
        sent: now,
        expected: version.clone(),
    });
    vec![Action::Write {
        expected: version.clone(),
        record: Record {
            holder: Some(drain.target.clone()),
            transitions: next.in_site(),
            version: version.clone(),
        },
    }]
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Action, Agent, Answer, Held, Phase, Record, Refusal, Reported, State, Undrainable, View,
        may_take_over,
    };
    use crate::clock::Moment;
    use crate::copies::Snapshot;
    use crate::generation::{Generation, MOST_IN_SITE};
    use crate::timing::{Timing, Unsound};

    /// The moment `seconds` after the boot.
    fn at(seconds: u64) -> Moment {
        Moment::since_boot(Duration::from_secs(seconds))
    }

    /// A record naming `holder` at `transitions`, of version `version`.
    fn record(holder: Option<&str>, transitions: u32, version: &str) -> Record {
        Record {
            holder: holder.map(str::to_owned),
            transitions,
            version: version.to_owned(),
        }
    }

    /// Snapshot `sequence` of generation `in_site`.
    fn snapshot(in_site: u32, sequence: u64) -> Snapshot {
        Snapshot {
            generation: Generation::of_lease(0, in_site).expect("a Lease counts so far"),
            sequence,
            guid: sequence,
        }
    }

    /// What `machine` reports: its newest snapshot.
    fn reported(machine: &str, newest: Option<Snapshot>) -> Reported {
        Reported {
            machine: machine.to_owned(),
            newest,
        }
    }

    /// The Lease held by `a` at generation 1, its node lost or not, `b` and
    /// `c` reporting their copies.
    fn held_by_a(lost: bool, b: Option<Snapshot>, c: Option<Snapshot>) -> View {
        View {
            record: record(Some("a"), 1, "10"),
            holder_lost: lost,
            copies: vec![reported("b", b), reported("c", c)],
        }
    }

    /// An agent of `machine` by the standard timing.
    /// An agent of `machine` that started and sealed its volume: a copy.
    fn agent(machine: &str) -> Agent {
        let mut agent = Agent::new(machine, 0, Timing::STANDARD).expect("the standard is sound");
        assert_eq!(agent.tick(at(1)), vec![Action::Seal, Action::Ping]);
        agent.sealed();
        assert_eq!(agent.state(), &State::Copy { seen: None });
        agent
    }

    /// An agent of `a` that took the volume over at 100 s, at generation 2
    /// with the Lease's version `v2`.
    fn holding_a() -> Agent {
        let mut agent = agent("a");
        let view = View {
            record: record(None, 1, "v1"),
            holder_lost: false,
            copies: vec![reported("a", Some(snapshot(1, 5)))],
        };
        assert_eq!(
            agent.observed(&view, at(100)),
            vec![Action::Write {
                expected: "v1".to_owned(),
                record: record(Some("a"), 2, "v1")
            }]
        );
        assert_eq!(
            agent.answered(
                at(100),
                &Answer::Written(record(Some("a"), 2, "v2")),
                at(100)
            ),
            vec![Action::Promote {
                generation: Generation::of_lease(0, 2).expect("a Lease counts so far")
            }]
        );
        agent
    }

    #[test]
    fn a_holder_whose_node_is_not_lost_is_never_taken_over() {
        let view = held_by_a(false, Some(snapshot(1, 5)), None);
        let refused = may_take_over(&Timing::STANDARD, "b", &view, Duration::from_secs(3_600))
            .expect_err("refused");
        assert_eq!(
            refused,
            Refusal::HolderNotLost {
                holder: "a".to_owned()
            }
        );
        assert_eq!(
            refused.to_string(),
            "the holder a's node is not declared lost"
        );
    }

    #[test]
    fn a_takeover_waits_the_lease_out_with_its_drift_and_margin() {
        let view = held_by_a(true, Some(snapshot(1, 5)), None);
        let wait = Timing::STANDARD.takeover_wait();
        let refused = may_take_over(
            &Timing::STANDARD,
            "b",
            &view,
            wait.checked_sub(Duration::from_nanos(1))
                .expect("longer than a nanosecond"),
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the Lease was seen unchanged for 16.014999999s of the 16.015s a takeover waits"
        );
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &view, wait),
            Ok(record(Some("b"), 2, "10"))
        );
    }

    #[test]
    fn only_the_newest_copy_takes_over_and_never_without_one() {
        let wait = Timing::STANDARD.takeover_wait();
        let newer_at_c = held_by_a(true, Some(snapshot(1, 5)), Some(snapshot(1, 6)));
        let refused =
            may_take_over(&Timing::STANDARD, "b", &newer_at_c, wait).expect_err("refused");
        assert_eq!(
            refused,
            Refusal::NewerCopy {
                machine: "c".to_owned()
            }
        );
        assert_eq!(refused.to_string(), "c reports a newer copy");
        let none_at_b = held_by_a(true, None, Some(snapshot(1, 6)));
        let refused = may_take_over(&Timing::STANDARD, "b", &none_at_b, wait).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "this machine holds no copy of the volume"
        );
        let silent = View {
            copies: vec![reported("c", Some(snapshot(1, 6)))],
            ..held_by_a(true, None, None)
        };
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &silent, wait),
            Err(Refusal::NoCopy)
        );
        // An equal copy elsewhere does not stop it, nor the holder's own report.
        let mut equal = held_by_a(true, Some(snapshot(1, 6)), Some(snapshot(1, 6)));
        equal.copies.push(reported("a", Some(snapshot(1, 9))));
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &equal, wait),
            Ok(record(Some("b"), 2, "10"))
        );
    }

    #[test]
    fn a_lease_nobody_held_is_taken_at_once_and_a_spent_one_never() {
        let mut view = View {
            record: record(None, 0, "1"),
            holder_lost: false,
            copies: vec![reported("b", Some(snapshot(0, 1)))],
        };
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &view, Duration::ZERO),
            Ok(record(Some("b"), 1, "1"))
        );
        view.record.transitions = MOST_IN_SITE;
        let refused =
            may_take_over(&Timing::STANDARD, "b", &view, Duration::ZERO).expect_err("refused");
        assert_eq!(refused, Refusal::Exhausted);
        assert_eq!(
            refused.to_string(),
            "the Lease has counted its most transitions"
        );
    }

    #[test]
    fn an_agent_is_never_made_with_an_unsound_timing() {
        let mut timing = Timing::STANDARD;
        timing.renewal = Duration::ZERO;
        assert_eq!(
            Agent::new("a", 0, timing),
            Err(Unsound::Nought { what: "renewal" })
        );
        let agent = Agent::new("a", 0, Timing::STANDARD).expect("the standard is sound");
        assert_eq!(agent.machine(), "a");
        assert_eq!(agent.state(), &State::Starting);
        assert_eq!(agent.holds(), None);
    }

    #[test]
    fn a_copy_takes_over_only_after_it_saw_the_record_unchanged_long_enough() {
        let mut b = agent("b");
        let view = held_by_a(true, Some(snapshot(1, 5)), None);
        assert_eq!(b.observed(&view, at(100)), Vec::new());
        assert_eq!(b.observed(&view, at(116)), Vec::new());
        // A renewal moves the record on: the wait starts again.
        let renewed = View {
            record: record(Some("a"), 1, "11"),
            ..view.clone()
        };
        assert_eq!(b.observed(&renewed, at(117)), Vec::new());
        assert_eq!(b.observed(&renewed, at(133)), Vec::new());
        let actions = b.observed(&renewed, at(134));
        assert_eq!(
            actions,
            vec![Action::Write {
                expected: "11".to_owned(),
                record: record(Some("b"), 2, "11")
            }]
        );
        assert_eq!(
            b.state(),
            &State::Acquiring {
                sent: at(134),
                expected: "11".to_owned()
            }
        );
        // Nothing read while the answer is awaited changes anything.
        assert_eq!(b.observed(&renewed, at(135)), Vec::new());
        assert_eq!(b.tick(at(135)), vec![Action::Ping]);
        assert_eq!(
            b.answered(
                at(134),
                &Answer::Written(record(Some("b"), 2, "12")),
                at(134)
            ),
            vec![Action::Promote {
                generation: Generation::of_lease(0, 2).expect("a Lease counts so far")
            }]
        );
        assert_eq!(
            b.holds(),
            Some(Generation::of_lease(0, 2).expect("a Lease counts so far"))
        );
    }

    #[test]
    fn a_takeover_answered_otherwise_leaves_a_copy() {
        for answer in [
            Answer::Conflict,
            Answer::Lost,
            Answer::Written(record(Some("c"), 2, "12")),
        ] {
            let mut b = agent("b");
            let view = View {
                record: record(None, 1, "1"),
                holder_lost: false,
                copies: vec![reported("b", Some(snapshot(1, 5)))],
            };
            assert_eq!(b.observed(&view, at(10)).len(), 1);
            // An answer to another write is not this one's.
            assert_eq!(b.answered(at(9), &answer, at(9)), Vec::new());
            assert_eq!(b.answered(at(10), &answer, at(10)), Vec::new());
            assert_eq!(b.state(), &State::Copy { seen: None });
        }
    }

    #[test]
    fn a_starting_agent_named_by_the_lease_confirms_it_before_it_promotes() {
        let mut a = agent("a");
        let view = held_by_a(false, None, None);
        assert_eq!(
            a.observed(&view, at(5)),
            vec![Action::Write {
                expected: "10".to_owned(),
                record: record(Some("a"), 1, "10")
            }]
        );
        assert_eq!(a.holds(), None);
        assert_eq!(
            a.answered(at(5), &Answer::Written(record(Some("a"), 1, "11")), at(5)),
            vec![Action::Promote {
                generation: Generation::of_lease(0, 1).expect("a Lease counts so far")
            }]
        );
    }

    #[test]
    fn a_record_counted_past_what_a_lease_counts_promotes_nothing() {
        // Technique: boundary (the most a Lease counts, and one past it);
        // oracle: decision 0127 rule 2 -- the in-site generation is at most
        // 2^31 - 1, as Kubernetes' int32 holds it, and a record that names
        // more is no generation to hold in.
        let view = held_by_a(false, None, None);
        let mut a = agent("a");
        assert_eq!(a.observed(&view, at(5)).len(), 1);
        assert_eq!(
            a.answered(
                at(5),
                &Answer::Written(record(Some("a"), MOST_IN_SITE, "11")),
                at(5)
            ),
            vec![Action::Promote {
                generation: Generation::of_lease(0, MOST_IN_SITE).expect("the most a Lease counts")
            }]
        );
        let mut a = agent("a");
        assert_eq!(a.observed(&view, at(5)).len(), 1);
        assert_eq!(
            a.answered(
                at(5),
                &Answer::Written(record(Some("a"), MOST_IN_SITE + 1, "11")),
                at(5)
            ),
            Vec::new()
        );
        assert_eq!(a.state(), &State::Copy { seen: None });
        assert_eq!(a.holds(), None);
    }

    #[test]
    fn a_confirmation_answered_after_its_belief_ended_promotes_nothing() {
        let mut a = agent("a");
        let view = held_by_a(false, None, None);
        assert_eq!(a.observed(&view, at(5)).len(), 1);
        // Frozen between the write and its answer, past the belief it bought.
        let late = at(5).later_by(Timing::STANDARD.belief());
        assert_eq!(
            a.answered(at(5), &Answer::Written(record(Some("a"), 1, "11")), late),
            Vec::new()
        );
        assert_eq!(a.state(), &State::Copy { seen: None });
        assert_eq!(a.holds(), None);
        // Less than a watchdog's interval of belief left: nothing promoted;
        // exactly that much: promoted.
        let last = Timing::STANDARD
            .belief_end(at(5))
            .uptime()
            .checked_sub(Timing::STANDARD.watchdog)
            .map(Moment::since_boot)
            .expect("a belief longer than the watchdog");
        let written = Answer::Written(record(Some("a"), 1, "11"));
        let mut a = agent("a");
        assert_eq!(a.observed(&view, at(5)).len(), 1);
        assert_eq!(
            a.answered(at(5), &written, last.later_by(Duration::from_nanos(1))),
            Vec::new()
        );
        let mut a = agent("a");
        assert_eq!(a.observed(&view, at(5)).len(), 1);
        assert_eq!(a.answered(at(5), &written, last).len(), 1);
    }

    #[test]
    fn a_starting_agent_seals_its_volume_before_anything_else() {
        let mut b = Agent::new("b", 0, Timing::STANDARD).expect("the standard is sound");
        let view = held_by_a(true, Some(snapshot(1, 5)), None);
        assert_eq!(b.observed(&view, at(5)), vec![Action::Seal]);
        assert_eq!(b.state(), &State::Sealing);
        // Nothing read counts while it seals, but its watchdog is pinged.
        assert_eq!(b.observed(&view, at(6)), Vec::new());
        assert_eq!(b.tick(at(6)), vec![Action::Ping]);
        assert_eq!(b.stopped(), Vec::new());
        b.sealed();
        assert_eq!(b.state(), &State::Copy { seen: None });
        b.sealed();
        assert_eq!(b.state(), &State::Copy { seen: None });
    }

    #[test]
    fn a_sealed_agent_named_by_nobody_becomes_a_copy_and_waits() {
        let mut b = agent("b");
        assert_eq!(
            b.observed(&held_by_a(true, Some(snapshot(1, 5)), None), at(5)),
            Vec::new()
        );
        assert!(matches!(b.state(), State::Copy { seen: Some(seen) } if seen.since == at(5)));
        assert_eq!(b.tick(at(6)), vec![Action::Ping]);
        assert_eq!(b.answered(at(6), &Answer::Lost, at(6)), Vec::new());
    }

    #[test]
    fn a_holder_renews_on_time_and_pings_while_its_belief_outlasts_the_watchdog() {
        let mut a = holding_a();
        assert_eq!(a.tick(at(104)), vec![Action::Ping]);
        let renewal = Action::Write {
            expected: "v2".to_owned(),
            record: record(Some("a"), 2, "v2"),
        };
        assert_eq!(a.tick(at(105)), vec![renewal, Action::Ping]);
        // One renewal at a time.
        assert_eq!(a.tick(at(110)), vec![Action::Ping]);
        assert_eq!(
            a.answered(
                at(105),
                &Answer::Written(record(Some("a"), 2, "v3")),
                at(105)
            ),
            Vec::new()
        );
        assert_eq!(
            a.state(),
            &State::Holding(Held {
                generation: Generation::of_lease(0, 2).expect("a Lease counts so far"),
                version: Some("v3".to_owned()),
                belief_end: Timing::STANDARD.belief_end(at(105)),
                last_sent: at(105),
                waiting: None,
                drain: None,
            })
        );
        // A renewal out, unanswered: it holds, and pings, while a
        // watchdog's time of belief is left, and fences itself then -- not
        // at the belief's end, which the watchdog's deadline would beat.
        assert_eq!(
            a.tick(at(115)),
            vec![
                Action::Write {
                    expected: "v3".to_owned(),
                    record: record(Some("a"), 2, "v3")
                },
                Action::Ping
            ]
        );
        assert_eq!(a.tick(at(116)), vec![Action::Ping]);
        let generation = Generation::of_lease(0, 2).expect("a Lease counts so far");
        assert_eq!(a.tick(at(117)), vec![Action::Fence { generation }]);
        assert_eq!(a.state(), &State::Fencing { generation });
        // No ping until the workload is stopped; then the seal, pinged.
        assert_eq!(a.tick(at(118)), Vec::new());
        assert_eq!(
            a.observed(&held_by_a(false, None, None), at(118)),
            Vec::new()
        );
        assert_eq!(a.stopped(), vec![Action::Seal]);
        assert_eq!(a.tick(at(118)), vec![Action::Ping]);
        a.sealed();
        assert_eq!(a.state(), &State::Copy { seen: None });
    }

    #[test]
    fn a_holder_ignores_a_stale_read_of_an_older_generation() {
        let mut a = holding_a();
        for stale in [record(Some("a"), 1, "v1"), record(Some("c"), 1, "v0")] {
            let view = View {
                record: stale,
                holder_lost: false,
                copies: Vec::new(),
            };
            assert_eq!(a.observed(&view, at(103)), Vec::new());
            assert_eq!(
                a.holds(),
                Some(Generation::of_lease(0, 2).expect("a Lease counts so far"))
            );
        }
    }

    #[test]
    fn a_holder_takes_an_answer_only_for_the_write_it_awaits() {
        let mut a = holding_a();
        assert_eq!(a.tick(at(105)).len(), 2);
        let written = Answer::Written(record(Some("a"), 2, "v3"));
        // An answer to a write sent at another moment changes nothing.
        assert_eq!(a.answered(at(104), &written, at(105)), Vec::new());
        assert!(matches!(
            a.state(),
            State::Holding(held)
                if held.waiting.is_some() && held.belief_end == Timing::STANDARD.belief_end(at(100))
        ));
        assert_eq!(a.answered(at(105), &written, at(105)), Vec::new());
        assert!(matches!(
            a.state(),
            State::Holding(held)
                if held.waiting.is_none() && held.belief_end == Timing::STANDARD.belief_end(at(105))
        ));
    }

    #[test]
    fn a_renewal_without_a_clear_answer_is_never_repeated_blind() {
        for answer in [Answer::Conflict, Answer::Lost] {
            let mut a = holding_a();
            assert_eq!(a.tick(at(105)).len(), 2);
            assert_eq!(a.answered(at(105), &answer, at(105)), Vec::new());
            // Unsure of its version, it writes nothing until it read the record.
            assert_eq!(a.tick(at(110)), vec![Action::Ping]);
            let own = View {
                record: record(Some("a"), 2, "v3"),
                holder_lost: false,
                copies: Vec::new(),
            };
            assert_eq!(a.observed(&own, at(110)), Vec::new());
            assert_eq!(a.tick(at(110)).len(), 2);
        }
    }

    #[test]
    fn a_holder_that_sees_another_named_fences_itself_at_once() {
        let mut a = holding_a();
        let taken = View {
            record: record(Some("b"), 3, "v9"),
            holder_lost: false,
            copies: Vec::new(),
        };
        let generation = Generation::of_lease(0, 2).expect("a Lease counts so far");
        assert_eq!(
            a.observed(&taken, at(101)),
            vec![Action::Fence { generation }]
        );
        // And one whose renewal was answered with another's record.
        let mut a = holding_a();
        assert_eq!(a.tick(at(105)).len(), 2);
        assert_eq!(
            a.answered(
                at(105),
                &Answer::Written(record(Some("b"), 3, "v9")),
                at(105)
            ),
            vec![Action::Fence { generation }]
        );
        assert_eq!(a.answered(at(105), &Answer::Lost, at(105)), Vec::new());
    }

    #[test]
    fn a_drain_hands_the_volume_over_once_the_target_holds_the_final_snapshot() {
        let mut a = holding_a();
        assert_eq!(
            a.drain("a", Duration::from_secs(60), at(101)),
            Err(Undrainable::ToItself)
        );
        assert_eq!(
            a.drain("b", Duration::from_secs(60), at(101)),
            Ok(vec![Action::Stop])
        );
        let refused = a
            .drain("c", Duration::from_secs(60), at(101))
            .expect_err("refused");
        assert_eq!(refused.to_string(), "a drain to b is under way");
        // Out of turn, nothing happens.
        assert_eq!(a.snapshotted(snapshot(2, 6)), Vec::new());
        assert_eq!(a.stopped(), vec![Action::Snapshot]);
        assert_eq!(a.stopped(), Vec::new());
        let last = snapshot(2, 6);
        assert_eq!(
            a.snapshotted(last),
            vec![Action::Pull {
                target: "b".to_owned(),
                snapshot: last
            }]
        );
        let own = |b: Option<Snapshot>| View {
            record: record(Some("a"), 2, "v2"),
            holder_lost: false,
            copies: vec![reported("b", b)],
        };
        assert_eq!(a.observed(&own(Some(snapshot(2, 5))), at(102)), Vec::new());
        let handover = Action::Write {
            expected: "v2".to_owned(),
            record: record(Some("b"), 3, "v2"),
        };
        assert_eq!(
            a.observed(&own(Some(last)), at(103)),
            vec![handover.clone()]
        );
        // Renewals wait while the handover is out.
        assert_eq!(a.tick(at(106)), vec![Action::Ping]);
        let generation = Generation::of_lease(0, 2).expect("a Lease counts so far");
        assert_eq!(
            a.answered(
                at(103),
                &Answer::Written(record(Some("b"), 3, "v3")),
                at(103)
            ),
            vec![Action::Demote { generation }]
        );
        assert_eq!(a.state(), &State::Copy { seen: None });
        // The target confirms what names it, as a starting agent does.
        let mut b = agent("b");
        let handed = View {
            record: record(Some("b"), 3, "v3"),
            holder_lost: false,
            copies: Vec::new(),
        };
        assert_eq!(b.observed(&handed, at(104)).len(), 1);
    }

    #[test]
    fn a_handover_whose_answer_was_lost_is_settled_by_the_next_read() {
        let draining = || {
            let mut a = holding_a();
            assert_eq!(
                a.drain("b", Duration::from_secs(60), at(101))
                    .map(|actions| actions.len()),
                Ok(1)
            );
            a.stopped();
            a.snapshotted(snapshot(2, 6));
            let own = View {
                record: record(Some("a"), 2, "v2"),
                holder_lost: false,
                copies: vec![reported("b", Some(snapshot(2, 6)))],
            };
            assert_eq!(a.observed(&own, at(102)).len(), 1);
            assert_eq!(a.answered(at(102), &Answer::Lost, at(102)), Vec::new());
            (a, own)
        };
        // Not written: the record is still its own, and the handover is
        // written again.
        let (mut a, own) = draining();
        assert!(
            matches!(a.state(), State::Holding(held) if held.drain.as_ref().is_some_and(|drain| drain.phase == Phase::Handing(snapshot(2, 6))))
        );
        assert_eq!(a.observed(&own, at(103)).len(), 1);
        // Written: the record names the target one generation on.
        let (mut a, _) = draining();
        let handed = View {
            record: record(Some("b"), 3, "v3"),
            holder_lost: false,
            copies: Vec::new(),
        };
        assert_eq!(
            a.observed(&handed, at(103)),
            vec![Action::Demote {
                generation: Generation::of_lease(0, 2).expect("a Lease counts so far")
            }]
        );
        // Neither: another holds it, and it fences itself.
        let (mut a, _) = draining();
        let other = View {
            record: record(Some("c"), 3, "v3"),
            ..handed
        };
        assert_eq!(
            a.observed(&other, at(103)),
            vec![Action::Fence {
                generation: Generation::of_lease(0, 2).expect("a Lease counts so far")
            }]
        );
        // The handover is never abandoned for the bound: its outcome is open.
        let (mut a, _) = draining();
        assert!(!a.tick(at(200)).contains(&Action::Restart));
    }

    #[test]
    fn a_handover_a_renewal_outlived_returns_to_the_pull_and_its_bound() {
        let mut a = holding_a();
        assert_eq!(
            a.drain("b", Duration::from_secs(3), at(101)),
            Ok(vec![Action::Stop])
        );
        a.stopped();
        a.snapshotted(snapshot(2, 6));
        let pulled = View {
            record: record(Some("a"), 2, "v2"),
            holder_lost: false,
            copies: vec![reported("b", Some(snapshot(2, 6)))],
        };
        assert_eq!(a.observed(&pulled, at(102)).len(), 1);
        assert_eq!(a.answered(at(102), &Answer::Lost, at(102)), Vec::new());
        // The target reports the final snapshot no more.
        let gone = View {
            copies: Vec::new(),
            ..pulled
        };
        assert_eq!(a.observed(&gone, at(103)), Vec::new());
        let renewal = Action::Write {
            expected: "v2".to_owned(),
            record: record(Some("a"), 2, "v2"),
        };
        assert_eq!(a.tick(at(105)), vec![renewal, Action::Ping]);
        assert_eq!(
            a.answered(
                at(105),
                &Answer::Written(record(Some("a"), 2, "v3")),
                at(105)
            ),
            Vec::new()
        );
        assert!(
            matches!(a.state(), State::Holding(held) if held.drain.as_ref().is_some_and(|drain| drain.phase == Phase::Pulling(snapshot(2, 6))))
        );
        assert_eq!(a.tick(at(106)).first(), Some(&Action::Restart));
    }

    #[test]
    fn a_write_answered_with_the_version_it_was_written_over_buys_nothing() {
        // A confirmation the API server left as it was: nothing promoted.
        let mut a = agent("a");
        assert_eq!(a.observed(&held_by_a(false, None, None), at(5)).len(), 1);
        assert_eq!(
            a.answered(at(5), &Answer::Written(record(Some("a"), 1, "10")), at(5)),
            Vec::new()
        );
        assert_eq!(a.state(), &State::Copy { seen: None });
        // A renewal likewise: no belief, and the record read again.
        let mut a = holding_a();
        assert_eq!(a.tick(at(105)).len(), 2);
        assert_eq!(
            a.answered(
                at(105),
                &Answer::Written(record(Some("a"), 2, "v2")),
                at(105)
            ),
            Vec::new()
        );
        assert!(matches!(
            a.state(),
            State::Holding(held)
                if held.version.is_none()
                    && held.belief_end == Timing::STANDARD.belief_end(at(100))
        ));
    }

    #[test]
    fn a_drain_that_misses_its_bound_restarts_the_workload_where_it_was() {
        let mut a = holding_a();
        assert_eq!(
            a.drain("b", Duration::from_secs(3), at(101)),
            Ok(vec![Action::Stop])
        );
        assert_eq!(a.tick(at(104)), vec![Action::Ping]);
        assert_eq!(a.tick(at(105)).first(), Some(&Action::Restart));
        assert!(matches!(a.state(), State::Holding(held) if held.drain.is_none()));
        let mut b = agent("b");
        assert_eq!(
            b.drain("c", Duration::from_secs(3), at(1)),
            Err(Undrainable::NotHolding)
        );
        assert_eq!(
            Undrainable::NotHolding.to_string(),
            "this machine does not hold the volume"
        );
        assert_eq!(
            Undrainable::ToItself.to_string(),
            "a volume is not drained to the machine that holds it"
        );
    }

    #[test]
    fn a_handover_is_not_written_while_a_renewal_is_out() {
        let mut a = holding_a();
        a.drain("b", Duration::from_secs(60), at(101))
            .expect("holding");
        a.stopped();
        a.snapshotted(snapshot(2, 6));
        assert_eq!(a.tick(at(105)).len(), 2);
        let own = View {
            record: record(Some("a"), 2, "v2"),
            holder_lost: false,
            copies: vec![reported("b", Some(snapshot(2, 6)))],
        };
        assert_eq!(a.observed(&own, at(105)), Vec::new());
        assert_eq!(
            a.answered(
                at(105),
                &Answer::Written(record(Some("a"), 2, "v3")),
                at(105)
            ),
            Vec::new()
        );
        assert_eq!(a.observed(&own, at(106)).len(), 1);
    }
}
