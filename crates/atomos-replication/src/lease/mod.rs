// SPDX-License-Identifier: Apache-2.0

//! The node agent's part in a volume's Lease: one [`Agent`] per volume on
//! every machine that holds a copy of it (replication-review §2.4.2).
//!
//! The agent decides; it does nothing itself. It is handed what the node
//! agent read -- the Lease and Kubernetes' verdict on the holder's node,
//! from its watches ([`View`]), and the machines' answers when it asked
//! them for their copies ([`Survey`]) -- the answer to each write it asked
//! for, and the boot clock's moments, and answers with [`Action`]s: a
//! compare-and-swap of the Lease, the copies asked for, the workload fenced
//! or promoted, the watchdog pinged. So the program around it is input and
//! output alone, and every rule here is tested -- and model-checked, the
//! crate's `tests/model.rs` -- without a cluster.
//!
//! **Holding.** A holder renews every [`Timing::renewal`], each renewal a
//! compare-and-swap on the record it last saw, and believes it holds until
//! [`Timing::belief_end`] of the last renewal it sent that succeeded. It
//! holds, and pings its watchdog, only while that belief lasts the
//! watchdog's time more ([`Timing::holds`]); the moment it may hold no more
//! -- or it sees the record name another -- it fences itself
//! ([`Action::Fence`]): the workload killed, then the volume quiesced
//! ([`Action::Quiesce`]), its final snapshot taken of whatever was written,
//! and it becomes a copy. It fences a watchdog's time before the belief
//! ends so that the watchdog never kills it healthy, and the quiescing is
//! its own. A renewal it could not tell the answer of, or that met another
//! record, buys nothing and is never repeated blind: the next record it
//! reads says whether the record is still its own. A record of an older
//! generation than its own is a stale read, and changes nothing.
//!
//! **Taking over** ([`Agent::observed`], then [`Agent::surveyed`]), only
//! where all hold: Kubernetes has
//! declared the holder's node lost (the Lease alone never fails a volume
//! over: an API that stalls a holder's renewals would otherwise cost an
//! interval's data); the agent has itself seen the record unchanged for
//! [`Timing::takeover_wait`]; its copy is the newest any machine reports;
//! and its compare-and-swap succeeds, naming it and raising the generation
//! by one, which the admission policy on the Lease enforces.
//!
//! **Which read must be fresh.** The first two weigh what a watch delivers,
//! at whatever age: a stale record is fenced by the compare-and-swap, which
//! fails where the record moved since it was read, and a verdict is one on
//! the record it was read with. The newest-copy rule is of another kind: it
//! weighs an absence -- *no* machine reports a newer copy -- and an absence
//! read once is no absence later: a machine silent then may answer by the
//! time the takeover is applied, and nothing fences the copies' reports,
//! which are not the record's. So the copies are weighed only as the
//! machines answer a question the successor asked once its wait was met
//! ([`Action::Survey`]), each machine's own word on its pool, heard within
//! a watchdog's interval of the question -- never a copy a watch or a cache
//! held -- and the compare-and-swap is sent on hearing them. The question
//! and its answers travel through the cluster's API, as the Lease does, so
//! that a machine that cannot reach the API is silent to it, as it could
//! take nothing over itself. Raft's read index orders a read the same way,
//! after a round of answers to a question sent after the read arrived, but
//! waits for a majority; this question waits for none: a machine silent
//! when asked is silent to the takeover, the loss decision 0127's rule 11
//! accepts.
//!
//! **An answer is a promise**, as a vote is in Raft: a machine that answers
//! a takeover's question receives nothing of the holder it named until
//! [`Timing::promise`] after its answer ([`Agent::answering`],
//! [`Agent::receives_from`]), so that the copy it answered is still its
//! newest when the takeover weighed on it is applied -- the holder,
//! fenced, may still serve its final snapshot while the Lease names it. A
//! receive from that holder under way is aborted before the pool is read
//! for the answer, and every receive is held to the promise as it commits.
//! The successor promotes on its takeover's own answer only where it is
//! heard within a watchdog's interval of the question, and so applied
//! while every answer binds; a node agent started anew, which has
//! forgotten what it answered, receives nothing for that span from its
//! start. A copy asked again and again receives nothing of the holder
//! while the successors keep asking: they ask only while the Lease's own
//! conditions hold and no takeover was applied, at most once a watchdog's
//! interval for a question unanswered, and at once again after a refusal;
//! a round in which the newest copy hears every answer ends in its
//! takeover, after which no question names the former holder. The promise
//! keeps the copies from what the holder alone holds, which a takeover
//! passes over as rule 11 does a silent copy.
//!
//! **A Lease that names this machine is confirmed on the machines'
//! answers too**: before a restart, a takeover answered late or not at
//! all, or a handover to it is confirmed, the machines are asked -- about
//! no holder, as nobody may receive from one that is not serving -- and
//! the Lease is written again only where this copy is the newest. Where
//! another's is newer -- a takeover applied after its answers' promises
//! lapsed, behind a copy that received meanwhile, or behind the former
//! holder's own final snapshot, which a takeover passes over and a
//! confirmation weighs -- it is released: left to nobody, one generation
//! on, for the newest to take at once, as a Lease nobody held is taken.
//!
//! **Starting.** An agent that starts mounts nothing, and quiesces the
//! volume before anything else: a machine whose agent the watchdog killed,
//! its workload with it, keeps what it wrote since its last snapshot in a
//! snapshot of its own, so that the copy it becomes is never received over
//! writes nobody snapshotted (`zfs receive -F` is never needed: a tail a
//! holder never had is set aside, [`crate::copies`]). Then it reads the
//! Lease: one that names another makes it a copy; one that names it --
//! after a restart, a takeover whose answer was lost, or a handover to it
//! -- is confirmed by a compare-and-swap, on the machines' answers, before
//! anything is promoted.
//!
//! **Moments.** Every moment handed in is the boot clock's: a write's and a
//! question's are read before the request leaves, a read's after its
//! response arrived, so that a belief starts no later, and a record's age
//! and an answer's begin no earlier, than the truth.
//!
//! **Draining** ([`Agent::drain`]): the workload stopped, a final snapshot
//! taken and pulled by the target, and the Lease handed to it in one
//! compare-and-swap with the generation raised -- no expiry waited for, and
//! nothing lost. That the target holds the final snapshot is its answer to
//! a question the holder asks, as a successor asks the copies, while no
//! write of its own is out. The target sees the Lease name it and confirms
//! it as a starting agent does. A drain that does not reach the handover
//! within its bound starts the workload again where it was.

mod phases;

use std::collections::BTreeMap;
use std::time::Duration;

use crate::clock::Moment;
use crate::copies::Snapshot;
use crate::generation::{Generation, Transitions};
use crate::timing::Timing;
use phases::{confirmed, handed_or_pulled};

pub use phases::{Acquisition, Course, Drain, Held, Outstanding, Phase, Pull, Seen, State};

/// The Lease, as the agent read it or would write it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    holder: Option<String>,
    transitions: Transitions,
    version: String,
}

impl Record {
    /// The Lease as the API server answered it: its `holderIdentity` as
    /// the one client of the API reads it -- none where nobody holds it,
    /// an empty identity among them (`atomos_kubernetes::lease::Lease::holder`)
    /// -- its `leaseTransitions`, none where none was counted yet, and its
    /// `resourceVersion`.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] where the transitions are below nought, which the
    /// admission policy never lets them be, the version is empty, which
    /// the API server never answers, or the holder is an empty identity,
    /// which the one client of the API reads as nobody and so never hands
    /// on.
    pub fn read(
        holder_identity: Option<&str>,
        lease_transitions: Option<i32>,
        resource_version: &str,
    ) -> Result<Record, Unreadable> {
        let transitions = lease_transitions.unwrap_or(0);
        let transitions =
            Transitions::of_lease(transitions).ok_or(Unreadable::Transitions { transitions })?;
        if resource_version.is_empty() {
            return Err(Unreadable::Version);
        }
        if holder_identity == Some("") {
            return Err(Unreadable::Holder);
        }
        Ok(Record {
            holder: holder_identity.map(str::to_owned),
            transitions,
            version: resource_version.to_owned(),
        })
    }

    /// The machine that holds the volume, its `holderIdentity`; none
    /// before anybody held it.
    #[must_use]
    pub fn holder(&self) -> Option<&str> {
        self.holder.as_deref()
    }

    /// How often the holder changed, its `leaseTransitions`: the
    /// generation in the site, at most [`MOST_IN_SITE`](crate::generation::MOST_IN_SITE).
    #[must_use]
    pub fn transitions(&self) -> u32 {
        self.transitions.count()
    }

    /// Its `resourceVersion`, which a compare-and-swap names.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The generation it names at the site of token `site`.
    #[must_use]
    pub fn generation(&self, site: u32) -> Generation {
        Generation::of_lease(site, self.transitions)
    }

    /// Whether it names `machine`.
    fn names(&self, machine: &str) -> bool {
        self.holder() == Some(machine)
    }
}

/// Why what the node agent read is no reading of a volume's Lease or its
/// copies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// The Lease's `leaseTransitions` was below nought.
    #[error("the Lease's leaseTransitions is {transitions}, below nought")]
    Transitions {
        /// What it was.
        transitions: i32,
    },
    /// The Lease's `resourceVersion` was empty.
    #[error("the Lease's resourceVersion is empty")]
    Version,
    /// The Lease's holder was handed on as an empty identity, which the
    /// one client of the API reads as nobody.
    #[error("the Lease's holder is an empty identity, which is nobody's")]
    Holder,
    /// A machine answered a question about the copies twice.
    #[error("{machine} answered twice about its copy")]
    Twice {
        /// The machine.
        machine: String,
    },
}

/// What the node agent's watches hold of the volume: the Lease, and
/// Kubernetes' verdict on its holder's node -- at whatever age a watch
/// that stopped, or a cache a restart lists from, leaves them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct View {
    record: Record,
    holder_lost: bool,
}

impl View {
    /// The Lease as `record`, its holder's node declared lost by
    /// Kubernetes -- `NotReady` or unreachable, and the workload's
    /// toleration past -- where `holder_lost`.
    #[must_use]
    pub fn watched(record: Record, holder_lost: bool) -> View {
        View {
            record,
            holder_lost,
        }
    }

    /// The Lease.
    #[must_use]
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// Whether Kubernetes declared the holder's node lost.
    #[must_use]
    pub fn holder_lost(&self) -> bool {
        self.holder_lost
    }
}

/// The machines' answers to an agent's question about their copies
/// ([`Action::Survey`]): each machine that answered, once, with the newest
/// snapshot its copy holds -- its own word, read from its pool to answer,
/// never a watch's or a cache's. A machine that did not answer is not in
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Survey {
    copies: BTreeMap<String, Option<Snapshot>>,
}

impl Survey {
    /// The answers, each a machine and the newest snapshot its copy holds,
    /// none where it holds none.
    ///
    /// # Errors
    ///
    /// [`Unreadable::Twice`] where a machine answered twice.
    pub fn answered<'a>(
        answers: impl IntoIterator<Item = (&'a str, Option<Snapshot>)>,
    ) -> Result<Survey, Unreadable> {
        let mut copies = BTreeMap::new();
        for (machine, newest) in answers {
            if copies.insert(machine.to_owned(), newest).is_some() {
                return Err(Unreadable::Twice {
                    machine: machine.to_owned(),
                });
            }
        }
        Ok(Survey { copies })
    }

    /// The newest snapshot `machine` answered its copy holds; none where it
    /// holds none or did not answer.
    #[must_use]
    pub fn newest(&self, machine: &str) -> Option<Snapshot> {
        self.copies.get(machine).copied().flatten()
    }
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
    /// Ask every machine of the volume, this one among them, for the
    /// newest snapshot its copy holds, each to answer from its own pool;
    /// the moment it was asked at, read before the questions leave, is the
    /// one handed back with the answers ([`Agent::surveyed`]). Each machine
    /// answers through its own agent's [`Agent::answering`] first.
    Survey {
        /// The holder a takeover would take the volume from: every machine
        /// that answers promises to receive nothing of it for a while
        /// ([`Agent::receives_from`]). None for a drain's question, a
        /// confirmation's and a takeover of a Lease nobody held.
        from: Option<String>,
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
    /// Quiesce the volume: its datasets set read-only, and a snapshot taken
    /// where anything was written since the newest -- the fenced final
    /// snapshot. [`Agent::quiesced`] says when it is done.
    Quiesce,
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

/// Why an agent does not take a volume over, or does not confirm a Lease
/// that names it: the last is kept for the node agent to say
/// ([`Agent::refusal`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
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
    /// The Lease counts no further holder ([`MOST_IN_SITE`](crate::generation::MOST_IN_SITE)).
    #[error("the Lease has counted its most transitions")]
    Exhausted,
    /// This machine holds no copy.
    #[error("this machine holds no copy of the volume")]
    NoCopy,
    /// Another machine reports a newer copy.
    #[error("{machine} reports a newer copy")]
    NewerCopy {
        /// The machine.
        machine: String,
    },
    /// The answers to its question came later than a watchdog's interval
    /// after it asked, and were weighed for nothing.
    #[error("the machines' answers came too late to be weighed")]
    Unanswered,
}

/// The record `machine` would write to take over the volume `view`
/// describes, having seen its record unchanged for `unchanged`, where the
/// Lease's own conditions hold: the holder's node declared lost and the
/// record seen unchanged for the takeover wait -- neither for a Lease
/// nobody held, which the machine with the newest copy takes at once --
/// and a generation left to count.
fn waited_out(
    timing: &Timing,
    machine: &str,
    view: &View,
    unchanged: Duration,
) -> Result<Record, Refusal> {
    if let Some(holder) = view.record.holder() {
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
    let Some(transitions) = view.record.transitions.next() else {
        return Err(Refusal::Exhausted);
    };
    Ok(Record {
        holder: Some(machine.to_owned()),
        transitions,
        version: view.record.version.clone(),
    })
}

/// Whether `machine`'s copy is as new as every copy `survey` holds, the
/// copy of `holder` -- the machine taken over, whose copy is the volume --
/// aside.
fn newest_copy(machine: &str, holder: Option<&str>, survey: &Survey) -> Result<(), Refusal> {
    let mine = survey.newest(machine).ok_or(Refusal::NoCopy)?;
    match survey.copies.iter().find(|&(other, newest)| {
        Some(other.as_str()) != holder && newest.is_some_and(|newest| newest > mine)
    }) {
        Some((newer, _)) => Err(Refusal::NewerCopy {
            machine: newer.clone(),
        }),
        None => Ok(()),
    }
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

/// The agent of one volume on one machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Agent {
    machine: String,
    site: u32,
    timing: Timing,
    state: State,
    /// When it started: it receives nothing for a promise's span from then.
    started: Option<Moment>,
    /// The holders its answers named, each with the moment of its last
    /// answer naming it.
    promised: BTreeMap<String, Moment>,
}

impl Agent {
    /// An agent of `machine` at the site of token `site`, holding the Lease
    /// by `timing`; it starts as [`State::Starting`].
    #[must_use]
    pub fn new(machine: &str, site: u32, timing: Timing) -> Agent {
        Agent {
            machine: machine.to_owned(),
            site,
            timing,
            state: State::Starting,
            started: None,
            promised: BTreeMap::new(),
        }
    }

    /// Why it last did not take the volume over, or confirm a Lease that
    /// names it: kept by the phases of a copy and an acquisition; none
    /// once it holds the volume, and before it was refused anything.
    #[must_use]
    pub fn refusal(&self) -> Option<&Refusal> {
        match &self.state {
            State::Copy { refused, .. }
            | State::Surveying { refused, .. }
            | State::Confirming { refused, .. }
            | State::Acquiring { refused, .. } => refused.as_ref(),
            State::Starting | State::Quiescing | State::Holding(_) | State::Fencing { .. } => None,
        }
    }

    /// The node agent answers a question about the volume's copies at
    /// `now` -- read before it reads its pool for the answer -- whose
    /// takeover would take the volume from `from`.
    ///
    /// The answer is a promise, as a vote is in Raft: the copy receives
    /// nothing of `from` until [`Timing::promise`] after it, so that the
    /// copy it answered is still its newest when the takeover weighed on it
    /// is applied ([`Agent::receives_from`]). A receive from `from` under
    /// way is aborted before the pool is read for the answer, so that none
    /// that began earlier lands after it. A question that names no holder
    /// binds nothing.
    pub fn answering(&mut self, from: Option<&str>, now: Moment) {
        let span = self.timing.promise();
        self.promised.retain(|_, at| now.since(*at) < span);
        if let Some(from) = from {
            let at = self.promised.entry(from.to_owned()).or_insert(now);
            *at = (*at).max(now);
        }
    }

    /// Whether the copy may receive snapshots from `source` at `now`: not
    /// before the agent started, nor within [`Timing::promise`] of its
    /// start -- a node agent started anew has forgotten the answers it gave
    /// -- nor of its last answer that named `source`. A receive is held to
    /// it as it begins and again as it commits, at the moment it would.
    #[must_use]
    pub fn receives_from(&self, source: &str, now: Moment) -> bool {
        let span = self.timing.promise();
        let bound = |at: Moment| now.since(at) < span;
        self.started.is_some_and(|started| !bound(started))
            && !self.promised.get(source).is_some_and(|&at| bound(at))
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

    /// Whether answers to a question asked at `asked` are heard in time at
    /// `now`: within a watchdog's interval -- an answer heard later tells
    /// of a machine frozen or an agent hung in between, and of copies that
    /// may have changed since, and is weighed for nothing.
    fn in_time(&self, asked: Moment, now: Moment) -> bool {
        now.since(asked) < self.timing.watchdog()
    }

    /// One turn of the machine: `step` consumes the phase and gives the
    /// next with what the turn answers, so that no phase is cloned and
    /// written back.
    fn turn<T>(&mut self, step: impl FnOnce(&Agent, State) -> (State, T)) -> T {
        let state = std::mem::replace(&mut self.state, State::Starting);
        let (next, answer) = step(self, state);
        self.state = next;
        answer
    }

    /// The node agent's watches held `view` at `now`.
    ///
    /// The node agent hands its view in at every tick, whether the watches
    /// delivered anything new or not: the takeover's wait, and a question
    /// asked again whose answers did not come in time, run on it.
    pub fn observed(&mut self, view: &View, now: Moment) -> Vec<Action> {
        if self.state == State::Starting {
            self.started = Some(now);
        }
        self.turn(|agent, state| agent.observe(state, view, now))
    }

    /// The phase after `state` read `view` at `now`, and what it asks.
    fn observe(&self, state: State, view: &View, now: Moment) -> (State, Vec<Action>) {
        let record = &view.record;
        let mine = record.names(&self.machine);
        match state {
            State::Starting => (State::Quiescing, vec![Action::Quiesce]),
            // Its question about the Lease that names it still out.
            State::Confirming {
                record: asked_about,
                asked,
                refused,
            } if mine && asked_about == *record && self.in_time(asked, now) => (
                State::Confirming {
                    record: asked_about,
                    asked,
                    refused,
                },
                Vec::new(),
            ),
            // A restart, a takeover answered late or not at all, or a
            // handover to this machine: the machines asked before the Lease
            // is confirmed, and anything promoted.
            State::Copy { refused, .. }
            | State::Surveying { refused, .. }
            | State::Confirming { refused, .. }
                if mine =>
            {
                (
                    State::Confirming {
                        record: record.clone(),
                        asked: now,
                        refused,
                    },
                    vec![Action::Survey { from: None }],
                )
            }
            State::Copy { seen, refused } => self.watched(seen, None, refused, view, now),
            State::Surveying {
                seen,
                takeover,
                asked,
                refused,
                ..
            } => self.watched(Some(seen), Some((takeover, asked)), refused, view, now),
            State::Confirming { refused, .. } => self.watched(None, None, refused, view, now),
            State::Holding(held) => {
                held.observed(&self.machine, record, self.timing.watchdog(), now)
            }
            state @ (State::Quiescing | State::Acquiring { .. } | State::Fencing { .. }) => {
                (state, Vec::new())
            }
        }
    }

    /// A copy that last saw `seen`, with the takeover `out` it asked the
    /// machines about and when, read a record that names another or
    /// nobody: the record's age by this agent's clock, and where the Lease
    /// lets it take over, the machines asked for their copies -- once for a
    /// record, while their answers can still come in time.
    fn watched(
        &self,
        seen: Option<Seen>,
        out: Option<(Record, Moment)>,
        refused: Option<Refusal>,
        view: &View,
        now: Moment,
    ) -> (State, Vec<Action>) {
        let record = &view.record;
        let since = seen
            .filter(|seen| seen.version == record.version)
            .map_or(now, |seen| seen.since);
        let seen = Seen {
            version: record.version.clone(),
            since,
        };
        let takeover = match waited_out(&self.timing, &self.machine, view, now.since(since)) {
            Ok(takeover) => takeover,
            Err(refusal) => {
                return (
                    State::Copy {
                        seen: Some(seen),
                        refused: Some(refusal),
                    },
                    Vec::new(),
                );
            }
        };
        // The question already out about this takeover, while its answers
        // can still come in time.
        let awaited = out
            .filter(|(out, asked)| *out == takeover && self.in_time(*asked, now))
            .map(|(_, asked)| asked);
        let actions = match awaited {
            Some(_) => Vec::new(),
            None => vec![Action::Survey {
                from: record.holder.clone(),
            }],
        };
        let surveying = State::Surveying {
            seen,
            from: record.holder.clone(),
            takeover,
            asked: awaited.unwrap_or(now),
            refused,
        };
        (surveying, actions)
    }

    /// The machines answered `survey` to the question asked at `asked`,
    /// heard at `now`.
    ///
    /// Only the answers to the question awaited count, and only where they
    /// are heard in time. A copy that may take over writes its takeover on
    /// them where its copy is the newest they report, and watches on
    /// otherwise; an agent the Lease names confirms it where its copy is
    /// the newest, and releases it where another's is newer, for the newest
    /// to take at once; a draining holder hands the volume over where the
    /// target answers that it holds the final snapshot.
    pub fn surveyed(&mut self, asked: Moment, survey: &Survey, now: Moment) -> Vec<Action> {
        let in_time = self.in_time(asked, now);
        let weighed = |agent: &Agent, from: Option<&str>| {
            if in_time {
                newest_copy(&agent.machine, from, survey)
            } else {
                Err(Refusal::Unanswered)
            }
        };
        self.turn(|agent, state| match state {
            State::Surveying {
                seen,
                from,
                takeover,
                asked: awaited,
                refused,
            } if awaited == asked => match weighed(agent, from.as_deref()) {
                Ok(()) => (
                    State::Acquiring {
                        sent: now,
                        expected: takeover.version.clone(),
                        kind: Acquisition::Takeover { asked },
                        refused,
                    },
                    vec![Action::Write {
                        expected: takeover.version.clone(),
                        record: takeover,
                    }],
                ),
                Err(refusal) => (
                    State::Copy {
                        seen: Some(seen),
                        refused: Some(refusal),
                    },
                    Vec::new(),
                ),
            },
            State::Confirming {
                record,
                asked: awaited,
                refused,
            } if awaited == asked => confirmed(record, weighed(agent, None), refused, now),
            State::Holding(mut held) => {
                let actions = handed_or_pulled(&mut held, asked, in_time, survey, now);
                (State::Holding(held), actions)
            }
            state => (state, Vec::new()),
        })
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
    /// anew where the Lease still names it. A takeover is promoted on its
    /// own answer only where it is heard within a watchdog's interval of
    /// its question: applied, then, while every answer weighed still binds
    /// its machine; one heard later is confirmed as a restart is, the
    /// machines asked anew. A release promotes nothing.
    pub fn answered(&mut self, sent: Moment, answer: &Answer, now: Moment) -> Vec<Action> {
        let names_me = matches!(answer, Answer::Written(record) if record.names(&self.machine));
        let believed = self.timing.holds(self.timing.belief_end(sent), now);
        self.turn(|agent, state| match state {
            State::Acquiring {
                sent: acquiring,
                expected,
                kind,
                refused,
            } if acquiring == sent => {
                let promotes = match kind {
                    Acquisition::Takeover { asked } => agent.in_time(asked, now),
                    Acquisition::Confirmation => true,
                    Acquisition::Release => false,
                };
                match answer {
                    Answer::Written(record)
                        if promotes && names_me && believed && record.version != expected =>
                    {
                        let generation = record.generation(agent.site);
                        let held = Held {
                            generation,
                            version: Some(record.version.clone()),
                            belief_end: agent.timing.belief_end(sent),
                            last_sent: sent,
                            course: Course::Serving { renewal: None },
                        };
                        (State::Holding(held), vec![Action::Promote { generation }])
                    }
                    Answer::Written(_) | Answer::Conflict | Answer::Lost => (
                        State::Copy {
                            seen: None,
                            refused,
                        },
                        Vec::new(),
                    ),
                }
            }
            State::Holding(held)
                if held
                    .course
                    .write()
                    .is_some_and(|outstanding| outstanding.sent == sent) =>
            {
                held.answered(agent.timing.belief_end(sent), answer, names_me)
            }
            state => (state, Vec::new()),
        })
    }

    /// Time passed: it is `now`.
    ///
    /// The node agent calls it at every renewal's time and at the belief's
    /// end ([`Held::belief_end`]), each on a timer of `CLOCK_BOOTTIME`, and
    /// between them at least twice a watchdog's interval, as
    /// `sd_watchdog_enabled(3)` asks: the holder's margin covers the
    /// workload's stop, not a tick that came late.
    pub fn tick(&mut self, now: Moment) -> Vec<Action> {
        if self.state == State::Starting {
            self.started = Some(now);
        }
        self.turn(|agent, state| match state {
            State::Starting => (State::Quiescing, vec![Action::Quiesce, Action::Ping]),
            // The workload being killed: the watchdog's deadline, a
            // watchdog's time after a ping that left a watchdog's time of
            // belief, is the backstop of a fence that hangs.
            State::Fencing { generation } => (State::Fencing { generation }, Vec::new()),
            State::Holding(held) => held.tick(&agent.machine, &agent.timing, now),
            state => (state, vec![Action::Ping]),
        })
    }

    /// The quiescing asked for is done: the datasets read-only, the final
    /// snapshot taken where anything was written. The agent is a copy from
    /// now.
    pub fn quiesced(&mut self) {
        self.turn(|_, state| match state {
            State::Quiescing => (
                State::Copy {
                    seen: None,
                    refused: None,
                },
                (),
            ),
            state => (state, ()),
        });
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
        self.turn(|_, state| match state {
            State::Holding(held) => match held.course {
                Course::Serving { renewal } => {
                    let drain = Drain {
                        target: target.to_owned(),
                        phase: Phase::Stopping { renewal },
                        since: now,
                        within,
                    };
                    let course = Course::Draining(drain);
                    (
                        State::Holding(Held { course, ..held }),
                        Ok(vec![Action::Stop]),
                    )
                }
                Course::Draining(drain) => {
                    let refused = Undrainable::Draining {
                        target: drain.target.clone(),
                    };
                    let course = Course::Draining(drain);
                    (State::Holding(Held { course, ..held }), Err(refused))
                }
            },
            state => (state, Err(Undrainable::NotHolding)),
        })
    }

    /// The workload stopped: a drain's, or a fence's -- which quiesces the
    /// volume next.
    pub fn stopped(&mut self) -> Vec<Action> {
        self.turn(|_, state| match state {
            State::Fencing { .. } => (State::Quiescing, vec![Action::Quiesce]),
            State::Holding(mut held) => {
                let actions = match &mut held.course {
                    Course::Draining(drain) => match &mut drain.phase {
                        Phase::Stopping { renewal } => {
                            let renewal = renewal.take();
                            drain.phase = Phase::Snapshotting { renewal };
                            vec![Action::Snapshot]
                        }
                        _ => Vec::new(),
                    },
                    Course::Serving { .. } => Vec::new(),
                };
                (State::Holding(held), actions)
            }
            state => (state, Vec::new()),
        })
    }

    /// The drain's final snapshot is `snapshot`.
    pub fn snapshotted(&mut self, snapshot: Snapshot) -> Vec<Action> {
        self.turn(|_, state| match state {
            State::Holding(mut held) => {
                let actions = match &mut held.course {
                    Course::Draining(drain) => match &mut drain.phase {
                        Phase::Snapshotting { renewal } => {
                            let renewal = renewal.take();
                            drain.phase = Phase::Pulling(Pull {
                                last: snapshot,
                                renewal,
                                asked: None,
                            });
                            vec![Action::Pull {
                                target: drain.target.clone(),
                                snapshot,
                            }]
                        }
                        _ => Vec::new(),
                    },
                    Course::Serving { .. } => Vec::new(),
                };
                (State::Holding(held), actions)
            }
            state => (state, Vec::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Acquisition, Action, Agent, Answer, Course, Drain, Held, Outstanding, Phase, Pull, Record,
        Refusal, State, Survey, Undrainable, Unreadable, View, newest_copy, waited_out,
    };
    use crate::clock::Moment;
    use crate::copies::Snapshot;
    use crate::generation::{Generation, MOST_IN_SITE, Transitions};
    use crate::timing::Timing;

    /// The moment `seconds` after the boot.
    fn at(seconds: u64) -> Moment {
        Moment::since_boot(Duration::from_secs(seconds))
    }

    /// Generation `in_site` at the first site.
    fn generation(in_site: u32) -> Generation {
        Generation::of_lease(0, Transitions::new(in_site).expect("a Lease counts so far"))
    }

    /// A record naming `holder` at `transitions`, of version `version`.
    fn record(holder: Option<&str>, transitions: i32, version: &str) -> Record {
        Record::read(holder, Some(transitions), version).expect("a Lease")
    }

    /// Snapshot `sequence` of generation `in_site`.
    fn snapshot(in_site: u32, sequence: u64) -> Snapshot {
        Snapshot::read(generation(in_site), sequence, sequence).expect("a snapshot")
    }

    /// The machines' answers, each once.
    fn survey(answers: &[(&str, Option<Snapshot>)]) -> Survey {
        Survey::answered(answers.iter().copied()).expect("each machine once")
    }

    /// What an agent does to ask the machines for their copies, about a
    /// takeover from `from`, where one is named.
    fn asks(from: Option<&str>) -> Vec<Action> {
        vec![Action::Survey {
            from: from.map(str::to_owned),
        }]
    }

    /// The Lease held by `a` at generation 1, its node lost or not.
    fn held_by_a(lost: bool) -> View {
        View::watched(record(Some("a"), 1, "10"), lost)
    }

    /// An agent of `machine` that started and quiesced its volume: a copy.
    fn agent(machine: &str) -> Agent {
        let mut agent = Agent::new(machine, 0, Timing::STANDARD);
        assert_eq!(agent.tick(at(1)), vec![Action::Quiesce, Action::Ping]);
        agent.quiesced();
        assert_eq!(
            agent.state(),
            &State::Copy {
                seen: None,
                refused: None
            }
        );
        agent
    }

    /// An agent of `machine` that read `view`, which names it, at `now`,
    /// asked the machines, heard its copy is the newest and wrote its
    /// confirmation.
    fn confirming(machine: &str, view: &View, now: Moment) -> Agent {
        let mut agent = agent(machine);
        assert_eq!(agent.observed(view, now), asks(None));
        assert_eq!(
            agent.surveyed(now, &survey(&[(machine, Some(snapshot(1, 5)))]), now),
            vec![Action::Write {
                expected: view.record().version().to_owned(),
                record: view.record().clone()
            }]
        );
        agent
    }

    /// An agent of `a` that took the volume over at 100 s, nobody holding
    /// it, at generation 2 with the Lease's version `v2`.
    fn holding_a() -> Agent {
        let mut agent = agent("a");
        let view = View::watched(record(None, 1, "v1"), false);
        assert_eq!(agent.observed(&view, at(100)), asks(None));
        assert_eq!(
            agent.surveyed(at(100), &survey(&[("a", Some(snapshot(1, 5)))]), at(100)),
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
                generation: generation(2)
            }]
        );
        agent
    }

    /// A holder `a` draining to `b` within `within` from 101 s: the
    /// workload stopped, the final snapshot (2, 6) taken and asked of `b`.
    fn draining_a(within: Duration) -> Agent {
        let mut a = holding_a();
        assert_eq!(a.drain("b", within, at(101)), Ok(vec![Action::Stop]));
        assert_eq!(a.stopped(), vec![Action::Snapshot]);
        assert_eq!(
            a.snapshotted(snapshot(2, 6)),
            vec![Action::Pull {
                target: "b".to_owned(),
                snapshot: snapshot(2, 6)
            }]
        );
        a
    }

    /// `a`'s own record at generation 2, of version `version`.
    fn own(version: &str) -> View {
        View::watched(record(Some("a"), 2, version), false)
    }

    /// Both halves of the takeover's judgement, in the agent's order: the
    /// Lease's own conditions, then the copies' answers.
    fn may_take_over(
        timing: &Timing,
        machine: &str,
        view: &View,
        unchanged: Duration,
        survey: &Survey,
    ) -> Result<Record, Refusal> {
        let takeover = waited_out(timing, machine, view, unchanged)?;
        newest_copy(machine, view.record().holder(), survey)?;
        Ok(takeover)
    }

    /// Verifies: REQ-REPLICATION-5. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_lease_is_read_as_client_go_reads_it_and_never_below_nought() {
        let read = Record::read(Some("a"), Some(3), "17").expect("a Lease");
        assert_eq!(
            (read.holder(), read.transitions(), read.version()),
            (Some("a"), 3, "17")
        );
        assert_eq!(
            read.generation(4),
            Generation::of_lease(4, Transitions::new(3).expect("a Lease counts so far"))
        );
        // Nobody's, and transitions never counted are nought; an empty
        // identity is nobody's as the API's one client reads it, never a
        // holder handed on.
        let released = Record::read(None, None, "1").expect("a Lease");
        assert_eq!((released.holder(), released.transitions()), (None, 0));
        assert_eq!(
            Record::read(Some(""), None, "1").map(|read| read.transitions()),
            Err(Unreadable::Holder)
        );
        assert_eq!(
            Record::read(None, Some(i32::MAX), "1").map(|read| read.transitions()),
            Ok(MOST_IN_SITE)
        );
        let refused = Record::read(Some("a"), Some(-1), "1").expect_err("refused");
        assert_eq!(refused, Unreadable::Transitions { transitions: -1 });
        assert_eq!(
            refused.to_string(),
            "the Lease's leaseTransitions is -1, below nought"
        );
        let refused = Record::read(Some("a"), Some(0), "").expect_err("refused");
        assert_eq!(refused, Unreadable::Version);
        assert_eq!(refused.to_string(), "the Lease's resourceVersion is empty");
    }

    /// Verifies: REQ-REPLICATION-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_answers_once_and_one_that_did_not_answer_reports_nothing() {
        let answers = survey(&[("b", Some(snapshot(1, 5))), ("c", None)]);
        assert_eq!(answers.newest("b"), Some(snapshot(1, 5)));
        assert_eq!(answers.newest("c"), None);
        assert_eq!(answers.newest("d"), None);
        let refused =
            Survey::answered([("b", None), ("b", Some(snapshot(1, 5)))]).expect_err("refused");
        assert_eq!(
            refused,
            Unreadable::Twice {
                machine: "b".to_owned()
            }
        );
        assert_eq!(refused.to_string(), "b answered twice about its copy");
        let watched = held_by_a(true);
        assert_eq!(watched.record(), &record(Some("a"), 1, "10"));
        assert!(watched.holder_lost());
    }

    /// Verifies: REQ-REPLICATION-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_holder_whose_node_is_not_lost_is_never_taken_over() {
        let answers = survey(&[("b", Some(snapshot(1, 5)))]);
        let refused = may_take_over(
            &Timing::STANDARD,
            "b",
            &held_by_a(false),
            Duration::from_secs(3_600),
            &answers,
        )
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

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_takeover_waits_the_lease_out_with_its_drift_and_margin() {
        let view = held_by_a(true);
        let answers = survey(&[("b", Some(snapshot(1, 5)))]);
        let wait = Timing::STANDARD.takeover_wait();
        let refused = may_take_over(
            &Timing::STANDARD,
            "b",
            &view,
            wait.checked_sub(Duration::from_nanos(1))
                .expect("longer than a nanosecond"),
            &answers,
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the Lease was seen unchanged for 16.014999999s of the 16.015s a takeover waits"
        );
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &view, wait, &answers),
            Ok(record(Some("b"), 2, "10"))
        );
    }

    /// Verifies: REQ-REPLICATION-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn only_the_newest_copy_takes_over_and_never_without_one() {
        let wait = Timing::STANDARD.takeover_wait();
        let view = held_by_a(true);
        let with = |answers: &[(&str, Option<Snapshot>)]| {
            may_take_over(&Timing::STANDARD, "b", &view, wait, &survey(answers))
        };
        let refused =
            with(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 6)))]).expect_err("refused");
        assert_eq!(
            refused,
            Refusal::NewerCopy {
                machine: "c".to_owned()
            }
        );
        assert_eq!(refused.to_string(), "c reports a newer copy");
        let refused = with(&[("b", None), ("c", Some(snapshot(1, 6)))]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "this machine holds no copy of the volume"
        );
        // Its own answer missing is no copy either.
        assert_eq!(with(&[("c", Some(snapshot(1, 6)))]), Err(Refusal::NoCopy));
        // An equal copy elsewhere does not stop it, a machine without one
        // neither, nor the holder's own report.
        assert_eq!(
            with(&[
                ("a", Some(snapshot(1, 9))),
                ("b", Some(snapshot(1, 6))),
                ("c", Some(snapshot(1, 6))),
                ("d", None),
            ]),
            Ok(record(Some("b"), 2, "10"))
        );
    }

    /// Verifies: REQ-REPLICATION-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_lease_nobody_held_is_taken_at_once_and_a_spent_one_never() {
        let answers = survey(&[("b", Some(snapshot(0, 1)))]);
        let nobody = View::watched(record(None, 0, "1"), false);
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &nobody, Duration::ZERO, &answers),
            Ok(record(Some("b"), 1, "1"))
        );
        let one_short = View::watched(record(None, i32::MAX - 1, "1"), false);
        assert_eq!(
            may_take_over(&Timing::STANDARD, "b", &one_short, Duration::ZERO, &answers),
            Ok(record(Some("b"), i32::MAX, "1"))
        );
        let spent = View::watched(record(None, i32::MAX, "1"), false);
        let refused = may_take_over(&Timing::STANDARD, "b", &spent, Duration::ZERO, &answers)
            .expect_err("refused");
        assert_eq!(refused, Refusal::Exhausted);
        assert_eq!(
            refused.to_string(),
            "the Lease has counted its most transitions"
        );
        // A spent Lease asks no machine for its copy.
        let mut b = agent("b");
        assert_eq!(b.observed(&spent, at(5)), Vec::new());
    }

    /// Verifies: REQ-REPLICATION-9. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_new_agent_starts_holding_nothing() {
        let agent = Agent::new("a", 0, Timing::STANDARD);
        assert_eq!(agent.machine(), "a");
        assert_eq!(agent.state(), &State::Starting);
        assert_eq!(agent.holds(), None);
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_copy_takes_over_only_after_it_saw_the_record_unchanged_long_enough() {
        let mut b = agent("b");
        let view = held_by_a(true);
        assert_eq!(b.observed(&view, at(100)), Vec::new());
        assert_eq!(b.observed(&view, at(116)), Vec::new());
        // A renewal moves the record on: the wait starts again.
        let renewed = View::watched(record(Some("a"), 1, "11"), true);
        assert_eq!(b.observed(&renewed, at(117)), Vec::new());
        assert_eq!(b.observed(&renewed, at(133)), Vec::new());
        // The wait met, it asks the machines for their copies.
        assert_eq!(b.observed(&renewed, at(134)), asks(Some("a")));
        assert!(matches!(
            b.state(),
            State::Surveying { asked, from: Some(from), .. } if *asked == at(134) && from == "a"
        ));
        // Asked once while the answers can still come in time.
        assert_eq!(b.observed(&renewed, at(135)), Vec::new());
        assert_eq!(b.tick(at(135)), vec![Action::Ping]);
        assert_eq!(
            b.surveyed(
                at(134),
                &survey(&[("b", Some(snapshot(1, 5))), ("c", None)]),
                at(135)
            ),
            vec![Action::Write {
                expected: "11".to_owned(),
                record: record(Some("b"), 2, "11")
            }]
        );
        assert!(matches!(
            b.state(),
            State::Acquiring {
                sent,
                expected,
                kind: Acquisition::Takeover { asked },
                ..
            } if *sent == at(135) && expected == "11" && *asked == at(134)
        ));
        // Nothing read while the answer is awaited changes anything.
        assert_eq!(b.observed(&renewed, at(135)), Vec::new());
        assert_eq!(
            b.answered(
                at(135),
                &Answer::Written(record(Some("b"), 2, "12")),
                at(135)
            ),
            vec![Action::Promote {
                generation: generation(2)
            }]
        );
        assert_eq!(b.holds(), Some(generation(2)));
    }

    /// Verifies: REQ-REPLICATION-3. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_takeover_weighs_only_the_answers_to_its_own_question_heard_in_time() {
        let view = held_by_a(true);
        let wait = Timing::STANDARD.takeover_wait();
        let met = at(100).later_by(wait);
        let waited = || {
            let mut b = agent("b");
            assert_eq!(b.observed(&view, at(100)), Vec::new());
            assert_eq!(b.observed(&view, met), asks(Some("a")));
            b
        };
        let older = survey(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 4)))]);
        // A newer copy answered: no takeover, and the wait it met is kept.
        let mut b = waited();
        let newer = survey(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 6)))]);
        assert_eq!(b.surveyed(met, &newer, met), Vec::new());
        assert!(matches!(
            b.state(),
            State::Copy { seen: Some(seen), .. } if seen.since == at(100)
        ));
        // Its next look asks again.
        let next = met.later_by(Duration::from_secs(1));
        assert_eq!(b.observed(&view, next), asks(Some("a")));
        assert_eq!(b.surveyed(next, &older, next).len(), 1);
        // Answers to another question are none of this one's.
        let mut b = waited();
        assert_eq!(b.surveyed(at(100), &older, met), Vec::new());
        assert!(matches!(b.state(), State::Surveying { .. }));
        // Answers heard a watchdog's interval after the question weigh
        // nothing; heard just before it, they do.
        let late = met.later_by(Timing::STANDARD.watchdog());
        let mut b = waited();
        assert_eq!(b.surveyed(met, &older, late), Vec::new());
        assert!(matches!(b.state(), State::Copy { seen: Some(_), .. }));
        let mut b = waited();
        let last = Moment::since_boot(
            late.uptime()
                .checked_sub(Duration::from_nanos(1))
                .expect("after the boot"),
        );
        assert_eq!(b.surveyed(met, &older, last).len(), 1);
        // A question whose answers can no longer come in time is asked
        // again.
        let mut b = waited();
        assert_eq!(b.observed(&view, last), Vec::new());
        assert_eq!(b.observed(&view, late), asks(Some("a")));
        // A renewal read while the answers are awaited: the question is
        // moot, and its answers write nothing.
        let mut b = waited();
        let renewed = View::watched(record(Some("a"), 1, "11"), true);
        assert_eq!(b.observed(&renewed, met), Vec::new());
        assert_eq!(b.surveyed(met, &older, met), Vec::new());
        assert!(matches!(b.state(), State::Copy { seen: Some(seen), .. } if seen.version == "11"));
    }

    /// Verifies: REQ-REPLICATION-1. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_takeover_answered_otherwise_leaves_a_copy() {
        for answer in [
            Answer::Conflict,
            Answer::Lost,
            Answer::Written(record(Some("c"), 2, "12")),
        ] {
            let mut b = agent("b");
            let view = View::watched(record(None, 1, "1"), false);
            assert_eq!(b.observed(&view, at(10)), asks(None));
            assert_eq!(
                b.surveyed(at(10), &survey(&[("b", Some(snapshot(1, 5)))]), at(10))
                    .len(),
                1
            );
            // An answer to another write is not this one's.
            assert_eq!(b.answered(at(9), &answer, at(9)), Vec::new());
            assert_eq!(b.answered(at(10), &answer, at(10)), Vec::new());
            assert!(matches!(b.state(), State::Copy { seen: None, .. }));
        }
    }

    /// Verifies: REQ-REPLICATION-1. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_starting_agent_named_by_the_lease_confirms_it_before_it_promotes() {
        let mut a = agent("a");
        let view = held_by_a(false);
        // The machines asked first, about no takeover: nobody promises.
        assert_eq!(a.observed(&view, at(5)), asks(None));
        assert!(matches!(a.state(), State::Confirming { asked, .. } if *asked == at(5)));
        // Asked once while the answers can still come in time.
        assert_eq!(a.observed(&view, at(6)), Vec::new());
        assert_eq!(
            a.surveyed(at(5), &survey(&[("a", Some(snapshot(1, 5)))]), at(6)),
            vec![Action::Write {
                expected: "10".to_owned(),
                record: record(Some("a"), 1, "10")
            }]
        );
        assert_eq!(a.holds(), None);
        assert_eq!(
            a.answered(at(6), &Answer::Written(record(Some("a"), 1, "11")), at(6)),
            vec![Action::Promote {
                generation: generation(1)
            }]
        );
        // So does one asking for the copies when the Lease turns out to name
        // it -- a takeover whose answer was lost.
        let mut b = agent("b");
        assert_eq!(
            b.observed(&View::watched(record(None, 1, "1"), false), at(5)),
            asks(None)
        );
        let named = View::watched(record(Some("b"), 2, "2"), false);
        assert_eq!(b.observed(&named, at(6)), asks(None));
        assert!(matches!(b.state(), State::Confirming { asked, .. } if *asked == at(6)));
        // A confirmation's question whose answers can no longer come in
        // time is asked again; answers heard late confirm nothing.
        let late = at(6).later_by(Timing::STANDARD.watchdog());
        let own = survey(&[("b", Some(snapshot(1, 5)))]);
        assert_eq!(b.surveyed(at(6), &own, late), Vec::new());
        assert_eq!(b.refusal(), Some(&Refusal::Unanswered));
        assert!(matches!(b.state(), State::Copy { seen: None, .. }));
        assert_eq!(b.observed(&named, late), asks(None));
        // Confirming anew, the copy's last refusal stands.
        assert!(matches!(b.state(), State::Confirming { .. }));
        assert_eq!(b.refusal(), Some(&Refusal::Unanswered));
        let later = late.later_by(Timing::STANDARD.watchdog());
        assert_eq!(b.observed(&named, later), asks(None));
        // A record that names another while the question is out is watched.
        assert_eq!(b.observed(&held_by_a(false), later), Vec::new());
        assert!(matches!(b.state(), State::Copy { seen: Some(_), .. }));
    }

    /// Verifies: REQ-REPLICATION-1. Technique: boundary, fault-injection. Oracle: specification.
    #[test]
    fn a_confirmation_answered_after_its_belief_ended_promotes_nothing() {
        let view = held_by_a(false);
        let mut a = confirming("a", &view, at(5));
        // Frozen between the write and its answer, past the belief it bought.
        let late = at(5).later_by(Timing::STANDARD.belief());
        assert_eq!(
            a.answered(at(5), &Answer::Written(record(Some("a"), 1, "11")), late),
            Vec::new()
        );
        assert!(matches!(a.state(), State::Copy { seen: None, .. }));
        assert_eq!(a.holds(), None);
        // Less than a watchdog's interval of belief left: nothing promoted;
        // exactly that much: promoted.
        let last = Timing::STANDARD
            .belief_end(at(5))
            .uptime()
            .checked_sub(Timing::STANDARD.watchdog())
            .map(Moment::since_boot)
            .expect("a belief longer than the watchdog");
        let written = Answer::Written(record(Some("a"), 1, "11"));
        let mut a = confirming("a", &view, at(5));
        assert_eq!(
            a.answered(at(5), &written, last.later_by(Duration::from_nanos(1))),
            Vec::new()
        );
        let mut a = confirming("a", &view, at(5));
        assert_eq!(a.answered(at(5), &written, last).len(), 1);
    }

    /// Verifies: REQ-REPLICATION-9. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_starting_agent_quiesces_its_volume_before_anything_else() {
        let mut b = Agent::new("b", 0, Timing::STANDARD);
        let view = held_by_a(true);
        assert_eq!(b.observed(&view, at(5)), vec![Action::Quiesce]);
        assert_eq!(b.state(), &State::Quiescing);
        // Nothing read counts while it quiesces, but its watchdog is pinged.
        assert_eq!(b.observed(&view, at(6)), Vec::new());
        assert_eq!(b.tick(at(6)), vec![Action::Ping]);
        assert_eq!(b.stopped(), Vec::new());
        assert_eq!(b.surveyed(at(6), &Survey::default(), at(6)), Vec::new());
        b.quiesced();
        assert!(matches!(b.state(), State::Copy { seen: None, .. }));
        b.quiesced();
        assert!(matches!(b.state(), State::Copy { seen: None, .. }));
    }

    /// Verifies: REQ-REPLICATION-2. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_quiesced_agent_named_by_nobody_becomes_a_copy_and_waits() {
        let mut b = agent("b");
        assert_eq!(b.observed(&held_by_a(true), at(5)), Vec::new());
        assert!(matches!(b.state(), State::Copy { seen: Some(seen), .. } if seen.since == at(5)));
        assert_eq!(b.tick(at(6)), vec![Action::Ping]);
        assert_eq!(b.answered(at(6), &Answer::Lost, at(6)), Vec::new());
        assert_eq!(b.surveyed(at(6), &Survey::default(), at(6)), Vec::new());
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-8. Technique: state-transition, boundary. Oracle: specification.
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
                generation: generation(2),
                version: Some("v3".to_owned()),
                belief_end: Timing::STANDARD.belief_end(at(105)),
                last_sent: at(105),
                course: Course::Serving { renewal: None },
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
        let generation = generation(2);
        assert_eq!(a.tick(at(117)), vec![Action::Fence { generation }]);
        assert_eq!(a.state(), &State::Fencing { generation });
        // No ping until the workload is stopped; then the quiescing, pinged.
        assert_eq!(a.tick(at(118)), Vec::new());
        assert_eq!(a.observed(&held_by_a(false), at(118)), Vec::new());
        assert_eq!(a.stopped(), vec![Action::Quiesce]);
        assert_eq!(a.tick(at(118)), vec![Action::Ping]);
        a.quiesced();
        assert_eq!(
            a.state(),
            &State::Copy {
                seen: None,
                refused: None
            }
        );
    }

    /// Verifies: REQ-REPLICATION-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_holder_ignores_a_stale_read_of_an_older_generation() {
        let mut a = holding_a();
        for stale in [record(Some("a"), 1, "v1"), record(Some("c"), 1, "v0")] {
            assert_eq!(
                a.observed(&View::watched(stale, false), at(103)),
                Vec::new()
            );
            assert_eq!(a.holds(), Some(generation(2)));
        }
    }

    /// Verifies: REQ-REPLICATION-1. Technique: state-transition. Oracle: specification.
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
                if held.course == Course::Serving { renewal: Some(Outstanding { sent: at(105), expected: "v2".to_owned() }) } && held.belief_end == Timing::STANDARD.belief_end(at(100))
        ));
        assert_eq!(a.answered(at(105), &written, at(105)), Vec::new());
        assert!(matches!(
            a.state(),
            State::Holding(held)
                if held.course == Course::Serving { renewal: None } && held.belief_end == Timing::STANDARD.belief_end(at(105))
        ));
    }

    /// Verifies: REQ-REPLICATION-1. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_renewal_without_a_clear_answer_is_never_repeated_blind() {
        for answer in [Answer::Conflict, Answer::Lost] {
            let mut a = holding_a();
            assert_eq!(a.tick(at(105)).len(), 2);
            assert_eq!(a.answered(at(105), &answer, at(105)), Vec::new());
            // Unsure of its version, it writes nothing until it read the record.
            assert_eq!(a.tick(at(110)), vec![Action::Ping]);
            assert_eq!(a.observed(&own("v3"), at(110)), Vec::new());
            assert_eq!(a.tick(at(110)).len(), 2);
        }
    }

    /// Verifies: REQ-REPLICATION-1. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_holder_that_sees_another_named_fences_itself_at_once() {
        let mut a = holding_a();
        let taken = View::watched(record(Some("b"), 3, "v9"), false);
        let generation = generation(2);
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

    /// Verifies: REQ-REPLICATION-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_drain_hands_the_volume_over_once_the_target_answers_it_holds_the_final_snapshot() {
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
        // Its own record read, it asks the target -- once while the answer
        // can come in time.
        assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
        assert_eq!(a.observed(&own("v2"), at(103)), Vec::new());
        assert_eq!(
            a.surveyed(at(102), &survey(&[("b", Some(snapshot(2, 5)))]), at(102)),
            Vec::new()
        );
        assert_eq!(a.observed(&own("v2"), at(103)), asks(None));
        let handover = Action::Write {
            expected: "v2".to_owned(),
            record: record(Some("b"), 3, "v2"),
        };
        assert_eq!(
            a.surveyed(at(103), &survey(&[("b", Some(last))]), at(103)),
            vec![handover]
        );
        // Renewals wait while the handover is out, and nobody is asked.
        assert_eq!(a.tick(at(106)), vec![Action::Ping]);
        assert_eq!(a.observed(&own("v2"), at(106)), Vec::new());
        let generation = generation(2);
        assert_eq!(
            a.answered(
                at(103),
                &Answer::Written(record(Some("b"), 3, "v3")),
                at(103)
            ),
            vec![Action::Demote { generation }]
        );
        assert_eq!(
            a.state(),
            &State::Copy {
                seen: None,
                refused: None
            }
        );
        // The target confirms what names it, as a starting agent does.
        let mut b = agent("b");
        let handed = View::watched(record(Some("b"), 3, "v3"), false);
        assert_eq!(b.observed(&handed, at(104)).len(), 1);
    }

    /// Verifies: REQ-REPLICATION-4. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_drain_weighs_no_answer_heard_late_and_none_once_it_is_over() {
        let pulled = survey(&[("b", Some(snapshot(2, 6)))]);
        let mut a = draining_a(Duration::from_secs(60));
        assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
        let late = at(102).later_by(Timing::STANDARD.watchdog());
        assert_eq!(a.surveyed(at(102), &pulled, late), Vec::new());
        assert!(matches!(
            a.state(),
            State::Holding(Held {
                course: Course::Draining(Drain {
                    phase: Phase::Pulling(Pull { asked: None, .. }),
                    ..
                }),
                ..
            })
        ));
        // Asked again once the answer could no longer come in time.
        let mut a = draining_a(Duration::from_secs(60));
        assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
        assert_eq!(a.observed(&own("v2"), late), asks(None));
        // A drain restarted for its bound hands nothing over.
        let mut a = draining_a(Duration::from_secs(3));
        assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
        assert_eq!(a.tick(at(105)).first(), Some(&Action::Restart));
        assert_eq!(a.surveyed(at(102), &pulled, at(105)), Vec::new());
        // A holder without a drain asks nobody.
        let mut a = holding_a();
        assert_eq!(a.observed(&own("v2"), at(102)), Vec::new());
        // A drain still stopping its workload asks nobody either.
        let mut a = holding_a();
        assert_eq!(
            a.drain("b", Duration::from_secs(60), at(101)),
            Ok(vec![Action::Stop])
        );
        assert_eq!(a.observed(&own("v2"), at(102)), Vec::new());
    }

    /// Verifies: REQ-REPLICATION-4. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_handover_whose_answer_was_lost_is_settled_by_the_next_read() {
        let pulled = survey(&[("b", Some(snapshot(2, 6)))]);
        let draining = || {
            let mut a = draining_a(Duration::from_secs(60));
            assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
            assert_eq!(a.surveyed(at(102), &pulled, at(102)).len(), 1);
            assert_eq!(a.answered(at(102), &Answer::Lost, at(102)), Vec::new());
            a
        };
        // Not written: the record is still its own, and the handover is
        // written again.
        let mut a = draining();
        assert!(
            matches!(a.state(), State::Holding(Held { course: Course::Draining(Drain { phase: Phase::Unsettled(Pull { last, renewal: None, asked: None }), .. }), .. }) if *last == snapshot(2, 6))
        );
        assert_eq!(a.observed(&own("v2"), at(103)), asks(None));
        assert_eq!(a.surveyed(at(103), &pulled, at(103)).len(), 1);
        // Written: the record names the target one generation on.
        let mut a = draining();
        let handed = View::watched(record(Some("b"), 3, "v3"), false);
        assert_eq!(
            a.observed(&handed, at(103)),
            vec![Action::Demote {
                generation: generation(2)
            }]
        );
        // Neither: another holds it, and it fences itself.
        let mut a = draining();
        let other = View::watched(record(Some("c"), 3, "v3"), false);
        assert_eq!(
            a.observed(&other, at(103)),
            vec![Action::Fence {
                generation: generation(2)
            }]
        );
        // The handover is never abandoned for the bound: its outcome is open.
        let mut a = draining();
        assert!(!a.tick(at(200)).contains(&Action::Restart));
    }

    /// Verifies: REQ-REPLICATION-4, REQ-REPLICATION-7. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_handover_a_renewal_outlived_returns_to_the_pull_and_its_bound() {
        let mut a = draining_a(Duration::from_secs(3));
        assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
        assert_eq!(
            a.surveyed(at(102), &survey(&[("b", Some(snapshot(2, 6)))]), at(102))
                .len(),
            1
        );
        assert_eq!(a.answered(at(102), &Answer::Lost, at(102)), Vec::new());
        // The target answers the final snapshot no more.
        assert_eq!(a.observed(&own("v2"), at(103)), asks(None));
        assert_eq!(a.surveyed(at(103), &Survey::default(), at(103)), Vec::new());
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
            matches!(a.state(), State::Holding(Held { course: Course::Draining(Drain { phase: Phase::Pulling(Pull { last, renewal: None, .. }), .. }), .. }) if *last == snapshot(2, 6))
        );
        assert_eq!(a.tick(at(106)).first(), Some(&Action::Restart));
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-7. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_write_answered_with_the_version_it_was_written_over_buys_nothing() {
        // A confirmation the API server left as it was: nothing promoted.
        let mut a = confirming("a", &held_by_a(false), at(5));
        assert_eq!(
            a.answered(at(5), &Answer::Written(record(Some("a"), 1, "10")), at(5)),
            Vec::new()
        );
        assert!(matches!(a.state(), State::Copy { seen: None, .. }));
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

    /// Verifies: REQ-REPLICATION-7. Technique: state-transition, boundary. Oracle: specification.
    #[test]
    fn a_drain_that_misses_its_bound_restarts_the_workload_where_it_was() {
        let mut a = holding_a();
        assert_eq!(
            a.drain("b", Duration::from_secs(3), at(101)),
            Ok(vec![Action::Stop])
        );
        assert_eq!(a.tick(at(104)), vec![Action::Ping]);
        assert_eq!(a.tick(at(105)).first(), Some(&Action::Restart));
        assert!(matches!(
            a.state(),
            State::Holding(Held {
                course: Course::Serving { .. },
                ..
            })
        ));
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

    /// Verifies: REQ-REPLICATION-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_handover_is_not_written_while_a_renewal_is_out() {
        let pulled = survey(&[("b", Some(snapshot(2, 6)))]);
        let mut a = draining_a(Duration::from_secs(60));
        assert_eq!(a.tick(at(105)).len(), 2);
        assert_eq!(a.observed(&own("v2"), at(105)), Vec::new());
        // Answers to a question asked before the renewal went out hand
        // nothing over while it is out.
        let mut b = draining_a(Duration::from_secs(60));
        assert_eq!(b.observed(&own("v2"), at(104)), asks(None));
        assert_eq!(b.tick(at(105)).len(), 2);
        assert_eq!(b.surveyed(at(104), &pulled, at(105)), Vec::new());
        assert_eq!(
            a.answered(
                at(105),
                &Answer::Written(record(Some("a"), 2, "v3")),
                at(105)
            ),
            Vec::new()
        );
        assert_eq!(a.observed(&own("v3"), at(106)), asks(None));
        assert_eq!(a.surveyed(at(106), &pulled, at(106)).len(), 1);
    }

    /// Verifies: REQ-REPLICATION-3. Technique: boundary, state-transition. Oracle: specification.
    ///
    /// An answer to a takeover's question is a promise: nothing of the
    /// holder it named is received until [`Timing::promise`] after it --
    /// nor of anybody within that span of the agent's start, as a node
    /// agent started anew has forgotten what it answered.
    #[test]
    fn an_answer_to_a_takeover_binds_its_machine_to_receive_nothing_of_the_holder() {
        let promise = Timing::STANDARD.promise();
        let just_before = |moment: Moment| {
            Moment::since_boot(
                moment
                    .uptime()
                    .checked_sub(Duration::from_nanos(1))
                    .expect("after the boot"),
            )
        };
        // Never before it started, nor within the promise of its start.
        assert!(!Agent::new("c", 0, Timing::STANDARD).receives_from("a", at(100)));
        let mut c = agent("c");
        assert!(!c.receives_from("a", just_before(at(1).later_by(promise))));
        assert!(c.receives_from("a", at(1).later_by(promise)));
        // An answer about a takeover from `a`: nothing of `a` within the
        // promise, the others' as before.
        c.answering(Some("a"), at(10));
        assert!(!c.receives_from("a", at(10)));
        assert!(!c.receives_from("a", just_before(at(10).later_by(promise))));
        assert!(c.receives_from("a", at(10).later_by(promise)));
        assert!(c.receives_from("b", at(10)));
        // A later answer binds it longer; an earlier one heard after it
        // does not shorten it.
        c.answering(Some("a"), at(11));
        c.answering(Some("a"), at(10));
        assert!(!c.receives_from("a", at(10).later_by(promise)));
        assert!(c.receives_from("a", at(11).later_by(promise)));
        // A question that names no holder -- a drain's, a confirmation's,
        // a takeover of a Lease nobody held -- binds nothing.
        c.answering(None, at(20));
        assert!(c.receives_from("a", at(20)));
        // Nor is a promise kept past its span by a later answer about
        // another holder.
        c.answering(Some("b"), at(30));
        assert!(c.receives_from("a", at(30)));
        assert!(!c.receives_from("b", at(30)));
    }

    /// Verifies: REQ-REPLICATION-3. Technique: boundary, state-transition. Oracle: specification.
    ///
    /// A takeover is promoted on its own answer only where the answer is
    /// heard within a watchdog's interval of its question, while every
    /// answer it weighed binds its machine; one heard later was applied at
    /// a moment nobody knows, and is confirmed as a restart is, the
    /// machines asked anew.
    #[test]
    fn a_takeover_answered_after_its_question_s_window_is_confirmed_before_it_promotes() {
        let view = held_by_a(true);
        let met = at(100).later_by(Timing::STANDARD.takeover_wait());
        let window = met.later_by(Timing::STANDARD.watchdog());
        let taken = Answer::Written(record(Some("b"), 2, "11"));
        let wrote = || {
            let mut b = agent("b");
            assert_eq!(b.observed(&view, at(100)), Vec::new());
            assert_eq!(b.observed(&view, met), asks(Some("a")));
            let older = survey(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 5)))]);
            assert_eq!(b.surveyed(met, &older, met).len(), 1);
            b
        };
        let mut b = wrote();
        let last = Moment::since_boot(
            window
                .uptime()
                .checked_sub(Duration::from_nanos(1))
                .expect("after the boot"),
        );
        assert_eq!(
            b.answered(met, &taken, last),
            vec![Action::Promote {
                generation: generation(2)
            }]
        );
        let mut b = wrote();
        assert_eq!(b.answered(met, &taken, window), Vec::new());
        assert!(matches!(b.state(), State::Copy { seen: None, .. }));
        assert_eq!(b.holds(), None);
        // Its next look asks the machines before it confirms.
        let named = View::watched(record(Some("b"), 2, "11"), false);
        assert_eq!(b.observed(&named, window), asks(None));
        assert_eq!(
            b.surveyed(window, &survey(&[("b", Some(snapshot(1, 5)))]), window),
            vec![Action::Write {
                expected: "11".to_owned(),
                record: record(Some("b"), 2, "11")
            }]
        );
        assert_eq!(
            b.answered(window, &Answer::Written(record(Some("b"), 2, "12")), window),
            vec![Action::Promote {
                generation: generation(2)
            }]
        );
    }

    /// Verifies: REQ-REPLICATION-3. Technique: state-transition, boundary. Oracle: specification.
    ///
    /// A Lease that names this machine while another reports a newer copy
    /// -- a takeover applied after its answers' promises lapsed, behind a
    /// copy that received meanwhile -- is never confirmed: it is left to
    /// nobody, one generation on, for the newest to take at once; a Lease
    /// that counts no further is left as it is.
    #[test]
    fn a_lease_named_to_an_older_copy_is_released_for_the_newest_to_take() {
        let newer = survey(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 6)))]);
        let mut b = agent("b");
        let named = View::watched(record(Some("b"), 2, "11"), false);
        assert_eq!(b.observed(&named, at(10)), asks(None));
        assert_eq!(
            b.surveyed(at(10), &newer, at(10)),
            vec![Action::Write {
                expected: "11".to_owned(),
                record: record(None, 3, "11")
            }]
        );
        assert_eq!(
            b.refusal(),
            Some(&Refusal::NewerCopy {
                machine: "c".to_owned()
            })
        );
        assert_eq!(
            b.answered(at(10), &Answer::Written(record(None, 3, "12")), at(10)),
            Vec::new()
        );
        assert!(matches!(b.state(), State::Copy { seen: None, .. }));
        // The release answered, the refusal that made it stands.
        assert_eq!(
            b.refusal(),
            Some(&Refusal::NewerCopy {
                machine: "c".to_owned()
            })
        );
        assert_eq!(b.holds(), None);
        // The newest takes the Lease nobody holds at once.
        let mut c = agent("c");
        let released = View::watched(record(None, 3, "12"), false);
        assert_eq!(c.observed(&released, at(10)), asks(None));
        assert_eq!(
            c.surveyed(at(10), &newer, at(10)),
            vec![Action::Write {
                expected: "12".to_owned(),
                record: record(Some("c"), 4, "12")
            }]
        );
        // The former holder's own final snapshot counts too: a takeover
        // passes it over, a confirmation does not, and the Lease is left
        // for it to take.
        let mut b = agent("b");
        assert_eq!(b.observed(&named, at(10)), asks(None));
        let fenced = survey(&[("a", Some(snapshot(1, 6))), ("b", Some(snapshot(1, 5)))]);
        assert_eq!(
            b.surveyed(at(10), &fenced, at(10)),
            vec![Action::Write {
                expected: "11".to_owned(),
                record: record(None, 3, "11")
            }]
        );
        assert_eq!(
            b.refusal(),
            Some(&Refusal::NewerCopy {
                machine: "a".to_owned()
            })
        );
        // A spent Lease is not released; its own copy missing, not either.
        let mut b = agent("b");
        let spent = View::watched(record(Some("b"), i32::MAX, "11"), false);
        assert_eq!(b.observed(&spent, at(10)), asks(None));
        assert_eq!(b.surveyed(at(10), &newer, at(10)), Vec::new());
        assert!(matches!(b.state(), State::Copy { seen: None, .. }));
        let mut b = agent("b");
        assert_eq!(b.observed(&named, at(10)), asks(None));
        let others = survey(&[("c", Some(snapshot(1, 6)))]);
        assert_eq!(b.surveyed(at(10), &others, at(10)), Vec::new());
        assert_eq!(b.refusal(), Some(&Refusal::NoCopy));
    }

    /// Verifies: REQ-REPLICATION-3. Technique: state-transition. Oracle: specification.
    ///
    /// Why a copy did not take the volume over is kept for the node agent
    /// to say, each refusal as the agent met it, and cleared once it takes
    /// the volume over.
    #[test]
    fn the_last_refusal_is_kept_for_the_node_agent_to_say() {
        let mut b = agent("b");
        assert_eq!(b.refusal(), None);
        assert_eq!(b.observed(&held_by_a(false), at(100)), Vec::new());
        assert_eq!(
            b.refusal(),
            Some(&Refusal::HolderNotLost {
                holder: "a".to_owned()
            })
        );
        let view = held_by_a(true);
        let wait = Timing::STANDARD.takeover_wait();
        assert_eq!(b.observed(&view, at(100)), Vec::new());
        assert_eq!(
            b.refusal(),
            Some(&Refusal::NotExpired {
                seen: Duration::ZERO,
                wait
            })
        );
        // Its own answer missing: no copy, said so.
        let met = at(100).later_by(wait);
        assert_eq!(b.observed(&view, met), asks(Some("a")));
        let without = survey(&[("c", Some(snapshot(1, 4)))]);
        assert_eq!(b.surveyed(met, &without, met), Vec::new());
        let refused = b.refusal().expect("refused");
        assert_eq!(refused, &Refusal::NoCopy);
        assert_eq!(
            refused.to_string(),
            "this machine holds no copy of the volume"
        );
        // A newer copy: named.
        let next = met.later_by(Duration::from_secs(1));
        assert_eq!(b.observed(&view, next), asks(Some("a")));
        let newer = survey(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 6)))]);
        assert_eq!(b.surveyed(next, &newer, next), Vec::new());
        assert_eq!(
            b.refusal().map(ToString::to_string),
            Some("c reports a newer copy".to_owned())
        );
        // Answers heard too late: said so.
        let then = next.later_by(Duration::from_secs(1));
        assert_eq!(b.observed(&view, then), asks(Some("a")));
        // The Lease turning out to name it while its question is out: it
        // confirms, the last refusal standing until it holds the volume.
        let mut named_meanwhile = b.clone();
        let named = View::watched(record(Some("b"), 2, "11"), false);
        assert_eq!(named_meanwhile.observed(&named, then), asks(None));
        assert!(matches!(named_meanwhile.state(), State::Confirming { .. }));
        assert_eq!(
            named_meanwhile.refusal().map(ToString::to_string),
            Some("c reports a newer copy".to_owned())
        );
        let late = then.later_by(Timing::STANDARD.watchdog());
        assert_eq!(b.surveyed(then, &newer, late), Vec::new());
        assert_eq!(
            b.refusal().map(ToString::to_string),
            Some("the machines' answers came too late to be weighed".to_owned())
        );
        // Its takeover written, the last refusal stands until it holds
        // the volume; then nothing is refused.
        assert_eq!(b.observed(&view, late), asks(Some("a")));
        let older = survey(&[("b", Some(snapshot(1, 5))), ("c", Some(snapshot(1, 4)))]);
        assert_eq!(b.surveyed(late, &older, late).len(), 1);
        assert_eq!(b.refusal(), Some(&Refusal::Unanswered));
        let taken = Answer::Written(record(Some("b"), 2, "11"));
        assert_eq!(
            b.answered(late, &taken, late),
            vec![Action::Promote {
                generation: generation(2)
            }]
        );
        assert_eq!(b.refusal(), None);
    }

    /// Verifies: REQ-REPLICATION-4. Technique: state-transition, fault-injection. Oracle: specification.
    ///
    /// A drain given up for its bound and begun anew is a new drain: the
    /// answers to the question the first one asked, heard in time, hand
    /// nothing over while the new one has not reached its pull.
    #[test]
    fn answers_to_a_drain_given_up_hand_nothing_over_to_the_next() {
        let pulled = survey(&[("b", Some(snapshot(2, 6)))]);
        let mut a = draining_a(Duration::ZERO);
        assert_eq!(a.observed(&own("v2"), at(101)), asks(None));
        assert_eq!(a.tick(at(102)), vec![Action::Restart, Action::Ping]);
        assert_eq!(
            a.drain("b", Duration::ZERO, at(102)),
            Ok(vec![Action::Stop])
        );
        assert_eq!(a.surveyed(at(101), &pulled, at(102)), Vec::new());
        assert!(matches!(
            a.state(),
            State::Holding(Held {
                course: Course::Draining(drain),
                ..
            }) if drain.phase == Phase::Stopping { renewal: None }
        ));
    }

    /// The agent's phases, each met through the agent's own inputs, against
    /// every input the type admits: the state-transition table of the
    /// module's documented protocol.
    mod transitions {
        use std::collections::BTreeSet;
        use std::time::Duration;

        use super::{
            agent, asks, at, draining_a, held_by_a, holding_a, own, record, snapshot, survey,
        };
        use crate::clock::Moment;
        use crate::lease::{
            Acquisition, Action, Agent, Answer, Course, Drain, Held, Phase, Pull, Record, State,
            View,
        };
        use crate::timing::Timing;

        /// A phase's name, its holder's course and drain included, and
        /// `+renewal` where a renewal of its own is out.
        fn phase(agent: &Agent) -> String {
            let renewing = |renewal: &Option<_>| if renewal.is_some() { "+renewal" } else { "" };
            match agent.state() {
                State::Starting => "Starting".to_owned(),
                State::Quiescing => "Quiescing".to_owned(),
                State::Copy { .. } => "Copy".to_owned(),
                State::Surveying { .. } => "Surveying".to_owned(),
                State::Confirming { .. } => "Confirming".to_owned(),
                State::Acquiring { kind, .. } => match kind {
                    Acquisition::Takeover { .. } => "Acquiring/Takeover".to_owned(),
                    Acquisition::Confirmation => "Acquiring/Confirmation".to_owned(),
                    Acquisition::Release => "Acquiring/Release".to_owned(),
                },
                State::Holding(Held { course, .. }) => match course {
                    Course::Serving { renewal } => format!("Holding/Serving{}", renewing(renewal)),
                    Course::Draining(Drain { phase, .. }) => match phase {
                        Phase::Stopping { renewal } => {
                            format!("Holding/Stopping{}", renewing(renewal))
                        }
                        Phase::Snapshotting { renewal } => {
                            format!("Holding/Snapshotting{}", renewing(renewal))
                        }
                        Phase::Pulling(Pull { renewal, .. }) => {
                            format!("Holding/Pulling{}", renewing(renewal))
                        }
                        Phase::Handing { .. } => "Holding/Handing".to_owned(),
                        Phase::Unsettled(Pull { renewal, .. }) => {
                            format!("Holding/Unsettled{}", renewing(renewal))
                        }
                    },
                },
                State::Fencing { .. } => "Fencing".to_owned(),
            }
        }

        /// The actions, each by its name, a write by the holder it names
        /// (`-` for nobody), a question by the holder it would take over.
        fn said(actions: &[Action]) -> String {
            let names: Vec<String> = actions
                .iter()
                .map(|action| match action {
                    Action::Write { record, .. } => {
                        format!("Write({})", record.holder().unwrap_or("-"))
                    }
                    Action::Survey { from } => match from {
                        Some(from) => format!("Survey({from})"),
                        None => "Survey".to_owned(),
                    },
                    Action::Promote { .. } => "Promote".to_owned(),
                    Action::Fence { .. } => "Fence".to_owned(),
                    Action::Quiesce => "Quiesce".to_owned(),
                    Action::Ping => "Ping".to_owned(),
                    Action::Stop => "Stop".to_owned(),
                    Action::Snapshot => "Snapshot".to_owned(),
                    Action::Pull { .. } => "Pull".to_owned(),
                    Action::Restart => "Restart".to_owned(),
                    Action::Demote { .. } => "Demote".to_owned(),
                })
                .collect();
            names.join(",")
        }

        /// The Lease naming `c` at generation 3, its node lost.
        fn other() -> View {
            View::watched(record(Some("c"), 3, "v9"), true)
        }

        /// The moment a takeover of [`other`] seen at 10 s may be asked at.
        fn waited() -> Moment {
            at(10).later_by(Timing::STANDARD.takeover_wait())
        }

        /// The moment a takeover of `held_by_a(true)` seen at 100 s may be
        /// asked about.
        fn met() -> Moment {
            at(100).later_by(Timing::STANDARD.takeover_wait())
        }

        /// `b`, a copy that may take `a`'s volume over and asked the
        /// machines at [`met`].
        fn surveying() -> Agent {
            let mut b = agent("b");
            assert_eq!(b.observed(&held_by_a(true), at(100)), Vec::new());
            assert_eq!(b.observed(&held_by_a(true), met()), asks(Some("a")));
            b
        }

        /// `b`, named by the Lease at generation 2, asking at 10 s.
        fn confirming() -> Agent {
            let mut b = agent("b");
            assert_eq!(b.observed(&named_b(), at(10)), asks(None));
            b
        }

        /// The Lease naming `b` at generation 2.
        fn named_b() -> View {
            View::watched(record(Some("b"), 2, "11"), false)
        }

        /// `a`, its drain asking at 102 s whether `b` holds the snapshot.
        fn pulling() -> Agent {
            let mut a = draining_a(Duration::from_secs(60));
            assert_eq!(a.observed(&own("v2"), at(102)), asks(None));
            a
        }

        /// `a`, its handover to `b` written at 102 s.
        fn handing() -> Agent {
            let mut a = pulling();
            assert_eq!(
                a.surveyed(at(102), &survey(&[("b", Some(snapshot(2, 6)))]), at(102))
                    .len(),
                1
            );
            a
        }

        /// `a`, its handover's answer lost.
        fn unsettled() -> Agent {
            let mut a = handing();
            assert_eq!(a.answered(at(102), &Answer::Lost, at(102)), Vec::new());
            a
        }

        /// `a` holding, its renewal written at 105 s, draining to `b` from
        /// then and as far as `steps` of the drain's inputs take it.
        fn renewing_drain(steps: usize) -> Agent {
            let mut a = holding_a();
            assert_eq!(a.tick(at(105)).len(), 2);
            assert_eq!(
                a.drain("b", Duration::from_secs(60), at(105)),
                Ok(vec![Action::Stop])
            );
            if steps > 0 {
                assert_eq!(a.stopped(), vec![Action::Snapshot]);
            }
            if steps > 1 {
                assert_eq!(a.snapshotted(snapshot(2, 6)).len(), 1);
            }
            a
        }

        /// One phase of the table: how it is reached; the moments its
        /// inputs come at -- a look, a tick, the question answered and the
        /// write answered --; the Lease naming its own machine; the record
        /// a write of its own is answered with; and the expected outcome of
        /// each input in the order of [`inputs`], one a line.
        struct Row {
            build: fn() -> Agent,
            moments: [Moment; 4],
            own: View,
            written: Record,
            cells: &'static str,
        }

        /// The inputs the agent admits, each applied to `agent` as `row`
        /// sets its moments, and the phase and actions it ends in.
        fn inputs(row: &Row) -> Vec<String> {
            let other = other();
            let pulled = survey(&[("b", Some(snapshot(2, 6)))]);
            let [now, tick, asked, sent] = row.moments;
            let written = Answer::Written(row.written.clone());
            let apply: [&dyn Fn(&mut Agent) -> String; 11] = [
                &|agent| said(&agent.observed(&other, now)),
                &|agent| said(&agent.observed(&row.own, now)),
                &|agent| said(&agent.surveyed(asked, &pulled, asked)),
                &|agent| said(&agent.answered(sent, &written, sent)),
                &|agent| said(&agent.answered(sent, &Answer::Lost, sent)),
                &|agent| said(&agent.answered(sent, &Answer::Conflict, sent)),
                &|agent| said(&agent.tick(tick)),
                &|agent| {
                    agent.quiesced();
                    String::new()
                },
                &|agent| match agent.drain("c", Duration::from_secs(60), now) {
                    Ok(actions) => said(&actions),
                    Err(refused) => format!("refused: {}", atomos_error::said(&refused)),
                },
                &|agent| said(&agent.stopped()),
                &|agent| said(&agent.snapshotted(snapshot(2, 7))),
            ];
            apply
                .iter()
                .map(|input| {
                    let mut agent = (row.build)();
                    let actions = input(&mut agent);
                    format!("{}: {actions}", phase(&agent))
                        .trim_end()
                        .to_owned()
                })
                .collect()
        }

        /// Verifies: REQ-CI-6162, REQ-REPLICATION-1, REQ-REPLICATION-2, REQ-REPLICATION-3, REQ-REPLICATION-4, REQ-REPLICATION-9. Technique: state-transition. Oracle: specification.
        ///
        /// Every phase against every input: observed another's Lease (`c`,
        /// its node lost), observed its own, the machines' answer to the
        /// question it awaits, its write answered as written, lost and in
        /// conflict -- which the module takes as it takes a lost one -- a
        /// tick, the quiescing done, a drain to `c` begun, the workload
        /// stopped and a snapshot taken. Each cell is the phase it ends in
        /// and what it asks, as the module's documentation states them.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "one table, a row a phase, read whole"
        )]
        fn every_phase_answers_every_input_as_the_protocol_states() {
            let b_takes = record(Some("b"), 2, "12");
            let a_renews = record(Some("a"), 2, "v3");
            let rows = [
                Row {
                    build: || Agent::new("b", 0, Timing::STANDARD),
                    moments: [at(1), at(1), at(1), at(1)],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Quiescing: Quiesce
                        Quiescing: Quiesce
                        Starting:
                        Starting:
                        Starting:
                        Starting:
                        Quiescing: Quiesce,Ping
                        Starting:
                        Starting: refused: this machine does not hold the volume
                        Starting:
                        Starting:",
                },
                Row {
                    build: || {
                        let mut b = Agent::new("b", 0, Timing::STANDARD);
                        assert_eq!(b.tick(at(1)).len(), 2);
                        b
                    },
                    moments: [at(2), at(2), at(2), at(2)],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Quiescing:
                        Quiescing:
                        Quiescing:
                        Quiescing:
                        Quiescing:
                        Quiescing:
                        Quiescing: Ping
                        Copy:
                        Quiescing: refused: this machine does not hold the volume
                        Quiescing:
                        Quiescing:",
                },
                Row {
                    build: || {
                        let mut b = agent("b");
                        assert_eq!(b.observed(&other(), at(10)), Vec::new());
                        b
                    },
                    moments: [waited(), waited(), waited(), waited()],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Surveying: Survey(c)
                        Confirming: Survey
                        Copy:
                        Copy:
                        Copy:
                        Copy:
                        Copy: Ping
                        Copy:
                        Copy: refused: this machine does not hold the volume
                        Copy:
                        Copy:",
                },
                Row {
                    build: surveying,
                    moments: [met(), met(), met(), met()],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Copy:
                        Confirming: Survey
                        Acquiring/Takeover: Write(b)
                        Surveying:
                        Surveying:
                        Surveying:
                        Surveying: Ping
                        Surveying:
                        Surveying: refused: this machine does not hold the volume
                        Surveying:
                        Surveying:",
                },
                Row {
                    build: confirming,
                    moments: [at(10), at(10), at(10), at(10)],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Copy:
                        Confirming:
                        Acquiring/Confirmation: Write(b)
                        Confirming:
                        Confirming:
                        Confirming:
                        Confirming: Ping
                        Confirming:
                        Confirming: refused: this machine does not hold the volume
                        Confirming:
                        Confirming:",
                },
                Row {
                    build: || {
                        let mut b = surveying();
                        let pulled = survey(&[("b", Some(snapshot(2, 6)))]);
                        assert_eq!(b.surveyed(met(), &pulled, met()).len(), 1);
                        b
                    },
                    moments: [met(), met(), met(), met()],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Acquiring/Takeover:
                        Acquiring/Takeover:
                        Acquiring/Takeover:
                        Holding/Serving: Promote
                        Copy:
                        Copy:
                        Acquiring/Takeover: Ping
                        Acquiring/Takeover:
                        Acquiring/Takeover: refused: this machine does not hold the volume
                        Acquiring/Takeover:
                        Acquiring/Takeover:",
                },
                Row {
                    build: || {
                        let mut b = confirming();
                        let own = survey(&[("b", Some(snapshot(2, 6)))]);
                        assert_eq!(b.surveyed(at(10), &own, at(10)).len(), 1);
                        b
                    },
                    moments: [at(10), at(10), at(10), at(10)],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Acquiring/Confirmation:
                        Acquiring/Confirmation:
                        Acquiring/Confirmation:
                        Holding/Serving: Promote
                        Copy:
                        Copy:
                        Acquiring/Confirmation: Ping
                        Acquiring/Confirmation:
                        Acquiring/Confirmation: refused: this machine does not hold the volume
                        Acquiring/Confirmation:
                        Acquiring/Confirmation:",
                },
                Row {
                    build: || {
                        let mut b = confirming();
                        let newer =
                            survey(&[("b", Some(snapshot(2, 6))), ("c", Some(snapshot(2, 7)))]);
                        assert_eq!(b.surveyed(at(10), &newer, at(10)).len(), 1);
                        b
                    },
                    moments: [at(10), at(10), at(10), at(10)],
                    own: named_b(),
                    written: b_takes.clone(),
                    cells: "
                        Acquiring/Release:
                        Acquiring/Release:
                        Acquiring/Release:
                        Copy:
                        Copy:
                        Copy:
                        Acquiring/Release: Ping
                        Acquiring/Release:
                        Acquiring/Release: refused: this machine does not hold the volume
                        Acquiring/Release:
                        Acquiring/Release:",
                },
                Row {
                    build: holding_a,
                    moments: [at(102), at(105), at(102), at(100)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Serving:
                        Holding/Serving:
                        Holding/Serving:
                        Holding/Serving:
                        Holding/Serving:
                        Holding/Serving+renewal: Write(a),Ping
                        Holding/Serving:
                        Holding/Stopping: Stop
                        Holding/Serving:
                        Holding/Serving:",
                },
                Row {
                    build: || {
                        let mut a = holding_a();
                        assert_eq!(a.tick(at(105)).len(), 2);
                        a
                    },
                    moments: [at(105), at(106), at(105), at(105)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Serving+renewal:
                        Holding/Serving+renewal:
                        Holding/Serving:
                        Holding/Serving:
                        Holding/Serving:
                        Holding/Serving+renewal: Ping
                        Holding/Serving+renewal:
                        Holding/Stopping+renewal: Stop
                        Holding/Serving+renewal:
                        Holding/Serving+renewal:",
                },
                Row {
                    build: || {
                        let mut a = holding_a();
                        assert_eq!(
                            a.drain("b", Duration::from_secs(3), at(101))
                                .map(|actions| actions.len()),
                            Ok(1)
                        );
                        a
                    },
                    moments: [at(101), at(105), at(101), at(100)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Stopping:
                        Holding/Stopping:
                        Holding/Stopping:
                        Holding/Stopping:
                        Holding/Stopping:
                        Holding/Serving+renewal: Restart,Write(a),Ping
                        Holding/Stopping:
                        Holding/Stopping: refused: a drain to b is under way
                        Holding/Snapshotting: Snapshot
                        Holding/Stopping:",
                },
                Row {
                    build: || {
                        let mut a = holding_a();
                        assert_eq!(
                            a.drain("b", Duration::from_secs(60), at(101))
                                .map(|actions| actions.len()),
                            Ok(1)
                        );
                        assert_eq!(a.stopped(), vec![Action::Snapshot]);
                        a
                    },
                    moments: [at(101), at(105), at(101), at(100)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Snapshotting:
                        Holding/Snapshotting:
                        Holding/Snapshotting:
                        Holding/Snapshotting:
                        Holding/Snapshotting:
                        Holding/Snapshotting+renewal: Write(a),Ping
                        Holding/Snapshotting:
                        Holding/Snapshotting: refused: a drain to b is under way
                        Holding/Snapshotting:
                        Holding/Pulling: Pull",
                },
                Row {
                    build: pulling,
                    moments: [at(102), at(105), at(102), at(100)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Pulling:
                        Holding/Handing: Write(b)
                        Holding/Pulling:
                        Holding/Pulling:
                        Holding/Pulling:
                        Holding/Pulling+renewal: Write(a),Ping
                        Holding/Pulling:
                        Holding/Pulling: refused: a drain to b is under way
                        Holding/Pulling:
                        Holding/Pulling:",
                },
                Row {
                    build: handing,
                    moments: [at(102), at(105), at(102), at(102)],
                    own: own("v2"),
                    written: record(Some("b"), 3, "v3"),
                    cells: "
                        Fencing: Fence
                        Holding/Handing:
                        Holding/Handing:
                        Copy: Demote
                        Holding/Unsettled:
                        Holding/Unsettled:
                        Holding/Handing: Ping
                        Holding/Handing:
                        Holding/Handing: refused: a drain to b is under way
                        Holding/Handing:
                        Holding/Handing:",
                },
                Row {
                    build: unsettled,
                    moments: [at(102), at(105), at(102), at(102)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Unsettled: Survey
                        Holding/Unsettled:
                        Holding/Unsettled:
                        Holding/Unsettled:
                        Holding/Unsettled:
                        Holding/Unsettled: Ping
                        Holding/Unsettled:
                        Holding/Unsettled: refused: a drain to b is under way
                        Holding/Unsettled:
                        Holding/Unsettled:",
                },
                Row {
                    build: || renewing_drain(0),
                    moments: [at(105), at(106), at(105), at(105)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Stopping+renewal:
                        Holding/Stopping+renewal:
                        Holding/Stopping:
                        Holding/Stopping:
                        Holding/Stopping:
                        Holding/Stopping+renewal: Ping
                        Holding/Stopping+renewal:
                        Holding/Stopping+renewal: refused: a drain to b is under way
                        Holding/Snapshotting+renewal: Snapshot
                        Holding/Stopping+renewal:",
                },
                Row {
                    build: || renewing_drain(1),
                    moments: [at(105), at(106), at(105), at(105)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Snapshotting+renewal:
                        Holding/Snapshotting+renewal:
                        Holding/Snapshotting:
                        Holding/Snapshotting:
                        Holding/Snapshotting:
                        Holding/Snapshotting+renewal: Ping
                        Holding/Snapshotting+renewal:
                        Holding/Snapshotting+renewal: refused: a drain to b is under way
                        Holding/Snapshotting+renewal:
                        Holding/Pulling+renewal: Pull",
                },
                Row {
                    build: || renewing_drain(2),
                    moments: [at(105), at(106), at(105), at(105)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Pulling+renewal:
                        Holding/Pulling+renewal:
                        Holding/Pulling:
                        Holding/Pulling:
                        Holding/Pulling:
                        Holding/Pulling+renewal: Ping
                        Holding/Pulling+renewal:
                        Holding/Pulling+renewal: refused: a drain to b is under way
                        Holding/Pulling+renewal:
                        Holding/Pulling+renewal:",
                },
                Row {
                    build: || {
                        let mut a = unsettled();
                        assert_eq!(a.observed(&own("v2"), at(103)), asks(None));
                        assert_eq!(a.tick(at(105)).len(), 2);
                        a
                    },
                    moments: [at(105), at(106), at(103), at(105)],
                    own: own("v2"),
                    written: a_renews.clone(),
                    cells: "
                        Fencing: Fence
                        Holding/Unsettled+renewal:
                        Holding/Unsettled+renewal:
                        Holding/Pulling:
                        Holding/Unsettled:
                        Holding/Unsettled:
                        Holding/Unsettled+renewal: Ping
                        Holding/Unsettled+renewal:
                        Holding/Unsettled+renewal: refused: a drain to b is under way
                        Holding/Unsettled+renewal:
                        Holding/Unsettled+renewal:",
                },
                Row {
                    build: || {
                        let mut a = holding_a();
                        let taken = View::watched(record(Some("c"), 3, "v9"), false);
                        assert_eq!(a.observed(&taken, at(101)).len(), 1);
                        a
                    },
                    moments: [at(101), at(101), at(101), at(101)],
                    own: own("v2"),
                    written: a_renews,
                    cells: "
                        Fencing:
                        Fencing:
                        Fencing:
                        Fencing:
                        Fencing:
                        Fencing:
                        Fencing:
                        Fencing:
                        Fencing: refused: this machine does not hold the volume
                        Quiescing: Quiesce
                        Fencing:",
                },
            ];
            let (mut got, mut wanted) = (Vec::new(), Vec::new());
            for row in &rows {
                let phase = phase(&(row.build)());
                let cells: Vec<&str> = row
                    .cells
                    .lines()
                    .map(str::trim)
                    .filter(|cell| !cell.is_empty())
                    .collect();
                assert_eq!(cells.len(), 11, "{phase}: a cell for every input");
                for (input, (outcome, cell)) in inputs(row).iter().zip(cells).enumerate() {
                    got.push(format!("{phase} x input {input}: {outcome}"));
                    wanted.push(format!("{phase} x input {input}: {cell}"));
                }
            }
            assert_eq!(got, wanted);
            // Every phase the type can hold is a row's: `phase` names each
            // of its twenty by one name.
            let phases: BTreeSet<String> = rows.iter().map(|row| phase(&(row.build)())).collect();
            assert_eq!(phases.len(), 20);
        }
    }
}
