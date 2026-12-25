// SPDX-License-Identifier: Apache-2.0

//! Where a volume's [`Agent`](super::Agent) is: its phases, each carrying
//! every fact that holds in it alone (CONTRIBUTING §7a rule 17) -- a
//! copy's refusal, an acquisition's kind, a holder's course and the one
//! write of its own each phase may have out -- and the moves between a
//! holder's phases that the agent makes by value.

use std::time::Duration;

use super::{Action, Answer, Record, Refusal, Survey};
use crate::clock::Moment;
use crate::copies::Snapshot;
use crate::generation::Generation;
use crate::timing::Timing;

/// Where an agent is: each phase carries every fact that holds in it alone
/// (CONTRIBUTING §7a rule 17), and nothing beside it is meaningful in only
/// some phases.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum State {
    /// Started, nothing mounted: the volume not quiesced yet.
    Starting,
    /// The volume being quiesced, after a start or a fence.
    Quiescing,
    /// A copy holder, watching the Lease.
    Copy {
        /// The record it last saw, and since when by its clock.
        seen: Option<Seen>,
        /// Why it last did not take the volume over, or confirm it, since
        /// it last held the volume or started.
        refused: Option<Refusal>,
    },
    /// A copy holder that may take over but for the copies: the machines
    /// asked for theirs, their answers awaited.
    Surveying {
        /// The record it last saw, and since when by its clock.
        seen: Seen,
        /// The holder it would take the volume over from, if one is named.
        from: Option<String>,
        /// The record it would write.
        takeover: Record,
        /// When the machines were asked.
        asked: Moment,
        /// Why it last did not take the volume over, or confirm it.
        refused: Option<Refusal>,
    },
    /// A Lease that names this machine, the machines asked for their
    /// copies before it is confirmed.
    Confirming {
        /// The record that names it.
        record: Record,
        /// When the machines were asked.
        asked: Moment,
        /// Why it last did not take the volume over, or confirm it.
        refused: Option<Refusal>,
    },
    /// A write of the Lease that would change its holder sent, its answer
    /// awaited.
    Acquiring {
        /// When it was sent.
        sent: Moment,
        /// The record's version it was written over.
        expected: String,
        /// What the write is.
        kind: Acquisition,
        /// Why it last did not take the volume over, or confirm it: for a
        /// release, the newer copy it was released for.
        refused: Option<Refusal>,
    },
    /// The holder.
    Holding(Held),
    /// Fencing itself: the workload being stopped.
    Fencing {
        /// The generation it held in.
        generation: Generation,
    },
}

/// What an acquiring agent wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Acquisition {
    /// A takeover, weighed on the machines' answers to its question.
    Takeover {
        /// When the question was asked: the takeover promotes on its own
        /// answer only where that is heard within a watchdog's interval of
        /// it.
        asked: Moment,
    },
    /// A confirmation of a Lease that names this machine.
    Confirmation,
    /// A Lease that names this machine left to nobody, one generation on,
    /// for a newer copy to take: whatever its answer, it promotes nothing.
    Release,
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
    /// Whether it serves or drains, with the write of its own each awaits.
    pub course: Course,
}

/// A holder's course: serving the volume, or draining it to another
/// machine, each with the one write of its own it may have out.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Course {
    /// Serving the volume.
    Serving {
        /// A renewal awaiting its answer, if one is out.
        renewal: Option<Outstanding>,
    },
    /// A drain under way.
    Draining(Drain),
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

/// How far a drain got. Every phase but [`Phase::Handing`] may have a
/// renewal out; that one has its handover out, and a renewal waits for its
/// answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Phase {
    /// The workload asked to stop.
    Stopping {
        /// A renewal awaiting its answer, if one is out.
        renewal: Option<Outstanding>,
    },
    /// The final snapshot asked for.
    Snapshotting {
        /// A renewal awaiting its answer, if one is out.
        renewal: Option<Outstanding>,
    },
    /// The target asked to pull the final snapshot; no handover written.
    Pulling(Pull),
    /// The Lease's handover written, its answer awaited.
    Handing {
        /// The final snapshot the target holds.
        last: Snapshot,
        /// The handover.
        handover: Outstanding,
    },
    /// A handover written whose answer told nothing -- lost, a conflict, or
    /// the version it was written over -- so that it may yet have been
    /// applied: the next record read says, and the drain is never given up
    /// for its bound meanwhile. A renewal answered as written proves it was
    /// not, and the drain pulls again ([`Phase::Pulling`]).
    Unsettled(Pull),
}

/// A drain waiting for its target to hold the final snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pull {
    /// The final snapshot the target is to hold.
    pub last: Snapshot,
    /// A renewal awaiting its answer, if one is out.
    pub renewal: Option<Outstanding>,
    /// When it asked the machines whether the target holds it, if their
    /// answers are awaited.
    pub asked: Option<Moment>,
}

impl Held {
    /// The holder read `record` at `now`, `machine` its own: a stale read
    /// changes nothing, its own record is known anew -- and its drain asks
    /// whether the target holds the final snapshot -- and another's demotes
    /// or fences it ([`Held::left`]).
    pub(super) fn observed(
        mut self,
        machine: &str,
        record: &Record,
        watchdog: Duration,
        now: Moment,
    ) -> (State, Vec<Action>) {
        if record.transitions < self.generation.transitions() {
            // A stale read: the admission policy only ever raises the
            // generation.
            return (State::Holding(self), Vec::new());
        }
        if record.names(machine) && record.transitions == self.generation.transitions() {
            self.version = Some(record.version.clone());
            let actions = asked_for_the_handover(&mut self.course, watchdog, now);
            return (State::Holding(self), actions);
        }
        self.left(record)
    }

    /// The holder's write out was answered with `answer`, which bought a
    /// belief until `bought` where it renewed; `names_me` where the record
    /// answered names its machine.
    pub(super) fn answered(
        self,
        bought: Moment,
        answer: &Answer,
        names_me: bool,
    ) -> (State, Vec<Action>) {
        let (expected, course) = self.course.answered();
        let held = Held { course, ..self };
        match answer {
            Answer::Written(record) if Some(&record.version) == expected.as_ref() => {
                let unsure = Held {
                    version: None,
                    ..held
                };
                (State::Holding(unsure), Vec::new())
            }
            Answer::Written(record)
                if names_me && record.transitions == held.generation.transitions() =>
            {
                let renewed = Held {
                    version: Some(record.version.clone()),
                    belief_end: held.belief_end.max(bought),
                    course: held.course.renewed(),
                    ..held
                };
                (State::Holding(renewed), Vec::new())
            }
            // The handover written, or another's record answered.
            Answer::Written(record) => held.left(record),
            Answer::Conflict | Answer::Lost => {
                let unsure = Held {
                    version: None,
                    ..held
                };
                (State::Holding(unsure), Vec::new())
            }
        }
    }

    /// The holder of `machine` at `now`, holding by `timing`: fenced where
    /// it may hold no more, its drain given up where it missed its bound
    /// before any handover, and a renewal sent when one is due and no write
    /// of its own is out.
    pub(super) fn tick(self, machine: &str, timing: &Timing, now: Moment) -> (State, Vec<Action>) {
        if !timing.holds(self.belief_end, now) {
            let generation = self.generation;
            return (
                State::Fencing { generation },
                vec![Action::Fence { generation }],
            );
        }
        let mut actions = Vec::new();
        let course = match self.course {
            Course::Draining(drain) if now.since(drain.since) > drain.within => {
                match drain.phase.given_up() {
                    Ok(renewal) => {
                        actions.push(Action::Restart);
                        Course::Serving { renewal }
                    }
                    Err(phase) => Course::Draining(Drain { phase, ..drain }),
                }
            }
            course => course,
        };
        let mut held = Held { course, ..self };
        if now.since(held.last_sent) >= timing.renewal()
            && let Some(version) = &held.version
            && let Some(slot @ None) = held.course.renewal()
        {
            actions.push(Action::Write {
                expected: version.clone(),
                record: Record {
                    holder: Some(machine.to_owned()),
                    transitions: held.generation.transitions(),
                    version: version.clone(),
                },
            });
            *slot = Some(Outstanding {
                sent: now,
                expected: version.clone(),
            });
            held.last_sent = now;
        }
        actions.push(Action::Ping);
        (State::Holding(held), actions)
    }

    /// The holder met `record`, which names another or moved on: demoted
    /// to a copy where it is the handover its drain wrote, fenced
    /// otherwise.
    fn left(self, record: &Record) -> (State, Vec<Action>) {
        let generation = self.generation;
        if handed(&self, record) {
            let copy = State::Copy {
                seen: None,
                refused: None,
            };
            return (copy, vec![Action::Demote { generation }]);
        }
        // Another holds the volume, or the record moved on: stop.
        (
            State::Fencing { generation },
            vec![Action::Fence { generation }],
        )
    }
}

impl Course {
    /// The write of its own awaiting its answer, if one is out.
    pub(super) fn write(&self) -> Option<&Outstanding> {
        match self {
            Course::Serving { renewal } => renewal.as_ref(),
            Course::Draining(drain) => drain.phase.write(),
        }
    }

    /// The write answered: what it was written over, and the course with
    /// no write out -- a handover's outcome open ([`Phase::Unsettled`]).
    pub(super) fn answered(self) -> (Option<String>, Course) {
        match self {
            Course::Serving { renewal } => (
                renewal.map(|renewal| renewal.expected),
                Course::Serving { renewal: None },
            ),
            Course::Draining(drain) => {
                let (expected, phase) = drain.phase.answered();
                (expected, Course::Draining(Drain { phase, ..drain }))
            }
        }
    }

    /// A renewal answered as written: a handover whose outcome was open
    /// was not applied, and never will be, as the version moved on; the
    /// drain pulls again, within its bound.
    pub(super) fn renewed(self) -> Course {
        match self {
            Course::Draining(Drain {
                phase: Phase::Unsettled(pull),
                target,
                since,
                within,
            }) => Course::Draining(Drain {
                phase: Phase::Pulling(pull),
                target,
                since,
                within,
            }),
            course => course,
        }
    }

    /// The place a renewal is written into, where one may be sent: every
    /// course but a handover's out.
    pub(super) fn renewal(&mut self) -> Option<&mut Option<Outstanding>> {
        match self {
            Course::Serving { renewal } => Some(renewal),
            Course::Draining(drain) => match &mut drain.phase {
                Phase::Stopping { renewal } | Phase::Snapshotting { renewal } => Some(renewal),
                Phase::Pulling(pull) | Phase::Unsettled(pull) => Some(&mut pull.renewal),
                Phase::Handing { .. } => None,
            },
        }
    }
}

impl Phase {
    /// The write of its own awaiting its answer, if one is out.
    pub(super) fn write(&self) -> Option<&Outstanding> {
        match self {
            Phase::Stopping { renewal } | Phase::Snapshotting { renewal } => renewal.as_ref(),
            Phase::Pulling(pull) | Phase::Unsettled(pull) => pull.renewal.as_ref(),
            Phase::Handing { handover, .. } => Some(handover),
        }
    }

    /// The write answered: what it was written over, and the phase with no
    /// write out.
    pub(super) fn answered(self) -> (Option<String>, Phase) {
        let expected = |renewal: Option<Outstanding>| renewal.map(|renewal| renewal.expected);
        match self {
            Phase::Stopping { renewal } => (expected(renewal), Phase::Stopping { renewal: None }),
            Phase::Snapshotting { renewal } => {
                (expected(renewal), Phase::Snapshotting { renewal: None })
            }
            Phase::Pulling(mut pull) => (expected(pull.renewal.take()), Phase::Pulling(pull)),
            Phase::Unsettled(mut pull) => (expected(pull.renewal.take()), Phase::Unsettled(pull)),
            Phase::Handing { last, handover } => (
                Some(handover.expected),
                Phase::Unsettled(Pull {
                    last,
                    renewal: None,
                    asked: None,
                }),
            ),
        }
    }

    /// Whether a handover was written whose outcome is open: out, or its
    /// answer told nothing.
    pub(super) fn handed(&self) -> bool {
        matches!(self, Phase::Handing { .. } | Phase::Unsettled(_))
    }

    /// The drain given up for its bound: the renewal it had out, which the
    /// holder serving again awaits -- or the phase as it is, where a
    /// handover was written, whose outcome is open.
    pub(super) fn given_up(self) -> Result<Option<Outstanding>, Phase> {
        match self {
            Phase::Stopping { renewal } | Phase::Snapshotting { renewal } => Ok(renewal),
            Phase::Pulling(pull) => Ok(pull.renewal),
            phase @ (Phase::Handing { .. } | Phase::Unsettled(_)) => Err(phase),
        }
    }
}

/// The phase after the machines answered the question a confirmation of
/// `record` asked, weighed as `weighed`: the Lease written again where this
/// copy is the newest; released -- left to nobody, one generation on --
/// where another's is newer and a generation is left to count; a copy
/// again otherwise.
pub(super) fn confirmed(
    record: Record,
    weighed: Result<(), Refusal>,
    refused: Option<Refusal>,
    now: Moment,
) -> (State, Vec<Action>) {
    let (kind, written, refused) = match (weighed, record.transitions.next()) {
        (Ok(()), _) => (Acquisition::Confirmation, record.clone(), refused),
        // A takeover applied after its answers' promises lapsed, behind a
        // copy that received meanwhile -- or behind the former holder's own
        // final snapshot, which a takeover passes over and a confirmation
        // does not: the Lease is left to nobody, for the newest to take.
        (Err(refusal @ Refusal::NewerCopy { .. }), Some(transitions)) => {
            let released = Record {
                holder: None,
                transitions,
                version: record.version.clone(),
            };
            (Acquisition::Release, released, Some(refusal))
        }
        (Err(refusal), _) => {
            return (
                State::Copy {
                    seen: None,
                    refused: Some(refusal),
                },
                Vec::new(),
            );
        }
    };
    let acquiring = State::Acquiring {
        sent: now,
        expected: record.version.clone(),
        kind,
        refused,
    };
    let write = Action::Write {
        expected: record.version,
        record: written,
    };
    (acquiring, vec![write])
}

/// Whether `record` is the handover `held`'s drain wrote: the drain's
/// target, one generation on.
fn handed(held: &Held, record: &Record) -> bool {
    match &held.course {
        Course::Draining(drain) => {
            drain.phase.handed()
                && record.names(&drain.target)
                && Some(record.transitions)
                    == held.generation.taken_over().map(Generation::transitions)
        }
        Course::Serving { .. } => false,
    }
}

/// A holder that read its own record while its drain waits for the target
/// to hold the final snapshot: the machines asked for their copies, where
/// no write of its own is out and no question whose answers can still come
/// in time.
fn asked_for_the_handover(course: &mut Course, watchdog: Duration, now: Moment) -> Vec<Action> {
    let Course::Draining(Drain {
        phase:
            Phase::Pulling(Pull {
                renewal: None,
                asked,
                ..
            })
            | Phase::Unsettled(Pull {
                renewal: None,
                asked,
                ..
            }),
        ..
    }) = course
    else {
        return Vec::new();
    };
    if asked.is_some_and(|asked| now.since(asked) < watchdog) {
        return Vec::new();
    }
    *asked = Some(now);
    vec![Action::Survey { from: None }]
}

/// A holder whose drain asked at `asked` whether its target holds the
/// final snapshot heard `survey`: the question answered, and where it was
/// heard in time, the target holds the final snapshot and no write of its
/// own is out, the Lease handed to the target -- or written again, where
/// an earlier handover's answer told nothing and the record is still its
/// own.
pub(super) fn handed_or_pulled(
    held: &mut Held,
    asked: Moment,
    in_time: bool,
    survey: &Survey,
    now: Moment,
) -> Vec<Action> {
    let Held {
        generation,
        version,
        course: Course::Draining(drain),
        ..
    } = held
    else {
        return Vec::new();
    };
    let (Phase::Pulling(pull) | Phase::Unsettled(pull)) = &mut drain.phase else {
        return Vec::new();
    };
    if pull.asked != Some(asked) {
        return Vec::new();
    }
    pull.asked = None;
    let pulled = in_time && survey.newest(&drain.target) == Some(pull.last);
    let (Some(version), Some(next), None, true) = (
        version.as_ref(),
        generation.taken_over(),
        &pull.renewal,
        pulled,
    ) else {
        return Vec::new();
    };
    let handover = Record {
        holder: Some(drain.target.clone()),
        transitions: next.transitions(),
        version: version.clone(),
    };
    drain.phase = Phase::Handing {
        last: pull.last,
        handover: Outstanding {
            sent: now,
            expected: version.clone(),
        },
    };
    vec![Action::Write {
        expected: version.clone(),
        record: handover,
    }]
}
