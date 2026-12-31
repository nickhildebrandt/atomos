// SPDX-License-Identifier: Apache-2.0

//! A recorded history of operations on shared state, in the form Jepsen
//! records one and Elle reads it (Kingsbury and Alvaro, PVLDB 14(3);
//! decision 0259's sources): logical processes, each running one
//! operation at a time, each operation an invocation and then its
//! completion -- [`Step::Ok`], [`Step::Failed`] where it definitely did
//! not happen, [`Step::Unknown`] where it may have --, every event taken
//! under one lock with its index and its time since the history began on
//! the monotonic clock, so that the index orders the events as time does.
//! What an operation is and what its completion holds is the caller's
//! type; the history pairs each invocation with its completion
//! ([`History::operations`]).
//!
//! Beside it, the checks of a set of names that operations add to and
//! read ([`set`]): every add acknowledged is in every read that began
//! after it, and no two acknowledged adds report the same resulting count
//! -- the two checks that named a lost write first when the vault's lock
//! was taken away (assurance-r15, `docs/ci.md`, "Exploration"), where a
//! check of the dependency graph alone named none.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Where an operation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// Begun.
    Invoked,
    /// Done, its result known.
    Ok,
    /// Definitely not done: nothing of it took effect.
    Failed,
    /// Ended without a result known: it may or may not have taken effect,
    /// and its process invokes nothing after it.
    Unknown,
}

/// One event of a history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event<O> {
    /// Its place in the history, from nought.
    pub index: usize,
    /// When, since the history began.
    pub time: Duration,
    /// The process, by its number.
    pub process: usize,
    /// Where its operation is.
    pub step: Step,
    /// The operation: as invoked, or as completed with what it returned.
    pub operation: O,
}

/// A history being recorded, from any thread.
#[derive(Debug)]
pub struct Recorder<O> {
    began: Instant,
    events: Mutex<Vec<Event<O>>>,
}

impl<O> Default for Recorder<O> {
    fn default() -> Self {
        Self {
            began: Instant::now(),
            events: Mutex::new(Vec::new()),
        }
    }
}

impl<O> Recorder<O> {
    /// `operation` recorded at `step` for `process`, now.
    ///
    /// # Panics
    ///
    /// Where another thread panicked while it recorded.
    pub fn record(&self, process: usize, step: Step, operation: O) {
        let mut events = self.events.lock().expect("no recording panicked");
        let index = events.len();
        events.push(Event {
            index,
            time: self.began.elapsed(),
            process,
            step,
            operation,
        });
    }

    /// The history recorded.
    ///
    /// # Panics
    ///
    /// Where a thread panicked while it recorded.
    #[must_use]
    pub fn history(self) -> History<O> {
        History {
            events: self.events.into_inner().expect("no recording panicked"),
        }
    }
}

/// A history, its events in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History<O> {
    /// Every event.
    pub events: Vec<Event<O>>,
}

/// An operation of a history: its invocation, and its completion where it
/// has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation<'a, O> {
    /// The invocation.
    pub invoked: &'a Event<O>,
    /// The completion: none where the history ended first.
    pub completed: Option<&'a Event<O>>,
}

/// A history out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unformed {
    /// A process invoked an operation while its last was open.
    #[error("event {index}: process {process} invokes while its last operation is open")]
    Overlapping {
        /// The event.
        index: usize,
        /// The process.
        process: usize,
    },
    /// A process completed an operation it never invoked.
    #[error("event {index}: process {process} completes an operation it never invoked")]
    Uninvoked {
        /// The event.
        index: usize,
        /// The process.
        process: usize,
    },
    /// A process invoked an operation after one ended unknown.
    #[error("event {index}: process {process} invokes after an operation ended unknown")]
    AfterUnknown {
        /// The event.
        index: usize,
        /// The process.
        process: usize,
    },
}

impl<O> History<O> {
    /// Every operation, in the order of its invocation, each with its
    /// completion.
    ///
    /// # Errors
    ///
    /// [`Unformed`]: a process that is not single-threaded.
    pub fn operations(&self) -> Result<Vec<Operation<'_, O>>, Unformed> {
        let mut open: std::collections::BTreeMap<usize, usize> = std::collections::BTreeMap::new();
        let mut ended: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        let mut operations: Vec<Operation<'_, O>> = Vec::new();
        for event in &self.events {
            let (index, process) = (event.index, event.process);
            if event.step == Step::Invoked {
                if ended.contains(&process) {
                    return Err(Unformed::AfterUnknown { index, process });
                }
                if open.insert(process, operations.len()).is_some() {
                    return Err(Unformed::Overlapping { index, process });
                }
                operations.push(Operation {
                    invoked: event,
                    completed: None,
                });
            } else {
                let at = open
                    .remove(&process)
                    .ok_or(Unformed::Uninvoked { index, process })?;
                operations[at].completed = Some(event);
                if event.step == Step::Unknown {
                    ended.insert(process);
                }
            }
        }
        Ok(operations)
    }
}

/// The checks of a set of names that operations add to and read.
pub mod set {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use super::{History, Step, Unformed};

    /// An operation on the set.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Op {
        /// A name added; completed, the set's count after it, where the
        /// store says it.
        Add {
            /// The name, which no other add adds.
            name: String,
            /// The count the store reported after it.
            count: Option<u64>,
        },
        /// The set read; completed, what it held.
        Read {
            /// The names read.
            names: Option<BTreeSet<String>>,
        },
    }

    /// What a history of the set breaks.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Anomaly {
        /// A name added twice: the history is outside the checks' domain,
        /// whose adds are of fresh names.
        AddedTwice {
            /// The name.
            name: String,
        },
        /// An add acknowledged before a read began, missing from it: a lost
        /// write, or a read of an older state than real time allows.
        Lost {
            /// The name.
            name: String,
            /// When its add was acknowledged.
            acknowledged: Duration,
            /// When the read that misses it began.
            read: Duration,
            /// The process that read.
            reader: usize,
        },
        /// Two acknowledged adds reported the same count of the set.
        SameCount {
            /// The count.
            count: u64,
            /// The names, the first acknowledged first.
            names: [String; 2],
        },
    }

    /// What breaks `history`, in the order found: the adds' freshness,
    /// then real time, then the counts.
    ///
    /// # Errors
    ///
    /// [`Unformed`]: a history not of single-threaded processes.
    pub fn anomalies(history: &History<Op>) -> Result<Vec<Anomaly>, Unformed> {
        let operations = history.operations()?;
        let mut found = Vec::new();
        let mut names = BTreeSet::new();
        for operation in &operations {
            if let Op::Add { name, .. } = &operation.invoked.operation
                && !names.insert(name.as_str())
            {
                found.push(Anomaly::AddedTwice { name: name.clone() });
            }
        }
        // Each add acknowledged, with its place in the history, its moment
        // and what it reported: the order is the events', exact where two
        // moments read the same.
        let acknowledged: Vec<(&str, usize, Duration, Option<u64>)> = operations
            .iter()
            .filter_map(|operation| {
                let completed = operation.completed?;
                match (&completed.operation, completed.step) {
                    (Op::Add { name, count }, Step::Ok) => {
                        Some((name.as_str(), completed.index, completed.time, *count))
                    }
                    _ => None,
                }
            })
            .collect();
        for operation in &operations {
            let Some(completed) = operation.completed else {
                continue;
            };
            let (Op::Read { names: Some(read) }, Step::Ok) = (&completed.operation, completed.step)
            else {
                continue;
            };
            let began = operation.invoked;
            for (name, index, at, _) in &acknowledged {
                if *index < began.index && !read.contains(*name) {
                    found.push(Anomaly::Lost {
                        name: (*name).to_owned(),
                        acknowledged: *at,
                        read: began.time,
                        reader: completed.process,
                    });
                }
            }
        }
        let mut counted: BTreeMap<u64, &str> = BTreeMap::new();
        for (name, _, _, count) in &acknowledged {
            let Some(count) = count else {
                continue;
            };
            if let Some(first) = counted.insert(*count, name) {
                found.push(Anomaly::SameCount {
                    count: *count,
                    names: [first.to_owned(), (*name).to_owned()],
                });
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::set::{Anomaly, Op, anomalies};
    use super::{Event, History, Recorder, Step, Unformed};

    /// An add of `name`, reporting `count` where it completes.
    fn add(name: &str, count: Option<u64>) -> Op {
        Op::Add {
            name: name.to_owned(),
            count,
        }
    }

    /// A read, holding `names` where it completes.
    fn read(names: Option<&[&str]>) -> Op {
        Op::Read {
            names: names.map(|names| names.iter().map(|name| (*name).to_owned()).collect()),
        }
    }

    /// A history of `events`, each `(process, step, operation)`, a second
    /// apart in their order.
    fn history(events: Vec<(usize, Step, Op)>) -> History<Op> {
        History {
            events: events
                .into_iter()
                .enumerate()
                .map(|(index, (process, step, operation))| Event {
                    index,
                    time: Duration::from_secs(u64::try_from(index).expect("small")),
                    process,
                    step,
                    operation,
                })
                .collect(),
        }
    }

    /// Specification (the recorder): every event in the order recorded,
    /// indexed, its time never before the one before it, from any thread.
    #[test]
    fn the_recorder_keeps_every_event_in_order_with_its_index_and_time() {
        let recorder = Recorder::default();
        std::thread::scope(|scope| {
            for process in 0..4 {
                let recorder = &recorder;
                scope.spawn(move || {
                    for _ in 0..25 {
                        recorder.record(process, Step::Invoked, read(None));
                        recorder.record(process, Step::Ok, read(Some(&[])));
                    }
                });
            }
        });
        let history = recorder.history();
        assert_eq!(history.events.len(), 200);
        for (index, pair) in history.events.windows(2).enumerate() {
            assert_eq!((pair[0].index, pair[1].index), (index, index + 1));
            assert!(pair[0].time <= pair[1].time);
        }
        assert_eq!(history.operations().expect("formed").len(), 100);
    }

    /// Partition of the histories no single-threaded process makes: two
    /// invocations open, a completion of nothing, an invocation after an
    /// unknown end -- and an operation the history ended before.
    #[test]
    fn a_history_of_a_process_that_is_not_single_threaded_is_unformed() {
        let unformed = |events| history(events).operations().expect_err("unformed");
        assert_eq!(
            unformed(vec![
                (0, Step::Invoked, read(None)),
                (0, Step::Invoked, read(None))
            ]),
            Unformed::Overlapping {
                index: 1,
                process: 0
            }
        );
        assert_eq!(
            unformed(vec![(3, Step::Ok, read(Some(&[])))]),
            Unformed::Uninvoked {
                index: 0,
                process: 3
            }
        );
        assert_eq!(
            unformed(vec![
                (1, Step::Invoked, add("a", None)),
                (1, Step::Unknown, add("a", None)),
                (1, Step::Invoked, read(None)),
            ]),
            Unformed::AfterUnknown {
                index: 2,
                process: 1
            }
        );
        let open = history(vec![(0, Step::Invoked, read(None))]);
        let operations = open.operations().expect("formed");
        assert_eq!(operations[0].completed, None);
    }

    /// Specification (real time): an add acknowledged before a read began
    /// is in it; one acknowledged after the read began, or failed, or of
    /// an unknown end, need not be; a read the history ended before holds
    /// nothing to judge.
    #[test]
    fn an_add_acknowledged_before_a_read_began_is_in_it() {
        let held = history(vec![
            (0, Step::Invoked, add("a", Some(1))),
            (0, Step::Ok, add("a", Some(1))),
            (1, Step::Invoked, read(None)),
            (2, Step::Invoked, add("b", Some(2))),
            (2, Step::Ok, add("b", Some(2))),
            (1, Step::Ok, read(Some(&["a"]))),
            (3, Step::Invoked, add("c", None)),
            (3, Step::Failed, add("c", None)),
            (4, Step::Invoked, add("d", None)),
            (4, Step::Unknown, add("d", None)),
            (1, Step::Invoked, read(None)),
            (1, Step::Ok, read(Some(&["a", "b"]))),
            (5, Step::Invoked, read(None)),
        ]);
        assert_eq!(anomalies(&held), Ok(Vec::new()));
        let lost = history(vec![
            (0, Step::Invoked, add("a", Some(1))),
            (0, Step::Ok, add("a", Some(1))),
            (1, Step::Invoked, read(None)),
            (1, Step::Ok, read(Some(&["z"]))),
        ]);
        assert_eq!(
            anomalies(&lost),
            Ok(vec![Anomaly::Lost {
                name: "a".to_owned(),
                acknowledged: lost.events[1].time,
                read: lost.events[2].time,
                reader: 1
            }])
        );
    }

    /// Specification (one count each), and the domain's precondition: two
    /// acknowledged adds of one count, and a name added twice, named.
    #[test]
    fn two_acknowledged_adds_of_one_count_and_a_name_added_twice_are_named() {
        let broken = history(vec![
            (0, Step::Invoked, add("a", None)),
            (1, Step::Invoked, add("b", None)),
            (0, Step::Ok, add("a", Some(5))),
            (1, Step::Ok, add("b", Some(5))),
            (2, Step::Invoked, add("a", None)),
            (2, Step::Failed, add("a", None)),
            (3, Step::Invoked, add("c", None)),
            (3, Step::Ok, add("c", None)),
        ]);
        assert_eq!(
            anomalies(&broken),
            Ok(vec![
                Anomaly::AddedTwice {
                    name: "a".to_owned()
                },
                Anomaly::SameCount {
                    count: 5,
                    names: ["a".to_owned(), "b".to_owned()]
                },
            ])
        );
        let unformed = history(vec![(0, Step::Ok, add("a", None))]);
        assert!(anomalies(&unformed).is_err());
    }
}
