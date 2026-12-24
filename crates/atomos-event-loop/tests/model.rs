// SPDX-License-Identifier: Apache-2.0

//! The loop held to a model of its own: sequences of insertions, removals
//! and dispatches drawn at random, each step's answer compared with what a
//! model of the sources' places and the timers' heap says it must be.

mod common;

use std::io::{self, Write as _};
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_event_loop::{Error, EventLoop, Generic, TimeoutAction, Timer};
use proptest::prelude::{Just, Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::Failed;

/// One step of a sequence.
#[derive(Debug, Clone)]
enum Step {
    /// A timer inserted: due at once or never, and fired once or at every
    /// dispatch from then on.
    Timer { due: bool, again: bool },
    /// A readable descriptor inserted, whose callback fails.
    Failing,
    /// The source of the token issued at this place in the sequence of
    /// tokens -- modulo their number -- removed.
    Remove(usize),
    /// One dispatch that waits for nothing.
    Dispatch,
}

/// What a source of the model is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Timer { due: bool, again: bool },
    Failing,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        4 => (prop::bool::ANY, prop::bool::ANY).prop_map(|(due, again)| Step::Timer { due, again }),
        1 => Just(Step::Failing),
        3 => (0..64_usize).prop_map(Step::Remove),
        4 => Just(Step::Dispatch),
    ];
    prop::collection::vec(step, 1..48)
}

/// The fault of an answer the model does not expect.
fn kind(answer: &Result<(), Error>) -> &'static str {
    match answer {
        Ok(()) => "ok",
        Err(Error::Source(_)) => "source",
        Err(Error::Stale) => "stale",
        Err(Error::Ended) => "ended",
        Err(_) => "another",
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: decision 0149 §4 (every failure returned; a timer fires
    /// once for its deadline) and its amendment of 2026-12-23 (a failed
    /// dispatch ends the loop; a token names one source for good).
    /// Technique: property, sequences of operations drawn against a model.
    /// Oracle: invariant, the model of the places and the heap.
    #[test]
    fn every_sequence_of_insertions_removals_and_dispatches_answers_as_the_model_does(
        steps in steps()
    ) {
        let mut event_loop = EventLoop::<Vec<usize>>::new().expect("a loop");
        let handle = event_loop.handle();
        // The model: each token's source while it is in the loop, and
        // whether the loop has ended.
        let mut model: Vec<Option<Kind>> = Vec::new();
        let mut tokens = Vec::new();
        let mut ended = false;
        // The writing ends of the failing sources' pipes, kept open.
        let mut writers: Vec<io::PipeWriter> = Vec::new();
        for step in steps {
            match step {
                Step::Timer { due, again } => {
                    let id = model.len();
                    let timer = Timer::from_duration(if due { Duration::ZERO } else { Duration::MAX });
                    let inserted = handle.insert_source(timer, move |_, fired: &mut Vec<usize>| {
                        fired.push(id);
                        if again {
                            TimeoutAction::ToDuration(Duration::ZERO)
                        } else {
                            TimeoutAction::Drop
                        }
                    });
                    match inserted {
                        Ok(token) => {
                            prop_assert!(!ended);
                            model.push(Some(Kind::Timer { due, again }));
                            tokens.push(token);
                        }
                        Err(error) => prop_assert_eq!((ended, kind(&Err(error))), (true, "ended")),
                    }
                }
                Step::Failing => {
                    let (reader, mut writer) = io::pipe().expect("a pipe");
                    writer.write_all(b"x").expect("written");
                    writers.push(writer);
                    let failing = Generic::<_, Failed>::new(OwnedFd::from(reader));
                    let inserted = handle.insert_source(failing, |(), _: &mut Vec<usize>| Err(Failed));
                    match inserted {
                        Ok(token) => {
                            prop_assert!(!ended);
                            model.push(Some(Kind::Failing));
                            tokens.push(token);
                        }
                        Err(error) => prop_assert_eq!((ended, kind(&Err(error))), (true, "ended")),
                    }
                }
                Step::Remove(at) => {
                    if tokens.is_empty() {
                        continue;
                    }
                    let at = at % tokens.len();
                    let answer = handle.remove(tokens[at]);
                    let expected = if ended {
                        "ended"
                    } else if model[at].take().is_some() {
                        "ok"
                    } else {
                        "stale"
                    };
                    prop_assert_eq!(kind(&answer), expected);
                }
                Step::Dispatch => {
                    let mut fired = Vec::new();
                    let answer = event_loop.dispatch(Some(Duration::ZERO), &mut fired);
                    if ended {
                        prop_assert_eq!(kind(&answer), "ended");
                        prop_assert_eq!(fired, Vec::<usize>::new());
                        continue;
                    }
                    // The descriptors first: a failing one ends the
                    // dispatch, and the loop, before any timer fires.
                    if model.contains(&Some(Kind::Failing)) {
                        prop_assert_eq!(kind(&answer), "source");
                        prop_assert_eq!(fired, Vec::<usize>::new());
                        ended = true;
                        continue;
                    }
                    prop_assert_eq!(kind(&answer), "ok");
                    let mut due: Vec<usize> = Vec::new();
                    for (id, place) in model.iter_mut().enumerate() {
                        if let Some(Kind::Timer { due: true, again }) = *place {
                            due.push(id);
                            if !again {
                                *place = None;
                            }
                        }
                    }
                    fired.sort_unstable();
                    prop_assert_eq!(fired, due);
                }
            }
        }
        // No token named two sources.
        let mut distinct = tokens.clone();
        distinct.sort_unstable_by_key(|token| format!("{token:?}"));
        distinct.dedup();
        prop_assert!(distinct.len() == tokens.len(), "{:?}", tokens);
        // The loop's own count of its sources is the model's.
        let live = model.iter().flatten().count();
        if !ended {
            prop_assert_eq!(
                format!("{handle:?}"),
                format!("LoopHandle {{ sources: {live}, .. }}")
            );
        }
    }
}
