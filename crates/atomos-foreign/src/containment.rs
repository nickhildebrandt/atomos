// SPDX-License-Identifier: Apache-2.0

//! A callback's body contained (decision 0422 section 5.1): no panic
//! unwinds into a C library.
//!
//! Since Rust 1.81 an unwind out of an `extern "C"` function aborts the
//! process, and a C library's frames between a panic and its catch are no
//! frames Rust may unwind through: so every callback a binding hands a
//! library runs its body through [`contain`], which catches the panic and
//! answers the value the library reads as a failure. The panic is not
//! lost: it is kept in the binding's [`Caught`], which the binding holds
//! where its callbacks reach it -- the box of the call's user data, or a
//! slot of the object the library calls back for -- and resumed by
//! [`Caught::resume`] as soon as the foreign call that called back has
//! returned, on the caller's thread, so that the caller sees the panic as
//! if its own code had raised it. The language's abort at the border is the
//! backstop, never the plan.

use std::any::Any;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The slot a binding keeps a callback's panic in, from the callback that
/// raised it to the return of the foreign call that called it back.
///
/// It is `Send` and `Sync`, so that a binding keeps it wherever its library
/// lets a callback reach the caller's state -- a slot of an object's extra
/// data among them, which a library's object may carry from thread to
/// thread -- behind a lock that is free whenever no callback panics.
#[derive(Default)]
pub struct Caught {
    /// The payload of the first panic since the slot was last resumed.
    panic: Mutex<Option<Box<dyn Any + Send>>>,
}

impl Caught {
    /// A slot that holds no panic.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            panic: Mutex::new(None),
        }
    }

    /// Whether the slot holds a panic not yet resumed.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.payload().is_some()
    }

    /// Resumes the panic the slot holds, with its payload, and empties the
    /// slot; returns where it holds none. A binding calls it as soon as the
    /// foreign call its callbacks ran under has returned.
    pub fn resume(&self) {
        // Taken before the unwind, so that the lock is let go first.
        let panic = self.payload().take();
        if let Some(panic) = panic {
            resume_unwind(panic);
        }
    }

    /// Keeps `panic`, unless the slot holds one already: the first panic of
    /// a call is its cause, and a callback the library calls after it --
    /// to clean up, or because it goes on -- runs in the state the first
    /// one left, so a panic of its is a consequence and is dropped.
    ///
    /// A payload dropped is dropped once the lock is let go, and its drop
    /// is contained too: a payload's own `Drop` may panic, and that panic
    /// would otherwise unwind out of [`contain`] into the library. What
    /// such a drop panics with is forgotten, never dropped, since dropping
    /// it could panic again.
    fn keep(&self, panic: Box<dyn Any + Send>) {
        let dropped = {
            let mut slot = self.payload();
            if slot.is_some() {
                Some(panic)
            } else {
                *slot = Some(panic);
                None
            }
        };
        if let Some(dropped) = dropped
            && let Err(again) = catch_unwind(AssertUnwindSafe(move || drop(dropped)))
        {
            std::mem::forget(again);
        }
    }

    /// The slot's content, locked. No code panics while it is locked, so
    /// the lock is never poisoned; were it, the content is still whole.
    fn payload(&self) -> MutexGuard<'_, Option<Box<dyn Any + Send>>> {
        self.panic.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Caught {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Caught")
            .field("holds", &self.holds())
            .finish()
    }
}

/// `body`'s answer, or `failure` where it panicked, its panic kept in
/// `caught` for the binding to resume once the foreign call has returned.
///
/// The body is run as unwind-safe ([`AssertUnwindSafe`]): whatever state a
/// panic leaves it in is seen next by the unwind the binding resumes, which
/// carries on in the caller exactly as a panic of the caller's own code
/// would; the library between them is handed `failure` and nothing of that
/// state, and the binding reaches it again only after it has resumed.
pub fn contain<T>(caught: &Caught, failure: T, body: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(answer) => answer,
        Err(panic) => {
            caught.keep(panic);
            failure
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

    use proptest::prelude::*;

    use super::{Caught, contain};

    /// The panic `caught` resumes, caught again: its payload.
    fn resumed(caught: &Caught) -> Box<dyn std::any::Any + Send> {
        catch_unwind(AssertUnwindSafe(|| caught.resume())).expect_err("a panic resumed")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BINDING-1. Technique: property-based, any answer
        /// and any failure value. Oracle: the specification -- a body that
        /// returns gives its answer and keeps nothing, and a resume then
        /// returns.
        #[test]
        fn a_body_that_returns_gives_its_answer_and_keeps_nothing(
            answer in any::<i64>(),
            failure in any::<i64>(),
        ) {
            let caught = Caught::new();
            prop_assert_eq!(contain(&caught, failure, || answer), answer);
            prop_assert!(!caught.holds());
            caught.resume();
        }

        /// Verifies: REQ-BINDING-1. Technique: property-based, any payload
        /// of a text and any of another type. Oracle: the specification --
        /// a body that panics gives the failure value, and the slot resumes
        /// exactly its payload once, then holds nothing.
        #[test]
        fn a_body_that_panics_gives_the_failure_and_its_panic_is_resumed_once(
            words in ".*",
            number in any::<u64>(),
            failure in any::<i64>(),
            answer in any::<i64>(),
        ) {
            let caught = Caught::new();
            let said = words.clone();
            prop_assert_eq!(contain(&caught, failure, || -> i64 { panic_any(said) }), failure);
            prop_assert!(caught.holds());
            let payload = resumed(&caught);
            prop_assert_eq!(payload.downcast_ref::<String>(), Some(&words));
            prop_assert!(!caught.holds());
            caught.resume();
            prop_assert_eq!(contain(&caught, failure, || -> i64 { panic_any(number) }), failure);
            let payload = resumed(&caught);
            prop_assert_eq!(payload.downcast_ref::<u64>(), Some(&number));
            prop_assert_eq!(contain(&caught, failure, || answer), answer, "the slot serves again");
        }

        /// Verifies: REQ-BINDING-1. Technique: property-based, two panics
        /// of one call. Oracle: the specification -- the first panic is the
        /// call's cause and is the one resumed; the second is dropped.
        #[test]
        fn of_two_panics_before_a_resume_the_first_is_kept(
            first in any::<u32>(),
            second in any::<u32>(),
        ) {
            let caught = Caught::new();
            contain(&caught, (), || panic_any(first));
            contain(&caught, (), || panic_any(second));
            let payload = resumed(&caught);
            prop_assert_eq!(payload.downcast_ref::<u32>(), Some(&first));
            prop_assert!(!caught.holds());
        }
    }

    /// A panic's payload whose drop panics in turn.
    struct Burst;

    impl Drop for Burst {
        fn drop(&mut self) {
            panic!("the payload's own drop");
        }
    }

    /// Verifies: REQ-BINDING-1. Technique: error guessing, a second panic
    /// whose payload panics when dropped. Oracle: the specification --
    /// nothing unwinds out of `contain`: the second call answers its
    /// failure value, the first panic is the one resumed, and the slot is
    /// free for the next call.
    #[test]
    fn a_dropped_payload_that_panics_unwinds_nothing_out_of_contain() {
        let caught = Caught::new();
        assert_eq!(contain(&caught, -1, || -> i32 { panic_any(7_u32) }), -1);
        let second = catch_unwind(AssertUnwindSafe(|| {
            contain(&caught, -2, || -> i32 { panic_any(Burst) })
        }));
        assert_eq!(second.ok(), Some(-2), "no unwind out of contain");
        assert_eq!(resumed(&caught).downcast_ref::<u32>(), Some(&7));
        assert!(!caught.holds());
        assert_eq!(contain(&caught, -1, || 3), 3);
    }

    /// Verifies: REQ-BINDING-1. Technique: equivalence partitioning, an
    /// empty slot and one holding a panic, the callbacks run on a thread of
    /// their own as a library's object carried there runs them. Oracle:
    /// the specification -- the slot is `Send` and `Sync`, empty by
    /// default, says whether it holds a panic, and keeps a panic raised on
    /// another thread for the caller's to resume.
    #[test]
    fn a_slot_is_shared_between_threads_and_says_what_it_holds() {
        let caught = Caught::default();
        // One body type, both ways: a callback that sometimes panics.
        let bodies: [Box<dyn FnOnce() -> i32 + Send>; 2] = [
            Box::new(|| 1),
            Box::new(|| -> i32 { panic!("a callback's own") }),
        ];
        let answers = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    bodies.map(|body| {
                        let holds = format!("{caught:?}");
                        (contain(&caught, -1, body), holds)
                    })
                })
                .join()
                .expect("the thread contains its callbacks' panics")
        });
        assert_eq!(
            answers,
            [
                (1, "Caught { holds: false }".to_owned()),
                (-1, "Caught { holds: false }".to_owned())
            ]
        );
        assert_eq!(format!("{caught:?}"), "Caught { holds: true }");
        assert_eq!(
            resumed(&caught).downcast_ref::<&str>(),
            Some(&"a callback's own")
        );
    }
}
