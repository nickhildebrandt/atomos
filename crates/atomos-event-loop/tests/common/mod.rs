// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

use std::fmt::Debug;
use std::time::Duration;

use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
use atomos_testkit::timeout::Timeout;

/// One dispatch that waits for nothing.
pub(crate) fn look<Data>(event_loop: &mut EventLoop<Data>, data: &mut Data) {
    event_loop
        .dispatch(Some(Duration::ZERO), data)
        .expect("dispatched");
}

/// How many sources the loop holds, as its handle says.
pub(crate) fn sources<Data>(event_loop: &EventLoop<Data>) -> String {
    format!("{:?}", event_loop.handle())
}

atomos_error::error! {
    /// A callback's own error, a type of the tests'.
    #[error("the callback failed")]
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Failed;
}

/// What a test's loop is handed: what its sources told, and whether its
/// bound has passed.
#[derive(Debug)]
pub(crate) struct Told<T> {
    pub(crate) told: Vec<T>,
    pub(crate) expired: bool,
}

impl<T> Default for Told<T> {
    fn default() -> Self {
        Self {
            told: Vec::new(),
            expired: false,
        }
    }
}

/// The loop dispatched until what its sources told satisfies `done`, or
/// until a timer of its own at [`Timeout::Answer`] says the bound has
/// passed, which fails the test; what was told.
pub(crate) fn told_until<T: Debug>(
    event_loop: &mut EventLoop<Told<T>>,
    done: impl Fn(&[T]) -> bool,
) -> Vec<T> {
    let bound = event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Timeout::Answer.duration()),
            |_, told: &mut Told<T>| {
                told.expired = true;
                TimeoutAction::Drop
            },
        )
        .expect("a bound");
    let mut told = Told::default();
    while !done(&told.told) && !told.expired {
        event_loop.dispatch(None, &mut told).expect("dispatched");
    }
    assert!(!told.expired, "not told within the bound: {:?}", told.told);
    event_loop
        .handle()
        .remove(bound)
        .expect("the bound taken out");
    told.told
}
