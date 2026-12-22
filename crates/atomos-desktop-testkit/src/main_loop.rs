// SPDX-License-Identifier: Apache-2.0

//! The main loop run by a test, each way bounded by a deadline: until a
//! condition holds, and until what is pending is dispatched.

use std::time::{Duration, Instant};

use gtk::glib;

/// How often a wait for a condition looks again: the tick that wakes an
/// iteration which would otherwise wait for an event.
const TICK: Duration = Duration::from_millis(10);

/// Runs the main loop until `done`, or `deadline` has passed.
pub fn ran_until(deadline: Instant, done: impl Fn() -> bool) {
    let tick = glib::timeout_add_local(TICK, || glib::ControlFlow::Continue);
    let context = glib::MainContext::default();
    while !done() && Instant::now() < deadline {
        context.iteration(true);
    }
    tick.remove();
}

/// Dispatches what the main loop has pending until nothing is, or
/// `deadline` has passed: a loop that never idles -- an animation, a
/// source that runs on -- is not waited on past it.
pub fn drained(deadline: Instant) {
    let context = glib::MainContext::default();
    while Instant::now() < deadline && context.iteration(false) {}
}
