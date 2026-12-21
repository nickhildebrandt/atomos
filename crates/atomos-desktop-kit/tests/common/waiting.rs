// SPDX-License-Identifier: Apache-2.0

//! How the kit's test targets that drive the main context wait for a
//! condition: an answer's timeout at most. A module apart from `common`,
//! so that a target that drives no main context compiles none of it
//! (CONTRIBUTING 5d rule 30).

use std::time::Instant;

use atomos_desktop_kit::operations::DELAY;
use atomos_testkit::timeout::Timeout;

/// Runs the main context until `done`, an answer's timeout at most.
#[track_caller]
pub(crate) fn awaited(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    // A tick, so that an iteration that waits for nothing else returns.
    let tick = glib::timeout_add_local(DELAY / 20, || glib::ControlFlow::Continue);
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(true);
    }
    tick.remove();
}
