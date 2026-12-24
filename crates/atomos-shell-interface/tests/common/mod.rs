// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window-less test targets share: the main context run until
//! something happened.

use std::time::{Duration, Instant};

use atomos_testkit::timeout::Timeout;

/// Runs the main context until `done`, or fails the test past the
/// answer's bound.
pub(crate) fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(5));
    }
}
