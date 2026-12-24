// SPDX-License-Identifier: GPL-3.0-or-later

//! A clock the test moves, for a session whose frames a test counts.
//!
//! On the real clock, a frame's vertical blank is wherever the machine's
//! load let the session draw it: a test that counts frames, aims one at a
//! blank or reads how far a passage moved between two counted what the
//! load did (a passage's first frame at 0.42 of its way where 0.3 was the
//! most, a frame shown 200 ms after its blank not counted late, on gate
//! machines at two to four times their processors, 2026-12-23). The
//! headless screen handed a [`Stepped`] clock reads its blanks from it, and
//! the session every time it is handed; the clock moves only where the test
//! moves it -- to the session's next deadline, as its loop would wake --
//! so that what the test counts is what the session did.

use std::cell::Cell;
use std::rc::Rc;

use atomos_compositor::time::Clock;
use atomos_syscall_process::Errno;

/// Where a stepped clock starts, in microseconds: a thousand seconds, so
/// that no time a test reads is near nought, where a wrong subtraction
/// would hide.
pub(crate) const START_US: i64 = 1_000_000_000;

/// A clock that stands until it is moved; its copies are the same clock.
#[derive(Debug, Clone)]
pub(crate) struct Stepped(Rc<Cell<i64>>);

impl Stepped {
    /// A clock at [`START_US`].
    pub(crate) fn new() -> Self {
        Self(Rc::new(Cell::new(START_US)))
    }

    /// The clock moved on to `time_us`, where that is later than it
    /// stands: a clock that went back would be no monotonic one.
    pub(crate) fn reach(&self, time_us: i64) {
        self.0.set(self.0.get().max(time_us));
    }

    /// The clock moved on by `by_us`.
    pub(crate) fn advance(&self, by_us: i64) {
        assert!(by_us >= 0, "a monotonic clock moves on: {by_us} us");
        self.0.set(self.0.get() + by_us);
    }

    /// Now, on this clock.
    pub(crate) fn now(&self) -> i64 {
        self.0.get()
    }
}

impl Clock for Stepped {
    fn now_us(&self) -> Result<i64, Errno> {
        Ok(self.0.get())
    }
}
