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

use std::rc::Rc;
use std::time::Duration;

use atomos_compositor::time::microseconds;
use atomos_monotonic::{Moved, Now as _};

/// Where a stepped clock starts, in microseconds: a moved clock's origin,
/// [`Moved::ORIGIN`], a thousand seconds, so that no time a test reads is
/// near nought, where a wrong subtraction would hide.
pub(crate) const START_US: i64 = 1_000_000_000;

/// A moved clock read in microseconds, which stands until it is moved; its
/// copies are the same clock.
#[derive(Debug, Clone)]
pub(crate) struct Stepped(Rc<Moved>);

impl Stepped {
    /// A clock at [`START_US`].
    pub(crate) fn new() -> Self {
        Self(Rc::new(Moved::new()))
    }

    /// The clock moved on to `time_us`, where that is later than it
    /// stands: a clock that went back would be no monotonic one.
    pub(crate) fn reach(&self, time_us: i64) {
        let ahead = u64::try_from(time_us - self.now()).unwrap_or(0);
        self.0.advance(Duration::from_micros(ahead));
    }

    /// The clock moved on by `by_us`.
    pub(crate) fn advance(&self, by_us: i64) {
        let by = u64::try_from(by_us)
            .unwrap_or_else(|_| panic!("a monotonic clock moves on: {by_us} us"));
        self.0.advance(Duration::from_micros(by));
    }

    /// The moved clock it reads, for a screen to read too.
    pub(crate) fn moved(&self) -> Rc<Moved> {
        Rc::clone(&self.0)
    }

    /// Now, on this clock.
    pub(crate) fn now(&self) -> i64 {
        self.0
            .monotonic()
            .map(microseconds)
            .expect("a moved clock says its time")
    }
}
