// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The clock the clients' windows are counted on
//! ([`crate::quota::DISPATCH_WINDOW`]): which span of its window a client's
//! dispatch began in, and so which of its dispatches the window still
//! holds.
//!
//! The compositor counts them on [`Monotonic`], the time that passes. A
//! test hands [`super::Clients::on`] a clock of its own, which moves only
//! as the test moves it, so that which bursts of a client share a window
//! is what the test says however long the machine keeps a dispatch from
//! its processor: a dispatch is counted in the span it began in, and on a
//! starved machine the dispatch of one burst lasted 1.94 s of the clock,
//! which put the burst written after it a window later (M0.404). The
//! deadline of one dispatch counts processor time, not this clock, and so
//! needs none of its own.
//!
//! Beside the compositor's own `atomos_compositor::time::Clock` on
//! purpose, not a second way to the same answer: that one says
//! `CLOCK_MONOTONIC` in microseconds, the unit of the kernel's stamp of a
//! page flip, which its frames are compared with, and fails where the
//! kernel would not say it (`Errno`); this one says an [`Instant`], the
//! unit the clients' windows ([`crate::quota`]) are kept and compared in
//! below the compositor, and cannot fail. One derived from the other would
//! convert on every dispatch of every client and carry an error no window
//! can act on; and this crate, which the compositor depends on, cannot
//! take the compositor's.

use std::fmt::Debug;
use std::time::Instant;

/// A clock the clients' windows are counted on.
pub trait Clock: Debug + Send + Sync {
    /// Now: never earlier than an earlier reading.
    fn now(&self) -> Instant;
}

/// The time that passes, `CLOCK_MONOTONIC` as [`Instant`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{Clock as _, Monotonic};

    #[test]
    fn the_monotonic_clock_is_the_time_that_passes() {
        let before = Instant::now();
        let read = Monotonic.now();
        let after = Instant::now();
        assert!((before..=after).contains(&read));
    }
}
