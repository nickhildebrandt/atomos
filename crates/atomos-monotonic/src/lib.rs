// SPDX-License-Identifier: Apache-2.0

//! The one monotonic clock a wait is counted on (§5d rule 28).
//!
//! A wait that asks again until a bound it keeps -- a machine settling, a
//! lock let go -- reads the time and takes its pauses through one seam,
//! [`Clock`]: in a program the kernel's monotonic clock and a sleep of the
//! thread, [`Monotonic`]; in a test a clock that only its pauses, and what
//! the test says took time, move, [`Moved`]. So the test holds the bound to
//! the question it falls on, however loaded the machine it runs on is
//! (§5d rule 45): a bound the code keeps is held by its cause, never by the
//! run queue of a shared machine.
//!
//! A wait written over the seam, asking every second for at most a minute:
//! a program hands it [`Monotonic`], and a test a [`Moved`] clock, on which
//! the minute passes without a second slept:
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_monotonic::{Clock, Moved};
//!
//! /// Whether `ready` held within a minute, asked every second on `clock`.
//! fn settled(clock: &impl Clock, mut ready: impl FnMut() -> bool) -> bool {
//!     let bound = clock.now() + Duration::from_secs(60);
//!     while !ready() {
//!         if clock.now() >= bound {
//!             return false;
//!         }
//!         clock.pause(Duration::from_secs(1));
//!     }
//!     true
//! }
//!
//! let clock = Moved::new();
//! let mut asked = 0;
//! assert!(settled(&clock, || {
//!     asked += 1;
//!     asked == 3
//! }));
//! assert_eq!(clock.passed(), Duration::from_secs(2));
//! assert!(!settled(&clock, || false));
//! assert_eq!(clock.passed(), Duration::from_secs(62));
//! ```
//!
//! And the pauses a run of failures waits between its tries, which grow:
//! the one doubling [`Backoff`], each wait spread by a [`Spread`] where
//! the caller asks -- arithmetic on durations alone, which a wait on this
//! clock or on a loop's timer waits out.

#![forbid(unsafe_code)]

mod backoff;

use std::cell::Cell;
use std::time::{Duration, Instant};

pub use backoff::{Backoff, Spread};

/// The time a wait is counted in: the monotonic clock it reads, and the
/// pause between two of its questions. One seam for both, so that a test's
/// clock moves by the pauses as by the asking.
pub trait Clock {
    /// The time now.
    fn now(&self) -> Instant;

    /// Wait for `pause`.
    fn pause(&self, pause: Duration);
}

/// The machine's own clock: [`Instant`], the kernel's `CLOCK_MONOTONIC`,
/// and a sleep of the thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&self, pause: Duration) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one seam a wait's pause is taken through (§5d rule 28): each caller's \
                      pause says why where it calls it, and a test moves the clock instead"
        )]
        std::thread::sleep(pause);
    }
}

/// A clock that moves only when it is told to: by a pause, and by whatever
/// a test says its asking took ([`Moved::advance`]). It starts at an instant
/// of its own and never sleeps.
#[derive(Debug)]
pub struct Moved {
    /// Where it started.
    origin: Instant,
    /// Where it is.
    now: Cell<Instant>,
}

impl Moved {
    /// A clock at an instant of its own.
    #[must_use]
    pub fn new() -> Self {
        let origin = Instant::now();
        Self {
            origin,
            now: Cell::new(origin),
        }
    }

    /// The clock `by` later, as if something took that long.
    pub fn advance(&self, by: Duration) {
        self.now.set(self.now.get() + by);
    }

    /// How far it has moved since it started.
    #[must_use]
    pub fn passed(&self) -> Duration {
        self.now.get().duration_since(self.origin)
    }
}

impl Default for Moved {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for Moved {
    fn now(&self) -> Instant {
        self.now.get()
    }

    fn pause(&self, pause: Duration) {
        self.advance(pause);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Clock, Monotonic, Moved};

    /// A pause the machine's own clock is made to take, brief so that the
    /// test is.
    const BRIEF: Duration = Duration::from_millis(5);

    #[test]
    fn the_machine_s_clock_moves_by_at_least_its_pause() {
        let before = Monotonic.now();
        Monotonic.pause(BRIEF);
        assert!(Monotonic.now().duration_since(before) >= BRIEF);
    }

    #[test]
    fn a_moved_clock_moves_by_its_pauses_and_advances_alone() {
        let clock = Moved::default();
        let started = clock.now();
        assert_eq!(clock.passed(), Duration::ZERO);
        clock.pause(Duration::from_secs(15));
        clock.advance(Duration::from_secs(45));
        clock.pause(Duration::from_nanos(1));
        let moved = Duration::from_secs(60) + Duration::from_nanos(1);
        assert_eq!(clock.now().duration_since(started), moved);
        assert_eq!(clock.passed(), moved);
        // Read again, it has not moved by itself.
        assert_eq!(clock.now().duration_since(started), moved);
    }
}
