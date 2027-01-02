// SPDX-License-Identifier: Apache-2.0

//! The wall clock a claim reads and the waits it makes, behind one seam its
//! tests replace with a clock of their own that moves the machine's laid-out
//! files as time passes (decision 0263).
//!
//! The wall clock is `CLOCK_REALTIME`: a sleep is judged by it, never by the
//! machine's own counters of sleep (the rulebook's R22.55, SP-16). A series
//! that only counts how long passed while the machine stays awake -- the
//! `discharge` capture's -- is timed by the boot's clock instead
//! ([`Steady`]).

use std::time::{Duration, SystemTime};

use atomos_syscall::time::{ClockId, clock_gettime};

/// A clock and a way to wait.
pub trait Pace {
    /// The clock now, in nanoseconds: the wall clock's since the epoch
    /// ([`Wall`]), the boot's since it began ([`Steady`]).
    fn now(&mut self) -> i64;

    /// Wait `duration`.
    fn pause(&mut self, duration: Duration);
}

/// The machine's own wall clock, and its own waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Wall;

impl Pace for Wall {
    fn now(&mut self) -> i64 {
        // A clock before 1970 or past 2262 is no clock a claim can judge
        // by, and reads as either end.
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_nanos()).unwrap_or(i64::MAX)
            })
    }

    fn pause(&mut self, duration: Duration) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the seam's real side: the wall clock's own pause, the duration a claim asks to pass, which no event ends"
        )]
        std::thread::sleep(duration);
    }
}

/// The boot's monotonic clock (`CLOCK_MONOTONIC`), and the machine's own
/// waits: a series timed by it is timed by how long passed, which no step
/// of the wall clock -- NTP's, a person's -- bends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Steady;

impl Pace for Steady {
    fn now(&mut self) -> i64 {
        clock_gettime(ClockId::Monotonic).map_or(0, |now| {
            now.tv_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(now.tv_nsec)
        })
    }

    fn pause(&mut self, duration: Duration) {
        Wall.pause(duration);
    }
}

/// `nanoseconds` in whole microseconds, rounded towards zero.
#[must_use]
pub const fn microseconds(nanoseconds: i64) -> i64 {
    nanoseconds / 1_000
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Pace, Steady, Wall, microseconds};

    #[test]
    fn the_wall_clock_moves_on_by_at_least_a_pause() {
        let mut wall = Wall;
        let before = wall.now();
        wall.pause(Duration::from_millis(2));
        let after = wall.now();
        assert!(after - before >= 2_000_000, "{before} then {after}");
        // 2025-01-01 in nanoseconds: the clock is a date's, not a count's.
        assert!(before > 1_735_689_600_000_000_000);
    }

    #[test]
    fn the_boot_s_clock_moves_on_by_at_least_a_pause_and_counts_from_the_boot() {
        let mut steady = Steady;
        let before = steady.now();
        steady.pause(Duration::from_millis(2));
        let after = steady.now();
        assert!(after - before >= 2_000_000, "{before} then {after}");
        assert!(before > 0 && before < Wall.now(), "{before}");
    }

    #[test]
    fn nanoseconds_are_said_in_whole_microseconds() {
        assert_eq!(microseconds(1_999), 1);
        assert_eq!(microseconds(-1_999), -1);
    }
}
