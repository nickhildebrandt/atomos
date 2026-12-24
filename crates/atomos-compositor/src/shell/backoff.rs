// SPDX-License-Identifier: GPL-3.0-or-later

//! When a component that ended is started again: the rulebook's R22.38
//! (desktop-quality ST-2). The first restart waits 100 ms, each one after
//! it twice as long as the one before, up to 5 s; a component that ran a
//! minute without ending starts again from 100 ms. A component that ended
//! more than five times within a minute is not started again: its sixth end
//! in 60 s gives it up, as systemd's start limit gives a unit up, and the
//! fallback is the emergency launcher's (roadmap M22.13).

/// The wait before the first restart, in microseconds: 100 ms.
pub const FIRST_DELAY_US: i64 = 100_000;

/// The longest wait before a restart, in microseconds: 5 s.
pub const LONGEST_DELAY_US: i64 = 5_000_000;

/// The window the restarts are counted in, in microseconds: 60 s.
pub const WINDOW_US: i64 = 60_000_000;

/// The most restarts within [`WINDOW_US`].
pub const RESTARTS: usize = 5;

/// What follows an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Started again at this time, in microseconds of `CLOCK_MONOTONIC`.
    RestartAt(i64),
    /// Not started again: it ended too often.
    GiveUp,
}

/// One component's ends, and the wait before its next start.
#[derive(Debug, Clone, Default)]
pub struct Backoff {
    /// The times it ended within the window, oldest first.
    ends: Vec<i64>,
    /// The wait before the last restart.
    delay_us: i64,
}

impl Backoff {
    /// The component ended at `now_us`, having started at `started_us`:
    /// when it starts again, if it does.
    pub fn ended(&mut self, started_us: i64, now_us: i64) -> Next {
        self.ends.retain(|end| now_us - end < WINDOW_US);
        self.ends.push(now_us);
        if self.ends.len() > RESTARTS {
            return Next::GiveUp;
        }
        self.delay_us = if self.delay_us == 0 || now_us - started_us >= WINDOW_US {
            FIRST_DELAY_US
        } else {
            (self.delay_us * 2).min(LONGEST_DELAY_US)
        };
        Next::RestartAt(now_us + self.delay_us)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Backoff, FIRST_DELAY_US, LONGEST_DELAY_US, Next, RESTARTS, WINDOW_US};

    #[test]
    fn the_waits_double_from_100_ms_and_the_sixth_end_in_a_minute_gives_up() {
        let mut backoff = Backoff::default();
        let mut now = 1_000_000;
        let mut waits = Vec::new();
        for _ in 0..RESTARTS {
            let Next::RestartAt(at) = backoff.ended(now - 10, now) else {
                panic!("given up too soon");
            };
            waits.push(at - now);
            now = at + 10;
        }
        assert_eq!(waits, [100_000, 200_000, 400_000, 800_000, 1_600_000]);
        assert_eq!(backoff.ended(now - 10, now), Next::GiveUp);
    }

    #[test]
    fn the_wait_stops_at_5_s_and_a_minute_s_run_starts_it_again() {
        let mut backoff = Backoff::default();
        // Ends 20 s apart: never more than five within a minute.
        let mut now = 0;
        let mut last = 0;
        for _ in 0..12 {
            now += 20_000_000;
            let Next::RestartAt(at) = backoff.ended(now - 1, now) else {
                panic!("given up");
            };
            last = at - now;
        }
        assert_eq!(last, LONGEST_DELAY_US);
        // A minute's run without an end: from 100 ms again.
        now += 2 * WINDOW_US;
        assert_eq!(
            backoff.ended(now - WINDOW_US, now),
            Next::RestartAt(now + FIRST_DELAY_US)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_wait_is_within_its_bounds_and_never_more_than_five_in_a_minute(
            gaps in proptest::collection::vec(0_i64..30_000_000, 1..40),
        ) {
            let mut backoff = Backoff::default();
            let mut now = 0_i64;
            let mut restarts: Vec<i64> = Vec::new();
            for gap in gaps {
                let started = now;
                now += gap;
                match backoff.ended(started, now) {
                    Next::RestartAt(at) => {
                        let wait = at - now;
                        prop_assert!((FIRST_DELAY_US..=LONGEST_DELAY_US).contains(&wait));
                        restarts.retain(|restart| now - restart < WINDOW_US);
                        restarts.push(now);
                        prop_assert!(restarts.len() <= RESTARTS);
                        now = at;
                    }
                    Next::GiveUp => break,
                }
            }
        }
    }
}
