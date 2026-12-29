// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/smooth_refresh.cpp`; ported to Rust as a pure value
//! the window asks.
//!
//! The process table's smooth refresh (upstream's `src/smooth_refresh.cpp`,
//! the setting `smooth-refresh`): where the System Monitor's own share of
//! the processors stays above a fifth, the table is made less often, by a
//! tenth at a time, up to twice the period a person chose; once the share
//! stays below again, it comes back by a tenth at a time. Two looks in a
//! row must agree, so that one spike does not move it.

/// The share, in percent of the machine, above which the period grows.
pub(crate) const HIGH: f64 = 22.0;

/// The share below which it shrinks back.
pub(crate) const LOW: f64 = 18.0;

/// The shortest period, in milliseconds: upstream's `MIN_UPDATE_INTERVAL`.
pub(crate) const SHORTEST: u32 = 1_000;

/// The longest: upstream's `MAX_UPDATE_INTERVAL`.
pub(crate) const LONGEST: u32 = 100_000;

/// The period of the table, as the System Monitor's own load moves it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Refresh {
    configured: u32,
    interval: u32,
    last: f64,
}

impl Refresh {
    /// The period of `configured` milliseconds a person chose, not moved
    /// yet.
    #[must_use]
    pub fn new(configured: u32) -> Self {
        let configured = configured.clamp(SHORTEST, LONGEST);
        Self {
            configured,
            interval: configured,
            last: LOW,
        }
    }

    /// The period now, in milliseconds.
    #[must_use]
    pub const fn interval(&self) -> u32 {
        self.interval
    }

    /// The period after a look at which the System Monitor's own share of
    /// the machine was `share` percent.
    pub fn next(&mut self, share: f64) -> u32 {
        let share = share.clamp(0.0, 100.0);
        let interval = if share > HIGH && self.last > HIGH {
            self.interval.saturating_mul(11) / 10
        } else if self.interval != self.configured && share < LOW && self.last < LOW {
            self.interval.saturating_mul(9) / 10
        } else {
            self.interval
        };
        self.interval = interval
            .clamp(self.configured, self.configured.saturating_mul(2))
            .clamp(SHORTEST, LONGEST);
        self.last = share;
        self.interval
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::collection::vec;
    use proptest::prelude::{prop_assert, proptest};

    use super::{LONGEST, Refresh, SHORTEST};

    #[test]
    fn a_busy_monitor_slows_by_a_tenth_and_comes_back() {
        let mut refresh = Refresh::new(3_000);
        assert_eq!(refresh.interval(), 3_000);
        assert_eq!(refresh.next(30.0), 3_000, "one look is a spike");
        assert_eq!(refresh.next(30.0), 3_300);
        assert_eq!(refresh.next(30.0), 3_630);
        for _ in 0..20 {
            refresh.next(90.0);
        }
        assert_eq!(refresh.interval(), 6_000, "at most twice the period chosen");
        assert_eq!(refresh.next(5.0), 6_000, "one quiet look is not enough");
        assert_eq!(refresh.next(5.0), 5_400);
        for _ in 0..20 {
            refresh.next(5.0);
        }
        assert_eq!(refresh.interval(), 3_000);
        assert_eq!(refresh.next(20.0), 3_000);
    }

    #[test]
    fn a_period_chosen_beyond_the_bounds_is_held_to_them() {
        assert_eq!(Refresh::new(10).interval(), SHORTEST);
        let mut longest = Refresh::new(u32::MAX);
        assert_eq!(longest.interval(), LONGEST);
        longest.next(99.0);
        assert_eq!(longest.next(99.0), LONGEST);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_period_stays_between_the_chosen_and_twice_it(
            configured in 1_000_u32..=50_000,
            shares in vec(floats::within(0.0_f64..100.0), 0..40),
        ) {
            let mut refresh = Refresh::new(configured);
            for share in shares {
                let interval = refresh.next(share);
                prop_assert!(interval >= configured && interval <= configured * 2);
            }
        }
    }
}
