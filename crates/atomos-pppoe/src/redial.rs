// SPDX-License-Identifier: Apache-2.0

//! How long a host waits before it dials a provider's line again: waits
//! that double with each failure in a row, from a first to a last, each
//! spread a little either way -- and the one rule after a refusal, which
//! both ends of a line know: a provider may lock an account, or a card,
//! that keeps trying (quirk Q-11).
//!
//! Pure, as the rest of the crate: the randomness a wait is spread by is
//! handed in as a number drawn by the caller. The PPPoE client of atomos's
//! network manager waits by it, the keyring paces NetworkManager's dials by
//! it until that client replaces NetworkManager ([decision
//! 0032](../../../docs/decisions/0032-networkmanager-asks-the-keyring.md),
//! amended 2026-12-27), and the tests that stand a provider in front of a
//! machine count the machine's tries by it.

use std::time::Duration;

/// How far either way a wait before dialling again is spread, in percent:
/// the jitter that keeps the hosts behind one concentrator from dialling it
/// in step after the same outage.
pub const SPREAD: u32 = 20;

/// Waits before dialling again that double with each failure in a row,
/// from the first to the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    /// The wait after the first failure.
    pub first: Duration,
    /// The longest wait, which each one past it is.
    pub last: Duration,
}

impl Waits {
    /// The wait after the failure that is the `count`th in a row, counted
    /// from nought, before it is spread: [`Waits::first`] doubled `count`
    /// times, never past [`Waits::last`].
    #[must_use]
    pub fn nominal(&self, count: u32) -> Duration {
        self.first.saturating_mul(1 << count.min(16)).min(self.last)
    }

    /// [`Waits::nominal`] of `count`, spread by [`SPREAD`] percent with
    /// `drawn`, a number drawn at random.
    #[must_use]
    pub fn after(&self, count: u32, drawn: u64) -> Duration {
        spread(self.nominal(count), SPREAD, drawn)
    }
}

/// The waits after the concentrator refused the session, the method or the
/// password (quirk Q-11): half a minute, doubling to five minutes.
pub const REFUSED: Waits = Waits {
    first: Duration::from_secs(30),
    last: Duration::from_mins(5),
};

/// `around`, spread by up to `percent` either way by `drawn`, a number
/// drawn at random: one of the `2 * percent + 1` whole percentages from
/// `100 - percent` to `100 + percent` of it, `drawn` modulo their count,
/// to the nanosecond. A spread is a hundred percent at the most, and a wait
/// past the longest a `Duration` holds is that longest.
#[must_use]
pub fn spread(around: Duration, percent: u32, drawn: u64) -> Duration {
    const NANOS: u128 = 1_000_000_000;
    let percent = percent.min(100);
    let width = u64::from(2 * percent + 1);
    let picked = u32::try_from(drawn % width).unwrap_or(percent);
    let nanos = around.as_nanos() * u128::from(100 - percent + picked) / 100;
    u64::try_from(nanos / NANOS).map_or(Duration::MAX, |seconds| {
        Duration::new(seconds, u32::try_from(nanos % NANOS).unwrap_or(0))
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{any, proptest};

    use super::{REFUSED, SPREAD, spread};

    /// Verifies: REQ-PPPOE-12. Technique: boundary. Oracle: specification.
    /// A refusal is dialled again only after waits that double from half a
    /// minute to five minutes (quirk Q-11): the count at the first wait,
    /// the last doubling and far past it.
    #[test]
    fn the_waits_after_refusals_double_from_half_a_minute_to_five_minutes() {
        let nominal: Vec<Duration> = (0..7).map(|count| REFUSED.nominal(count)).collect();
        assert_eq!(
            nominal,
            [30, 60, 120, 240, 300, 300, 300].map(Duration::from_secs)
        );
        assert_eq!(REFUSED.nominal(u32::MAX), Duration::from_mins(5));
    }

    /// Verifies: REQ-PPPOE-12. Technique: boundary. Oracle: specification.
    /// A spread's ends are its stated percentages either way, the drawn
    /// number at each end and past it; a spread past a hundred percent is
    /// a hundred, and a wait past what a `Duration` holds the longest --
    /// the longest above its stated one, never below it.
    #[test]
    fn a_spread_runs_from_its_percentage_below_to_its_percentage_above() {
        let around = Duration::from_secs(10);
        assert_eq!(spread(around, 20, 0), Duration::from_secs(8));
        assert_eq!(spread(around, 20, 20), Duration::from_secs(10));
        assert_eq!(spread(around, 20, 40), Duration::from_secs(12));
        assert_eq!(spread(around, 20, 41), Duration::from_secs(8));
        assert_eq!(spread(around, 0, u64::MAX), around);
        assert_eq!(spread(around, 150, 0), Duration::ZERO);
        assert_eq!(spread(around, 150, 200), Duration::from_secs(20));
        assert_eq!(spread(Duration::MAX, 20, 40), Duration::MAX);
        assert_eq!(spread(Duration::MAX, 20, 20), Duration::MAX);
        assert_eq!(
            spread(Duration::MAX, 20, 0),
            Duration::new(u64::MAX / 5 * 4, 799_999_999)
        );
        assert_eq!(
            spread(Duration::from_nanos(1_000_000_001), 20, 39),
            Duration::from_nanos(1_190_000_001)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PPPOE-12. Technique: property. Oracle: invariant.
        /// Every wait after a refusal is within [`SPREAD`] percent either
        /// way of [`super::Waits::nominal`], over every count and drawn
        /// number.
        #[test]
        fn every_wait_is_within_its_spread_of_the_stated_one(count in any::<u32>(), drawn in any::<u64>()) {
            let wait = REFUSED.after(count, drawn);
            let stated = REFUSED.nominal(count);
            proptest::prop_assert!(wait >= stated * (100 - SPREAD) / 100);
            proptest::prop_assert!(wait <= stated * (100 + SPREAD) / 100);
        }
    }
}
