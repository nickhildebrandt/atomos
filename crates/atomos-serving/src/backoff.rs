// SPDX-License-Identifier: Apache-2.0

//! The one doubling backoff: how long the next try waits after a run of
//! failures in a row.
//!
//! Each failure in a row waits twice as long as the one before, from the
//! first pause to the longest at most, and a success ends the run: the
//! next failure waits the first pause again. A backoff may spread each
//! pause by a share of it either way ([`Backoff::spread`]), so that the
//! hosts that failed together -- behind one provider's concentrator, say
//! -- do not try again in step; the randomness is a number the caller
//! draws and hands in ([`spread`]). It decides lengths alone -- no clock,
//! no wait, no line, no randomness of its own: the caller waits by its own
//! loop's timer and says what it says, so that a test decides all three. Every serving loop's
//! failures to accept wait by it ([`crate::accepting`]); it is the one
//! backoff for any other program that tries again after a failure, where
//! its pauses are not a protocol's own (DHCP's and PPP's timers stay their
//! standards'); the PPPoE client's waits after a failure and after a
//! refusal (quirk Q-11) are two of it, and so is the keyring's pace of the
//! PPPoE sessions NetworkManager dials (decision 0032); the forecasts', the
//! node's shipping and the program lifecycle's own backoffs are still their
//! own.

use std::time::Duration;

/// A run of failures in a row, and the pauses it waits between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// How long the first failure of a run waits.
    first: Duration,
    /// How long a failure waits at most, however many came before it.
    longest: Duration,
    /// How many failed in a row.
    failed: u32,
    /// How far either way each pause is spread, in percent: a hundred at
    /// the most.
    spread: u32,
}

impl Backoff {
    /// A backoff whose first failure waits `first`, each one after twice as
    /// long as the one before, `longest` at most: a longest shorter than the
    /// first is the first.
    #[must_use]
    pub const fn new(first: Duration, longest: Duration) -> Self {
        let longest = if longest.as_nanos() < first.as_nanos() {
            first
        } else {
            longest
        };
        Self {
            first,
            longest,
            failed: 0,
            spread: 0,
        }
    }

    /// The same backoff, each pause spread by up to `percent` of it either
    /// way ([`Backoff::failed_drawn`]): a hundred percent at the most.
    #[must_use]
    pub const fn spread(self, percent: u32) -> Self {
        Self {
            spread: if percent > 100 { 100 } else { percent },
            ..self
        }
    }

    /// The longest pause, before it is spread.
    #[must_use]
    pub const fn longest(&self) -> Duration {
        self.longest
    }

    /// The pause, before it is spread, of a failure with `before` failures
    /// before it in its run: the first pause doubled `before` times, the
    /// longest at most.
    #[must_use]
    pub fn pause(&self, before: u32) -> Duration {
        // Past 2^31 the first pause of any length is past the longest.
        self.first
            .checked_mul(1 << before.min(31))
            .map_or(self.longest, |pause| pause.min(self.longest))
    }

    /// One more failure in the run: how long it waits before the next try
    /// -- the first pause doubled once for each failure before it in the
    /// run, the longest at most --, unspread.
    pub fn failed(&mut self) -> Duration {
        let pause = self.pause(self.failed);
        self.failed = self.failed.saturating_add(1);
        pause
    }

    /// One more failure in the run, as [`Backoff::failed`] counts it: its
    /// pause spread by the backoff's share with `drawn`, a number the
    /// caller drew at random ([`spread`]).
    pub fn failed_drawn(&mut self, drawn: u64) -> Duration {
        spread(self.failed(), self.spread, drawn)
    }

    /// The pause the next failure of the run would wait, spread by the
    /// backoff's share with `drawn`, without counting it: what a try that
    /// could not be made waits before it is made again.
    #[must_use]
    pub fn next_drawn(&self, drawn: u64) -> Duration {
        spread(self.pause(self.failed), self.spread, drawn)
    }

    /// A success: the run ended, and how many failures it was -- nought
    /// where none came before.
    pub const fn succeeded(&mut self) -> u32 {
        let failed = self.failed;
        self.failed = 0;
        failed
    }

    /// How many failed in a row so far.
    #[must_use]
    pub const fn failures(&self) -> u32 {
        self.failed
    }

    /// Whether the last failure is one a run says: its first, second,
    /// fourth, eighth and on -- a line for every doubling, never one for
    /// every failure.
    #[must_use]
    pub const fn to_be_said(&self) -> bool {
        self.failed.is_power_of_two()
    }
}

/// `around`, spread by up to `percent` of it either way by `drawn`, a
/// number drawn at random: one of the `2 * percent + 1` whole percentages
/// from `100 - percent` to `100 + percent` of it, `drawn` modulo their
/// count, to the nanosecond. A spread is a hundred percent at the most, and
/// a pause past the longest a `Duration` holds is that longest.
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

    use proptest::prelude::*;

    use super::{Backoff, spread};

    /// Verifies: REQ-SERVING-5. Technique: boundary. Oracle: specification.
    #[test]
    fn each_failure_waits_twice_the_last_up_to_the_longest_and_a_success_starts_again() {
        let mut backoff = Backoff::new(Duration::from_millis(10), Duration::from_secs(1));
        let waited: Vec<u128> = (0..10).map(|_| backoff.failed().as_millis()).collect();
        assert_eq!(waited, [10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000]);
        assert_eq!(backoff.failures(), 10);
        assert_eq!(backoff.succeeded(), 10);
        assert_eq!(backoff.succeeded(), 0);
        assert_eq!(backoff.failed(), Duration::from_millis(10));
        // A longest shorter than the first is the first.
        let mut flat = Backoff::new(Duration::from_secs(2), Duration::from_secs(1));
        assert_eq!(flat.failed(), Duration::from_secs(2));
        assert_eq!(flat.failed(), Duration::from_secs(2));
        // A run longer than a pause can double stays at the longest.
        let mut long = Backoff::new(Duration::MAX, Duration::MAX);
        for _ in 0..40 {
            assert_eq!(long.failed(), Duration::MAX);
        }
    }

    /// Verifies: REQ-SERVING-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_is_to_be_said_at_its_first_failure_and_each_doubling() {
        let mut backoff = Backoff::new(Duration::from_millis(1), Duration::from_millis(1));
        let said: Vec<u32> = (1..=20)
            .filter(|_| {
                backoff.failed();
                backoff.to_be_said()
            })
            .collect();
        assert_eq!(said, [1, 2, 4, 8, 16]);
        // Nothing failed: nothing to say.
        assert!(!Backoff::new(Duration::ZERO, Duration::ZERO).to_be_said());
    }

    /// Verifies: REQ-SERVING-5. Technique: boundary. Oracle: specification.
    /// A spread's ends are its stated percentages either way, the drawn
    /// number at each end and past it; a spread past a hundred percent is
    /// a hundred, and a pause past what a `Duration` holds the longest --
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

    /// Verifies: REQ-SERVING-5. Technique: boundary. Oracle: specification.
    /// A spread backoff counts as an unspread one does and spreads each
    /// pause by its share; a pause asked for without a failure is the next
    /// one's, uncounted; and a share past a hundred percent is a hundred.
    #[test]
    fn a_spread_backoff_spreads_each_pause_and_counts_as_an_unspread_one() {
        let mut backoff = Backoff::new(Duration::from_secs(30), Duration::from_mins(5)).spread(20);
        assert_eq!(backoff.longest(), Duration::from_mins(5));
        assert_eq!(backoff.next_drawn(0), Duration::from_secs(24));
        assert_eq!(backoff.failures(), 0, "asked, not counted");
        assert_eq!(backoff.failed_drawn(0), Duration::from_secs(24));
        assert_eq!(backoff.failed_drawn(40), Duration::from_secs(72));
        assert_eq!(backoff.failed_drawn(20), Duration::from_secs(120));
        assert_eq!(backoff.pause(3), Duration::from_secs(240));
        assert_eq!(backoff.next_drawn(20), Duration::from_secs(240));
        assert_eq!(backoff.failures(), 3);
        assert_eq!(backoff.succeeded(), 3);
        assert_eq!(backoff.next_drawn(20), Duration::from_secs(30));
        let mut unspread = Backoff::new(Duration::from_secs(1), Duration::from_secs(4));
        assert_eq!(unspread.failed_drawn(u64::MAX), Duration::from_secs(1));
        let mut whole = Backoff::new(Duration::from_secs(10), Duration::from_secs(10)).spread(150);
        assert_eq!(whole.failed_drawn(0), Duration::ZERO);
        assert_eq!(whole.failed_drawn(200), Duration::from_secs(20));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SERVING-5. Technique: property. Oracle: specification.
        ///
        /// Within a run every pause is the first doubled per failure before
        /// it, capped at the longest; never shorter than the first nor
        /// longer than the longest, and never shorter than the pause
        /// before; and a success makes the next the first again.
        #[test]
        fn every_pause_is_the_first_doubled_and_capped(
            first in 0..=10_000_u64,
            longest in 0..=10_000_000_u64,
            runs in proptest::collection::vec(0..80_u32, 1..6),
        ) {
            let first = Duration::from_micros(first);
            let longest = Duration::from_micros(longest).max(first);
            let mut backoff = Backoff::new(first, longest);
            for run in runs {
                let mut before = Duration::ZERO;
                for failure in 0..run {
                    let pause = backoff.failed();
                    let doubled = first.saturating_mul(2_u32.saturating_pow(failure));
                    prop_assert_eq!(pause, doubled.min(longest));
                    prop_assert!(pause >= first && pause <= longest);
                    prop_assert!(pause >= before);
                    before = pause;
                }
                prop_assert_eq!(backoff.succeeded(), run);
            }
        }

        /// Verifies: REQ-SERVING-5. Technique: property. Oracle: invariant.
        /// Every spread pause is within its share either way of the pause
        /// it spreads, over every count of failures and drawn number.
        #[test]
        fn every_spread_pause_is_within_its_share_of_the_unspread_one(
            before in any::<u32>(),
            percent in 0..=100_u32,
            drawn in any::<u64>(),
        ) {
            let backoff = Backoff::new(Duration::from_secs(30), Duration::from_mins(5))
                .spread(percent);
            let stated = backoff.pause(before);
            let mut counted = backoff;
            for _ in 0..before.min(64) {
                counted.failed();
            }
            let spread = spread(stated, percent, drawn);
            prop_assert!(spread >= stated * (100 - percent) / 100);
            prop_assert!(spread <= stated * (100 + percent) / 100);
            if before < 64 {
                prop_assert_eq!(counted.next_drawn(drawn), spread);
            }
        }
    }
}
