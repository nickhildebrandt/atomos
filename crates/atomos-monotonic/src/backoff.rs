// SPDX-License-Identifier: Apache-2.0

//! The one doubling backoff: how long the next try waits after a run of
//! failures in a row.
//!
//! Each failure in a row waits twice as long as the one before, from the
//! first pause to the longest at most, and a success ends the run: the
//! next failure waits the first pause again. Where the hosts that fail
//! together must not try again in step, a wait is spread by its
//! [`Spread`], a lowest and a highest share of it, as a number the caller
//! drew places it. It decides lengths alone -- no clock, no wait, no
//! randomness, no line: the caller waits by its own timer, draws the
//! number and says what it says, so that a test decides all three.
//!
//! Every serving loop's failures to accept wait by it
//! (`atomos_serving::accepting`), and a provider's line dialled again
//! after a failure or a refusal (`atomos_pppoe::redial`); it is the one
//! backoff for any other program that tries again after a failure, where
//! its pauses are not a protocol's own (DHCP's and PPP's timers stay their
//! standards'). It is here, beside the clock a wait counts on, as a wait
//! that grows is arithmetic on durations, which every side may reach.

use std::time::Duration;

/// How far a wait is spread by a number drawn: from a lowest to a highest
/// share of it, in whole percent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spread {
    /// The least share of the wait, in percent.
    lowest: u32,
    /// The most share of the wait, in percent.
    highest: u32,
}

impl Spread {
    /// No spread: every wait as stated.
    pub const NONE: Self = Self::new(100, 100);

    /// A wait spread from `lowest` to `highest` percent of it: a highest
    /// below the lowest is the lowest.
    #[must_use]
    pub const fn new(lowest: u32, highest: u32) -> Self {
        let highest = if highest < lowest { lowest } else { highest };
        Self { lowest, highest }
    }

    /// The least share of a wait, in percent.
    #[must_use]
    pub const fn lowest(&self) -> u32 {
        self.lowest
    }

    /// The most share of a wait, in percent.
    #[must_use]
    pub const fn highest(&self) -> u32 {
        self.highest
    }

    /// `around`, spread by `drawn`, a number drawn at random: one of the
    /// whole percentages from the lowest to the highest of it, `drawn`
    /// modulo their count, to the nanosecond. A wait past the longest a
    /// `Duration` holds is that longest.
    #[must_use]
    pub fn of(&self, around: Duration, drawn: u64) -> Duration {
        const NANOS: u128 = 1_000_000_000;
        let width = u64::from(self.highest - self.lowest) + 1;
        // Below `width`, which is at most 2^32: a share of 32 bits.
        let picked = u32::try_from(drawn % width).unwrap_or(0);
        let share = u128::from(self.lowest) + u128::from(picked);
        // At most 2^94 nanoseconds by 2^32 percent: within 128 bits.
        let nanos = around.as_nanos() * share / 100;
        u64::try_from(nanos / NANOS).map_or(Duration::MAX, |seconds| {
            Duration::new(seconds, u32::try_from(nanos % NANOS).unwrap_or(0))
        })
    }
}

/// A run of failures in a row, and the pauses it waits between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// How long the first failure of a run waits.
    first: Duration,
    /// How long a failure waits at most, however many came before it.
    longest: Duration,
    /// How far each wait is spread by a number drawn.
    spread: Spread,
    /// How many failed in a row.
    failed: u32,
}

impl Backoff {
    /// A backoff whose first failure waits `first`, each one after twice as
    /// long as the one before, `longest` at most -- a longest shorter than
    /// the first is the first --, spread by nothing.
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
            spread: Spread::NONE,
            failed: 0,
        }
    }

    /// This backoff, each wait spread by `spread` ([`Backoff::drawn`]).
    #[must_use]
    pub const fn spread_by(self, spread: Spread) -> Self {
        Self { spread, ..self }
    }

    /// How long the first failure of a run waits.
    #[must_use]
    pub const fn first(&self) -> Duration {
        self.first
    }

    /// How long a failure waits at most, before it is spread.
    #[must_use]
    pub const fn longest(&self) -> Duration {
        self.longest
    }

    /// How far each wait is spread.
    #[must_use]
    pub const fn spread(&self) -> Spread {
        self.spread
    }

    /// The pause after the failure that is the `attempt`th in a row,
    /// counted from nought, before it is spread: the first pause doubled
    /// `attempt` times, the longest at most.
    #[must_use]
    pub fn pause(&self, attempt: u32) -> Duration {
        // Past 2^31 the first pause of any length is past the longest.
        self.first
            .checked_mul(1 << attempt.min(31))
            .map_or(self.longest, |pause| pause.min(self.longest))
    }

    /// [`Backoff::pause`] of `attempt`, spread by the backoff's [`Spread`]
    /// with `drawn`, a number drawn at random.
    #[must_use]
    pub fn drawn(&self, attempt: u32, drawn: u64) -> Duration {
        self.spread.of(self.pause(attempt), drawn)
    }

    /// One more failure in the run: how long it waits before the next try,
    /// before it is spread -- the first pause doubled once for each failure
    /// before it in the run, the longest at most.
    pub fn failed(&mut self) -> Duration {
        self.failed = self.failed.saturating_add(1);
        self.pause(self.failed - 1)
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Backoff, Spread};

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
        assert_eq!(flat.longest(), flat.first());
        // A run longer than a pause can double stays at the longest.
        let mut long = Backoff::new(Duration::MAX, Duration::MAX);
        for _ in 0..40 {
            assert_eq!(long.failed(), Duration::MAX);
        }
        assert_eq!(backoff.pause(u32::MAX), Duration::from_secs(1));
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

    /// Verifies: REQ-SERVING-5, REQ-PPPOE-12. Technique: boundary. Oracle:
    /// specification. A spread's ends are its stated shares, the drawn
    /// number at each end and past it; a highest below the lowest is the
    /// lowest, no spread leaves a wait as it is, and a wait past what a
    /// `Duration` holds is the longest -- the longest above its stated one,
    /// never below it.
    #[test]
    fn a_spread_runs_from_its_lowest_share_to_its_highest() {
        let around = Duration::from_secs(10);
        let fifth = Spread::new(80, 120);
        assert_eq!(fifth.of(around, 0), Duration::from_secs(8));
        assert_eq!(fifth.of(around, 20), Duration::from_secs(10));
        assert_eq!(fifth.of(around, 40), Duration::from_secs(12));
        assert_eq!(fifth.of(around, 41), Duration::from_secs(8));
        assert_eq!(Spread::NONE.of(around, u64::MAX), around);
        assert_eq!(Spread::new(50, 100).of(around, 0), Duration::from_secs(5));
        assert_eq!(Spread::new(50, 100).of(around, 50), around);
        let flat = Spread::new(120, 80);
        assert_eq!((flat.lowest(), flat.highest()), (120, 120));
        assert_eq!(Spread::new(0, 200).of(around, 0), Duration::ZERO);
        assert_eq!(Spread::new(0, 200).of(around, 200), Duration::from_secs(20));
        assert_eq!(fifth.of(Duration::MAX, 40), Duration::MAX);
        assert_eq!(fifth.of(Duration::MAX, 20), Duration::MAX);
        assert_eq!(
            fifth.of(Duration::MAX, 0),
            Duration::new(u64::MAX / 5 * 4, 799_999_999)
        );
        assert_eq!(
            fifth.of(Duration::from_nanos(1_000_000_001), 39),
            Duration::from_nanos(1_190_000_001)
        );
        let widest = Spread::new(0, u32::MAX);
        assert_eq!(
            widest.of(around, u64::MAX),
            Duration::from_millis(429_496_729_500)
        );
        let spread = Backoff::new(around, around * 4).spread_by(fifth);
        assert_eq!(spread.spread(), fifth);
        assert_eq!(spread.drawn(1, 0), Duration::from_secs(16));
        assert_eq!(spread.drawn(9, 40), Duration::from_secs(48));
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
                    prop_assert_eq!(pause, backoff.pause(failure));
                    prop_assert!(pause >= first && pause <= longest);
                    prop_assert!(pause >= before);
                    before = pause;
                }
                prop_assert_eq!(backoff.succeeded(), run);
            }
        }

        /// Verifies: REQ-SERVING-5, REQ-PPPOE-12. Technique: property.
        /// Oracle: invariant. A spread wait is never below its lowest share
        /// of the stated pause nor above its highest, over every attempt,
        /// spread and drawn number.
        #[test]
        fn a_spread_wait_is_never_below_its_lowest_share_nor_above_its_highest(
            first in 0..=1_000_000_u64,
            longest in 0..=1_000_000_000_u64,
            lowest in 0..=200_u32,
            width in 0..=200_u32,
            attempt in any::<u32>(),
            drawn in any::<u64>(),
        ) {
            let spread = Spread::new(lowest, lowest + width);
            let backoff = Backoff::new(Duration::from_micros(first), Duration::from_micros(longest))
                .spread_by(spread);
            let stated = backoff.pause(attempt);
            let wait = backoff.drawn(attempt, drawn);
            prop_assert!(wait >= stated * spread.lowest() / 100);
            prop_assert!(wait <= stated * spread.highest() / 100);
        }
    }
}
