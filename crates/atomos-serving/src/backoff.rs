// SPDX-License-Identifier: Apache-2.0

//! The one doubling backoff: how long the next try waits after a run of
//! failures in a row.
//!
//! Each failure in a row waits twice as long as the one before, from the
//! first pause to the longest at most, and a success ends the run: the
//! next failure waits the first pause again. It decides lengths alone --
//! no clock, no wait, no line: the caller waits by its own loop's timer and
//! says what it says, so that a test decides both. Every serving loop's
//! failures to accept wait by it ([`crate::accepting`]); it is the one
//! backoff for any other program that tries again after a failure, where
//! its pauses are not a protocol's own (DHCP's and PPP's timers stay their
//! standards'); the forecasts', the node's shipping and the program
//! lifecycle's own backoffs are still their own.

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
        }
    }

    /// One more failure in the run: how long it waits before the next try
    /// -- the first pause doubled once for each failure before it in the
    /// run, the longest at most.
    pub fn failed(&mut self) -> Duration {
        self.failed = self.failed.saturating_add(1);
        let doublings = self.failed - 1;
        // Past 2^31 the first pause of any length is past the longest.
        self.first
            .checked_mul(1 << doublings.min(31))
            .map_or(self.longest, |pause| pause.min(self.longest))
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

    use super::Backoff;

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
    }
}
