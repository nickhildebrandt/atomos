// SPDX-License-Identifier: Apache-2.0

//! How long a host waits before it dials a provider's line again: the one
//! rule after a refusal, which both ends of a line know -- a provider may
//! lock an account, or a card, that keeps trying (quirk Q-11) -- and how
//! far each wait is spread either way. Both are values of
//! `atomos-monotonic`'s one doubling [`Backoff`]: waits that double with
//! each failure in a row, from a first to a longest, each spread by a
//! number drawn.
//!
//! Pure, as the rest of the crate: the number a wait is spread by is drawn
//! by the caller and handed in ([`Backoff::drawn`]). The PPPoE client of
//! atomos's network manager waits by it, the keyring paces NetworkManager's
//! dials by it until that client replaces NetworkManager ([decision
//! 0032](../../../docs/decisions/0032-networkmanager-asks-the-keyring.md),
//! amended 2026-12-27), and the tests that stand a provider in front of a
//! machine count the machine's tries by it.

use std::time::Duration;

use atomos_monotonic::{Backoff, Spread};

/// How far a wait before dialling again is spread: a fifth either way, from
/// 80 to 120 percent of it -- the jitter that keeps the hosts behind one
/// concentrator from dialling it in step after the same outage.
pub const SPREAD: Spread = Spread::new(80, 120);

/// The waits after the concentrator refused the session, the method or the
/// password (quirk Q-11): half a minute, doubling to five minutes, each
/// spread by [`SPREAD`].
pub const REFUSED: Backoff =
    Backoff::new(Duration::from_secs(30), Duration::from_mins(5)).spread_by(SPREAD);

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{any, proptest};

    use super::{REFUSED, SPREAD};

    /// Verifies: REQ-PPPOE-12. Technique: boundary. Oracle: the values of
    /// the doubling and the spread this crate kept before the one backoff
    /// took them (`redial::Waits` of dialrefused, 34d7b02d5e9), recorded
    /// before they were deleted. A refusal is dialled again only after
    /// waits that double from half a minute to five minutes (quirk Q-11):
    /// the first eight as stated, at the lowest, a middle, the stated and
    /// the highest share of their spread, and far past the last doubling.
    #[test]
    fn the_first_eight_waits_after_refusals_are_the_old_waits() {
        let waits = |drawn: Option<u64>| -> Vec<Duration> {
            (0..8)
                .map(|count| {
                    drawn.map_or(REFUSED.pause(count), |drawn| REFUSED.drawn(count, drawn))
                })
                .collect()
        };
        let millis = |waits: [u64; 8]| waits.map(Duration::from_millis);
        let stated = [30, 60, 120, 240, 300, 300, 300, 300].map(|seconds| seconds * 1000);
        assert_eq!(waits(None), millis(stated));
        assert_eq!(waits(Some(20)), millis(stated), "the middle of the spread");
        assert_eq!(
            waits(Some(0)),
            millis([
                24_000, 48_000, 96_000, 192_000, 240_000, 240_000, 240_000, 240_000
            ])
        );
        assert_eq!(
            waits(Some(13)),
            millis([
                27_900, 55_800, 111_600, 223_200, 279_000, 279_000, 279_000, 279_000
            ])
        );
        assert_eq!(
            waits(Some(40)),
            millis([
                36_000, 72_000, 144_000, 288_000, 360_000, 360_000, 360_000, 360_000
            ])
        );
        assert_eq!(
            waits(Some(41)),
            waits(Some(0)),
            "drawn modulo the 41 shares"
        );
        assert_eq!(REFUSED.pause(u32::MAX), REFUSED.longest());
        assert_eq!(REFUSED.longest().as_secs(), 300);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PPPOE-12. Technique: property. Oracle: invariant.
        /// Every wait after a refusal is within [`SPREAD`] of its stated
        /// pause, never below its lowest share nor above its highest, over
        /// every count and drawn number.
        #[test]
        fn every_wait_is_within_its_spread_of_the_stated_one(count in any::<u32>(), drawn in any::<u64>()) {
            let wait = REFUSED.drawn(count, drawn);
            let stated = REFUSED.pause(count);
            proptest::prop_assert!(wait >= stated * SPREAD.lowest() / 100);
            proptest::prop_assert!(wait <= stated * SPREAD.highest() / 100);
        }
    }
}
