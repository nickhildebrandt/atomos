// SPDX-License-Identifier: Apache-2.0

//! How much and how lately an item was used, as one number: its uses,
//! each decaying by half every [`HALF_LIFE`], summed -- Firefox's
//! frecency in its present form, which keeps for each item the moment at
//! which that sum has decayed to one (its horizon), so that nothing is
//! rewritten as days pass and two items compare by their horizons alone,
//! at every moment the same.
//!
//! An item used `n` times, at `t1 ... tn`, has at `now` the count
//! `sum 2^((ti - now) / HALF_LIFE)`; its horizon is the `h` with
//! `2^((h - now) / HALF_LIFE)` that count, `now + HALF_LIFE * log2(count)`
//! -- the same `h` whatever `now` it is computed at. A use adds one to
//! the count: `h' = now + HALF_LIFE * log2(2^((h - now) / HALF_LIFE) + 1)`.
//!
//! Moments are seconds since the Unix epoch, the wall clock's: uses are
//! kept across boots. A clock set back leaves a horizon far ahead; the
//! count is held to at most [`MOST_HALF_LIVES_AHEAD`] half-lives ahead,
//! so that no horizon, however it came about, counts more than about a
//! million uses.

/// The time in which a use's weight halves: 30 days, in seconds -- the
/// half-life of Firefox's frecency (research central-search §4.1).
pub const HALF_LIFE: i64 = 30 * 86_400;

/// The most half-lives a horizon is counted ahead of the moment it is
/// read at: a count of at most `2^20`.
pub const MOST_HALF_LIVES_AHEAD: i64 = 20;

/// The half-lives after which a horizon is forgotten: a count below
/// `2^-10`, what one use leaves after 300 days.
pub const FORGOTTEN_AFTER: i64 = 10;

/// How much and how lately an item was used: the greater, the more and
/// the later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Frecency {
    /// The moment, in seconds since the Unix epoch, at which the decayed
    /// count of uses is one.
    horizon: i64,
}

impl Frecency {
    /// The frecency whose horizon is `horizon`, as a file keeps it.
    pub(crate) const fn of_horizon(horizon: i64) -> Self {
        Self { horizon }
    }

    /// The moment, in seconds since the Unix epoch, at which the decayed
    /// count of uses is one.
    #[must_use]
    pub const fn horizon(self) -> i64 {
        self.horizon
    }

    /// The decayed count of uses at `now`, seconds since the Unix epoch:
    /// at most `2^MOST_HALF_LIVES_AHEAD`.
    #[must_use]
    pub fn count(self, now: i64) -> f64 {
        half_lives(self.horizon.saturating_sub(now))
            .min(half_lives(MOST_HALF_LIVES_AHEAD * HALF_LIFE))
            .exp2()
    }

    /// The frecency after a use at `now` of an item whose frecency was
    /// `earlier`, none for an item never used: one more than its count.
    pub(crate) fn used(earlier: Option<Self>, now: i64) -> Self {
        let count = earlier.map_or(0.0, |earlier| earlier.count(now)) + 1.0;
        let ahead = (count.log2() * seconds(HALF_LIFE)).round();
        // The count is between 1 and 2^20 + 1: `ahead` is between 0 and a
        // little more than 20 half-lives, exactly a whole number of
        // seconds.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a whole number of seconds between 0 and about 20 half-lives, well within i64"
        )]
        let ahead = ahead as i64;
        Self {
            horizon: now.saturating_add(ahead.min(MOST_HALF_LIVES_AHEAD * HALF_LIFE)),
        }
    }

    /// The frecency as of `now`: its horizon no more than
    /// [`MOST_HALF_LIVES_AHEAD`] half-lives ahead, which [`Self::count`]
    /// counts it as.
    pub(crate) fn bounded(self, now: i64) -> Self {
        Self {
            horizon: self
                .horizon
                .min(now.saturating_add(MOST_HALF_LIVES_AHEAD * HALF_LIFE)),
        }
    }

    /// Whether the count at `now` has decayed below `2^-FORGOTTEN_AFTER`.
    pub(crate) const fn is_forgotten(self, now: i64) -> bool {
        self.horizon < now.saturating_sub(FORGOTTEN_AFTER * HALF_LIFE)
    }
}

/// `span`, seconds, in half-lives.
fn half_lives(span: i64) -> f64 {
    seconds(span) / seconds(HALF_LIFE)
}

/// `span`, seconds, as a float.
#[expect(
    clippy::cast_precision_loss,
    reason = "a span of seconds counts as a float; its last bits beyond 2^53 seconds, 285 million years, weigh nothing"
)]
const fn seconds(span: i64) -> f64 {
    span as f64
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{FORGOTTEN_AFTER, Frecency, HALF_LIFE, MOST_HALF_LIVES_AHEAD};

    /// A moment of 2026, seconds since the Unix epoch.
    const NOW: i64 = 1_798_000_000;

    /// The frecency of uses at `moments`, in their order.
    fn of_uses(moments: &[i64]) -> Option<Frecency> {
        moments.iter().fold(None, |earlier, &moment| {
            Some(Frecency::used(earlier, moment))
        })
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_use_counts_one_and_halves_every_half_life() {
        let once = Frecency::used(None, NOW);
        assert_eq!(once.horizon(), NOW);
        assert!((once.count(NOW) - 1.0).abs() < 1e-12);
        assert!((once.count(NOW + HALF_LIFE) - 0.5).abs() < 1e-12);
        assert!((once.count(NOW + 3 * HALF_LIFE) - 0.125).abs() < 1e-12);
        // Two uses at once count two: the horizon a half-life ahead.
        let twice = Frecency::used(Some(once), NOW);
        assert_eq!(twice.horizon(), NOW + HALF_LIFE);
        assert!((twice.count(NOW) - 2.0).abs() < 1e-12);
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_is_held_below_its_ceiling_and_a_use_forgotten_after_ten_half_lives() {
        let far = Frecency::of_horizon(i64::MAX);
        let ceiling = f64::from(1_u32 << MOST_HALF_LIVES_AHEAD);
        assert!((far.count(NOW) - ceiling).abs() < 1e-6);
        assert_eq!(
            Frecency::used(Some(far), NOW).horizon(),
            NOW + MOST_HALF_LIVES_AHEAD * HALF_LIFE
        );
        // A horizon from the farthest past counts nothing, and a use of it
        // counts one.
        assert!(Frecency::of_horizon(i64::MIN).count(NOW).abs() < 1e-300);
        assert_eq!(
            Frecency::used(Some(Frecency::of_horizon(i64::MIN)), NOW).horizon(),
            NOW
        );
        // Forgotten after ten half-lives, and not a second before.
        let once = Frecency::used(None, NOW);
        let forgotten = NOW + FORGOTTEN_AFTER * HALF_LIFE;
        assert!(!once.is_forgotten(forgotten));
        assert!(once.is_forgotten(forgotten + 1));
        assert!(!Frecency::of_horizon(i64::MIN).is_forgotten(i64::MIN));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.8. Technique: property. Oracle: specification.
        #[test]
        fn the_count_is_the_sum_of_every_use_s_halved_weight(
            gaps in prop::collection::vec(0_i64..(4 * HALF_LIFE), 1..12),
            after in 0_i64..(6 * HALF_LIFE),
        ) {
            let mut moments = Vec::new();
            let mut moment = NOW;
            for gap in gaps {
                moment += gap;
                moments.push(moment);
            }
            let now = moment + after;
            let frecency = of_uses(&moments).expect("used");
            let expected: f64 = moments
                .iter()
                .map(|&used| super::half_lives(used - now).exp2())
                .sum();
            // Each use rounds the horizon to a second: a relative error of
            // at most a second's share of a half-life a use.
            let tolerance = expected * 12.0 * (2.0_f64.ln() / super::seconds(HALF_LIFE));
            assert!((frecency.count(now) - expected).abs() <= tolerance);
        }

        /// Verifies: R21.8. Technique: property. Oracle: invariant.
        #[test]
        fn horizons_order_items_as_their_counts_do_at_every_moment_and_a_use_never_lowers_one(
            first in prop::collection::vec(0_i64..(8 * HALF_LIFE), 1..6),
            second in prop::collection::vec(0_i64..(8 * HALF_LIFE), 1..6),
            at in 0_i64..(10 * HALF_LIFE),
        ) {
            let one = of_uses(&first.iter().map(|gap| NOW + gap).collect::<Vec<_>>()).expect("used");
            let other = of_uses(&second.iter().map(|gap| NOW + gap).collect::<Vec<_>>()).expect("used");
            let now = NOW + at;
            if one.horizon() > other.horizon() {
                assert!(one.count(now) >= other.count(now));
            }
            let again = Frecency::used(Some(one), now);
            assert!(again > one || again.horizon() == now + MOST_HALF_LIVES_AHEAD * HALF_LIFE);
        }
    }
}
