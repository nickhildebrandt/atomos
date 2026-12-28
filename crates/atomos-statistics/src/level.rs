// SPDX-License-Identifier: Apache-2.0

//! A probability strictly between nought and one: the level of a quantile,
//! the confidence of an interval or a sequence.

use std::num::NonZeroUsize;

use crate::Refused;

/// A probability strictly between nought and one, by which a quantile and
/// a confidence are asked. A value outside is refused where the level is
/// made -- one written as a percentage does not compile -- so that no
/// estimator asked at a level has a level to refuse: the least and the
/// most of a sample are [`crate::Sample::least`] and
/// [`crate::Sample::most`], not the quantiles at nought and one.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Level(f64);

impl Level {
    /// The median's level, a half.
    pub const MEDIAN: Self = Self(0.5);

    /// The level of `PERCENT` per cent, from 1 to 99: a percentage outside
    /// is refused where it is compiled:
    ///
    /// ```compile_fail
    /// let all = atomos_statistics::Level::percent::<100>();
    /// ```
    #[must_use]
    pub const fn percent<const PERCENT: u8>() -> Self {
        const {
            assert!(
                matches!(PERCENT, 1..=99),
                "a level lies strictly between nought and a hundred per cent"
            );
        }
        Self(PERCENT as f64 / 100.0)
    }

    /// The level of `PER_MILLE` thousandths, from 1 to 999 -- the 99.5th
    /// percentile, the 99.9th -- refused outside where it is compiled, as
    /// [`Level::percent`] is:
    ///
    /// ```compile_fail
    /// let all = atomos_statistics::Level::per_mille::<1000>();
    /// ```
    #[must_use]
    pub const fn per_mille<const PER_MILLE: u16>() -> Self {
        const {
            assert!(
                matches!(PER_MILLE, 1..=999),
                "a level lies strictly between nought and a thousand thousandths"
            );
        }
        Self(PER_MILLE as f64 / 1000.0)
    }

    /// The level `value`, read at run time.
    ///
    /// # Errors
    ///
    /// [`Refused::OutOfRange`] where `value` is not strictly between nought
    /// and one, a NaN among them.
    pub fn new(value: f64) -> Result<Self, Refused> {
        if value > 0.0 && value < 1.0 {
            Ok(Self(value))
        } else {
            Err(Refused::OutOfRange)
        }
    }

    /// Its value.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }

    /// The rank, from one, of the lower quantile at this level of `count`
    /// values in order ([`crate::Sample::lower_quantile`]): the least `k`
    /// whose share `k / count` reaches the level, `ceil(count p)`. Of an
    /// even count at a half, the lower of the two middle ranks.
    #[must_use]
    pub fn lower_rank(self, count: NonZeroUsize) -> usize {
        least_rank(count, |share| share >= self.0)
    }

    /// The rank, from one, of the upper quantile at this level of `count`
    /// values in order ([`crate::Sample::upper_quantile`]): the least `k`
    /// whose share `k / count` passes the level, `floor(count p) + 1`. Of
    /// an even count at a half, the higher of the two middle ranks.
    #[must_use]
    pub fn upper_rank(self, count: NonZeroUsize) -> usize {
        least_rank(count, |share| share > self.0)
    }
}

/// The least rank `k` from one to `count` whose share `k / count` is
/// `reached`, which turns true once and stays so and holds at `count`,
/// whose share is one. The share is the quotient as a double, which is
/// the nearest double to it -- the same double as a level written as a
/// percentage or in thousandths of the same ratio -- so that the 7th
/// percentile of 100 values is the 7th, where `100 * 0.07`, a hair above 7
/// in doubles, would read the 8th.
fn least_rank(count: NonZeroUsize, reached: impl Fn(f64) -> bool) -> usize {
    let count = count.get();
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of values far below 2^53, where a double holds every integer"
    )]
    let share = |rank: usize| rank as f64 / count as f64;
    let (mut low, mut high) = (1, count);
    while low < high {
        let middle = low + (high - low) / 2;
        if reached(share(middle)) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::Level;
    use crate::Refused;

    /// Verifies: REQ-CI-627. Technique: partition, boundary (nought, one,
    /// a NaN, the least and the most percentage and thousandth). Oracle:
    /// specification (strictly between nought and one; a percentage its
    /// hundredth, a thousandth its own).
    #[test]
    fn a_level_lies_strictly_between_nought_and_one() {
        for refused in [0.0, 1.0, -0.01, 1.01, f64::NAN, f64::INFINITY] {
            assert_eq!(Level::new(refused), Err(Refused::OutOfRange), "{refused}");
        }
        assert_eq!(Level::new(0.95).map(Level::get), Ok(0.95));
        assert_eq!(
            Level::new(f64::MIN_POSITIVE).map(Level::get),
            Ok(f64::MIN_POSITIVE)
        );
        assert_eq!(Level::percent::<95>(), Level::new(0.95).expect("a level"));
        assert_eq!(Level::percent::<1>().get(), 0.01);
        assert_eq!(Level::percent::<99>().get(), 0.99);
        assert_eq!(Level::percent::<50>(), Level::MEDIAN);
        assert!(Level::percent::<90>() < Level::percent::<95>());
        assert_eq!(Level::per_mille::<995>().get(), 0.995);
        assert_eq!(Level::per_mille::<1>().get(), 0.001);
        assert_eq!(Level::per_mille::<999>().get(), 0.999);
        assert_eq!(Level::per_mille::<500>(), Level::MEDIAN);
        assert_eq!(Level::per_mille::<950>(), Level::percent::<95>());
    }

    /// The count `count`, which is above nought.
    fn count(count: usize) -> NonZeroUsize {
        NonZeroUsize::new(count).expect("a count")
    }

    /// Verifies: REQ-CI-6149. Technique: boundary (one value, the middle of
    /// an even and an odd count, a level whose product with the count is a
    /// hair above a whole number in doubles). Oracle: R's `quantile(x,
    /// type = 1)` of `x = 1..n`, whose value is its rank, for the lower;
    /// `floor(n p) + 1` worked by hand for the upper.
    #[test]
    fn a_rank_is_the_least_whose_share_reaches_or_passes_the_level() {
        let median = Level::MEDIAN;
        assert_eq!(
            (median.lower_rank(count(1)), median.upper_rank(count(1))),
            (1, 1)
        );
        assert_eq!(
            (median.lower_rank(count(4)), median.upper_rank(count(4))),
            (2, 3)
        );
        assert_eq!(
            (median.lower_rank(count(5)), median.upper_rank(count(5))),
            (3, 3)
        );
        let ninety_five = Level::percent::<95>();
        assert_eq!(
            (
                ninety_five.lower_rank(count(100)),
                ninety_five.upper_rank(count(100))
            ),
            (95, 96)
        );
        assert_eq!(
            (
                ninety_five.lower_rank(count(10)),
                ninety_five.upper_rank(count(10))
            ),
            (10, 10)
        );
        // 100 times 0.07 is 7.000000000000001 in doubles, and 25 times 0.28
        // likewise: their ceiling would read the 8th.
        let seven = Level::percent::<7>();
        assert_eq!(
            (seven.lower_rank(count(100)), seven.upper_rank(count(100))),
            (7, 8)
        );
        assert_eq!(Level::percent::<28>().lower_rank(count(25)), 7);
        let least = Level::new(f64::MIN_POSITIVE).expect("a level");
        assert_eq!(
            (least.lower_rank(count(9)), least.upper_rank(count(9))),
            (1, 1)
        );
        let most = Level::new(1.0 - f64::EPSILON).expect("a level");
        assert_eq!(
            (most.lower_rank(count(9)), most.upper_rank(count(9))),
            (9, 9)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6149. Technique: property, over counts drawn
        /// to two thousand and levels in thousandths. Oracle: the ranks
        /// in exact integer arithmetic, `ceil(n k / 1000)` and
        /// `floor(n k / 1000) + 1`.
        #[test]
        fn every_rank_is_the_exact_one(
            counted in 1_usize..2000,
            thousandths in 1_usize..1000,
        ) {
            #[expect(clippy::cast_precision_loss, reason = "below a thousand")]
            let level = Level::new(thousandths as f64 / 1000.0).expect("a level");
            prop_assert_eq!(level.lower_rank(count(counted)), (counted * thousandths).div_ceil(1000));
            prop_assert_eq!(level.upper_rank(count(counted)), counted * thousandths / 1000 + 1);
        }
    }
}
