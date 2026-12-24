// SPDX-License-Identifier: Apache-2.0

//! A probability strictly between nought and one: the level of a quantile,
//! the confidence of an interval or a sequence.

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
}

#[cfg(test)]
mod tests {
    use super::Level;
    use crate::Refused;

    /// Verifies: REQ-CI-627. Technique: partition, boundary (nought, one,
    /// a NaN, the least and the most percentage). Oracle: specification
    /// (strictly between nought and one; a percentage its hundredth).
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
    }
}
