// SPDX-License-Identifier: Apache-2.0

//! A sample of finite values, its quantiles by one definition and its
//! robust spread.
//!
//! **The quantile is Hyndman and Fan's eighth definition** (R. J. Hyndman
//! and Y. Fan, "Sample quantiles in statistical packages", *The American
//! Statistician* 50(4), 1996): of `n` values in order, the `p` quantile
//! lies at the position `h = (n + 1/3) p + 1/3`, interpolated linearly
//! between the values on either side, the least below position one and the
//! most above position `n`. Why this one of their nine:
//!
//! - **It is read neither low nor high.** The quantile it gives is
//!   approximately median-unbiased whatever the distribution -- as likely
//!   below the distribution's own as above it -- which is why Hyndman and
//!   Fan recommend it. A percentile held to a budget is read at the level
//!   asked: the nearest rank the fluidity harness read before (their first
//!   definition) reads the 95th percentile of 100 latencies as the 95th
//!   value, which lies about the distribution's 94th percentile, a reading
//!   that passes budgets the distribution does not hold.
//! - **It is symmetric.** The `p` quantile of a sample turned over is the
//!   `1 - p` quantile of the sample, turned over: a shift that is a slowdown
//!   one way is the same speed-up the other way, which the Hodges-Lehmann
//!   shift's antisymmetry needs.
//! - **Its median is the textbook one**: the middle value, or the mean of
//!   the two middle values of an even count, as the Hodges-Lehmann estimate
//!   and the CI's judge have always taken it.
//!
//! What a gate decides by is not the point but the order statistics that
//! bound it ([`crate::QuantileSequence`]), each a value measured.
//!
//! **Two quantiles that are values of the sample** stand beside it, for a
//! reading no gate judges that must read a value it saw and lean one way
//! or equal another's -- never for a measurement a gate judges, which is
//! judged by the eighth (REQ-CI-628): the lower quantile ([`Sample::lower_quantile`]), the
//! least value at or below which at least the level's share of the values
//! lie, which is the inverse of the empirical distribution function,
//! Hyndman and Fan's first definition (the nearest rank); and the upper
//! quantile ([`Sample::upper_quantile`]), the least value at or below
//! which more than that share lie. They are the two inverses of one step
//! function (Foellmer and Schied, *Stochastic Finance*, 4th ed., 2016,
//! appendix A.3: the lower and the upper quantile) and differ only where
//! the level times the count is whole: of an even count at a half, the
//! lower and the higher of the two middle values. The compositor reads its
//! screen's pace by the upper median, the slower of two middle frames, as
//! a cut costs less than a fade the screen cannot show; its frames' times,
//! which it counts without keeping them, by the lower quantile's rank
//! ([`Level::lower_rank`]). The effect stage's parts weigh a test by the
//! upper median of its last runs, as `ci/legacy.sh` orders the stage's
//! tests, which the two must equal.
//!
//! **A quantile of values not kept in order**
//! ([`Sample::quantile_of_unordered`])
//! is the eighth definition's too, found by selection in time linear in
//! the count, the values reordered on the way: a photo's tones, a quarter
//! of a million, and its finest details, up to a million, are not sorted
//! for a quantile or three.

use std::num::NonZeroUsize;

use crate::{Level, Refused};

/// One or more finite values, in order: a sample no estimator need ask
/// whether it is empty or holds a NaN.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    sorted: Vec<f64>,
}

/// The scale that makes the median absolute deviation of a normal
/// distribution its standard deviation: `1 / Phi^-1(3/4)`, to the four
/// places the CI's judge has always held it to.
pub(crate) const NORMAL_CONSISTENCY: f64 = 1.4826;

/// The double nearest `value`: the integer itself within 2^53 either way,
/// beyond it the nearest double, a relative error below 2^-53.
pub(crate) fn nearest(value: i64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a double holds every integer within 2^53 either way, and beyond it the nearest, \
                  a relative error below 2^-53 that no estimate is judged by"
    )]
    let nearest = value as f64;
    nearest
}

impl Sample {
    /// The sample of `values`, in any order.
    ///
    /// # Errors
    ///
    /// [`Refused::Empty`] where there is no value, and
    /// [`Refused::NotFinite`] naming the first that is NaN or infinite.
    pub fn new(values: &[f64]) -> Result<Self, Refused> {
        if let Some(index) = values.iter().position(|value| !value.is_finite()) {
            return Err(Refused::NotFinite { index });
        }
        Self::of_finite(values.to_vec())
    }

    /// The sample of integers, `values` in any order -- nanoseconds,
    /// microseconds, counts -- each held exactly within 2^53 either way,
    /// beyond it as the nearest double.
    ///
    /// # Errors
    ///
    /// [`Refused::Empty`] where there is no value.
    pub fn of_integers(values: &[i64]) -> Result<Self, Refused> {
        Self::of_finite(values.iter().copied().map(nearest).collect())
    }

    /// The sample of finite `values`.
    fn of_finite(mut values: Vec<f64>) -> Result<Self, Refused> {
        if values.is_empty() {
            return Err(Refused::Empty);
        }
        values.sort_by(f64::total_cmp);
        Ok(Self { sorted: values })
    }

    /// The values, least first.
    #[must_use]
    pub fn sorted(&self) -> &[f64] {
        &self.sorted
    }

    /// The least value.
    #[must_use]
    pub fn least(&self) -> f64 {
        self.sorted[0]
    }

    /// The most value.
    #[must_use]
    pub fn most(&self) -> f64 {
        self.sorted[self.sorted.len() - 1]
    }

    /// How many values there are: one at the least.
    #[must_use]
    pub fn count(&self) -> usize {
        self.sorted.len()
    }

    /// The quantile at `level`: Hyndman and Fan's eighth definition.
    #[must_use]
    pub fn quantile(&self, level: Level) -> f64 {
        quantile_of_sorted(&self.sorted, self.ranked(), level.get())
    }

    /// The median: the middle value, or the mean of the two middle values
    /// of an even count.
    #[must_use]
    pub fn median(&self) -> f64 {
        self.quantile(Level::MEDIAN)
    }

    /// The lower quantile at `level`: the least value at or below which at
    /// least that share of the values lie -- Hyndman and Fan's first
    /// definition, the nearest rank ([`Level::lower_rank`]) -- a value of
    /// the sample. Of an even count at a half, the lower middle value.
    #[must_use]
    pub fn lower_quantile(&self, level: Level) -> f64 {
        self.sorted[level.lower_rank(self.ranked()) - 1]
    }

    /// The upper quantile at `level`: the least value at or below which
    /// more than that share of the values lie ([`Level::upper_rank`]), a
    /// value of the sample. Of an even count at a half, the higher middle
    /// value.
    #[must_use]
    pub fn upper_quantile(&self, level: Level) -> f64 {
        self.sorted[level.upper_rank(self.ranked()) - 1]
    }

    /// The count, which is one at the least.
    fn ranked(&self) -> NonZeroUsize {
        NonZeroUsize::MIN.saturating_add(self.sorted.len() - 1)
    }

    /// The quantile at `level` of `values`, in any order, by Hyndman and
    /// Fan's eighth definition, as [`Sample::quantile`] reads it: found by
    /// selection, in time linear in the count, without a copy, and the values
    /// reordered on the way -- for a set too large to sort for a quantile or
    /// three, a picture's tones.
    ///
    /// # Errors
    ///
    /// [`Refused::Empty`] where there is no value, and
    /// [`Refused::NotFinite`] naming the first that is NaN or infinite.
    pub fn quantile_of_unordered(values: &mut [f64], level: Level) -> Result<f64, Refused> {
        if let Some(index) = values.iter().position(|value| !value.is_finite()) {
            return Err(Refused::NotFinite { index });
        }
        let count = NonZeroUsize::new(values.len()).ok_or(Refused::Empty)?;
        let (below, fraction) = place(count, level.get());
        let (_, low, above) = values.select_nth_unstable_by(below, f64::total_cmp);
        let low = *low;
        // The next value in order is the least of those above it, asked only
        // where the quantile lies past the first.
        let high = (fraction > 0.0)
            .then(|| above.iter().copied().min_by(f64::total_cmp))
            .flatten();
        Ok(between(low, high, fraction))
    }

    /// The quantile at `level` to the nearest whole unit, a half away from
    /// nought: how a measure kept in whole units -- nanoseconds --
    /// says it; a value beyond `i64`'s range is its nearest end.
    #[must_use]
    pub fn quantile_rounded(&self, level: Level) -> i64 {
        rounded(self.quantile(level))
    }

    /// The median to the nearest whole unit, likewise.
    #[must_use]
    pub fn median_rounded(&self) -> i64 {
        rounded(self.median())
    }

    /// The lower quantile at `level` to the nearest whole unit, likewise:
    /// a sample of integers' own value -- of an even count at a half, the
    /// lower middle one, as a median that must be one of the values takes
    /// it (the hardware harness's frame periods).
    #[must_use]
    pub fn lower_quantile_rounded(&self, level: Level) -> i64 {
        rounded(self.lower_quantile(level))
    }

    /// The upper quantile at `level` to the nearest whole unit, likewise:
    /// a sample of integers' own value.
    #[must_use]
    pub fn upper_quantile_rounded(&self, level: Level) -> i64 {
        rounded(self.upper_quantile(level))
    }

    /// The least value to the nearest whole unit, likewise.
    #[must_use]
    pub fn least_rounded(&self) -> i64 {
        rounded(self.least())
    }

    /// The most value to the nearest whole unit, likewise.
    #[must_use]
    pub fn most_rounded(&self) -> i64 {
        rounded(self.most())
    }

    /// The spread: the median of the values' absolute deviations from
    /// their median, scaled by 1.4826, so that it estimates a normal
    /// distribution's standard deviation and moves little for an outlier
    /// (Rousseeuw and Croux, *JASA* 88, 1993).
    #[must_use]
    pub fn spread(&self) -> f64 {
        let middle = self.median();
        let mut deviations: Vec<f64> = self
            .sorted
            .iter()
            .map(|value| (value - middle).abs())
            .collect();
        deviations.sort_by(f64::total_cmp);
        NORMAL_CONSISTENCY * quantile_of_sorted(&deviations, self.ranked(), Level::MEDIAN.get())
    }
}

/// `value`, an estimate the crate made of finite values, to the nearest
/// whole unit, a half away from nought: how a measure kept in whole units
/// -- nanoseconds -- says it. Kept inside the crate, where every value it
/// is given is finite; beyond `i64`'s range it is that range's nearest end.
#[must_use]
pub(crate) fn rounded(value: f64) -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a whole number, which `as` holds or takes to i64's nearest end"
    )]
    let whole = value.round() as i64;
    whole
}

/// The quantile at `level`, strictly between nought and one, of `sorted`,
/// which holds `count` values.
fn quantile_of_sorted(sorted: &[f64], count: NonZeroUsize, level: f64) -> f64 {
    let (below, fraction) = place(count, level);
    between(sorted[below], sorted.get(below + 1).copied(), fraction)
}

/// Where the quantile at `level`, strictly between nought and one, of
/// `count` values in order lies: the index from nought of the value at or
/// below it and the fraction of the way to the next.
/// The position `h = ((3n + 1) p + 1) / 3` is Hyndman and Fan's
/// `(n + 1/3) p + 1/3` written so that a median's position, a whole or a
/// half, is exact; the least below position one and the most above `n`.
fn place(count: NonZeroUsize, level: f64) -> (usize, f64) {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a sample's count is far below 2^52, where a double holds every integer"
    )]
    let counted = count.get() as f64;
    let position = ((3.0 * counted + 1.0) * level + 1.0) / 3.0;
    let position = position.clamp(1.0, counted);
    let whole = position.floor();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number from one to the count, which is a usize"
    )]
    let below = whole as usize - 1;
    (below, position - whole)
}

/// The value `fraction` of the way from `low` to `high`, the next value in
/// order where there is one; `low` where it is none, the fraction nought
/// or the two equal.
fn between(low: f64, high: Option<f64>, fraction: f64) -> f64 {
    match high {
        Some(high) if fraction > 0.0 && high > low => {
            // Weighted so that neither term overflows, and held between
            // its neighbours where rounding would carry it past one.
            ((1.0 - fraction) * low + fraction * high).clamp(low, high)
        }
        _ => low,
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

    use super::Sample;
    use crate::{Level, Refused};

    /// Hyndman and Fan's eighth definition written as their paper writes
    /// it, `p_k = (k - 1/3) / (n + 1/3)`: the oracle the crate's
    /// arithmetic is held to.
    fn definition(sorted: &[f64], level: f64) -> f64 {
        let count = sorted.len();
        #[expect(clippy::cast_precision_loss, reason = "small counts")]
        let plotted = |k: usize| (k as f64 - 1.0 / 3.0) / (count as f64 + 1.0 / 3.0);
        if level <= plotted(1) {
            return sorted[0];
        }
        if level >= plotted(count) {
            return sorted[count - 1];
        }
        let k = (1..count)
            .find(|&k| plotted(k) <= level && level < plotted(k + 1))
            .expect("a k between");
        let share = (level - plotted(k)) / (plotted(k + 1) - plotted(k));
        sorted[k - 1] + share * (sorted[k] - sorted[k - 1])
    }

    /// Verifies: REQ-CI-627. Technique: partition, boundary (no value,
    /// one, NaN, infinity, an integer each side of 2^53). Oracle:
    /// specification.
    #[test]
    fn a_sample_refuses_nothing_and_what_is_not_a_finite_number() {
        assert_eq!(Sample::new(&[]), Err(Refused::Empty));
        assert_eq!(Sample::of_integers(&[]), Err(Refused::Empty));
        assert_eq!(
            Sample::new(&[1.0, f64::NAN]),
            Err(Refused::NotFinite { index: 1 })
        );
        assert_eq!(
            Sample::new(&[f64::INFINITY, f64::NAN]),
            Err(Refused::NotFinite { index: 0 })
        );
        let exact = 1_i64 << 53;
        assert_eq!(
            Sample::of_integers(&[exact, -exact])
                .expect("exact")
                .sorted(),
            [-9_007_199_254_740_992.0, 9_007_199_254_740_992.0]
        );
        // Beyond 2^53, the nearest double: 2^53 + 1 lies halfway, and is
        // held as the even neighbour, 2^53; the ends of i64 as -2^63 and
        // 2^63.
        assert_eq!(
            Sample::of_integers(&[exact + 1, i64::MIN, i64::MAX])
                .expect("integers")
                .sorted(),
            [
                -9.223_372_036_854_776e18,
                9_007_199_254_740_992.0,
                9.223_372_036_854_776e18
            ]
        );
        let one = Sample::new(&[7.5]).expect("one value");
        assert_eq!(one.count(), 1);
        assert_eq!((one.least(), one.most()), (7.5, 7.5));
        let three = Sample::new(&[3.0, -1.0, 2.0]).expect("values");
        assert_eq!((three.least(), three.most()), (-1.0, 3.0));
        assert_eq!(one.median(), 7.5);
        assert_eq!(one.quantile(Level::percent::<1>()), 7.5);
        assert_eq!(one.quantile(Level::percent::<99>()), 7.5);
        assert_eq!(one.spread(), 0.0);
    }

    /// Verifies: REQ-CI-628. Technique: boundary (the levels nearest
    /// nought and one), and comparison with published values. Oracle: R's
    /// `quantile(x, type = 8)` for x = 1..10: 1, 1, 2.916667, 5.5,
    /// 8.083333, 10 and 10 at 0.01, 0.05, 0.25, 0.5, 0.75, 0.95 and 0.99
    /// -- the 95th percentile of ten values is beyond the position of the
    /// most, `(10 - 1/3) / (10 + 1/3)`, about 0.935, and so the most.
    #[test]
    fn the_quantile_is_hyndman_and_fan_s_eighth() {
        let sample = Sample::of_integers(&[10, 9, 8, 7, 6, 5, 4, 3, 2, 1]).expect("values");
        let read = |level| sample.quantile(Level::new(level).expect("a level"));
        assert_eq!(read(0.01), 1.0);
        assert_eq!(read(0.05), 1.0);
        assert!(
            (read(0.25) - 2.916_666_666_666_667).abs() < 1e-12,
            "{}",
            read(0.25)
        );
        assert_eq!(read(0.5), 5.5);
        assert!(
            (read(0.75) - 8.083_333_333_333_333).abs() < 1e-12,
            "{}",
            read(0.75)
        );
        assert_eq!(read(0.95), 10.0);
        assert_eq!(read(0.99), 10.0);
        assert_eq!(sample.median(), 5.5);
        // The 95th percentile of 100 values lies between the 95th and the
        // 96th, at 0.65 of the way: not at the 95th, the nearest rank's.
        let hundred: Vec<i64> = (1..=100).collect();
        let hundred = Sample::of_integers(&hundred).expect("values");
        assert!((hundred.quantile(Level::percent::<95>()) - 95.65).abs() < 1e-9);
    }

    /// Verifies: REQ-CI-628. Technique: boundary (a half each way, the
    /// ends of `i64`). Oracle: specification (the nearest whole unit, a
    /// half away from nought).
    #[test]
    fn a_quantile_in_whole_units_is_the_nearest() {
        let even = Sample::of_integers(&[10, 13, 20, 1]).expect("values");
        assert_eq!(even.median(), 11.5);
        assert_eq!(even.median_rounded(), 12);
        let negative = Sample::of_integers(&[-10, -13]).expect("values");
        assert_eq!(negative.median_rounded(), -12);
        let hundred: Vec<i64> = (1..=100).collect();
        let hundred = Sample::of_integers(&hundred).expect("values");
        assert_eq!(hundred.quantile_rounded(Level::percent::<95>()), 96);
        let huge = Sample::new(&[1.0e300]).expect("a value");
        assert_eq!(huge.median_rounded(), i64::MAX);
        let ends = Sample::new(&[-2.5, 7.5, 3.0]).expect("values");
        assert_eq!((ends.least_rounded(), ends.most_rounded()), (-3, 8));
    }

    /// Verifies: REQ-CI-629. Technique: example, and an outlier.
    /// Oracle: specification (1.4826 times the median absolute
    /// deviation).
    #[test]
    fn the_spread_is_the_scaled_median_absolute_deviation() {
        // Deviations from the median 3: 2 1 0 1 97; their median 1.
        let sample = Sample::new(&[1.0, 2.0, 3.0, 4.0, 100.0]).expect("values");
        assert!((sample.spread() - 1.4826).abs() < 1e-12);
        let ties = Sample::new(&[5.0, 5.0, 5.0, 9.0]).expect("values");
        assert_eq!(ties.median(), 5.0);
        assert_eq!(ties.spread(), 0.0);
    }

    /// Verifies: REQ-CI-6149. Technique: boundary (one value, two, equal
    /// values, an even and an odd count at a half, the levels nearest
    /// nought and one), and a breaker: the lower of the two middle values
    /// where the upper is asked fails here. Oracle: R's `quantile(x, type
    /// = 1)` for the lower -- of `x = 1..10`, 3 at 0.25, 5 at 0.5, 10 at
    /// 0.95 -- and the order statistic `floor(n p) + 1` for the upper.
    #[test]
    fn the_lower_and_the_upper_quantile_are_values_of_the_sample() {
        let ten = Sample::of_integers(&[10, 9, 8, 7, 6, 5, 4, 3, 2, 1]).expect("values");
        let lower = |level| ten.lower_quantile(level);
        let upper = |level| ten.upper_quantile(level);
        assert_eq!(lower(Level::percent::<25>()), 3.0);
        assert_eq!(lower(Level::MEDIAN), 5.0);
        assert_eq!(lower(Level::percent::<95>()), 10.0);
        assert_eq!(upper(Level::percent::<25>()), 3.0);
        assert_eq!(upper(Level::MEDIAN), 6.0);
        assert_eq!(upper(Level::percent::<90>()), 10.0);
        // The breaker: of four frames, the upper median is the slower of
        // the two middle ones, never the faster.
        let four = Sample::of_integers(&[40, 10, 30, 20]).expect("values");
        assert_eq!(four.upper_quantile(Level::MEDIAN), 30.0);
        assert_eq!(four.upper_quantile_rounded(Level::MEDIAN), 30);
        assert_eq!(four.lower_quantile(Level::MEDIAN), 20.0);
        assert_eq!(four.lower_quantile_rounded(Level::MEDIAN), 20);
        let periods = Sample::of_integers(&[33_366_667, 33_366_666]).expect("values");
        assert_eq!(periods.lower_quantile_rounded(Level::MEDIAN), 33_366_666);
        let two = Sample::new(&[2.5, -1.0]).expect("values");
        assert_eq!(two.lower_quantile(Level::MEDIAN), -1.0);
        assert_eq!(two.upper_quantile(Level::MEDIAN), 2.5);
        let one = Sample::new(&[7.5]).expect("a value");
        assert_eq!(one.lower_quantile(Level::MEDIAN), 7.5);
        assert_eq!(one.upper_quantile(Level::percent::<1>()), 7.5);
        let equal = Sample::new(&[4.0, 4.0, 4.0]).expect("values");
        assert_eq!(equal.upper_quantile(Level::percent::<99>()), 4.0);
        let least = Level::new(f64::MIN_POSITIVE).expect("a level");
        let most = Level::new(1.0 - f64::EPSILON).expect("a level");
        assert_eq!(
            (ten.lower_quantile(least), ten.upper_quantile(least)),
            (1.0, 1.0)
        );
        assert_eq!(
            (ten.lower_quantile(most), ten.upper_quantile(most)),
            (10.0, 10.0)
        );
    }

    /// Verifies: REQ-CI-628. Technique: partition (no value, a NaN, a
    /// value, the quantile at a whole position and between two).
    /// Oracle: the quantile of the sample in order, R's `quantile(x, type
    /// = 8)` of `x = 1..10` at 0.25, 2.916667.
    #[test]
    fn a_quantile_of_unordered_values_is_the_sample_s() {
        let level = Level::percent::<25>();
        assert_eq!(
            Sample::quantile_of_unordered(&mut [], level),
            Err(Refused::Empty)
        );
        assert_eq!(
            Sample::quantile_of_unordered(&mut [1.0, f64::NAN], level),
            Err(Refused::NotFinite { index: 1 })
        );
        assert_eq!(Sample::quantile_of_unordered(&mut [3.5], level), Ok(3.5));
        let mut ten = [7.0, 2.0, 10.0, 4.0, 1.0, 9.0, 3.0, 8.0, 5.0, 6.0];
        let read = Sample::quantile_of_unordered(&mut ten, level).expect("values");
        assert!((read - 2.916_666_666_666_667).abs() < 1e-12, "{read}");
        assert_eq!(
            Sample::quantile_of_unordered(&mut ten, Level::MEDIAN),
            Ok(5.5),
            "reordered, the same values"
        );
        assert_eq!(
            Sample::quantile_of_unordered(&mut ten, Level::percent::<99>()),
            Ok(10.0)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6149. Technique: property, metamorphic (the
        /// order of the values, a positive scale). Oracle: the invariants
        /// of the two quantiles -- each a value of the sample, between the
        /// least and the most, the lower at most the upper, the two equal
        /// unless the level times the count is whole, blind to order and
        /// scaling with the values.
        #[test]
        fn the_lower_and_the_upper_quantile_are_order_statistics(
            values in prop::collection::vec(floats::within(-1.0e6_f64..1.0e6), 1..60),
            level in floats::within(f64::MIN_POSITIVE..1.0),
            scale in floats::within(0.5_f64..4.0),
        ) {
            let sample = Sample::new(&values).expect("finite values");
            let level = Level::new(level).expect("a level");
            let (lower, upper) = (sample.lower_quantile(level), sample.upper_quantile(level));
            prop_assert!(values.contains(&lower) && values.contains(&upper));
            prop_assert!(sample.least() <= lower && lower <= upper && upper <= sample.most());
            let mut reversed = values.clone();
            reversed.reverse();
            let reversed = Sample::new(&reversed).expect("values");
            prop_assert!(reversed.lower_quantile(level).total_cmp(&lower).is_eq());
            prop_assert!(reversed.upper_quantile(level).total_cmp(&upper).is_eq());
            let scaled: Vec<f64> = values.iter().map(|value| value * scale).collect();
            let scaled = Sample::new(&scaled).expect("values");
            prop_assert!(scaled.lower_quantile(level).total_cmp(&(lower * scale)).is_eq());
            prop_assert!(scaled.upper_quantile(level).total_cmp(&(upper * scale)).is_eq());
            let ranked = std::num::NonZeroUsize::new(values.len()).expect("a count");
            let (low, high) = (level.lower_rank(ranked), level.upper_rank(ranked));
            prop_assert!(high == low || high == low + 1);
        }

        /// Verifies: REQ-CI-628. Technique: property, metamorphic (values
        /// unordered, a positive scale). Oracle: the sample's own quantile
        /// -- the same reading by selection as by sorting -- and its
        /// scaling with the values.
        #[test]
        fn a_quantile_by_selection_is_the_sorted_one_and_scales(
            values in prop::collection::vec(floats::within(-1.0e6_f64..1.0e6), 1..60),
            level in floats::within(f64::MIN_POSITIVE..1.0),
            scale in floats::within(0.5_f64..4.0),
        ) {
            let sample = Sample::new(&values).expect("finite values");
            let level = Level::new(level).expect("a level");
            let mut unordered = values.clone();
            let selected = Sample::quantile_of_unordered(&mut unordered, level).expect("values");
            prop_assert!(selected.total_cmp(&sample.quantile(level)).is_eq(), "{selected}");
            let scaled: Vec<f64> = values.iter().map(|value| value * scale).collect();
            let scaled = Sample::new(&scaled).expect("values").quantile(level);
            let expected = sample.quantile(level) * scale;
            prop_assert!((scaled - expected).abs() <= 1e-9 * (1.0 + expected.abs()), "{scaled} {expected}");
        }

        /// Verifies: REQ-CI-628. Technique: property, against the
        /// definition as Hyndman and Fan write it. Oracle: the
        /// definition.
        #[test]
        fn every_quantile_is_the_definition_s(
            values in prop::collection::vec(floats::within(-1.0e6_f64..1.0e6), 1..60),
            level in floats::within(f64::MIN_POSITIVE..1.0),
        ) {
            let sample = Sample::new(&values).expect("finite values");
            let read = sample.quantile(Level::new(level).expect("a level"));
            let expected = definition(sample.sorted(), level);
            prop_assert!((read - expected).abs() <= 1e-9 * (1.0 + expected.abs()), "{read} {expected}");
        }

        /// Verifies: REQ-CI-628. Technique: property, metamorphic (the
        /// order of the values, the sample turned over). Oracle: the
        /// invariants of a quantile -- between the least and the most,
        /// growing with its level, blind to order, symmetric -- and the
        /// textbook median.
        #[test]
        fn a_quantile_grows_is_blind_to_order_and_symmetric(
            values in prop::collection::vec(floats::within(-1.0e6_f64..1.0e6), 1..60),
            first in floats::within(0.001_f64..0.999),
            second in floats::within(0.001_f64..0.999),
        ) {
            let sample = Sample::new(&values).expect("finite values");
            let (low, high) = (first.min(second), first.max(second));
            let level = |value| Level::new(value).expect("a level");
            let at_low = sample.quantile(level(low));
            let at_high = sample.quantile(level(high));
            prop_assert!(at_low <= at_high);
            prop_assert!(sample.sorted()[0] <= at_low && at_high <= sample.sorted()[values.len() - 1]);
            let mut reversed = values.clone();
            reversed.reverse();
            prop_assert_eq!(Sample::new(&reversed).expect("values"), sample.clone());
            let turned: Vec<f64> = values.iter().map(|value| -value).collect();
            let turned = Sample::new(&turned).expect("values");
            let mirrored = -turned.quantile(level(1.0 - low));
            prop_assert!((mirrored - at_low).abs() <= 1e-9 * (1.0 + at_low.abs()), "{mirrored} {at_low}");
            let sorted = sample.sorted();
            let middle = sorted.len() / 2;
            let textbook = if sorted.len() % 2 == 1 {
                sorted[middle]
            } else {
                f64::midpoint(sorted[middle - 1], sorted[middle])
            };
            prop_assert!(sample.median().total_cmp(&textbook).is_eq(), "{} {textbook}", sample.median());
        }
    }
}
