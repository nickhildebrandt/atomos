// SPDX-License-Identifier: Apache-2.0

//! A quantity in its base unit, held exactly: what a threshold is written
//! as and what a reading is judged as. Prometheus's base units
//! (<https://prometheus.io/docs/practices/naming/#base-units>): seconds,
//! a ratio from 0 to 1, degrees Celsius, and a count.
//!
//! Exact, so that a reading at a threshold is judged as at it: a pool
//! whose allocated blocks are nine tenths of its size is at 0.9, never a
//! rounding below or above it, and the threshold's text a fleet rule is
//! generated from is the number the device judged by.

use std::cmp::Ordering;
use std::fmt;

/// A rational number: `numerator / denominator`, the denominator never 0.
/// Two quantities are equal where they are the same number, whatever their
/// terms.
#[derive(Debug, Clone, Copy)]
pub struct Quantity {
    /// The numerator.
    numerator: i64,
    /// The denominator, never 0.
    denominator: u64,
}

impl Quantity {
    /// `units` times 10^-`places`: `decimal(9, 1)` is 0.9. `places` is at most
    /// 19, the powers of ten a `u64` holds; a larger one is compiled as an
    /// error where a constant is made.
    #[must_use]
    pub const fn decimal(units: i64, places: u32) -> Self {
        Self {
            numerator: units,
            denominator: 10_u64.pow(places),
        }
    }

    /// A whole number of the unit.
    #[must_use]
    pub const fn whole(units: i64) -> Self {
        Self::decimal(units, 0)
    }

    /// `part / whole`, as a share: none where `whole` is 0, or `part` more
    /// than a quantity holds (2^63 - 1).
    #[must_use]
    pub fn ratio(part: u64, whole: u64) -> Option<Self> {
        let numerator = i64::try_from(part).ok()?;
        (whole != 0).then_some(Self {
            numerator,
            denominator: whole,
        })
    }

    /// `numerator / denominator`: none where the denominator is 0.
    #[must_use]
    pub fn fraction(numerator: i64, denominator: u64) -> Option<Self> {
        (denominator != 0).then_some(Self {
            numerator,
            denominator,
        })
    }

    /// Its numerator and its denominator as written, for a test that hands
    /// a reading to an evaluator in the evaluator's own units.
    #[cfg(test)]
    pub(super) fn parts(self) -> (i64, u64) {
        (self.numerator, self.denominator)
    }

    /// The same number in hundredths, rounded towards zero, where it is a
    /// share: how a threshold of a ratio is said by programs that count
    /// whole per cent, such as the pool watch's room.
    #[must_use]
    pub fn hundredths(self) -> i64 {
        let scaled = i128::from(self.numerator) * 100 / i128::from(self.denominator);
        // A quotient of a numerator of i64 times 100 by a denominator of 1
        // or more lies within i64 times 100; past i64 it is said at its
        // bound.
        i64::try_from(scaled).unwrap_or(if scaled < 0 { i64::MIN } else { i64::MAX })
    }

    /// The number `factor` times, where it is one: none past what a
    /// numerator holds. The number is taken in lowest terms and the factor
    /// against its denominator first, so that a share of a large whole is
    /// said as per cent all the same.
    fn times(self, factor: u64) -> Option<Self> {
        let lowest = greatest_common_divisor(self.numerator.unsigned_abs(), self.denominator);
        let denominator = self.denominator / lowest;
        let numerator = self.numerator / i64::try_from(lowest).ok()?;
        let common = greatest_common_divisor(factor, denominator);
        Some(Self {
            numerator: numerator.checked_mul(i64::try_from(factor / common).ok()?)?,
            denominator: denominator / common,
        })
    }

    /// The number as a decimal written in full, where it has one -- where
    /// its lowest terms' denominator divides a power of ten -- else as
    /// `numerator/denominator` in lowest terms.
    fn written(self) -> String {
        let common = greatest_common_divisor(self.numerator.unsigned_abs(), self.denominator);
        let numerator = i128::from(self.numerator) / i128::from(common);
        let denominator = self.denominator / common;
        let (mut twos, mut fives, mut rest) = (0_u32, 0_u32, denominator);
        while rest % 2 == 0 {
            rest /= 2;
            twos += 1;
        }
        while rest % 5 == 0 {
            rest /= 5;
            fives += 1;
        }
        let places = twos.max(fives);
        // The denominator divides 10^places; the decimal is written where
        // its digits fit in an i128, which every threshold's do.
        let scaled = 10_u128
            .checked_pow(places)
            .map(|power| power / u128::from(denominator))
            .and_then(|factor| i128::try_from(factor).ok())
            .and_then(|factor| numerator.checked_mul(factor))
            .filter(|_| rest == 1);
        let Some(scaled) = scaled else {
            return format!("{numerator}/{denominator}");
        };
        if places == 0 {
            return scaled.to_string();
        }
        let sign = if scaled < 0 { "-" } else { "" };
        let width = usize::try_from(places).map_or(usize::MAX, |places| places + 1);
        let digits = format!("{:0>width$}", scaled.unsigned_abs());
        let (whole, fraction) = digits.split_at(digits.len() + 1 - width);
        format!("{sign}{whole}.{fraction}")
    }
}

/// The greatest common divisor of `a` and `b`, by Euclid; `b` is never 0.
fn greatest_common_divisor(mut a: u64, mut b: u64) -> u64 {
    while a != 0 {
        (a, b) = (b % a, a);
    }
    b
}

impl PartialEq for Quantity {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Quantity {}

impl PartialOrd for Quantity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// By cross-multiplication, exact: each product of an `i64` and a `u64`
/// lies within an `i128`.
impl Ord for Quantity {
    fn cmp(&self, other: &Self) -> Ordering {
        let left = i128::from(self.numerator) * i128::from(other.denominator);
        let right = i128::from(other.numerator) * i128::from(self.denominator);
        left.cmp(&right)
    }
}

/// As a decimal written in full where it has one, else as a fraction.
impl fmt::Display for Quantity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written())
    }
}

/// The base unit a quantity is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    /// A share, from 0 to 1.
    Ratio,
    /// Seconds.
    Seconds,
    /// Degrees Celsius.
    Celsius,
    /// A number of events.
    Count,
}

impl Unit {
    /// Its name, as Prometheus's naming practice suffixes a metric with it;
    /// a count has none there and is named so here.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ratio => "ratio",
            Self::Seconds => "seconds",
            Self::Celsius => "celsius",
            Self::Count => "count",
        }
    }

    /// `quantity` of this unit as a person reads it beside the base unit:
    /// a share also as per cent, seconds also in the largest whole unit of
    /// days, hours, minutes and milliseconds that they are.
    #[must_use]
    pub fn said(self, quantity: Quantity) -> String {
        match self {
            Self::Ratio => match quantity.times(100) {
                Some(per_cent) => format!("{quantity} ({per_cent} %)"),
                None => quantity.to_string(),
            },
            Self::Seconds => {
                let named = [(86_400, "days"), (3_600, "hours"), (60, "minutes")]
                    .into_iter()
                    .find(|(seconds, _)| {
                        quantity.numerator != 0
                            && quantity.denominator == 1
                            && quantity.numerator % seconds == 0
                    })
                    .map(|(seconds, name)| format!(" ({} {name})", quantity.numerator / seconds));
                let milliseconds = (quantity.denominator > 1)
                    .then(|| quantity.times(1_000))
                    .flatten()
                    .map(|thousands| format!(" ({thousands} ms)"));
                format!("{quantity} s{}", named.or(milliseconds).unwrap_or_default())
            }
            Self::Celsius if quantity == Quantity::whole(1) => "1 degree Celsius".to_owned(),
            Self::Celsius => format!("{quantity} degrees Celsius"),
            Self::Count => quantity.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{Quantity, Unit};

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-370. Technique: property. Oracle: invariant.
        ///
        /// Exactness: two fractions compare as the rationals
        /// they are -- the oracle is the comparison in wider integers of
        /// the same fractions, and equality is equality of value, whatever
        /// the terms.
        #[test]
        fn quantities_compare_as_the_numbers_they_are(
            a in proptest::num::i64::ANY,
            b in 1..u64::MAX,
            c in proptest::num::i64::ANY,
            d in 1..u64::MAX,
            k in 1..1_000_u64,
        ) {
            let left = Quantity::fraction(a, b).expect("a denominator");
            let right = Quantity::fraction(c, d).expect("a denominator");
            let oracle = (i128::from(a) * i128::from(d)).cmp(&(i128::from(c) * i128::from(b)));
            proptest::prop_assert_eq!(left.cmp(&right), oracle);
            proptest::prop_assert_eq!(left == right, oracle == Ordering::Equal);
            let scaled = Quantity::fraction(a / 1_000 * i64::try_from(k).expect("small"), (b / 1_000_000 + 1) * k);
            proptest::prop_assert_eq!(scaled, Quantity::fraction(a / 1_000, b / 1_000_000 + 1));
        }

        /// Verifies: REQ-OBSERVE-375. Technique: property. Oracle: invariant.
        ///
        /// A decimal is written back as the number it was made
        /// from -- the oracle is the decimal's own digits.
        #[test]
        fn a_decimal_is_written_as_its_digits(units in -1_000_000_i64..1_000_000, places in 0..7_u32) {
            let quantity = Quantity::decimal(units, places);
            let written: String = quantity.to_string();
            proptest::prop_assert!(!written.contains('/'), "{written}");
            let (whole, fraction) = written.split_once('.').unwrap_or((&written, ""));
            let digits: i64 = format!("{whole}{fraction}").parse().expect("digits");
            let places_written = u32::try_from(fraction.len()).expect("short");
            proptest::prop_assert_eq!(Quantity::decimal(digits, places_written), quantity);
            proptest::prop_assert!(places_written <= places);
        }
    }

    /// Verifies: REQ-OBSERVE-375. Technique: partition. Oracle: specification.
    #[test]
    fn a_quantity_is_written_in_lowest_terms_and_in_full() {
        // Partitions: a whole number, a decimal, one whose terms reduce, a
        // negative share, and a fraction without a decimal. Oracle:
        // arithmetic by hand.
        assert_eq!(Quantity::whole(2_592_000).to_string(), "2592000");
        assert_eq!(Quantity::decimal(9, 1).to_string(), "0.9");
        assert_eq!(Quantity::decimal(50, 3).to_string(), "0.05");
        assert_eq!(Quantity::decimal(-15, 1).to_string(), "-1.5");
        assert_eq!(
            Quantity::ratio(3, 4).map(|q| q.to_string()),
            Some("0.75".to_owned())
        );
        assert_eq!(
            Quantity::ratio(1, 3).map(|q| q.to_string()),
            Some("1/3".to_owned())
        );
        assert_eq!(
            Quantity::fraction(-2, 6).map(|q| q.to_string()),
            Some("-1/3".to_owned())
        );
        assert_eq!(Quantity::whole(0).to_string(), "0");
    }

    /// Verifies: REQ-OBSERVE-372. Technique: boundary. Oracle: specification.
    #[test]
    fn a_share_of_nothing_or_of_more_than_a_quantity_holds_is_none() {
        // Boundaries of `ratio` and `fraction`: a whole of 0, a part one
        // past i64, the largest part that fits.
        assert_eq!(Quantity::ratio(1, 0), None);
        assert_eq!(Quantity::fraction(1, 0), None);
        assert_eq!(Quantity::ratio(1 << 63, 1), None);
        assert_eq!(
            Quantity::ratio(u64::try_from(i64::MAX).expect("positive"), 1),
            Some(Quantity::whole(i64::MAX))
        );
    }

    /// Verifies: REQ-OBSERVE-370. Technique: boundary. Oracle: specification
    /// -- the pool watch's whole per cent of the pool row's fault.
    #[test]
    fn hundredths_round_towards_zero() {
        // Boundaries: exact, just below a whole hundredth, negative, and at
        // the bound of i64.
        assert_eq!(Quantity::decimal(2, 1).hundredths(), 20);
        assert_eq!(
            Quantity::ratio(199, 1_000).map(Quantity::hundredths),
            Some(19)
        );
        assert_eq!(Quantity::decimal(-5, 2).hundredths(), -5);
        assert_eq!(Quantity::whole(i64::MAX).hundredths(), i64::MAX);
        assert_eq!(Quantity::whole(i64::MIN).hundredths(), i64::MIN);
    }

    /// Verifies: REQ-OBSERVE-375. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_says_a_quantity_as_a_person_reads_it() {
        // Every unit, and for seconds each named step and none. Oracle:
        // the days, hours and milliseconds by hand.
        assert_eq!(Unit::Ratio.said(Quantity::decimal(8, 1)), "0.8 (80 %)");
        assert_eq!(Unit::Ratio.said(Quantity::decimal(5, 2)), "0.05 (5 %)");
        assert_eq!(
            Unit::Seconds.said(Quantity::whole(604_800)),
            "604800 s (7 days)"
        );
        assert_eq!(
            Unit::Seconds.said(Quantity::whole(7_200)),
            "7200 s (2 hours)"
        );
        assert_eq!(
            Unit::Seconds.said(Quantity::whole(300)),
            "300 s (5 minutes)"
        );
        assert_eq!(Unit::Seconds.said(Quantity::whole(7)), "7 s");
        assert_eq!(Unit::Seconds.said(Quantity::whole(0)), "0 s");
        assert_eq!(
            Unit::Seconds.said(Quantity::decimal(1, 1)),
            "0.1 s (100 ms)"
        );
        assert_eq!(
            Unit::Celsius.said(Quantity::whole(85)),
            "85 degrees Celsius"
        );
        assert_eq!(Unit::Celsius.said(Quantity::whole(1)), "1 degree Celsius");
        assert_eq!(
            Unit::Celsius.said(Quantity::decimal(10, 1)),
            "1 degree Celsius"
        );
        assert_eq!(Unit::Count.said(Quantity::whole(3)), "3");
        // A share of a large whole, its terms not reduced, is per cent all
        // the same; one whose per cent no numerator holds is said alone.
        assert_eq!(
            Quantity::ratio(1 << 61, 1 << 62).map(|share| Unit::Ratio.said(share)),
            Some("0.5 (50 %)".to_owned())
        );
        assert_eq!(
            Unit::Ratio.said(Quantity::whole(i64::MAX)),
            Quantity::whole(i64::MAX).to_string()
        );
        assert_eq!(
            Unit::Seconds.said(Quantity::fraction(i64::MAX, 3).expect("a fraction")),
            format!("{} s", Quantity::fraction(i64::MAX, 3).expect("a fraction"))
        );
        assert_eq!(
            [Unit::Ratio, Unit::Seconds, Unit::Celsius, Unit::Count].map(Unit::word),
            ["ratio", "seconds", "celsius", "count"]
        );
    }
}
