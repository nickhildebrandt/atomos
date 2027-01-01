// SPDX-License-Identifier: MIT OR Apache-2.0

//! An exact number, a quantity's value in its base unit: what a threshold
//! is written as and what a reading is judged as. Prometheus's base units
//! (<https://prometheus.io/docs/practices/naming/#base-units>): seconds,
//! a ratio from 0 to 1, degrees Celsius, bytes, a moment as seconds since
//! 1970, and a count -- each also spelt as the Unified Code for Units of
//! Measure writes it, which OpenTelemetry's metrics carry as their unit.
//!
//! Exact, so that a reading at a threshold is judged as at it: a pool
//! whose allocated blocks are nine tenths of its size is at 0.9, never a
//! rounding below or above it, and the threshold's text a fleet rule is
//! generated from is the number the device judged by.

use std::cmp::Ordering;
use std::fmt;

/// A rational number: `numerator / denominator`, the denominator never 0.
/// Two are equal where they are the same number, whatever their terms.
#[derive(Debug, Clone, Copy)]
pub struct Exact {
    /// The numerator.
    numerator: i64,
    /// The denominator, never 0.
    denominator: u64,
}

impl Exact {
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
    /// than an exact number holds (2^63 - 1).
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

impl PartialEq for Exact {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Exact {}

impl PartialOrd for Exact {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// By cross-multiplication, exact: each product of an `i64` and a `u64`
/// lies within an `i128`.
impl Ord for Exact {
    fn cmp(&self, other: &Self) -> Ordering {
        let left = i128::from(self.numerator) * i128::from(other.denominator);
        let right = i128::from(other.numerator) * i128::from(self.denominator);
        left.cmp(&right)
    }
}

/// As a decimal written in full where it has one, else as a fraction.
impl fmt::Display for Exact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written())
    }
}

/// The base unit a quantity is in: what its exact number measures -- a
/// threshold's, a reading's and a metric family's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Measure {
    /// A share, from 0 to 1.
    Ratio,
    /// Seconds: a duration.
    Seconds,
    /// Degrees Celsius.
    Celsius,
    /// A number of events.
    Count,
    /// Bytes: an amount of data, of the kind a person reads it by.
    Bytes(Bytes),
    /// A moment: the seconds since 1970-01-01 00:00 UTC, as the Unix
    /// time is, which a dashboard draws as a date where seconds of a
    /// duration are drawn as a span of time.
    Moment,
}

/// What an amount of bytes is of, which says the rule a person reads it
/// by (D-20261227-1526-23): memory in binary multiples, what is stored or
/// sent in decimal ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bytes {
    /// Memory: a process's, a cache's, the machine's.
    Memory,
    /// What is stored on a disk, in a file, or sent over a network.
    Stored,
}

impl Measure {
    /// Its name, as Prometheus's naming practice suffixes a metric with it;
    /// a count has none there and is named so here, and a moment is
    /// suffixed `timestamp_seconds`, as the practice names one.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ratio => "ratio",
            Self::Seconds => "seconds",
            Self::Celsius => "celsius",
            Self::Count => "count",
            Self::Bytes(_) => "bytes",
            Self::Moment => "timestamp_seconds",
        }
    }

    /// Its spelling in the Unified Code for Units of Measure
    /// (<https://ucum.org/ucum>), as OpenTelemetry's metric carries its
    /// unit: `1` for a share, `s` for seconds and for a moment -- UCUM has
    /// no epoch, and OpenTelemetry's semantic conventions write a moment's
    /// unit `s` -- `Cel`, `By`, and for a count the annotation `{count}`,
    /// a dimensionless one, as those conventions write a count, since `1`
    /// is read as a share by OpenTelemetry's translation into Prometheus's
    /// names (a gauge of unit `1` is suffixed `_ratio`).
    #[must_use]
    pub const fn ucum(self) -> &'static str {
        match self {
            Self::Ratio => "1",
            Self::Seconds | Self::Moment => "s",
            Self::Celsius => "Cel",
            Self::Count => "{count}",
            Self::Bytes(_) => "By",
        }
    }

    /// `value` in this measure as a person reads it beside the base unit:
    /// a share also as per cent, seconds also in the largest whole unit of
    /// days, hours, minutes and milliseconds that they are. Bytes and a
    /// moment are said as their exact figure in the base unit alone: a
    /// person's size and date are the notations' (atomos-quantity-notation,
    /// atomos-time-notation), which the runtime pages take them from.
    #[must_use]
    pub fn said(self, value: Exact) -> String {
        match self {
            Self::Ratio => match value.times(100) {
                Some(per_cent) => format!("{value} ({per_cent} %)"),
                None => value.to_string(),
            },
            Self::Seconds => {
                let named = [(86_400, "days"), (3_600, "hours"), (60, "minutes")]
                    .into_iter()
                    .find(|(seconds, _)| {
                        value.numerator != 0
                            && value.denominator == 1
                            && value.numerator % seconds == 0
                    })
                    .map(|(seconds, name)| format!(" ({} {name})", value.numerator / seconds));
                let milliseconds = (value.denominator > 1)
                    .then(|| value.times(1_000))
                    .flatten()
                    .map(|thousands| format!(" ({thousands} ms)"));
                format!("{value} s{}", named.or(milliseconds).unwrap_or_default())
            }
            Self::Celsius if value == Exact::whole(1) => "1 degree Celsius".to_owned(),
            Self::Celsius => format!("{value} degrees Celsius"),
            Self::Count => value.to_string(),
            Self::Bytes(_) => format!("{value} bytes"),
            Self::Moment => format!("{value} s"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{Bytes, Exact, Measure};

    /// Every measure, in the order of their declaration: a measure added
    /// fails the match below until it is listed here too.
    const ALL: [Measure; 7] = [
        Measure::Ratio,
        Measure::Seconds,
        Measure::Celsius,
        Measure::Count,
        Measure::Bytes(Bytes::Memory),
        Measure::Bytes(Bytes::Stored),
        Measure::Moment,
    ];

    /// The place of `measure` in [`ALL`]: exhaustive, so that a measure
    /// added is not left out of the tests that walk every one.
    const fn place(measure: Measure) -> usize {
        match measure {
            Measure::Ratio => 0,
            Measure::Seconds => 1,
            Measure::Celsius => 2,
            Measure::Count => 3,
            Measure::Bytes(Bytes::Memory) => 4,
            Measure::Bytes(Bytes::Stored) => 5,
            Measure::Moment => 6,
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-370. Technique: property. Oracle: invariant.
        ///
        /// Exactness: two fractions compare as the rationals
        /// they are -- the oracle is the comparison in wider integers of
        /// the same fractions, and equality is equality of value, whatever
        /// the terms.
        #[test]
        fn exact_numbers_compare_as_the_numbers_they_are(
            a in proptest::num::i64::ANY,
            b in 1..u64::MAX,
            c in proptest::num::i64::ANY,
            d in 1..u64::MAX,
            k in 1..1_000_u64,
        ) {
            let left = Exact::fraction(a, b).expect("a denominator");
            let right = Exact::fraction(c, d).expect("a denominator");
            let oracle = (i128::from(a) * i128::from(d)).cmp(&(i128::from(c) * i128::from(b)));
            proptest::prop_assert_eq!(left.cmp(&right), oracle);
            proptest::prop_assert_eq!(left == right, oracle == Ordering::Equal);
            let scaled = Exact::fraction(a / 1_000 * i64::try_from(k).expect("small"), (b / 1_000_000 + 1) * k);
            proptest::prop_assert_eq!(scaled, Exact::fraction(a / 1_000, b / 1_000_000 + 1));
        }

        /// Verifies: REQ-OBSERVE-375. Technique: property. Oracle: invariant.
        ///
        /// A decimal is written back as the number it was made
        /// from -- the oracle is the decimal's own digits.
        #[test]
        fn a_decimal_is_written_as_its_digits(units in -1_000_000_i64..1_000_000, places in 0..7_u32) {
            let quantity = Exact::decimal(units, places);
            let written: String = quantity.to_string();
            proptest::prop_assert!(!written.contains('/'), "{written}");
            let (whole, fraction) = written.split_once('.').unwrap_or((&written, ""));
            let digits: i64 = format!("{whole}{fraction}").parse().expect("digits");
            let places_written = u32::try_from(fraction.len()).expect("short");
            proptest::prop_assert_eq!(Exact::decimal(digits, places_written), quantity);
            proptest::prop_assert!(places_written <= places);
        }
    }

    /// Verifies: REQ-OBSERVE-375. Technique: partition. Oracle: specification.
    #[test]
    fn an_exact_number_is_written_in_lowest_terms_and_in_full() {
        // Partitions: a whole number, a decimal, one whose terms reduce, a
        // negative share, and a fraction without a decimal. Oracle:
        // arithmetic by hand.
        assert_eq!(Exact::whole(2_592_000).to_string(), "2592000");
        assert_eq!(Exact::decimal(9, 1).to_string(), "0.9");
        assert_eq!(Exact::decimal(50, 3).to_string(), "0.05");
        assert_eq!(Exact::decimal(-15, 1).to_string(), "-1.5");
        assert_eq!(
            Exact::ratio(3, 4).map(|q| q.to_string()),
            Some("0.75".to_owned())
        );
        assert_eq!(
            Exact::ratio(1, 3).map(|q| q.to_string()),
            Some("1/3".to_owned())
        );
        assert_eq!(
            Exact::fraction(-2, 6).map(|q| q.to_string()),
            Some("-1/3".to_owned())
        );
        assert_eq!(Exact::whole(0).to_string(), "0");
    }

    /// Verifies: REQ-OBSERVE-372. Technique: boundary. Oracle: specification.
    #[test]
    fn a_share_of_nothing_or_of_more_than_an_exact_number_holds_is_none() {
        // Boundaries of `ratio` and `fraction`: a whole of 0, a part one
        // past i64, the largest part that fits.
        assert_eq!(Exact::ratio(1, 0), None);
        assert_eq!(Exact::fraction(1, 0), None);
        assert_eq!(Exact::ratio(1 << 63, 1), None);
        assert_eq!(
            Exact::ratio(u64::try_from(i64::MAX).expect("positive"), 1),
            Some(Exact::whole(i64::MAX))
        );
    }

    /// Verifies: REQ-OBSERVE-370. Technique: boundary. Oracle: specification
    /// -- the pool watch's whole per cent of the pool row's fault.
    #[test]
    fn hundredths_round_towards_zero() {
        // Boundaries: exact, just below a whole hundredth, negative, and at
        // the bound of i64.
        assert_eq!(Exact::decimal(2, 1).hundredths(), 20);
        assert_eq!(Exact::ratio(199, 1_000).map(Exact::hundredths), Some(19));
        assert_eq!(Exact::decimal(-5, 2).hundredths(), -5);
        assert_eq!(Exact::whole(i64::MAX).hundredths(), i64::MAX);
        assert_eq!(Exact::whole(i64::MIN).hundredths(), i64::MIN);
    }

    /// Verifies: REQ-OBSERVE-375. Technique: partition. Oracle: specification.
    #[test]
    fn a_measure_says_a_value_as_a_person_reads_it() {
        // Every measure, and for seconds each named step and none. Oracle:
        // the days, hours and milliseconds by hand.
        assert_eq!(Measure::Ratio.said(Exact::decimal(8, 1)), "0.8 (80 %)");
        assert_eq!(Measure::Ratio.said(Exact::decimal(5, 2)), "0.05 (5 %)");
        assert_eq!(
            Measure::Seconds.said(Exact::whole(604_800)),
            "604800 s (7 days)"
        );
        assert_eq!(
            Measure::Seconds.said(Exact::whole(7_200)),
            "7200 s (2 hours)"
        );
        assert_eq!(
            Measure::Seconds.said(Exact::whole(300)),
            "300 s (5 minutes)"
        );
        assert_eq!(Measure::Seconds.said(Exact::whole(7)), "7 s");
        assert_eq!(Measure::Seconds.said(Exact::whole(0)), "0 s");
        assert_eq!(
            Measure::Seconds.said(Exact::decimal(1, 1)),
            "0.1 s (100 ms)"
        );
        assert_eq!(
            Measure::Celsius.said(Exact::whole(85)),
            "85 degrees Celsius"
        );
        assert_eq!(Measure::Celsius.said(Exact::whole(1)), "1 degree Celsius");
        assert_eq!(
            Measure::Celsius.said(Exact::decimal(10, 1)),
            "1 degree Celsius"
        );
        assert_eq!(Measure::Count.said(Exact::whole(3)), "3");
        // A share of a large whole, its terms not reduced, is per cent all
        // the same; one whose per cent no numerator holds is said alone.
        assert_eq!(
            Exact::ratio(1 << 61, 1 << 62).map(|share| Measure::Ratio.said(share)),
            Some("0.5 (50 %)".to_owned())
        );
        assert_eq!(
            Measure::Ratio.said(Exact::whole(i64::MAX)),
            Exact::whole(i64::MAX).to_string()
        );
        assert_eq!(
            Measure::Seconds.said(Exact::fraction(i64::MAX, 3).expect("a fraction")),
            format!("{} s", Exact::fraction(i64::MAX, 3).expect("a fraction"))
        );
        assert_eq!(
            Measure::Bytes(Bytes::Memory).said(Exact::whole(4_096)),
            "4096 bytes"
        );
        assert_eq!(
            Measure::Bytes(Bytes::Stored).said(Exact::whole(1_000_000)),
            "1000000 bytes"
        );
        assert_eq!(
            Measure::Moment.said(Exact::whole(1_766_500_000)),
            "1766500000 s"
        );
        assert_eq!(
            ALL.map(Measure::word),
            [
                "ratio",
                "seconds",
                "celsius",
                "count",
                "bytes",
                "bytes",
                "timestamp_seconds"
            ]
        );
    }

    /// Verifies: REQ-OBSERVE-381. Technique: exhaustive. Oracle: specification
    /// -- UCUM's table of units (`1`, `s`, `Cel`, `By`) and its annotations
    /// in braces, OpenTelemetry's semantic conventions for a count.
    #[test]
    fn each_measure_is_spelt_as_ucum_writes_its_unit() {
        for (at, measure) in ALL.into_iter().enumerate() {
            assert_eq!(place(measure), at, "{measure:?}");
        }
        assert_eq!(
            ALL.map(Measure::ucum),
            ["1", "s", "Cel", "{count}", "By", "By", "s"]
        );
    }
}
