// SPDX-License-Identifier: Apache-2.0

//! A number as a person reads it: a figure with as many decimals as its
//! precision gives, its digits grouped and its radix the locale's, a
//! negative one with U+2212 MINUS SIGN and never a negative nought.
//!
//! An amount is scaled to its unit in whole numbers, never through a
//! floating-point number, so that a value is rounded once and exactly:
//! [`in_unit`] writes `amount / unit` to the precision of the rule -- one
//! decimal below 100, none from 100 on, none where the amount is a whole
//! number of the unit -- and [`scaled`] chooses the largest unit in which
//! the rounded figure stays below the next prefix's factor.

use std::fmt::Write as _;

/// The locale's numbers: its radix and its separator of digit groups, the
/// two of `atomos_textdomain::Conventions` a figure is written with. The
/// locale's ten digits join them here, read once by `Conventions`, when
/// the reading of them stands (decision 0331, its amendment of
/// 2026-12-27): one digit path for sizes, times and counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Numbers {
    /// The radix: `.` in English, `,` in German.
    pub radix: char,
    /// The separator of groups of three digits; none where the locale
    /// groups no digits, as the C locale does.
    pub group_separator: Option<char>,
}

impl Numbers {
    /// The C locale's: a full stop and no groups. The command line's.
    pub const C: Self = Self {
        radix: '.',
        group_separator: None,
    };
}

/// Which way a value is rounded to its precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Rounding {
    /// To the nearest, a half away from nought: a value as it is.
    #[default]
    Nearest,
    /// Up: what is needed, so that "needs" is never less than is.
    Up,
    /// Down: what is free or had, so that "free" is never more than is.
    Down,
}

impl Rounding {
    /// `numerator / denominator` rounded to a whole number this way.
    /// `denominator` is never nought.
    #[must_use]
    pub fn divided(self, numerator: u128, denominator: u128) -> u128 {
        let whole = numerator / denominator;
        let rest = numerator % denominator;
        let more = match self {
            Self::Nearest => rest >= denominator - rest,
            Self::Up => rest > 0,
            Self::Down => false,
        };
        whole + u128::from(more)
    }
}

/// A number with its decimals: its digits as a whole number and how many
/// of them stand after the radix, at most [`Figure::MOST_DECIMALS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Figure {
    /// Whether the number is below nought; never for nought itself.
    pub(crate) negative: bool,
    /// The number's digits as a whole number: the number times ten to
    /// the power of `decimals`.
    pub(crate) units: u128,
    /// The digits after the radix.
    pub(crate) decimals: u8,
}

impl Figure {
    /// The most digits a figure writes after its radix: a person's reading
    /// needs no more, and a figure's digits stay within `u128`.
    pub const MOST_DECIMALS: u8 = 6;

    /// A whole number.
    #[must_use]
    pub const fn whole(units: u128) -> Self {
        Self {
            negative: false,
            units,
            decimals: 0,
        }
    }

    /// `value` rounded to the nearest with `decimals` -- a half away from
    /// nought --, its sign kept and nought never negative; none where it
    /// is no finite number or too large to be written. A figure has at most
    /// [`Self::MOST_DECIMALS`]; more are that many.
    ///
    /// The value rounded is the one the double holds, exactly, and it is
    /// rounded once. A double is a whole number times a power of two, so
    /// its value is a decimal that ends: `2.675` holds
    /// 2.67499999999999982236431605997495353221893310546875, which is
    /// "2.67", and `0.49999999999999994` holds a value below a half, which
    /// is "0". Scaling by ten to the power of `decimals` and adding a half
    /// in floating point would round before the cut -- 2.675 times 100 is
    /// 267.5 there, a half that was never in the value, and
    /// 0.49999999999999994 and a half is 1 -- so the digits are scaled in
    /// whole numbers instead: the double's significand, a whole number,
    /// times ten to the power of `decimals`, then times its power of two,
    /// or divided by it and rounded as [`Rounding::Nearest`] rounds. That
    /// is what glibc's `printf "%.*f"` writes wherever the value is no
    /// exact half; at an exact half, which glibc rounds to the even digit,
    /// a figure rounds away from nought, as a person does.
    #[must_use]
    pub fn rounded(value: f64, decimals: u8) -> Option<Self> {
        /// The exponent at which a double's significand, a whole number of
        /// 53 bits, counts ones: the exponent's bias, 1023, and the 52 bits
        /// after the point.
        const ONE: u64 = 1075;
        let decimals = decimals.min(Self::MOST_DECIMALS);
        // Only whether the figure is too large to be written is asked of
        // floating point here, never its digits.
        if !value.is_finite() || value.abs() * 10_f64.powi(i32::from(decimals)) >= 1e30 {
            return None;
        }
        let bits = value.abs().to_bits();
        let fraction = bits & ((1 << 52) - 1);
        // The double as `significand * 2^(exponent - ONE)`, exactly; a
        // subnormal one has the smallest exponent and no leading one.
        let (significand, exponent) = match bits >> 52 {
            0 => (fraction, 1),
            exponent => (fraction | (1 << 52), exponent),
        };
        let digits = u128::from(significand) * 10_u128.pow(u32::from(decimals));
        let units = if exponent >= ONE {
            // A whole number: the digits times its power of two, below
            // 10^30 once the value is in range, so no bit is shifted out.
            u32::try_from(exponent - ONE)
                .ok()
                .and_then(|up| digits.checked_shl(up))?
        } else {
            // A power of two too large for 128 bits is more than twice the
            // digits, which are below 2^73: the figure is nought.
            u32::try_from(ONE - exponent)
                .ok()
                .and_then(|down| 1_u128.checked_shl(down))
                .map_or(0, |power| Rounding::Nearest.divided(digits, power))
        };
        Some(Self {
            negative: value < 0.0 && units > 0,
            units,
            decimals,
        })
    }

    /// `value`, a reading measured in its unit rather than counted in it,
    /// to the rule's precision as a count of a unit is written: whole where
    /// it is a whole number, to the nearest tenth below 100, to the
    /// nearest whole from 100 on -- the precision chosen after rounding,
    /// so 99.96 is "100" --; none where it is no finite number or too
    /// large to be written.
    #[must_use]
    pub fn measured(value: f64) -> Option<Self> {
        if value.fract() == 0.0 {
            return Self::rounded(value, 0);
        }
        match Self::rounded(value, 1)? {
            tenths if tenths.units < 1000 => Some(tenths),
            _ => Self::rounded(value, 0),
        }
    }

    /// The number's whole part.
    #[must_use]
    pub fn whole_part(&self) -> u128 {
        self.units / 10_u128.pow(u32::from(self.decimals))
    }

    /// The figure in `numbers`: its whole part grouped in threes by the
    /// separator, the radix before its decimals, U+2212 before a negative
    /// one.
    #[must_use]
    pub fn written(&self, numbers: Numbers) -> String {
        let scale = 10_u128.pow(u32::from(self.decimals));
        let digits = (self.units / scale).to_string();
        let mut text = String::with_capacity(digits.len() * 2 + 4);
        if self.negative && self.units > 0 {
            text.push('\u{2212}');
        }
        for (index, digit) in digits.chars().enumerate() {
            let left = digits.len() - index;
            if index > 0
                && left % 3 == 0
                && let Some(separator) = numbers.group_separator
            {
                text.push(separator);
            }
            text.push(digit);
        }
        if self.decimals > 0 {
            text.push(numbers.radix);
            let width = usize::from(self.decimals);
            let _ = write!(text, "{:0width$}", self.units % scale);
        }
        text
    }
}

/// `amount / unit` written to the rule's precision, rounded `rounding`:
/// whole where the amount is a whole number of the unit, one decimal
/// where the figure is below 100, none from 100 on. `unit` is never
/// nought.
#[must_use]
pub(crate) fn in_unit(amount: u128, unit: u128, rounding: Rounding) -> Figure {
    if amount.is_multiple_of(unit) {
        return Figure::whole(amount / unit);
    }
    let tenths = rounding.divided(amount * 10, unit);
    if tenths < 1000 {
        Figure {
            negative: false,
            units: tenths,
            decimals: 1,
        }
    } else {
        Figure::whole(rounding.divided(amount, unit))
    }
}

/// `amount` of a quantity whose units step by `factor` (1000 or 1024),
/// written in the largest of `steps` units -- the first one the amount's
/// own, which is written whole -- in which the rounded figure is below
/// `factor`; the last unit takes any figure. The step chosen, counted
/// from nought, and the figure.
#[must_use]
pub(crate) fn scaled(
    amount: u128,
    factor: u64,
    steps: usize,
    rounding: Rounding,
) -> (usize, Figure) {
    let factor = u128::from(factor);
    if amount < factor || steps < 2 {
        return (0, Figure::whole(amount));
    }
    let mut step = 1;
    let mut unit = factor;
    loop {
        let figure = in_unit(amount, unit, rounding);
        if figure.whole_part() < factor || step + 1 >= steps {
            return (step, figure);
        }
        step += 1;
        unit *= factor;
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Figure, Numbers, Rounding, in_unit, scaled};

    const GERMAN: Numbers = Numbers {
        radix: ',',
        group_separator: Some('.'),
    };
    const ENGLISH_US: Numbers = Numbers {
        radix: '.',
        group_separator: Some(','),
    };

    #[test]
    fn a_figure_is_grouped_in_threes_with_the_locale_s_radix() {
        let figure = |units, decimals| Figure {
            negative: false,
            units,
            decimals,
        };
        assert_eq!(figure(1_288_490_188, 0).written(GERMAN), "1.288.490.188");
        assert_eq!(
            figure(1_288_490_188, 0).written(ENGLISH_US),
            "1,288,490,188"
        );
        assert_eq!(figure(1_288_490_188, 0).written(Numbers::C), "1288490188");
        assert_eq!(figure(125, 1).written(GERMAN), "12,5");
        assert_eq!(figure(5, 1).written(ENGLISH_US), "0.5");
        assert_eq!(figure(123_456, 1).written(ENGLISH_US), "12,345.6");
        assert_eq!(figure(999, 0).written(GERMAN), "999");
        assert_eq!(figure(1000, 0).written(GERMAN), "1.000");
        assert_eq!(figure(0, 0).written(GERMAN), "0");
    }

    #[test]
    fn a_negative_figure_takes_the_minus_sign_and_nought_never_does() {
        let negative = |units, decimals| Figure {
            negative: true,
            units,
            decimals,
        };
        assert_eq!(negative(3, 0).written(Numbers::C), "\u{2212}3");
        assert_eq!(negative(15, 1).written(GERMAN), "\u{2212}1,5");
        assert_eq!(negative(0, 0).written(Numbers::C), "0");
        assert_eq!(negative(0, 1).written(Numbers::C), "0.0");
    }

    #[test]
    fn each_rounding_goes_its_way_and_a_whole_stays_whole() {
        assert_eq!(Rounding::Nearest.divided(14, 10), 1);
        assert_eq!(Rounding::Nearest.divided(15, 10), 2);
        assert_eq!(Rounding::Up.divided(11, 10), 2);
        assert_eq!(Rounding::Down.divided(19, 10), 1);
        for rounding in [Rounding::Nearest, Rounding::Up, Rounding::Down] {
            assert_eq!(rounding.divided(20, 10), 2);
        }
        assert_eq!(Rounding::default(), Rounding::Nearest);
    }

    #[test]
    fn below_a_hundred_one_decimal_from_a_hundred_none_and_a_whole_number_whole() {
        let gigabyte = 1_000_000_000;
        assert_eq!(
            in_unit(6_400_000_001, gigabyte, Rounding::Nearest).written(Numbers::C),
            "6.4"
        );
        assert_eq!(
            in_unit(32 * gigabyte, gigabyte, Rounding::Nearest).written(Numbers::C),
            "32"
        );
        assert_eq!(
            in_unit(476_123_456_789, gigabyte, Rounding::Nearest).written(Numbers::C),
            "476"
        );
        // 99.96 rounds to 100, written without a decimal.
        assert_eq!(
            in_unit(99_960_000_000, gigabyte, Rounding::Nearest).written(Numbers::C),
            "100"
        );
        assert_eq!(
            in_unit(99_960_000_000, gigabyte, Rounding::Down).written(Numbers::C),
            "99.9"
        );
        assert_eq!(
            in_unit(400_000_001, 1_000_000, Rounding::Up).written(Numbers::C),
            "401"
        );
    }

    #[test]
    fn a_reading_is_written_to_the_rule_s_precision_after_its_rounding() {
        let written = |value: f64| Figure::measured(value).map(|figure| figure.written(Numbers::C));
        assert_eq!(written(3.0).as_deref(), Some("3"));
        assert_eq!(written(0.0).as_deref(), Some("0"));
        assert_eq!(written(0.5).as_deref(), Some("0.5"));
        assert_eq!(written(-2.45).as_deref(), Some("\u{2212}2.5"));
        assert_eq!(written(-0.04).as_deref(), Some("0.0"));
        assert_eq!(written(99.94).as_deref(), Some("99.9"));
        assert_eq!(written(99.96).as_deref(), Some("100"));
        assert_eq!(written(1000.8).as_deref(), Some("1001"));
        assert_eq!(written(f64::NAN), None);
        assert_eq!(written(f64::INFINITY), None);
        assert_eq!(written(1e31), None);
        assert_eq!(
            Figure::rounded(1.25, 2)
                .map(|figure| figure.written(Numbers::C))
                .as_deref(),
            Some("1.25")
        );
        assert_eq!(
            Figure::rounded(0.5, 40)
                .map(|figure| figure.written(Numbers::C))
                .as_deref(),
            Some("0.500000")
        );
    }

    /// `value` rounded to `decimals` and written in the C locale; none
    /// where it is not rounded.
    fn rounded(value: f64, decimals: u8) -> Option<String> {
        Figure::rounded(value, decimals).map(|figure| figure.written(Numbers::C))
    }

    /// The digits of the value a double holds, exactly: it is a whole
    /// number times a power of two, whose decimal ends within 1074 digits
    /// after the point.
    fn exact(value: f64) -> String {
        let text = format!("{value:.1074}");
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    }

    #[test]
    fn a_double_is_rounded_once_as_the_value_it_holds() {
        // Each holds a value just below the half the literal writes, and a
        // product rounded before the cut reached the half and went up.
        assert_eq!(rounded(2.675, 2).as_deref(), Some("2.67"));
        assert_eq!(rounded(12.35, 1).as_deref(), Some("12.3"));
        assert_eq!(rounded(0.499_999_999_999_999_94, 0).as_deref(), Some("0"));
        assert_eq!(rounded(-2.675, 2).as_deref(), Some("\u{2212}2.67"));
        assert_eq!(rounded(-0.499_999_999_999_999_94, 0).as_deref(), Some("0"));
    }

    /// The value each double holds, rounded as glibc's `printf "%.*f"`
    /// rounds it. Pinned, not asked at run time: each `glibc` column is
    /// what `LC_ALL=C /usr/bin/printf '%.*f' <decimals> <exact>` wrote on
    /// 2027-01-01 with GNU coreutils 9.7 on glibc 2.41 (Debian 13), given
    /// the `exact` column, the double's digits as Python's
    /// `format(Decimal(<literal>), 'f')` writes them; coreutils reads them
    /// into a long double, which holds a double's value exactly. None of
    /// them is an exact half, where glibc rounds to the even digit.
    #[test]
    fn a_double_is_written_as_glibc_s_printf_writes_its_value() {
        for (value, decimals, exact_digits, glibc) in [
            (
                2.675,
                2,
                "2.67499999999999982236431605997495353221893310546875",
                "2.67",
            ),
            (
                12.35,
                1,
                "12.3499999999999996447286321199499070644378662109375",
                "12.3",
            ),
            (
                0.499_999_999_999_999_94,
                0,
                "0.499999999999999944488848768742172978818416595458984375",
                "0",
            ),
            (
                1.005,
                2,
                "1.00499999999999989341858963598497211933135986328125",
                "1.00",
            ),
            (
                0.15,
                1,
                "0.1499999999999999944488848768742172978818416595458984375",
                "0.1",
            ),
            (
                1.45,
                1,
                "1.4499999999999999555910790149937383830547332763671875",
                "1.4",
            ),
            (
                99.95,
                1,
                "99.9500000000000028421709430404007434844970703125",
                "100.0",
            ),
            (
                -2.675,
                2,
                "-2.67499999999999982236431605997495353221893310546875",
                "-2.67",
            ),
            (
                1234.5675,
                3,
                "1234.5675000000001091393642127513885498046875",
                "1234.568",
            ),
            (
                8.345,
                2,
                "8.3450000000000006394884621840901672840118408203125",
                "8.35",
            ),
            (
                0.000_000_5,
                6,
                "0.0000004999999999999999773740559129431293428069693618454039096832275390625",
                "0.000000",
            ),
            (
                1.000_000_5,
                6,
                "1.000000500000000069888983489363454282283782958984375",
                "1.000001",
            ),
            (
                1e22,
                0,
                "10000000000000000000000",
                "10000000000000000000000",
            ),
        ] {
            assert_eq!(exact(value), exact_digits, "{value}");
            // The property below asks Rust's own exact formatting in
            // glibc's place: it agrees with glibc on each of these.
            let width = usize::from(decimals);
            assert_eq!(format!("{value:.width$}"), glibc, "{value}");
            let written = glibc.replace('-', "\u{2212}");
            assert_eq!(
                rounded(value, decimals).as_deref(),
                Some(written.as_str()),
                "{value}"
            );
        }
        // glibc writes -0.000000; a figure never writes a negative nought.
        assert_eq!(rounded(-0.000_000_1, 6).as_deref(), Some("0.000000"));
    }

    /// An exact half, in a double's exact value, rounds away from nought,
    /// where glibc's `printf "%.*f"` rounds it to the even digit: 0.125
    /// is "0.12" there and 2.5 is "2".
    #[test]
    fn an_exact_half_rounds_away_from_nought() {
        for (value, decimals, written) in [
            (0.125, 2, "0.13"),
            (-0.125, 2, "\u{2212}0.13"),
            (2.5, 0, "3"),
            (-2.5, 0, "\u{2212}3"),
            (0.5, 0, "1"),
            (1.375, 2, "1.38"),
            (0.0625, 3, "0.063"),
            (0.015_625, 5, "0.01563"),
            (4_503_599_627_370_494.5, 0, "4503599627370495"),
        ] {
            assert_eq!(
                rounded(value, decimals).as_deref(),
                Some(written),
                "{value}"
            );
        }
    }

    #[test]
    fn the_unit_is_chosen_after_the_rounding() {
        // 999.96 kB is 1.0 MB, not "1000 kB".
        assert_eq!(
            scaled(999_960, 1000, 5, Rounding::Nearest),
            (
                2,
                Figure {
                    negative: false,
                    units: 10,
                    decimals: 1
                }
            )
        );
        // Below the first prefix: whole.
        assert_eq!(
            scaled(512, 1024, 5, Rounding::Nearest),
            (0, Figure::whole(512))
        );
        assert_eq!(
            scaled(1023, 1024, 5, Rounding::Nearest),
            (0, Figure::whole(1023))
        );
        // A binary figure from 1000 to 1023 of its unit stays in it.
        assert_eq!(scaled(1023 * 1024 + 1, 1024, 5, Rounding::Nearest).0, 1);
        // The last unit takes any figure.
        assert_eq!(scaled(u64::MAX.into(), 1000, 3, Rounding::Nearest).0, 2);
        assert_eq!(scaled(7, 1000, 1, Rounding::Nearest), (0, Figure::whole(7)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A written figure read back lies within its rounding of the
        /// amount, on the side its rounding names.
        #[test]
        fn a_figure_read_back_lies_within_its_rounding(
            amount in any::<u64>(),
            binary in any::<bool>(),
            rounding in prop::sample::select(vec![Rounding::Nearest, Rounding::Up, Rounding::Down]),
        ) {
            let factor: u64 = if binary { 1024 } else { 1000 };
            let (step, figure) = scaled(amount.into(), factor, 7, rounding);
            let unit = u128::from(factor).pow(u32::try_from(step).unwrap_or(0));
            let scale = 10_u128.pow(u32::from(figure.decimals));
            // figure.units / scale * unit against amount, in whole numbers.
            let shown = figure.units * unit;
            let exact = u128::from(amount) * scale;
            let step_of = unit;
            match rounding {
                Rounding::Up => prop_assert!(shown >= exact && shown - exact < step_of),
                Rounding::Down => prop_assert!(shown <= exact && exact - shown < step_of),
                Rounding::Nearest => prop_assert!(shown.abs_diff(exact) * 2 <= step_of),
            }
            if step > 0 && step < 6 {
                prop_assert!(figure.whole_part() < u128::from(factor));
            }
        }

        /// A double rounded to any precision is written as the value it
        /// holds is: where that value is no exact half at the precision,
        /// as glibc's `printf "%.*f"` writes it -- Rust's own exact
        /// formatting asked in its place, which agrees with glibc's on
        /// the pinned values above --, and where it is, a half away from
        /// nought; with U+2212 before a negative figure that is not
        /// nought. Doubles of every size, tenths and halves of whole
        /// numbers near a cut, and multiples of 1/64, some of which are
        /// exact halves.
        #[test]
        fn a_double_is_written_as_the_value_it_holds_rounded_once(
            (value, decimals) in prop_oneof![
                (any::<f64>(), 0_u8..=6),
                (atomos_testkit::floats::within(-1e7..1e7_f64), 0_u8..=6),
                (any::<i32>(), 0_u8..=6).prop_map(|(whole, decimals)| {
                    ((f64::from(whole) + 0.5) / 10_f64.powi(i32::from(decimals)), decimals)
                }),
                (any::<i16>(), 0_u8..=6)
                    .prop_map(|(whole, decimals)| (f64::from(whole) / 64.0, decimals)),
            ],
        ) {
            let Some(written) = rounded(value, decimals) else {
                let scaled = value.abs() * 10_f64.powi(i32::from(decimals));
                prop_assert!(!scaled.is_finite() || scaled >= 1e30);
                return Ok(());
            };
            let width = usize::from(decimals);
            let digits = exact(value.abs());
            let (whole, fraction) = digits.split_once('.').unwrap_or((digits.as_str(), ""));
            let half = fraction.len() == width + 1 && fraction.ends_with('5');
            let magnitude = if half {
                let below: u128 = format!("{whole}{}", &fraction[..width]).parse().unwrap();
                Figure { negative: false, units: below + 1, decimals }.written(Numbers::C)
            } else {
                format!("{:.width$}", value.abs())
            };
            let nought = magnitude.bytes().all(|digit| matches!(digit, b'0' | b'.'));
            let expected = if value < 0.0 && !nought {
                format!("\u{2212}{magnitude}")
            } else {
                magnitude
            };
            prop_assert_eq!(written, expected, "{} at {}", value, decimals);
        }

        /// Writing is monotonic: a larger amount is never written as a
        /// smaller figure of the same unit, nor in a smaller unit.
        #[test]
        fn writing_is_monotonic(
            first in any::<u64>(),
            second in any::<u64>(),
            binary in any::<bool>(),
        ) {
            let factor: u64 = if binary { 1024 } else { 1000 };
            let (low, high) = (first.min(second), first.max(second));
            let (low_step, low_figure) = scaled(low.into(), factor, 7, Rounding::Nearest);
            let (high_step, high_figure) = scaled(high.into(), factor, 7, Rounding::Nearest);
            prop_assert!(low_step <= high_step);
            if low_step == high_step {
                let value = |figure: Figure| figure.units * 10 / 10_u128.pow(u32::from(figure.decimals));
                prop_assert!(value(low_figure) <= value(high_figure));
            }
        }
    }
}
