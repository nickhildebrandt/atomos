// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/fmt_fp/tests.rs`; its imports
//! named, its tests named as the sentences they prove, its shifts counted
//! in `u32`, its widths in `u8`, as the module's are, the digits of
//! nought held empty by `is_empty`, which no element type leaves open, and
//! a test of the `%f` writer's precision added.
//!
//! The tests of the floating conversions' parts: `frexp`, the decimal
//! logarithm, the digits of a [`Decimal`], and the writer of `%f`'s digits.

use std::collections::VecDeque;

use super::decimal::{DIGIT_WIDTH, Decimal, DigitLimit, divmod_floor};
use super::{format_mantissa_f, frexp, log10u};
use crate::locale::C_LOCALE;
use crate::printf_impl::ModifierFlags;

/// Verifies: REQ-SHELL-224. Technique: partition, boundary (zero of
/// either sign, normal values, the largest double, infinities, NaN and the
/// smallest subnormal). Oracle: specification (ISO C 7.12.6.4, `frexp`: a
/// fraction in [1/2, 1) or zero, and the power of two that makes the
/// value).
#[test]
fn frexp_splits_a_double_into_a_fraction_and_a_power_of_two() {
    // Note f64::MIN_POSITIVE is normalised - we want denormal.
    let min_pos_denormal = f64::from_bits(1);
    let min_neg_denormal = -min_pos_denormal;
    let cases = vec![
        (0.0, (0.0, 0)),
        (-0.0, (-0.0, 0)),
        (1.0, (0.5, 1)),
        (-1.0, (-0.5, 1)),
        (2.5, (0.625, 2)),
        (-2.5, (-0.625, 2)),
        (1024.0, (0.5, 11)),
        (f64::MAX, (0.999_999_999_999_999_9, 1024)),
        (-f64::MAX, (-0.999_999_999_999_999_9, 1024)),
        (f64::INFINITY, (f64::INFINITY, 0)),
        (f64::NEG_INFINITY, (f64::NEG_INFINITY, 0)),
        (f64::NAN, (f64::NAN, 0)),
        (min_pos_denormal, (0.5, -1073)),
        (min_neg_denormal, (-0.5, -1073)),
    ];

    for (x, (want_frac, want_exp)) in cases {
        let (frac, exp) = frexp(x);
        if x.is_nan() {
            assert!(frac.is_nan());
            continue;
        }
        assert_eq!(frac, want_frac);
        assert_eq!(frac.is_sign_negative(), want_frac.is_sign_negative());
        assert_eq!(exp, want_exp);
    }
}

/// Verifies: REQ-SHELL-224. Technique: boundary (each power of ten, the
/// values about it, and `u32::MAX`). Oracle: specification (the floor of
/// the base-10 logarithm, 0 taken for 0).
#[test]
fn log10u_is_the_floor_of_the_decimal_logarithm() {
    assert_eq!(log10u(0), 0);
    assert_eq!(log10u(1), 0);
    assert_eq!(log10u(5), 0);
    assert_eq!(log10u(9), 0);
    assert_eq!(log10u(10), 1);
    assert_eq!(log10u(500), 2);
    assert_eq!(log10u(6000), 3);
    assert_eq!(log10u(9999), 3);
    assert_eq!(log10u(70000), 4);
    assert_eq!(log10u(70001), 4);
    assert_eq!(log10u(900_000), 5);
    assert_eq!(log10u(3_000_000), 6);
    assert_eq!(log10u(50_000_000), 7);
    assert_eq!(log10u(100_000_000), 8);
    assert_eq!(log10u(1_840_683_745), 9);
    assert_eq!(log10u(4_000_000_000), 9);
    assert_eq!(log10u(u32::MAX), 9);
}

/// Verifies: REQ-SHELL-224. Technique: exhaustive (every numerator in
/// [-100, 100) by every denominator in [1, 100)), boundary (`i32::MIN` and
/// `i32::MAX`). Oracle: invariant (the remainder lies in [0, divisor), and
/// quotient times divisor plus remainder is the numerator).
#[test]
fn divmod_floor_rounds_the_quotient_towards_negative_infinity() {
    for numer in -100..100 {
        for denom in 1..100 {
            let (q, r) = divmod_floor(numer, denom);
            assert!(r >= 0, "Remainder should be non-negative");
            assert!(r < denom.abs(), "Remainder should be less than divisor");
            assert_eq!(numer, q * denom + r, "Quotient should be exact");
        }
    }
    assert_eq!(divmod_floor(i32::MIN, 1), (i32::MIN, 0));
    assert_eq!(divmod_floor(i32::MIN, i32::MAX), (-2, i32::MAX - 1));
    assert_eq!(divmod_floor(i32::MAX, i32::MAX), (1, 0));
}

/// Verifies: REQ-SHELL-224. Technique: partition (zero, whole numbers,
/// fractions, powers of two down to 2^-64, either sign). Oracle:
/// specification (each value's exact decimal expansion, in digits of
/// base 10^9).
#[test]
fn a_decimal_holds_the_exact_digits_of_a_double_in_base_a_billion() {
    let unlimit = DigitLimit::Total(usize::MAX);
    let mut decimal = Decimal::new(0.0, unlimit);
    assert!(decimal.digits.is_empty(), "{:?}", decimal.digits);
    assert_eq!(decimal.radix, 0);

    decimal = Decimal::new(1.0, unlimit);
    assert_eq!(decimal.digits, &[1]);
    assert_eq!(decimal.radix, 0);

    decimal = Decimal::new(0.5, unlimit);
    assert_eq!(decimal.digits, &[500_000_000]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(0.25, unlimit);
    assert_eq!(decimal.digits, &[250_000_000]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(2.0, unlimit);
    assert_eq!(decimal.digits, &[2]);
    assert_eq!(decimal.radix, 0);

    decimal = Decimal::new(1_234_567_890.5, unlimit);
    assert_eq!(decimal.digits, &[1, 234_567_890, 500_000_000]);
    assert_eq!(decimal.radix, 1);

    decimal = Decimal::new(12_345_678_901.0, unlimit);
    assert_eq!(decimal.digits, &[12, 345_678_901]);
    assert_eq!(decimal.radix, 1);

    decimal = Decimal::new(2.0_f64.powi(-1), unlimit);
    assert_eq!(decimal.digits, &[500_000_000]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(2.0_f64.powi(-2), unlimit);
    assert_eq!(decimal.digits, &[250_000_000]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(2.0_f64.powi(-4), unlimit);
    assert_eq!(decimal.digits, &[62_500_000]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(2.0_f64.powi(-8), unlimit);
    assert_eq!(decimal.digits, &[3_906_250]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(2.0_f64.powi(-16), unlimit);
    assert_eq!(decimal.digits, &[15_258, 789_062_500]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal::new(2.0_f64.powi(-64), unlimit);
    assert_eq!(
        decimal.digits,
        &[
            54_210_108,
            624_275_221,
            700_372_640,
            43_497_085,
            571_289_062,
            500_000_000
        ]
    );
    assert_eq!(decimal.radix, -3);

    assert!(!Decimal::new(1.0, unlimit).negative);
    assert!(Decimal::new(-1.0, unlimit).negative);
    assert!(!Decimal::new(0.0, unlimit).negative);
    assert!(Decimal::new(-0.0, unlimit).negative);
}

/// Verifies: REQ-SHELL-224. Technique: partition (no carry, a carry, a
/// carry over several digits). Oracle: specification (the decimal
/// expansion of the value times a power of two: 2^100 written out).
#[test]
fn a_shift_left_doubles_the_decimal_and_carries_into_new_digits() {
    // No carry.
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![1, 2]),
        radix: 0,
        negative: false,
    };
    decimal.shift_left(1);
    assert_eq!(decimal.digits, &[2, 4]);
    assert_eq!(decimal.radix, 0);

    // Simple carry. Trailing zeros are trimmed.
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![500_000_000, 500_000_000]),
        radix: 0,
        negative: false,
    };
    decimal.shift_left(1);
    assert_eq!(decimal.digits, &[1, 1]);
    assert_eq!(decimal.radix, 1);

    // Big carry.
    // 1 << 100 == 1267650600228229401496703205376
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![1]),
        radix: 0,
        negative: false,
    };
    decimal.shift_left(100);
    assert_eq!(
        decimal.digits,
        &[1267, 650_600_228, 229_401_496, 703_205_376]
    );
    assert_eq!(decimal.radix, 3);
}

/// Verifies: REQ-SHELL-224. Technique: partition (no carry, a carry, a
/// shift across several digits). Oracle: specification (the decimal
/// expansion of the value divided by a power of two).
#[test]
fn a_shift_right_halves_the_decimal_and_trims_leading_zeros() {
    let unlimit = DigitLimit::Total(usize::MAX);
    // No carry.
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![2, 4]),
        radix: 0,
        negative: false,
    };
    decimal.shift_right(1, unlimit);
    assert_eq!(decimal.digits, &[1, 2]);
    assert_eq!(decimal.radix, 0);

    // Carry. Leading zeros are trimmed.
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![1, 0, 0]),
        radix: 1,
        negative: false,
    };
    decimal.shift_right(1, unlimit);
    assert_eq!(decimal.digits, &[500_000_000, 0]);
    assert_eq!(decimal.radix, 0);

    // Big shift right
    // 1267650600228229401496703205376 >> 100 should logically result in 1
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![1_267, 650_600_228, 229_401_496, 703_205_376]),
        radix: 3,
        negative: false,
    };
    decimal.shift_right(100, unlimit);
    assert_eq!(decimal.digits, VecDeque::from(vec![1]));
    assert_eq!(decimal.radix, 0);
}

/// Verifies: REQ-SHELL-224. Technique: partition (a limit of all digits,
/// and of fractional digits). Oracle: specification (the decimal
/// expansion cut at the limit's digit).
#[test]
fn a_shift_right_keeps_no_more_digits_than_its_limit() {
    let mut decimal = Decimal {
        digits: VecDeque::from(vec![1]),
        radix: 1,
        negative: false,
    };
    decimal.shift_right(10, DigitLimit::Total(1));
    assert_eq!(decimal.digits, &[976_562]);
    assert_eq!(decimal.radix, 0);

    decimal = Decimal {
        digits: VecDeque::from(vec![10_000_000, 10_000_000, 0]),
        radix: 3,
        negative: false,
    };
    decimal.shift_right(10, DigitLimit::Total(3));
    assert_eq!(decimal.digits, &[9765, 625_009_765, 625_000_000]);
    assert_eq!(decimal.radix, 3);

    let mut decimal = Decimal {
        digits: VecDeque::from(vec![1]),
        radix: 1,
        negative: false,
    };
    decimal.shift_right(10, DigitLimit::Fractional(1));
    assert_eq!(decimal.digits, &[976_562, 500_000_000]);
    assert_eq!(decimal.radix, 0);
    decimal.shift_right(20, DigitLimit::Fractional(1));
    assert_eq!(decimal.digits, &[931_322_574]);
    assert_eq!(decimal.radix, -1);

    decimal = Decimal {
        digits: VecDeque::from(vec![10_000_000, 10_000_000, 0]),
        radix: 3,
        negative: false,
    };
    decimal.shift_right(10, DigitLimit::Total(3));
    assert_eq!(decimal.digits, &[9765, 625_009_765, 625_000_000]);
    assert_eq!(decimal.radix, 3);
}

/// Verifies: REQ-SHELL-224. Technique: partition (a radix above, at and
/// below the first digit, and no digits). Oracle: specification (the
/// exponent of the value in scientific notation).
#[test]
fn the_decimal_exponent_counts_the_digits_before_the_point() {
    let decimal = Decimal {
        digits: VecDeque::from(vec![123_456_789]),
        radix: 2,
        negative: false,
    };
    assert_eq!(decimal.exponent(), 2 * i32::from(DIGIT_WIDTH) + 8);

    let decimal = Decimal {
        digits: VecDeque::from(vec![12345]),
        radix: -1,
        negative: false,
    };
    assert_eq!(decimal.exponent(), -i32::from(DIGIT_WIDTH) + 4);

    let decimal = Decimal {
        digits: VecDeque::from(vec![123_456_789]),
        radix: 0,
        negative: false,
    };
    assert_eq!(decimal.exponent(), 8);

    let decimal = Decimal {
        digits: VecDeque::new(),
        radix: 0,
        negative: false,
    };
    assert_eq!(decimal.exponent(), 0);
}

/// Verifies: REQ-SHELL-224. Technique: boundary (a precision used up at
/// the end of a digit of base 10^9, with a digit after it, and the
/// precision 0), partition (a precision beyond the digits). Oracle:
/// specification (ISO C 7.21.6.1p8, `f`: as many digits after the
/// decimal-point character as the precision, none and no point where it
/// is zero and `#` is not given; the writer is handed digits already
/// rounded, and writes those its precision keeps, cutting the rest:
/// 1.1234567894 gives 1.123456789 at nine digits and 1 at none).
#[test]
fn the_fixed_writer_stops_at_its_precision_though_digits_follow() {
    for (precision, expected) in [(0, "1"), (9, "1.123456789"), (18, "1.123456789400000000")] {
        let mut decimal = Decimal {
            digits: VecDeque::from(vec![1, 123_456_789, 400_000_000]),
            radix: 0,
            negative: false,
        };
        let mut written = String::new();
        format_mantissa_f(
            &mut decimal,
            precision,
            ModifierFlags::default(),
            &C_LOCALE,
            &mut written,
            &mut String::new(),
        )
        .expect("a string takes every digit");
        assert_eq!(written, expected, "precision {precision}");
    }
}
