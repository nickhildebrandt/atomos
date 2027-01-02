// SPDX-License-Identifier: GPL-3.0-or-later

//! Complex numbers held to the identities that tie the functions to each
//! other, to the doubles of exact cases, and to MPC's treatment of the
//! special values part by part.

use atomos_multiprecision::{Complex, Float, Rational};
use atomos_testkit::floats;
use proptest::array::uniform2;
use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_assume, proptest};
use proptest::test_runner::TestCaseError;

/// The precision of a double's significand.
const DOUBLE: u32 = 53;

/// The precision the identities are checked at, against their tolerance.
const WIDE: u32 = 256;

/// `re + im i` at 53 bits.
fn complex(real: f64, imaginary: f64) -> Complex {
    Complex::with_rounded_parts(DOUBLE, &Float::from(real), &Float::from(imaginary))
}

/// Its parts as doubles.
fn parts(value: &Complex) -> (f64, f64) {
    (value.real().to_f64(), value.imaginary().to_f64())
}

/// Whether two complex numbers agree to within `2^-200` of the larger
/// modulus, or one.
fn near(found: &Complex, expected: &Complex) -> bool {
    let error = found.difference(expected, WIDE).absolute(WIDE);
    let scale = expected.absolute(WIDE).sum(&Float::from(1), WIDE);
    error <= scale.scaled_by_power_of_two(-200, WIDE)
}

/// A float of `precision` bits, the fraction `numerator / denominator`'s
/// nearest scaled to the magnitude `[2^(exponent - 1), 2^exponent)`, negated
/// where `negative`: the generic property's operands in `tests/rounding.rs`.
fn scaled_fraction(fraction: (u64, u64), exponent: i64, negative: bool, precision: u32) -> Float {
    let float = Float::with_rational(precision, &Rational::fraction(fraction.0, fraction.1));
    let shift = exponent - float.exponent().unwrap_or_default();
    let magnitude = float.scaled_by_power_of_two(shift, precision);
    if negative { -magnitude } else { magnitude }
}

/// `sqrt(1 - x^2)` of an `x` below one in magnitude and of at least `2^-4`,
/// to the nearest of `x`'s precision: `1 - x^2` is exact at twice that and
/// eight bits more, as `x^2` is no smaller than `2^-8`.
fn on_the_unit_circle(x: &Float) -> Float {
    let precision = x.precision();
    let square = x.product(x, 2 * precision);
    Float::from(1u32)
        .difference(&square, 2 * precision + 8)
        .square_root(precision)
}

/// `ln |x + yi|` as MPFR rounds the logarithm of the norm to `precision`
/// bits and halves it, the norm `x^2 + y^2` exact; none where the value at
/// `precision` bits does not decide the rounding to `bits` bits.
fn logarithm_of_the_norm(x: &Float, y: &Float, precision: u32, bits: u32) -> Option<Float> {
    let span = x.exponent()?.abs_diff(y.exponent()?);
    let exact = 2 * x.precision().max(y.precision()) + 2 * u32::try_from(span).ok()? + 4;
    let norm = x
        .product(x, 2 * x.precision())
        .sum(&y.product(y, 2 * y.precision()), exact);
    let value = norm
        .natural_logarithm(precision)
        .scaled_by_power_of_two(-1, precision);
    value
        .decides_rounding(i64::from(precision) - 1, bits)
        .then(|| value.rounded(bits))
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn zero_has_two_positive_zero_parts_of_the_precision_asked() {
    let zero = Complex::from_real(Float::new(70));
    assert_eq!(zero.precision(), 70);
    assert!(zero.real().is_zero() && !zero.real().is_sign_negative());
    assert!(zero.imaginary().is_zero() && !zero.imaginary().is_sign_negative());
    assert_eq!(format!("{zero:?}"), "(0, 0)");
    assert_eq!(complex(1.0, -0.5).imaginary().precision(), DOUBLE);
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: specification.
#[test]
fn parts_moved_in_keep_their_precisions_and_move_out_whole() {
    let real = Complex::from_real(Float::from(-2.5));
    assert_eq!(parts(&real), (-2.5, 0.0));
    assert!(!real.imaginary().is_sign_negative());
    assert_eq!(real.imaginary().precision(), DOUBLE);
    let mixed = Complex::from_parts(Float::from(3u32), Float::from(0.25));
    assert_eq!(mixed.precision(), 32);
    assert_eq!(mixed.imaginary().precision(), DOUBLE);
    assert_eq!(parts(&mixed.product_by_integer(2, DOUBLE)), (6.0, 0.5));
    let (left, right) = mixed.into_parts();
    assert_eq!((left.to_f64(), right.to_f64()), (3.0, 0.25));
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: reference.
#[test]
fn the_parts_are_rounded_to_the_precision_asked() {
    let third = Float::from(1).quotient(&Float::from(3), 200);
    let value = Complex::with_rounded_parts(DOUBLE, &third, &-third.clone());
    assert_eq!(parts(&value), (1.0 / 3.0, -1.0 / 3.0));
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: specification.
#[test]
fn the_arithmetic_of_exact_cases_is_exact() {
    let (z, w) = (complex(3.0, 4.0), complex(1.0, -2.0));
    assert_eq!(parts(&z.sum(&w, DOUBLE)), (4.0, 2.0));
    assert_eq!(parts(&z.difference(&w, DOUBLE)), (2.0, 6.0));
    assert_eq!(parts(&z.product(&w, DOUBLE)), (11.0, -2.0));
    assert_eq!(parts(&z.quotient(&w, DOUBLE)), (-1.0, 2.0));
    assert_eq!(parts(&z.negation(DOUBLE)), (-3.0, -4.0));
    assert_eq!(parts(&z.conjugate(DOUBLE)), (3.0, -4.0));
    assert_eq!(z.absolute(DOUBLE).to_f64(), 5.0);
    assert_eq!(parts(&complex(0.0, 2.0).reciprocal(DOUBLE)), (0.0, -0.5));
    assert_eq!(parts(&z.power_by_integer(2, DOUBLE)), (-7.0, 24.0));
    assert_eq!(
        parts(&complex(0.0, 1.0).power_by_integer(-1, DOUBLE)),
        (0.0, -1.0)
    );
    assert_eq!(parts(&z.product_by_integer(-2, DOUBLE)), (-6.0, -8.0));
    assert_eq!(
        parts(&z.product_by_real(&Float::from(0.5), DOUBLE)),
        (1.5, 2.0)
    );
    assert_eq!(parts(&z.quotient_by_natural(4, DOUBLE)), (0.75, 1.0));
    assert_eq!(
        parts(
            &complex(-4.0, 0.0)
                .power_by_real(&Float::from(0.5), DOUBLE)
                .expect("answered")
        ),
        (0.0, 2.0)
    );
    let i = complex(0.0, 1.0);
    let power = i.power(&i, DOUBLE).expect("answered");
    assert_eq!(parts(&power).1, 0.0);
    let half_pi = Float::pi(WIDE).scaled_by_power_of_two(-1, WIDE);
    assert_eq!(*power.real(), (-half_pi).exponential(DOUBLE));
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: reference.
#[test]
fn the_argument_is_atan2_s_with_the_signs_of_zero() {
    for (real, imaginary) in [
        (1.0, 1.0),
        (-1.0, 0.0),
        (-1.0, -0.0),
        (0.0, -0.0),
        (-0.0, 0.0),
        (-0.0, -0.0),
        (-3.0, -4.0),
    ] {
        let found = complex(real, imaginary).argument(DOUBLE).to_f64();
        let expected = f64::atan2(imaginary, real);
        assert_eq!(found.to_bits(), expected.to_bits(), "({real}, {imaginary})");
    }
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn a_special_value_is_treated_part_by_part_by_the_real_operations() {
    // (inf + 1i) * 0 is NaN in the real part only, where the general
    // product with 0 + 0i would make both parts NaN.
    let value = Complex::with_rounded_parts(
        DOUBLE,
        &Float::from(f64::INFINITY).rounded(DOUBLE),
        &Float::from(1),
    );
    let product = value.product_by_real(&Float::new(DOUBLE), DOUBLE);
    assert!(product.real().is_nan());
    assert!(product.imaginary().is_zero());
    let product = value.product_by_integer(0, DOUBLE);
    assert!(product.real().is_nan() && product.imaginary().is_zero());
    // A quotient by zero is each part's quotient by zero.
    let quotient = complex(1.0, -0.0).quotient_by_natural(0, DOUBLE);
    assert!(!quotient.real().is_finite() && !quotient.real().is_sign_negative());
    assert!(quotient.imaginary().is_nan());
    let quotient = complex(1.0, -1.0).quotient_by_natural(0, DOUBLE);
    assert!(quotient.imaginary().is_sign_negative() && !quotient.imaginary().is_finite());
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn the_logarithm_and_the_exponential_meet_on_the_branch_cut() {
    let minus_one = complex(-1.0, 0.0);
    let logarithm = minus_one.natural_logarithm(DOUBLE);
    assert_eq!(parts(&logarithm), (0.0, std::f64::consts::PI));
    let below = complex(-1.0, -0.0).natural_logarithm(DOUBLE);
    assert_eq!(parts(&below), (0.0, -std::f64::consts::PI));
    let back = complex(0.0, 0.0).exponential(DOUBLE);
    assert_eq!(parts(&back), (1.0, 0.0));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NUM-1. Technique: property, boundary. Oracle: reference.
    ///
    /// The real part of the logarithm is `ln` of the modulus as MPFR rounds
    /// its own logarithm: half of `ln(x^2 + y^2)`, the norm exact, at twenty
    /// more bits, rounded where it decides the rounding -- MPFR's
    /// `tests/tgeneric.c` relation, the oracle MPFR's `ln` -- over the
    /// ranges of the hunt that found MPC's misrounding (results and
    /// operands of 1 to 300 bits each, magnitudes `2^-9` to `2^8`), and over
    /// moduli within `2^-p` of one, where `y` is `sqrt(1 - x^2)` at an
    /// operand precision `q >= p` and so `|x^2 + y^2 - 1|` below `2^(1-q)`.
    /// MPC's own real part, which misrounds results of 2 to 24 bits there
    /// rarely enough for this draw to miss, is caught by
    /// `near_the_unit_circle_the_logarithm_s_real_part_is_mpfr_s_logarithm_of_the_modulus`.
    #[test]
    fn the_logarithm_s_real_part_is_mpfr_s_logarithm_of_the_modulus(
        precision in 1u32..=300,
        operand in 1u32..=300,
        near_one in any::<bool>(),
        fractions in uniform2((1..=u64::MAX, 1..=u64::MAX)),
        exponents in uniform2(-8i64..=8),
        signs in uniform2(any::<bool>()),
    ) {
        let (x, y) = if near_one {
            let operand = operand.max(precision);
            let x = scaled_fraction(fractions[0], exponents[0].rem_euclid(4) - 3, signs[0], operand);
            let y = on_the_unit_circle(&x);
            (x, if signs[1] { -y } else { y })
        } else {
            (
                scaled_fraction(fractions[0], exponents[0], signs[0], operand),
                scaled_fraction(fractions[1], exponents[1], signs[1], operand),
            )
        };
        let expected = logarithm_of_the_norm(&x, &y, precision + 20, precision);
        prop_assume!(expected.is_some());
        let found = Complex::from_parts(x.clone(), y.clone()).natural_logarithm(precision);
        prop_assert_eq!(
            found.real().to_hexadecimal(),
            expected.map_or_default(|value| value.to_hexadecimal()),
            "ln |{:?} + {:?} i| at {} bits", x, y, precision
        );
        prop_assert_eq!(found.real().precision(), precision);
    }

    /// Verifies: REQ-NUM-1. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn each_inverse_undoes_its_function_on_its_principal_range(real in floats::within(-0.7..0.7f64), imaginary in floats::within(-0.7..0.7f64)) {
        let z = Complex::with_rounded_parts(WIDE, &Float::from(real), &Float::from(imaginary));
        prop_assert!(near(&z.exponential(WIDE).natural_logarithm(WIDE), &z));
        prop_assert!(near(&z.sine(WIDE).inverse_sine(WIDE), &z));
        prop_assert!(near(&z.tangent(WIDE).inverse_tangent(WIDE), &z));
        prop_assert!(near(&z.hyperbolic_sine(WIDE).inverse_hyperbolic_sine(WIDE), &z));
        prop_assert!(near(&z.hyperbolic_tangent(WIDE).inverse_hyperbolic_tangent(WIDE), &z));
        // cos and cosh fold their argument: undo them where they do not.
        let shifted = z.sum(&Complex::with_rounded_parts(WIDE, &Float::from(1), &Float::new(1)), WIDE);
        prop_assert!(near(&shifted.cosine(WIDE).inverse_cosine(WIDE), &shifted));
        prop_assert!(near(&shifted.hyperbolic_cosine(WIDE).inverse_hyperbolic_cosine(WIDE), &shifted));
    }

    /// Verifies: REQ-NUM-1. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn the_operations_agree_with_each_other(a in floats::within(-1.0e3..1.0e3f64), b in floats::within(-1.0e3..1.0e3f64), c in floats::within(-1.0e3..1.0e3f64), d in floats::within(1.0e-3..1.0e3f64), n in -6i64..6) {
        let z = Complex::with_rounded_parts(WIDE, &Float::from(a), &Float::from(b));
        let w = Complex::with_rounded_parts(WIDE, &Float::from(c), &Float::from(d));
        prop_assert!(near(&z.quotient(&w, WIDE).product(&w, WIDE), &z));
        prop_assert!(near(&z.difference(&w, WIDE).sum(&w, WIDE), &z));
        prop_assert!(near(&w.reciprocal(WIDE).product(&w, WIDE), &Complex::with_rounded_parts(WIDE, &Float::from(1), &Float::new(1))));
        let real = Complex::with_rounded_parts(WIDE, &Float::from(c), &Float::new(1));
        prop_assert!(near(&z.product_by_real(&Float::from(c), WIDE), &z.product(&real, WIDE)));
        let integer = Complex::with_rounded_parts(WIDE, &Float::from(n), &Float::new(1));
        prop_assert!(near(&z.product_by_integer(n, WIDE), &z.product(&integer, WIDE)));
        let natural = u32::try_from(n.unsigned_abs()).unwrap_or(1).max(1);
        let divisor = Complex::with_rounded_parts(WIDE, &Float::from(natural), &Float::new(1));
        prop_assert!(near(&z.quotient_by_natural(natural, WIDE), &z.quotient(&divisor, WIDE)));
        prop_assert!(w.power(&integer, WIDE).is_some_and(|power| near(&w.power_by_integer(n, WIDE), &power)));
        prop_assert!(w.power_by_real(&Float::from(0.5), WIDE).is_some_and(|root| near(&root.power_by_integer(2, WIDE), &w)));
        let modulus = w.absolute(WIDE);
        prop_assert!(near(&Complex::with_rounded_parts(WIDE, &modulus.product(&modulus, WIDE), &Float::new(1)), &w.product(&w.conjugate(WIDE), WIDE)));
        let argument = w.argument(WIDE);
        prop_assert!(argument > Float::new(1) && argument < Float::pi(WIDE));
    }
}

proptest! {
    // 4096 cases, more than the tier's: MPC's real part misrounds about one
    // in a hundred of these operands, and the property is to catch such a
    // logarithm in every run; each case is of 64 bits at most.
    #![proptest_config(atomos_testkit::properties::with_cases(4096))]

    /// Verifies: REQ-NUM-1. Technique: property, boundary. Oracle: reference.
    ///
    /// Near the unit circle -- `y = sqrt(1 - x^2)` at the operand's `q`
    /// bits, `|x|` in `[2^-4, 1)` -- of results of 2 to 24 bits and operands
    /// of `p` to `p + 40`, the draw of the sweep that measured MPC 1.3.1's
    /// `src/log.c` misrounding the real part of 5,659 of two million (decision
    /// 0131's amendment of 2026-12-29), the real part is MPFR's `ln` of the
    /// modulus as `the_logarithm_s_real_part_is_mpfr_s_logarithm_of_the_modulus`
    /// takes it.
    #[test]
    fn near_the_unit_circle_the_logarithm_s_real_part_is_mpfr_s_logarithm_of_the_modulus(
        precision in 2u32..=24,
        more in 0u32..=40,
        fraction in (1..=u64::MAX, 1..=u64::MAX),
        exponent in -3i64..=0,
        signs in uniform2(any::<bool>()),
    ) {
        let x = scaled_fraction(fraction, exponent, signs[0], precision + more);
        let y = on_the_unit_circle(&x);
        let y = if signs[1] { -y } else { y };
        let expected = logarithm_of_the_norm(&x, &y, precision + 20, precision);
        prop_assume!(expected.is_some());
        let found = Complex::from_parts(x.clone(), y.clone()).natural_logarithm(precision);
        prop_assert_eq!(
            found.real().to_hexadecimal(),
            expected.map_or_default(|value| value.to_hexadecimal()),
            "ln |{:?} + {:?} i| at {} bits", x, y, precision
        );
    }
}

/// `pi * numerator / 4` to the nearest of `precision` bits, up to ten:
/// `pi` at 300 bits lies too far from every midpoint of ten bits for its
/// rounding to differ from the value's.
fn quarters_of_pi(numerator: u32, precision: u32) -> Float {
    Float::pi(300)
        .product(&Float::from(numerator), 300)
        .scaled_by_power_of_two(-2, 300)
        .rounded(precision)
}

/// Of a float, whether it is finite, whether zero, and its sign.
fn shape(part: &Float) -> (bool, bool, bool) {
    (part.is_finite(), part.is_zero(), part.is_sign_negative())
}

/// A part of the neighbourhood of an infinite corner: an infinity of a
/// sign, or a float of 1 to 10 bits.
fn infinite_or_finite(unbounded: bool, significand: u64, exponent: i64, negative: bool) -> Float {
    if unbounded {
        let infinity = Float::from(f64::INFINITY);
        if negative { -infinity } else { infinity }
    } else {
        scaled_fraction((significand, 1), exponent, negative, 10)
    }
}

/// `w ln z = A + Bi` of `w = a + bi`, `A = aL - bt` and `B = at + bL` to the
/// nearest of `working` bits, of `L = ln |z|` of the exact norm to the
/// nearest of `bits` and `t = arg z` of `working`, so that `B` of an
/// exponent of up to 64 bits holds `t`'s error below `2^(64 - working)`;
/// none where `L` is undecided.
fn logarithm_turned(
    z: &Complex,
    exponent: &Complex,
    bits: u32,
    working: u32,
) -> Option<(Float, Float)> {
    let logarithm = logarithm_of_the_norm(z.real(), z.imaginary(), bits + 20, bits)?;
    let angle = z.argument(working);
    let (real, imaginary) = (exponent.real(), exponent.imaginary());
    let scale = real
        .product(&logarithm, working)
        .difference(&imaginary.product(&angle, working), working);
    let turn = real
        .product(&angle, working)
        .sum(&imaginary.product(&logarithm, working), working);
    Some((scale, turn))
}

/// The parts of `z^w` beyond the range, as `e^A (cos B + i sin B)` of `w ln
/// z = A + Bi` says them: `ln |z|` at 300 bits, `arg z`, `A` and `B` at
/// 464 ([`logarithm_turned`]), and `cos B + i sin B` MPC's exponential of
/// `Bi` at 400 -- a factor within `2^-300` of zero taken as exactly zero,
/// its part a positive zero -- each part an infinity of overflow or a zero
/// of underflow of its factor's sign; none where `|A|` is below `2^61`.
fn power_beyond_the_range(
    z: &Complex,
    exponent: &Complex,
    precision: u32,
) -> Option<(Float, Float)> {
    let (scale, turn) = logarithm_turned(z, exponent, 300, 464)?;
    if scale.exponent()? <= 61 {
        return None;
    }
    let factors = Complex::from_parts(Float::new(400), turn).exponential(400);
    let overflow = !scale.is_sign_negative();
    let part = |factor: &Float| {
        if factor.exponent().is_none_or(|binary| binary < -300) {
            Float::new(precision)
        } else if overflow {
            let infinity = Float::from(f64::INFINITY).rounded(precision);
            if factor.is_sign_negative() {
                -infinity
            } else {
                infinity
            }
        } else if factor.is_sign_negative() {
            -Float::new(precision)
        } else {
            Float::new(precision)
        }
    };
    Some((part(factors.real()), part(factors.imaginary())))
}

/// The bits beyond a result's own at which [`power_within_the_range`] takes
/// `e^A (cos B + i sin B)`.
const POWER_GUARD_BITS: u32 = 256;

/// The parts of `z^w` within the range, `w = a + bi` of `|a|` below `2^64`
/// and `|b|` at most `2^8`, as `e^A (cos B + i sin B)` of `w ln z = A + Bi`
/// says them at `precision` bits: `ln |z|`, `arg z`, `A` and `B` to the
/// nearest of `W = precision + 256` bits ([`logarithm_turned`]), `e^A`
/// MPFR's exponential and `cos B + i sin B` MPC's exponential of `Bi` at
/// `W`, and their products, each rounded where it decides the rounding --
/// within `2^(EXP(e^A) + 80 - W)`, as `|B|` below `2^67` and `|A|` below
/// `2^31` where `e^A` is finite allow -- or an infinity of overflow or a
/// zero of underflow of its factor's sign where `e^A` is one. None where a
/// part is undecided, or where `A / ln 2` lies within `2^12` of an end of
/// the exponent range, `2^30`, where a product of `e^A` and a factor below
/// one might round otherwise than the value.
fn power_within_the_range(
    z: &Complex,
    exponent: &Complex,
    precision: u32,
) -> Option<(Float, Float)> {
    let working = precision + POWER_GUARD_BITS;
    let (scale, turn) = logarithm_turned(z, exponent, working, working)?;
    let binades = scale.to_f64().abs() / std::f64::consts::LN_2;
    if (binades - 2f64.powi(30)).abs() < 4096.0 {
        return None;
    }
    let modulus = scale.exponential(working);
    let factors = Complex::from_parts(Float::new(working), turn).exponential(working);
    let part = |factor: &Float| {
        let value = modulus.product(factor, working);
        let Some(modulus_exponent) = modulus.exponent() else {
            return Some(value.rounded(precision));
        };
        let lost = modulus_exponent - value.exponent()?;
        value
            .decides_rounding(i64::from(working) - 80 - lost, precision)
            .then(|| value.rounded(precision))
    };
    Some((part(factors.real())?, part(factors.imaginary())?))
}

/// `+-2^63 + offset` as a float of 70 bits, which holds it exactly.
fn about_the_end_of_i64(top: bool, offset: i64) -> Float {
    let end = Float::power_of_two(70, 63);
    let end = if top { end } else { -end };
    end.sum(&Float::from(offset), 70)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: property, boundary. Oracle: specification.
    ///
    /// Around the corners `-inf +- inf i` at 1 to 10 bits -- where MPC's
    /// inverse cosine never ends at one bit -- the inverse cosines are ISO
    /// C99's: `cacos(-inf + yi) = pi - inf i` of a finite positive `y`,
    /// `cacos(x + inf i) = pi/2 - inf i` of a finite `x`, `cacos(-inf + inf
    /// i) = 3pi/4 - inf i` (G.6.1.1), and `cacosh` likewise `+inf + pi i`,
    /// `+inf + pi/2 i`, `+inf + 3pi/4 i` (G.6.2.1), each conjugated with the
    /// operand.
    #[test]
    fn the_inverse_cosines_about_the_infinite_corners_are_c99_s(
        precision in 1u32..=10,
        real_infinite in any::<bool>(),
        imaginary_infinite in any::<bool>(),
        (real_significand, real_exponent, real_negative) in (1u64..1024, -20i64..20, any::<bool>()),
        (significand, exponent, negative) in (1u64..1024, -20i64..20, any::<bool>()),
    ) {
        prop_assume!(real_infinite || imaginary_infinite);
        let x = infinite_or_finite(
            real_infinite,
            real_significand,
            real_exponent,
            real_infinite || real_negative,
        );
        let y = infinite_or_finite(imaginary_infinite, significand, exponent, negative);
        let z = Complex::from_parts(x, y);
        let quarters = match (real_infinite, imaginary_infinite) {
            (true, true) => 3,
            (true, false) => 4,
            _ => 2,
        };
        let angle = quarters_of_pi(quarters, precision);
        let negated = -angle.clone();
        let cosine = z.inverse_cosine(precision);
        prop_assert_eq!(cosine.real().to_hexadecimal(), angle.to_hexadecimal());
        prop_assert!(!cosine.imaginary().is_finite() && !cosine.imaginary().is_nan());
        prop_assert_eq!(cosine.imaginary().is_sign_negative(), !negative);
        let hyperbolic = z.inverse_hyperbolic_cosine(precision);
        prop_assert!(!hyperbolic.real().is_finite() && !hyperbolic.real().is_sign_negative());
        let expected = if negative { negated } else { angle };
        prop_assert_eq!(hyperbolic.imaginary().to_hexadecimal(), expected.to_hexadecimal());
    }

    /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: property, boundary. Oracle: reference.
    ///
    /// `z^n` of an integer within 64 of either end of `i64`, a base of 1 to
    /// 10 bits on a diagonal or off it, at 1 to 10 bits -- where MPC's power
    /// never ends below the range -- ends, and where `|n ln |z||` is at
    /// least `2^61` its parts are those `e^A (cos B + i sin B)` says
    /// ([`power_beyond_the_range`]), a factor exactly zero a positive zero.
    #[test]
    fn a_power_at_the_ends_of_i64_ends_with_the_parts_its_modulus_and_angle_give(
        precision in 1u32..=10,
        (real, real_exponent, real_negative) in (1u64..1024, -8i64..8, any::<bool>()),
        (imaginary, imaginary_exponent, imaginary_negative) in (1u64..1024, -8i64..8, any::<bool>()),
        diagonal in any::<bool>(),
        top in any::<bool>(),
        offset in 0i64..64,
    ) {
        let x = scaled_fraction((real, 1), real_exponent, real_negative, 10);
        let y = if diagonal {
            scaled_fraction((real, 1), real_exponent, imaginary_negative, 10)
        } else {
            scaled_fraction((imaginary, 1), imaginary_exponent, imaginary_negative, 10)
        };
        let z = Complex::from_parts(x, y);
        let exponent = if top { i64::MAX - offset } else { i64::MIN + offset };
        let power = z.power_by_integer(exponent, precision);
        prop_assert_eq!(power.precision(), precision);
        if let Some((expected_real, expected_imaginary)) = power_beyond_the_range(&z, &Complex::from_real(Float::from(exponent)), precision) {
            prop_assert_eq!(shape(power.real()), shape(&expected_real), "{:?}^{}", z, exponent);
            prop_assert_eq!(shape(power.imaginary()), shape(&expected_imaginary), "{:?}^{}", z, exponent);
        }
    }

    /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: property, boundary. Oracle: reference.
    ///
    /// `z^w` of `w = a + bi` with `a` within 64 of `+-2^63` and `b` zero or
    /// of 1 to 10 bits below `2^8`, and `z^a` of the same real `a`, a base of
    /// 1 to 10 bits on a diagonal or off it, at 1 to 10 bits -- the
    /// neighbourhood of `Complex::power`'s and `Complex::power_by_real`'s
    /// hangs, where MPC's loop never ends below the range -- end, and where
    /// `|Re(w ln z)|` is at least `2^61` their parts are those `e^A (cos B + i
    /// sin B)` says ([`power_beyond_the_range`]).
    #[test]
    fn a_power_by_an_exponent_about_the_ends_of_i64_ends_with_the_parts_its_modulus_and_angle_give(
        precision in 1u32..=10,
        (real, real_exponent, real_negative) in (1u64..1024, -8i64..8, any::<bool>()),
        (imaginary, imaginary_exponent, imaginary_negative) in (1u64..1024, -8i64..8, any::<bool>()),
        diagonal in any::<bool>(),
        (top, offset) in (any::<bool>(), -64i64..=64),
        (turned, turn, turn_exponent, turn_negative) in (any::<bool>(), 1u64..1024, -8i64..=8, any::<bool>()),
    ) {
        let x = scaled_fraction((real, 1), real_exponent, real_negative, 10);
        let y = if diagonal {
            scaled_fraction((real, 1), real_exponent, imaginary_negative, 10)
        } else {
            scaled_fraction((imaginary, 1), imaginary_exponent, imaginary_negative, 10)
        };
        let z = Complex::from_parts(x, y);
        let real_exponent = about_the_end_of_i64(top, offset);
        let imaginary_exponent = if turned {
            scaled_fraction((turn, 1), turn_exponent, turn_negative, 10)
        } else {
            Float::new(10)
        };
        let exponent = Complex::from_parts(real_exponent.clone(), imaginary_exponent.clone());
        // Within the range a power by an exponent that is no integer is
        // left unanswered, where MPC misrounds; beyond it the module answers.
        let power = z.power(&exponent, precision);
        prop_assert!(power.as_ref().is_none_or(|power| power.precision() == precision));
        if let Some((expected_real, expected_imaginary)) = power_beyond_the_range(&z, &exponent, precision) {
            let Some(power) = power else {
                return Err(TestCaseError::fail(format!("{z:?}^{exponent:?} unanswered beyond the range")));
            };
            prop_assert_eq!(shape(power.real()), shape(&expected_real), "{:?}^{:?}", z, exponent);
            prop_assert_eq!(shape(power.imaginary()), shape(&expected_imaginary), "{:?}^{:?}", z, exponent);
        }
        let by_real = z.power_by_real(&real_exponent, precision);
        prop_assert!(by_real.as_ref().is_some_and(|power| power.precision() == precision));
        let real = Complex::from_real(real_exponent.clone());
        if let (Some(by_real), Some((expected_real, expected_imaginary))) = (by_real, power_beyond_the_range(&z, &real, precision)) {
            prop_assert_eq!(shape(by_real.real()), shape(&expected_real), "{:?}^{:?}", z, real_exponent);
            prop_assert_eq!(shape(by_real.imaginary()), shape(&expected_imaginary), "{:?}^{:?}", z, real_exponent);
        }
    }

    /// Verifies: REQ-NUM-1. Technique: property, boundary. Oracle: reference.
    ///
    /// Within the range, where the crate leaves the power to MPC (decision
    /// 0131's amendment of 2026-12-29), `z^n` of an integer `n` of 40 to 63
    /// bits -- by `Complex::power_by_integer`, `Complex::power_by_real` and
    /// `Complex::power` of `n + 0i` -- at 1 to 64 bits is the power `e^A (cos
    /// B + i sin B)` of MPFR's logarithm, arctangent and exponential and
    /// MPC's exponential of `Bi` says ([`power_within_the_range`]), each part
    /// correctly rounded where it is finite and an infinity or a zero of its
    /// factor's sign where the modulus overflows or underflows: a base `(1 +
    /// d) + ei` of `|d|` in `[2^-71, 2^-20)` and `|e|` in `[2^-51, 2^-20)`
    /// puts `|n ln |z||` anywhere from `2^-33` to `2^43`, below and beyond
    /// the exponent range's ends, `2^30` binades, and `n arg z` up to `2^43`.
    #[test]
    fn a_power_by_a_large_integer_within_the_range_is_the_one_its_modulus_and_angle_give(
        precision in 1u32..=64,
        (binades, bits, negative) in (40u32..=63, any::<u64>(), any::<bool>()),
        (shift, shift_exponent, shift_negative) in (1u64..1024, -70i64..=-20, any::<bool>()),
        (turn, turn_exponent, turn_negative) in (1u64..1024, -50i64..=-20, any::<bool>()),
    ) {
        let magnitude = (bits >> (64 - binades)) | (1u64 << (binades - 1));
        let magnitude = i64::try_from(magnitude).unwrap_or(i64::MAX);
        let n = if negative { -magnitude } else { magnitude };
        let shift = scaled_fraction((shift, 1), shift_exponent, shift_negative, 10);
        let x = Float::from(1u32).sum(&shift, 90);
        let y = scaled_fraction((turn, 1), turn_exponent, turn_negative, 10);
        let z = Complex::from_parts(x, y);
        let exponent = Complex::from_real(Float::from(n));
        let Some((expected_real, expected_imaginary)) = power_within_the_range(&z, &exponent, precision)
        else {
            return Err(TestCaseError::reject("a part undecided, or the modulus about an end of the range"));
        };
        let powers = [
            Some(z.power_by_integer(n, precision)),
            z.power_by_real(exponent.real(), precision),
            z.power(&exponent, precision),
        ];
        for power in powers {
            let Some(power) = power else {
                return Err(TestCaseError::fail(format!("{z:?}^{n} unanswered")));
            };
            prop_assert_eq!(power.real().to_hexadecimal(), expected_real.to_hexadecimal(), "{:?}^{} at {} bits", z, n, precision);
            prop_assert_eq!(power.imaginary().to_hexadecimal(), expected_imaginary.to_hexadecimal(), "{:?}^{} at {} bits", z, n, precision);
            prop_assert_eq!(power.precision(), precision);
        }
    }

    /// Verifies: REQ-NUM-1. Technique: property, boundary. Oracle: reference.
    ///
    /// Where the crate leaves a power by an exponent that is no integer to
    /// MPC, `z^w` of `w = a + bi` -- `a` of 2 to 18 bits and a fraction of
    /// `2^-1` to `2^-8`, `b` zero or of 1 to 10 bits below `2^8` -- by
    /// `Complex::power` of `w` and `Complex::power_by_real` of `a`, at 1 to
    /// 64 bits, is each part of the power `e^A (cos B + i sin B)` says
    /// ([`power_within_the_range`]), correctly rounded, of a base `(1 + d) +
    /// ei` as [`a_power_by_a_large_integer_within_the_range_is_the_one_its_modulus_and_angle_give`]
    /// draws it, within `2^-20` of the unit circle: the operands both
    /// functions' accuracy states MPC rounds correctly. From `a` of `2^18`
    /// on MPC misrounds some -- one or two units of the last place
    /// (decision 0131's amendment of 2026-12-29), up to 85 million at 53
    /// bits among 40,000 drawn of 19 to 63 bits (roadmap M12.128) -- which
    /// the accuracy names.
    #[test]
    fn a_power_by_an_exponent_that_is_no_integer_below_2_18_is_correctly_rounded(
        precision in 1u32..=64,
        (binades, bits, fraction, negative) in (2u32..=18, any::<u64>(), 1u32..=8, any::<bool>()),
        (shift, shift_exponent, shift_negative) in (1u64..1024, -70i64..=-20, any::<bool>()),
        (turn, turn_exponent, turn_negative) in (1u64..1024, -50i64..=-20, any::<bool>()),
        (turned, imaginary, imaginary_exponent, imaginary_negative) in (any::<bool>(), 1u64..1024, -8i64..=8, any::<bool>()),
    ) {
        let magnitude = (bits >> (64 - binades)) | (1u64 << (binades - 1));
        let odd = (bits & ((1u64 << fraction) - 1)) | 1;
        let below_one = Float::with_rational(16, &Rational::fraction(odd, 1u64 << fraction));
        let a = Float::from(magnitude).sum(&below_one, 80);
        let a = if negative { -a } else { a };
        let b = if turned {
            scaled_fraction((imaginary, 1), imaginary_exponent, imaginary_negative, 10)
        } else {
            Float::new(10)
        };
        let shift = scaled_fraction((shift, 1), shift_exponent, shift_negative, 10);
        let z = Complex::from_parts(
            Float::from(1u32).sum(&shift, 90),
            scaled_fraction((turn, 1), turn_exponent, turn_negative, 10),
        );
        let exponent = Complex::from_parts(a.clone(), b);
        let real = Complex::from_real(a.clone());
        let cases = [
            (z.power(&exponent, precision), power_within_the_range(&z, &exponent, precision)),
            (z.power_by_real(&a, precision), power_within_the_range(&z, &real, precision)),
        ];
        for (power, expected) in cases {
            let Some(power) = power else {
                return Err(TestCaseError::fail(format!("{z:?}^{exponent:?} at {precision} bits unanswered")));
            };
            let Some((expected_real, expected_imaginary)) = expected else {
                return Err(TestCaseError::reject("a part undecided, or the modulus about an end of the range"));
            };
            prop_assert_eq!(power.precision(), precision);
            prop_assert_eq!(power.real().to_hexadecimal(), expected_real.to_hexadecimal(), "{:?}^{:?} at {} bits", z, exponent, precision);
            prop_assert_eq!(power.imaginary().to_hexadecimal(), expected_imaginary.to_hexadecimal(), "{:?}^{:?} at {} bits", z, exponent, precision);
        }
    }
}

/// `a + 1/2` of an integer `a` of up to 60 bits, exactly.
fn and_a_half(a: i64) -> Float {
    Float::from(a).sum(&Float::power_of_two(2, -1), 64)
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: reference.
///
/// Where MPC misrounds -- a base with both parts other than zero by an
/// exponent that is no integer with a part of `2^18` and more -- the power
/// is left unanswered, so that what is answered is correctly rounded
/// (decision 0131's amendment of 2027-01-01; roadmap M12.128): the first
/// power found misrounded, `((1 - 33 * 2^-75) + 2^-40 i)^(888,850,377,115.59375)`
/// at 39 bits, 8.44 units of the last place off; `z^(2^18 + 1/2)`,
/// `z^(1/2 + 2^18 i)` and `z^(-2^18 - 1/2)` of `z = 1 + 2^-40 i`. Below
/// `2^18`, by an integer however large, of a base on an axis, and beyond the
/// range, where the module answers, the power is answered.
#[test]
fn a_power_mpc_would_misround_is_left_unanswered() {
    let near_the_circle = Complex::from_parts(
        Float::from(1u32).difference(&Float::from(33u32).scaled_by_power_of_two(-75, 8), 90),
        Float::power_of_two(8, -40),
    );
    let found = Float::read("888850377115.59375", 64).expect("a float");
    assert!(near_the_circle.power_by_real(&found, 39).is_none());
    assert!(
        near_the_circle
            .power(&Complex::from_real(found), 39)
            .is_none()
    );

    let z = Complex::from_parts(Float::from(1u32), Float::power_of_two(8, -40));
    let large = 1i64 << 18;
    let real = |value: Float| Complex::from_real(value);
    for exponent in [
        real(and_a_half(large)),
        real(-and_a_half(large)),
        Complex::from_parts(Float::power_of_two(2, -1), Float::from(large)),
    ] {
        assert!(z.power(&exponent, DOUBLE).is_none(), "{exponent:?}");
    }
    assert!(z.power_by_real(&and_a_half(large), DOUBLE).is_none());
    assert!(z.power_by_real(&-and_a_half(large), DOUBLE).is_none());

    for exponent in [
        and_a_half(large - 1),
        Float::from(large),
        Float::from(1i64 << 40),
        Float::from(-(1i64 << 40)),
    ] {
        assert!(z.power_by_real(&exponent, DOUBLE).is_some(), "{exponent:?}");
        assert!(
            z.power(&real(exponent.clone()), DOUBLE).is_some(),
            "{exponent:?}"
        );
    }
    let one_and_a_little = Float::from(1u32).sum(&Float::power_of_two(8, -40), 64);
    let on_the_axes = [
        Complex::from_parts(Float::new(64), one_and_a_little.clone()),
        Complex::from_real(one_and_a_little.clone()),
        Complex::from_real(-one_and_a_little),
    ];
    for base in &on_the_axes {
        assert!(
            base.power_by_real(&and_a_half(large), DOUBLE).is_some(),
            "{base:?}"
        );
        assert!(
            base.power(&real(and_a_half(large)), DOUBLE).is_some(),
            "{base:?}"
        );
    }
    // `|Re(w ln z)|` of `2^62 ln sqrt(5)`, beyond `2^59`: an infinity in
    // each part, the module's.
    let beyond = and_a_half(1i64 << 62);
    let overflowed = complex(2.0, 1.0)
        .power_by_real(&beyond, DOUBLE)
        .expect("the module answers beyond the range");
    assert!(!overflowed.real().is_finite() && !overflowed.imaginary().is_finite());
}

/// `ln |z| + i arg z` of a base on an axis, at `working` bits: MPFR's
/// logarithm of its part's magnitude and its argument, `0`, `pi` or
/// `+-pi/2`, each correctly rounded.
fn logarithm_on_an_axis(z: &Complex, working: u32) -> (Float, Float) {
    let part = if z.imaginary().is_zero() {
        z.real()
    } else {
        z.imaginary()
    };
    (
        part.absolute(working).natural_logarithm(working),
        z.argument(working),
    )
}

/// The parts of the power of a base on an axis, `e^A (cos B + i sin B)` of
/// `w ln z = A + Bi`, as [`power_within_the_range`] takes them of a base off
/// the axes, the logarithm [`logarithm_on_an_axis`]'s; none where a part is
/// undecided or zero, or the modulus lies beyond `2^(2^29)` or below its
/// inverse.
fn power_of_an_axis_base(
    z: &Complex,
    exponent: &Complex,
    precision: u32,
) -> Option<(Float, Float)> {
    let working = precision + POWER_GUARD_BITS;
    let (logarithm, angle) = logarithm_on_an_axis(z, working);
    let (real, imaginary) = (exponent.real(), exponent.imaginary());
    let scale = real
        .product(&logarithm, working)
        .difference(&imaginary.product(&angle, working), working);
    let turn = real
        .product(&angle, working)
        .sum(&imaginary.product(&logarithm, working), working);
    if scale.to_f64().abs() / std::f64::consts::LN_2 > 2f64.powi(29) {
        return None;
    }
    let modulus = scale.exponential(working);
    let factors = Complex::from_parts(Float::new(working), turn).exponential(working);
    let part = |factor: &Float| {
        let value = modulus.product(factor, working);
        let lost = modulus.exponent()? - value.exponent()?;
        value
            .decides_rounding(i64::from(working) - 80 - lost, precision)
            .then(|| value.rounded(precision))
    };
    Some((part(factors.real())?, part(factors.imaginary())?))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NUM-1. Technique: property, boundary. Oracle: reference.
    ///
    /// The powers MPC takes by its general way, `exp(w ln z)`, of a base on
    /// an axis by an exponent of 19 to 63 bits that is no integer -- `a`
    /// plus a fraction of `2^-1` to `2^-8`, beside a part of 1 to 10 bits
    /// below 2, the modulus within `2^(2^28)` and its inverse -- at 1 to 64
    /// bits: of an imaginary base `(1 + d) i` by `a`
    /// and by `c + ai`, of a positive real base `1 + d` by `a + ci` and by
    /// `c + ai`, of a negative real base `-(1 + d)` by `a`, each part the
    /// power `e^A (cos B + i sin B)` says ([`power_of_an_axis_base`]),
    /// correctly rounded -- none of 114,617 such powers was found misrounded
    /// (decision 0131's amendment of 2027-01-01), so the crate answers them
    /// -- and of a base `(1 + d) + ei` off the axes by `a`, whose powers MPC
    /// misrounds, none ([`a_power_mpc_would_misround_is_left_unanswered`]).
    #[test]
    fn a_power_of_a_base_on_an_axis_by_a_large_exponent_is_correctly_rounded(
        way in 0u8..6,
        precision in 1u32..=64,
        (binades, bits, fraction, negative) in (19u32..=63, any::<u64>(), 1u32..=8, any::<bool>()),
        (small, small_negative) in (1u64..1024, any::<bool>()),
        (shift, shift_exponent, shift_negative) in (1u64..1024, -70i64..=-20, any::<bool>()),
        (turn, turn_exponent, turn_negative) in (1u64..1024, -50i64..=-20, any::<bool>()),
    ) {
        // The modulus within `2^(2^28)` and its inverse, as the oracle
        // decides it: `|A|` below `2^28` of `a` times an imaginary base's
        // argument, and of `a` times `ln(1 + d)`, about `d`.
        let binades = if way == 1 { binades.min(28) } else { binades };
        let shift_exponent = shift_exponent.min(28 - i64::from(binades));
        let magnitude = (bits >> (64 - binades)) | (1u64 << (binades - 1));
        let odd = (bits & ((1u64 << fraction) - 1)) | 1;
        let below_one = Float::with_rational(16, &Rational::fraction(odd, 1u64 << fraction));
        let large = Float::from(magnitude).sum(&below_one, 80);
        let large = if negative { -large } else { large };
        let small = scaled_fraction((small, 1), 0, small_negative, 10);
        let near_one = Float::from(1u32)
            .sum(&scaled_fraction((shift, 1), shift_exponent, shift_negative, 10), 90);
        let zero = Float::new(90);
        let (z, exponent) = match way {
            0 => (Complex::from_parts(zero, near_one), Complex::from_real(large)),
            1 => (Complex::from_parts(zero, near_one), Complex::from_parts(small, large)),
            2 => (Complex::from_real(near_one), Complex::from_parts(large, small)),
            3 => (Complex::from_real(near_one), Complex::from_parts(small, large)),
            4 => (Complex::from_real(-near_one), Complex::from_real(large)),
            _ => {
                let z = Complex::from_parts(
                    near_one,
                    scaled_fraction((turn, 1), turn_exponent, turn_negative, 10),
                );
                prop_assert!(z.power(&Complex::from_real(large.clone()), precision).is_none());
                prop_assert!(z.power_by_real(&large, precision).is_none());
                return Ok(());
            }
        };
        let Some((expected_real, expected_imaginary)) = power_of_an_axis_base(&z, &exponent, precision) else {
            return Err(TestCaseError::reject("a part undecided or zero, or the modulus beyond the range"));
        };
        let mut powers = vec![z.power(&exponent, precision)];
        if exponent.imaginary().is_zero() {
            powers.push(z.power_by_real(exponent.real(), precision));
        }
        for power in powers {
            let Some(power) = power else {
                return Err(TestCaseError::fail(format!("{z:?}^{exponent:?} at {precision} bits unanswered")));
            };
            prop_assert_eq!(power.precision(), precision);
            prop_assert_eq!(power.real().to_hexadecimal(), expected_real.to_hexadecimal(), "{:?}^{:?} at {} bits", z, exponent, precision);
            prop_assert_eq!(power.imaginary().to_hexadecimal(), expected_imaginary.to_hexadecimal(), "{:?}^{:?} at {} bits", z, exponent, precision);
        }
    }
}
