// SPDX-License-Identifier: GPL-3.0-or-later

//! Complex numbers held to the identities that tie the functions to each
//! other, to the doubles of exact cases, and to MPC's treatment of the
//! special values part by part.

use atomos_multiprecision::{Complex, Float};
use atomos_testkit::floats;
use proptest::prelude::{prop_assert, proptest};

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
        parts(&complex(-4.0, 0.0).power_by_real(&Float::from(0.5), DOUBLE)),
        (0.0, 2.0)
    );
    let i = complex(0.0, 1.0);
    assert_eq!(parts(&i.power(&i, DOUBLE)).1, 0.0);
    let half_pi = Float::pi(WIDE).scaled_by_power_of_two(-1, WIDE);
    assert_eq!(*i.power(&i, DOUBLE).real(), (-half_pi).exponential(DOUBLE));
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
        prop_assert!(near(&w.power_by_integer(n, WIDE), &w.power(&integer, WIDE)));
        prop_assert!(near(&w.power_by_real(&Float::from(0.5), WIDE).power_by_integer(2, WIDE), &w));
        let modulus = w.absolute(WIDE);
        prop_assert!(near(&Complex::with_rounded_parts(WIDE, &modulus.product(&modulus, WIDE), &Float::new(1)), &w.product(&w.conjugate(WIDE), WIDE)));
        let argument = w.argument(WIDE);
        prop_assert!(argument > Float::new(1) && argument < Float::pi(WIDE));
    }
}
