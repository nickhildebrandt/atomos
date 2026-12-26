// SPDX-License-Identifier: GPL-3.0-or-later

//! Floats held to IEEE 754's doubles at their 53 bits, where MPFR's
//! rounding to the nearest is the double's, to the values of the functions
//! the standard library rounds correctly, and to their own exact texts.

use std::cmp::Ordering;
use std::f64::consts::{E, LN_2, PI, SQRT_2};

use atomos_multiprecision::{Error, Float, Integer, Rational};
use atomos_testkit::floats;
use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::strategy::{Just, Strategy};

/// The precision of a double's significand.
const DOUBLE: u32 = 53;

/// A double whose sums, products and quotients stay normal doubles: no
/// overflow and no subnormal, where IEEE 754 and MPFR's wider exponent
/// differ.
fn normal() -> impl Strategy<Value = f64> {
    prop_oneof![
        floats::within(-1.0e100..1.0e100f64),
        floats::within(-1.0..1.0f64),
        floats::within(1.0e-100..1.0f64).prop_map(|value| value * 1.0e-50),
        Just(0.0),
        Just(-0.0),
    ]
}

/// A double of any kind, the special values among them.
fn double() -> impl Strategy<Value = f64> {
    prop_oneof![
        any::<f64>(),
        Just(f64::INFINITY),
        Just(f64::NEG_INFINITY),
        Just(f64::NAN),
        Just(-0.0),
    ]
}

/// Two doubles equal to the bit, a NaN equal to a NaN.
fn same(found: f64, expected: f64) -> bool {
    (found.is_nan() && expected.is_nan()) || found.to_bits() == expected.to_bits()
}

/// Whether two doubles agree to within `2^-50` of the expected one.
fn close(found: f64, expected: f64) -> bool {
    (found - expected).abs() <= expected.abs() * 2.0f64.powi(-50)
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn zero_is_positive_and_of_the_precision_asked() {
    let zero = Float::new(100);
    assert_eq!(zero.precision(), 100);
    assert!(zero.is_zero() && !zero.is_sign_negative());
    assert_eq!(zero.sign(), Some(Ordering::Equal));
    assert_eq!(format!("{zero:?}"), "0");
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: specification.
#[test]
fn the_special_values_are_told_apart() {
    let infinity = Float::from(f64::INFINITY).rounded(8);
    let negative = -Float::from(f64::INFINITY).rounded(8);
    let nan = Float::from(f64::NAN).rounded(8);
    assert!(!infinity.is_finite() && !infinity.is_nan());
    assert!(negative.is_sign_negative());
    assert_eq!(negative.sign(), Some(Ordering::Less));
    assert_eq!(infinity.sign(), Some(Ordering::Greater));
    assert_eq!((-Float::new(8)).sign(), Some(Ordering::Equal));
    assert!(nan.is_nan() && !nan.is_finite());
    assert_eq!(nan.sign(), None);
    assert_eq!(nan.partial_cmp(&nan), None);
    assert_ne!(nan, nan);
    assert_eq!(infinity.to_integer(), None);
    assert_eq!(nan.to_integer(), None);
    assert!(Float::from(3).is_integer());
    assert!(!Float::from(2.5).is_integer());
    assert!(!infinity.is_integer());
    let negative_zero = -Float::new(8);
    assert!(negative_zero.is_zero() && negative_zero.is_sign_negative());
    assert_eq!(negative_zero, Float::new(8));
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn the_primitive_numbers_convert_exactly_at_their_own_precision() {
    assert_eq!(Float::from(i64::MIN).precision(), 64);
    assert_eq!(
        Float::from(i64::MIN).to_integer(),
        Some(Integer::from(i64::MIN))
    );
    assert_eq!(
        Float::from(u64::MAX).to_integer(),
        Some(Integer::from(u64::MAX))
    );
    assert_eq!(Float::from(-7i32).precision(), 32);
    assert_eq!(
        Float::from(u32::MAX).to_integer(),
        Some(Integer::from(u32::MAX))
    );
    assert_eq!(Float::from(0.1f32).precision(), 24);
    assert!(same(
        f64::from(Float::from(0.1f32).to_f32()),
        f64::from(0.1f32)
    ));
    assert!(Float::from(f32::NAN).is_nan());
    assert!(same(
        Float::from(f64::MIN_POSITIVE).to_f64(),
        f64::MIN_POSITIVE
    ));
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: reference.
#[test]
fn an_integer_and_a_fraction_are_rounded_to_the_nearest() {
    let third = Float::with_rational(DOUBLE, &Rational::fraction(1, 3));
    assert!(same(third.to_f64(), 1.0 / 3.0));
    let huge = Integer::power_of_two(200);
    let rounded = Float::with_integer(8, &(&huge + &Integer::from(1)));
    assert_eq!(rounded.to_integer(), Some(huge));
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn the_nearest_integer_of_a_half_is_the_even_one() {
    assert_eq!(Float::from(2.5).to_integer(), Some(Integer::from(2)));
    assert_eq!(Float::from(3.5).to_integer(), Some(Integer::from(4)));
    assert_eq!(Float::from(-2.5).to_integer(), Some(Integer::from(-2)));
    assert_eq!(Float::from(2.5).nearest_integer(8).to_f64(), 3.0);
    assert_eq!(Float::from(-2.5).nearest_integer(8).to_f64(), -3.0);
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn a_floor_to_u32_saturates_and_refuses_nan() {
    assert_eq!(Float::from(3.7).floor_to_u32(), Some(3));
    assert_eq!(Float::from(-1.0).floor_to_u32(), Some(0));
    assert_eq!(Float::from(1.0e20).floor_to_u32(), Some(u32::MAX));
    assert_eq!(
        Float::from(f64::INFINITY).rounded(8).floor_to_u32(),
        Some(u32::MAX)
    );
    assert_eq!(Float::from(f64::NAN).rounded(8).floor_to_u32(), None);
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: reference.
#[test]
fn the_correctly_rounded_functions_give_the_doubles_of_their_constants() {
    assert!(same(Float::pi(DOUBLE).to_f64(), PI));
    assert!(same(Float::from(1).exponential(DOUBLE).to_f64(), E));
    assert!(same(
        Float::from(2).natural_logarithm(DOUBLE).to_f64(),
        LN_2
    ));
    assert!(same(Float::from(2).square_root(DOUBLE).to_f64(), SQRT_2));
    assert!(same(
        Float::from(2).power(&Float::from(0.5), DOUBLE).to_f64(),
        SQRT_2
    ));
    assert!(same(Float::from(8).binary_logarithm(DOUBLE).to_f64(), 3.0));
    assert!(same(Float::from(5).gamma(DOUBLE).to_f64(), 24.0));
    // ln |Gamma(1/2)| is ln sqrt(pi).
    let half = Float::from(0.5);
    assert!(close(
        half.logarithm_of_absolute_gamma(DOUBLE).to_f64(),
        PI.sqrt().ln()
    ));
    // ln |Gamma(-1/2)| is ln (2 sqrt(pi)): the sign of Gamma is dropped.
    assert!(close(
        Float::from(-0.5)
            .logarithm_of_absolute_gamma(DOUBLE)
            .to_f64(),
        (2.0 * PI.sqrt()).ln()
    ));
    assert!(Float::from(-2).gamma(DOUBLE).is_nan());
    assert!(Float::from(-1).square_root(DOUBLE).is_nan());
    assert!(Float::from(-1).natural_logarithm(DOUBLE).is_nan());
}

/// Verifies: REQ-NUM-1. Technique: partition. Oracle: specification.
#[test]
fn a_root_is_real_and_of_the_radicand_s_sign_for_an_odd_degree() {
    assert_eq!(Float::from(27).root(3, DOUBLE).to_f64(), 3.0);
    assert_eq!(Float::from(-8).root(3, DOUBLE).to_f64(), -2.0);
    assert!(Float::from(-8).root(2, DOUBLE).is_nan());
    assert!(Float::from(8).root(0, DOUBLE).is_nan());
    assert!(close(
        Float::from(2).root(12, DOUBLE).to_f64(),
        2.0f64.powf(1.0 / 12.0)
    ));
}

/// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
#[test]
fn a_power_of_two_is_exact_until_the_exponent_range_ends() {
    assert!(same(
        Float::power_of_two(1, -1074).to_f64(),
        f64::from_bits(1)
    ));
    assert_eq!(Float::power_of_two(1, 100).exponent(), Some(101));
    assert!(!Float::power_of_two(1, 1 << 40).is_finite());
    assert!(Float::power_of_two(1, -(1 << 40)).is_zero());
    assert_eq!(
        Float::from(3).scaled_by_power_of_two(4, DOUBLE).to_f64(),
        48.0
    );
    assert_eq!(
        Float::from(3).scaled_by_power_of_two(-1, DOUBLE).to_f64(),
        1.5
    );
    assert_eq!(Float::from(2).power_by_integer(-2, DOUBLE).to_f64(), 0.25);
    assert_eq!(Float::from(2).reciprocal(DOUBLE).to_f64(), 0.5);
}

/// Verifies: REQ-NUM-4. Technique: partition. Oracle: specification.
#[test]
fn the_hexadecimal_text_is_mpfr_s_digits_with_the_exponent_of_sixteen() {
    assert_eq!(Float::from(-24).to_hexadecimal(), "-1.80000000@1");
    assert_eq!(Float::from(1u32).rounded(1).to_hexadecimal(), "1@0");
    assert_eq!(
        Float::from(f64::INFINITY).rounded(8).to_hexadecimal(),
        "@Inf@"
    );
    assert_eq!(
        (-Float::from(f64::INFINITY).rounded(8)).to_hexadecimal(),
        "-@Inf@"
    );
    assert_eq!(Float::from(f64::NAN).rounded(8).to_hexadecimal(), "@NaN@");
    assert_eq!((-Float::new(8)).to_hexadecimal(), "-0");
    assert_eq!(format!("{:?}", Float::from(0.5)), "8.0000000000000@-1");
}

/// Verifies: REQ-NUM-3. Technique: syntax. Oracle: specification.
#[test]
fn a_hexadecimal_text_of_another_form_is_refused_before_mpfr_reads_it() {
    for malformed in [
        "", "+", "-", ".", "@", "@1", "1@", "1@+", "1@x", "1@1@1", "1.2.3", " 1", "1 ", "0x1",
        "1p3", "g", "@inf", "inf", "nan", "1\u{0}", "--1", "+-1", "1@1.5", "\u{661}",
    ] {
        assert_eq!(
            Float::read(malformed, 64),
            Err(Error::Float),
            "{malformed:?}"
        );
    }
    assert_eq!(Error::Float.to_string(), "the text is no hexadecimal float");
    assert_eq!(Float::read("1.", 8).map(|float| float.to_f64()), Ok(1.0));
    assert_eq!(Float::read(".8", 8).map(|float| float.to_f64()), Ok(0.5));
    assert_eq!(
        Float::read("+a@-1", 8).map(|float| float.to_f64()),
        Ok(0.625)
    );
    assert_eq!(Float::read("1e", 16).map(|float| float.to_f64()), Ok(30.0));
    assert!(Float::read("@INF@", 8).is_ok_and(|float| !float.is_finite()));
    assert!(Float::read("-@nan@", 8).is_ok_and(|float| float.is_nan()));
    assert_eq!(
        Float::read("1@99999999999999999999", 8),
        Err(Error::FloatRange)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NUM-1. Technique: property, differential. Oracle: reference.
    #[test]
    fn at_53_bits_the_four_operations_and_the_root_are_ieee_754_s(left in normal(), right in normal()) {
        let (x, y) = (Float::from(left), Float::from(right));
        prop_assert!(same(x.sum(&y, DOUBLE).to_f64(), left + right));
        prop_assert!(same(x.difference(&y, DOUBLE).to_f64(), left - right));
        prop_assert!(same(x.product(&y, DOUBLE).to_f64(), left * right));
        if right != 0.0 {
            prop_assert!(same(x.quotient(&y, DOUBLE).to_f64(), left / right));
        }
        prop_assert!(same(x.absolute(DOUBLE).square_root(DOUBLE).to_f64(), left.abs().sqrt()));
        prop_assert_eq!(x.partial_cmp(&y), left.partial_cmp(&right));
        prop_assert_eq!(x == y, left.partial_cmp(&right) == Some(Ordering::Equal));
    }

    /// Verifies: REQ-NUM-1. Technique: property, differential. Oracle: reference.
    #[test]
    fn the_integer_parts_are_those_of_the_double(value in double(), single in any::<f32>()) {
        let x = Float::from(value);
        prop_assert!(same(x.floor(DOUBLE).to_f64(), value.floor()));
        prop_assert!(same(x.ceiling(DOUBLE).to_f64(), value.ceil()));
        prop_assert!(same(x.nearest_integer(DOUBLE).to_f64(), value.round()));
        prop_assert!(same(x.truncation(DOUBLE).to_f64(), value.trunc()));
        if value.is_finite() {
            // A zero part keeps the operand's sign in MPFR, where the
            // standard library's subtraction gives +0.
            let fraction = value.fract();
            let found = x.fractional_part(DOUBLE).to_f64();
            prop_assert!(same(found.abs(), fraction.abs()));
            prop_assert_eq!(found.is_sign_negative(), value.is_sign_negative());
        }
        prop_assert!(same(x.to_f64(), value));
        prop_assert!(same(f64::from(Float::from(single).to_f32()), f64::from(single)));
        prop_assert!(same((-x).to_f64(), -value));
        prop_assert_eq!(Float::from(value).is_sign_negative(), value.is_sign_negative());
    }

    /// Verifies: REQ-NUM-4. Technique: property. Oracle: relation.
    #[test]
    fn a_float_s_text_reads_back_to_it_at_its_precision(value in double(), precision in 1u32..3_000, scale in -5_000i64..5_000) {
        let x = Float::from(value)
            .rounded(precision)
            .product(&Float::pi(precision), precision)
            .scaled_by_power_of_two(scale, precision);
        let text = x.to_hexadecimal();
        let back = Float::read(&text, precision);
        prop_assert!(back.is_ok());
        let back = back.unwrap_or_else(|_| Float::new(1));
        prop_assert_eq!(back.to_hexadecimal(), text);
        prop_assert_eq!(back.precision(), precision);
    }

    /// Verifies: REQ-NUM-3, REQ-NUM-4. Technique: syntax, property. Oracle: relation.
    #[test]
    fn any_text_is_read_or_refused_without_a_fault(text in "[-+.@0-9a-fA-FinIN ]{0,24}", precision in 1u32..200) {
        if let Ok(float) = Float::read(&text, precision) {
            let again = Float::read(&float.to_hexadecimal(), precision);
            prop_assert!(again.is_ok_and(|back| back.to_hexadecimal() == float.to_hexadecimal()));
        }
    }

    /// Verifies: REQ-NUM-1. Technique: property. Oracle: invariant.
    #[test]
    fn an_exponent_places_the_value_in_its_binade(value in normal()) {
        let x = Float::from(value);
        match x.exponent() {
            None => prop_assert!(value == 0.0),
            Some(exponent) => {
                let magnitude = value.abs();
                prop_assert!(magnitude >= 2.0f64.powi(i32::try_from(exponent - 1).unwrap_or(0)));
                prop_assert!(magnitude < 2.0f64.powi(i32::try_from(exponent).unwrap_or(0)));
            }
        }
    }
}

/// Verifies: REQ-NUM-3. Technique: boundary. Oracle: specification.
///
/// A text names a finite number other than zero and is read only where
/// MPFR's exponent range, `2^-1073741824` to below `2^1073741823`, holds
/// it: `16^268435455` and `16^-268435456`, the least float, are read;
/// a sixteenth beyond either end, which would round to an infinity or to
/// zero, is refused, as is a zero of a huge exponent read as the zero it
/// is.
#[test]
fn a_text_beyond_the_exponent_range_is_refused_and_one_within_it_read() {
    let largest = Float::read("1@268435455", 8);
    assert_eq!(
        largest.as_ref().map(Float::exponent),
        Ok(Some(1_073_741_821))
    );
    let least = Float::read("1@-268435456", 8);
    assert_eq!(
        least.as_ref().map(Float::exponent),
        Ok(Some(-1_073_741_823))
    );
    assert_eq!(Float::read("1@268435456", 8), Err(Error::FloatRange));
    assert_eq!(Float::read("-1@-268435457", 8), Err(Error::FloatRange));
    assert_eq!(Float::read("f.f@-268435458", 8), Err(Error::FloatRange));
    let zero = Float::read("-0@999999999", 8);
    assert!(
        zero.as_ref()
            .is_ok_and(|zero| zero.is_zero() && zero.is_sign_negative())
    );
    assert!(Float::read("@inf@", 8).is_ok_and(|infinity| !infinity.is_finite()));
}

/// One row of [`Float::decides_rounding`]'s table: an approximation `b`,
/// written in hexadecimal and read at its own precision, its error's
/// bound `err`, the precision asked, the answer and why the definition
/// gives it.
struct RoundingDecision {
    approximation: &'static str,
    own_precision: u32,
    error: i64,
    precision: u32,
    decides: bool,
    because: &'static str,
}

/// The rows, each derived from the definition of `mpfr_can_round` with
/// both directions `MPFR_RNDN` (MPFR 4.2.2's manual, section 5.15,
/// "Rounding-Related Functions"): an unknown `x` lies in `[L, U]`, `L = b -
/// c` and `U = b + c` with `c = 2^(EXP(b) - err)` and `EXP(b)` the exponent
/// of `b = m * 2^EXP(b)`, `m` in `[1/2, 1)`; `b` decides `x`'s rounding to
/// `p` bits exactly when `L` and `U` round to the same float of `p` bits,
/// to the nearest and ties to even; never for zero, an infinity or NaN. A
/// float `y` of `p` bits is even where the last of its `p` bits is zero.
const ROUNDING_DECISIONS: [RoundingDecision; 35] = [
    // 1.5 = 1.10b, even at 3 bits; its neighbours 1.25 and 1.75 lie a unit
    // of 2^-2 away, the midpoints 1.375 and 1.625 half of that.
    RoundingDecision {
        approximation: "1.8@0",
        own_precision: 53,
        error: 3,
        precision: 3,
        decides: false,
        because: "err = p: c = 2^-2 reaches the neighbours, L = 1.25 and U = 1.75",
    },
    RoundingDecision {
        approximation: "1.8@0",
        own_precision: 53,
        error: 4,
        precision: 3,
        decides: true,
        because: "err = p + 1: L and U are the midpoints, and both ties go to the even 1.5",
    },
    RoundingDecision {
        approximation: "1.8@0",
        own_precision: 53,
        error: 5,
        precision: 3,
        decides: true,
        because: "err = p + 2: [1.4375, 1.5625] holds no midpoint",
    },
    // 1.75 = 1.11b, odd at 3 bits.
    RoundingDecision {
        approximation: "1.c@0",
        own_precision: 53,
        error: 4,
        precision: 3,
        decides: false,
        because: "err = p + 1: L = 1.625 ties to the even 1.5, U = 1.875 to the even 2",
    },
    RoundingDecision {
        approximation: "1.c@0",
        own_precision: 53,
        error: 5,
        precision: 3,
        decides: true,
        because: "err = p + 2: [1.6875, 1.8125] all rounds to 1.75",
    },
    RoundingDecision {
        approximation: "-1.c@0",
        own_precision: 53,
        error: 4,
        precision: 3,
        decides: false,
        because: "the negative of 1.75: rounding to the nearest is symmetric",
    },
    RoundingDecision {
        approximation: "-1.c@0",
        own_precision: 53,
        error: 5,
        precision: 3,
        decides: true,
        because: "the negative of 1.75 at err = p + 2",
    },
    // 1 = 2^0: above it floats of 3 bits lie 2^-2 apart, below it 2^-3.
    RoundingDecision {
        approximation: "1@0",
        own_precision: 53,
        error: 4,
        precision: 3,
        decides: false,
        because: "a power of two at err = p + 1: L = 0.875 is a float of 3 bits below the binade",
    },
    RoundingDecision {
        approximation: "1@0",
        own_precision: 53,
        error: 5,
        precision: 3,
        decides: true,
        because: "a power of two at err = p + 2: L = 0.9375 ties to the even 1, U = 1.0625 rounds to 1",
    },
    // 1.125 = 1.001b at 4 bits: the midpoint of 1 and 1.25 at 3 bits.
    RoundingDecision {
        approximation: "1.2@0",
        own_precision: 4,
        error: 1000,
        precision: 3,
        decides: false,
        because: "a midpoint: however small c, L rounds to 1 and U to 1.25",
    },
    // At 2 bits the floats near are 1, 1.5 and 2, the midpoints 1.25 and
    // 1.75.
    RoundingDecision {
        approximation: "1.2@0",
        own_precision: 4,
        error: 3,
        precision: 2,
        decides: false,
        because: "1.125 at err = 3: L = 0.875 ties to the even 1, U = 1.375 rounds to 1.5",
    },
    RoundingDecision {
        approximation: "1.2@0",
        own_precision: 4,
        error: 4,
        precision: 2,
        decides: true,
        because: "1.125 at err = 4: U = 1.25 is a midpoint, its tie goes to the even 1 as L does",
    },
    RoundingDecision {
        approximation: "1.6@0",
        own_precision: 4,
        error: 4,
        precision: 2,
        decides: false,
        because: "1.375 at err = 4: L = 1.25 ties to the even 1, U = 1.5 is 1.5",
    },
    RoundingDecision {
        approximation: "1.6@0",
        own_precision: 4,
        error: 5,
        precision: 2,
        decides: true,
        because: "1.375 at err = 5: [1.3125, 1.4375] all rounds to 1.5",
    },
    // A float exact at the precision asked, of any error but the largest.
    RoundingDecision {
        approximation: "3@0",
        own_precision: 2,
        error: i64::MAX,
        precision: 2,
        decides: true,
        because: "exact at p bits with no error to speak of",
    },
    // More than one limb: 1 + 2^-100 needs 101 bits, its last bit odd.
    RoundingDecision {
        approximation: "1.0000000000000000000000001@0",
        own_precision: 200,
        error: 1000,
        precision: 100,
        decides: false,
        because: "1 + 2^-100 is the midpoint of 1 and 1 + 2^-99 at 100 bits",
    },
    RoundingDecision {
        approximation: "1.0000000000000000000000001@0",
        own_precision: 200,
        error: 102,
        precision: 101,
        decides: false,
        because: "odd at 101 bits, err = p + 1: L ties down to 1, U up to 1 + 2^-99",
    },
    RoundingDecision {
        approximation: "1.0000000000000000000000001@0",
        own_precision: 200,
        error: 103,
        precision: 101,
        decides: true,
        because: "err = p + 2 at 101 bits",
    },
    RoundingDecision {
        approximation: "1.0000000000000000000000001@0",
        own_precision: 200,
        error: 151,
        precision: 150,
        decides: true,
        because: "even at 150 bits, err = p + 1: both ties go to it",
    },
    // A precision asked beyond the approximation's own.
    RoundingDecision {
        approximation: "1.8@0",
        own_precision: 2,
        error: 101,
        precision: 100,
        decides: true,
        because: "1.5 is even at 100 bits, err = p + 1: both ties go to it",
    },
    RoundingDecision {
        approximation: "1@0",
        own_precision: 1,
        error: 101,
        precision: 100,
        decides: false,
        because: "a power of two at err = p + 1: L = 1 - 2^-100 is a float of 100 bits below the binade",
    },
    // One bit, where the only floats are the powers of two and a tie lies
    // at three times a power of two; no row here ends on a tie.
    RoundingDecision {
        approximation: "1.8@0",
        own_precision: 53,
        error: 2,
        precision: 1,
        decides: false,
        because: "1.5 at one bit, err = p + 1: c = 2^-1, L = 1 and U = 2 are two floats of one bit",
    },
    RoundingDecision {
        approximation: "1.57ff@0",
        own_precision: 53,
        error: 2,
        precision: 1,
        decides: false,
        because: "c = 2^-1: L = 0.84.. rounds to 1, above the midpoint 0.75, and U = 1.84.. to 2, above the midpoint 1.5 (MPFR 4.2.2's own test says yes)",
    },
    RoundingDecision {
        approximation: "1.4@0",
        own_precision: 53,
        error: 1,
        precision: 1,
        decides: false,
        because: "err = p: c = 1, L = 0.25 and U = 2.25",
    },
    RoundingDecision {
        approximation: "1.4@0",
        own_precision: 53,
        error: 4,
        precision: 1,
        decides: true,
        because: "c = 2^-3: L = 1.125 and U = 1.375 lie between 1 and the midpoint 1.5, and round to 1",
    },
    RoundingDecision {
        approximation: "1@0",
        own_precision: 53,
        error: 4,
        precision: 1,
        decides: true,
        because: "a power of two at one bit: c = 2^-3, L = 0.875 above the midpoint 0.75 and U = 1.125 below 1.5 both round to 1 (MPFR 4.2.2's own test says no)",
    },
    RoundingDecision {
        approximation: "2@0",
        own_precision: 53,
        error: 4,
        precision: 1,
        decides: true,
        because: "2 = 2^-1 * 2^2: c = 2^-2, L = 1.75 above the midpoint 1.5 and U = 2.25 below 3 both round to 2 (MPFR 4.2.2's own test says no)",
    },
    RoundingDecision {
        approximation: "1@0",
        own_precision: 53,
        error: 66,
        precision: 1,
        decides: true,
        because: "an error far below the last bit: L = 1 - 2^-65 and U = 1 + 2^-65 round to 1",
    },
    // The exponent range's ends: the test assumes an unbounded range, as
    // MPFR's does, so the ends of an interval beyond it count as numbers.
    RoundingDecision {
        approximation: "1@-268435456",
        own_precision: 53,
        error: 65,
        precision: 1,
        decides: true,
        because: "the least float, 2^(emin - 1): c = 2^(emin - 65) lies below the range, but L and U both round to it",
    },
    RoundingDecision {
        approximation: "4@268435455",
        own_precision: 53,
        error: 65,
        precision: 1,
        decides: true,
        because: "the greatest power of two, 2^(emax - 1): U lies above it, and L and U both round to it",
    },
    // Zero, the infinities and NaN say nothing of a value beside them.
    RoundingDecision {
        approximation: "0",
        own_precision: 53,
        error: i64::MAX,
        precision: 53,
        decides: false,
        because: "zero",
    },
    RoundingDecision {
        approximation: "-@Inf@",
        own_precision: 53,
        error: i64::MAX,
        precision: 53,
        decides: false,
        because: "an infinity",
    },
    RoundingDecision {
        approximation: "@NaN@",
        own_precision: 53,
        error: i64::MAX,
        precision: 53,
        decides: false,
        because: "NaN",
    },
    // And to one bit, which the crate answers by the definition itself.
    RoundingDecision {
        approximation: "0",
        own_precision: 53,
        error: i64::MAX,
        precision: 1,
        decides: false,
        because: "zero, to one bit",
    },
    RoundingDecision {
        approximation: "@NaN@",
        own_precision: 53,
        error: i64::MAX,
        precision: 1,
        decides: false,
        because: "NaN, to one bit",
    },
];

/// Verifies: REQ-NUM-1. Technique: boundary, decision table. Oracle: specification.
///
/// Ziv's test, [`Float::decides_rounding`], on which the Calculator's
/// logarithm loop and the generic rounding property end, answers each row
/// of [`ROUNDING_DECISIONS`] as `mpfr_can_round`'s definition gives it --
/// both answers, about `err = p + 1`, where ties to even decide at the
/// interval's ends; at a power of two, where the binade changes below; at
/// a midpoint, which no error decides; beyond one limb; at one bit, where
/// MPFR 4.2.2's own test answers otherwise both ways and the crate answers
/// by the definition; and for the singular values, which decide nothing.
#[test]
fn ziv_s_test_decides_a_rounding_exactly_where_its_definition_does() {
    let wrong: Vec<String> = ROUNDING_DECISIONS
        .iter()
        .filter_map(|row| {
            let approximation =
                Float::read(row.approximation, row.own_precision).unwrap_or_else(|error| {
                    panic!("{}: {}", row.approximation, atomos_error::said(&error))
                });
            let decides = approximation.decides_rounding(row.error, row.precision);
            (decides != row.decides).then(|| {
                format!(
                    "{} at {} bits, err = {}, p = {}: {decides} where {} ({})",
                    row.approximation,
                    row.own_precision,
                    row.error,
                    row.precision,
                    row.decides,
                    row.because
                )
            })
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
