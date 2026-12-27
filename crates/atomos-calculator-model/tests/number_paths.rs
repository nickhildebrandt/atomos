// SPDX-License-Identifier: GPL-3.0-or-later

//! The paths of lib/number.vala's port that upstream's tests/test-number.vala
//! does not walk: the refusals of complex operands, the bounds of the search
//! budget, the saturating conversions, the bit operations of negative
//! integers, the combinatorics and factorisations beyond exact arithmetic,
//! the literals of rare forms, and the random stream seeded from the system;
//! and the bounds that keep any one call into GMP, MPFR or MPC short: the
//! integer bits, the angles a precision holds, the precisions a number is
//! made at, and literals read whole.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use atomos_calculator_model::budget::{Budget, Limits, exhausted};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::number::{
    AngleUnit, EXACT_BITS, MAXIMUM_PRECISION, Number, RandomStream, literal,
};
use atomos_calculator_model::text;
use atomos_multiprecision::{Complex, Float, Integer, Rational};

/// The precision the paths compute at: a machine double's and more.
const PATH_PRECISION: u32 = 64;

/// The precision of the combinatorics through logarithms of gamma: the
/// logarithms near 10^7 lose their last 24 bits to the result's exponent.
const COMBINATORIAL_PRECISION: u32 = 128;

/// A budget without a bound on any size, so that the paths beyond the
/// interactive bounds are reached.
fn limitless() -> Budget {
    Budget::new(Limits {
        input_characters: 0,
        tokens: 0,
        output_digits: 0,
        steps: 0,
        factorial: 0,
        power_exponent: 0,
        modular_exponent: 0,
        permutation: 0,
        integer_bits: 0,
        ..Limits::interactive()
    })
}

/// A real without an exact rational beside it.
fn inexact(value: f64) -> Number {
    Number::of_real(Float::from(value).rounded(PATH_PRECISION))
}

/// Whether a number is a real within 2^-40 of `expected`, relatively.
fn near(found: &Number, expected: &Float) -> bool {
    let difference = found.real().difference(expected, PATH_PRECISION);
    !found.is_complex()
        && difference
            .quotient(expected, PATH_PRECISION)
            .absolute(PATH_PRECISION)
            < Float::power_of_two(PATH_PRECISION, -40)
}

#[test]
fn angle_units_are_named_as_the_settings_write_them() {
    assert_eq!(
        [
            AngleUnit::Radians.word(),
            AngleUnit::Degrees.word(),
            AngleUnit::Gradians.word()
        ],
        ["radians", "degrees", "gradians"]
    );
}

#[test]
fn constructors_keep_exact_rationals_only_where_they_can() {
    let real_gaussian = Number::gaussian(PATH_PRECISION, 3, 0);
    assert_eq!(real_gaussian.exact(), Some(&Rational::from(3)));
    let over_zero = Number::fraction(PATH_PRECISION, 1, 0);
    assert!(
        over_zero.exact().is_none() && !over_zero.real().is_finite() && !over_zero.real().is_nan()
    );
    let huge = Rational::from(
        Integer::from(1)
            .shifted_left(EXACT_BITS + 1)
            .unwrap_or_default(),
    );
    let rounded = Number::of_rational(PATH_PRECISION, huge);
    assert!(
        rounded.exact().is_none(),
        "a rational beyond the exact bound is given up for its float"
    );
}

#[test]
fn single_precision_floats_keep_non_finite_values_as_bits() {
    let half = Number::single(PATH_PRECISION, 1.5);
    assert!(half.is_finite());
    assert!((half.to_single() - 1.5).abs() < f32::EPSILON);
    let infinity = Number::single(PATH_PRECISION, f32::INFINITY);
    assert!(!infinity.is_finite());
    assert_eq!(infinity.to_unsigned(), u64::from(f32::INFINITY.to_bits()));
    assert_eq!(infinity.to_single().to_bits(), f32::INFINITY.to_bits());
    assert_eq!(infinity.to_double().to_bits(), f64::INFINITY.to_bits());
    let double_infinity = Number::double(PATH_PRECISION, f64::NEG_INFINITY);
    assert_eq!(
        double_infinity.to_double().to_bits(),
        f64::NEG_INFINITY.to_bits()
    );
    assert_eq!(
        double_infinity.to_single().to_bits(),
        f32::NEG_INFINITY.to_bits()
    );
}

#[test]
fn integers_beyond_a_machine_word_are_floats_of_the_bit_panel() {
    assert!(!Number::integer(PATH_PRECISION, -5).is_float());
    assert!(Number::fraction(PATH_PRECISION, 1, 2).is_float());
    let above = Number::unsigned(PATH_PRECISION, u64::MAX).add(&Number::integer(PATH_PRECISION, 1));
    assert!(above.is_float());
    let below =
        Number::integer(PATH_PRECISION, i64::MIN).subtract(&Number::integer(PATH_PRECISION, 1));
    assert!(below.is_float());
}

#[test]
fn conversions_to_machine_integers_saturate_and_read_nan_as_zero() {
    let nan = Number::of_real(Float::from(f64::NAN).rounded(PATH_PRECISION));
    assert_eq!((nan.to_integer(), nan.to_unsigned()), (0, 0));
    let positive = Number::of_real(Float::from(f64::INFINITY).rounded(PATH_PRECISION));
    let negative = Number::of_real(-Float::from(f64::INFINITY).rounded(PATH_PRECISION));
    assert_eq!(
        (positive.to_integer(), negative.to_integer()),
        (i64::MAX, i64::MIN)
    );
    assert_eq!(
        (positive.to_unsigned(), negative.to_unsigned()),
        (u64::MAX, 0)
    );
    let large = Number::of_real(Float::from(1e30).rounded(PATH_PRECISION));
    assert_eq!(
        (large.to_integer(), large.negate().to_integer()),
        (i64::MAX, i64::MIN)
    );
    assert_eq!(
        positive.checked().err(),
        Some(Error::mathematical(text::OVERFLOW))
    );
}

#[test]
fn complex_operands_are_refused_where_only_reals_are_defined() {
    let complex = Number::gaussian(PATH_PRECISION, 1, 1);
    let two = Number::integer(PATH_PRECISION, 2);
    assert_eq!(
        complex.floor().err(),
        Some(Error::mathematical(text::FLOOR_REAL))
    );
    assert_eq!(
        complex.ceiling().err(),
        Some(Error::mathematical(text::CEILING_REAL))
    );
    assert_eq!(
        complex.factorial(&mut limitless()).err(),
        Some(Error::mathematical(text::FACTORIAL_COMPLEX))
    );
    assert_eq!(
        complex.modulus(&two).err(),
        Some(Error::mathematical(text::MODULUS_REAL))
    );
    assert_eq!(
        two.modulus(&complex).err(),
        Some(Error::mathematical(text::MODULUS_REAL))
    );
}

/// MPC keeps a zero's sign: `cos \u{3c0}` at 53 bits is `-1 - 0i`, and a
/// negated real has a negative zero imaginary part. A number takes it as
/// the positive zero, so a real lies above each branch cut whatever its
/// computation, and an even root and the logarithm of a negative real are
/// principal.
#[test]
fn a_real_lies_above_each_branch_cut_whatever_its_zero_imaginary_part() {
    let below = Complex::from_real(Float::from(2).rounded(PATH_PRECISION)).negation(PATH_PRECISION);
    assert!(
        below.imaginary().is_zero() && below.imaginary().is_sign_negative(),
        "MPC negates the zero imaginary part too"
    );
    let minus_two = Number::of_complex(below);
    // At a double's 53 bits \u{3c0} rounds down, so its sine is positive and
    // MPC's cosine of it `-1 - 0i`.
    let double = 53;
    let cosine = Complex::from_real(Float::pi(double)).cosine(double);
    assert!(
        cosine.imaginary().is_zero() && cosine.imaginary().is_sign_negative(),
        "MPC's cos pi is -1 - 0i at 53 bits"
    );
    let minus_one = Number::pi(double)
        .cosine(AngleUnit::Radians)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for real in [&minus_two, &minus_one] {
        assert!(
            !real.imaginary().is_sign_negative(),
            "a real's zero imaginary part is the positive zero"
        );
    }
    let principal = Number::integer(PATH_PRECISION, -2)
        .root(4, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for radicand in [
        minus_two.clone(),
        minus_one.subtract(&Number::integer(double, 1)),
    ] {
        let fourth = radicand
            .root(4, &mut limitless())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            near(&fourth.real_component(), principal.real())
                && near(&fourth.imaginary_component(), principal.imaginary()),
            "the fourth root of -2 - 0i is that of -2, not its conjugate"
        );
    }
    let logarithm = minus_two
        .natural_logarithm()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        near(&logarithm.imaginary_component(), &Float::pi(PATH_PRECISION)),
        "ln(-2 - 0i) has the imaginary part +pi"
    );
}

#[test]
fn roots_are_bounded_principal_and_real_for_any_order() {
    let eight = Number::integer(PATH_PRECISION, 8);
    let mut search = Budget::new(Limits::search());
    assert_eq!(
        eight.root(200_000, &mut search).err(),
        Some(exhausted(text::ROOT_TOO_LARGE))
    );
    assert_eq!(
        eight.root(0, &mut limitless()).err(),
        Some(Error::mathematical(text::ZEROTH_ROOT))
    );
    let fourth = Number::integer(PATH_PRECISION, -16)
        .root(4, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let component = Float::from(2).square_root(PATH_PRECISION);
    assert!(
        near(&fourth.real_component(), &component)
            && near(&fourth.imaginary_component(), &component),
        "the principal fourth root of -16 is sqrt(2) + sqrt(2) i"
    );
    let order = 1i64 << 33;
    let tiny_root = eight
        .root(order, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let expected = Float::from(8).rounded(PATH_PRECISION).power(
        &Float::from(order)
            .rounded(PATH_PRECISION)
            .reciprocal(PATH_PRECISION),
        PATH_PRECISION,
    );
    assert!(near(&tiny_root, &expected));
    let negative_root = eight
        .negate()
        .root(order + 1, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(negative_root.is_negative(), "an odd root keeps the sign");
    let halved = Number::integer(PATH_PRECISION, 9)
        .power(&inexact(0.5), &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        halved.to_integer(),
        3,
        "a power of one half is a square root"
    );
    let three_halves = Number::integer(PATH_PRECISION, 4)
        .power(&inexact(1.5), &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        near(&three_halves, &Float::from(8)),
        "a power whose reciprocal is no integer is no root"
    );
}

#[test]
fn powers_beyond_exact_arithmetic_overflow_or_underflow() {
    let two = Number::integer(PATH_PRECISION, 2);
    let huge = Number::unsigned(PATH_PRECISION, 1 << 33);
    assert_eq!(
        two.power(&huge, &mut limitless()).err(),
        Some(Error::mathematical(text::OVERFLOW)),
        "an exponent beyond 32 bits is no exact power"
    );
    assert_eq!(
        two.power_integer(-2_000_000_000, &mut limitless()).err(),
        Some(Error::mathematical(text::UNDERFLOW))
    );
}

#[test]
fn logarithms_to_the_base_zero_or_one_are_undefined() {
    let ten = Number::integer(PATH_PRECISION, 10);
    for base in [0, 1] {
        assert_eq!(
            ten.logarithm(&Number::integer(PATH_PRECISION, base), &mut interactive())
                .err(),
            Some(Error::mathematical(text::LOGARITHM_BASE))
        );
    }
}

#[test]
fn a_modulus_rounded_to_the_wrong_side_takes_the_divisors_sign() {
    let dividend = Number::of_real(Float::from(6).rounded(8));
    let divisor = Number::of_real(Float::from(23).rounded(8).quotient(&Float::from(256), 8));
    let remainder = dividend
        .modulus(&divisor)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        remainder.real(),
        &Float::from(15).rounded(8).quotient(&Float::from(256), 8),
        "at eight bits the quotient rounds up to 67 and the remainder below zero is moved up"
    );
}

#[test]
fn the_system_seeds_a_stream_of_the_unit_interval() {
    let mut stream = RandomStream::from_system().expect("the kernel's randomness");
    let draws: Vec<f64> = (0..8).map(|_| stream.next_unit()).collect();
    assert!(draws.iter().all(|draw| (0.0..1.0).contains(draw)));
    assert!(
        draws
            .windows(2)
            .any(|pair| (pair[0] - pair[1]).abs() > f64::EPSILON)
    );
    // Two streams seeded from the system are two: each its own 256 bits.
    let mut other = RandomStream::from_system().expect("the kernel's randomness");
    assert_ne!(
        (0..4)
            .map(|_| other.next_unit().to_bits())
            .collect::<Vec<_>>(),
        (0..4)
            .map(|_| stream.next_unit().to_bits())
            .collect::<Vec<_>>()
    );
}

#[test]
fn bit_operations_refuse_what_does_not_fit_the_word() {
    let wide = Number::integer(PATH_PRECISION, 300);
    let one = Number::integer(PATH_PRECISION, 1);
    assert!(wide.is_overflow(8, false));
    assert_eq!(
        wide.nand(&one, 8, &mut limitless()).err(),
        Some(Error::mathematical(text::WORD_OVERFLOW))
    );
    assert_eq!(
        one.negate().twos_complement(8, &mut limitless()).err(),
        Some(Error::mathematical(text::TWOS_COMPLEMENT_NATURAL))
    );
    let fraction = Number::fraction(PATH_PRECISION, 3, 2);
    assert_eq!(
        fraction.shift_left(&one, 8).err(),
        Some(Error::mathematical(text::SHIFT_INTEGER))
    );
    assert_eq!(
        wide.shift_left(&one, 8).err(),
        Some(Error::mathematical(text::WORD_OVERFLOW))
    );
    assert_eq!(
        one.shift_left(&one, 0).err(),
        Some(Error::mathematical(text::WORD_OVERFLOW))
    );
    assert_eq!(
        fraction.swap_endianness(16).err(),
        Some(Error::mathematical(text::SWAP_ENDIANNESS_INTEGER))
    );
    assert_eq!(
        wide.swap_endianness(8).err(),
        Some(Error::mathematical(text::WORD_OVERFLOW))
    );
}

#[test]
fn byte_swaps_of_negative_integers_keep_the_words_sign_bit() {
    let swapped = |value: i64, word_size: u32| {
        Number::integer(PATH_PRECISION, value)
            .swap_endianness(word_size)
            .map_or(0, |number| number.to_integer())
    };
    assert_eq!(swapped(-2, 16), -257, "0xFFFE becomes 0xFEFF, negative");
    assert_eq!(swapped(-256, 16), 255, "0xFF00 becomes 0x00FF, positive");
    assert_eq!(swapped(-2, 64), -72_057_594_037_927_937);
}

#[test]
fn signs_and_combinatorics_beyond_exact_arithmetic() {
    let complex = Number::gaussian(PATH_PRECISION, 3, 4);
    let sign = complex.signum();
    assert!(
        near(
            &sign.real_component(),
            &Float::from(0.6).rounded(PATH_PRECISION)
        ) && near(
            &sign.imaginary_component(),
            &Float::from(0.8).rounded(PATH_PRECISION)
        )
    );
    let mut search = Budget::new(Limits::search());
    assert_eq!(
        Number::integer(PATH_PRECISION, 20_000)
            .permutation(&Number::integer(PATH_PRECISION, 2), &mut search)
            .err(),
        Some(exhausted(text::PERMUTATION_TOO_LARGE))
    );
    let total = Number::integer(COMBINATORIAL_PRECISION, 1_000_000);
    let chosen = Number::integer(COMBINATORIAL_PRECISION, 300_000);
    let binomial = Integer::from(1_000_000u32)
        .binomial(300_000)
        .unwrap_or_default();
    let combination = total
        .combination(&chosen, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(near(
        &combination,
        &Float::with_integer(PATH_PRECISION, &binomial)
    ));
    let beyond = Number::integer(COMBINATORIAL_PRECISION, (1 << 21) + 1);
    let taken = Number::integer(COMBINATORIAL_PRECISION, 1 << 18);
    let coefficient = Integer::from((1u32 << 21) + 1)
        .binomial(1 << 18)
        .unwrap_or_default();
    let combination_beyond = beyond
        .combination(&taken, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        near(
            &combination_beyond,
            &Float::with_integer(PATH_PRECISION, &coefficient)
        ),
        "operands beyond the exact factorials' bound take MPFR's log-gamma"
    );
    let ordered = &binomial * Integer::factorial(300_000).unwrap_or_default();
    let permutation = total
        .permutation(&chosen, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(near(
        &permutation,
        &Float::with_integer(PATH_PRECISION, &ordered)
    ));
}

#[test]
fn modular_powers_are_bounded_floored_and_defined_for_fractions() {
    let three = Number::integer(PATH_PRECISION, 3);
    let mut search = Budget::new(Limits::search());
    assert_eq!(
        three
            .modular_exponentiation(
                &Number::integer(PATH_PRECISION, 2_000_000),
                &Number::integer(PATH_PRECISION, 7),
                &mut search
            )
            .err(),
        Some(exhausted(text::MODULAR_EXPONENT_TOO_LARGE))
    );
    let floored = three
        .modular_exponentiation(
            &Number::integer(PATH_PRECISION, 1),
            &Number::integer(PATH_PRECISION, -5),
            &mut limitless(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(floored.to_integer(), -2, "3 mod -5 has the modulus' sign");
    let seven = Number::integer(PATH_PRECISION, 7);
    let squared = Number::fraction(PATH_PRECISION, 5, 2)
        .modular_exponentiation(
            &Number::integer(PATH_PRECISION, 2),
            &seven,
            &mut limitless(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        near(&squared, &Float::from(6.25)),
        "an even exponent squares before it multiplies"
    );
    let fraction = Number::fraction(PATH_PRECISION, 5, 2)
        .modular_exponentiation(&three, &seven, &mut limitless())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        near(&fraction, &Float::from(1.625)),
        "2.5^3 = 15.625, and 15.625 mod 7 = 1.625"
    );
    let inverse = Number::fraction(PATH_PRECISION, 5, 2)
        .modular_exponentiation(
            &Number::integer(PATH_PRECISION, -1),
            &seven,
            &mut limitless(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(near(&inverse, &Float::from(0.4).rounded(PATH_PRECISION)));
}

#[test]
fn factorisation_splits_large_semiprimes_and_keeps_the_sign() {
    let factors = |value: i64| {
        Number::integer(PATH_PRECISION, value)
            .factorise(&mut limitless())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .iter()
            .map(Number::to_integer)
            .collect::<Vec<i64>>()
    };
    assert_eq!(factors(1_000_003 * 1_000_033), [1_000_003, 1_000_033]);
    assert_eq!(
        factors(4099 * 4129),
        [4099, 4129],
        "x^2 + 1 meets both factors at once here; x^2 + 2 splits it"
    );
    assert_eq!(factors(-12), [-2, 2, 3]);
    assert_eq!(factors(-1), [-1]);
}

/// Verifies: REQ-NUM-11. Technique: partition. Oracle: specification.
#[test]
fn rare_literal_forms_are_read_or_refused() {
    assert_eq!(literal::hexadecimal_digit('\u{ff41}'), Some(10));
    assert_eq!(literal::hexadecimal_digit('\u{ff26}'), Some(15));
    let read =
        |text: &str| literal::read(text, 10, PATH_PRECISION).map(|number| number.to_integer());
    assert_eq!(read("+12"), Ok(12));
    assert_eq!(read("12\u{2081}\u{2087}"), Err(literal::Malformed));
    assert_eq!(read("12\u{2080}"), Err(literal::Malformed));
    assert_eq!(read("1\u{bd}2"), Err(literal::Malformed));
    assert_eq!(read("1\u{b0}2'3\"4"), Err(literal::Malformed));
}

#[test]
fn inverse_trigonometry_of_complex_and_out_of_domain_values() {
    let two = Number::integer(PATH_PRECISION, 2);
    assert_eq!(
        two.inverse_sine(AngleUnit::Degrees).err(),
        Some(Error::mathematical(text::INVERSE_SINE_DOMAIN))
    );
    assert_eq!(
        two.inverse_cosine(AngleUnit::Degrees).err(),
        Some(Error::mathematical(text::INVERSE_COSINE_DOMAIN))
    );
    for imaginary in [1, -1] {
        assert_eq!(
            Number::gaussian(PATH_PRECISION, 0, imaginary)
                .inverse_tangent(AngleUnit::Radians)
                .err(),
            Some(Error::mathematical(text::INVERSE_TANGENT_DOMAIN))
        );
    }
    let complex = Number::gaussian(PATH_PRECISION, 0, 1)
        .inverse_sine(AngleUnit::Degrees)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let expected = Float::from(2)
        .square_root(PATH_PRECISION)
        .sum(&Float::from(1), PATH_PRECISION);
    assert!(
        complex.real().is_zero()
            && near(
                &complex.imaginary_component(),
                &expected.natural_logarithm(PATH_PRECISION)
            ),
        "asin(i) = i ln(1 + sqrt(2)), left in radians"
    );
}

/// The refusal of an operand too large for one call.
fn operand_refusal() -> Error {
    exhausted(text::OPERAND_TOO_LARGE)
}

/// A budget of the program's interactive bounds.
fn interactive() -> Budget {
    Budget::new(Limits::interactive())
}

#[test]
fn integers_beyond_the_budgets_bits_are_refused_before_gmp_works_on_them() {
    let huge = Number::of_rational(
        PATH_PRECISION,
        Rational::from(Integer::from(1).shifted_left(9000).unwrap_or_default()),
    );
    let seven = Number::integer(PATH_PRECISION, 7);
    assert_eq!(
        huge.modular_exponentiation(&seven, &seven, &mut interactive())
            .err(),
        Some(operand_refusal())
    );
    assert_eq!(
        seven
            .modular_exponentiation(&huge, &seven, &mut interactive())
            .err(),
        Some(operand_refusal())
    );
    assert_eq!(
        seven
            .modular_exponentiation(&seven, &huge, &mut interactive())
            .err(),
        Some(operand_refusal())
    );
    let pair = [huge.clone(), seven.clone()];
    assert_eq!(
        Number::greatest_common_divisor(&pair, &mut interactive()).err(),
        Some(operand_refusal())
    );
    assert_eq!(
        Number::least_common_multiple(&pair, &mut interactive()).err(),
        Some(operand_refusal())
    );
    assert_eq!(
        huge.and(&seven, &mut interactive()).err(),
        Some(operand_refusal())
    );
    assert_eq!(
        seven.or(&huge, &mut interactive()).err(),
        Some(operand_refusal())
    );
    assert_eq!(
        huge.combination(&seven, &mut interactive()).err(),
        Some(operand_refusal())
    );
    assert_eq!(
        huge.factorise(&mut interactive()).err(),
        Some(operand_refusal())
    );
    let within = Number::of_rational(
        PATH_PRECISION,
        Rational::from(Integer::from(1).shifted_left(8000).unwrap_or_default()),
    );
    assert_eq!(
        within
            .modular_exponentiation(&seven, &seven, &mut interactive())
            .map(|residue| residue.to_integer())
            .ok(),
        Some(4),
        "2^8000 = 2^(3 \u{d7} 2666 + 2), and 2^3 is 1 modulo 7"
    );
}

#[test]
fn a_factorisation_takes_multiplicities_at_once_and_bounds_what_is_written() {
    let power = Number::of_rational(
        PATH_PRECISION,
        Rational::from(Integer::from(1).shifted_left(8000).unwrap_or_default()),
    );
    let factors = power
        .factorise(&mut interactive())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(factors.len(), 8000);
    assert!(factors.iter().all(|factor| factor.to_integer() == 2));
    let mut search = Budget::new(Limits::search());
    let thousand = Number::of_rational(
        PATH_PRECISION,
        Rational::from(Integer::from(1).shifted_left(1000).unwrap_or_default()),
    );
    assert_eq!(
        thousand.factorise(&mut search).err(),
        Some(exhausted(text::RESULT_TOO_LARGE)),
        "a thousand factors of two are 2000 characters, beyond the search's 256 digits"
    );
    let square = Number::of_rational(PATH_PRECISION, Rational::from(1_000_003i64 * 1_000_003));
    let factors: Vec<i64> = square
        .factorise(&mut interactive())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .iter()
        .map(Number::to_integer)
        .collect();
    assert_eq!(
        factors,
        [1_000_003, 1_000_003],
        "the square of a prime beyond trial division, split by rho into the prime twice"
    );
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut stopped = Budget::new(Limits::interactive()).cancelled_by(cancelled);
    assert_eq!(
        power.factorise(&mut stopped).err().map(|error| error.kind),
        Some(Kind::TimedOut)
    );
}

#[test]
fn complex_angles_beyond_the_precision_are_refused() {
    let beyond = Float::power_of_two(PATH_PRECISION, 100);
    let far = Number::of_complex(Complex::with_rounded_parts(
        PATH_PRECISION,
        &beyond,
        &Float::from(1),
    ));
    for unit in [AngleUnit::Radians, AngleUnit::Degrees] {
        assert_eq!(far.sine(unit).err(), Some(operand_refusal()));
        assert_eq!(far.cosine(unit).err(), Some(operand_refusal()));
        assert_eq!(far.tangent(unit).err(), Some(operand_refusal()));
    }
    let turning = Number::of_complex(Complex::with_rounded_parts(
        PATH_PRECISION,
        &Float::from(1),
        &beyond,
    ));
    assert_eq!(turning.hyperbolic_sine().err(), Some(operand_refusal()));
    assert_eq!(turning.hyperbolic_cosine().err(), Some(operand_refusal()));
    assert_eq!(turning.hyperbolic_tangent().err(), Some(operand_refusal()));
    let two = Number::integer(PATH_PRECISION, 2);
    assert_eq!(
        two.power(&turning, &mut limitless()).err(),
        Some(operand_refusal())
    );
    assert_eq!(
        Number::integer(PATH_PRECISION, -2)
            .power(&Number::of_real(beyond.clone()), &mut limitless())
            .err(),
        Some(operand_refusal()),
        "a negative base turns by \u{3c0} times the exponent"
    );
    let near = Float::power_of_two(PATH_PRECISION, 60);
    let within = Number::of_complex(Complex::with_rounded_parts(
        PATH_PRECISION,
        &near,
        &Float::from(1),
    ));
    assert!(within.sine(AngleUnit::Radians).is_ok());
    let turning_within = Number::of_complex(Complex::with_rounded_parts(
        PATH_PRECISION,
        &Float::from(1),
        &near,
    ));
    assert!(turning_within.hyperbolic_cosine().is_ok());
    assert!(two.power(&turning_within, &mut limitless()).is_ok());
}

#[test]
fn integral_powers_beyond_64_bits_are_exact_powers_not_saturated_ones() {
    let beyond = Integer::from(10).power(30).unwrap_or_default();
    let one = Number::integer(PATH_PRECISION, 1);
    assert_eq!(
        one.power_integral(&beyond, &mut limitless())
            .map(|power| power.to_integer())
            .ok(),
        Some(1)
    );
    assert_eq!(
        Number::integer(PATH_PRECISION, 2)
            .power_integral(&-&beyond, &mut limitless())
            .err(),
        Some(Error::mathematical(text::UNDERFLOW))
    );
    assert_eq!(
        one.power_integral(&beyond, &mut interactive()).err(),
        Some(exhausted(text::EXPONENT_TOO_LARGE))
    );
    assert_eq!(
        Number::integer(PATH_PRECISION, 3)
            .power_integral(&Integer::from(4), &mut interactive())
            .map(|power| power.to_integer())
            .ok(),
        Some(81)
    );
}

#[test]
fn a_reciprocal_exponent_beyond_the_roots_is_a_power() {
    let precision = 200;
    let exponent = Number::of_real(Float::power_of_two(precision, -70));
    let found = Number::integer(precision, 2)
        .power(&exponent, &mut interactive())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let excess = found.real().difference(&Float::from(1), precision);
    let expected = Float::power_of_two(precision, -70)
        .product(&Float::from(2).natural_logarithm(precision), precision);
    let ratio = excess.quotient(&expected, precision);
    assert!(
        ratio
            .difference(&Float::from(1), precision)
            .absolute(precision)
            < Float::power_of_two(precision, -60),
        "2^(2^-70) - 1 is 2^-70 ln 2, where a root of the saturated degree 2^63 - 1 gave 2^-63 ln 2"
    );
    let huge_degree = Number::of_real(Float::power_of_two(precision, -40));
    let root_beyond_bound = Number::integer(precision, 8)
        .power(&huge_degree, &mut interactive())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        root_beyond_bound.real() > &Float::from(1),
        "a degree of 2^40, beyond the interactive root bound, is a power and no refusal"
    );
}

#[test]
fn precisions_are_brought_within_what_mpfr_and_the_settings_take() {
    assert_eq!(Number::integer(0, 5).precision(), 1);
    assert_eq!(Number::gaussian(0, 1, 2).precision(), 1);
    assert_eq!(Number::fraction(0, 1, 3).precision(), 1);
    assert_eq!(Number::fraction(0, 1, 0).precision(), 1);
    assert_eq!(Number::euler(0).precision(), 1);
    assert_eq!(Number::tau(0).precision(), 1);
    assert_eq!(Number::imaginary_unit(0).precision(), 1);
    assert_eq!(Number::double(0, 1.5).precision(), 1);
    assert_eq!(Number::single(0, 1.5).precision(), 1);
    assert_eq!(Number::pi(u32::MAX).precision(), MAXIMUM_PRECISION);
    assert_eq!(Number::unsigned(u32::MAX, 3).precision(), MAXIMUM_PRECISION);
}

/// Verifies: REQ-NUM-11, REQ-NUM-8. Technique: boundary. Oracle: reference.
///
/// A million digits -- of a superscript, of a subscript and of a literal in
/// base 16 -- are read whole, as GMP's own reader reads the same digits,
/// and within two seconds of the test's own time, as GMP's subquadratic
/// multiplication carries them: one digit after another, each a
/// multiplication of the whole so far, took tens of seconds for a pasted
/// million, in a loop no cancel reaches.
#[test]
fn a_million_digits_are_read_whole_within_a_moment() {
    const DIGITS: usize = 1_000_000;
    // The claim: each reading takes less of the test's own time.
    const A_MOMENT: Duration = Duration::from_secs(2);
    let decimal: String = "1234567890".repeat(DIGITS / 10);
    let expected = Integer::read(&decimal, 10).unwrap_or_default();
    let superscripts: String = decimal
        .chars()
        .map(|digit| match digit {
            '1' => '\u{b9}',
            '2' => '\u{b2}',
            '3' => '\u{b3}',
            other => {
                char::from_u32(0x2070 + other.to_digit(10).unwrap_or_default()).unwrap_or_default()
            }
        })
        .collect();
    let (superscript, took) =
        atomos_testkit::own_time::own_time(|| literal::superscript_value(&superscripts));
    assert_eq!(superscript, expected);
    assert!(
        took < A_MOMENT,
        "a million superscript digits took {took:?}"
    );
    let subscripts: String = decimal
        .chars()
        .map(|digit| {
            char::from_u32(0x2080 + digit.to_digit(10).unwrap_or_default()).unwrap_or_default()
        })
        .collect();
    let (subscript, took) =
        atomos_testkit::own_time::own_time(|| literal::subscript_value(&subscripts));
    assert_eq!(subscript, Some(expected));
    assert!(took < A_MOMENT, "a million subscript digits took {took:?}");
    let hexadecimal = format!("{}.{}", "f0e1d2c3b4".repeat(DIGITS / 20), "a5".repeat(8));
    let (read, took) =
        atomos_testkit::own_time::own_time(|| literal::read(&hexadecimal, 16, PATH_PRECISION));
    let whole = Integer::read(&"f0e1d2c3b4".repeat(DIGITS / 20), 16).unwrap_or_default();
    let fraction = Rational::fraction(
        Integer::read(&"a5".repeat(8), 16).unwrap_or_default(),
        Integer::power_of_two(64),
    );
    let mut expected = Rational::from(whole);
    expected += fraction;
    assert_eq!(
        read.unwrap_or_else(|_| panic!("half a million hexadecimal digits are a number"))
            .exact(),
        Some(&expected)
    );
    assert!(
        took < A_MOMENT,
        "half a million hexadecimal digits took {took:?}"
    );
}

/// Verifies: REQ-NUM-11. Technique: boundary. Oracle: exact arithmetic.
///
/// A literal's digits, however many -- a hundred thousand of them, a
/// thousand after the point, forty subscript nines beyond any machine
/// integer -- are read whole into the exact value, never cut or taken as
/// zero.
#[test]
fn long_literals_are_read_whole_and_exactly() {
    let digits = format!("1{}", "0".repeat(99_999));
    let read = literal::read(&digits, 10, PATH_PRECISION)
        .unwrap_or_else(|_| panic!("a hundred thousand digits are a number"));
    assert_eq!(
        read.exact(),
        Some(&Rational::from(
            Integer::from(10).power(99_999).unwrap_or_default()
        ))
    );
    let thirds = format!("0.{}", "3".repeat(1000));
    let read = literal::read(&thirds, 10, PATH_PRECISION)
        .unwrap_or_else(|_| panic!("a thousand fraction digits are a number"));
    let expected =
        (Integer::from(10).power(1000).unwrap_or_default() - Integer::from(1)) / Integer::from(3);
    assert_eq!(
        read.exact(),
        Some(&Rational::fraction(
            expected,
            Integer::from(10).power(1000).unwrap_or_default()
        ))
    );
    assert!(read.is_float(), "written with a radix point");
    let negative = literal::read("-1\u{bd}", 10, PATH_PRECISION)
        .unwrap_or_else(|_| panic!("a negative mixed fraction is a number"));
    assert_eq!(
        negative.exact(),
        Some(&Rational::fraction(-3, 2)),
        "the sign holds for a vulgar fraction too, which upstream dropped"
    );
    let hexadecimal = literal::read("-FF.8", 16, PATH_PRECISION)
        .unwrap_or_else(|_| panic!("a hexadecimal fraction is a number"));
    assert_eq!(hexadecimal.exact(), Some(&Rational::fraction(-511, 2)));
    assert_eq!(
        literal::subscript_value("\u{2081}\u{2080}").map(|value| value.to_u32()),
        Some(Some(10))
    );
    assert_eq!(literal::subscript_value("1"), None);
    assert_eq!(
        literal::subscript_value(&"\u{2089}".repeat(40)),
        Some(Integer::from(10).power(40).unwrap_or_default() - Integer::from(1))
    );
    assert_eq!(literal::superscript_value("\u{207b}\u{b2}"), -2);
    assert_eq!(
        literal::superscript_value("2"),
        0,
        "upstream's zero for no digits"
    );
}
