// SPDX-License-Identifier: GPL-3.0-or-later

//! The logarithm to a base held to exact arithmetic and to an oracle
//! independent of MPFR: exact where the logarithm is rational -- every
//! exact power of a base, which upstream's quotient of two natural
//! logarithms missed (GNOME Calculator 51.1 answers 26 for
//! `floor(log(3^27;3))`) -- and correctly rounded where it is not, the
//! expected values written by mpmath 1.3.0 at 64 guard bits and rounded
//! once (the porting specification, 13.1).

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::error::Error;
use atomos_calculator_model::error::Kind;
use atomos_calculator_model::financial;
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{DEFAULT_PRECISION, Number};
use atomos_calculator_model::text;
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_multiprecision::{Complex, Float, Integer, Rational};

/// An interactive budget.
fn fresh_budget() -> Budget {
    Budget::new(Limits::interactive())
}

/// Two fractions, `numerator / denominator` each, and what the case
/// expects of them.
type Case<T> = ((i64, i64), (i64, i64), T);

/// An exact rational number at a precision.
fn exact(precision: u32, numerator: i64, denominator: i64) -> Number {
    Number::of_rational(precision, Rational::fraction(numerator, denominator))
}

/// `base^exponent`, exact.
fn exact_power(precision: u32, base: u32, exponent: u32) -> Number {
    let power = Integer::from(base).power(exponent).unwrap_or_default();
    Number::of_rational(precision, Rational::from(power))
}

/// The logarithm of `x` to `base` within an interactive budget.
fn logarithm(x: &Number, base: &Number) -> Number {
    x.logarithm(base, &mut fresh_budget())
        .unwrap_or_else(|error| panic!("log({x:?}; {base:?}): {}", atomos_error::said(&error)))
}

/// What an expression evaluates to, as an integer where it is one.
fn integer_result(expression: &str) -> Option<i64> {
    let variables = Variables::new();
    let functions = Functions::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings::default(),
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let evaluation =
        equation::evaluate(expression, &environment, None, &mut fresh_budget()).ok()?;
    evaluation
        .value
        .is_integer()
        .then(|| evaluation.value.to_integer())
}

/// Verifies: REQ-NUM-7. Technique: boundary, exhaustive. Oracle: specification.
///
/// Every exact power `b^k` of the bases 2, 3, 10 and 16, `k` from 2 to 39,
/// at 53 to 4,096 bits: the 1,064 cases of which upstream's quotient missed
/// `k` in 171 and fell below it in 119. The logarithm is `k`, exactly.
#[test]
fn every_exact_power_of_a_base_has_its_exponent_as_its_exact_logarithm() {
    let mut wrong = Vec::new();
    for precision in [53, 64, 100, 256, 1000, 2000, 4096] {
        for base in [2u32, 3, 10, 16] {
            for exponent in 2u32..40 {
                let found = logarithm(
                    &exact_power(precision, base, exponent),
                    &exact_power(precision, base, 1),
                );
                let expected = Rational::from(i64::from(exponent));
                if found.exact() != Some(&expected) || *found.real() != Float::from(exponent) {
                    wrong.push(format!(
                        "log({base}^{exponent}; {base}) at {precision} bits: {found:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Verifies: REQ-NUM-7. Technique: partition, boundary. Oracle: specification.
///
/// A logarithm that is a fraction is that fraction, exactly, for each sign
/// of the exponent and each side of one of the argument and the base, and
/// at one bit too, where the float of 3/2 is a tie that no loop of
/// approximations could decide.
#[test]
fn a_rational_logarithm_is_its_exact_fraction() {
    let cases: [Case<(i64, i64)>; 12] = [
        ((8, 1), (4, 1), (3, 2)),
        ((2, 1), (16, 1), (1, 4)),
        ((32, 1), (16, 1), (5, 4)),
        ((1, 8), (4, 1), (-3, 2)),
        ((1, 9), (1, 3), (2, 1)),
        ((27, 8), (9, 4), (3, 2)),
        ((729, 8), (81, 4), (3, 2)),
        ((1, 1), (7, 1), (0, 1)),
        ((1, 1024), (2, 1), (-10, 1)),
        ((12, 1), (144, 1), (1, 2)),
        ((1, 9), (3, 1), (-2, 1)),
        ((4, 9), (3, 2), (-2, 1)),
    ];
    for precision in [1, 2, 53, 2000] {
        for ((x, x_below), (base, base_below), (p, q)) in cases {
            let found = logarithm(
                &exact(precision, x, x_below),
                &exact(precision, base, base_below),
            );
            let expected = Rational::fraction(p, q);
            assert_eq!(
                found.exact(),
                Some(&expected),
                "log({x}/{x_below}; {base}/{base_below}) at {precision} bits"
            );
            assert_eq!(
                found.real().to_hexadecimal(),
                Float::with_rational(precision, &expected).to_hexadecimal()
            );
        }
    }
}

/// Verifies: REQ-NUM-7. Technique: boundary. Oracle: specification.
///
/// A float that is an exact power -- a value no exact rational came with --
/// has its rational logarithm rounded once and claims no exact rational:
/// `log(8; 4)` is 3/2, which at one bit is the tie between 1 and 2 and
/// rounds to the even 2.
#[test]
fn the_logarithm_of_a_float_that_is_an_exact_power_is_its_exponent_rounded_once() {
    for (precision, expected) in [(1, "2@0"), (2, "1.8@0"), (53, "1.8000000000000@0")] {
        let x = Number::of_real(Float::from(8u32).rounded(precision));
        let base = Number::of_real(Float::from(4u32).rounded(precision));
        let found = logarithm(&x, &base);
        assert_eq!(found.exact(), None);
        assert_eq!(found.real().to_hexadecimal(), expected, "{precision} bits");
        assert!(!found.is_complex());
    }
}

/// Verifies: REQ-NUM-7. Technique: boundary, exhaustive. Oracle: specification.
///
/// `floor(log(2^k; 2))` is `k` for every `k` up to 4,096 at the program's
/// precision; upstream's `log(2^29; 2)` was below 29 there.
#[test]
fn the_floor_of_the_binary_logarithm_of_two_to_the_k_is_k() {
    let two = exact(DEFAULT_PRECISION, 2, 1);
    for exponent in 1u32..=4096 {
        let found = logarithm(&exact_power(DEFAULT_PRECISION, 2, exponent), &two)
            .floor()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(found.to_integer(), i64::from(exponent), "2^{exponent}");
    }
}

/// Verifies: REQ-NUM-7. Technique: boundary. Oracle: specification.
///
/// The expressions where GNOME Calculator 51.1's `--solve` gives a floor
/// one below the exponent (26, 38 and 30) and the one where the port's
/// quotient did (28), through the language: each floor is the exponent.
#[test]
fn the_floors_of_exact_powers_upstream_got_wrong_are_their_exponents() {
    for (expression, expected) in [
        ("floor(log(3^27;3))", 27),
        ("floor(log(3^39;3))", 39),
        ("floor(log(10^31;10))", 31),
        ("floor(log(536870912;2))", 29),
        ("floor(log\u{2082}(536870912))", 29),
        ("log(1000)", 3),
    ] {
        assert_eq!(integer_result(expression), Some(expected), "{expression}");
    }
}

/// Verifies: REQ-NUM-7. Technique: partition. Oracle: reference.
///
/// A logarithm that is not rational is correctly rounded: to a base other
/// than 2 and 10 (Ziv's loop), to 2 and 10 (MPFR's own), of a fraction to
/// a fraction. The expected texts are mpmath 1.3.0's value at 64 guard bits
/// rounded once to the precision, nearest and ties to even.
#[test]
fn an_irrational_logarithm_is_correctly_rounded() {
    let cases: [(Case<u32>, &str); 6] = [
        (((10, 1), (3, 1), 53), "2.188d1df2a6f82@0"),
        (
            ((10, 1), (3, 1), 200),
            "2.188d1df2a6f82f93607b4c211c2de1c6aad79d3aa41a6d58e0@0",
        ),
        (((2, 1), (10, 1), 53), "4.d104d427de7fc@-1"),
        (((3, 1), (2, 1), 64), "1.95c01a39fbd687a0@0"),
        (((1, 3), (7, 2), 113), "-e.07fe3b9277adb2d74d04af6d6418@-1"),
        (((7, 1), (5, 1), 2000), LOG_7_TO_BASE_5),
    ];
    for (((x, x_below), (base, base_below), precision), expected) in cases {
        let found = logarithm(
            &exact(precision, x, x_below),
            &exact(precision, base, base_below),
        );
        assert_eq!(found.exact(), None);
        assert_eq!(
            found.real().to_hexadecimal(),
            expected,
            "log({x}/{x_below}; {base}/{base_below}) at {precision} bits"
        );
        assert_eq!(found.precision(), precision);
    }
}

/// Verifies: REQ-NUM-7. Technique: boundary. Oracle: reference.
///
/// An operand is its exact rational where its float does not hold it:
/// `1 + 10^-30` is one as a float of 53 bits, yet its logarithm to the
/// base 3 is near `9.1 * 10^-31`, correctly rounded; and the base 10 at two
/// bits, whose float is 8, is ten for a complex argument too --
/// `log(2 + 3i)` there is `0.5 + 0.375i`, where the base 8 gave
/// `0.5 + 0.5i`. The expected texts are mpmath's, as above.
#[test]
fn an_operand_its_float_does_not_hold_is_taken_as_its_exact_rational() {
    let power = Integer::from(10).power(30).unwrap_or_default();
    let near_one = Number::of_rational(
        53,
        Rational::fraction(&power + Integer::from(1), power.clone()),
    );
    let found = logarithm(&near_one, &exact(53, 3, 1));
    assert_eq!(found.exact(), None);
    assert_eq!(found.real().to_hexadecimal(), "1.2763b768038ac@-25");
    let found = logarithm(&Number::gaussian(2, 2, 3), &exact(2, 10, 1));
    assert_eq!(found.real().to_hexadecimal(), "8.0@-1");
    assert_eq!(found.imaginary().to_hexadecimal(), "6.0@-1");
}

/// Verifies: REQ-NUM-7. Technique: boundary. Oracle: reference.
///
/// An exact operand nearer one than any working precision sees is taken
/// as `ln(1 + (x - 1))` of `x - 1`, never as the logarithm of `x` rounded,
/// which is zero: `log(1 + 2^-2000000; 3)` within its first round, and
/// `log(1 + 2^-7000; -3)` at 200 bits, a complex quotient whose parts are
/// both near `2^-7000`, not zero; and a base whose float is one but whose
/// exact rational is not, `1 + 10^-30`, is a base, not refused as one.
/// The expected texts are mpmath's, as above.
#[test]
fn an_exact_operand_near_one_keeps_every_digit_of_its_logarithm() {
    let near_one = |bits: u32, precision: u32| {
        let power = Integer::from(1).shifted_left(bits).unwrap_or_default();
        Number::of_rational(
            precision,
            Rational::fraction(&power + Integer::from(1), power.clone()),
        )
    };
    let found = logarithm(&near_one(2_000_000, 53), &exact(53, 3, 1));
    assert_eq!(found.real().to_hexadecimal(), "e.905701de60a98@-500001");
    let found = logarithm(&near_one(7000, 200), &exact(200, -3, 1));
    assert_eq!(
        found.real().to_hexadecimal(),
        "1.964187462c06539636a29d888050ef0435656e939d42c736d0@-1751"
    );
    assert_eq!(
        found.imaginary().to_hexadecimal(),
        "-4.89badc61835dce294041e29fceb8d86686ad92aa66b3498b50@-1751"
    );
    let power = Integer::from(10).power(30).unwrap_or_default();
    let base = Number::of_rational(
        53,
        Rational::fraction(&power + Integer::from(1), power.clone()),
    );
    assert_eq!(*base.real(), Float::from(1u32), "its float is one");
    let found = logarithm(&exact(53, 2, 1), &base);
    assert_eq!(found.real().to_hexadecimal(), "8.bfade8cec3c68@24");
    let one = Number::of_real(Float::from(1u32).rounded(53));
    assert_eq!(one.exact(), None, "a float one, no rational");
    assert_eq!(
        exact(53, 2, 1).logarithm(&one, &mut fresh_budget()).err(),
        Some(Error::mathematical(text::LOGARITHM_BASE)),
        "a base that is one is refused, exact or not"
    );
    assert_eq!(
        exact(53, 2, 1)
            .logarithm(&exact(53, 1, 1), &mut fresh_budget())
            .err(),
        Some(Error::mathematical(text::LOGARITHM_BASE))
    );
}

/// Verifies: REQ-NUM-7. Technique: partition. Oracle: reference.
///
/// A negative exact argument its float does not hold, to a negative base,
/// is the quotient of complex logarithms whose argument's is `ln|x| + \u{3c0}i`
/// of its exact rational: `log(-1/3; -3)` is
/// `(\u{3c0}^2 - ln^2 3 + 2\u{3c0} ln 3 i) / (ln^2 3 + \u{3c0}^2)`, mpmath's, as above.
#[test]
fn a_negative_exact_argument_to_a_negative_base_is_a_complex_quotient() {
    let found = logarithm(&exact(53, -1, 3), &exact(53, -3, 1));
    assert_eq!(found.real().to_hexadecimal(), "c.835d4922cb128@-1");
    assert_eq!(found.imaginary().to_hexadecimal(), "9.f894e010eadd0@-1");
}

/// Verifies: REQ-NUM-7. Technique: boundary. Oracle: reference.
///
/// A logarithm within `2^-302` above a midpoint of its precision takes
/// Ziv's loop round after round, until the working precision tells it from
/// the midpoint, and rounds it up: `log(x; 3)` of `x`, `3^(1 + 2^-53)`
/// rounded up to a multiple of `2^-300`, is `1 + 2^-53 + 6.4 * 10^-92`,
/// which at 53 bits is `1 + 2^-52`, where a loop that stopped early would
/// round to the even neighbour 1. `x` and the offset are mpmath's at 3,000
/// bits.
#[test]
fn a_logarithm_near_a_midpoint_takes_more_rounds_and_rounds_to_its_side() {
    let numerator = Integer::read(
        "6111107929003459004180017729309844628079874770460228675184298226272446403176493547491295875",
        10,
    )
    .unwrap_or_default();
    let below = Integer::from(1).shifted_left(300).unwrap_or_default();
    let x = Number::of_rational(53, Rational::fraction(numerator, below));
    let found = logarithm(&x, &exact(53, 3, 1));
    assert_eq!(found.real().to_hexadecimal(), "1.0000000000001@0");
}

/// Verifies: REQ-NUM-9. Technique: boundary. Oracle: specification.
///
/// Every round of the logarithm's loops is a step of the budget, so that a
/// budget that ends at any of them ends the logarithm there as a resource
/// limit: of `log(-10; 3)`, whose real part and imaginary part `\u{3c0} / ln 3`
/// each take Ziv's loop, a budget one step short of each count of steps it
/// takes is refused, and one of all its steps answers.
#[test]
fn a_budget_ending_at_any_round_of_the_logarithm_ends_it() {
    let x = exact(53, -10, 1);
    let base = exact(53, 3, 1);
    let mut counted = Budget::new(Limits {
        steps: 1_000_000,
        ..Limits::interactive()
    });
    let answer = x.logarithm(&base, &mut counted);
    assert!(answer.is_ok(), "{answer:?}");
    let steps = counted.steps();
    assert!(steps >= 3, "a check and a round of each part: {steps}");
    for short in 1..steps {
        let mut budget = Budget::new(Limits {
            steps: short,
            ..Limits::interactive()
        });
        assert_eq!(
            x.logarithm(&base, &mut budget)
                .err()
                .map(|error| error.kind),
            Some(Kind::ResourceLimit),
            "{short} of {steps} steps"
        );
    }
}

/// `log(7; 5)` at 2,000 bits, by mpmath as above.
const LOG_7_TO_BASE_5: &str = "1.35851594166852a8bcd6a6e43ff6295293cb290e5cff27010a7454c8bbc4057f6b2556c413d4a24fb31c015bf846bd6b0c8aa5063d373b4d7427839f38cb6ef13ac5533deb826c69dc98a03719b96a26782a817a46555ddcb25b97702707951246384274a322fd1167df14026cd4ef1a9946cb321ecfad6e7fc78f79ab6bfb06e376a09f119cf8a435c39871e4174446e21a5c937770f2e85b99544e1c4ed0d7ff54591ff515a7ccf2bc31d8486ef6cd57172b92eaedcb231f7a2142d38cc35be40280122d0441460ba38ef42b3c0bac02209810c834d0b54656877c9062b5976d164c1241a249c36e1f40c76cfbbdd285d72e2636235e268386@0";

/// Verifies: REQ-NUM-7. Technique: partition. Oracle: reference.
///
/// The logarithm of a negative real to a positive base has the real part
/// of its magnitude's -- exact 3/2 for `log(-8; 4)` -- and the imaginary
/// part `\u{3c0} / ln b`, correctly rounded (mpmath's, as above).
#[test]
fn the_logarithm_of_a_negative_real_has_the_imaginary_part_pi_over_ln_b() {
    for ((x, base), (real, imaginary)) in [
        ((-8, 4), ("1.8000000000000@0", "2.4424608b6bbd8@0")),
        ((-9, 3), ("2.0000000000000@0", "2.dc0ecd6d02c90@0")),
    ] {
        let found = logarithm(&exact(53, x, 1), &exact(53, base, 1));
        assert_eq!(found.exact(), None);
        assert_eq!(found.real().to_hexadecimal(), real, "log({x}; {base})");
        assert_eq!(
            found.imaginary().to_hexadecimal(),
            imaginary,
            "log({x}; {base})"
        );
    }
}

/// Verifies: REQ-NUM-7. Technique: partition. Oracle: specification.
///
/// A complex argument or base takes MPC's logarithms in the same loop,
/// which ends where a part is an exact zero no approximation decides:
/// `log(i; i)` and `log(-1; -1)` are one, their imaginary parts zero.
#[test]
fn a_complex_logarithm_ends_where_a_part_is_an_exact_zero() {
    let unit = Number::gaussian(DEFAULT_PRECISION, 0, 1);
    let minus_one = exact(DEFAULT_PRECISION, -1, 1);
    for (x, base) in [(&unit, &unit), (&minus_one, &minus_one)] {
        let found = logarithm(x, base);
        assert_eq!(*found.real(), Float::from(1u32), "{found:?}");
        assert!(found.imaginary().is_zero(), "{found:?}");
    }
    let tilted = Number::of_complex(Complex::with_rounded_parts(
        64,
        &Float::from(3u32),
        &Float::from(4u32),
    ));
    let found = logarithm(&tilted, &exact(64, 5, 1));
    assert_eq!(*found.real(), Float::from(1u32), "|3 + 4i| is 5: {found:?}");
    assert!(found.imaginary().is_finite() && !found.imaginary().is_zero());
}

/// Verifies: REQ-NUM-7. Technique: boundary. Oracle: specification.
///
/// The compounding term `ctrm` is the logarithm of the growth to the base
/// of one period's factor: a growth that is an exact power of it is that
/// exponent, exactly, at once.
#[test]
fn the_compounding_term_of_an_exact_power_is_its_exact_exponent() {
    let term = financial::compounding_term(
        &exact(DEFAULT_PRECISION, 1, 1),
        &exact(DEFAULT_PRECISION, 1024, 1),
        &exact(DEFAULT_PRECISION, 1, 1),
        &mut fresh_budget(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(term.exact(), Some(&Rational::from(10)));
    let period = financial::payment_period(
        &exact(DEFAULT_PRECISION, 1, 1),
        &exact(DEFAULT_PRECISION, 3, 1),
        &exact(DEFAULT_PRECISION, 1, 1),
        &mut fresh_budget(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(period.exact(), Some(&Rational::from(2)));
}
