// SPDX-License-Identifier: GPL-3.0-or-later

//! A rational's continued fraction, its best fraction within a bound and
//! the shape of its decimal expansion (`number::fraction`; roadmap M12.83,
//! the survey's "continued fractions, best fraction and recurring
//! decimals", Q-601), and the functions `cfrac`, `fromcfrac` and
//! `bestfrac` on them. GNOME Calculator had none of them, and no test to
//! port: each test names the requirement it verifies, its technique and its
//! oracle -- the definitions, an exhaustive search, and number theory
//! computed here another way than the module computes it.

mod common;

use atomos_calculator_model::budget::exhausted;
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::number::fraction::{
    self, Convergents, Expansion, Terms, decimal_expansion,
};
use atomos_calculator_model::number::{DEFAULT_PRECISION, EXACT_BITS, Number};
use atomos_calculator_model::text::{self, Text};
use atomos_multiprecision::{Float, Integer, Rational};
use proptest::prelude::*;

use common::{display_budget, exact};

/// The best fraction within a bound, the budget ample.
fn best(value: &Rational, bound: u64) -> Rational {
    fraction::best_within(value, &Integer::from(bound), &mut display_budget())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The best fraction within a bound by exhaustive search: for every
/// denominator up to the bound, the two numerators about the value, the
/// nearest of all, then the smaller denominator, then the numerator nearer
/// zero -- the order the module documents, found without its theory.
fn best_by_exhaustive_search(value: &Rational, bound: u64) -> Rational {
    let mut found: Option<(Rational, u64, Integer, Rational)> = None;
    for denominator in 1..=bound {
        let scaled = value * &Rational::from(denominator);
        let below = scaled.numerator() / scaled.denominator();
        let below = if scaled.numerator().is_negative() && Rational::from(below.clone()) != scaled {
            below - Integer::from(1)
        } else {
            below
        };
        for numerator in [below.clone(), below + Integer::from(1)] {
            let candidate = Rational::fraction(numerator.clone(), denominator);
            let gap = fraction::magnitude(&(&candidate - value));
            let key = (gap.clone(), denominator, numerator.clone().absolute());
            let better =
                found
                    .as_ref()
                    .is_none_or(|(kept, kept_denominator, kept_numerator, _)| {
                        key < (kept.clone(), *kept_denominator, kept_numerator.clone())
                    });
            if better {
                found = Some((gap, denominator, numerator.absolute(), candidate));
            }
        }
    }
    found.map_or_else(Rational::new, |(_, _, _, candidate)| candidate)
}

/// The multiplicative order of 10 modulo `modulus`, coprime to 10, by
/// Lagrange's theorem: the least divisor of Euler's totient of the modulus,
/// found by trial division, at which the power is one.
fn order_of_ten(modulus: u64) -> u32 {
    let mut totient = modulus;
    let mut rest = modulus;
    let mut prime = 2;
    while prime * prime <= rest {
        if rest.is_multiple_of(prime) {
            totient = totient / prime * (prime - 1);
            while rest.is_multiple_of(prime) {
                rest /= prime;
            }
        }
        prime += 1;
    }
    if rest > 1 {
        totient = totient / rest * (rest - 1);
    }
    let power = |exponent: u64| {
        Integer::from(10)
            .power_modulo(&Integer::from(exponent), &Integer::from(modulus))
            .unwrap_or_default()
    };
    (1..=totient)
        .filter(|divisor| totient.is_multiple_of(*divisor))
        .find(|divisor| power(*divisor) == 1)
        .and_then(|divisor| u32::try_from(divisor).ok())
        .unwrap_or(0)
}

/// The exponent of a prime in an integer.
fn multiplicity(mut value: u64, prime: u64) -> u64 {
    let mut count = 0;
    while value.is_multiple_of(prime) {
        value /= prime;
        count += 1;
    }
    count
}

/// A fraction of any sign, its numerator and denominator up to `i64`'s.
fn fraction_of_i64_parts() -> impl Strategy<Value = Rational> {
    (any::<i64>(), 1..i64::MAX)
        .prop_map(|(numerator, denominator)| Rational::fraction(numerator, denominator))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M12.83 (the continued fraction, exact for a rational).
    /// Technique: property, over every rational of `i64` parts. Oracle:
    /// the definition -- the first term is the floor of the value, every
    /// later term is positive, and the last convergent, folded from the
    /// terms, is the value exactly; each convergent is in lowest terms
    /// (its numerator and denominator are coprime).
    #[test]
    fn the_last_convergent_of_a_rational_s_continued_fraction_is_the_rational(
        value in fraction_of_i64_parts(),
    ) {
        let terms: Vec<Integer> = Terms::of(&value).collect();
        let floor = Rational::from(terms[0].clone());
        prop_assert!(floor <= value && value < &floor + &Rational::from(1));
        prop_assert!(terms[1..].iter().all(|term| *term >= 1));
        let mut convergents = Convergents::default();
        prop_assert_eq!(convergents.last(), None, "no convergent before a term");
        for term in &terms {
            convergents.push(term);
            let (numerator, denominator) = convergents.parts();
            prop_assert_eq!(
                numerator.greatest_common_divisor(denominator),
                Integer::from(1)
            );
        }
        prop_assert_eq!(convergents.last(), Some(value));
    }

    /// Verifies: M12.83 (the best fraction within a bound). Technique:
    /// property, over rationals and every bound up to 1,000. Oracle:
    /// exhaustive search over every denominator within the bound
    /// ([`best_by_exhaustive_search`]), with the documented order among fractions as near.
    #[test]
    fn the_best_fraction_is_the_nearest_of_all_within_the_bound(
        numerator in -1_000_000_000i64..1_000_000_000,
        denominator in 1i64..1_000_000_000,
        bound in 1u64..=1000,
    ) {
        let value = Rational::fraction(numerator, denominator);
        prop_assert_eq!(best(&value, bound), best_by_exhaustive_search(&value, bound));
    }

    /// Verifies: M12.83 (the best fraction, of a sign). Technique:
    /// metamorphic -- a value and its negation. Oracle: the documented
    /// order makes the best fraction of `-x` the best fraction of `x`
    /// negated, and a fraction within the bound its own best fraction.
    #[test]
    fn the_best_fraction_of_a_negated_value_is_negated(
        value in fraction_of_i64_parts(),
        bound in 1u64..1_000_000,
    ) {
        prop_assert_eq!(best(&-&value, bound), -best(&value, bound));
        let within = Rational::fraction(value.numerator().clone(), Integer::from(bound));
        prop_assert_eq!(best(&within, bound), within);
    }

    /// Verifies: M12.83 (recurring decimals). Technique: property, over
    /// every denominator up to 200,000. Oracle: number theory (Hardy and
    /// Wright, theorem 135) computed another way -- the digits end where
    /// the denominator has no prime but 2 and 5; else the pre-period is the
    /// larger exponent of 2 and 5 and the period the multiplicative order of
    /// 10 modulo the rest, found here by Lagrange's theorem.
    #[test]
    fn the_period_is_the_order_of_ten_and_the_pre_period_the_larger_exponent(
        denominator in 1u64..200_000,
    ) {
        let rest = (0..multiplicity(denominator, 2)).fold(denominator, |value, _| value / 2);
        let rest = (0..multiplicity(rest, 5)).fold(rest, |value, _| value / 5);
        let expected = if rest == 1 {
            Expansion::Terminating
        } else {
            Expansion::Recurring {
                pre_period: multiplicity(denominator, 2).max(multiplicity(denominator, 5)),
                period: order_of_ten(rest),
            }
        };
        prop_assert_eq!(
            decimal_expansion(&Rational::fraction(1, denominator), u32::MAX),
            expected
        );
    }
}

/// Verifies: M12.83 (the continued fraction's boundaries). Technique:
/// boundary -- an integer, zero, a negative proper fraction, one term and
/// two. Oracle: the definition: an integer is its one term, the first term
/// of a negative value is the integer below it.
#[test]
fn an_integer_is_one_term_and_a_negative_value_starts_below_it() {
    let terms = |numerator: i64, denominator: i64| -> Vec<Integer> {
        Terms::of(&Rational::fraction(numerator, denominator)).collect()
    };
    assert_eq!(terms(5, 1), [Integer::from(5)]);
    assert_eq!(terms(0, 1), [Integer::from(0)]);
    assert_eq!(terms(-7, 4), [Integer::from(-2), Integer::from(4)]);
    assert_eq!(
        terms(-1, 3),
        [Integer::from(-1), Integer::from(1), Integer::from(2)]
    );
    assert_eq!(
        terms(355, 113),
        [Integer::from(3), Integer::from(7), Integer::from(16)]
    );
    let integers = |values: &[i64]| -> Vec<Number> {
        values
            .iter()
            .map(|value| exact(DEFAULT_PRECISION, *value, 1))
            .collect()
    };
    let folded = |values: &[i64]| {
        Number::of_continued_fraction(&integers(values), &mut display_budget())
            .map(|value| value.exact().cloned())
    };
    assert_eq!(
        folded(&[1, 0]).err(),
        Some(Error::mathematical(text::CONTINUED_FRACTION_TERMS)),
        "a later term of zero"
    );
    assert_eq!(
        folded(&[-3]).ok().flatten(),
        Some(Rational::from(-3)),
        "a first term of any sign"
    );
    assert_eq!(
        folded(&[3, 7, 16]).ok().flatten(),
        Some(Rational::fraction(355, 113))
    );
}

/// Verifies: M12.83 (the best fraction's boundaries). Technique: boundary
/// -- a bound of one, the bound at a convergent's denominator and one
/// below, a tie between two fractions. Oracle: the definition and the
/// documented order: \u{3c0} to 113 is 355/113, to 112 the semiconvergent
/// 333/106; 1/2 to the bound one lies as near 0 as 1, and 0 is nearer zero.
#[test]
fn the_best_fraction_at_its_boundaries() {
    let pi = Rational::fraction(
        Integer::read("314159265358979323846264338327950288", 10).unwrap_or_default(),
        Integer::natural_power(10, 35).unwrap_or_default(),
    );
    assert_eq!(best(&pi, 1), Rational::from(3));
    assert_eq!(best(&pi, 7), Rational::fraction(22, 7));
    assert_eq!(best(&pi, 112), Rational::fraction(333, 106));
    assert_eq!(best(&pi, 113), Rational::fraction(355, 113));
    assert_eq!(best(&Rational::fraction(1, 2), 1), Rational::new());
    assert_eq!(best(&Rational::fraction(-1, 2), 1), Rational::new());
    assert_eq!(best(&Rational::fraction(3, 2), 1), Rational::from(1));
}

/// Verifies: M12.83 (a period at and past the bound). Technique: boundary
/// -- 1/7 (period 6), 1/97 (period 96), 1/(10^k - 1), whose period is k,
/// at the bound and one past it, and a pre-period. Oracle: number theory:
/// the order of 10 modulo `10^k - 1` is `k`.
#[test]
fn a_period_is_found_up_to_its_bound_and_no_further() {
    let expansion = |denominator: Integer, bound: u32| {
        decimal_expansion(&Rational::fraction(1, denominator), bound)
    };
    assert_eq!(
        expansion(Integer::from(7), 6),
        Expansion::Recurring {
            pre_period: 0,
            period: 6
        }
    );
    assert_eq!(expansion(Integer::from(7), 5), Expansion::BeyondBound);
    assert_eq!(
        expansion(Integer::from(97), 96),
        Expansion::Recurring {
            pre_period: 0,
            period: 96
        }
    );
    assert_eq!(
        expansion(Integer::from(12), 1),
        Expansion::Recurring {
            pre_period: 2,
            period: 1
        }
    );
    assert_eq!(expansion(Integer::from(1000), 1), Expansion::Terminating);
    assert_eq!(
        expansion(Integer::from(3), 0),
        Expansion::BeyondBound,
        "no period within none"
    );
    assert_eq!(expansion(Integer::from(8), 0), Expansion::Terminating);
    let nines =
        |digits: u32| Integer::natural_power(10, digits).unwrap_or_default() - Integer::from(1);
    assert_eq!(
        expansion(nines(1000), 1000),
        Expansion::Recurring {
            pre_period: 0,
            period: 1000
        }
    );
    assert_eq!(expansion(nines(1001), 1000), Expansion::BeyondBound);
}

/// Verifies: M12.83 (`fromcfrac`, `bestfrac` and `cfrac` refuse what
/// they are not defined for). Technique: partition -- a term that is no
/// integer, a complex term, a later term of zero or below, no term, terms
/// whose convergent is longer than an exact rational; a complex value, a
/// bound of zero, a negative bound, a bound that is no integer. Oracle:
/// the functions' documentation, each refusal named.
#[test]
fn the_fractions_functions_refuse_what_they_are_not_defined_for() {
    let number =
        |numerator: i64, denominator: i64| exact(DEFAULT_PRECISION, numerator, denominator);
    let imaginary = Number::imaginary_unit(DEFAULT_PRECISION);
    let terms = Error::mathematical(text::CONTINUED_FRACTION_TERMS);
    for refused in [
        vec![number(1, 2)],
        vec![number(1, 1), imaginary.clone()],
        vec![number(1, 1), number(0, 1)],
        vec![number(1, 1), number(-2, 1)],
    ] {
        assert_eq!(
            Number::of_continued_fraction(&refused, &mut display_budget()).err(),
            Some(terms.clone())
        );
    }
    assert_eq!(
        Number::of_continued_fraction(&[number(-2, 1), number(4, 1)], &mut display_budget())
            .ok()
            .and_then(|value| value.exact().cloned()),
        Some(Rational::fraction(-7, 4))
    );
    let arguments = Error::mathematical(text::BEST_FRACTION_ARGUMENTS);
    for (value, bound) in [
        (imaginary.clone(), number(10, 1)),
        (number(1, 3), number(0, 1)),
        (number(1, 3), number(-5, 1)),
        (number(1, 3), number(5, 2)),
    ] {
        assert_eq!(
            value.best_fraction(&bound, &mut display_budget()).err(),
            Some(arguments.clone())
        );
    }
    assert_eq!(
        imaginary.continued_fraction().err(),
        Some(Error::mathematical(text::CONTINUED_FRACTION_REAL))
    );
    let seventh = number(1, 7);
    assert!(
        seventh
            .continued_fraction()
            .is_ok_and(|value| value.equals(&seventh))
    );
    assert_eq!(
        Number::of_continued_fraction(&[], &mut display_budget()).err(),
        Some(terms),
        "no term"
    );
    let long = Number::of_rational(
        DEFAULT_PRECISION,
        Rational::from(Integer::power_of_two(EXACT_BITS / 2 + 1)),
    );
    assert!(long.exact().is_some(), "a term an exact rational holds");
    assert_eq!(
        Number::of_continued_fraction(&[long.clone(), long], &mut display_budget())
            .err()
            .map(|error| error.kind),
        Some(Kind::ResourceLimit),
        "a convergent longer than an exact rational is refused"
    );
    assert_eq!(
        fraction::best_within(
            &Rational::fraction(1, 3),
            &Integer::from(0),
            &mut display_budget()
        )
        .err(),
        Some(arguments),
        "the module's own search refuses a bound below one"
    );
}

/// Verifies: M12.83 (the best fraction of a value without its exact
/// rational). Technique: partition -- a float of \u{3c0}, a float of zero,
/// a float so small its binary fraction is longer than an exact rational
/// may be, an integer float above `2^precision`, and an integer float
/// longer than an exact rational as a continued fraction's term. Oracle:
/// the documentation: the float's binary value is approximated, zero is
/// zero, a long one is refused as too large an operand, and a float whose
/// unit in the last place is past 1 determines no denominator.
#[test]
fn a_float_s_best_fraction_is_of_its_binary_value() {
    let pi = Number::pi(DEFAULT_PRECISION);
    let thousand = exact(DEFAULT_PRECISION, 1000, 1);
    assert_eq!(
        pi.best_fraction(&thousand, &mut display_budget())
            .ok()
            .and_then(|value| value.exact().cloned()),
        Some(Rational::fraction(355, 113))
    );
    let zero = Number::of_real(Float::new(DEFAULT_PRECISION));
    assert_eq!(
        zero.best_fraction(&thousand, &mut display_budget())
            .ok()
            .and_then(|value| value.exact().cloned()),
        Some(Rational::new())
    );
    let tiny = Number::of_real(Float::power_of_two(
        DEFAULT_PRECISION,
        -i64::from(EXACT_BITS) - 4096,
    ));
    assert_eq!(
        tiny.best_fraction(&thousand, &mut display_budget()).err(),
        Some(exhausted(text::OPERAND_TOO_LARGE)),
        "a real value, too long a binary fraction: the operand is named"
    );
    let large = Number::of_real(Float::power_of_two(DEFAULT_PRECISION, 2100));
    assert!(
        large.exact().is_none(),
        "a float beyond its precision's integers"
    );
    assert_eq!(
        large
            .best_fraction(&exact(DEFAULT_PRECISION, 1, 1), &mut display_budget())
            .err(),
        Some(beyond_precision(&Integer::new())),
        "a float above 2^precision determines no denominator: its unit in the last place is past 1"
    );
    let huge_term = Number::of_real(Float::power_of_two(
        DEFAULT_PRECISION,
        i64::from(EXACT_BITS) + 4096,
    ));
    assert_eq!(
        Number::of_continued_fraction(&[huge_term], &mut display_budget()).err(),
        Some(exhausted(text::OPERAND_TOO_LARGE)),
        "an integer term longer than an exact rational: the operand is named"
    );
}

/// The refusal of a bound past what a float determines, naming the
/// largest it does.
fn beyond_precision(most: &Integer) -> Error {
    Error {
        kind: Kind::Mathematical,
        text: Text::with(text::BEST_FRACTION_PRECISION, &[&most.to_string_radix(10)]),
        span: None,
    }
}

/// Verifies: M12.83, the coordinator's ruling of 2026-12-27 on the review's
/// finding 2 (a best fraction is offered as exact only where the float
/// determines it). Technique: boundary -- the float of \u{221a}2 at the
/// largest bound it determines and one past it; an exact rational at a
/// bound of 400 digits. Oracle: the definition, by integer arithmetic on
/// the float's own binary value `a / 2^(p-1)`: the largest `N` with
/// `N\u{b2} \u{b7} |x| <= 2^p` is accepted and `N + 1` refused, the refusal
/// naming `N`; an exact rational has no such bound.
#[test]
fn a_float_s_best_fraction_is_refused_past_what_its_precision_determines() {
    let root = exact(DEFAULT_PRECISION, 2, 1)
        .square_root(&mut display_budget())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(root.exact().is_none(), "\u{221a}2 is held as a float");
    let precision = root.precision();
    // \u{221a}2 lies in [1, 2): its float is a / 2^(p-1), a of p bits.
    let significand = root
        .real()
        .scaled_by_power_of_two(i64::from(precision) - 1, precision)
        .to_integer()
        .unwrap_or_default();
    let refused = root
        .best_fraction(
            &Number::of_rational(
                DEFAULT_PRECISION,
                Rational::from(Integer::power_of_two(precision)),
            ),
            &mut display_budget(),
        )
        .err()
        .unwrap_or_else(|| panic!("a bound of 2^p is past what the float determines"));
    let most = Integer::read(&refused.text.arguments[0], 10)
        .unwrap_or_else(|_| panic!("the refusal names a bound: {:?}", refused.text));
    let limit = Integer::power_of_two(2 * precision - 1);
    let next = most.clone() + Integer::from(1);
    assert!(
        most.clone() * most.clone() * significand.clone() <= limit,
        "the bound named is determined"
    );
    assert!(
        next.clone() * next.clone() * significand > limit,
        "the one past it is not"
    );
    let at = |bound: &Integer| {
        root.best_fraction(
            &Number::of_rational(DEFAULT_PRECISION, Rational::from(bound.clone())),
            &mut display_budget(),
        )
    };
    let best = at(&most).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        best.exact()
            .is_some_and(|fraction| *fraction.denominator() <= most)
    );
    assert_eq!(at(&next).err(), Some(beyond_precision(&most)));
    let third = exact(DEFAULT_PRECISION, 1, 3);
    let digits = Number::of_rational(
        DEFAULT_PRECISION,
        Rational::from(Integer::natural_power(10, 400).unwrap_or_default()),
    );
    assert_eq!(
        third
            .best_fraction(&digits, &mut display_budget())
            .ok()
            .and_then(|value| value.exact().cloned()),
        Some(Rational::fraction(1, 3)),
        "an exact rational's best fraction has no bound"
    );
}

/// Measures: the search for a period at the bound -- `decimal_expansion`
/// on denominators whose period is longer than the bound, so that every
/// step is taken: `10^d + 1` of 6,000 to a million digits, and powers of 7
/// of 1,000 and 6,000 digits (the order of 10 modulo `7^k` is
/// `6 \u{b7} 7^(k-1)`); bounds of 1,000 and 10,000, the time of one search.
/// The step's power `10^i mod q'` never has more than about `bound + 1`
/// digits, whatever the length of the denominator -- below the denominator
/// it is `10^i` itself, at most `bound` digits, and once reduced it is
/// below `10^i` too -- so that a search costs about the same however long
/// `q'` is: the denominators here differ in length, not in the work.
/// The figures stand in the Calculator's port record, section 15, beside
/// `PERIOD_BOUND`.
#[test]
#[ignore = "a measurement: run it with --ignored when PERIOD_BOUND or the period search changes, alone, in a release build, with --nocapture"]
fn the_period_search_at_its_bound_is_measured() {
    let tens = [6_000u32, 100_000, 1_000_000]
        .map(|digits| Integer::natural_power(10, digits).unwrap_or_default() + Integer::from(1));
    let sevens =
        [1_183u32, 7_100].map(|power| Integer::natural_power(7, power).unwrap_or_default());
    for denominator in tens.iter().chain(&sevens) {
        let value = Rational::fraction(1, denominator.clone());
        let digits = denominator.to_string_radix(10).len();
        for bound in [1000u32, 10_000] {
            let started = std::time::Instant::now();
            let expansion = decimal_expansion(&value, bound);
            let taken = started.elapsed();
            assert_eq!(expansion, Expansion::BeyondBound);
            println!("digits {digits} bound {bound}: {taken:?}");
        }
    }
}
