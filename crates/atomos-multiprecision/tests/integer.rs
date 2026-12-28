// SPDX-License-Identifier: GPL-3.0-or-later

//! Integers held to the primitive `i128` wherever its range reaches, and to
//! known values of GMP's functions beyond it.

mod common;

use std::cmp::Ordering;

use atomos_multiprecision::{Error, Integer, Rational};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

use common::euclid;

/// An `i128` as an integer: its magnitude, negated where it is negative.
fn big(value: i128) -> Integer {
    let magnitude = Integer::from(value.unsigned_abs());
    if value < 0 { -magnitude } else { magnitude }
}

/// The digits of an `i128` in a radix, lowercase, as GMP writes them.
fn digits_of(value: i128, radix: u32) -> String {
    let mut magnitude = value.unsigned_abs();
    let mut digits = Vec::new();
    loop {
        let digit = u32::try_from(magnitude % u128::from(radix)).unwrap_or(0);
        digits.push(char::from_digit(digit, radix).unwrap_or('?'));
        magnitude /= u128::from(radix);
        if magnitude == 0 {
            break;
        }
    }
    if value < 0 {
        digits.push('-');
    }
    digits.iter().rev().collect()
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
fn zero_is_the_new_and_the_default_integer() {
    assert_eq!(Integer::new(), Integer::default());
    assert!(Integer::new().is_zero());
    assert_eq!(Integer::new().sign(), Ordering::Equal);
    assert_eq!(Integer::new().significant_bits(), 0);
    assert_eq!(Integer::new().to_string(), "0");
}

/// Verifies: REQ-NUM-3. Technique: syntax. Oracle: specification.
#[test]
fn a_text_is_read_in_its_radix_with_an_optional_sign() {
    assert_eq!(Integer::read("+ff", 16), Ok(Integer::from(255)));
    assert_eq!(Integer::read("-FF", 16), Ok(Integer::from(-255)));
    assert_eq!(Integer::read("z", 36), Ok(Integer::from(35)));
    assert_eq!(Integer::read("101", 2), Ok(Integer::from(5)));
    for malformed in [
        "", "-", "+", "12a", " 1", "1 ", "1_0", "--1", "+-1", "2", "1\u{0}",
    ] {
        let radix = if malformed == "2" { 2 } else { 10 };
        assert_eq!(
            Integer::read(malformed, radix),
            Err(Error::Integer { radix }),
            "{malformed:?}"
        );
    }
    assert_eq!(
        Error::Integer { radix: 7 }.to_string(),
        "the text is no integer of radix 7"
    );
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "a radix is within 2 to 36, not 37")]
fn a_radix_beyond_thirty_six_panics_as_the_primitive_integers_do() {
    let _ = Integer::from(1).to_string_radix(37);
}

/// Verifies: REQ-NUM-3. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "a radix is within 2 to 36, not 1")]
fn a_radix_below_two_panics_when_a_text_is_read() {
    let _ = Integer::read("1", 1);
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
fn the_primitive_integers_convert_exactly() {
    assert_eq!(Integer::from(i64::MIN).to_i64(), Some(i64::MIN));
    assert_eq!(Integer::from(u64::MAX).to_u64(), Some(u64::MAX));
    assert_eq!(Integer::from(i32::MIN).to_i64(), Some(i64::from(i32::MIN)));
    assert_eq!(Integer::from(u32::MAX).to_u32(), Some(u32::MAX));
    assert_eq!(
        Integer::from(u128::MAX),
        big(i128::MAX) * Integer::from(2) + Integer::from(1)
    );
    assert_eq!(Integer::from(1u128 << 64).to_u64(), None);
    assert_eq!(Integer::from(-1).to_u64(), None);
    assert_eq!(Integer::from(u64::MAX).to_i64(), None);
    assert_eq!(Integer::from(1u64 << 32).to_u32(), None);
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn an_integer_compares_with_an_i64() {
    let seven = Integer::from(7);
    assert_eq!(seven, 7);
    assert!(seven != 8);
    assert!(seven > 6);
    assert!(seven < 8);
    assert_eq!(seven.partial_cmp(&7), Some(Ordering::Equal));
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn gmp_s_combinatorial_functions_give_their_known_values() {
    assert_eq!(
        Integer::factorial(20),
        Some(Integer::from(2_432_902_008_176_640_000u64))
    );
    assert_eq!(
        Integer::from(52).binomial(5),
        Some(Integer::from(2_598_960))
    );
    assert_eq!(Integer::from(-4).binomial(2), Some(Integer::from(10)));
    assert_eq!(Integer::natural_power(10, 3), Some(Integer::from(1000)));
    assert_eq!(Integer::from(-3).power(3), Some(Integer::from(-27)));
    assert_eq!(
        Integer::from(10).power(40).map(|power| power.to_string()),
        Some(format!("1{}", "0".repeat(40)))
    );
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn a_power_modulo_inverts_for_a_negative_exponent_and_refuses_what_it_cannot() {
    let three = Integer::from(3);
    let modulus = Integer::from(11);
    assert_eq!(
        three.power_modulo(&Integer::from(5), &modulus),
        Some(Integer::from(1))
    );
    // 3 * 4 = 12 = 1 mod 11.
    assert_eq!(
        three.power_modulo(&Integer::from(-1), &modulus),
        Some(Integer::from(4))
    );
    assert_eq!(
        Integer::from(-2).power_modulo(&Integer::from(3), &Integer::from(-7)),
        Some(Integer::from(6))
    );
    assert_eq!(three.power_modulo(&Integer::from(2), &Integer::new()), None);
    assert_eq!(
        Integer::from(4).power_modulo(&Integer::from(-1), &Integer::from(8)),
        None
    );
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn primes_are_told_from_composites() {
    assert!(Integer::from(2).is_probably_prime(30));
    assert!(Integer::from(1_000_003).is_probably_prime(30));
    // 2^127 - 1, a Mersenne prime.
    assert!((Integer::from(1u128 << 127) - Integer::from(1)).is_probably_prime(30));
    assert!(!Integer::from(1_000_001).is_probably_prime(30));
    assert!(!Integer::from(1).is_probably_prime(30));
    assert!(!Integer::from(561).is_probably_prime(30));
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn a_factor_is_divided_out_with_its_multiplicity() {
    let mut value = Integer::from(2 * 2 * 2 * 3 * 5);
    assert_eq!(value.remove_factor(&Integer::from(2)), 3);
    assert_eq!(value, 15);
    assert_eq!(value.remove_factor(&Integer::from(7)), 0);
    assert_eq!(value, 15);
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "no factor zero can be divided out")]
fn removing_the_factor_zero_panics() {
    let _ = Integer::from(12).remove_factor(&Integer::new());
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "attempt to divide by zero")]
fn a_quotient_by_zero_panics_as_the_primitive_integers_do() {
    let _ = &Integer::from(1) / &Integer::new();
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "attempt to divide by zero")]
fn a_remainder_by_zero_panics_as_the_primitive_integers_do() {
    let _ = Integer::from(1) % &Integer::new();
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn every_form_of_an_operator_gives_the_same_value() {
    let (left, right) = (Integer::from(-12), Integer::from(5));
    let expected = Integer::from(-7);
    assert_eq!(&left + &right, expected);
    assert_eq!(left.clone() + &right, expected);
    assert_eq!(left.clone() + right.clone(), expected);
    assert_eq!(&left + right.clone(), expected);
    assert_eq!(Integer::from(12) / Integer::from(5), Integer::from(2));
    assert_eq!(-&left, Integer::from(12));
    assert_eq!(&left * &Integer::power_of_two(2), Integer::from(-48));
    assert_eq!(format!("{left:?}"), "-12");
    let mut sorted = vec![Integer::from(3), Integer::from(-1), Integer::from(2)];
    sorted.sort();
    assert_eq!(
        sorted,
        [Integer::from(-1), Integer::from(2), Integer::from(3)]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NUM-2. Technique: property, differential. Oracle: reference.
    #[test]
    fn arithmetic_is_that_of_i128(left in any::<i64>(), right in any::<i64>()) {
        let (a, b) = (i128::from(left), i128::from(right));
        let (x, y) = (Integer::from(left), Integer::from(right));
        prop_assert_eq!(&x + &y, big(a + b));
        prop_assert_eq!(&x - &y, big(a - b));
        prop_assert_eq!(&x * &y, big(a * b));
        prop_assert_eq!(&x & &y, big(a & b));
        prop_assert_eq!(&x | &y, big(a | b));
        prop_assert_eq!(&x ^ &y, big(a ^ b));
        prop_assert_eq!(x.clone() - y.clone(), big(a - b));
        prop_assert_eq!(x.clone() * &y, big(a * b));
        prop_assert_eq!(&x * y.clone(), big(a * b));
        prop_assert_eq!(x.clone() & y.clone(), big(a & b));
        if right != 0 {
            prop_assert_eq!(&x / &y, big(a / b));
            prop_assert_eq!(&x % &y, big(a % b));
        }
        prop_assert_eq!(-x.clone(), big(-a));
        prop_assert_eq!(x.clone().absolute(), big(a.abs()));
        prop_assert_eq!(x.cmp(&y), a.cmp(&b));
        prop_assert_eq!(x == y, a == b);
        prop_assert_eq!(x.sign(), a.cmp(&0));
        prop_assert_eq!(x.is_negative(), a < 0);
        prop_assert_eq!(&x * &Integer::power_of_two(40), big(a << 40));
        prop_assert_eq!(
            x.greatest_common_divisor(&y),
            big(i128::try_from(euclid(a.unsigned_abs(), b.unsigned_abs())).unwrap_or(0))
        );
        let gcd = euclid(a.unsigned_abs(), b.unsigned_abs());
        let lcm = a.unsigned_abs().checked_div(gcd).map_or(0, |part| part * b.unsigned_abs());
        prop_assert_eq!(x.least_common_multiple(&y), Integer::from(lcm));
        prop_assert_eq!(x.significant_bits(), u64::from(128 - a.unsigned_abs().leading_zeros()));
    }

    /// Verifies: REQ-NUM-3. Technique: property. Oracle: relation.
    #[test]
    fn a_text_written_in_any_radix_reads_back(value in any::<i128>(), radix in 2u32..=36) {
        let integer = big(value);
        let text = integer.to_string_radix(radix);
        prop_assert_eq!(&text, &digits_of(value, radix));
        prop_assert_eq!(Integer::read(&text, radix), Ok(integer.clone()));
        prop_assert_eq!(Integer::read(&text.to_uppercase(), radix), Ok(integer));
    }

    /// Verifies: REQ-NUM-2. Technique: property, differential. Oracle: reference.
    #[test]
    fn powers_and_their_residues_are_those_of_u128(base in 0u32..1_000, exponent in 0u32..12, modulus in 1u64..1_000_000) {
        let expected = u128::from(base).pow(exponent);
        prop_assert_eq!(Integer::natural_power(base, exponent), Some(Integer::from(expected)));
        prop_assert_eq!(Integer::from(base).power(exponent), Some(Integer::from(expected)));
        prop_assert_eq!(
            Integer::from(base).power_modulo(&Integer::from(exponent), &Integer::from(modulus)),
            Some(Integer::from(expected % u128::from(modulus)))
        );
    }

    /// Verifies: REQ-NUM-3. Technique: syntax, property. Oracle: relation.
    #[test]
    fn any_text_is_read_or_refused_without_a_fault(text in "\\PC{0,40}", radix in 2u32..=36) {
        if let Ok(integer) = Integer::read(&text, radix) {
            let unsigned = text.trim_start_matches(['+', '-']);
            prop_assert!(!unsigned.is_empty());
            prop_assert_eq!(Integer::read(&integer.to_string_radix(radix), radix), Ok(integer));
        }
    }
}

/// Verifies: REQ-NUM-5. Technique: boundary. Oracle: specification.
///
/// Each sized operation answers `None` where its result could take more
/// than [`Integer::MOST_BITS`], before GMP is asked: a result GMP would
/// end the process for, or one of half a gibibyte, is never begun. The
/// bound is of the result's size from its operands' -- `bits(base) *
/// exponent`, `n * bits(n)` for `n!` -- so a test at it would make an
/// integer of half a gibibyte; the cases here are each the first size
/// beyond it, and sizes well within it, a zero's power taking no bits at
/// all.
#[test]
fn a_sized_operation_answers_none_beyond_its_bound() {
    let two = Integer::from(2);
    // 2 is of two bits: 2 * (2^31 + 1) is past 2^32.
    assert_eq!(two.power((1 << 31) + 1), None);
    assert_eq!(Integer::natural_power(2, (1 << 31) + 1), None);
    assert_eq!(Integer::natural_power(u32::MAX, (1 << 27) + 1), None);
    // 2^28 is of 29 bits: 29 * 2^28 is past 2^32.
    assert_eq!(Integer::factorial(1 << 28), None);
    assert_eq!(Integer::factorial(u32::MAX), None);
    assert_eq!(Integer::from(-4).binomial(u32::MAX), None);
    assert_eq!(Integer::power_of_two(100), Integer::from(1u128 << 100));
    assert_eq!(Integer::power_of_two(0), Integer::from(1));
    assert_eq!(
        Integer::from(5).binomial(u32::MAX),
        Some(Integer::new()),
        "none of five chosen beyond five is zero ways, however many"
    );
    let wide = Integer::power_of_two(1 << 20);
    assert_eq!(wide.power(1 << 12), None);
    assert_eq!(Rational::from(wide).power(1 << 12), None);
    assert_eq!(two.power(100), Some(Integer::from(1u128 << 100)));
    assert!(Integer::factorial(1000).is_some_and(|factorial| factorial.significant_bits() == 8530));
    assert_eq!(Integer::new().power(u32::MAX), Some(Integer::new()));
    // 2 is of two bits: shifted by 2^32 - 1 it is of 2^32 + 1.
    assert_eq!(two.shifted_left(u32::MAX), None);
    assert_eq!(two.shifted_left(98), Some(Integer::from(1u128 << 99)));
}

/// Verifies: REQ-NUM-5. Technique: boundary. Oracle: specification.
///
/// Every public entry whose result's size comes from its operands, each at
/// its largest operands -- where the result would take more limbs than
/// GMP 6.3.0's `mpz_t` counts in an `int`, about 2^37 bits, and GMP would
/// raise `SIGFPE` and end the process (`mpz/realloc.c`, `errno.c`) -- is
/// refused with `None` before GMP is asked, and the test's own process
/// goes on to the next. `natural_power(u32::MAX, u32::MAX)` is the probe
/// that ended with status 136, `128 + SIGFPE`, before the sizes were
/// bounded (archreview-r53); `factorial(u32::MAX)`, whose result would
/// still be counted, is past [`Integer::MOST_BITS`] all the same.
#[test]
fn every_sized_entry_refuses_a_result_gmp_cannot_count_before_gmp_is_asked() {
    let widest = Integer::from(u64::MAX);
    let refused: [(&str, bool); 6] = [
        ("Integer::power", widest.power(u32::MAX).is_none()),
        (
            "Integer::natural_power",
            Integer::natural_power(u32::MAX, u32::MAX).is_none(),
        ),
        ("Integer::factorial", Integer::factorial(u32::MAX).is_none()),
        (
            "Integer::binomial of a negative n",
            (-widest.clone()).binomial(u32::MAX).is_none(),
        ),
        (
            "Integer::binomial of a positive n",
            (&widest * &widest).binomial(u32::MAX).is_none(),
        ),
        (
            "Rational::power",
            Rational::fraction(widest.clone(), u64::MAX - 1)
                .power(u32::MAX)
                .is_none(),
        ),
    ];
    let answered: Vec<&str> = refused
        .iter()
        .filter(|(_, refused)| !refused)
        .map(|(entry, _)| *entry)
        .collect();
    assert!(answered.is_empty(), "not refused: {answered:?}");
}
