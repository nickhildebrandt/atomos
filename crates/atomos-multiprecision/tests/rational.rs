// SPDX-License-Identifier: GPL-3.0-or-later

//! Fractions held to fractions of `i128` in their lowest terms.

mod common;

use std::cmp::Ordering;

use atomos_multiprecision::{Error, Integer, Rational};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

use common::euclid;

/// `numerator / denominator` of `i128`, in its lowest terms with a positive
/// denominator, as its text.
fn lowest(numerator: i128, denominator: i128) -> String {
    let divisor =
        i128::try_from(euclid(numerator.unsigned_abs(), denominator.unsigned_abs())).unwrap_or(1);
    let sign = if denominator < 0 { -1 } else { 1 };
    let (numerator, denominator) = (sign * numerator / divisor, sign * denominator / divisor);
    if denominator == 1 {
        numerator.to_string()
    } else {
        format!("{numerator}/{denominator}")
    }
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
fn zero_is_the_new_and_the_default_fraction() {
    assert_eq!(Rational::new(), Rational::default());
    assert!(Rational::new().is_zero());
    assert_eq!(Rational::new().to_string(), "0");
    assert_eq!(*Rational::new().denominator(), 1);
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn a_fraction_is_made_and_written_in_its_lowest_terms() {
    assert_eq!(Rational::fraction(10, -4).to_string(), "-5/2");
    assert_eq!(
        Rational::fraction(Integer::from(9), Integer::from(3)).to_string(),
        "3"
    );
    assert_eq!(format!("{:?}", Rational::fraction(1u32, 3u32)), "1/3");
    assert_eq!(
        Rational::fraction(1u128 << 100, 1u128 << 98).to_string(),
        "4"
    );
    assert_eq!(Rational::from(-7i64), Rational::fraction(-7, 1));
    assert_eq!(Rational::from(7u64), Rational::fraction(7, 1));
    assert_eq!(Rational::from(&Integer::from(3)), Rational::from(3));
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "a fraction's denominator is not zero")]
fn a_zero_denominator_panics() {
    let _ = Rational::fraction(1, 0);
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "attempt to divide by zero")]
fn a_quotient_by_zero_panics() {
    let _ = Rational::from(1) / Rational::new();
}

/// Verifies: REQ-NUM-2. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "zero has no reciprocal")]
fn the_reciprocal_of_zero_panics() {
    let _ = Rational::new().reciprocal();
}

/// Verifies: REQ-NUM-3. Technique: syntax. Oracle: specification.
#[test]
fn a_text_is_read_as_display_writes_it() {
    assert_eq!(Rational::read("-6/4"), Ok(Rational::fraction(-3, 2)));
    assert_eq!(Rational::read("+5"), Ok(Rational::from(5)));
    assert_eq!(Rational::read("0/7"), Ok(Rational::new()));
    for malformed in [
        "", "/", "1/", "/2", "1/0", "1/00", "1/-2", "1/+2", "1/2/3", "a/2", "1.5", " 1",
    ] {
        assert_eq!(
            Rational::read(malformed),
            Err(Error::Rational),
            "{malformed:?}"
        );
    }
    assert_eq!(
        Error::Rational.to_string(),
        "the text is no fraction of decimal integers with a denominator other than zero"
    );
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn a_power_and_a_reciprocal_stay_in_their_lowest_terms() {
    let fraction = Rational::fraction(-2, 3);
    assert_eq!(fraction.power(3), Some(Rational::fraction(-8, 27)));
    assert_eq!(fraction.power(0), Some(Rational::from(1)));
    assert_eq!(fraction.reciprocal(), Rational::fraction(-3, 2));
}

/// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
#[test]
fn every_form_of_an_operator_gives_the_same_value() {
    let (left, right) = (Rational::fraction(1, 2), Rational::fraction(1, 3));
    let sum = Rational::fraction(5, 6);
    assert_eq!(&left + &right, sum);
    assert_eq!(left.clone() + &right, sum);
    assert_eq!(left.clone() + right.clone(), sum);
    assert_eq!(&left + right.clone(), sum);
    let mut accumulated = left.clone();
    accumulated += &right;
    accumulated += right.clone();
    assert_eq!(accumulated, Rational::fraction(7, 6));
    assert_eq!(-&left, Rational::fraction(-1, 2));
    assert_eq!(-left.clone(), Rational::fraction(-1, 2));
    assert_eq!(left.cmp(&right), Ordering::Greater);
    assert_eq!(left.partial_cmp(&right), Some(Ordering::Greater));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NUM-2. Technique: property, differential. Oracle: reference.
    #[test]
    fn arithmetic_is_that_of_fractions_of_i128(
        a in -1_000_000i64..1_000_000,
        b in 1i64..1_000_000,
        c in -1_000_000i64..1_000_000,
        d in 1i64..1_000_000,
    ) {
        let (a, b, c, d) = (i128::from(a), i128::from(b), i128::from(c), i128::from(d));
        let x = Rational::fraction(Integer::from(i64::try_from(a).unwrap_or(0)), Integer::from(i64::try_from(b).unwrap_or(1)));
        let y = Rational::fraction(Integer::from(i64::try_from(c).unwrap_or(0)), Integer::from(i64::try_from(d).unwrap_or(1)));
        prop_assert_eq!((&x + &y).to_string(), lowest(a * d + c * b, b * d));
        prop_assert_eq!((&x - &y).to_string(), lowest(a * d - c * b, b * d));
        prop_assert_eq!((&x * &y).to_string(), lowest(a * c, b * d));
        if c != 0 {
            prop_assert_eq!((&x / &y).to_string(), lowest(a * d, b * c));
            prop_assert_eq!(y.clone().reciprocal().to_string(), lowest(d, c));
        }
        prop_assert_eq!(x.cmp(&y), (a * d).cmp(&(c * b)));
        prop_assert_eq!(Rational::read(&x.to_string()), Ok(x.clone()));
        prop_assert!(*x.denominator() > 0);
    }

    /// Verifies: REQ-NUM-3. Technique: syntax, property. Oracle: relation.
    #[test]
    fn any_text_is_read_or_refused_without_a_fault(text in "\\PC{0,40}") {
        if let Ok(fraction) = Rational::read(&text) {
            prop_assert_eq!(Rational::read(&fraction.to_string()), Ok(fraction));
        }
    }

    /// Verifies: REQ-NUM-2. Technique: property, differential. Oracle: reference.
    #[test]
    fn a_fraction_of_any_two_integers_is_canonical(numerator in any::<i64>(), denominator in any::<i64>()) {
        if denominator != 0 {
            let fraction = Rational::fraction(numerator, denominator);
            prop_assert_eq!(fraction.to_string(), lowest(i128::from(numerator), i128::from(denominator)));
        }
    }
}
