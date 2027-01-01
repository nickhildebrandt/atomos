// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `tests/lexical/exponent.rs`; changed for atomos in
//! names and format.
//!
//! The exponent's arithmetic, which saturates where it would overflow.

use crate::lexical::exponent::{mantissa_exponent, scientific_exponent};

/// The scientific exponent counts the integer's digits or the fraction's
/// leading zeros, and saturates at either end of `i32`.
#[test]
fn the_scientific_exponent_saturates_instead_of_overflowing() {
    // No digit in the integer.
    assert_eq!(scientific_exponent(0, 0, 5), -6);
    assert_eq!(scientific_exponent(10, 0, 5), 4);
    assert_eq!(scientific_exponent(-10, 0, 5), -16);

    // Digits in the integer.
    assert_eq!(scientific_exponent(0, 1, 5), 0);
    assert_eq!(scientific_exponent(0, 2, 5), 1);
    assert_eq!(scientific_exponent(0, 2, 20), 1);
    assert_eq!(scientific_exponent(10, 2, 20), 11);
    assert_eq!(scientific_exponent(-10, 2, 20), -9);

    // Underflow.
    assert_eq!(scientific_exponent(i32::MIN, 0, 0), i32::MIN);
    assert_eq!(scientific_exponent(i32::MIN, 0, 5), i32::MIN);

    // Overflow.
    assert_eq!(scientific_exponent(i32::MAX, 0, 0), i32::MAX - 1);
    assert_eq!(scientific_exponent(i32::MAX, 5, 0), i32::MAX);
}

/// The mantissa's exponent takes away the fraction's digits and adds the
/// digits truncated, and saturates at either end of `i32`.
#[test]
fn the_mantissa_exponent_saturates_instead_of_overflowing() {
    assert_eq!(mantissa_exponent(10, 5, 0), 5);
    assert_eq!(mantissa_exponent(0, 5, 0), -5);
    assert_eq!(mantissa_exponent(i32::MAX, 5, 0), i32::MAX - 5);
    assert_eq!(mantissa_exponent(i32::MAX, 0, 5), i32::MAX);
    assert_eq!(mantissa_exponent(i32::MIN, 5, 0), i32::MIN);
    assert_eq!(mantissa_exponent(i32::MIN, 0, 5), i32::MIN + 5);
}
