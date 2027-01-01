// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `tests/lexical/num.rs`; changed for atomos, each test
//! asserting what it computes.
//!
//! The numeric traits the float reader is generic over: their casts,
//! comparisons and sums, an integer's mask, and a float's bits and powers
//! of ten. Upstream's tests only called each method; the port asserts what
//! each gives, the language's own operation being the oracle.

use crate::lexical::num::{AsPrimitive, Float, Integer, Number};

/// Asserts that `one`, the number one of its type, casts to one of each.
fn assert_casts_one<T: AsPrimitive>(one: T) {
    assert_eq!(one.as_u32(), 1);
    assert_eq!(one.as_u64(), 1);
    assert_eq!(one.as_u128(), 1);
    assert_eq!(one.as_usize(), 1);
    assert_eq!(one.as_f32(), 1.0);
    assert_eq!(one.as_f64(), 1.0);
}

/// Each primitive's one casts to one of every other primitive.
#[test]
fn each_primitive_casts_to_every_other() {
    assert_casts_one(1u32);
    assert_casts_one(1u64);
    assert_casts_one(1u128);
    assert_casts_one(1usize);
    assert_casts_one(1f32);
    assert_casts_one(1f64);
}

/// Asserts that `x` is less than and unequal to `y`, and that the two sum
/// to `sum`.
fn assert_orders_and_adds<T: Number + std::fmt::Debug>(x: T, y: T, sum: T) {
    assert!(x < y);
    assert_ne!(x, y);
    assert_eq!(y + x, sum);
}

/// Each number type orders and adds as its primitive does.
#[test]
fn each_number_orders_and_adds_as_its_primitive() {
    assert_orders_and_adds(1u32, 5, 6);
    assert_orders_and_adds(1u64, 5, 6);
    assert_orders_and_adds(1u128, 5, 6);
    assert_orders_and_adds(1usize, 5, 6);
    assert_orders_and_adds(1f32, 5.0, 6.0);
    assert_orders_and_adds(1f64, 5.0, 6.0);
}

/// Asserts that `x` masked with zero is zero.
fn assert_masks<T: Integer + std::fmt::Debug>(x: T) {
    assert_eq!(x & T::ZERO, T::ZERO);
}

/// Each integer type's zero masks every bit away.
#[test]
fn each_integer_s_zero_masks_every_bit_away() {
    assert_masks(65u32);
    assert_masks(65u64);
    assert_masks(65u128);
    assert_masks(65usize);
}

/// A float reads back from its bits, multiplies by a power of ten, and
/// its masks split its bits into exponent, hidden bit and mantissa.
#[test]
fn a_float_reads_back_from_its_bits_and_splits_by_its_masks() {
    let x = 123f32;
    assert_eq!(x.pow10(5), 12_300_000.0);
    assert_eq!(<f32 as Float>::from_bits(Float::to_bits(x)), x);
    assert_eq!(
        Float::to_bits(x) & <f32 as Float>::EXPONENT_MASK,
        0x4280_0000
    );
    assert_eq!(
        Float::to_bits(x) & <f32 as Float>::HIDDEN_BIT_MASK,
        0x0080_0000
    );
    assert_eq!(
        Float::to_bits(x) & <f32 as Float>::MANTISSA_MASK,
        0x0076_0000
    );

    let x = 123f64;
    assert_eq!(x.pow10(5), 12_300_000.0);
    assert_eq!(<f64 as Float>::from_bits(Float::to_bits(x)), x);
    assert_eq!(
        Float::to_bits(x) & <f64 as Float>::EXPONENT_MASK,
        0x4050_0000_0000_0000
    );
    assert_eq!(
        Float::to_bits(x) & <f64 as Float>::HIDDEN_BIT_MASK,
        0x0010_0000_0000_0000
    );
    assert_eq!(
        Float::to_bits(x) & <f64 as Float>::MANTISSA_MASK,
        0x000E_C000_0000_0000
    );
}
