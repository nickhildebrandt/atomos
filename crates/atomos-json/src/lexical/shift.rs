// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/lexical/shift.rs` by Alexander Huszagh, who
// condensed it from his rust-lexical for serde_json, under the MIT or
// Apache-2.0 licence; adopted and changed for atomos as roadmap M3.104
// records.

//! Bit-shift helpers.

use std::mem;

use super::float::ExtendedFloat;

/// Shift extended-precision float right `shift` bytes.
#[inline]
#[expect(
    clippy::cast_sign_loss,
    reason = "a shift is non-negative and at most the mantissa's 64 bits"
)]
pub(crate) fn shr(fp: &mut ExtendedFloat, shift: i32) {
    let bits: u64 = mem::size_of::<u64>() as u64 * 8;
    debug_assert!((shift as u64) < bits, "shr() overflow in shift right.");

    fp.mant >>= shift;
    fp.exp += shift;
}

/// Shift extended-precision float right `shift` bytes.
///
/// Accepts when the shift is the same as the type size, and
/// sets the value to 0.
#[inline]
#[expect(
    clippy::cast_sign_loss,
    reason = "a shift is non-negative and at most the mantissa's 64 bits"
)]
pub(crate) fn overflowing_shr(fp: &mut ExtendedFloat, shift: i32) {
    let bits: u64 = mem::size_of::<u64>() as u64 * 8;
    debug_assert!(
        (shift as u64) <= bits,
        "overflowing_shr() overflow in shift right."
    );

    fp.mant = if shift as u64 == bits {
        0
    } else {
        fp.mant >> shift
    };
    fp.exp += shift;
}

/// Shift extended-precision float left `shift` bytes.
#[inline]
#[expect(
    clippy::cast_sign_loss,
    reason = "a shift is non-negative and at most the mantissa's 64 bits"
)]
pub(crate) fn shl(fp: &mut ExtendedFloat, shift: i32) {
    let bits: u64 = mem::size_of::<u64>() as u64 * 8;
    debug_assert!((shift as u64) < bits, "shl() overflow in shift left.");

    fp.mant <<= shift;
    fp.exp -= shift;
}
