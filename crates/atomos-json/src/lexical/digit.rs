// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `src/lexical/digit.rs`; changed for atomos, `to_digit`
//! giving the digit itself.
//!
//! Helpers to convert and add digits from characters.

/// The value of the ASCII decimal digit `c`: every caller hands one, read
/// as a digit already.
#[inline]
pub(crate) fn to_digit(c: u8) -> u32 {
    debug_assert!(c.is_ascii_digit(), "a decimal digit");
    u32::from(c - b'0')
}

/// Add digit to mantissa.
#[inline]
pub(crate) fn add_digit(value: u64, digit: u32) -> Option<u64> {
    match value.checked_mul(10) {
        None => None,
        Some(n) => n.checked_add(u64::from(digit)),
    }
}
