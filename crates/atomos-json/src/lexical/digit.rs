// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/lexical/digit.rs` by Alexander Huszagh, who
// condensed it from his rust-lexical for serde_json, under the MIT or
// Apache-2.0 licence; adopted and changed for atomos as roadmap M3.104
// records.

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
