// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: the characters of a page they cut the
//! faces to, and a font's big-endian fields read straight from its bytes.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::BTreeSet;

/// The big-endian `u16` at `at` in `bytes`.
pub(crate) fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// The big-endian `u32` at `at` in `bytes`.
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The characters of a page in Latin script: printable ASCII and
/// Latin-1's.
pub(crate) fn latin() -> BTreeSet<char> {
    ('\u{20}'..='\u{7E}').chain('\u{A0}'..='\u{FF}').collect()
}
