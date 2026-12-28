// SPDX-License-Identifier: Apache-2.0

//! What the font tests share: a font file's big-endian integers, read
//! straight from its bytes, by the specification's layout, as the oracle.

/// The big-endian `u16` at `at` in `bytes`.
pub(crate) fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// The big-endian `u32` at `at` in `bytes`.
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
