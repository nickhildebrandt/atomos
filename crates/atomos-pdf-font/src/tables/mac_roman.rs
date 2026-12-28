// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/mac_roman.rs`; the tables
//! generated from PDFBox's encoding are atomos's own.
//!
//! `MacRomanEncoding` (ISO 32000-2 Annex D.2): a code to its glyph name,
//! and a glyph name back to its first code. The tables are
//! `tables::encodings`', generated from PDFBox's.

use crate::tables::encodings::{MAC_ROMAN, MAC_ROMAN_INVERSE};

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    MAC_ROMAN.get(&code).copied()
}

/// The code of the glyph named `name`.
pub(crate) fn get_inverse(name: &str) -> Option<u8> {
    MAC_ROMAN_INVERSE.get(name).copied()
}
