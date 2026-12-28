// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/mac_os_roman.rs`; the tables
//! generated from PDFBox's encoding are atomos's own.
//!
//! The codes the Mac OS Roman character set adds to `MacRomanEncoding`, by
//! which a TrueType font's Macintosh `cmap` is read (ISO 32000-2 section
//! 9.6.5.4): a code to its glyph name, and a glyph name back to its code.
//! The tables are `tables::encodings`', generated from PDFBox's.

use crate::tables::encodings::{MAC_OS_ROMAN, MAC_OS_ROMAN_INVERSE};

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    MAC_OS_ROMAN.get(&code).copied()
}

/// The code of the glyph named `name`.
pub(crate) fn get_inverse(name: &str) -> Option<u8> {
    MAC_OS_ROMAN_INVERSE.get(name).copied()
}
