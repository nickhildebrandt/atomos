// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/zapf_dings.rs`; the tables
//! generated from ZapfDingbats' AFM file and the ITC Zapf Dingbats Glyph List
//! are atomos's own.
//!
//! The standard font `ZapfDingbats`: its built-in encoding (ISO 32000-2
//! Annex D.6), a code to its glyph name, and its glyph names (`a1` to
//! `a191`) to the Unicode character each draws. The tables are
//! `tables::encodings`' and `tables::glyphs`', generated from its AFM file
//! and the ITC Zapf Dingbats Glyph List.

use crate::tables::encodings::ZAPF_DINGBATS;
use crate::tables::glyphs::ZAPF_DINGBATS_NAMES;

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    ZAPF_DINGBATS.get(&code).copied()
}

/// The character the `ZapfDingbats` glyph `name` draws.
pub(crate) fn glyph_name_to_unicode(name: &str) -> Option<char> {
    ZAPF_DINGBATS_NAMES.get(name).copied()
}
