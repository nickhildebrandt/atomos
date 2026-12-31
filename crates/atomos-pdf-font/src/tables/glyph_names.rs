// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/additional_glyph_names.rs`;
//! the table generated from the glyph lists is atomos's own.
//!
//! The glyph list (the Adobe Glyph List, and pdf.js's names beyond it): a
//! glyph name to the Unicode text it stands for, and a code point back to
//! the name the list gives it first. The table is `tables::glyphs`',
//! generated from its sources.

use crate::tables::glyphs::{GLYPH_NAMES, REVERSE_GLYPH_NAMES};

/// The text the glyph list gives `name`.
pub(crate) fn get(name: &str) -> Option<&'static str> {
    GLYPH_NAMES.get(name).copied()
}

/// The name the glyph list gives `unicode` first.
pub(crate) fn get_reverse(unicode: char) -> Option<&'static str> {
    REVERSE_GLYPH_NAMES.get(&unicode).copied()
}
