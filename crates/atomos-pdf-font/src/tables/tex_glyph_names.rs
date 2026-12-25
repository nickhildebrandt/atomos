// SPDX-License-Identifier: Apache-2.0

//! Glyph names of TeX's fonts that the glyph list does not hold -- the AMS
//! fonts' and the names of several characters, as pdf.js gives them for
//! text alone -- each to the Unicode text it stands for. The table is
//! `tables::glyphs`', generated from its source.

use crate::tables::glyphs::TEX_GLYPH_NAMES;

/// The text `name` stands for in TeX's fonts.
pub(crate) fn get(name: &str) -> Option<&'static str> {
    TEX_GLYPH_NAMES.get(name).copied()
}
