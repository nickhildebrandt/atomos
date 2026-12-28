// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/win_ansi.rs`; the table
//! generated from PDFBox's encoding is atomos's own.
//!
//! `WinAnsiEncoding` (ISO 32000-2 Annex D.2): a code to its glyph name.
//! The table is `tables::encodings`', generated from PDFBox's.

use crate::tables::encodings::WIN_ANSI;

/// The glyph name of `code`; a code from octal 41 up that the table does
/// not name is `bullet` (Annex D.2, note 6: in `WinAnsiEncoding` every
/// unused code greater than octal 40 maps to the bullet), as PDFBox's
/// `WinAnsiEncoding` fills it.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    WIN_ANSI
        .get(&code)
        .copied()
        .or((code > 0o40).then_some("bullet"))
}
