// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/standard.rs`; the table
//! generated from the text fonts' AFM files is atomos's own.
//!
//! Adobe's standard encoding (ISO 32000-2 Annex D.2, `StandardEncoding`):
//! a code to its glyph name. The table is `tables::encodings`', generated
//! from the text fonts' AFM files.

use crate::tables::encodings::STANDARD;

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    STANDARD.get(&code).copied()
}
