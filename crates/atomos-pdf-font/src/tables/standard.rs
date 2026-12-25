// SPDX-License-Identifier: Apache-2.0

//! Adobe's standard encoding (ISO 32000-2 Annex D.2, `StandardEncoding`):
//! a code to its glyph name. The table is `tables::encodings`', generated
//! from the text fonts' AFM files.

use crate::tables::encodings::STANDARD;

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    STANDARD.get(&code).copied()
}
