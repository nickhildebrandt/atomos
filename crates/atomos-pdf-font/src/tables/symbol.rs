// SPDX-License-Identifier: Apache-2.0

//! The built-in encoding of the standard font Symbol (ISO 32000-2 Annex
//! D.5): a code to its glyph name. The table is `tables::encodings`',
//! generated from Symbol's AFM file.

use crate::tables::encodings::SYMBOL;

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    SYMBOL.get(&code).copied()
}
