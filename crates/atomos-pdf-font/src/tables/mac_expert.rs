// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/generated/mac_expert.rs`; the table
//! generated from PDFBox's encoding is atomos's own.
//!
//! `MacExpertEncoding` (ISO 32000-2 Annex D.4): a code to its glyph name.
//! The table is `tables::encodings`', generated from PDFBox's.

use crate::tables::encodings::MAC_EXPERT;

/// The glyph name of `code`.
pub(crate) fn get(code: u8) -> Option<&'static str> {
    MAC_EXPERT.get(&code).copied()
}
