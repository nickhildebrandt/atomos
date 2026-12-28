// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/lib.rs`; the document's context in
//! every read, the store's font programs, the substitution by script and style
//! and the shared, thread-safe fonts are atomos's own.
//!
//! No product crate depends on this crate yet: `ci/dependency-direction.tsv`
//! admits it by its row "The PDF engine's fonts, adopted from hayro (decision
//! 0254)", `atomos-testd` links it to judge whether a desktop's fonts give
//! every script a face, and the PDF interpreter of roadmap M22.192 is the code
//! that will call it.
//!
//! The fonts of PDF (ISO 32000-2 clause 9), the font layer of atomos's
//! PDF engine (decision 0254), adopted from hayro-font and hayro-cmap
//! (ATTRIBUTION.md).
//!
//! A page's text names a font dictionary and shows strings of bytes. The
//! font layer turns the two into glyphs: it reads each string's
//! *character codes* -- one byte for a simple font, one to four for a
//! composite font, as its `CMap`'s code space says (section 9.7.6.2) --,
//! maps each code to a glyph of the font's program, says how far the
//! glyph advances, and what text it stands for.
//!
//! - [`Fonts`]: the fonts of one document, read from their dictionaries
//!   with the document's context -- its budget, its store and its
//!   diagnostics.
//! - [`Font`]: one font: Type 1 and its multiple-master form, TrueType and
//!   OpenType, Type 0 with its CIDFont, and Type 3, whose glyphs are
//!   content streams the interpreter runs.
//! - [`cmap`]: `CMap` files (section 9.7.5), embedded and predefined -- the
//!   predefined ones Adobe's, compiled in Brotli-compressed --, and
//!   `ToUnicode` maps (section 9.10.3).
//! - [`StandardFont`]: the standard 14 (section 9.6.2.2), drawn from
//!   PDFium's metric-compatible Foxit faces, compiled in: the same faces
//!   on every machine (decision 0254 section 5).
//! - [`substitute`]: a font a document names without embedding it, and
//!   which is none of the standard 14, drawn from a face of the machine's
//!   fonts chosen by its script and style, fitted to the document's widths.
//!
//! Every program is read by `skrifa` and drawn unhinted, as outlines one
//! thousand units to the em ([`UNITS_PER_EM`]). Every byte comes from
//! outside the machine, so every read is total: a font that cannot be read
//! is a diagnostic and a substitute, never a panic.

#![forbid(unsafe_code)]

mod composite;
mod descriptor;
mod font;
mod glyph_list;
mod outline;
mod program;
mod simple;
mod standard;
mod tables;
mod true_type;
mod type1;
mod type3;

pub mod cmap;
pub mod substitute;

pub use font::{
    CharacterCode, Font, FontData, FontGlyph, Fonts, GlyphId, OutlineGlyph, Shared, UNITS_PER_EM,
};
pub use standard::StandardFont;
pub use type3::{Type3Font, Type3Glyph};
