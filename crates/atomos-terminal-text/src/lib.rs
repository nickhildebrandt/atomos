// SPDX-License-Identifier: Apache-2.0

//! Text as a terminal shows it (archreview R26-9): what others wrote, how
//! many columns a text takes, and where its grapheme clusters begin.
//!
//! - **What others wrote** is a [`Foreign`] value, held as its bytes, which
//!   need not be UTF-8. What of it a terminal must never be handed as it
//!   is -- the C0 and C1 controls, DELETE and the bidirectional formatting
//!   characters -- is one classification, [`Control`], and the text is shown
//!   in one escaped form, [`Foreign::escaped`], which keeps its line feeds,
//!   writes each of the rest and each malformed byte as a backslash's escape,
//!   and shows no two texts alike; a value among others on a line is quoted,
//!   [`Foreign::quoted`], and read back by [`unquoted`]. `atomos-output`
//!   escapes every text it is
//!   handed so, before it lays it out and colours it; a command that quotes a
//!   name in a style of its own builds it on the same pieces
//!   ([`Foreign::pieces`]).
//! - **How wide** a character and a text are, [`columns`] and [`width`],
//!   comes from one table generated from the Unicode Character Database
//!   ([`UNICODE_VERSION`]), its files in this crate's
//!   `data/character-database/`, by the rules glibc's `wcwidth(3)` follows,
//!   and never narrower than a terminal draws it.
//! - **Where a grapheme cluster begins** -- a letter and its marks, a Hangul
//!   syllable, an Indic conjunct, emoji joined into one, a flag -- comes
//!   from a second table of the same database and version, by the rules of
//!   Unicode Standard Annex #29 for extended grapheme clusters: a
//!   [`Segmenter`] is handed a text one character at a time and says of each
//!   whether a cluster begins at it, in state of a fixed size, so that a
//!   terminal joins each character it is handed to the cluster before it;
//!   [`clusters`] splits a whole text.

#![forbid(unsafe_code)]

mod columns;
mod foreign;
mod grapheme;

pub use columns::{Advances, UNICODE_VERSION, advances, columns, width};
pub use foreign::{Control, Foreign, Piece, Pieces, unquoted};
pub use grapheme::{Clusters, Segmenter, clusters};
