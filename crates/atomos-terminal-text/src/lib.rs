// SPDX-License-Identifier: MIT OR Apache-2.0

//! Text as a terminal shows it (archreview R26-9): what others wrote, and how
//! many columns a text takes.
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
//!   and never narrower than a terminal draws it; and whether a terminal
//!   that is not atomos's may draw a character otherwise, its
//!   [`WidthClass`] ([`width_class`]).
//! - **Where a text breaks** into the lines a terminal of a given width
//!   shows is one word wrap, [`wrap`]: at spaces alone, never inside a word
//!   or at a no-break space, each paragraph keeping its own indentation and
//!   its continuation a hanging step in, as its [`Margins`] say.
//! - **What a terminal showed**, a transcript of the documentation, is read
//!   once, by [`transcript`]: the notation its tests hold, and its one
//!   rendering for readers, [`transcript::rendered`], by which every page
//!   shows a run as the terminal showed it.

#![forbid(unsafe_code)]

mod columns;
mod foreign;
pub mod transcript;
mod wrap;

pub use columns::{Advances, UNICODE_VERSION, WidthClass, advances, columns, width, width_class};
pub use foreign::{Control, Foreign, Piece, Pieces, unquoted};
pub use wrap::{Margins, widest_word, wrap};
