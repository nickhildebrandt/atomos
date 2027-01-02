// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/widecharwidth/src/lib.rs`; the crate-wide
//! allowance of every warning cut, the two lints the generated tables'
//! form trips expected on their module alone, and this example added.
//!
//! The width class of each character: how many columns a terminal gives it,
//! or why it gives none (a combining mark, a control character, a code point
//! no version of Unicode assigned). The tables are generated from the Unicode
//! Character Database; [`LOOKUP_TABLE`] holds the class of every character of
//! the Basic Multilingual Plane, built when the program is compiled.
//!
//! ```
//! use atomos_aosh_widecharwidth::{LOOKUP_TABLE, WcWidth};
//!
//! assert_eq!(WcWidth::from_char('w'), WcWidth::One);
//! assert_eq!(LOOKUP_TABLE.classify('\u{4e00}'), WcWidth::Two);
//! assert_eq!(LOOKUP_TABLE.classify('\u{300}'), WcWidth::Combining);
//! ```

#![forbid(unsafe_code)]

#[rustfmt::skip]
#[expect(
    clippy::unreadable_literal,
    clippy::redundant_static_lifetimes,
    reason = "the tables as widecharwidth's generator writes them, kept byte for byte so that a new generation replaces them whole"
)]
mod widechar_width;

pub use widechar_width::{LOOKUP_TABLE, WcLookupTable, WcWidth};
