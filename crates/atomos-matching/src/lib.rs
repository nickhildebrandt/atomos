// SPDX-License-Identifier: Apache-2.0

//! How every list, filter and search of the atomos Desktop matches what a
//! person types and orders names (decision 0205): one folding, one notion
//! of a word's start, one score and one order of names, so that the
//! shell's search, Files and an app's own lists find, rank and sort alike.
//!
//! - [`folded`]: the one folding of case, accents and compatibility forms
//!   -- Unicode's compatibility caseless match, its stacking marks and its
//!   default-ignorable code points but the two joiners removed; and
//!   [`is_default_ignorable`], that property itself, which a drawing's
//!   text is held to too.
//! - [`Candidate`]: a text as it is matched, folded, each character
//!   marked with the bonus its place in a word earns.
//! - [`Pattern`]: what a person typed, its words folded, matched in a
//!   candidate [`fuzzy`](Pattern::fuzzy) -- a term's characters in order,
//!   anywhere -- or [`contained`](Pattern::contained) -- a term whole; a
//!   [`Match`] with its score, the parts of the text to highlight, how
//!   closely it follows what was typed ([`MatchKind`]), and a [`Rank`] that
//!   orders matches the same every time.
//! - [`compare_names`]: the one order of names -- numbers by their value,
//!   letters by the folding, then accents, case and leading zeros -- and
//!   [`collation_key`], the one key of a name, made once, whose bytes
//!   order as the names do; and [`compare_file_names`] and
//!   [`file_collation_key`], the same for a list of files, which puts a
//!   name that begins with `.` or `#` last.
//! - [`usage`]: the ranking from use -- what a person chose before, how
//!   often and how lately ranks what matches now, a typed text stays
//!   bound to its choice, and the result on top does not jump while a
//!   person types -- and the person's store of it.
//!
//! The crate is Apache-2.0 and written anew, not from the matchers the
//! ports carried (decision 0103's boundary): the score is fzf's, in the
//! shape of its version 2, and exactly the best alignment's (`scoring`).
//! It reads no file and no clock and starts no process -- the store of a
//! person's use is a value, its file a text the caller reads and replaces,
//! its moments handed in -- so every side links it and none inherits
//! anything through it.
//!
//! ```
//! use atomos_matching::{Candidate, MatchKind, Pattern};
//!
//! let pattern = Pattern::new("cafe").expect("a term");
//! let found = pattern.fuzzy(&Candidate::new("Caf\u{E9} Noir")).expect("a match");
//! assert_eq!(found.ranges(), [0..5]);
//! assert_eq!(found.kind(), MatchKind::WordPrefix);
//! ```

#![forbid(unsafe_code)]

mod candidate;
mod collation;
mod folding;
mod pattern;
mod scoring;
pub mod usage;

pub use candidate::{Candidate, LONGEST_CANDIDATE};
pub use collation::{collation_key, compare_file_names, compare_names, file_collation_key};
pub use folding::{folded, is_default_ignorable};
pub use pattern::{LONGEST_TERM, MOST_TERMS, Match, MatchKind, Pattern, Rank};

/// The one Unicode version of atomos's text: that of the decompositions
/// and combining classes the folding is made of (`unicode-normalization`'s),
/// which every table of the Unicode Character Database in the workspace is
/// generated for -- the case folding's here, and `atomos-jsonpath`'s
/// General Categories -- each built only where it is of this version.
pub const UNICODE_VERSION: (u8, u8, u8) = unicode_normalization::UNICODE_VERSION;
