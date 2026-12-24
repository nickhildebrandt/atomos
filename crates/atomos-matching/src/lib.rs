// SPDX-License-Identifier: Apache-2.0

//! How every list, filter and search of the atomos Desktop matches what a
//! person types (decision 0205): one folding, one notion of a word's start
//! and one score, so that the shell's search, Files and an app's own lists
//! find and rank alike.
//!
//! - [`folded`]: the one folding of case, accents and compatibility forms
//!   -- Unicode's compatibility caseless match, its stacking marks and its
//!   default-ignorable code points but the two joiners removed.
//! - [`Candidate`]: a text as it is matched, folded, each character
//!   marked with the bonus its place in a word earns.
//! - [`Pattern`]: what a person typed, its words folded, matched in a
//!   candidate [`fuzzy`](Pattern::fuzzy) -- a term's characters in order,
//!   anywhere -- or [`contained`](Pattern::contained) -- a term whole; a
//!   [`Match`] with its score, the parts of the text to highlight, and a
//!   [`Rank`] that orders matches the same every time.
//!
//! The crate is Apache-2.0 and written anew, not from the matchers the
//! ports carried (decision 0103's boundary): the score is fzf's, in the
//! shape of its version 2, and exactly the best alignment's (`scoring`).
//! It holds no state and does nothing but compute: no file, no clock, no
//! process, so every side links it and none inherits anything through it.
//! What a person used before, and how often, is the caller's to rank by.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod candidate;
mod folding;
mod pattern;
mod scoring;

pub use candidate::{Candidate, LONGEST_CANDIDATE};
pub use folding::folded;
pub use pattern::{LONGEST_TERM, MOST_TERMS, Match, Pattern, Rank};
