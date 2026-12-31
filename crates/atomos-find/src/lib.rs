// SPDX-License-Identifier: Apache-2.0

//! Find in a text held in chunks (decision 0453; the desktop rulebook's
//! R23.19): the one search the Console's history and the Text Editor's
//! documents are searched by -- the terminal's ring of blocks and the
//! editor's rope each hand it their chunks, and it never copies the text.
//!
//! - [`Finder`]: what a person typed, read as a literal or an expression
//!   ([`Syntax`](atomos_patterns::query::Syntax)) with its
//!   [`Case`](atomos_patterns::query::Case), smart case as the Console
//!   searches,
//!   by atomos-patterns' one reading of a query, and compiled once into
//!   its fast runner of a person's own text, regex-automata's lazy DFAs
//!   (the coordinator's ruling of 2026-12-31, measurement 0587) -- or
//!   refused, with its reason ([`Error`](atomos_patterns::query::Error),
//!   atomos-patterns' own, which callers name there). It gives
//!   the [`next`](Finder::next) match from an offset and the one
//!   [`previous`](Finder::previous) to it, wrapping
//!   round the text or not ([`Wrap`]), every match of a span
//!   ([`matches`](Finder::matches)) and the [`tally`](Finder::tally):
//!   how many there are, [`CAP`] at the most, and the place of the one
//!   shown -- a search bar's "n of m", "1000+" past the cap.
//! - [`Chunks`]: the caller's cursor over its chunks, both ways; a match
//!   across a chunk's border is found as one within a chunk. [`Pieces`]
//!   is the simplest, over slices.
//! - [`Queries`]: each new query cancels the last. Every search holds its
//!   query's [`Ticket`] and asks it before each chunk it steps to and
//!   each read of the automaton it begins, so a search a newer query
//!   replaced visits no chunk more, reads no chunk again, and ends
//!   [`Stopped::Cancelled`].
//!
//! A search is bounded: in memory by the expression's automaton and the
//! states each DFA keeps
//! ([`Error::TooLarge`](atomos_patterns::query::Error::TooLarge) past
//! them), in the matches
//! it counts by [`CAP`], and in time by the next query. Each byte is one
//! step of the lazy DFA, which makes a state from the expression's
//! automaton where the text needs one and never backtracks; one search's
//! read is linear in what it reads, but an expression whose matches are
//! empty everywhere, or a previous match verified at each candidate, may
//! read the rest of the text again from each place -- quadratic, as
//! regex's own iteration is, and stopped by the next query.
//!
//! What its users bring stays theirs: the chunks, and any filter of the
//! matches -- the editor's whole words by the words of Unicode's text
//! segmentation. A match's range is in the caller's offsets.
//!
//! ```
//! use atomos_find::{Finder, Pieces, Queries, Wrap};
//! use atomos_patterns::query::{Case, Syntax};
//!
//! // "make install" held in three chunks, its match across two borders.
//! let pieces: [&[u8]; 3] = [b"$ ma", b"ke ins", b"tall\n"];
//! let ticket = Queries::new().begin();
//! let mut finder = Finder::new("Make", Syntax::Literal, Case::Insensitive)?;
//! let found = finder.next(&mut Pieces::new(&pieces), 0, Wrap::Around, &ticket)?;
//! assert_eq!(found, Some(2..6));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod chunks;
mod literal;
mod pattern;
mod queries;
mod search;

pub use chunks::{Chunks, Pieces};
pub use queries::{Queries, Ticket};
pub use search::{CAP, Count, Finder, Stopped, Tally, Wrap};
