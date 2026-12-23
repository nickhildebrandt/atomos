// SPDX-License-Identifier: Apache-2.0

//! `JSONPath` as RFC 9535 defines it, asked of a JSON value: a query read and
//! held to the RFC's type system, and the nodes it selects, each with its
//! Normalized Path; and I-Regexp as RFC 9485 defines it, matched in linear
//! time (decision 0288).
//!
//! - **A query** is read whole by [`Query::read`]: every selector -- name,
//!   wildcard, index, slice, filter --, child and descendant segments,
//!   filter expressions with their comparisons, `!`, `&&`, `||` and
//!   parentheses, and the five function extensions of the RFC, `length`,
//!   `count`, `match`, `search` and `value`. A query that is not well
//!   formed or not well typed (RFC 9535, section 2.4.3) is refused with
//!   the character it is refused at, counted from 1, what was expected
//!   there and what was found ([`Refusal`]).
//! - **A select** ([`Query::select`]) gives the nodes a query selects in
//!   the RFC's order: an array's elements in their order, an object's
//!   members in the order `serde_json`'s map holds them -- by name, in the
//!   order of their Unicode scalar values, where the RFC leaves the order
//!   open --, a node as often as it is selected. Each [`Node`] carries its
//!   [`NormalizedPath`] (section 2.7), which, read as a query, selects that
//!   node alone.
//! - **Equality** ([`equal`]) is the RFC's (section 2.3.5.2.2): numbers by
//!   their mathematical value -- `1`, `1.0` and `1e0` are one number --,
//!   arrays element by element, objects member by member.
//! - **I-Regexp** ([`iregexp`]) is read by RFC 9485's grammar to the
//!   letter and compiled to a Thompson automaton, which is run as a
//!   simulation of all its states at once: a match costs time linear in
//!   the text, whatever the regexp, and never backtracks. Its character
//!   class escapes name Unicode's General Categories, from a table of the
//!   Unicode Character Database 18.0.0, the version atomos-matching is of.
//!
//! **Bounds.** A query is at most [`LONGEST_QUERY`] bytes long and nests
//! at most [`MOST_DEPTH`] deep; a regexp's program holds at most
//! [`iregexp::LARGEST_PROGRAM`] instructions; and a select does at most
//! [`MOST_WORK`] units of work ([`Query::select_within`] takes another
//! bound), so that neither reading nor selecting can be made to take
//! unbounded time or memory by the query, the regexp or the document.
//!
//! The crate is a pure leaf: no input or output, no process, no clock.
//! What makes it right is not argued from a second implementation but from
//! the specifications' own tests and grammars: every case of the `JSONPath`
//! Compliance Test Suite (`tests/compliance.rs`), RFC 9485's ABNF as a
//! generator of regexps and of texts it refuses, and a matcher of the
//! tests' own written from the grammar's derivations
//! (`tests/iregexp.rs`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cursor;
mod equality;
pub mod iregexp;
mod path;
mod query;
mod refusal;
mod work;

pub use crate::equality::equal;
pub use crate::path::NormalizedPath;
pub use crate::query::{Node, Query};
pub use crate::refusal::{Found, Refusal};
pub use crate::work::Exceeded;

/// The longest query read, in bytes. A query is a line of a configuration
/// or of a test -- the compliance test suite's longest is 89 characters --
/// and a text this long is no query but a mistake; the bound keeps what
/// reading one costs, and the tree it builds, small whatever is handed in.
pub const LONGEST_QUERY: usize = 4096;

/// How deeply a query, or a regexp, may nest: filters inside filters,
/// parentheses, and functions' arguments in a query; groups in a regexp.
/// Reading, compiling and evaluating descend once a level on the stack, and
/// this bound keeps that descent a few dozen frames deep. The compliance
/// test suite nests at most four levels.
pub const MOST_DEPTH: usize = 64;

/// The most work a select does before it gives up ([`Exceeded`]). A unit
/// is a node a segment visits, a selector applied to a node, a node it
/// selects, an expression a filter evaluates, a pair of values equality
/// compares, a byte of the shorter of two strings compared or of a
/// member's name looked up, a character a function counts or a regexp read
/// from the document holds, each of a regexp's instructions each time it
/// is matched and each state its automaton reaches, and a step of a
/// selected node's Normalized Path and each byte of a member's name it
/// copies -- so that time and memory both stay in proportion to the work.
/// Measured on a build machine, a unit costs between ten and a hundred
/// nanoseconds: `$..*` selects all 260 000 nodes of a 2 MiB document with
/// 2.7 million units in some forty milliseconds, and ten million units
/// end within half a second. A query of linear cost selects over a
/// document of a million nodes within the bound; a query whose cost grows
/// with the square of the document -- a filter with a descendant segment
/// under a descendant segment -- or a regexp over long texts reaches it
/// and gives up.
pub const MOST_WORK: u64 = 10_000_000;
