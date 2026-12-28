// SPDX-License-Identifier: Apache-2.0

//! atomos's own YAML reader: the subset of YAML 1.2 every configuration,
//! settings file and template of atomos is written in, read by one grammar
//! ([decision 0126](../../../docs/decisions/0126-atomos-yaml.md)).
//!
//! Three readers stand on that grammar, so that nothing reads a file
//! otherwise than another:
//!
//! - [`read`], a type through serde: each field's type says what its value
//!   is, and every refusal names the line and column and what the field
//!   takes there, in the words of the file; a value it refuses it names by
//!   its kind, never by the value or the word (C-SECRET-1).
//! - [`events`], the text as events with the bytes each covers, comments
//!   among them: what the configuration editor lays a file out from.
//! - [`document`], the text as nodes, a scalar value replaceable by data
//!   before a type is read from them: what substitution works on.
//! - [`resolution`], what a plain scalar is, for whoever writes one.
//! - [`elsewhere`], what YAML 1.1 and 1.2 take a plain scalar for where
//!   atomos reads text: where a value of any kind goes, such a word is
//!   refused, to be written in quotes (Q-525).
//! - [`near`], what a name that is none was probably meant to be: the
//!   suggestion every refusal of atomos makes.
//! - [`excerpt`], the line a refusal is about as a refusal shows it: every
//!   value masked, the keys, the indentation and the punctuation as written.
//!
//! And one writer of the forms only a writer chooses: [`write`](mod@write),
//! text as a double-quoted scalar or a literal block, every character a
//! person could not see as it is written escaped -- what the configuration
//! editor and the settings file write their text with.
//!
//! **The subset.** Block and flow collections, plain, single- and
//! double-quoted scalars on one line, literal block scalars (`|`), and
//! comments. Left out, each refused where it begins with what to write
//! instead ([`Construct`]): anchors, aliases, tags, directives, document
//! markers and a second document, explicit keys, folded block scalars, a
//! plain or quoted scalar over several lines, a list or a table as a key,
//! a carriage return, and a tab where YAML counts indentation. A key is
//! written once in a table. `true` and `false` are the truth values,
//! decimal digits the numbers; everything else plain is text -- but where
//! a value of any kind goes, a word another reader of YAML takes for
//! another kind, `yes` or `0644`, is refused ([`Kind::ReadOtherwise`]).
//!
//! **Bounds.** A text holds at most [`MOST_BYTES`], [`MOST_VALUES`] values
//! nested at most [`MOST_DEPTH`] deep, and a key at most [`LONGEST_KEY`]
//! characters: what reading costs is bounded by the text's length, and the
//! reader's own stack by the depth.

#![forbid(unsafe_code)]

mod de;
pub mod document;
mod elsewhere;
mod error;
pub mod events;
pub mod excerpt;
pub mod near;
mod refused;
mod resolution;
mod spanned;
mod tree;
pub mod write;

use serde::Deserialize;

pub use crate::elsewhere::{Elsewhere, Other, Versions, elsewhere};
pub use crate::error::{
    Construct, Error, Expected, Found, Key, Kind, LONGEST_KEY, LONGEST_NAMED_WORD, MOST_BYTES,
    MOST_DEPTH, MOST_VALUES, Refusals, Shape, Trap,
};
pub use crate::refused::{Refused, refuse};
pub use crate::resolution::{Resolution, is_number_elsewhere, is_truth_elsewhere, resolution};
pub use crate::spanned::{SPANNED_DEFINED, SPANNED_NAME, SPANNED_VALUE, Spanned};

/// `text` read as a `T`.
///
/// # Errors
///
/// [`Error`], at its line and column: where the text is not atomos's YAML,
/// and where a value is not what its field takes.
pub fn read<'a, T: Deserialize<'a>>(text: &'a str) -> Result<T, Error> {
    document::Document::read(text)?.read_as()
}
