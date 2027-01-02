// SPDX-License-Identifier: MIT OR Apache-2.0

//! Where something is in a text: a byte range for the program, and a line
//! and a column for the person who has the file open -- the one place type
//! every reader of a text format names in its refusals (CONTRIBUTING §6,
//! "A refusal names its place", rule C-REFUSALS-1) -- and the kind of what a
//! reader found where a type took something else, [`ValueKind`], which a
//! refusal names in place of the value, which may be a secret (rule
//! C-SECRET-1) -- and what a name that is none was probably meant to be,
//! [`near`], the one suggestion every refusal of atomos makes.
//!
//! ```
//! use atomos_text_location::{Lines, Location};
//!
//! // A reader knows the byte it refuses; the person reading the refusal
//! // looks for a line and a column, which count characters.
//! let text = "port: 80\nname: Caf\u{e9} x\n";
//! let lines = Lines::of(text);
//! let refused = lines.location(text.find('x').expect("written"));
//! assert_eq!(refused, Location::new(2, 12, 21));
//! assert_eq!((refused.line(), refused.column()), (2, 12));
//! ```
//!
//! ## Why it is a crate of its own
//!
//! The readers of YAML, XML and JSON all name it, and none of them depends
//! on another: the type lies below them, so it is a leaf that depends on
//! nothing. It was atomos-yaml's until atomos-json became a reader of its
//! own (roadmap M3.104); it is not in atomos-error, whose one job is an
//! error said whole as one line, which a line index with its cache would
//! bend (decision 0248, as amended 2026-12-24 and 2026-12-27). Every caller
//! names it here, as `atomos_text_location::Location`: a crate does not
//! hand on another workspace crate's item (§5d rule 11).
//!
//! [`ValueKind`] is here for the same reason: atomos-json and atomos-yaml,
//! the two readers that implement serde's errors, name a refused value by
//! it, and neither depends on the other. It depends on `serde_core` alone --
//! serde's data model without its derive and without std -- whose
//! `Unexpected` it reads, and on nothing of this project (decision 0248, as
//! amended 2026-12-28).
//!
//! [`near`] is here for the same reason again: a refusal of the
//! configuration's readers and of the command line's reader, atomos-arguments,
//! says what was probably meant by one function with one threshold
//! (D-20261223-0309, one way; archreview-r117), and none of those readers
//! depends on another.
//!
//! [`duration`] is here for that reason too: the configuration's values
//! and the command line's arguments read a duration by one grammar
//! (D-20261223-0309; the coordinator's ruling on climovefields' review,
//! decision 2 (b)), and atomos-arguments, a leaf offered under MIT as well,
//! links no reader of the configuration's.

#![forbid(unsafe_code)]

pub mod duration;
mod kind;
pub mod near;

use std::cell::Cell;
use std::fmt;

pub use crate::kind::ValueKind;

/// A place in a text: its line and column, counted from one -- the column
/// in characters, as an editor counts them -- and its byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Location {
    line: u64,
    column: u64,
    offset: usize,
}

impl Location {
    /// No place: a value atomos made itself rather than read from a file.
    /// Its line and column are nought, which no text has.
    pub const UNKNOWN: Self = Self {
        line: 0,
        column: 0,
        offset: 0,
    };

    /// The line, counting from one; nought for [`Location::UNKNOWN`].
    #[must_use]
    pub const fn line(self) -> u64 {
        self.line
    }

    /// The column, counting from one, in characters; nought for
    /// [`Location::UNKNOWN`].
    #[must_use]
    pub const fn column(self) -> u64 {
        self.column
    }

    /// The byte offset in the text, counting from nought.
    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Whether this is a place in a text, rather than [`Location::UNKNOWN`].
    #[must_use]
    pub const fn is_known(self) -> bool {
        self.line != 0
    }

    /// A place made of its parts: for a value a test or a module makes as
    /// though it had been read there.
    #[must_use]
    pub const fn new(line: u64, column: u64, offset: usize) -> Self {
        Self {
            line,
            column,
            offset,
        }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "line {}, column {}", self.line, self.column)
    }
}

/// A stretch of a text, in bytes: where an event begins and where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Span {
    /// The first byte.
    pub start: usize,
    /// The byte after the last.
    pub end: usize,
}

impl Span {
    /// The stretch from `start` to `end`.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// The empty stretch at `at`.
    #[must_use]
    pub const fn at(at: usize) -> Self {
        Self { start: at, end: at }
    }

    /// Its bytes, as a range to index the text with.
    #[must_use]
    pub const fn range(self) -> std::ops::Range<usize> {
        self.start..self.end
    }
}

/// The lines of a text, to say a byte offset as a line and a column.
///
/// Built once per text, in one pass. A column counts the characters before
/// the offset on its line, and a text read in order asks about offsets that
/// grow: the last answer is kept, so that a line is counted once however
/// many places on it are asked about -- a flow list of ten thousand items on
/// one line would otherwise be counted from its start for each. A byte order
/// mark that begins the text is no column: an editor shows none. A line
/// ends with a line feed, a carriage return and a line feed, or a carriage
/// return alone, as XML 1.0 (section 2.11) and YAML 1.2 (section 5.4) both
/// end one.
#[derive(Debug)]
pub struct Lines<'a> {
    text: &'a str,
    /// Where each line starts, in bytes.
    starts: Vec<usize>,
    /// Where the first line's columns start: past a byte order mark.
    first: usize,
    /// The last place asked about: its line's index, its offset and its
    /// column.
    last: Cell<(usize, usize, u64)>,
}

impl<'a> Lines<'a> {
    /// The lines of `text`.
    #[must_use]
    pub fn of(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        let mut starts = vec![0];
        starts.extend(
            bytes
                .iter()
                .enumerate()
                .filter(|&(at, _)| ends_line(bytes, at))
                .map(|(at, _)| at + 1),
        );
        let first = if text.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        Self {
            text,
            starts,
            first,
            last: Cell::new((0, first, 1)),
        }
    }

    /// The place of the byte at `offset`, which is clamped to the text and
    /// moved back to the start of a character it falls inside.
    #[must_use]
    pub fn location(&self, offset: usize) -> Location {
        let offset = self.text.floor_char_boundary(offset);
        let index = self.starts.partition_point(|&start| start <= offset) - 1;
        let start = if index == 0 {
            self.first.min(offset)
        } else {
            self.starts[index]
        };
        let (last_index, last_offset, last_column) = self.last.get();
        let column = if last_index == index && (start..=offset).contains(&last_offset) {
            last_column + characters(&self.text[last_offset..offset])
        } else {
            1 + characters(&self.text[start..offset])
        };
        self.last.set((index, offset, column));
        Location {
            line: u64::try_from(index).map_or(u64::MAX, |index| index + 1),
            column,
            offset,
        }
    }
}

/// How many characters `text` holds, as a column counts them.
fn characters(text: &str) -> u64 {
    u64::try_from(text.chars().count()).unwrap_or(u64::MAX)
}

/// Whether the byte at `at` of `bytes` ends a line: a line feed, or a
/// carriage return no line feed follows.
fn ends_line(bytes: &[u8], at: usize) -> bool {
    bytes[at] == b'\n' || (bytes[at] == b'\r' && bytes.get(at + 1) != Some(&b'\n'))
}

impl Location {
    /// The place of the byte at `offset` in `text`, as [`Lines::location`]
    /// says it, counted in one pass that holds nothing: for a reader that
    /// names one place and reads no further -- a refusal -- where the index
    /// of [`Lines`] would hold a start for every line of the text.
    #[must_use]
    pub fn in_text(text: &str, offset: usize) -> Self {
        let offset = text.floor_char_boundary(offset);
        let bytes = text.as_bytes();
        let mut line = 1;
        let mut start = if text.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8().min(offset)
        } else {
            0
        };
        for at in (0..offset).filter(|&at| ends_line(bytes, at)) {
            line += 1;
            start = at + 1;
        }
        Self {
            line,
            column: 1 + characters(&text[start..offset]),
            offset,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Lines, Location, Span};

    #[test]
    fn a_place_is_its_line_and_column_from_one() {
        let lines = Lines::of("a: 1\nbb: 2\n");
        assert_eq!(lines.location(0), Location::new(1, 1, 0));
        assert_eq!(lines.location(3), Location::new(1, 4, 3));
        assert_eq!(lines.location(5), Location::new(2, 1, 5));
        assert_eq!(lines.location(9), Location::new(2, 5, 9));
        assert_eq!(lines.location(11), Location::new(3, 1, 11));
    }

    #[test]
    fn a_line_ends_with_a_line_feed_a_carriage_return_or_both() {
        // Partition: each of the three line ends, and a carriage return
        // and a line feed as one end, not two. Oracle: XML 1.0, section
        // 2.11, and YAML 1.2, section 5.4; the places counted by hand.
        let lines = Lines::of("a\nb\r\nc\rd\r\re");
        assert_eq!(lines.location(2), Location::new(2, 1, 2));
        assert_eq!(lines.location(4), Location::new(2, 3, 4));
        assert_eq!(lines.location(5), Location::new(3, 1, 5));
        assert_eq!(lines.location(7), Location::new(4, 1, 7));
        assert_eq!(lines.location(9), Location::new(5, 1, 9));
        assert_eq!(lines.location(10), Location::new(6, 1, 10));
    }

    #[test]
    fn a_column_counts_characters_not_bytes() {
        let lines = Lines::of("k: \u{e9}t\u{e9}\n");
        // The second e-acute starts at byte 6, the sixth character.
        assert_eq!(lines.location(6).column(), 6);
        // Inside a character, the place is the character's.
        assert_eq!(lines.location(7).column(), 6);
        assert_eq!(lines.location(7).offset(), 6);
    }

    #[test]
    fn a_column_is_the_same_asked_in_any_order() {
        let text = "x: [\u{e9}, b, \u{e9}, d]\ny: 2\n";
        let forward = Lines::of(text);
        let ahead: Vec<_> = (0..text.len()).map(|at| forward.location(at)).collect();
        let backward = Lines::of(text);
        let behind: Vec<_> = (0..text.len())
            .rev()
            .map(|at| backward.location(at))
            .collect();
        assert_eq!(ahead, behind.into_iter().rev().collect::<Vec<_>>());
    }

    #[test]
    fn a_byte_order_mark_is_no_column() {
        let lines = Lines::of("\u{feff}ab: x\ny\n");
        assert_eq!(lines.location(0), Location::new(1, 1, 0));
        assert_eq!(lines.location(3), Location::new(1, 1, 3));
        assert_eq!(lines.location(7), Location::new(1, 5, 7));
        assert_eq!(lines.location(9), Location::new(2, 1, 9));
        // Asked out of order, the same.
        assert_eq!(lines.location(4), Location::new(1, 2, 4));
        assert_eq!(lines.location(3), Location::new(1, 1, 3));
    }

    #[test]
    fn a_place_inside_a_character_is_the_character_s_start() {
        // Technique: exhaustive, every offset of a text of characters of
        // one to four bytes and three past its end. Oracle: the starts of
        // its characters, as `char_indices` gives them.
        let text = "a\u{e9}\u{20ac}\u{1f600}\nb";
        let lines = Lines::of(text);
        let starts: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
        for offset in 0..text.len() + 3 {
            let start = starts
                .iter()
                .copied()
                .chain([text.len()])
                .filter(|start| *start <= offset)
                .max()
                .unwrap_or(0);
            assert_eq!(lines.location(offset).offset(), start, "{offset}");
        }
    }

    #[test]
    fn a_place_past_the_end_is_the_end() {
        let lines = Lines::of("ab");
        assert_eq!(lines.location(99), Location::new(1, 3, 2));
    }

    #[test]
    fn an_unknown_place_says_it_is_none() {
        assert!(!Location::UNKNOWN.is_known());
        assert!(Location::new(1, 1, 0).is_known());
        assert_eq!(Location::new(3, 7, 20).to_string(), "line 3, column 7");
    }

    #[test]
    fn a_span_is_a_range_of_bytes() {
        assert_eq!(Span::new(2, 5).range(), 2..5);
        assert_eq!(Span::at(4), Span::new(4, 4));
    }

    #[test]
    fn a_place_counted_without_an_index_is_the_index_s() {
        // Technique: exhaustive, every offset of texts of each line end, a
        // byte order mark, characters of one to four bytes, none, and three
        // offsets past their end. Oracle: `Lines`, which the tests above
        // hold to the places counted by hand.
        for text in [
            "a\nb\r\nc\rd\r\re",
            "\u{feff}ab: x\ny\n",
            "a\u{e9}\u{20ac}\u{1f600}\nb\r",
            "\r\n",
            "",
        ] {
            for offset in 0..text.len() + 3 {
                assert_eq!(
                    Location::in_text(text, offset),
                    Lines::of(text).location(offset),
                    "{text:?} at {offset}"
                );
            }
        }
        assert_eq!(
            Location::in_text("x\r\nk: \u{e9}t\u{e9}", 9),
            Location::new(2, 6, 9)
        );
    }
}
