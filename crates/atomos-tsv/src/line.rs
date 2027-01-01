// SPDX-License-Identifier: MIT OR Apache-2.0

//! A table's lines, each by its number and its first byte, and a line's
//! columns, each by its first byte: what a refusal's place is counted from.
//!
//! A line ends at a line feed, a carriage return before it taken off with
//! it, as `str::lines` ends one; so a carriage return anywhere else stays in
//! its line, where a column that holds it is refused. A place is counted
//! here, from the line it is on, rather than by an index of the whole text's
//! lines (atomos-text-location's `Lines`), which ends a line at a carriage
//! return alone too, and would count every later line one more than the
//! table's reader does.

use atomos_text_location::Location;

/// A line of a table: its number, from one, its first byte in the table,
/// and its text without its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Line<'t> {
    /// Its number, counting from one.
    pub(crate) number: usize,
    /// Its first byte in the table.
    pub(crate) start: usize,
    /// Its text, without its end.
    pub(crate) text: &'t str,
}

impl<'t> Line<'t> {
    /// `text` alone, as the first line of a table: for a reader handed one
    /// line.
    pub(crate) const fn alone(text: &'t str) -> Self {
        Self {
            number: 1,
            start: 0,
            text,
        }
    }

    /// The place of the byte `at` of the line: its line, its column in
    /// characters, and its offset in the table.
    pub(crate) fn place(&self, at: usize) -> Location {
        let before = self.text.get(..at).unwrap_or(self.text);
        let column = u64::try_from(before.chars().count()).map_or(u64::MAX, |count| count + 1);
        Location::new(
            u64::try_from(self.number).unwrap_or(u64::MAX),
            column,
            self.start + before.len(),
        )
    }

    /// Where the line ends, as a place: where a column it lacks would begin.
    pub(crate) fn end(&self) -> Location {
        self.place(self.text.len())
    }

    /// Whether the line is a table's prose, never a row: blank, white space
    /// alone, or begun with `#`.
    pub(crate) fn is_prose(&self) -> bool {
        self.text.trim().is_empty() || self.text.starts_with('#')
    }

    /// The line's columns, each by its first byte in the line.
    pub(crate) fn columns(&self) -> Columns<'t> {
        Columns {
            text: self.text,
            at: Some(0),
        }
    }
}

/// The lines of a table, in their order: [`lines`].
#[derive(Debug, Clone)]
pub(crate) struct Lines<'t> {
    text: &'t str,
    at: usize,
    number: usize,
}

/// The lines of the table `text`.
pub(crate) const fn lines(text: &str) -> Lines<'_> {
    Lines {
        text,
        at: 0,
        number: 0,
    }
}

impl<'t> Iterator for Lines<'t> {
    type Item = Line<'t>;

    fn next(&mut self) -> Option<Line<'t>> {
        let rest = self.text.get(self.at..).filter(|rest| !rest.is_empty())?;
        let (text, step) = match rest.split_once('\n') {
            Some((text, _)) => (text.strip_suffix('\r').unwrap_or(text), text.len() + 1),
            None => (rest, rest.len()),
        };
        self.number += 1;
        let line = Line {
            number: self.number,
            start: self.at,
            text,
        };
        self.at += step;
        Some(line)
    }
}

/// The columns of a line, a tab between two, each by its first byte in the
/// line: [`Line::columns`].
#[derive(Debug, Clone)]
pub(crate) struct Columns<'t> {
    text: &'t str,
    /// Where the next column begins; none past the last.
    at: Option<usize>,
}

impl<'t> Iterator for Columns<'t> {
    type Item = (usize, &'t str);

    fn next(&mut self) -> Option<(usize, &'t str)> {
        let at = self.at?;
        let rest = self.text.get(at..).unwrap_or_default();
        if let Some((column, _)) = rest.split_once('\t') {
            self.at = Some(at + column.len() + 1);
            Some((at, column))
        } else {
            self.at = None;
            Some((at, rest))
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;

    use super::{Line, lines};

    /// Verifies: REQ-CI-6087. Technique: partition over a line's ends --
    /// a line feed, a carriage return and a line feed, a carriage return
    /// alone inside a line and at the table's end, no end at all. Oracle:
    /// specification (`str::lines`, whose lines a table's reader numbers).
    #[test]
    fn a_line_ends_at_a_line_feed_and_is_numbered_as_str_lines_numbers_it() {
        for text in ["a\nb\r\nc\rd\n\ne\r", "", "\n", "a", "a\r\n\r\n"] {
            let read: Vec<&str> = lines(text).map(|line| line.text).collect();
            assert_eq!(read, text.lines().collect::<Vec<_>>(), "{text:?}");
        }
        let read: Vec<(usize, usize)> = lines("a\nb\r\nc")
            .map(|line| (line.number, line.start))
            .collect();
        assert_eq!(read, [(1, 0), (2, 2), (3, 5)]);
    }

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition over a
    /// place on a line -- its first byte, past a character of two bytes,
    /// its end, a line after the first. Oracle: specification
    /// (atomos-text-location: a column counts characters, from one).
    #[test]
    fn a_place_is_its_line_and_its_column_in_characters() {
        let line = Line {
            number: 3,
            start: 10,
            text: "\u{e9}a\tb",
        };
        assert_eq!(line.place(0), Location::new(3, 1, 10));
        assert_eq!(line.place(3), Location::new(3, 3, 13));
        assert_eq!(line.end(), Location::new(3, 5, 15));
        let columns: Vec<(usize, &str)> = line.columns().collect();
        assert_eq!(columns, [(0, "\u{e9}a"), (4, "b")]);
        assert_eq!(Line::alone("x").place(1), Location::new(1, 2, 1));
        let columns: Vec<(usize, &str)> = Line::alone("a\t").columns().collect();
        assert_eq!(columns, [(0, "a"), (2, "")]);
    }
}
