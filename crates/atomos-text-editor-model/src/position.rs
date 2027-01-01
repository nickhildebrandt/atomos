// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-page-actions.c`, `src/editor-application.c`;
//! ported to Rust, every number bounded and a missing column said as one.
//!
//! A place in a document a person names: the go-to-line bar's `12` or
//! `12:4`, and the command line's `+12:4` (GNOME Text Editor's
//! `editor_page_actions_goto_line`, `src/editor-page-actions.c`, and
//! `parse_line_and_offset`, `src/editor-application.c`).
//!
//! Lines and columns are counted from one, as a person counts them and as
//! the position label shows them; a line without a column means its first
//! character that is not white space, as upstream moves there.
//!
//! Upstream read both with `sscanf ("%u:%u")`, which wraps a number past
//! `u32::MAX` around and takes `12:x` as `12`; and its command line left the
//! column of `+12` uninitialised, assigning zero to the pointer rather than
//! to the column it points to (`editor-application.c:490`), so a file opened
//! with `+12` landed on whatever column the stack held. Here a number is
//! bounded, the whole text is read, and a missing column is said as one.

use std::fmt;
use std::str::FromStr;

/// The most digits a line or a column is written with: no document has more
/// lines than a `u32` counts, as `GtkTextBuffer` numbers them.
const DIGITS: usize = 10;

/// A line, and the column on it where one was named; both counted from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// The line, from one.
    pub line: u32,
    /// The column, from one, where one was named.
    pub column: Option<u32>,
}

impl Position {
    /// The line as `GtkTextBuffer` counts it, from zero; the first line for a
    /// line named zero, as upstream takes it.
    #[must_use]
    pub const fn line_index(self) -> u32 {
        self.line.saturating_sub(1)
    }

    /// The column as `GtkTextBuffer` counts it, from zero, where one was
    /// named; the first for a column named zero.
    #[must_use]
    pub fn column_index(self) -> Option<u32> {
        self.column.map(|column| column.saturating_sub(1))
    }
}

impl fmt::Display for Position {
    /// The position as a person writes it: `12`, or `12:4`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.column {
            Some(column) => write!(formatter, "{}:{column}", self.line),
            None => write!(formatter, "{}", self.line),
        }
    }
}

/// Why a text names no position.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The text is empty, or has no line before its colon.
    #[error("no line is named")]
    NoLine,
    /// A character that is neither a digit nor the one colon.
    #[error("{found:?} is not a digit")]
    NotDigit {
        /// The character.
        found: char,
    },
    /// A number longer than a line or a column is counted in.
    #[error("{digits} digits are more than a line or a column has")]
    TooLong {
        /// How many digits.
        digits: usize,
    },
    /// A number past what a line or a column is counted in.
    #[error("{number} is past the last line or column a document can have")]
    TooLarge {
        /// The number, as written.
        number: String,
    },
}

/// The position `text` names: `line` or `line:column`, digits alone.
///
/// # Errors
///
/// [`Error`] where `text` names no line, holds anything but digits and one
/// colon, or names a number past `u32::MAX`.
pub fn read(text: &str) -> Result<Position, Error> {
    let (line, column) = match text.split_once(':') {
        Some((line, column)) => (line, Some(column)),
        None => (text, None),
    };
    if line.is_empty() {
        return Err(Error::NoLine);
    }
    let line = number(line)?;
    // `12:` names the line alone, as upstream's `sscanf` read it.
    let column = match column {
        Some("") | None => None,
        Some(column) => Some(number(column)?),
    };
    Ok(Position { line, column })
}

impl FromStr for Position {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        read(text)
    }
}

/// The number `digits` writes.
fn number(digits: &str) -> Result<u32, Error> {
    if let Some(found) = digits.chars().find(|character| !character.is_ascii_digit()) {
        return Err(Error::NotDigit { found });
    }
    if digits.len() > DIGITS {
        return Err(Error::TooLong {
            digits: digits.len(),
        });
    }
    digits.parse().map_err(|_| Error::TooLarge {
        number: digits.to_owned(),
    })
}

/// Whether a character may be typed into the go-to-line bar: a digit or
/// the colon (upstream's `goto_line_entry_insert_text_cb`).
#[must_use]
pub const fn typable(character: char) -> bool {
    character.is_ascii_digit() || character == ':'
}

#[cfg(test)]
mod tests {
    use super::{Error, Position, read, typable};

    #[test]
    fn a_line_alone_names_no_column() {
        assert_eq!(
            read("12"),
            Ok(Position {
                line: 12,
                column: None
            })
        );
        assert_eq!(
            read("12:"),
            Ok(Position {
                line: 12,
                column: None
            })
        );
    }

    #[test]
    fn a_line_and_column_are_read_and_written_back() {
        let position =
            read("12:4").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(position.to_string(), "12:4");
        assert_eq!(position.line_index(), 11);
        assert_eq!(position.column_index(), Some(3));
        let parsed = "7".parse::<Position>();
        assert_eq!(
            parsed,
            Ok(Position {
                line: 7,
                column: None
            })
        );
        assert_eq!(
            parsed.map(|position| (position.to_string(), position.column_index())),
            Ok(("7".to_owned(), None))
        );
    }

    #[test]
    fn line_and_column_zero_mean_the_first() {
        let position = read("0:0").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (position.line_index(), position.column_index()),
            (0, Some(0))
        );
    }

    #[test]
    fn what_names_no_number_is_refused() {
        assert_eq!(read(""), Err(Error::NoLine));
        assert_eq!(read(":4"), Err(Error::NoLine));
        assert_eq!(read("12:x"), Err(Error::NotDigit { found: 'x' }));
        assert_eq!(read("1 2"), Err(Error::NotDigit { found: ' ' }));
        assert_eq!(read("1:2:3"), Err(Error::NotDigit { found: ':' }));
        assert_eq!(read("12345678901"), Err(Error::TooLong { digits: 11 }));
        assert_eq!(
            read("4294967296"),
            Err(Error::TooLarge {
                number: "4294967296".to_owned()
            })
        );
        assert_eq!(
            read("4294967295").map(|position| position.line),
            Ok(u32::MAX)
        );
        assert_eq!(
            Error::NotDigit { found: 'x' }.to_string(),
            "'x' is not a digit"
        );
    }

    #[test]
    fn only_digits_and_the_colon_are_typable() {
        assert!(typable('0') && typable('9') && typable(':'));
        assert!(!typable('a') && !typable(' ') && !typable('\u{661}'));
    }
}
