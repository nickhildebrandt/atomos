// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one escape of a table's column: what a column holds of the two
//! characters that part columns and rows -- a tab, a line's end -- written so
//! that it parts neither, and read back as it was.
//!
//! Four characters are escaped, each as a backslash and a letter: a backslash
//! as `\\`, a tab as `\t`, a line feed as `\n` and a carriage return as
//! `\r` -- the escapes of the `text/tab-separated-values` writers that escape
//! at all (PostgreSQL's `COPY ... TEXT`, MySQL's `LOAD DATA`), less what
//! either adds beyond the four, so that an escaped column is a column of the
//! table by construction. A backslash before anything else, or at a column's
//! end, is no escape, and is refused where it stands: a column read is the
//! column written, never a guess at what a hand meant (C-REFUSALS-1).
//!
//! The backslash is escaped first, so that what is escaped and what is
//! written plainly never meet: the escape is injective, and [`unescape`] is
//! its inverse.

use std::borrow::Cow;

/// The characters the one escape writes, each beside the letter that
/// follows its backslash.
const ESCAPES: [(char, char); 4] = [('\\', '\\'), ('\t', 't'), ('\n', 'n'), ('\r', 'r')];

/// A backslash that begins no escape: where it stands in the column, in
/// bytes, and what follows it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", crate::Misfit::Escape(self.written()))]
pub struct UnknownEscape {
    /// The backslash's byte in the column, counting from nought.
    pub at: usize,
    /// The character after it, where the column has one.
    pub following: Option<char>,
}

impl UnknownEscape {
    /// The escape as it was written: the backslash and what follows it.
    #[must_use]
    pub fn written(&self) -> String {
        self.following
            .map_or_else(|| "\\".to_owned(), |following| format!("\\{following}"))
    }
}

/// `text` written as a column: each backslash, tab, line feed and carriage
/// return as its escape -- the text itself, borrowed, where it holds none.
#[must_use]
pub fn escape(text: &str) -> Cow<'_, str> {
    if !text.contains(['\\', '\t', '\n', '\r']) {
        return Cow::Borrowed(text);
    }
    let mut written = String::with_capacity(text.len() + 8);
    for character in text.chars() {
        match ESCAPES.iter().find(|(plain, _)| *plain == character) {
            Some((_, letter)) => {
                written.push('\\');
                written.push(*letter);
            }
            None => written.push(character),
        }
    }
    Cow::Owned(written)
}

/// The column `written` as it was before [`escape`]: the column itself,
/// borrowed, where it holds no backslash.
///
/// # Errors
///
/// [`UnknownEscape`]: the first backslash that begins none of the four escapes,
/// at its byte.
pub fn unescape(written: &str) -> Result<Cow<'_, str>, UnknownEscape> {
    if !written.contains('\\') {
        return Ok(Cow::Borrowed(written));
    }
    let mut text = String::with_capacity(written.len());
    let mut characters = written.char_indices();
    while let Some((at, character)) = characters.next() {
        if character != '\\' {
            text.push(character);
            continue;
        }
        let following = characters.next().map(|(_, following)| following);
        let plain = following.and_then(|following| {
            ESCAPES
                .iter()
                .find(|(_, letter)| *letter == following)
                .map(|(plain, _)| *plain)
        });
        match plain {
            Some(plain) => text.push(plain),
            None => return Err(UnknownEscape { at, following }),
        }
    }
    Ok(Cow::Owned(text))
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use proptest::prelude::*;

    use super::{UnknownEscape, escape, unescape};

    /// Verifies: REQ-CI-6087, REQ-TEST-612. Technique: partition over a column's
    /// characters -- none to escape, each of the four, a backslash before
    /// each letter. Oracle: specification (the one escape: a backslash, a
    /// tab, a line feed and a carriage return, each a backslash and its
    /// letter, the backslash first).
    #[test]
    fn each_of_the_four_is_written_as_a_backslash_and_its_letter() {
        assert!(matches!(escape("a b"), Cow::Borrowed("a b")));
        assert_eq!(escape("a\\b"), "a\\\\b");
        assert_eq!(escape("a\tb"), "a\\tb");
        assert_eq!(escape("a\nb"), "a\\nb");
        assert_eq!(escape("a\rb"), "a\\rb");
        assert_eq!(escape("\\t"), "\\\\t");
        assert_eq!(escape("caf\u{e9}\t"), "caf\u{e9}\\t");
    }

    /// Verifies: REQ-CI-6087, REQ-TEST-612. Technique: partition over a backslash in a
    /// written column -- each of the four escapes, an unknown letter, a
    /// backslash at the column's end, none at all. Oracle: specification
    /// (C-REFUSALS-1: an escape the four do not name is refused at its
    /// byte, never kept).
    #[test]
    fn a_column_reads_back_and_an_unknown_escape_is_refused_at_its_byte() {
        assert!(matches!(unescape("a b"), Ok(Cow::Borrowed("a b"))));
        assert_eq!(
            unescape("a\\\\b\\tc\\nd\\re").as_deref(),
            Ok("a\\b\tc\nd\re")
        );
        assert_eq!(
            unescape("ab\\q"),
            Err(UnknownEscape {
                at: 2,
                following: Some('q')
            })
        );
        assert_eq!(
            unescape("\u{e9}\\"),
            Err(UnknownEscape {
                at: 2,
                following: None
            })
        );
        assert_eq!(
            unescape("\\x41"),
            Err(UnknownEscape {
                at: 0,
                following: Some('x')
            })
        );
        assert_eq!(
            atomos_error::said(&unescape("a\\q").expect_err("refused")),
            "has the unknown escape `\\q`: write a backslash as `\\\\`, a tab as `\\t`, a line \
             feed as `\\n` and a carriage return as `\\r`"
        );
        assert_eq!(
            atomos_error::said(&unescape("a\\").expect_err("refused")),
            "has the unknown escape `\\`: write a backslash as `\\\\`, a tab as `\\t`, a line \
             feed as `\\n` and a carriage return as `\\r`"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6087. Technique: property. Oracle: invariant
        /// (the escape is injective and its inverse reads it back; what it
        /// writes holds no tab and no line's end, so it is a column).
        #[test]
        fn escape_and_unescape_are_inverse_and_an_escaped_column_parts_nothing(
            text in "[\\PC\t\n\r\\\\]{0,40}",
        ) {
            let written = escape(&text);
            prop_assert!(!written.contains(['\t', '\n', '\r']));
            let read = unescape(&written);
            prop_assert_eq!(read.as_deref(), Ok(text.as_str()));
        }

        /// Verifies: REQ-CI-6087. Technique: property. Oracle: invariant
        /// (whatever is read back is written as it was read: a column that
        /// reads is the escape of what it reads as).
        #[test]
        fn a_column_that_reads_is_the_escape_of_what_it_reads_as(
            written in "[a-z\\\\tnrq]{0,20}",
        ) {
            if let Ok(text) = unescape(&written) {
                prop_assert_eq!(escape(&text), written.as_str());
            }
        }
    }
}
