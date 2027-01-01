// SPDX-License-Identifier: Apache-2.0

//! Why a query or a regexp was refused: the character it was refused at,
//! counted from 1, what was expected there, and what was found.

use std::fmt;

/// What a reader found where it refused a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The text ended.
    End,
    /// This character.
    Character(char),
    /// Something larger than a character, said in words: an integer too
    /// large, a function's name, a query where a value was expected.
    Said(String),
}

impl fmt::Display for Found {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::End => formatter.write_str("the end of the text"),
            Self::Character(' ') => formatter.write_str("a space"),
            Self::Character(character @ '!'..='~') => write!(formatter, "'{character}'"),
            Self::Character(character) => write!(formatter, "U+{:04X}", u32::from(*character)),
            Self::Said(words) => formatter.write_str(words),
        }
    }
}

atomos_error::error! {
    /// A query or a regexp refused: where, what was expected there, and what
    /// was found instead. Its `Display` is one English line, such as "at
    /// character 4: expected a name or a wildcard after a dot, found '['".
    ///
    /// A character is said by itself where it is printable ASCII and by its
    /// code point otherwise (`U+000A`), so that a refusal never writes a
    /// control character to a terminal.
    #[error("at character {at}: expected {expected}, found {found}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// The character refused at, counted from 1 in the text read.
        at: usize,
        /// What was expected there.
        expected: &'static str,
        /// What was found there.
        found: Found,
    }
}

impl Refusal {
    /// A refusal of `text` at the byte `offset`, a character's boundary.
    pub(crate) fn new(text: &str, offset: usize, expected: &'static str, found: Found) -> Self {
        let before = text
            .char_indices()
            .take_while(|(index, _)| *index < offset)
            .count();
        Self {
            at: before + 1,
            expected,
            found,
        }
    }

    /// The character refused at, counted from 1 in the text read.
    #[must_use]
    pub fn at(&self) -> usize {
        self.at
    }

    /// What was expected there.
    #[must_use]
    pub fn expected(&self) -> &'static str {
        self.expected
    }

    /// What was found there.
    #[must_use]
    pub fn found(&self) -> &Found {
        &self.found
    }
}

#[cfg(test)]
mod tests {
    use super::{Found, Refusal};

    /// Equivalence partition of what was found, against `Found`'s
    /// documentation: the end, a space, printable ASCII by itself, any
    /// other character by its code point, and words as they are.
    #[test]
    fn what_was_found_is_said_in_each_of_its_forms() {
        assert_eq!(Found::End.to_string(), "the end of the text");
        assert_eq!(Found::Character(' ').to_string(), "a space");
        assert_eq!(Found::Character('[').to_string(), "'['");
        assert_eq!(Found::Character('\n').to_string(), "U+000A");
        assert_eq!(Found::Character('\u{1F600}').to_string(), "U+1F600");
        assert_eq!(Found::Said("words".to_owned()).to_string(), "words");
    }

    /// Boundary value of a refusal's place, against its documentation: the
    /// first character is 1, and a place is counted in characters, not in
    /// bytes, past a character of four bytes.
    #[test]
    fn a_refusal_counts_its_place_in_characters_from_one() {
        let first = Refusal::new("$", 0, "a test", Found::End);
        assert_eq!(first.at(), 1);
        let wide = Refusal::new("$['\u{1F600}'", 7, "a test", Found::End);
        assert_eq!(wide.at(), 5);
        assert_eq!(wide.expected(), "a test");
        assert_eq!(wide.found(), &Found::End);
        assert_eq!(
            wide.to_string(),
            "at character 5: expected a test, found the end of the text"
        );
    }
}
