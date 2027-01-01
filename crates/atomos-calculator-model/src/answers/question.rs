// SPDX-License-Identifier: GPL-3.0-or-later

//! A question to the answers helper: an expression the person typed into
//! the shell's search, and the radix of their locale, which the helper,
//! confined, cannot read. One datagram: the radix, a line feed, and the
//! expression, UTF-8. The helper reads what the Calculator's side wrote,
//! and the Calculator's side wrote what the shell's search -- any process
//! of the person's -- sent: the reader is held to its bounds and fuzzed
//! (`read_calculator_question`, R18.2).

/// The bytes of a question at most: a radix of four bytes, the line
/// feed, and an expression of [`crate::budget::Limits::search`]'s characters, four bytes
/// each at most.
pub const MAXIMUM_QUESTION: usize = 4 + 1 + 4 * SEARCH_CHARACTERS;

/// The characters of an expression at most: the search's budget's.
const SEARCH_CHARACTERS: usize = crate::budget::Limits::search().input_characters;

atomos_error::error! {
    /// A question that does not read, or could not be asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// More bytes than [`MAXIMUM_QUESTION`].
        #[error("a question of {0} bytes, more than {MAXIMUM_QUESTION}")]
        Long(usize),
        /// Bytes that are no UTF-8.
        #[error("a question that is no UTF-8")]
        Encoding,
        /// No line feed after the radix.
        #[error("a question without its radix's line")]
        Unparted,
        /// A radix that is not one character, or is a letter, a digit, white
        /// space or a control character.
        #[error("a radix that is no one mark: {0:?}")]
        Radix(String),
        /// An expression of no character but white space.
        #[error("an empty expression")]
        Empty,
        /// An expression longer than the search's budget allows.
        #[error("an expression of {0} characters, more than {SEARCH_CHARACTERS}")]
        Expression(usize),
        /// An expression with a control character, a line feed among them.
        #[error("an expression with a control character")]
        Control,
    }
}

/// A question: an expression and the radix it is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The expression.
    expression: String,
    /// The radix.
    radix: char,
}

impl Question {
    /// The question of `expression` with `radix`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where either is outside the bounds [`read`] holds a
    /// question to.
    pub fn new(expression: &str, radix: char) -> Result<Self, Malformed> {
        if !is_mark(radix) {
            return Err(Malformed::Radix(radix.to_string()));
        }
        if expression.trim().is_empty() {
            return Err(Malformed::Empty);
        }
        let characters = expression.chars().count();
        if characters > SEARCH_CHARACTERS {
            return Err(Malformed::Expression(characters));
        }
        if expression.chars().any(char::is_control) {
            return Err(Malformed::Control);
        }
        Ok(Self {
            expression: expression.to_owned(),
            radix,
        })
    }

    /// The expression.
    #[must_use]
    pub fn expression(&self) -> &str {
        &self.expression
    }

    /// The radix.
    #[must_use]
    pub const fn radix(&self) -> char {
        self.radix
    }

    /// The question as a datagram.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        format!("{}\n{}", self.radix, self.expression).into_bytes()
    }
}

/// Whether `radix` may be a radix: a mark, no letter, digit, white space
/// or control character.
fn is_mark(radix: char) -> bool {
    !(radix.is_alphanumeric() || radix.is_whitespace() || radix.is_control())
}

/// The question of a datagram.
///
/// # Errors
///
/// [`Malformed`], saying what does not read.
pub fn read(input: &[u8]) -> Result<Question, Malformed> {
    if input.len() > MAXIMUM_QUESTION {
        return Err(Malformed::Long(input.len()));
    }
    let text = std::str::from_utf8(input).map_err(|_| Malformed::Encoding)?;
    let (radix, expression) = text.split_once('\n').ok_or(Malformed::Unparted)?;
    let mut characters = radix.chars();
    match (characters.next(), characters.next()) {
        (Some(radix), None) => Question::new(expression, radix),
        _ => Err(Malformed::Radix(radix.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MAXIMUM_QUESTION, Malformed, Question, read};

    /// Verifies: R18.2. Technique: partition (a question, each way one
    /// does not read). Oracle: specification (the datagram's form above).
    #[test]
    fn a_question_reads_and_every_malformed_one_is_refused_by_its_fault() {
        assert_eq!(read(b",\n1,5 + 2").ok(), Question::new("1,5 + 2", ',').ok());
        assert_eq!(
            read(&vec![b'1'; MAXIMUM_QUESTION + 1]),
            Err(Malformed::Long(MAXIMUM_QUESTION + 1))
        );
        assert_eq!(read(b".\n\xff"), Err(Malformed::Encoding));
        assert_eq!(read(b"1+1"), Err(Malformed::Unparted));
        assert_eq!(read(b"..\n1"), Err(Malformed::Radix("..".to_owned())));
        assert_eq!(read(b"\n1"), Err(Malformed::Radix(String::new())));
        assert_eq!(read(b"a\n1"), Err(Malformed::Radix("a".to_owned())));
        assert_eq!(read(b".\n  "), Err(Malformed::Empty));
        assert_eq!(read(b".\n1\n2"), Err(Malformed::Control));
        let long = format!(".\n{}", "1".repeat(257));
        assert_eq!(read(long.as_bytes()), Err(Malformed::Expression(257)));
        assert!(read(format!(".\n{}", "1".repeat(256)).as_bytes()).is_ok());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R18.2. Technique: property. Oracle: relation (what
        /// is written reads back as itself).
        #[test]
        fn a_question_written_reads_back(
            expression in "[0-9a-z+*/^() .,-]{1,256}",
            radix in prop::sample::select(vec!['.', ',', '\u{66b}']),
        ) {
            if let Ok(question) = Question::new(&expression, radix) {
                prop_assert_eq!(read(&question.bytes()), Ok(question));
            }
        }

        /// Verifies: R18.2. Technique: property. Oracle: invariant (no
        /// input panics; what reads is within its bounds).
        #[test]
        fn any_bytes_are_read_or_refused(input in prop::collection::vec(any::<u8>(), 0..1200)) {
            if let Ok(question) = read(&input) {
                prop_assert!(question.bytes().len() <= MAXIMUM_QUESTION);
            }
        }
    }
}
