// SPDX-License-Identifier: GPL-3.0-or-later

//! The answers helper's answer to a question: the value written, or none
//! and why. One datagram: `=` and the value; `~` where the value is the
//! expression itself; `!` and the word of the error's kind
//! ([`Kind::word`]). The Calculator's side reads what a helper wrote that
//! read the person's expression: the reader is held to its bounds.
//!
//! Before its first answer the helper says once that it is ready
//! ([`READY`]): it has taken its channel and confined itself, and reads
//! its questions now. The Calculator's side counts a question's wait from
//! that word, so that the helper's start -- a program run, mostly a wait
//! for a processor on a loaded machine -- is never taken for a slow
//! answer ([`super::answerer`]).

use crate::error::Kind;

/// The helper's word that it is ready, its first datagram: `+`.
pub const READY: &[u8] = b"+";

/// The bytes of an answer at most: a value of the search's 256 output
/// digits, its exponent and its signs, written in characters of three
/// bytes at most.
pub const MAXIMUM_ANSWER: usize = 2048;

atomos_error::error! {
    /// An answer that does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// More bytes than [`MAXIMUM_ANSWER`].
        #[error("an answer of {0} bytes, more than {MAXIMUM_ANSWER}")]
        Long(usize),
        /// Bytes that are no UTF-8.
        #[error("an answer that is no UTF-8")]
        Encoding,
        /// No mark it begins with, or an unknown one.
        #[error("an answer of no kind")]
        Unmarked,
        /// A value of nothing.
        #[error("an empty value")]
        Empty,
        /// The word of no error's kind.
        #[error("an error's kind of no word: {0:?}")]
        Kind(String),
        /// A first datagram that is not the helper's word that it is ready.
        #[error("a first word that is not the helper's readiness")]
        Unready,
    }
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The value, written.
    Value(String),
    /// The value is the expression itself, a number written out.
    Echo,
    /// No value, and the kind of why.
    None(Kind),
}

impl Answer {
    /// The answer as a datagram.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Value(value) => format!("={value}").into_bytes(),
            Self::Echo => b"~".to_vec(),
            Self::None(kind) => format!("!{}", kind.word()).into_bytes(),
        }
    }
}

/// The answer of a datagram.
///
/// # Errors
///
/// [`Malformed`], saying what does not read.
pub fn read(input: &[u8]) -> Result<Answer, Malformed> {
    if input.len() > MAXIMUM_ANSWER {
        return Err(Malformed::Long(input.len()));
    }
    let text = std::str::from_utf8(input).map_err(|_| Malformed::Encoding)?;
    if let Some(value) = text.strip_prefix('=') {
        if value.is_empty() {
            return Err(Malformed::Empty);
        }
        return Ok(Answer::Value(value.to_owned()));
    }
    if text == "~" {
        return Ok(Answer::Echo);
    }
    let word = text.strip_prefix('!').ok_or(Malformed::Unmarked)?;
    Kind::ALL
        .into_iter()
        .find(|kind| kind.word() == word)
        .map(Answer::None)
        .ok_or_else(|| Malformed::Kind(word.to_owned()))
}

/// The helper's first datagram read: its word that it is ready.
///
/// # Errors
///
/// [`Malformed::Unready`] for anything else.
pub fn ready(input: &[u8]) -> Result<(), Malformed> {
    if input == READY {
        Ok(())
    } else {
        Err(Malformed::Unready)
    }
}

#[cfg(test)]
mod tests {
    use super::{Answer, MAXIMUM_ANSWER, Malformed, READY, read, ready};
    use crate::error::Kind;

    /// Verifies: R18.2. Technique: partition (the word itself; an answer,
    /// a word with a byte more, nothing). Oracle: specification (the
    /// helper's first datagram, `+`, and nothing else).
    #[test]
    fn the_helper_s_readiness_is_its_word_alone() {
        assert_eq!(ready(READY), Ok(()));
        assert_eq!(ready(b"+"), Ok(()));
        for other in [
            Answer::Value("4".to_owned()).bytes(),
            b"++".to_vec(),
            Vec::new(),
        ] {
            assert_eq!(ready(&other), Err(Malformed::Unready), "{other:?}");
        }
        // The word is no answer: an answer's reader refuses it.
        assert_eq!(read(READY), Err(Malformed::Unmarked));
    }

    /// Verifies: R18.2. Technique: partition (each answer, each way one
    /// does not read). Oracle: specification (the datagram's form above;
    /// the kinds' words, upstream's).
    #[test]
    fn every_answer_reads_back_and_every_malformed_one_is_refused() {
        for answer in [Answer::Value("4".to_owned()), Answer::Echo]
            .into_iter()
            .chain(Kind::ALL.into_iter().map(Answer::None))
        {
            assert_eq!(read(&answer.bytes()), Ok(answer));
        }
        assert_eq!(
            read(&[b'='; MAXIMUM_ANSWER + 1]),
            Err(Malformed::Long(MAXIMUM_ANSWER + 1))
        );
        assert_eq!(read(b"=\xff"), Err(Malformed::Encoding));
        assert_eq!(read(b"="), Err(Malformed::Empty));
        assert_eq!(read(b"4"), Err(Malformed::Unmarked));
        assert_eq!(read(b""), Err(Malformed::Unmarked));
        assert_eq!(read(b"!LOST"), Err(Malformed::Kind("LOST".to_owned())));
    }
}
