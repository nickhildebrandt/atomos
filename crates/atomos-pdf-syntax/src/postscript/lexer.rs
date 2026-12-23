// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `Scanner` (its `lib.rs`) at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the one reading method, which ends in a token, the
// end or an error after which the lexer stays at its end, is atomos's own.

//! The lexer: the tokens of a PostScript program, one at a time.
//!
//! A program is lexed from the left (PostScript Language Reference, third
//! edition, section 3.2.1), each [`Lexer::read`] giving the next token,
//! none at the end, or an [`Error`]. Every token read moves the offset
//! forward by at least one byte, so a program of n bytes gives at most n
//! tokens, and an error ends the lexing: the lexer moves to its end, and
//! the next read gives none. A program is lexed, not run: the lexer
//! builds no arrays or dictionaries, and leaves the meaning of a name to
//! its caller.

use crate::postscript::error::Error;
use crate::postscript::procedure;
use crate::postscript::reader::Reader;
use crate::postscript::token::{self, Lexeme, Token};

/// A lexer over the bytes of a PostScript program: a `CMap`, or a Type 4
/// function's body.
#[derive(Debug, Clone)]
pub struct Lexer<'a> {
    reader: Reader<'a>,
}

impl<'a> Lexer<'a> {
    /// A lexer at the start of `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self::from_reader(Reader::at(bytes, 0))
    }

    /// A lexer from where `reader` is, as a procedure's tokens begin.
    pub(crate) fn from_reader(reader: Reader<'a>) -> Self {
        Self { reader }
    }

    /// The offset, in the input, of the first byte not yet read.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.reader.offset()
    }

    /// Reads the next token; none at the end of the input.
    ///
    /// # Errors
    ///
    /// An [`Error`] where the next token is not well formed; the lexer is
    /// then at its end.
    pub fn read(&mut self) -> Result<Option<Token<'a>>, Error> {
        let token = self.read_token();
        if token.is_err() {
            self.reader.finish();
        }
        token
    }

    /// Reads the next token, a procedure whole.
    fn read_token(&mut self) -> Result<Option<Token<'a>>, Error> {
        match token::read_lexeme(&mut self.reader)? {
            None => Ok(None),
            Some(Lexeme::Token(token)) => Ok(Some(token)),
            Some(Lexeme::Open(offset)) => procedure::read(&mut self.reader, offset)
                .map(|procedure| Some(Token::Procedure(procedure))),
            Some(Lexeme::Close(offset)) => Err(Error::Unexpected { offset }),
        }
    }
}
