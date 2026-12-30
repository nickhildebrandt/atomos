// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `Scanner` (its `lib.rs`) at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the one reading method, which ends in a token, the
// end or an error after which the lexer stays at its end, and the work it
// spends of its budget are atomos's own.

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
//!
//! A lexer spends its budget's work for the bytes it reads, a unit for
//! each kilobyte, as the syntax's readings of arrays and dictionaries do:
//! a procedure is read whole where it opens, and again by the lexer of its
//! own tokens, so the procedures nested in a program are read once for
//! each level around them. Every procedure read spends at least a unit,
//! so the work limit and a stale request stop that reading however small
//! the procedures are ([`Error::Stopped`]).

use atomos_budget::Budget;

use crate::object::BYTES_A_WORK_UNIT;
use crate::postscript::error::Error;
use crate::postscript::procedure;
use crate::postscript::reader::ProgramReader;
use crate::postscript::token::{self, Lexeme, Token};

/// A lexer over the bytes of a PostScript program: a `CMap`, or a Type 4
/// function's body.
#[derive(Debug, Clone)]
pub struct Lexer<'a> {
    reader: ProgramReader<'a>,
    budget: Budget,
    /// The bytes read and not yet spent as work: less than a unit's.
    unspent: usize,
}

impl<'a> Lexer<'a> {
    /// A lexer at the start of `bytes`, spending `budget`'s work.
    #[must_use]
    pub fn new(bytes: &'a [u8], budget: &Budget) -> Self {
        Self::from_reader(ProgramReader::at(bytes, 0), budget)
    }

    /// A lexer from where `reader` is, as a procedure's tokens begin.
    pub(crate) fn from_reader(reader: ProgramReader<'a>, budget: &Budget) -> Self {
        Self {
            reader,
            budget: budget.clone(),
            unspent: 0,
        }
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
    /// An [`Error`] where the next token is not well formed, or where the
    /// budget stopped the reading ([`Error::Stopped`]); the lexer is then
    /// at its end.
    pub fn read(&mut self) -> Result<Option<Token<'a>>, Error> {
        let start = self.reader.offset();
        let token = self.read_token().and_then(|token| {
            let whole = matches!(token, Some(Token::Procedure(_)));
            self.spend(start, whole)?;
            Ok(token)
        });
        if token.is_err() {
            self.reader.finish();
        }
        token
    }

    /// Spends the work of the bytes read since `start`, where the token
    /// read began: a unit for each whole kilobyte read so far, or, after a
    /// procedure (`whole`), for each kilobyte begun, so that every reading
    /// of a procedure, however small, is counted and checks its request.
    fn spend(&mut self, start: usize, whole: bool) -> Result<(), Error> {
        let read = self.reader.offset().saturating_sub(start);
        let unspent = self.unspent.saturating_add(read);
        let units = if whole {
            self.unspent = 0;
            unspent.div_ceil(BYTES_A_WORK_UNIT)
        } else {
            self.unspent = unspent % BYTES_A_WORK_UNIT;
            unspent / BYTES_A_WORK_UNIT
        };
        if units == 0 {
            return Ok(());
        }
        self.budget
            .spend(u64::try_from(units).unwrap_or(u64::MAX))
            .map_err(|stop| Error::Stopped {
                offset: start,
                stop,
            })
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
