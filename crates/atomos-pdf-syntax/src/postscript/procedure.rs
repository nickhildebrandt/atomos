// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `procedure` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the procedure lexed token by token, its nesting
// bounded, its tokens' offsets those of the whole input, and its tokens'
// lexer on the budget it is given are atomos's own.

//! Procedures (PostScript Language Reference, third edition, section
//! 3.2.7).
//!
//! ```text
//! procedure = "{" (trivia | token)* "}"
//! ```
//!
//! A procedure is an executable array: the tokens between braces that
//! balance, procedures among them. The lexer reads a procedure's tokens
//! as it delimits it, so that every error inside one -- a malformed
//! string, a number out of range, a stray `)` -- is found where the
//! procedure is read, and a [`Procedure`] it gives lexes again without
//! error. Procedures nest at most [`NESTING`] levels deep, the outermost
//! the first: a Type 4 function (ISO 32000-2 section 7.10.5) or a `CMap` is
//! interpreted by recursion into its procedures, and the bound is that
//! recursion's. The count of braces needs no recursion here, so a
//! million `{` cost the lexer nothing but the bound's refusal. Each
//! reading of a procedure's tokens reads the procedures inside it whole
//! again, so the work of reading every token of a program grows with the
//! nesting; the lexers spend it of their budget.
//!
//! [`NESTING`]: crate::postscript::NESTING

use atomos_budget::Budget;

use crate::postscript::NESTING;
use crate::postscript::error::Error;
use crate::postscript::lexer::Lexer;
use crate::postscript::reader::ProgramReader;
use crate::postscript::token::{self, Lexeme};

/// A PostScript procedure: an executable array whose tokens
/// [`Procedure::tokens`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Procedure<'a> {
    /// The input up to the procedure's closing brace.
    bytes: &'a [u8],
    /// The offset of the first byte after the opening brace.
    start: usize,
}

impl<'a> Procedure<'a> {
    /// A lexer over the procedure's tokens, between its braces, spending
    /// `budget`'s work; the offsets it gives are those of the whole input.
    #[must_use]
    pub fn tokens(&self, budget: &Budget) -> Lexer<'a> {
        Lexer::from_reader(ProgramReader::at(self.bytes, self.start), budget)
    }
}

/// Reads a procedure's tokens up to its closing brace; `reader` is just
/// past its opening brace, which is at `offset`.
pub(crate) fn read<'a>(
    reader: &mut ProgramReader<'a>,
    offset: usize,
) -> Result<Procedure<'a>, Error> {
    let start = reader.offset();
    let mut depth = 1_usize;
    loop {
        match token::read_lexeme(reader)? {
            None => return Err(Error::Unterminated { offset }),
            Some(Lexeme::Token(_)) => {}
            Some(Lexeme::Open(inner)) => {
                depth += 1;
                if depth > NESTING {
                    return Err(Error::Nesting { offset: inner });
                }
            }
            Some(Lexeme::Close(end)) => {
                depth -= 1;
                if depth == 0 {
                    return Ok(Procedure {
                        bytes: reader.before(end),
                        start,
                    });
                }
            }
        }
    }
}
