// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `token` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the braces given as lexemes of their own, so that a procedure is lexed
// token by token and its nesting counted, are atomos's own.

//! The tokens of a PostScript program and the step that reads one
//! (PostScript Language Reference, third edition, section 3.2).
//!
//! ```text
//! program = (trivia | token)*
//! trivia  = white-space | "%" (any byte but LF or CR)*      (3.2.1, 3.2.2)
//! token   = number | name | string | procedure               (3.2.3 - 3.2.7)
//!         | "[" | "]" | "<<" | ">>"                          (3.2.6, 3.2.8)
//! ```
//!
//! The scanner reads the program from the left, skipping trivia, and the
//! first character of a token decides its kind: `(` a literal string,
//! `<<` and `>>` the dictionary marks, `<~` an ASCII base-85 string, `<`
//! a hexadecimal string, `/` a literal or immediately evaluated name,
//! `[` and `]` the array marks, `{` and `}` a procedure's bounds, and a
//! regular character a number or, failing its grammar, an executable
//! name. A `)` or a lone `>` closes nothing and is refused. A comment
//! ends at a line feed or a carriage return, as upstream and ISO 32000-2
//! section 7.2.4 end it.

use crate::postscript::error::Error;
use crate::postscript::name::{self, Name};
use crate::postscript::number::{self, Number};
use crate::postscript::procedure::Procedure;
use crate::postscript::reader::{ProgramReader, is_end_of_line, is_white_space};
use crate::postscript::string::{self, String};

/// A PostScript token.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Token<'a> {
    /// An integer or a real (section 3.2.3).
    Number(Number),
    /// A literal, immediately evaluated or executable name (section
    /// 3.2.5); also `[`, `]`, `<<` and `>>`, as executable names.
    Name(Name<'a>),
    /// A literal, hexadecimal or ASCII base-85 string (section 3.2.4).
    String(String<'a>),
    /// A procedure, `{ ... }` (section 3.2.7).
    Procedure(Procedure<'a>),
}

/// What one step of the scanner reads: a token, or one of a procedure's
/// braces, which only the reader of procedures pairs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Lexeme<'a> {
    /// A token other than a procedure.
    Token(Token<'a>),
    /// A `{`, at its offset.
    Open(usize),
    /// A `}`, at its offset.
    Close(usize),
}

/// Reads the next lexeme after any trivia; none at the end of the input.
pub(crate) fn read_lexeme<'a>(reader: &mut ProgramReader<'a>) -> Result<Option<Lexeme<'a>>, Error> {
    skip_trivia(reader);
    let offset = reader.offset();
    let Some(first) = reader.peek() else {
        return Ok(None);
    };
    let token = match first {
        b'{' => {
            reader.skip(1);
            return Ok(Some(Lexeme::Open(offset)));
        }
        b'}' => {
            reader.skip(1);
            return Ok(Some(Lexeme::Close(offset)));
        }
        b'<' if reader.starts_with(b"<<") => mark(reader, b"<<"),
        b'>' if reader.starts_with(b">>") => mark(reader, b">>"),
        b'[' => mark(reader, b"["),
        b']' => mark(reader, b"]"),
        b'(' => Token::String(string::read_literal(reader, offset)?),
        b'<' => Token::String(string::read_angled(reader, offset)?),
        b'/' => Token::Name(name::read_slashed(reader)),
        b')' | b'>' => return Err(Error::Unexpected { offset }),
        // Trivia is skipped and every other delimiter matched above: the
        // byte is regular, and the run is at least it.
        _ => {
            let run = name::read_regular(reader);
            match number::read(run, offset)? {
                Some(number) => Token::Number(number),
                None => Token::Name(Name::executable(run)),
            }
        }
    };
    Ok(Some(Lexeme::Token(token)))
}

/// Steps over the mark `text` and gives it as an executable name.
fn mark<'a>(reader: &mut ProgramReader<'a>, text: &'static [u8]) -> Token<'a> {
    reader.skip(text.len());
    Token::Name(Name::executable(text))
}

/// Steps over white space and comments.
fn skip_trivia(reader: &mut ProgramReader<'_>) {
    loop {
        reader.skip_while(is_white_space);
        if !reader.starts_with(b"%") {
            return;
        }
        reader.skip_while(|byte| !is_end_of_line(byte));
    }
}
