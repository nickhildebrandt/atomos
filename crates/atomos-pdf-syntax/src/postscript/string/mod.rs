// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `string` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the checks of every string when it is lexed, so that decoding one cannot
// fail, and the decoded bytes held of a budget are atomos's own.

//! Strings (PostScript Language Reference, third edition, section 3.2.4)
//! in their three forms: literal `( ... )`, hexadecimal `< ... >` and
//! ASCII base-85 `<~ ... ~>`.
//!
//! The lexer delimits a string and checks its body -- a hexadecimal
//! string for its digits, an ASCII base-85 string for its groups -- so
//! that a [`String`] it gives decodes without error. A string is kept as
//! the slice of the input it was written in and decoded only when asked,
//! by [`String::decode`], into bytes reserved of a budget before they are
//! allocated (REQ-PDF-5): at most the body's length, or for base 85 the
//! length its groups give, up to four bytes for each `z`.

mod ascii_85;
mod ascii_hex;
mod literal;

use atomos_budget::{Budget, Exhausted, Stored};

use crate::postscript::error::Error;
use crate::postscript::reader::{ProgramReader, is_white_space};

/// A PostScript string, as written: decoded by [`String::decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct String<'a> {
    body: &'a [u8],
    form: Form,
}

impl String<'_> {
    /// The string's bytes, decoded into `out`, whose room
    /// [`Self::decoded_length`] gave.
    fn decode_into(&self, out: &mut Vec<u8>) {
        match self.form {
            Form::Literal => literal::decode(self.body, out),
            Form::Hex => ascii_hex::decode(self.body, out),
            Form::Ascii85 => {
                // Well formed, as the lexer checked: the answer is known.
                ascii_85::decode(self.body, &mut |byte| out.push(byte));
            }
        }
    }

    /// The string's bytes, decoded, held of `budget`, which reserves them
    /// before they are allocated.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the bytes; nothing is decoded
    /// then.
    pub fn decode(&self, budget: &Budget) -> Result<Stored<Vec<u8>>, Exhausted> {
        let length = self.decoded_length();
        let reservation = budget.reserve(u64::try_from(length).unwrap_or(u64::MAX))?;
        let mut out = Vec::with_capacity(length);
        self.decode_into(&mut out);
        Ok(Stored::new(out, reservation))
    }

    /// The most bytes the string decodes to: a byte of the body at most for
    /// a literal string, half a byte a digit for a hexadecimal one, and
    /// for base 85 exactly the bytes its groups give.
    fn decoded_length(&self) -> usize {
        match self.form {
            Form::Literal => self.body.len(),
            Form::Hex => self.body.len().div_ceil(2),
            Form::Ascii85 => {
                let mut length = 0_usize;
                ascii_85::decode(self.body, &mut |_| length += 1);
                length
            }
        }
    }
}

/// How a string was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// In parentheses.
    Literal,
    /// In hexadecimal digits.
    Hex,
    /// In ASCII base-85 digits.
    Ascii85,
}

/// Reads a literal string; `reader` is at its `(`, at `offset`.
pub(crate) fn read_literal<'a>(
    reader: &mut ProgramReader<'a>,
    offset: usize,
) -> Result<String<'a>, Error> {
    reader.skip(1);
    let start = reader.offset();
    let mut depth = 1_usize;
    let mut end = start;
    while depth > 0 {
        end = reader.offset();
        match reader.next_byte() {
            None => return Err(Error::Unterminated { offset }),
            Some(b'\\') => {
                reader.next_byte();
            }
            Some(b'(') => depth += 1,
            Some(b')') => depth -= 1,
            Some(_) => {}
        }
    }
    Ok(String {
        body: reader.between(start, end),
        form: Form::Literal,
    })
}

/// Reads a hexadecimal or ASCII base-85 string; `reader` is at its `<`,
/// at `offset`, which no second `<` follows.
pub(crate) fn read_angled<'a>(
    reader: &mut ProgramReader<'a>,
    offset: usize,
) -> Result<String<'a>, Error> {
    if reader.starts_with(b"<~") {
        reader.skip(2);
        read_ascii_85(reader, offset)
    } else {
        reader.skip(1);
        read_hex(reader, offset)
    }
}

/// Reads a hexadecimal string's body and its `>`.
fn read_hex<'a>(reader: &mut ProgramReader<'a>, offset: usize) -> Result<String<'a>, Error> {
    let start = reader.offset();
    reader.skip_while(|byte| ascii_hex::value(byte).is_some() || is_white_space(byte));
    let body = reader.since(start);
    match reader.next_byte() {
        Some(b'>') => Ok(String {
            body,
            form: Form::Hex,
        }),
        Some(_) => Err(Error::Malformed { offset }),
        None => Err(Error::Unterminated { offset }),
    }
}

/// Reads an ASCII base-85 string's body and its `~>`.
fn read_ascii_85<'a>(reader: &mut ProgramReader<'a>, offset: usize) -> Result<String<'a>, Error> {
    let start = reader.offset();
    reader.skip_while(|byte| byte != b'~');
    let body = reader.since(start);
    reader.skip(1);
    match reader.next_byte() {
        None => Err(Error::Unterminated { offset }),
        Some(b'>') if ascii_85::decode(body, &mut |_| {}) => Ok(String {
            body,
            form: Form::Ascii85,
        }),
        Some(_) => Err(Error::Malformed { offset }),
    }
}
