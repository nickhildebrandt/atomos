// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `string` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the checks of every string when it is lexed, so that decoding one cannot
// fail, are atomos's own.

//! Strings (PostScript Language Reference, third edition, section 3.2.4)
//! in their three forms: literal `( ... )`, hexadecimal `< ... >` and
//! ASCII base-85 `<~ ... ~>`.
//!
//! The lexer delimits a string and checks its body -- a hexadecimal
//! string for its digits, an ASCII base-85 string for its groups -- so
//! that a [`String`] it gives decodes without error. A string is kept as
//! the slice of the input it was written in and decoded only when asked;
//! decoding allocates at most four bytes for each of the body's (a `z`
//! of base 85), from a body that is already in memory.

mod ascii_85;
mod ascii_hex;
mod literal;

use crate::postscript::error::Error;
use crate::postscript::reader::{Reader, is_white_space};

/// A PostScript string, as written: decoded by [`String::decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct String<'a> {
    body: &'a [u8],
    form: Form,
}

impl String<'_> {
    /// The string's bytes, decoded into `out`, which is cleared first.
    pub fn decode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        match self.form {
            Form::Literal => literal::decode(self.body, out),
            Form::Hex => ascii_hex::decode(self.body, out),
            Form::Ascii85 => {
                // Well formed, as the lexer checked: the answer is known.
                ascii_85::decode(self.body, &mut |byte| out.push(byte));
            }
        }
    }

    /// The string's bytes, decoded.
    #[must_use]
    pub fn decode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.decode_into(&mut out);
        out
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
    reader: &mut Reader<'a>,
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
pub(crate) fn read_angled<'a>(reader: &mut Reader<'a>, offset: usize) -> Result<String<'a>, Error> {
    if reader.starts_with(b"<~") {
        reader.skip(2);
        read_ascii_85(reader, offset)
    } else {
        reader.skip(1);
        read_hex(reader, offset)
    }
}

/// Reads a hexadecimal string's body and its `>`.
fn read_hex<'a>(reader: &mut Reader<'a>, offset: usize) -> Result<String<'a>, Error> {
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
fn read_ascii_85<'a>(reader: &mut Reader<'a>, offset: usize) -> Result<String<'a>, Error> {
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
