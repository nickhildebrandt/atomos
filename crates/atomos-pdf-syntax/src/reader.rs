// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `reader` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the checked advance, the private position and the methods the adoption
// left unused removed are atomos's own.

//! The lexer's cursor over a file's bytes (ISO 32000-2 sections 7.2.2 to
//! 7.2.4).
//!
//! A [`SyntaxReader`] is a position in a borrowed byte slice; every token the
//! syntax reads -- a keyword, an integer, an end-of-line marker, a run of
//! white space and comments -- is read by moving it forward. A reading
//! moves it backwards only to restore a position: [`SyntaxReader::attempt`] runs
//! a reading and, if it fails, puts the position back where it was, so
//! that a failed reading consumes nothing and the next alternative starts
//! from the same byte; only its owner moves it elsewhere, by
//! [`SyntaxReader::jump`]. Every advance is checked against the slice's end:
//! a reading past the end is no reading, never a panic.
//!
//! The lexical rules it applies are those of section 7.2: a comment runs
//! from `%` to the end of its line and counts as white space (7.2.4); an
//! end-of-line marker is CR, LF or CR LF (7.2.3); and a token of regular
//! characters -- a keyword or an integer -- ends only where a byte that is
//! not regular follows, so `trueabc` is not the keyword `true`.

use core::ops::Range;

use crate::trivia::{is_end_of_line_character, is_regular_character, is_white_space_character};

/// A position in the bytes of PDF's syntax (ISO 32000-2 section 7.2),
/// read forwards: its tokens, its white space and its keywords.
#[derive(Debug, Clone)]
pub(crate) struct SyntaxReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> SyntaxReader<'a> {
    /// A reader at the start of `data`.
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    /// A reader at `offset` in `data`.
    pub(crate) fn new_with(data: &'a [u8], offset: usize) -> Self {
        Self { data, offset }
    }

    /// The whole slice the reader reads, from its start.
    pub(crate) fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Whether no byte is left.
    pub(crate) fn at_end(&self) -> bool {
        self.offset >= self.data.len()
    }

    /// Moves to `offset`.
    pub(crate) fn jump(&mut self, offset: usize) {
        self.offset = offset;
    }

    /// The bytes from the position to the end.
    pub(crate) fn tail(&self) -> Option<&'a [u8]> {
        self.data.get(self.offset..)
    }

    /// The bytes of `range` in the slice.
    pub(crate) fn range(&self, range: Range<usize>) -> Option<&'a [u8]> {
        self.data.get(range)
    }

    /// The position.
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// The next `len` bytes, read.
    pub(crate) fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let bytes = self.peek_bytes(len)?;
        self.offset = self.offset.checked_add(len)?;
        Some(bytes)
    }

    /// The next byte, read.
    pub(crate) fn read_byte(&mut self) -> Option<u8> {
        let byte = self.peek_byte()?;
        self.forward();
        Some(byte)
    }

    /// Skips the next `len` bytes, if there are that many.
    pub(crate) fn skip_bytes(&mut self, len: usize) -> Option<()> {
        self.read_bytes(len).map(|_| ())
    }

    /// The next `len` bytes, not read.
    pub(crate) fn peek_bytes(&self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        self.data.get(self.offset..end)
    }

    /// The next byte, not read.
    pub(crate) fn peek_byte(&self) -> Option<u8> {
        self.data.get(self.offset).copied()
    }

    /// The next byte, read if `accept` holds for it.
    pub(crate) fn eat(&mut self, accept: impl Fn(u8) -> bool) -> Option<u8> {
        let byte = self.peek_byte()?;
        accept(byte).then(|| {
            self.forward();
            byte
        })
    }

    /// Moves one byte forward, past a byte already peeked at.
    pub(crate) fn forward(&mut self) {
        self.offset = self.offset.saturating_add(1);
    }

    /// Moves one byte forward if `accept` holds for the next byte.
    pub(crate) fn forward_if(&mut self, accept: impl Fn(u8) -> bool) -> Option<()> {
        self.eat(accept).map(|_| ())
    }

    /// Moves forward over the bytes `accept` holds for, at least one.
    pub(crate) fn forward_while_1(&mut self, accept: impl Fn(u8) -> bool) -> Option<()> {
        self.eat(&accept)?;
        self.forward_while(accept);
        Some(())
    }

    /// Moves forward over `tag`, if the bytes are it.
    pub(crate) fn forward_tag(&mut self, tag: &[u8]) -> Option<()> {
        self.peek_tag(tag)?;
        self.skip_bytes(tag.len())
    }

    /// Moves forward over the bytes `accept` holds for, none or more.
    pub(crate) fn forward_while(&mut self, accept: impl Fn(u8) -> bool) {
        while self.eat(&accept).is_some() {}
    }

    /// Whether the next bytes are `tag`.
    pub(crate) fn peek_tag(&self, tag: &[u8]) -> Option<()> {
        self.tail()?.starts_with(tag).then_some(())
    }

    /// The result of `read`; where it fails, the position is put back.
    pub(crate) fn attempt<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let offset = self.offset;
        let result = read(self);
        if result.is_none() {
            self.offset = offset;
        }
        result
    }

    /// The bytes `skip` moved over, where it succeeds.
    pub(crate) fn span(&mut self, skip: impl FnOnce(&mut Self) -> Option<()>) -> Option<&'a [u8]> {
        let start = self.offset;
        self.attempt(skip)?;
        self.data.get(start..self.offset)
    }

    /// A non-negative integer of decimal digits, ended by a byte that is
    /// not regular, that fits `T`.
    pub(crate) fn read_integer<T: TryFrom<u64>>(&mut self) -> Option<T> {
        self.attempt(|reader| {
            let start = reader.offset;
            let mut value = 0_u64;
            while let Some(digit) = reader.eat(|byte| byte.is_ascii_digit()) {
                value = value
                    .checked_mul(10)?
                    .checked_add(u64::from(digit.wrapping_sub(b'0')))?;
            }
            if reader.offset == start || reader.peek_byte().is_some_and(is_regular_character) {
                return None;
            }
            T::try_from(value).ok()
        })
    }

    /// The keyword `keyword`, ended by a byte that is not regular.
    pub(crate) fn read_keyword(&mut self, keyword: &[u8]) -> Option<()> {
        self.attempt(|reader| {
            reader.forward_tag(keyword)?;
            (!reader.peek_byte().is_some_and(is_regular_character)).then_some(())
        })
    }

    /// An end-of-line marker: CR LF, LF or CR (section 7.2.3).
    pub(crate) fn read_end_of_line(&mut self) -> Option<()> {
        match self.peek_byte()? {
            b'\n' => self.forward(),
            b'\r' => {
                self.forward();
                let _ = self.forward_if(|byte| byte == b'\n');
            }
            _ => return None,
        }
        Some(())
    }

    /// Moves forward over white space.
    pub(crate) fn skip_white_spaces(&mut self) {
        self.forward_while(is_white_space_character);
    }

    /// Moves forward over white space and comments, a comment running
    /// from `%` to the end of its line (section 7.2.4).
    pub(crate) fn skip_white_spaces_and_comments(&mut self) {
        while let Some(byte) = self.peek_byte() {
            if is_white_space_character(byte) {
                self.forward();
            } else if byte == b'%' {
                self.forward_while(|byte| !is_end_of_line_character(byte));
            } else {
                return;
            }
        }
    }
}
