// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `reader` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the cursor that cannot step past its end, and the slices that cannot
// panic, are atomos's own.

//! A cursor over the bytes of a PostScript program, and the classes of
//! its characters.
//!
//! The PostScript Language Reference (third edition, section 3.2.1)
//! divides the characters into three classes: the six white-space
//! characters of its Table 3.1 (NUL, horizontal tab, line feed, form
//! feed, carriage return, space), which separate tokens; the ten
//! delimiters `(`, `)`, `<`, `>`, `[`, `]`, `{`, `}`, `/` and `%`, which
//! end a token and begin another; and every other byte, the regular
//! characters, of which names and numbers are made.

/// A cursor over the bytes of a PostScript program -- a `CMap`'s or a
/// Type 4 function's (section 7.10.5) --; its offset never passes their
/// end.
#[derive(Debug, Clone)]
pub(crate) struct ProgramReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ProgramReader<'a> {
    /// A cursor at `offset` of `bytes`, or at their end if `offset` is
    /// past it.
    pub(crate) fn at(bytes: &'a [u8], offset: usize) -> Self {
        Self {
            bytes,
            offset: offset.min(bytes.len()),
        }
    }

    /// The offset of the next byte.
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// The next byte, not taken.
    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    /// Whether the bytes from the offset on begin with `tag`.
    pub(crate) fn starts_with(&self, tag: &[u8]) -> bool {
        self.rest().starts_with(tag)
    }

    /// The next byte, taken.
    pub(crate) fn next_byte(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.offset += 1;
        Some(byte)
    }

    /// Steps over `count` bytes, or to the end if fewer remain.
    pub(crate) fn skip(&mut self, count: usize) {
        self.offset = self.offset.saturating_add(count).min(self.bytes.len());
    }

    /// Steps over the bytes for which `holds` is true, up to the first
    /// for which it is not.
    pub(crate) fn skip_while(&mut self, holds: impl Fn(u8) -> bool) {
        let count = self.rest().iter().take_while(|&&byte| holds(byte)).count();
        self.skip(count);
    }

    /// Moves the cursor to the end of its bytes.
    pub(crate) fn finish(&mut self) {
        self.offset = self.bytes.len();
    }

    /// The bytes from `start` up to the offset.
    pub(crate) fn since(&self, start: usize) -> &'a [u8] {
        self.between(start, self.offset)
    }

    /// The bytes from `start` up to `end`; none if `end` is before
    /// `start` or past the end.
    pub(crate) fn between(&self, start: usize, end: usize) -> &'a [u8] {
        self.bytes.get(start..end).unwrap_or_default()
    }

    /// The bytes before `end`: the program up to `end`, as a procedure
    /// keeps it.
    pub(crate) fn before(&self, end: usize) -> &'a [u8] {
        self.bytes.get(..end).unwrap_or(self.bytes)
    }

    /// The bytes from the offset on.
    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.offset..).unwrap_or_default()
    }
}

/// Whether `byte` is one of the six white-space characters (section
/// 3.2.1, Table 3.1).
pub(crate) fn is_white_space(byte: u8) -> bool {
    matches!(byte, 0x00 | 0x09 | 0x0a | 0x0c | 0x0d | 0x20)
}

/// Whether `byte` ends a line: a line feed or a carriage return.
pub(crate) fn is_end_of_line(byte: u8) -> bool {
    matches!(byte, 0x0a | 0x0d)
}

/// Whether `byte` is a regular character: neither white space nor a
/// delimiter (section 3.2.1).
pub(crate) fn is_regular(byte: u8) -> bool {
    !is_white_space(byte) && !is_delimiter(byte)
}

/// Whether `byte` is one of the ten delimiters (section 3.2.1).
fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}
