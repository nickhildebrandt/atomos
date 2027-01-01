// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `src/iter.rs`; changed for atomos, which counts a
//! place in characters.
//!
//! A byte iterator that counts the line and the column it has reached, for
//! the position a reader's error names.

use std::io;

use atomos_text_location::Location;

use crate::read::place;

/// A byte iterator that counts the line and the column of the byte it gave last.
///
/// Each byte is counted as upstream counted it, one count a byte, a line's
/// end taken apart; the bytes that continue a character of UTF-8, which
/// stand inside a string alone, are counted by the string's reader and
/// handed here when the string ends or is refused (`IoRead`'s
/// `InString`), each of them read on the line counted here. Measured by
/// measurement 0444: the count of characters taken in every byte made
/// reading a stream up to 11 % slower than `serde_json`.
#[derive(Debug)]
pub(crate) struct LineColIterator<I> {
    iter: I,

    /// The line of the byte given last; the first line is 1.
    line: usize,

    /// The bytes given so far.
    bytes: usize,

    /// The offset at which the line of the byte given last begins: right
    /// after the line's end before it.
    line_start: usize,

    /// The bytes of that line's strings handed so far that continue a
    /// character, and so are no column of their own: of the bytes given
    /// since `line_start`, so never more than they.
    continuations: usize,

    /// The offset right after the carriage return read last: a line feed
    /// there ends no line of its own, the two ending one, as `Lines` of
    /// atomos-text-location ends a line.
    after_return: usize,
}

impl<I> LineColIterator<I>
where
    I: Iterator<Item = Result<u8, io::Error>>,
{
    /// Counts over `iter`, from the first line, before its first column.
    pub(crate) fn new(iter: I) -> LineColIterator<I> {
        LineColIterator {
            iter,
            line: 1,
            bytes: 0,
            line_start: 0,
            continuations: 0,
            after_return: usize::MAX,
        }
    }

    /// The place of the byte given last: its line, the first one 1, its
    /// column in characters, the first one 1 and 0 after a line's end, and
    /// its offset, or the line's start right after a line's end.
    pub(crate) fn location(&self) -> Location {
        self.location_of(0)
    }

    /// The place of the character whose bytes were given last, `trailing`
    /// of them after its first byte: as [`LineColIterator::location`], its
    /// offset that of its first byte. The bytes that continue it were
    /// handed as a string's, so they are of the line too, after a byte
    /// that is a column: where the column is not nought, the character's
    /// first byte lies on the line.
    pub(crate) fn location_of(&self, trailing: usize) -> Location {
        // No count above the bytes of the line: `continuations` counts
        // bytes given since `line_start`, each handed once.
        let column = self.bytes - self.line_start - self.continuations;
        let at = if column == 0 {
            self.line_start
        } else {
            self.bytes - 1 - trailing
        };
        place(self.line, column, at)
    }

    /// The offset at which the line of the byte given last begins: a
    /// reader that holds a count of its own sees by it whether a line
    /// ended since.
    #[inline]
    pub(crate) fn line_start(&self) -> usize {
        self.line_start
    }

    /// A string read, whole or up to its refusal, whose `bytes` read on
    /// the line given last continue a character.
    #[inline]
    pub(crate) fn continued(&mut self, bytes: usize) {
        self.continuations += bytes;
    }

    /// A line feed or a carriage return, given as the byte at `offset`:
    /// the line it ends, unless it is the line feed of a carriage return
    /// and a line feed, which ended theirs at the return.
    #[cold]
    fn line_end(&mut self, byte: u8, offset: usize) {
        if byte == b'\r' {
            self.after_return = offset + 1;
            self.line += 1;
        } else if offset != self.after_return {
            self.line += 1;
        }
        self.line_start = offset + 1;
        self.continuations = 0;
    }
}

impl<I> Iterator for LineColIterator<I>
where
    I: Iterator<Item = Result<u8, io::Error>>,
{
    type Item = Result<u8, io::Error>;

    #[inline]
    fn next(&mut self) -> Option<Result<u8, io::Error>> {
        let next = self.iter.next();
        if let Some(Ok(byte)) = next {
            let offset = self.bytes;
            self.bytes = offset + 1;
            if byte == b'\n' || byte == b'\r' {
                self.line_end(byte, offset);
            }
        }
        next
    }
}
