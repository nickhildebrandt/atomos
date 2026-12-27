// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/iter.rs` by Erick Tryzelaar and David
// Tolnay, under the MIT or Apache-2.0 licence; adopted and changed for
// atomos as roadmap M3.104 records.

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
/// handed here when the string ends (`IoRead`'s `InString`). Measured by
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

    /// The bytes of that line's strings read whole that continue a
    /// character of UTF-8, and so are no column of their own.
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
    /// its offset, or the line's start right after a line's end. Inside a
    /// string, the string's reader moves it back by the bytes it has read
    /// that continue a character.
    pub(crate) fn location(&self) -> Location {
        let column = self.bytes - self.line_start - self.continuations;
        let at = if column == 0 {
            self.line_start
        } else {
            self.bytes - 1
        };
        place(self.line, column, at)
    }

    /// A string read whole, whose `bytes` continue a character.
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
