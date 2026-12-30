// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Follows `clubcard`: `src/equation.rs`; `clubcard-crlite`: `src/lib.rs`; the
//! equation homogeneous by construction and evaluated against a column read
//! where it lies, a window's words copied out of its place by one read.
//!
//! A query's equation: a linear functional over the field of two elements,
//! asked of a filter's column where the column lies.

use std::io;

/// Bytes asked where they lie -- these bytes at this place: a filter's, in
/// memory or in a file read by position. Every read copies a few bytes
/// into the asker's buffer and lends nothing of the place, so that no
/// borrow outlives a read and a file renamed over is never read beneath
/// one.
pub trait Place {
    /// How many bytes the place holds.
    ///
    /// # Errors
    ///
    /// What the system answered, where the place is a file it could not
    /// ask.
    fn length(&self) -> Result<u64, io::Error>;

    /// Copies the bytes from `at` on into `into`, every byte of it.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::UnexpectedEof`] where the place ends before
    /// `into` is full; what the system answered, where a file's read
    /// failed.
    fn copy_at(&self, at: u64, into: &mut [u8]) -> Result<(), io::Error>;
}

impl Place for [u8] {
    fn length(&self) -> Result<u64, io::Error> {
        Ok(u64::try_from(self.len()).unwrap_or(u64::MAX))
    }

    fn copy_at(&self, at: u64, into: &mut [u8]) -> Result<(), io::Error> {
        let from = usize::try_from(at).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let bytes = self
            .get(from..)
            .and_then(|rest| rest.get(..into.len()))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        into.copy_from_slice(bytes);
        Ok(())
    }
}

impl Place for &[u8] {
    fn length(&self) -> Result<u64, io::Error> {
        (**self).length()
    }

    fn copy_at(&self, at: u64, into: &mut [u8]) -> Result<(), io::Error> {
        (**self).copy_at(at, into)
    }
}

impl Place for Vec<u8> {
    fn length(&self) -> Result<u64, io::Error> {
        self.as_slice().length()
    }

    fn copy_at(&self, at: u64, into: &mut [u8]) -> Result<(), io::Error> {
        self.as_slice().copy_at(at, into)
    }
}

/// Where a column's words lie: bytes in memory, or a place read by
/// position.
#[derive(Clone, Copy)]
enum Lying<'a> {
    /// Bytes in memory.
    Bytes(&'a [u8]),
    /// A place read by position.
    Placed(&'a dyn Place),
}

/// A column of a filter's matrix, where it lies: its 64-bit words as the
/// file holds them, little-endian, from `start` of its place for `length`
/// bytes, a window of them copied out at each evaluation.
#[derive(Clone, Copy)]
pub struct Column<'a> {
    /// Where the words lie.
    place: Lying<'a>,
    /// Where the column's first word begins.
    start: u64,
    /// The column's bytes, eight a word; a remainder of fewer than eight
    /// is no word.
    length: u64,
}

impl std::fmt::Debug for Column<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Column")
            .field("start", &self.start)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl<'a> Column<'a> {
    /// The column of `length` bytes from `start` of `place`.
    #[must_use]
    pub fn new(place: &'a dyn Place, start: u64, length: u64) -> Self {
        Self {
            place: Lying::Placed(place),
            start,
            length,
        }
    }

    /// The column of the whole of `bytes`.
    #[must_use]
    pub fn of(bytes: &'a [u8]) -> Self {
        Self {
            place: Lying::Bytes(bytes),
            start: 0,
            length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        }
    }

    /// The words from `first` on, as many as `into` holds and the column
    /// has, copied by one read: how many.
    ///
    /// # Errors
    ///
    /// What the place answered, where its read failed.
    pub(crate) fn words(&self, first: u64, into: &mut [u64]) -> Result<usize, io::Error> {
        let words = self.length / 8;
        let count = usize::try_from(words.saturating_sub(first))
            .unwrap_or(usize::MAX)
            .min(into.len());
        if count == 0 {
            return Ok(0);
        }
        let mut bytes = [0_u8; 8 * WINDOW_WORDS];
        let bytes = bytes
            .get_mut(..count * 8)
            .ok_or(io::ErrorKind::InvalidInput)?;
        // `first` lies within the column, so its offset is no overflow;
        // a column laid past every place reads as none.
        let at = self
            .start
            .checked_add(first * 8)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        match self.place {
            Lying::Bytes(lying) => lying.copy_at(at, bytes)?,
            Lying::Placed(place) => place.copy_at(at, bytes)?,
        }
        let (chunks, _) = bytes.as_chunks::<8>();
        for (word, chunk) in into.iter_mut().zip(chunks) {
            *word = u64::from_le_bytes(*chunk);
        }
        Ok(count)
    }
}

/// How many 64-bit words of coefficients an equation carries: CRLite's
/// clubcards ask by 256 bits of the key's hash.
pub(crate) const WORDS: usize = 4;

/// The homogeneous linear functional `a(x) = sum_i a_i x_i` over the
/// field of two elements, whose coefficients are zero but in the window
/// of `64 * WORDS` bits that begins at bit `start`; aligned, its
/// coefficient at `start` one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Equation {
    /// The bit of the column at which the window begins.
    pub(crate) start: u64,
    /// The window's coefficients, the lowest bit of the first word the
    /// coefficient at `start`.
    pub(crate) coefficients: [u64; WORDS],
}

/// The words a window of an equation spans: its own, and the one its
/// last reaches into where it does not begin at a word's first bit.
const WINDOW_WORDS: usize = WORDS + 1;

impl Equation {
    /// `a(z)`: the parity of the window's coefficients and the column's
    /// bits beneath them, the window's words copied out of the column by
    /// one read. Bits past the column's end read as zero, as clubcard's
    /// evaluation reads them.
    ///
    /// # Errors
    ///
    /// What the column's place answered, where its read failed.
    pub(crate) fn evaluate(&self, column: &Column<'_>) -> Result<bool, io::Error> {
        let shift = self.start % 64;
        let mut words = [0_u64; WINDOW_WORDS];
        let read = column.words(self.start / 64, &mut words)?;
        let mut sum = 0_u64;
        for (offset, coefficient) in self.coefficients.iter().enumerate() {
            if offset >= read {
                break;
            }
            let mut window = words[offset] >> shift;
            if shift != 0 && offset + 1 < read {
                window |= words[offset + 1] << (64 - shift);
            }
            sum ^= window & coefficient;
        }
        Ok(sum.count_ones() % 2 == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::{Column, Equation, WORDS};

    /// The column of `words`, each written little-endian as a filter holds
    /// it.
    fn bytes(words: &[u64]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// Verifies: REQ-REVOCATION-9. Technique: exhaustive, boundary. Oracle:
    /// specification (clubcard 0.3.4's `test_equation_eval`, ported: a
    /// window of ones over every start in the first word, against a single
    /// bit in each of three words).
    /// A window counts the column's bits from its start and for 256 bits
    /// on, wherever the window begins in a word; past the column it reads
    /// zeros.
    #[test]
    fn a_window_counts_the_bits_from_its_start_and_none_past_the_column() {
        for start in 0..64 {
            let equation = Equation {
                start,
                coefficients: [u64::MAX, 0, 0, 0],
            };
            assert!(!equation.evaluate(&Column::of(&[])).unwrap());
            for bit in 0..64 {
                let first = bytes(&[1 << bit, 0]);
                let second = bytes(&[0, 1 << bit]);
                let third = bytes(&[0, 0, 1 << bit]);
                assert_eq!(
                    equation.evaluate(&Column::of(&first)).unwrap(),
                    bit >= start,
                    "start {start}, bit {bit} of the first word"
                );
                assert_eq!(
                    equation.evaluate(&Column::of(&second)).unwrap(),
                    bit < start,
                    "start {start}, bit {bit} of the second word"
                );
                assert!(!equation.evaluate(&Column::of(&third)).unwrap());
            }
        }
    }

    /// Verifies: REQ-REVOCATION-9. Technique: boundary. Oracle:
    /// specification (a window of 256 bits: the bit before it, its first,
    /// its last and the bit past it).
    /// The window's four words reach exactly 256 bits from its start.
    #[test]
    fn a_window_reaches_exactly_two_hundred_and_fifty_six_bits() {
        let equation = Equation {
            start: 70,
            coefficients: [u64::MAX; WORDS],
        };
        let column = |bit: u64| {
            let mut words = [0_u64; 7];
            words[usize::try_from(bit / 64).unwrap()] = 1 << (bit % 64);
            bytes(&words)
        };
        for (bit, inside) in [(69, false), (70, true), (325, true), (326, false)] {
            assert_eq!(
                equation.evaluate(&Column::of(&column(bit))).unwrap(),
                inside,
                "bit {bit}"
            );
        }
    }

    /// Verifies: REQ-REVOCATION-9. Technique: boundary. Oracle:
    /// specification (a start beyond every word a machine can address).
    /// A window that begins past the column reads nothing.
    #[test]
    fn a_window_past_the_column_reads_nothing() {
        let ones = bytes(&[u64::MAX; 8]);
        for start in [512, u64::MAX - 63, u64::MAX] {
            let equation = Equation {
                start,
                coefficients: [u64::MAX; WORDS],
            };
            assert!(!equation.evaluate(&Column::of(&ones)).unwrap());
        }
    }
}
