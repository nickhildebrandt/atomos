// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// From clubcard 0.3.4 (src/equation.rs) by John M. Schanck, Mozilla;
// adopted and changed for atomos as decision 0415 records. Its notice and
// what was changed are in this crate's ATTRIBUTION.md.

//! A query's equation: a linear functional over the field of two elements,
//! asked of a filter's column where the column lies.

/// A column of a filter's matrix, in place: its 64-bit words as the file
/// holds them, little-endian, read where they lie rather than copied out.
#[derive(Debug, Clone, Copy)]
pub struct Column<'a> {
    /// The words' bytes, eight a word.
    bytes: &'a [u8],
}

impl<'a> Column<'a> {
    /// The column of `bytes`' whole words, eight bytes a word; a remainder
    /// of fewer than eight bytes is no word.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The word at `index`, none past the column.
    #[must_use]
    pub(crate) fn word(&self, index: usize) -> Option<u64> {
        let (words, _) = self.bytes.as_chunks::<8>();
        words.get(index).copied().map(u64::from_le_bytes)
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

impl Equation {
    /// `a(z)`: the parity of the window's coefficients and the column's
    /// bits beneath them. Bits past the column's end read as zero, as
    /// clubcard's evaluation reads them.
    #[must_use]
    pub(crate) fn evaluate(&self, column: &Column<'_>) -> bool {
        let shift = self.start % 64;
        // A start no machine can address reads past every column.
        let first = usize::try_from(self.start / 64).unwrap_or(usize::MAX);
        let mut sum = 0_u64;
        for (offset, coefficient) in self.coefficients.iter().enumerate() {
            let index = first.saturating_add(offset);
            let Some(word) = column.word(index) else {
                break;
            };
            let mut window = word >> shift;
            // `index` names a word of the column, so the next one's index
            // is no overflow.
            if shift != 0
                && let Some(next) = column.word(index + 1)
            {
                window |= next << (64 - shift);
            }
            sum ^= window & coefficient;
        }
        sum.count_ones() % 2 == 1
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
            assert!(!equation.evaluate(&Column::new(&[])));
            for bit in 0..64 {
                let first = bytes(&[1 << bit, 0]);
                let second = bytes(&[0, 1 << bit]);
                let third = bytes(&[0, 0, 1 << bit]);
                assert_eq!(
                    equation.evaluate(&Column::new(&first)),
                    bit >= start,
                    "start {start}, bit {bit} of the first word"
                );
                assert_eq!(
                    equation.evaluate(&Column::new(&second)),
                    bit < start,
                    "start {start}, bit {bit} of the second word"
                );
                assert!(!equation.evaluate(&Column::new(&third)));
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
                equation.evaluate(&Column::new(&column(bit))),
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
            assert!(!equation.evaluate(&Column::new(&ones)));
        }
    }
}
