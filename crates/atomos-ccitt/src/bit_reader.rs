// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `bit_reader.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the refill without indexing or unwrapping and the
// saturating positions are atomos's own.

//! A reader of the coded bits, most significant bit first, with 32 bits
//! always at hand for the code tables to look at.

use crate::Error;

/// A reader of the coded bits.
#[derive(Debug, Clone)]
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    /// The position of the next bit, in bits from the start.
    position: usize,
    /// The next bit in the most significant place; at least 32 valid
    /// bits, zero past the end of the data.
    buffer: u64,
    /// The position past which the buffer is refilled.
    limit: usize,
}

impl<'a> BitReader<'a> {
    /// A reader at the first bit of `data`.
    pub(crate) fn new(data: &'a [u8]) -> Self {
        let mut reader = Self {
            data,
            position: 0,
            buffer: 0,
            limit: 0,
        };
        reader.refill();
        reader
    }

    /// The next bit, true for 1.
    pub(crate) fn read_bit(&mut self) -> Result<bool, Error> {
        let bit = self.buffer >> 63 == 1;
        self.consume(1)?;
        Ok(bit)
    }

    /// The next 32 bits, not consumed; zero past the end of the data.
    pub(crate) fn peek(&self) -> u32 {
        let [first, second, third, fourth, ..] = self.buffer.to_be_bytes();
        u32::from_be_bytes([first, second, third, fourth])
    }

    /// Moves past `bits` bits.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedEnd`] when fewer are left; the reader is then at
    /// the end of the data.
    pub(crate) fn consume(&mut self, bits: u32) -> Result<(), Error> {
        let position = self
            .position
            .saturating_add(usize::try_from(bits).unwrap_or(usize::MAX));
        if position > self.limit {
            return self.consume_slowly(position);
        }
        self.position = position;
        self.buffer <<= bits;
        Ok(())
    }

    /// Moves to the next byte boundary, or stays at one.
    pub(crate) fn align(&mut self) {
        // The end of the data is a byte boundary, so this stays within it.
        self.position = self.position.next_multiple_of(8);
        self.refill();
    }

    /// Whether the data's last byte has been reached past.
    pub(crate) fn at_end(&self) -> bool {
        self.byte_position() >= self.data.len()
    }

    /// The byte the next bit is in.
    pub(crate) fn byte_position(&self) -> usize {
        self.position / 8
    }

    /// Moves to `position`, or to the end of the data when it lies past it.
    fn consume_slowly(&mut self, position: usize) -> Result<(), Error> {
        let end = self.end();
        self.position = position.min(end);
        self.refill();
        if position > end {
            Err(Error::UnexpectedEnd)
        } else {
            Ok(())
        }
    }

    /// The position past the data's last bit.
    fn end(&self) -> usize {
        self.data.len().saturating_mul(8)
    }

    /// Loads the eight bytes from the next bit's byte into the buffer.
    fn refill(&mut self) {
        let byte_position = self.byte_position();
        let mut word = [0_u8; 8];
        let rest = self.data.get(byte_position..).unwrap_or_default();
        for (slot, byte) in word.iter_mut().zip(rest) {
            *slot = *byte;
        }
        self.buffer = u64::from_be_bytes(word) << (self.position % 8);
        // Refilled once fewer than 32 buffered bits remain.
        self.limit = byte_position
            .saturating_mul(8)
            .saturating_add(32)
            .min(self.end());
    }
}
