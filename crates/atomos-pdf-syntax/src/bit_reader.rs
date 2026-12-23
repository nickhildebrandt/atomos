// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `bit_reader` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the read without indexing and the reduction to what LZW reads are
// atomos's own.

//! A reader of fields of 1 to 32 bits from a byte slice, most significant
//! bit first, as LZW's codes are packed (ISO 32000-2 section 7.4.4.2).

/// A reader of bit fields, most significant bit first.
#[derive(Debug, Clone)]
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    /// The position of the next bit, in bits from the start.
    position: usize,
}

impl<'a> BitReader<'a> {
    /// A reader at the first bit of `data`.
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    /// The next field of `width` bits, from 1 to 32; none, and the reader
    /// where it was, when fewer than `width` bits are left or the width is
    /// out of range.
    pub(crate) fn read(&mut self, width: u8) -> Option<u32> {
        if !(1..=32).contains(&width) {
            return None;
        }
        let end = self.position.checked_add(usize::from(width))?;
        let first = self.position / 8;
        let last = (end - 1) / 8;
        let mut value: u64 = 0;
        for &byte in self.data.get(first..=last)? {
            value = value << 8 | u64::from(byte);
        }
        // The bits of the bytes read that follow the field.
        let after = (last - first + 1) * 8 - (self.position % 8) - usize::from(width);
        let field = (value >> after) & ((1_u64 << width) - 1);
        self.position = end;
        u32::try_from(field).ok()
    }
}

#[cfg(test)]
mod tests {
    use crate::bit_reader::BitReader;

    /// Verifies: REQ-PDF-7. Technique: equivalence partitioning (widths
    /// within a byte, across two bytes, across three). Oracle:
    /// specification (ISO 32000-2 section 7.4.4.2, codes most significant
    /// bit first), the fields worked out by hand.
    #[test]
    fn fields_are_read_most_significant_bit_first() {
        let data = [0b1001_1000, 0b0001_1111, 0b1010_1001, 0b1110_1001];
        let mut reader = BitReader::new(&data);
        assert_eq!(reader.read(4), Some(0b1001));
        assert_eq!(reader.read(1), Some(0b1));
        assert_eq!(reader.read(9), Some(0b0_0000_0111));
        assert_eq!(reader.read(12), Some(0b1110_1010_0111));
        assert_eq!(reader.read(6), Some(0b10_1001));
        assert_eq!(reader.read(1), None);
    }

    /// Verifies: REQ-PDF-7. Technique: boundary value analysis (the widths
    /// 0, 1, 32 and 33, and a field one bit longer than what is left).
    /// Oracle: specification (the reader's contract: 1 to 32 bits, none
    /// past the end and the reader unmoved).
    #[test]
    fn widths_outside_one_to_thirty_two_and_past_the_end_read_nothing() {
        let data = [0xde, 0xad, 0xbe, 0xef, 0x80];
        let mut reader = BitReader::new(&data);
        assert_eq!(reader.read(0), None);
        assert_eq!(reader.read(33), None);
        assert_eq!(reader.read(1), Some(1));
        assert_eq!(reader.read(32), Some(0xbd5b_7ddf));
        assert_eq!(reader.read(8), None);
        assert_eq!(reader.read(7), Some(0));
        assert_eq!(reader.read(1), None);
    }
}
