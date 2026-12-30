// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `reader.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the reads without indexing and the code base's names are atomos's own.

//! A reader of bytes, big-endian integers and bit fields, most significant
//! bit first, as T.88 writes its segments and its Huffman-coded data.

/// A reader of a segment's bytes and bits.
#[derive(Debug, Clone)]
pub(crate) struct SegmentReader<'a> {
    data: &'a [u8],
    /// The position of the next bit, in bits from the start.
    position: usize,
}

impl<'a> SegmentReader<'a> {
    /// A reader at the first bit of `data`.
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    /// Moves to the start of the next byte, unless at the start of one.
    pub(crate) fn align(&mut self) {
        self.position = self.position.next_multiple_of(8);
    }

    /// Whether every byte has been read.
    pub(crate) fn at_end(&self) -> bool {
        self.byte_position() >= self.data.len()
    }

    /// The bytes from the current byte to the end.
    pub(crate) fn tail(&self) -> Option<&'a [u8]> {
        self.data.get(self.byte_position()..)
    }

    /// The next `len` bytes.
    pub(crate) fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let bytes = self.peek_bytes(len)?;
        self.position = self.position.checked_add(len.checked_mul(8)?)?;
        Some(bytes)
    }

    /// The next byte.
    pub(crate) fn read_byte(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.byte_position())?;
        self.position += 8;
        Some(byte)
    }

    /// The next byte, unless it is 0.
    pub(crate) fn read_nonzero_byte(&mut self) -> Option<u8> {
        self.read_byte().filter(|&byte| byte != 0)
    }

    /// Skips `len` bytes.
    pub(crate) fn skip_bytes(&mut self, len: usize) -> Option<()> {
        self.read_bytes(len).map(|_| ())
    }

    /// The next `len` bytes, without moving past them.
    pub(crate) fn peek_bytes(&self, len: usize) -> Option<&'a [u8]> {
        let start = self.byte_position();
        self.data.get(start..start.checked_add(len)?)
    }

    /// The next two bytes as a big-endian integer.
    pub(crate) fn read_u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(*self.read_bytes(2)?.first_chunk()?))
    }

    /// The next four bytes as a big-endian integer.
    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(*self.read_bytes(4)?.first_chunk()?))
    }

    /// The next four bytes as a big-endian two's complement integer.
    pub(crate) fn read_i32(&mut self) -> Option<i32> {
        Some(i32::from_be_bytes(*self.read_bytes(4)?.first_chunk()?))
    }

    /// The next bit.
    pub(crate) fn read_bit(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.byte_position())?;
        let shift = 7 - self.bit_position();
        self.position += 1;
        Some((byte >> shift) & 1)
    }

    /// The next `count` bits as an unsigned integer; of a field wider than
    /// 32 bits, its last 32.
    pub(crate) fn read_bits(&mut self, count: u8) -> Option<u32> {
        let mut value = 0_u32;
        let mut remaining = count;

        while remaining > 0 {
            let byte = u32::from(*self.data.get(self.byte_position())?);
            let available = 8 - self.bit_position();
            let take = remaining.min(available);
            let bits = (byte >> (available - take)) & ((1 << take) - 1);

            // `take` is at most 8, so the shift stays below the width.
            value = (value << take) | bits;
            self.position += usize::from(take);
            remaining -= take;
        }

        Some(value)
    }

    /// The position of the current byte.
    pub(crate) fn byte_position(&self) -> usize {
        self.position / 8
    }

    /// The position of the next bit within its byte, 0 to 7.
    fn bit_position(&self) -> u8 {
        // The remainder of a division by 8 fits a byte.
        u8::try_from(self.position % 8).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::SegmentReader;

    /// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
    /// (Bits within a byte, across bytes, a field of 33 bits, a read past
    /// the end; T.88 section 6.2.2 reads bits most significant first.)
    #[test]
    fn bit_fields_are_read_most_significant_bit_first() {
        let data = [0b1011_0011, 0b0101_1100, 0xff, 0x00, 0x12, 0x34, 0x80];
        let mut reader = SegmentReader::new(&data);
        assert_eq!(reader.read_bit(), Some(1));
        assert_eq!(reader.read_bits(3), Some(0b011));
        assert_eq!(reader.read_bits(6), Some(0b00_1101));
        reader.align();
        assert_eq!(reader.byte_position(), 2);
        // 0xff001234 and a 1 bit, of which the last 32 bits are kept.
        assert_eq!(reader.read_bits(33), Some(0xfe00_2469));
        assert_eq!(reader.read_bits(8), None);
        assert!(reader.at_end(), "a read past the end consumes the rest");
    }

    /// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
    /// (Fields that end at the last byte, and one byte past it; T.88
    /// section 7.2 writes integers big-endian.)
    #[test]
    fn integers_are_read_big_endian_up_to_the_end() {
        let data = [0x00, 0x01, 0xff, 0xff, 0xff, 0xfe, 0x00, 0x05, 0x07];
        let mut reader = SegmentReader::new(&data);
        assert_eq!(reader.read_u16(), Some(1));
        assert_eq!(reader.peek_bytes(4), Some(&data[2..6]));
        assert_eq!(reader.read_i32(), Some(-2));
        assert_eq!(reader.read_nonzero_byte(), None);
        assert_eq!(reader.read_nonzero_byte(), Some(5));
        assert_eq!(reader.tail(), Some(&data[8..]));
        assert_eq!(reader.read_u32(), None);
        assert_eq!(reader.skip_bytes(1), Some(()));
        assert!(reader.at_end());
        assert_eq!(reader.read_byte(), None);
        assert_eq!(reader.read_bit(), None);
        assert_eq!(reader.read_bytes(usize::MAX), None);
    }
}
