// SPDX-License-Identifier: Apache-2.0
//
// From hayro-cmap's `bcmap/reader.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the checked positions, which never pass the data's
// end and never wrap, are atomos's own.

//! A reader of the binary `CMap` form's bytes and bits: big-endian
//! integers of one to four bytes, runs of bytes, and single bits from the
//! most significant down, for the Huffman codes.

/// A position in bytes: a byte and, between whole bytes, a bit.
#[derive(Debug)]
pub(super) struct Reader<'a> {
    data: &'a [u8],
    byte: usize,
    bit: u8,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `data`.
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte: 0,
            bit: 0,
        }
    }

    /// The next bit, the most significant of a byte first.
    pub(super) fn read_bit(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.byte)?;
        let bit = (byte >> (7 - self.bit)) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.byte = self.byte.checked_add(1)?;
        }
        Some(bit)
    }

    /// The next byte.
    pub(super) fn read_u8(&mut self) -> Option<u8> {
        let [value] = self.read_array::<1>()?;
        Some(value)
    }

    /// The next two bytes, big-endian.
    pub(super) fn read_u16(&mut self) -> Option<u16> {
        self.read_array::<2>().map(u16::from_be_bytes)
    }

    /// The next four bytes, big-endian.
    pub(super) fn read_u32(&mut self) -> Option<u32> {
        self.read_array::<4>().map(u32::from_be_bytes)
    }

    /// The next `count` bytes, one to four, as a big-endian value.
    pub(super) fn read_n_bytes(&mut self, count: usize) -> Option<u32> {
        if !(1..=4).contains(&count) {
            return None;
        }
        let bytes = self.read_bytes(count)?;
        Some(
            bytes
                .iter()
                .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte)),
        )
    }

    /// The next `count` bytes.
    pub(super) fn read_bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.byte.checked_add(count)?;
        let bytes = self.data.get(self.byte..end)?;
        self.byte = end;
        Some(bytes)
    }

    /// The bytes up to the first for which `stop` holds, or to the end;
    /// the reader stops before that byte.
    pub(super) fn read_until(&mut self, stop: impl Fn(u8) -> bool) -> &'a [u8] {
        let rest = self.data.get(self.byte..).unwrap_or_default();
        let length = rest
            .iter()
            .position(|byte| stop(*byte))
            .unwrap_or(rest.len());
        self.byte += length;
        rest.get(..length).unwrap_or_default()
    }

    /// The offset of the next whole byte.
    pub(super) fn position(&self) -> usize {
        self.byte
    }

    /// Whether every byte has been read.
    pub(super) fn at_end(&self) -> bool {
        self.byte >= self.data.len()
    }

    /// The next `N` bytes.
    fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.read_bytes(N)?.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    use crate::cmap::binary::reader::Reader;

    /// Verifies: REQ-PDF-36. Technique: equivalence
    /// partitioning (bits, bytes, integers of each width, a run, a run to
    /// a stop). Oracle: specification (hayro's binary form, big-endian,
    /// bits from the most significant).
    #[test]
    fn bits_bytes_and_integers_are_read_big_endian_from_the_most_significant_bit() {
        let mut reader = Reader::new(&[0b1010_0000]);
        assert_eq!(reader.read_bit(), Some(1));
        assert_eq!(reader.read_bit(), Some(0));
        assert_eq!(reader.read_bit(), Some(1));

        let data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, b'a', b'b', 0, b'c'];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_u8(), Some(1));
        assert_eq!(reader.read_u16(), Some(0x0203));
        assert_eq!(reader.read_u32(), Some(0x0405_0607));
        assert_eq!(reader.read_n_bytes(3), Some(0x08_090A));
        assert_eq!(reader.read_n_bytes(5), None);
        assert_eq!(reader.read_bytes(1), Some(&[11][..]));
        assert_eq!(reader.position(), 11);
        assert_eq!(reader.read_until(|byte| byte == 0), b"ab");
        assert_eq!(reader.read_u8(), Some(0));
        assert_eq!(reader.read_until(|byte| byte == 0), b"c");
        assert!(reader.at_end());
    }

    /// Verifies: REQ-PDF-36. Technique: boundary value
    /// analysis (a read one byte past the end, a count that would wrap).
    /// Oracle: specification (a read past the data gives none and moves
    /// nothing).
    #[test]
    fn a_read_past_the_end_gives_none_and_moves_nothing() {
        let mut reader = Reader::new(&[1, 2, 3]);
        assert_eq!(reader.read_u32(), None);
        assert_eq!(reader.read_bytes(usize::MAX), None);
        assert_eq!(reader.position(), 0);
        assert_eq!(reader.read_n_bytes(3), Some(0x01_0203));
        assert_eq!(reader.read_bit(), None);
        assert_eq!(reader.read_u8(), None);
    }
}
