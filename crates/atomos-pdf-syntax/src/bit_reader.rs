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

    /// Verifies: REQ-PDF-7. Technique: partition (widths within a byte,
    /// across two bytes, across three). Oracle: specification (ISO 32000-2
    /// section 7.4.4.2, codes most significant bit first), the fields
    /// worked out by hand.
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

    /// Verifies: REQ-PDF-7. Technique: boundary (the widths 0, 1, 32 and
    /// 33, and a field one bit longer than what is left). Oracle:
    /// specification (the reader's contract: 1 to 32 bits, none past the
    /// end and the reader unmoved).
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

    /// Verifies: REQ-PDF-7. Technique: partition (one width a reading:
    /// 1, 2 and 4 bits, which never cross a byte; 8, a byte; 9, 12 and
    /// 16, which cross one byte or two, as LZW's codes of 9 to 12 bits
    /// do). Oracle: specification (ISO 32000-2 section 7.4.4.2: codes
    /// most significant bit first), each field worked out by hand from
    /// the bits; past the last whole field no field is left.
    #[test]
    fn fields_of_one_width_follow_each_other_to_the_last_whole_field() {
        let cases: [(&[u8], u8, &[u32]); 7] = [
            (
                &[0b1001_1000, 0b0001_0000],
                1,
                &[1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
            ),
            (
                &[0b1001_1000, 0b0001_0000],
                2,
                &[0b10, 0b01, 0b10, 0b00, 0b00, 0b01, 0b00, 0b00],
            ),
            (
                &[0b1001_1000, 0b0001_1111, 0b1010_1001],
                4,
                &[0b1001, 0b1000, 0b0001, 0b1111, 0b1010, 0b1001],
            ),
            (&[0x01, 0x02, 0x03], 8, &[0x01, 0x02, 0x03]),
            (
                &[
                    0b1001_1000,
                    0b0001_1111,
                    0b1010_1001,
                    0b1110_1001,
                    0b0001_1010,
                ],
                9,
                &[0b1_0011_0000, 0b0_0111_1110, 0b1_0100_1111, 0b0_1001_0001],
            ),
            (
                &[
                    0b1001_1000,
                    0b0001_1111,
                    0b1010_1001,
                    0b1110_1001,
                    0b0001_1010,
                ],
                12,
                &[0b1001_1000_0001, 0b1111_1010_1001, 0b1110_1001_0001],
            ),
            (
                &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
                16,
                &[0x0102, 0x0304, 0x0506],
            ),
        ];
        for (data, width, fields) in cases {
            let mut reader = BitReader::new(data);
            for (index, field) in fields.iter().enumerate() {
                assert_eq!(
                    reader.read(width),
                    Some(*field),
                    "field {index} of width {width}"
                );
            }
            assert_eq!(
                reader.read(width),
                None,
                "past the last field of width {width}"
            );
        }
    }

    /// Verifies: REQ-PDF-7. Technique: exhaustive (a byte-wide field at
    /// each of the eight bit offsets, after a field of that many bits).
    /// Oracle: specification (ISO 32000-2 section 7.4.4.2), the eight
    /// fields worked out by hand from the bits `1001_0110 1100_0011`;
    /// after each the reader stands at bit `offset + 8`: the rest of the
    /// second byte is left, and no bit more.
    #[test]
    fn a_byte_wide_field_is_read_at_every_bit_offset() {
        let data = [0b1001_0110, 0b1100_0011];
        let fields: [u32; 8] = [
            0b1001_0110,
            0b0010_1101,
            0b0101_1011,
            0b1011_0110,
            0b0110_1100,
            0b1101_1000,
            0b1011_0000,
            0b0110_0001,
        ];
        for (offset, field) in (0_u8..).zip(fields) {
            let mut reader = BitReader::new(&data);
            if offset > 0 {
                assert!(reader.read(offset).is_some(), "the {offset} bits before");
            }
            assert_eq!(reader.read(8), Some(field), "at bit {offset}");
            let rest = 8 - offset;
            assert_eq!(reader.read(rest + 1), None, "after a byte at bit {offset}");
            assert!(reader.read(rest).is_some(), "after a byte at bit {offset}");
        }
    }

    /// Verifies: REQ-PDF-7. Technique: boundary (at each bit offset inside
    /// a last byte: a byte-wide field, one bit longer than what is left,
    /// then exactly what is left). Oracle: specification (the reader's
    /// contract: a field longer than the bits left reads nothing and
    /// leaves the reader where it was, so that the bits left are still
    /// read whole, and then none).
    #[test]
    fn a_field_longer_than_the_bits_left_leaves_the_reader_where_it_was() {
        for offset in 1_u8..8 {
            let mut reader = BitReader::new(&[0xff]);
            assert_eq!(reader.read(offset), Some((1 << offset) - 1));
            assert_eq!(reader.read(8), None, "at bit {offset}");
            let rest = 8 - offset;
            assert_eq!(reader.read(rest), Some((1 << rest) - 1), "at bit {offset}");
            assert_eq!(reader.read(1), None, "at the end, from bit {offset}");
        }
    }

    /// Verifies: REQ-PDF-7. Technique: partition (fields of 1 to 7 bits in
    /// varying order, each across or up to a byte boundary; a byte-wide
    /// field after fields of 2 and of 4 bits). Oracle: specification (ISO
    /// 32000-2 section 7.4.4.2), the fields worked out by hand: each
    /// begins where the last ended.
    #[test]
    fn fields_of_varying_widths_each_begin_where_the_last_ended() {
        let data = [0b1001_1000, 0b0001_1111, 0b1010_1001];
        let mut reader = BitReader::new(&data);
        for (width, field) in [
            (4, 0b1001),
            (1, 0b1),
            (4, 0b0000),
            (5, 0b0_0111),
            (1, 0b1),
            (2, 0b11),
            (7, 0b010_1001),
        ] {
            assert_eq!(reader.read(width), Some(field), "a field of {width} bits");
        }
        assert_eq!(reader.read(1), None);
        for (width, prefix, byte) in [(2, 0b10, 0b0110_0000), (4, 0b1001, 0b1000_0001)] {
            let mut reader = BitReader::new(&data);
            assert_eq!(reader.read(width), Some(prefix));
            assert_eq!(reader.read(8), Some(byte), "a byte after {width} bits");
        }
    }
}
