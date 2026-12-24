// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `decode_payload` and the readers of each mode by
// WanzenBug, under the MIT licence, and quirc's `decode.c` by Daniel Beer,
// under the ISC licence, whose notices are in this crate's
// ATTRIBUTION.md: the modes and their bit lengths are theirs. A value
// beyond its mode's grammar refused, and the ECI designator read whole
// and kept, are atomos's own.

//! A symbol's data codewords read as segments (ISO/IEC 18004:2015 section
//! 7.4): each a four-bit mode indicator, a character count whose length
//! the mode and the version decide, and its characters, until the
//! terminator or the end of the data.

use crate::Error;
use crate::error::Mode;

/// The 45 characters of the alphanumeric mode, by their values (table 5).
const ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// What the segments of a symbol's data decode to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Payload {
    /// The bytes of every segment, in order.
    pub(crate) bytes: Vec<u8>,
    /// The first ECI designator, where there is one.
    pub(crate) eci: Option<u32>,
}

/// The bits of the data, read from the most significant bit of the first
/// codeword on.
#[derive(Debug, Clone)]
struct Bits<'a> {
    /// The data codewords.
    data: &'a [u8],
    /// The bits read.
    place: usize,
}

impl Bits<'_> {
    /// The bits not read yet.
    fn remaining(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.place)
    }

    /// The next `count` bits, at most 32, as a number, most significant
    /// first; `None` where fewer remain.
    fn take(&mut self, count: usize) -> Option<u32> {
        if count > self.remaining() || count > 32 {
            return None;
        }
        let mut value: u32 = 0;
        for _ in 0..count {
            let byte = self.data.get(self.place / 8).copied().unwrap_or(0);
            let bit = (byte >> (7 - self.place % 8)) & 1;
            value = (value << 1) | u32::from(bit);
            self.place += 1;
        }
        Some(value)
    }

    /// The next `count` bits of a segment of `mode`.
    fn of(&mut self, mode: Mode, count: usize) -> Result<u32, Error> {
        self.take(count).ok_or(Error::SegmentTruncated { mode })
    }
}

/// The length of a segment's character count in a symbol of `version`
/// (table 3).
fn count_length(mode: Mode, version: u8) -> usize {
    let class = match version {
        1..=9 => 0,
        10..=26 => 1,
        _ => 2,
    };
    let lengths = match mode {
        Mode::Numeric => [10, 12, 14],
        Mode::Alphanumeric => [9, 11, 13],
        Mode::Byte => [8, 16, 16],
        Mode::Kanji | Mode::Eci => [8, 10, 12],
    };
    lengths[class]
}

/// The payload of `data`, the data codewords of a symbol of `version`.
///
/// # Errors
///
/// [`Error::UnknownMode`] for a mode indicator of no mode read,
/// [`Error::SegmentTruncated`] for a segment cut off by the data's end,
/// [`Error::Malformed`] for a value beyond its mode's grammar.
pub(crate) fn decoded(data: &[u8], version: u8) -> Result<Payload, Error> {
    let mut bits = Bits { data, place: 0 };
    let mut payload = Payload {
        bytes: Vec::new(),
        eci: None,
    };
    // Fewer than four bits left is the terminator cut short.
    while let Some(indicator) = bits.take(4) {
        let mode = match indicator {
            0 => break,
            0b0001 => Mode::Numeric,
            0b0010 => Mode::Alphanumeric,
            0b0100 => Mode::Byte,
            0b0111 => Mode::Eci,
            0b1000 => Mode::Kanji,
            other => {
                return Err(Error::UnknownMode {
                    indicator: u8::try_from(other).unwrap_or(u8::MAX),
                });
            }
        };
        if mode == Mode::Eci {
            let designator = eci(&mut bits)?;
            payload.eci = payload.eci.or(Some(designator));
            continue;
        }
        let count =
            usize::try_from(bits.of(mode, count_length(mode, version))?).unwrap_or(usize::MAX);
        match mode {
            Mode::Numeric => numeric(&mut bits, count, &mut payload.bytes)?,
            Mode::Alphanumeric => alphanumeric(&mut bits, count, &mut payload.bytes)?,
            Mode::Byte => byte(&mut bits, count, &mut payload.bytes)?,
            Mode::Kanji | Mode::Eci => kanji(&mut bits, count, &mut payload.bytes)?,
        }
    }
    Ok(payload)
}

/// An ECI designator: one, two or three bytes, as the first byte's high
/// bits say -- `0`, `10` or `110` -- and the value the rest (section
/// 7.4.3.2).
fn eci(bits: &mut Bits<'_>) -> Result<u32, Error> {
    let first = bits.of(Mode::Eci, 8)?;
    if first & 0x80 == 0 {
        Ok(first)
    } else if first & 0xC0 == 0x80 {
        Ok(((first & 0x3F) << 8) | bits.of(Mode::Eci, 8)?)
    } else if first & 0xE0 == 0xC0 {
        Ok(((first & 0x1F) << 16) | bits.of(Mode::Eci, 16)?)
    } else {
        Err(Error::Malformed {
            mode: Mode::Eci,
            value: first,
        })
    }
}

/// `count` digits: groups of three in ten bits, the last two in seven or
/// one in four, each group no larger than its digits hold.
fn numeric(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    let mut left = count;
    while left > 0 {
        let (digits, length, most) = match left {
            1 => (1, 4, 9),
            2 => (2, 7, 99),
            _ => (3, 10, 999),
        };
        let value = bits.of(Mode::Numeric, length)?;
        if value > most {
            return Err(Error::Malformed {
                mode: Mode::Numeric,
                value,
            });
        }
        let text = format!("{value:0digits$}");
        bytes.extend_from_slice(text.as_bytes());
        left -= digits;
    }
    Ok(())
}

/// `count` characters of the alphanumeric set: pairs in eleven bits as
/// 45 times the first and the second, the last one alone in six.
fn alphanumeric(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    let mut left = count;
    let character = |value: u32| {
        ALPHANUMERIC
            .get(usize::try_from(value).unwrap_or(usize::MAX))
            .copied()
    };
    while left > 0 {
        let (characters, length) = if left == 1 { (1, 6) } else { (2, 11) };
        let value = bits.of(Mode::Alphanumeric, length)?;
        let malformed = Error::Malformed {
            mode: Mode::Alphanumeric,
            value,
        };
        if characters == 2 {
            bytes.push(character(value / 45).ok_or(malformed)?);
        }
        bytes.push(
            character(value % 45)
                .filter(|_| characters == 2 || value < 45)
                .ok_or(malformed)?,
        );
        left -= characters;
    }
    Ok(())
}

/// `count` bytes, eight bits each.
fn byte(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    if bits.remaining() / 8 < count {
        return Err(Error::SegmentTruncated { mode: Mode::Byte });
    }
    for _ in 0..count {
        bytes.push(u8::try_from(bits.of(Mode::Byte, 8)?).unwrap_or(u8::MAX));
    }
    Ok(())
}

/// `count` kanji in thirteen bits each, written back as their two bytes
/// of Shift JIS: the high byte times 0xC0 and the low byte, less 0x8140
/// for a character from 0x8140 to 0x9FFC and less 0xC140 above it
/// (section 7.4.6).
fn kanji(bits: &mut Bits<'_>, count: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    if bits.remaining() / 13 < count {
        return Err(Error::SegmentTruncated { mode: Mode::Kanji });
    }
    for _ in 0..count {
        let value = bits.of(Mode::Kanji, 13)?;
        let compacted = ((value / 0xC0) << 8) | (value % 0xC0);
        let character = if compacted + 0x8140 <= 0x9FFC {
            compacted + 0x8140
        } else {
            compacted + 0xC140
        };
        let [_, _, high, low] = character.to_be_bytes();
        bytes.extend([high, low]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::collection;
    use proptest::prelude::{any, proptest};

    use super::{Payload, count_length, decoded};
    use crate::Error;
    use crate::error::Mode;

    /// Bits written as text, `0` and `1`, other characters ignored, packed
    /// into codewords and padded with nought.
    fn packed(text: &str) -> Vec<u8> {
        let bits: Vec<bool> = text
            .chars()
            .filter_map(|bit| match bit {
                '0' => Some(false),
                '1' => Some(true),
                _ => None,
            })
            .collect();
        bits.chunks(8)
            .map(|chunk| {
                chunk.iter().enumerate().fold(0, |byte, (place, bit)| {
                    byte | (u8::from(*bit) << (7 - place))
                })
            })
            .collect()
    }

    fn payload(bytes: &[u8]) -> Payload {
        Payload {
            bytes: bytes.to_vec(),
            eci: None,
        }
    }

    #[test]
    fn a_numeric_segment_is_the_standard_s_example() {
        // Section 7.4.4: "01234567" at version 1, then the terminator.
        let data = packed("0001 0000001000 0000001100 0101011001 1000011 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(b"01234567")));
        // And "0123456789012345": groups of three, the last one alone.
        let data = packed(
            "0001 0000010000 0000001100 0101011001 1010100110 1110000101 0011101010 0101 0000",
        );
        assert_eq!(decoded(&data, 1), Ok(payload(b"0123456789012345")));
    }

    #[test]
    fn an_alphanumeric_segment_is_the_standard_s_example() {
        // Section 7.4.5: "AC-42" at version 1.
        let data = packed("0010 000000101 00111001110 11100111001 000010 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(b"AC-42")));
    }

    #[test]
    fn a_byte_segment_is_its_bytes() {
        let data = packed("0100 00000010 11111111 00000001 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(&[0xFF, 0x01])));
        // From version 10 the count is sixteen bits.
        let data = packed("0100 0000000000000001 01000001");
        assert_eq!(decoded(&data, 10), Ok(payload(b"A")));
    }

    #[test]
    fn a_kanji_segment_is_its_shift_jis_bytes() {
        // Section 7.4.6: 0x935F and 0xE4AA, the two examples.
        let data = packed("1000 00000010 0110110011111 1101010101010 0000");
        assert_eq!(decoded(&data, 1), Ok(payload(&[0x93, 0x5F, 0xE4, 0xAA])));
    }

    #[test]
    fn an_eci_designator_of_each_length_is_kept_and_the_first_wins() {
        // UTF-8 (26) in one byte, then 1000 in two and 100000 in three.
        let data = packed(
            "0111 00011010 0111 10000011 11101000 0111 11000001 1000011010100000 0100 00000001 01000001",
        );
        assert_eq!(
            decoded(&data, 1),
            Ok(Payload {
                bytes: b"A".to_vec(),
                eci: Some(26)
            })
        );
        let data = packed("0111 10000011 11101000");
        assert_eq!(decoded(&data, 1).map(|payload| payload.eci), Ok(Some(1000)));
        let data = packed("0111 11000001 1000011010100000");
        assert_eq!(
            decoded(&data, 1).map(|payload| payload.eci),
            Ok(Some(100_000))
        );
    }

    #[test]
    fn an_eci_designator_beginning_111_is_malformed() {
        let data = packed("0111 11100000");
        assert_eq!(
            decoded(&data, 1),
            Err(Error::Malformed {
                mode: Mode::Eci,
                value: 0xE0
            })
        );
    }

    #[test]
    fn the_end_of_the_data_or_a_short_remainder_ends_the_payload() {
        assert_eq!(decoded(&[], 1), Ok(payload(b"")));
        assert_eq!(
            decoded(&packed("0001 0000000010 0001100"), 1),
            Ok(payload(b"12")),
            "three bits left"
        );
    }

    #[test]
    fn a_mode_indicator_of_no_mode_read_is_refused() {
        // Structured append and FNC1 are not read.
        assert_eq!(
            decoded(&packed("0011"), 1),
            Err(Error::UnknownMode { indicator: 0b0011 })
        );
        assert_eq!(
            decoded(&packed("0101"), 1),
            Err(Error::UnknownMode { indicator: 0b0101 })
        );
    }

    #[test]
    fn every_mode_cut_off_by_the_data_s_end_is_truncated() {
        for (mode, text) in [
            (Mode::Numeric, "0001 0000000011"),
            (Mode::Numeric, "0001 1111"),
            (Mode::Alphanumeric, "0010 000000010"),
            (Mode::Byte, "0100 00000010 00000000"),
            (Mode::Kanji, "1000 00000001 0000"),
            (Mode::Eci, "0111 1000"),
            (Mode::Eci, "0111 10000000"),
            (Mode::Eci, "0111 11000000"),
        ] {
            assert_eq!(
                decoded(&packed(text), 1),
                Err(Error::SegmentTruncated { mode }),
                "{text}"
            );
        }
    }

    #[test]
    fn a_value_beyond_its_mode_s_grammar_is_malformed() {
        let cases = [
            (Mode::Numeric, "0001 0000000011 1111101000", 1000),
            (Mode::Numeric, "0001 0000000010 1100100", 100),
            (Mode::Numeric, "0001 0000000001 1010", 10),
            (Mode::Alphanumeric, "0010 000000010 11111101001", 2025),
            (Mode::Alphanumeric, "0010 000000001 101101", 45),
        ];
        for (mode, text, value) in cases {
            assert_eq!(
                decoded(&packed(text), 1),
                Err(Error::Malformed { mode, value }),
                "{text}"
            );
        }
    }

    #[test]
    fn the_count_lengths_are_those_of_table_three() {
        let at = |version| {
            [Mode::Numeric, Mode::Alphanumeric, Mode::Byte, Mode::Kanji]
                .map(|mode| count_length(mode, version))
        };
        assert_eq!(at(9), [10, 9, 8, 8]);
        assert_eq!(at(10), [12, 11, 16, 10]);
        assert_eq!(at(27), [14, 13, 16, 12]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_data_decodes_or_is_refused_without_a_panic(data in collection::vec(any::<u8>(), 0..200), version in 1..=40_u8) {
            // Numeric is the densest mode: three bytes for ten bits.
            if let Ok(payload) = decoded(&data, version) {
                proptest::prop_assert!(payload.bytes.len() <= data.len() * 8 * 3 / 10 + 2);
            }
        }
    }
}
