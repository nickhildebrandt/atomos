// SPDX-License-Identifier: Apache-2.0

//! The one variable-length integer of atomos's own formats and of
//! protobuf's wire: LEB128, seven bits of the number a byte, the lowest
//! first, the high bit of every byte but the last set -- DWARF's and
//! WebAssembly's unsigned form, and protobuf's varint -- with a signed
//! number zigzagged onto it first (0, -1, 1, -2 as 0, 1, 2, 3, protobuf's
//! `sint`), so that a small magnitude is a short number of either sign.
//!
//! **One writer.** [`write_unsigned`] and [`write_signed`] write a number
//! in the fewest bytes it takes, and nothing else writes the encoding:
//! every format of atomos's that holds such a number -- the scene, the icon
//! pack, the font index -- and protobuf's wire write it here.
//!
//! **One reader, of a width and a form its caller names.** A format bounds
//! each number by the width of what it holds: a reader is asked for a
//! number of at most `bits` bits, 1 to 64, and refuses one wider at the
//! byte that would make it so -- a byte past the `ceil(bits / 7)`th, or a
//! last byte with bits above the width -- so that no number is read
//! wider than its field and no input makes the reader take more bytes than
//! the width allows. Of the forms ([`Form`]), atomos's own formats read the
//! [`Shortest`](Form::Shortest) alone, the one encoding the writer writes,
//! so that every number has one encoding and a reading written again gives
//! the same bytes; protobuf's wire reads [`Any`](Form::Any), every
//! encoding within the width, since protobuf's decoders take a number
//! padded with continuation bytes up to ten bytes.
//!
//! ```
//! use atomos_leb128::{Form, read_signed, read_unsigned, write_signed, write_unsigned};
//!
//! let mut out = Vec::new();
//! write_unsigned(&mut out, 300);
//! write_signed(&mut out, -2);
//! assert_eq!(out, [0xac, 0x02, 0x03]);
//! assert_eq!(read_unsigned(&out, 32, Form::Shortest), Ok((300, 2)));
//! assert_eq!(read_signed(&out[2..], 32, Form::Shortest), Ok((-2, 1)));
//! // 300 padded with a continuation byte: protobuf's wire takes it, our
//! // formats refuse it.
//! assert_eq!(read_unsigned(&[0xac, 0x82, 0x00], 64, Form::Any), Ok((300, 3)));
//! assert!(read_unsigned(&[0xac, 0x82, 0x00], 64, Form::Shortest).is_err());
//! ```

#![forbid(unsafe_code)]

/// The widest number the reader reads, in bits.
pub const WIDEST: u32 = 64;

/// The most bytes a number of 64 bits takes, and so the most the reader
/// ever reads of one number.
pub const LONGEST: usize = 10;

/// Which encodings of a number a reader takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The shortest alone, the one the writer writes: the last byte of a
    /// number longer than one byte is not zero. atomos's own formats read
    /// this form, so that every number has exactly one encoding.
    Shortest,
    /// Every encoding within the width, a number padded with continuation
    /// bytes among them: the form protobuf's wire is read in.
    Any,
}

/// Why bytes are no number of the width and the form asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The input ends inside the number: its last byte read still says
    /// more follow.
    #[error("the input ends inside a number")]
    CutShort,
    /// The number is wider than the width asked for, or takes more bytes
    /// than a number of that width can.
    #[error("a number wider than {bits} bits")]
    Overflow {
        /// The width asked for.
        bits: u32,
    },
    /// The number is written in more bytes than it takes, in the shortest
    /// form.
    #[error("a number written in more bytes than it takes")]
    Overlong,
}

/// The number at the start of `input`, of at most `bits` bits (clamped to
/// 1 to [`WIDEST`]) and in `form`, with the count of bytes it takes.
///
/// # Errors
///
/// [`Fault::CutShort`] where `input` ends inside the number,
/// [`Fault::Overflow`] where it is wider than `bits` or longer than a
/// number of `bits` bits can be, and [`Fault::Overlong`] where `form` is
/// [`Form::Shortest`] and the number is written in more bytes than it
/// takes.
pub fn read_unsigned(input: &[u8], bits: u32, form: Form) -> Result<(u64, usize), Fault> {
    let bits = bits.clamp(1, WIDEST);
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for (index, byte) in input.iter().copied().enumerate() {
        if shift >= bits {
            return Err(Fault::Overflow { bits });
        }
        let low = u64::from(byte & 0x7f);
        // The bits of this byte that lie at or above the width.
        if (low << shift) >> shift != low || (bits < WIDEST && (low << shift) >> bits != 0) {
            return Err(Fault::Overflow { bits });
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            if form == Form::Shortest && byte == 0 && index > 0 {
                return Err(Fault::Overlong);
            }
            return Ok((value, index + 1));
        }
        shift += 7;
    }
    Err(Fault::CutShort)
}

/// The zigzagged number at the start of `input`, of at most `bits` bits as
/// its unsigned encoding counts them, with the count of bytes it takes:
/// a signed number of 32 bits is read with `bits` 32, a step between two
/// such numbers with 33.
///
/// # Errors
///
/// As [`read_unsigned`].
pub fn read_signed(input: &[u8], bits: u32, form: Form) -> Result<(i64, usize), Fault> {
    let (zigzag, length) = read_unsigned(input, bits, form)?;
    Ok((unzigzag(zigzag), length))
}

/// `value` appended to `out` in the fewest bytes it takes.
pub fn write_unsigned(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    out.push(value.to_le_bytes()[0]);
}

/// `value` zigzagged, appended to `out` in the fewest bytes it takes.
pub fn write_signed(out: &mut Vec<u8>, value: i64) {
    write_unsigned(out, zigzag(value));
}

/// How many bytes [`write_unsigned`] writes `value` in: one per seven
/// significant bits, and one for nought.
#[must_use]
pub const fn unsigned_length(value: u64) -> usize {
    let significant = (value | 1).bit_width();
    significant.div_ceil(7) as usize
}

/// How many bytes [`write_signed`] writes `value` in.
#[must_use]
pub const fn signed_length(value: i64) -> usize {
    unsigned_length(zigzag(value))
}

/// `value` zigzagged: 0, -1, 1, -2 become 0, 1, 2, 3.
#[must_use]
pub const fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)).cast_unsigned()
}

/// The number `zigzag` is the zigzagged form of.
#[must_use]
pub const fn unzigzag(zigzag: u64) -> i64 {
    (zigzag >> 1).cast_signed() ^ -(zigzag & 1).cast_signed()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{
        Fault, Form, LONGEST, WIDEST, read_signed, read_unsigned, signed_length, unsigned_length,
        unzigzag, write_signed, write_unsigned, zigzag,
    };

    /// `value` written.
    fn written(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_unsigned(&mut out, value);
        out
    }

    /// The largest number of `bits` bits.
    fn largest(bits: u32) -> u64 {
        u64::MAX >> (WIDEST - bits)
    }

    /// Verifies: REQ-VARINT-1. Technique: boundary. Oracle: specification
    /// (DWARF 5 section 7.6's examples, and protobuf's encoding guide: 150
    /// as 96 01, 300 as ac 02).
    #[test]
    fn a_number_is_written_seven_bits_a_byte_lowest_first_in_its_fewest_bytes() {
        assert_eq!(written(0), [0x00]);
        assert_eq!(written(2), [0x02]);
        assert_eq!(written(127), [0x7f]);
        assert_eq!(written(128), [0x80, 0x01]);
        assert_eq!(written(129), [0x81, 0x01]);
        assert_eq!(written(150), [0x96, 0x01]);
        assert_eq!(written(300), [0xac, 0x02]);
        assert_eq!(written(12_857), [0xb9, 0x64]);
        assert_eq!(written(u64::MAX).len(), LONGEST);
        assert_eq!(written(u64::MAX).last(), Some(&0x01));
        for value in [0, 127, 128, 16_383, 16_384, u64::from(u32::MAX), u64::MAX] {
            assert_eq!(unsigned_length(value), written(value).len(), "{value}");
        }
    }

    /// Verifies: REQ-VARINT-1. Technique: boundary. Oracle: specification
    /// (protobuf's encoding guide: `sint32` 0, -1, 1, -2, 2147483647 and
    /// -2147483648 as 0, 1, 2, 3, 4294967294 and 4294967295).
    #[test]
    fn a_signed_number_is_zigzagged_so_that_a_small_magnitude_is_short() {
        for (value, zigzagged) in [
            (0, 0),
            (-1, 1),
            (1, 2),
            (-2, 3),
            (2_147_483_647, 4_294_967_294),
            (-2_147_483_648, 4_294_967_295),
            (i64::MAX, u64::MAX - 1),
            (i64::MIN, u64::MAX),
        ] {
            assert_eq!(zigzag(value), zigzagged, "{value}");
            assert_eq!(unzigzag(zigzagged), value, "{value}");
        }
        let mut out = Vec::new();
        write_signed(&mut out, -64);
        assert_eq!(out, [0x7f]);
        write_signed(&mut out, 64);
        assert_eq!(out, [0x7f, 0x80, 0x01]);
        assert_eq!(signed_length(-64), 1);
        assert_eq!(signed_length(64), 2);
        assert_eq!(read_signed(&out[1..], 32, Form::Shortest), Ok((64, 2)));
    }

    /// Verifies: REQ-VARINT-2. Technique: partition. Oracle: specification
    /// (the shortest form's one encoding; protobuf's decoders, which take
    /// a number padded with continuation bytes).
    #[test]
    fn a_padded_number_is_read_in_any_form_and_refused_in_the_shortest() {
        let padded = [0x81, 0x80, 0x80, 0x00];
        assert_eq!(read_unsigned(&padded, 64, Form::Any), Ok((1, 4)));
        assert_eq!(
            read_unsigned(&padded, 64, Form::Shortest),
            Err(Fault::Overlong)
        );
        // Nought in two bytes, and nought in one.
        assert_eq!(
            read_unsigned(&[0x80, 0x00], 7, Form::Shortest),
            Err(Fault::Overflow { bits: 7 })
        );
        assert_eq!(
            read_unsigned(&[0x80, 0x00], 8, Form::Shortest),
            Err(Fault::Overlong)
        );
        assert_eq!(read_unsigned(&[0x80, 0x00], 8, Form::Any), Ok((0, 2)));
        assert_eq!(read_unsigned(&[0x00], 8, Form::Shortest), Ok((0, 1)));
        // What follows the number is not read.
        assert_eq!(
            read_unsigned(&[0x05, 0xff, 0xff], 8, Form::Shortest),
            Ok((5, 1))
        );
    }

    /// Verifies: REQ-VARINT-3. Technique: boundary. Oracle: specification
    /// (a number of `bits` bits takes at most `ceil(bits / 7)` bytes, its
    /// last carrying the bits below the width alone).
    #[test]
    fn a_number_wider_than_its_width_is_refused_at_its_first_byte_too_many() {
        for bits in 1..=WIDEST {
            let most = largest(bits);
            let longest = bits.div_ceil(7) as usize;
            let bytes = written(most);
            assert_eq!(bytes.len(), longest, "{bits}");
            for form in [Form::Shortest, Form::Any] {
                assert_eq!(read_unsigned(&bytes, bits, form), Ok((most, longest)));
            }
            if bits < WIDEST {
                // One more than the largest: a bit above the width.
                assert_eq!(
                    read_unsigned(&written(most + 1), bits, Form::Any),
                    Err(Fault::Overflow { bits }),
                    "{bits}"
                );
            }
            // A continuation byte where the width allows no more.
            let mut longer = vec![0x80; longest];
            longer.push(0x00);
            assert_eq!(
                read_unsigned(&longer, bits, Form::Any),
                Err(Fault::Overflow { bits }),
                "{bits}"
            );
        }
        // protobuf's tenth byte carries bit 63 alone.
        let mut tenth = vec![0xff; 9];
        tenth.push(0x02);
        assert_eq!(
            read_unsigned(&tenth, 64, Form::Any),
            Err(Fault::Overflow { bits: 64 })
        );
        // A width outside 1 to 64 is the nearest within it.
        assert_eq!(
            read_unsigned(&[0x02], 0, Form::Shortest),
            Err(Fault::Overflow { bits: 1 })
        );
        assert_eq!(
            read_unsigned(&written(u64::MAX), 65, Form::Shortest),
            Ok((u64::MAX, LONGEST))
        );
    }

    /// Verifies: REQ-VARINT-3. Technique: boundary. Oracle: specification
    /// (an input that ends while its last byte says more follow).
    #[test]
    fn an_input_that_ends_inside_a_number_is_cut_short() {
        assert_eq!(read_unsigned(&[], 64, Form::Any), Err(Fault::CutShort));
        assert_eq!(read_unsigned(&[0x80], 64, Form::Any), Err(Fault::CutShort));
        assert_eq!(
            read_signed(&[0xff, 0xff], 32, Form::Shortest),
            Err(Fault::CutShort)
        );
        assert_eq!(
            Fault::CutShort.to_string(),
            "the input ends inside a number"
        );
        assert_eq!(
            Fault::Overflow { bits: 33 }.to_string(),
            "a number wider than 33 bits"
        );
        assert_eq!(
            Fault::Overlong.to_string(),
            "a number written in more bytes than it takes"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A number of any width written reads back as itself in both
        /// forms, in the bytes the writer wrote.
        ///
        /// Verifies: REQ-VARINT-1. Technique: property. Oracle: relation.
        #[test]
        fn a_number_written_reads_back_as_itself(value in any::<u64>(), signed in any::<i64>()) {
            let bytes = written(value);
            for form in [Form::Shortest, Form::Any] {
                prop_assert_eq!(read_unsigned(&bytes, 64, form), Ok((value, bytes.len())));
            }
            let mut out = Vec::new();
            write_signed(&mut out, signed);
            prop_assert_eq!(out.len(), signed_length(signed));
            prop_assert_eq!(read_signed(&out, 64, Form::Shortest), Ok((signed, out.len())));
        }

        /// What the shortest form reads, any form reads as the same number;
        /// and what the shortest form reads is the one encoding the writer
        /// writes of it.
        ///
        /// Verifies: REQ-VARINT-2. Technique: property, metamorphic.
        /// Oracle: relation.
        #[test]
        fn the_shortest_form_reads_only_what_the_writer_writes(
            input in proptest::collection::vec(any::<u8>(), 0..12),
            bits in 1..=64_u32,
        ) {
            if let Ok((value, length)) = read_unsigned(&input, bits, Form::Shortest) {
                prop_assert_eq!(read_unsigned(&input, bits, Form::Any), Ok((value, length)));
                let expected = written(value);
                prop_assert_eq!(input.get(..length), Some(expected.as_slice()));
            }
            if let Ok((value, length)) = read_unsigned(&input, bits, Form::Any) {
                prop_assert!(length <= bits.div_ceil(7) as usize);
                prop_assert!(bits == 64 || value >> bits == 0);
            }
        }
    }
}
