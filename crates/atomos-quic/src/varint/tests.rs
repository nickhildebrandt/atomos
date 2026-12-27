// SPDX-License-Identifier: Apache-2.0
//
// atomos's own tests of the variable-length integer adopted from
// quinn-proto 0.11.19 (src/varint.rs).

//! The variable-length integer held to RFC 9000 section 16: the bounds of
//! each length and the value beyond them, the largest value and 2^62, the
//! RFC's own samples, an encoding cut short, and any value read back as it
//! was written and any bytes read without a panic.

use proptest::prelude::*;

use super::{VarInt, VarIntBoundsExceeded};
use crate::coding::{Codec, UnexpectedEnd};

/// The encoding of `value`, as the writer makes it.
fn written(value: VarInt) -> Vec<u8> {
    let mut buffer = Vec::new();
    value.encode(&mut buffer);
    buffer
}

/// The bytes the hexadecimal `text` writes.
fn bytes(text: &str) -> Vec<u8> {
    hex::decode(text).expect("the test's hexadecimal is well formed")
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 16, table 4: one byte holds up to 63, two up to
/// 16383, four up to 2^30 - 1 and eight up to 2^62 - 1; the value after
/// each bound takes the next length.
#[test]
fn each_length_holds_up_to_its_bound_and_the_next_value_takes_the_next() {
    let cases: [(u64, &str); 8] = [
        (0, "00"),
        (63, "3f"),
        (64, "4040"),
        (16_383, "7fff"),
        (16_384, "80004000"),
        ((1 << 30) - 1, "bfffffff"),
        (1 << 30, "c000000040000000"),
        ((1 << 62) - 1, "ffffffffffffffff"),
    ];
    for (value, encoding) in cases {
        let value = VarInt::from_u64(value).expect("every case is below 2^62");
        assert_eq!(
            hex::encode(written(value)),
            encoding,
            "the encoding of {value}"
        );
        assert_eq!(value.size(), encoding.len() / 2, "the size of {value}");
        assert_eq!(VarInt::decode(&mut &bytes(encoding)[..]), Ok(value));
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 16: no value of 2^62 or more is a variable-length
/// integer.
#[test]
fn two_to_the_sixty_two_is_refused_and_the_value_below_it_taken() {
    assert_eq!(VarInt::from_u64((1 << 62) - 1), Ok(VarInt::MAX));
    assert_eq!(VarInt::from_u64(1 << 62), Err(VarIntBoundsExceeded));
    assert_eq!(VarInt::try_from(u64::MAX), Err(VarIntBoundsExceeded));
    assert_eq!(VarInt::try_from(1_u128 << 62), Err(VarIntBoundsExceeded));
    assert_eq!(
        VarInt::try_from(u128::from(u64::MAX) + 1),
        Err(VarIntBoundsExceeded)
    );
    assert_eq!(VarInt::try_from((1_usize << 62) - 1), Ok(VarInt::MAX));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 appendix A.1's samples, one of each length, and its two-byte
/// encoding of 37, which a value need not avoid.
#[test]
fn the_rfc_s_sample_encodings_read_as_its_values() {
    let samples: [(&str, u64); 5] = [
        ("c2197c5eff14e88c", 151_288_809_941_952_652),
        ("9d7f3e7d", 494_878_333),
        ("7bbd", 15_293),
        ("25", 37),
        ("4025", 37),
    ];
    for (encoding, value) in samples {
        let encoding = bytes(encoding);
        let mut rest = &encoding[..];
        assert_eq!(VarInt::decode(&mut rest), Ok(VarInt(value)));
        assert!(rest.is_empty(), "the whole of {value}'s encoding is read");
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// An encoding is refused at every length short of the one its first
/// byte says, the empty input among them.
#[test]
fn an_encoding_cut_short_of_its_length_is_refused() {
    for encoding in ["4025", "9d7f3e7d", "c2197c5eff14e88c"] {
        let encoding = bytes(encoding);
        for cut in 0..encoding.len() {
            assert_eq!(VarInt::decode(&mut &encoding[..cut]), Err(UnexpectedEnd));
        }
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// A value shows as the integer it holds, in decimal, in a debug view and in
/// text -- the code a peer reset or stopped a stream with -- from nought to
/// the largest, 2^62 - 1.
#[test]
fn a_value_shows_as_its_integer_in_decimal() {
    for value in [VarInt::from_u32(0), VarInt::from_u32(16_384), VarInt::MAX] {
        let integer = value.into_inner().to_string();
        assert_eq!(format!("{value:?}"), integer);
        assert_eq!(value.to_string(), integer);
    }
    assert_eq!(VarInt::MAX.to_string(), "4611686018427387903");
}

/// A value of each of the four lengths, each as likely as the others.
fn any_value() -> impl Strategy<Value = u64> {
    prop_oneof![
        0..1_u64 << 6,
        1_u64 << 6..1 << 14,
        1_u64 << 14..1 << 30,
        1_u64 << 30..=VarInt::MAX.into_inner(),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
    ///
    /// Any value below 2^62 is written in the fewest bytes that hold it
    /// and read back from them alone.
    #[test]
    fn any_value_below_two_to_the_sixty_two_reads_back_as_written(value in any_value()) {
        let value = VarInt::from_u64(value).expect("the strategy keeps below 2^62");
        let encoding = written(value);
        prop_assert_eq!(encoding.len(), VarInt::encoded_size(value.into_inner()));
        let mut rest = &encoding[..];
        prop_assert_eq!(VarInt::decode(&mut rest), Ok(value));
        prop_assert!(rest.is_empty());
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// Any bytes are read as a value below 2^62 that took the length its
    /// first byte says, or refused where they are fewer.
    #[test]
    fn any_bytes_read_as_a_value_in_bounds_or_are_refused(
        input in proptest::collection::vec(any::<u8>(), 0..12)
    ) {
        let mut rest = &input[..];
        let length = input.first().map_or(1, |first| 1_usize << (first >> 6));
        match VarInt::decode(&mut rest) {
            Ok(value) => {
                prop_assert!(value <= VarInt::MAX);
                prop_assert_eq!(input.len() - rest.len(), length);
            }
            Err(UnexpectedEnd) => prop_assert!(input.len() < length),
        }
    }
}
