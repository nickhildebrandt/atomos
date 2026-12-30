// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/packet.rs`; its tests renamed for what each
//! verifies, with atomos's own.
//!
//! The packet reader held to RFC 9000 section 17 and appendix A: the
//! truncated packet number by the RFC's own examples and every expansion
//! of a window; each header refused where the grammar asks; every header
//! the writer writes, protected, read back as it was; and any bytes, or a
//! written packet with a byte changed, read without a panic.

use std::{io, sync::Arc};

use atomos_cryptography::quic::{ContactKey, Link};
use atomos_secret::SecretBox;
use bytes::{Bytes, BytesMut};
use proptest::prelude::*;

use super::{
    FixedLengthConnectionIdParser, Header, InitialHeader, LongType, Packet, PacketNumber,
    PartialDecode, ProtectedHeader, Undecoded,
};
use crate::{
    ConnectionId, Side,
    crypto::{Cryptography, Keys},
};

thread_local! {
    /// The cryptography of one link, made once for each thread's tests.
    static CRYPTOGRAPHY: Cryptography = Cryptography::new(
        Arc::new(
            Link::new(&ContactKey::new(SecretBox::new(Box::new([7; 32]))))
                .expect("a link of a contact key"),
        ),
        Vec::new(),
    );
}

/// The link's version.
fn version() -> u32 {
    CRYPTOGRAPHY.with(|cryptography| cryptography.versions()[0])
}

/// The Initial keys of `side`, for the destination ID the tests' clients
/// choose.
fn keys(side: Side) -> Keys {
    CRYPTOGRAPHY.with(|cryptography| {
        cryptography
            .initial_keys(version(), &ConnectionId::new(&[1; 8]), side)
            .expect("Initial keys of the link's version")
    })
}

/// The bytes the hexadecimal `text` writes.
fn bytes(text: &str) -> Vec<u8> {
    atomos_hexadecimal::decode(text.replace(' ', ""))
        .expect("the test's hexadecimal is well formed")
}

/// `header` written with `payload_length` bytes of payload after it, its
/// header protected with the client's Initial header key.
fn written(header: &Header, payload_length: usize) -> Vec<u8> {
    let mut buffer = Vec::new();
    let partial = header.encode(&mut buffer);
    buffer.resize(buffer.len() + payload_length, 0x5a);
    partial
        .finish(&mut buffer, &keys(Side::Client).header.local, None)
        .expect("the header's protection is laid");
    buffer
}

/// The packet the reader reads from `datagram` with the server's Initial
/// header key, its short header's IDs `id_length` bytes long, and what
/// follows it.
fn read(
    datagram: &[u8],
    id_length: usize,
    grease_quic_bit: bool,
) -> Result<(Packet, Option<BytesMut>), Undecoded> {
    let (partial, rest) = PartialDecode::new(
        BytesMut::from(datagram),
        &FixedLengthConnectionIdParser::new(id_length),
        &[version()],
        grease_quic_bit,
    )?;
    let packet = partial.finish(Some(&keys(Side::Server).header.remote))?;
    Ok((packet, rest))
}

/// The header `ProtectedHeader::decode` reads from `datagram`.
fn decoded(datagram: &[u8], grease_quic_bit: bool) -> Result<ProtectedHeader, Undecoded> {
    ProtectedHeader::decode(
        &mut io::Cursor::new(BytesMut::from(datagram)),
        &FixedLengthConnectionIdParser::new(8),
        &[version()],
        grease_quic_bit,
    )
}

/// A long header's first bytes: `first`, the link's version, the IDs
/// `destination` and `source` with their lengths.
fn long_header(first: u8, destination: &[u8], source: &[u8]) -> Vec<u8> {
    let mut header = vec![first];
    header.extend(version().to_be_bytes());
    for id in [destination, source] {
        header.push(u8::try_from(id.len()).expect("a test's ID is short"));
        header.extend(id);
    }
    header
}

/// `number` written and read back by the given length.
fn check_pn(typed: PacketNumber, encoded: &[u8]) {
    let mut buffer = Vec::new();
    typed.encode(&mut buffer);
    assert_eq!(&buffer[..], encoded);
    let decoded = PacketNumber::decode(typed.len(), &mut io::Cursor::new(&buffer))
        .expect("a written packet number is read");
    assert_eq!(typed, decoded);
}

mod packet_numbers {
    use std::io;

    use super::check_pn;
    use crate::packet::{PacketNumber, Undecoded};

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// After quinn-proto's `roundtrip_packet_numbers`: each length's
    /// largest value, and the next length's smallest.
    #[test]
    fn a_packet_number_of_each_length_reads_back_as_written() {
        check_pn(PacketNumber::U8(0x7f), &[0x7f]);
        check_pn(PacketNumber::U16(0x80), &[0x00, 0x80]);
        check_pn(PacketNumber::U16(0x3fff), &[0x3f, 0xff]);
        check_pn(PacketNumber::U24(0x00ff_ffff), &[0xff, 0xff, 0xff]);
        check_pn(PacketNumber::U32(0x0000_4000), &[0x00, 0x00, 0x40, 0x00]);
        check_pn(PacketNumber::U32(0xffff_ffff), &[0xff, 0xff, 0xff, 0xff]);
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// After quinn-proto's `pn_encode`, and RFC 9000 appendix A.2's
    /// example: 0xac5c02 with 0xabe8b3 acknowledged takes 16 bits, and
    /// 0xace8fe takes 24.
    #[test]
    fn a_packet_number_takes_the_bytes_twice_its_distance_needs() {
        check_pn(PacketNumber::new(0x10, 0), &[0x10]);
        check_pn(PacketNumber::new(0x100, 0), &[0x01, 0x00]);
        check_pn(PacketNumber::new(0x10000, 0), &[0x01, 0x00, 0x00]);
        assert_eq!(
            PacketNumber::new(0x00ac_5c02, 0x00ab_e8b3),
            PacketNumber::U16(0x5c02)
        );
        assert_eq!(
            PacketNumber::new(0x00ac_e8fe, 0x00ab_e8b3),
            PacketNumber::U24(0x00ac_e8fe)
        );
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// A distance four bytes cannot say gives four bytes still, and no
    /// panic.
    #[test]
    fn a_distance_beyond_four_bytes_gives_four_and_no_panic() {
        assert_eq!(PacketNumber::new(1 << 32, 0), PacketNumber::U32(0));
        assert_eq!(PacketNumber::new(0, 5), PacketNumber::U8(0));
    }

    /// Verifies: REQ-QUIC-1. Technique: exhaustive. Oracle: relation.
    ///
    /// After quinn-proto's `pn_expand_roundtrip`: every packet number up
    /// to 1024, truncated against every expected one below it, expands
    /// back to itself.
    #[test]
    fn every_truncated_packet_number_expands_back_to_itself() {
        for expected in 0..1024 {
            for actual in expected..1024 {
                assert_eq!(actual, PacketNumber::new(actual, expected).expand(expected));
            }
        }
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 appendix A.3's example: 0x9b32 in 16 bits, the next
    /// expected 0xa82f30eb, is 0xa82f9b32.
    #[test]
    fn the_rfc_s_example_expands_as_the_rfc_says() {
        assert_eq!(PacketNumber::U16(0x9b32).expand(0xa82f_30eb), 0xa82f_9b32);
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 appendix A.3: a truncated number is the one closest to the
    /// next expected, below it as well as above. With 0x10005 expected, 8
    /// bits of 0xff are 0xffff, a window below the candidate 0x100ff, and
    /// 8 bits of 0x00 are 0x10000; a window above is taken where the
    /// candidate lies half a window below.
    #[test]
    fn a_truncated_number_expands_to_the_closest_below_or_above_the_expected() {
        assert_eq!(PacketNumber::U8(0xff).expand(0x1_0005), 0xffff);
        assert_eq!(PacketNumber::U8(0x00).expand(0x1_0005), 0x1_0000);
        assert_eq!(PacketNumber::U8(0x01).expand(0x1_00ff), 0x1_0101);
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-16. Technique: boundary. Oracle: specification.
    ///
    /// A packet number is one to four bytes: no other length is read, and
    /// a buffer shorter than the length is refused, saying where it ends.
    #[test]
    fn a_packet_number_of_no_length_or_cut_short_is_refused() {
        for length in [0, 5] {
            assert!(matches!(
                PacketNumber::decode(length, &mut io::Cursor::new([0_u8; 8])),
                Err(Undecoded::InvalidHeader(_))
            ));
        }
        for length in 1..=4 {
            assert_eq!(
                PacketNumber::decode(length, &mut io::Cursor::new(vec![0_u8; length - 1])),
                Err(Undecoded::Short {
                    at: length - 1,
                    what: "packet number"
                })
            );
        }
    }
}

mod refusals {
    use super::{bytes, decoded, long_header, read, version};
    use crate::{
        ConnectionId,
        packet::{ProtectedHeader, Undecoded},
    };

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 17.2 and RFC 9287: a header whose fixed bit is
    /// clear is dropped, unless the peer said it greases the bit.
    #[test]
    fn a_header_with_its_fixed_bit_clear_is_refused_unless_greased() {
        let short = bytes("00 0102030405060708 00000000");
        assert!(matches!(
            decoded(&short, false),
            Err(Undecoded::InvalidHeader("the fixed bit is unset"))
        ));
        assert!(matches!(
            decoded(&short, true),
            Ok(ProtectedHeader::Short { .. })
        ));
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 17.2.1: a long header of version zero is a Version
    /// Negotiation packet, whatever its type bits say.
    #[test]
    fn a_long_header_of_version_zero_is_a_version_negotiation() {
        let header = bytes("ff 00000000 01aa 01bb 00000001");
        match decoded(&header, false) {
            Ok(ProtectedHeader::VersionNegotiate {
                random,
                dst_cid,
                src_cid,
            }) => {
                assert_eq!(random, 0x7f);
                assert_eq!(dst_cid, ConnectionId::new(&[0xaa]));
                assert_eq!(src_cid, ConnectionId::new(&[0xbb]));
            }
            other => panic!("a Version Negotiation header is read, not {other:?}"),
        }
    }

    /// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 5.2.2: a long header of a version the endpoint does
    /// not speak is dropped, its IDs said for the answer.
    #[test]
    fn a_long_header_of_another_version_is_refused_naming_its_ids() {
        let other = version() ^ 1;
        let mut header = vec![0xc0];
        header.extend(other.to_be_bytes());
        header.extend(bytes("01aa 01bb 00 00"));
        assert_eq!(
            decoded(&header, false).err(),
            Some(Undecoded::UnsupportedVersion {
                src_cid: ConnectionId::new(&[0xbb]),
                dst_cid: ConnectionId::new(&[0xaa]),
                version: other,
            })
        );
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 17.2: in version 1's long header an ID is 20 bytes
    /// at most; 21 is refused, in either place.
    #[test]
    fn a_connection_id_of_twenty_bytes_is_read_and_one_of_twenty_one_refused() {
        let mut fitting = long_header(0xe0, &[0xaa; 20], &[0xbb; 20]);
        fitting.extend(bytes("00"));
        assert!(matches!(
            decoded(&fitting, false),
            Ok(ProtectedHeader::Long { .. })
        ));
        for (destination, source) in [(21, 0), (0, 21)] {
            let mut header = long_header(0xe0, &vec![0xaa; destination], &vec![0xbb; source]);
            header.extend(bytes("00"));
            assert_eq!(
                decoded(&header, false).err(),
                Some(Undecoded::InvalidHeader(
                    "a connection ID is longer than 20 bytes"
                ))
            );
        }
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// An Initial's token and a long header's length are read within the
    /// datagram: a token one byte longer than what is left is refused, as
    /// is a length one byte longer than the packet's rest, each saying
    /// where the datagram ends and inside what.
    #[test]
    fn a_token_or_a_length_running_past_the_datagram_is_refused() {
        // A token of 2 bytes, then a length of 1 and its one byte.
        let mut fitting = long_header(0xc0, &[0xaa], &[]);
        fitting.extend(bytes("02 abcd 01 00"));
        assert!(matches!(
            decoded(&fitting, false),
            Ok(ProtectedHeader::Initial(_))
        ));
        let mut token = long_header(0xc0, &[0xaa], &[]);
        token.extend(bytes("05 abcd 01 00"));
        assert_eq!(
            decoded(&token, false).err(),
            Some(Undecoded::Short {
                at: token.len(),
                what: "token"
            })
        );
        let mut length = long_header(0xe0, &[0xaa], &[]);
        length.extend(bytes("02 00"));
        assert!(matches!(
            read(&length, 8, false),
            Err(Undecoded::Short {
                at,
                what: "payload, which its length says runs further"
            }) if at == length.len()
        ));
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9001 section 5.4.2: a packet too short to hold the sample of
    /// header protection, which starts four bytes after the packet
    /// number, is dropped.
    #[test]
    fn a_packet_too_short_for_the_header_protection_sample_is_refused() {
        let short = bytes("40 0102030405060708 000000");
        assert!(matches!(
            read(&short, 8, false),
            Err(Undecoded::InvalidHeader(
                "the header protection did not come off: the packet is too short for its sample"
            ))
        ));
    }

    /// Verifies: REQ-QUIC-1, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// A header that ends before its fields do is refused at every cut,
    /// saying where the datagram ends and the field it ends inside.
    #[test]
    fn a_header_cut_short_is_refused_at_every_cut_saying_where_and_inside_what() {
        let mut initial = long_header(0xc0, &[0xaa; 8], &[0xbb; 4]);
        initial.extend(bytes("02 abcd 4001 00"));
        // The first byte at 0, the version at 1 to 4, the destination ID
        // and its length at 5 to 13, the source ID and its length at 14 to
        // 18, the token's length at 19, the token at
        // 20 and 21, the length at 22 and 23: every cut up to the length's
        // last byte leaves a field unread.
        for cut in 0..initial.len() - 1 {
            let short = |what| Undecoded::Short { at: cut, what };
            let expected = match cut {
                0 => short("first byte"),
                1..=4 => short("version"),
                5..=13 => short("destination connection ID"),
                14..=18 => short("source connection ID"),
                19 => short("token length"),
                20..=21 => short("token"),
                _ => short("length"),
            };
            assert_eq!(
                decoded(&initial[..cut], false).err(),
                Some(expected),
                "cut at {cut}"
            );
        }
    }
}

mod round_trips {
    use bytes::Bytes;
    use proptest::prelude::*;

    use super::{read, version, written};
    use crate::{
        ConnectionId,
        packet::{Header, InitialHeader, LongType, PacketNumber},
    };

    /// A connection ID of 1 to 20 bytes.
    fn id() -> impl Strategy<Value = ConnectionId> {
        proptest::collection::vec(any::<u8>(), 1..=20).prop_map(|id| ConnectionId::new(&id))
    }

    /// A packet number of each length.
    fn number() -> impl Strategy<Value = PacketNumber> {
        prop_oneof![
            any::<u8>().prop_map(PacketNumber::U8),
            any::<u16>().prop_map(PacketNumber::U16),
            (0..1_u32 << 24).prop_map(PacketNumber::U24),
            any::<u32>().prop_map(PacketNumber::U32),
        ]
    }

    /// A header of each kind, of the link's version.
    pub(super) fn header() -> impl Strategy<Value = Header> {
        let version = version();
        prop_oneof![
            (
                id(),
                id(),
                proptest::collection::vec(any::<u8>(), 0..32),
                number()
            )
                .prop_map(move |(dst_cid, src_cid, token, number)| Header::Initial(
                    InitialHeader {
                        dst_cid,
                        src_cid,
                        token: Bytes::from(token),
                        number,
                        version,
                    }
                )),
            (any::<bool>(), id(), id(), number()).prop_map(
                move |(handshake, dst_cid, src_cid, number)| Header::Long {
                    ty: if handshake {
                        LongType::Handshake
                    } else {
                        LongType::ZeroRtt
                    },
                    dst_cid,
                    src_cid,
                    number,
                    version,
                }
            ),
            (id(), id()).prop_map(move |(dst_cid, src_cid)| Header::Retry {
                dst_cid,
                src_cid,
                version,
            }),
            (any::<bool>(), any::<bool>(), id(), number()).prop_map(
                |(spin, key_phase, dst_cid, number)| Header::Short {
                    spin,
                    key_phase,
                    dst_cid,
                    number,
                }
            ),
            (0x40..0x80_u8, id(), id()).prop_map(|(random, dst_cid, src_cid)| {
                Header::VersionNegotiate {
                    random,
                    src_cid,
                    dst_cid,
                }
            }),
        ]
    }

    /// The length of a short header's destination ID in `header`, which
    /// the reader is told.
    pub(super) fn id_length(header: &Header) -> usize {
        match header {
            Header::Short { dst_cid, .. } => dst_cid.len(),
            _ => 0,
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
        ///
        /// Every header the writer writes, its protection laid with one
        /// end's Initial key, is read back as it was with the other end's,
        /// with nothing after it.
        #[test]
        fn every_header_written_and_protected_reads_back_as_it_was(
            header in header(),
            payload_length in 20..64_usize,
        ) {
            let datagram = written(&header, payload_length);
            let (packet, rest) = read(&datagram, id_length(&header), false)
                .expect("a written packet is read");
            prop_assert!(rest.is_none());
            prop_assert_eq!(&packet.header, &header);
            prop_assert_eq!(packet.header_data.len() + packet.payload.len(), datagram.len());
            // A Version Negotiation's bits after the form bit are its own
            // (RFC 9000 section 17.2.1).
            if !matches!(packet.header, Header::VersionNegotiate { .. }) {
                prop_assert!(packet.reserved_bits_valid());
            }
        }

        /// Verifies: REQ-QUIC-1. Technique: property. Oracle: relation.
        ///
        /// Packets coalesced in a datagram (RFC 9000 section 12.2) are read
        /// one by one: the first long header's length leaves the rest.
        #[test]
        fn a_long_header_s_length_leaves_the_packets_after_it(
            first in header().prop_filter("a long header with a length", |header| {
                matches!(header, Header::Initial(_) | Header::Long { .. })
            }),
            second in header(),
            payload_length in 20..64_usize,
        ) {
            let mut datagram = written(&first, payload_length);
            let length = datagram.len();
            datagram.extend(written(&second, payload_length));
            let (packet, rest) = read(&datagram, 0, false).expect("a written packet is read");
            prop_assert_eq!(&packet.header, &first);
            let rest = rest.expect("the second packet is left");
            prop_assert_eq!(&rest[..], &datagram[length..]);
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// Any bytes, read as a datagram with IDs of any length, the fixed bit
    /// greased or not, are a packet, coalesced packets or a refusal, and
    /// never a panic.
    #[test]
    fn any_bytes_are_read_as_packets_or_refused_without_a_panic(
        datagram in proptest::collection::vec(any::<u8>(), 0..160),
        id_length in 0..=20_usize,
        grease_quic_bit in any::<bool>(),
    ) {
        held_to_the_grammar(&datagram, id_length, grease_quic_bit)?;
    }

    /// Verifies: REQ-QUIC-1. Technique: property. Oracle: invariant.
    ///
    /// A written packet with one byte changed is read without a panic, as
    /// any bytes are.
    #[test]
    fn a_written_packet_with_a_byte_changed_is_read_without_a_panic(
        header in round_trips::header(),
        payload_length in 20..64_usize,
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut datagram = written(&header, payload_length);
        let at = at.index(datagram.len());
        datagram[at] = byte;
        held_to_the_grammar(&datagram, round_trips::id_length(&header), false)?;
    }
}

/// Reads `datagram` packet by packet as an endpoint does, to its end or
/// its first refusal: each read ends, and leaves less than it was given.
fn held_to_the_grammar(
    datagram: &[u8],
    id_length: usize,
    grease_quic_bit: bool,
) -> Result<(), TestCaseError> {
    let mut rest = Some(BytesMut::from(datagram));
    while let Some(bytes) = rest.take() {
        let length = bytes.len();
        let Ok((partial, next)) = PartialDecode::new(
            bytes,
            &FixedLengthConnectionIdParser::new(id_length),
            &[version()],
            grease_quic_bit,
        ) else {
            break;
        };
        prop_assert_eq!(
            partial.len() + next.as_ref().map_or(0, BytesMut::len),
            length
        );
        let _ = partial.finish(Some(&keys(Side::Server).header.remote));
        rest = next;
    }
    Ok(())
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// A packet's header protection is taken off with its space's key alone:
/// with none, the packet is dropped.
#[test]
fn a_packet_whose_space_has_no_key_is_refused() {
    let header = Header::Initial(InitialHeader {
        dst_cid: ConnectionId::new(&[1; 8]),
        src_cid: ConnectionId::new(&[2; 8]),
        token: Bytes::new(),
        number: PacketNumber::U8(0),
        version: version(),
    });
    let datagram = written(&header, 32);
    let (partial, _) = PartialDecode::new(
        BytesMut::from(&datagram[..]),
        &FixedLengthConnectionIdParser::new(8),
        &[version()],
        false,
    )
    .expect("the header is read as far as it can be");
    assert!(matches!(
        partial.finish(None),
        Err(Undecoded::InvalidHeader(
            "no header protection key for the packet's space"
        ))
    ));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 sections 17.2.5 and 17.2.1: a Retry and a Version Negotiation
/// carry no packet number and no frames, while every other header has
/// both.
#[test]
fn only_a_retry_and_a_version_negotiation_carry_no_number_and_no_frames() {
    let id = ConnectionId::new(&[3; 8]);
    let unnumbered = [
        Header::Retry {
            dst_cid: id,
            src_cid: id,
            version: version(),
        },
        Header::VersionNegotiate {
            random: 0x41,
            dst_cid: id,
            src_cid: id,
        },
    ];
    for header in unnumbered {
        assert_eq!(header.number(), None, "{header:?}");
        assert!(!header.has_frames(), "{header:?}");
    }
    let numbered = [
        Header::Initial(InitialHeader {
            dst_cid: id,
            src_cid: id,
            token: Bytes::new(),
            number: PacketNumber::U8(7),
            version: version(),
        }),
        Header::Long {
            ty: LongType::Handshake,
            dst_cid: id,
            src_cid: id,
            number: PacketNumber::U8(7),
            version: version(),
        },
        Header::Short {
            spin: false,
            key_phase: false,
            dst_cid: id,
            number: PacketNumber::U8(7),
        },
    ];
    for header in numbered {
        assert_eq!(header.number(), Some(PacketNumber::U8(7)), "{header:?}");
        assert!(header.has_frames(), "{header:?}");
    }
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
///
/// RFC 9000 section 17.1: a header says its packet number's length, one to
/// four bytes, in the two low bits of its first byte; a number of each
/// length, written in a short header and protected, is read back as it
/// was.
#[test]
fn a_header_of_each_packet_number_length_reads_back_its_number() {
    for number in [
        PacketNumber::U8(0xab),
        PacketNumber::U16(0xabcd),
        PacketNumber::U24(0x00ab_cdef),
        PacketNumber::U32(0xabcd_ef01),
    ] {
        let header = Header::Short {
            spin: true,
            key_phase: true,
            dst_cid: ConnectionId::new(&[4; 8]),
            number,
        };
        let (packet, rest) = read(&written(&header, 32), 8, false).expect("the packet is read");
        assert!(rest.is_none());
        assert_eq!(packet.header, header);
    }
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
///
/// RFC 9000 section 17.2: a long header's type is its first byte's bits
/// 0x30 -- 0-RTT 0x1 and Handshake 0x2 -- and each written is read back
/// as its own type.
#[test]
fn a_zero_rtt_and_a_handshake_header_read_back_as_their_types() {
    for (ty, bits) in [(LongType::ZeroRtt, 0x10), (LongType::Handshake, 0x20)] {
        let header = Header::Long {
            ty,
            dst_cid: ConnectionId::new(&[5; 8]),
            src_cid: ConnectionId::new(&[6; 4]),
            number: PacketNumber::U8(1),
            version: version(),
        };
        let datagram = written(&header, 32);
        assert_eq!(datagram[0] & 0x30, bits, "{ty:?}");
        let (packet, _) = read(&datagram, 8, false).expect("the packet is read");
        assert_eq!(packet.header, header);
    }
}
