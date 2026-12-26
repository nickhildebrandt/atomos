// SPDX-License-Identifier: Apache-2.0

//! Properties of the codec over generated input (decision 0390, §7): every
//! packet the codec can make is written and read back as itself, with its
//! reserved fields noughts and no Message-Authenticator -- no field MD5
//! derives (RFC 9765 sections 4.1 and 5.2); any bytes are read or refused,
//! never a panic, and what is read writes and reads back alike; and a
//! stream of packets is split back into them, never read past a Length.
//!
//! Technique: property-based testing with proptest; the oracles are the
//! round trips, RFC 9765 section 4.1's header and RFC 6614 section 2.5's
//! framing.

use std::io::Cursor;
use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_radius::attribute::{
    Attribute, ErrorCause, MESSAGE_AUTHENTICATOR, Octets, Piece, Text, Unknown,
};
use atomos_radius::framing;
use atomos_radius::packet::{Code, Packet, Token};
use atomos_radius::{HEADER, LONGEST};
use proptest::collection::vec;
use proptest::prelude::*;

/// Octets of one to 40 bytes: a packet of a few stays within 4096.
fn any_octets() -> impl Strategy<Value = Octets> {
    vec(any::<u8>(), 1..=40).prop_map(|bytes| Octets::new(bytes).expect("one to 40 bytes"))
}

/// Text of one to 30 characters, of the whole of Unicode.
fn any_text() -> impl Strategy<Value = Text> {
    vec(any::<char>(), 1..=30).prop_map(|characters| {
        Text::new(characters.into_iter().collect()).expect("at most 120 bytes")
    })
}

/// An attribute of any kind the codec makes.
fn any_attribute() -> impl Strategy<Value = Attribute> {
    prop_oneof![
        any_octets().prop_map(Attribute::UserName),
        any::<u32>().prop_map(|bits| Attribute::NasIpAddress(Ipv4Addr::from(bits))),
        any::<u32>().prop_map(Attribute::NasPort),
        any::<u32>().prop_map(Attribute::ServiceType),
        any::<u32>().prop_map(Attribute::FramedMtu),
        any_text().prop_map(Attribute::ReplyMessage),
        any_octets().prop_map(Attribute::State),
        any_octets().prop_map(Attribute::Class),
        any::<u32>().prop_map(Attribute::SessionTimeout),
        any::<u32>().prop_map(Attribute::TerminationAction),
        any_octets().prop_map(Attribute::CalledStationId),
        any_octets().prop_map(Attribute::CallingStationId),
        any_octets().prop_map(Attribute::NasIdentifier),
        any_octets().prop_map(Attribute::ProxyState),
        any::<u32>().prop_map(Attribute::NasPortType),
        vec(any::<u8>(), 0..=40).prop_map(|bytes| {
            Attribute::EapMessage(Piece::new(bytes).expect("at most 40 bytes"))
        }),
        any_text().prop_map(Attribute::NasPortId),
        any::<u128>().prop_map(|bits| Attribute::NasIpv6Address(Ipv6Addr::from(bits))),
        any::<u32>().prop_map(|cause| Attribute::ErrorCause(ErrorCause(cause))),
        (any::<u8>(), vec(any::<u8>(), 0..=40))
            .prop_filter_map("a type the codec makes as unknown", |(kind, value)| {
                Unknown::new(kind, value).ok().map(Attribute::Unknown)
            }),
    ]
}

/// A packet the codec can make: of any code and token, with up to twenty
/// attributes, its EAP-Messages together.
fn any_packet() -> impl Strategy<Value = Packet> {
    (
        proptest::sample::select(Code::ALL.to_vec()),
        any::<[u8; 4]>(),
        vec(any_attribute(), 0..=20),
    )
        .prop_map(|(code, token, mut attributes)| {
            // The EAP-Messages moved together, in their order, to the end.
            let (mut eap, rest): (Vec<_>, Vec<_>) = attributes
                .drain(..)
                .partition(|attribute| matches!(attribute, Attribute::EapMessage(_)));
            let mut attributes = rest;
            attributes.append(&mut eap);
            Packet::new(code, Token(token), attributes).expect("within 4096 bytes")
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: decision 0390, RFC 9765 sections 4.1 and 5.2.
    #[test]
    fn every_packet_made_is_written_with_no_md5_field_and_read_back_as_itself(
        packet in any_packet()
    ) {
        let written = packet.bytes();
        prop_assert!(written.len() <= LONGEST);
        prop_assert_eq!(written[1], 0);
        prop_assert_eq!(&written[8..HEADER], &[0; 12][..]);
        let read = Packet::read(&written);
        prop_assert_eq!(read.as_ref(), Ok(&packet));
        prop_assert!(
            read.iter()
                .flat_map(Packet::attributes)
                .all(|attribute| attribute.kind() != MESSAGE_AUTHENTICATOR)
        );
    }

    /// Verifies: decision 0390 (a reader is total; what it reads writes
    /// and reads back alike). Where `framed`, the bytes are given a code
    /// RADIUS/1.1 has and their own count as their Length, so that the
    /// attributes' loop reads whatever follows the header, not the Length
    /// check alone.
    #[test]
    fn any_bytes_are_read_or_refused_and_what_is_read_reads_back_alike(
        mut bytes in vec(any::<u8>(), 0..=300),
        code in proptest::sample::select(Code::ALL.to_vec()),
        framed in any::<bool>(),
    ) {
        if framed && bytes.len() >= HEADER {
            bytes[0] = code.number();
            let length = u16::try_from(bytes.len()).expect("at most 300 bytes");
            bytes[2..4].copy_from_slice(&length.to_be_bytes());
        }
        if let Ok(read) = Packet::read(&bytes) {
            let again = Packet::read(&read.bytes()).expect("a packet written");
            prop_assert_eq!(again.code(), read.code());
            prop_assert_eq!(again.token(), read.token());
            prop_assert_eq!(again.attributes(), read.attributes());
            prop_assert!(again.invalid().is_empty());
        }
    }

    /// Verifies: RFC 6614 section 2.5, bis-18 section 4.1 (packets back to
    /// back are split back into them, the stream never read past one's
    /// Length).
    #[test]
    fn a_stream_of_packets_is_split_back_into_them(
        packets in vec(any_packet(), 0..=6)
    ) {
        let written: Vec<Vec<u8>> = packets.iter().map(Packet::bytes).collect();
        let mut stream = Cursor::new(written.concat());
        let mut read = 0;
        for packet in &written {
            let next = framing::next(&mut stream).ok().flatten();
            prop_assert_eq!(next.as_ref(), Some(packet));
            read += packet.len();
            prop_assert_eq!(usize::try_from(stream.position()).ok(), Some(read));
        }
        prop_assert!(matches!(framing::next(&mut stream), Ok(None)));
    }
}
