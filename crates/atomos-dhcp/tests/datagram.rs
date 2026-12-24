// SPDX-License-Identifier: Apache-2.0

//! The IPv4 and UDP around a DHCP message on a packet socket: written as
//! n-dhcp4 writes it, and read only where a stack would deliver it.

use std::net::{Ipv4Addr, SocketAddrV4};

use atomos_dhcp::datagram::{self, Checksum, Datagram, Error, LARGEST_PAYLOAD, Oversized, Payload};
use proptest::prelude::*;

/// `bytes` as what a datagram carries, where they fit.
fn payload(bytes: &[u8]) -> Payload<'_> {
    Payload::new(bytes).expect("a payload a datagram carries")
}

/// A client's broadcast, from the unspecified address.
fn broadcast_of(bytes: &[u8]) -> Vec<u8> {
    Datagram {
        source: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
        destination: SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
        payload: payload(bytes),
    }
    .bytes()
}

/// The Internet checksum of `bytes`, folded and complemented, computed here
/// apart from the crate's.
fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut total: u32 = 0;
    for pair in bytes.chunks(2) {
        let high = u32::from(pair[0]) << 8;
        let low = pair.get(1).map_or(0, |low| u32::from(*low));
        total += high | low;
    }
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !u16::try_from(total).expect("folded")
}

/// Verifies: REQ-DHCP-4, REQ-DHCP-1. Technique: partition. Oracle:
/// specification (RFC 791's header, RFC 768's checksum computed here apart
/// from the crate's, RFC 2474's class selector 6).
#[test]
fn a_datagram_is_written_with_its_headers_and_checksums() {
    let written = Datagram {
        source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 100), 68),
        destination: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 67),
        payload: payload(b"hello"),
    }
    .bytes();
    assert_eq!(written.len(), 20 + 8 + 5);
    assert_eq!(written[0], 0x45, "IPv4, a header of 20 bytes");
    assert_eq!(written[1], 0xc0, "class selector 6");
    assert_eq!(&written[2..4], &33u16.to_be_bytes());
    assert_eq!(&written[6..8], &[0x40, 0], "don't fragment, no offset");
    assert_eq!(written[8], 64, "a time to live of 64");
    assert_eq!(written[9], 17, "UDP");
    assert_eq!(
        internet_checksum(&written[..20]),
        0,
        "the header's checksum holds"
    );
    assert_eq!(&written[20..26], &[0, 68, 0, 67, 0, 13]);
    let mut pseudo = written[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 17, 0, 13]);
    pseudo.extend_from_slice(&written[20..]);
    assert_eq!(internet_checksum(&pseudo), 0, "UDP's checksum holds");
    assert_eq!(
        datagram::read(&written, Checksum::Ready),
        Ok(Datagram {
            source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 100), 68),
            destination: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 67),
            payload: payload(b"hello"),
        })
    );
}

/// Verifies: REQ-DHCP-3. Technique: partition. Oracle: specification (RFC
/// 791: the total length ends the packet, the header's length its header).
#[test]
fn a_frame_s_padding_and_ip_options_are_not_the_payload_s() {
    let mut padded = broadcast_of(b"odd");
    padded.extend_from_slice(&[0; 17]);
    assert_eq!(
        datagram::read(&padded, Checksum::Ready).map(|read| read.payload.bytes()),
        Ok(&b"odd"[..])
    );

    // A header of 24 bytes, its option a no-operation word.
    let plain = broadcast_of(b"xy");
    let mut optioned = plain[..20].to_vec();
    optioned[0] = 0x46;
    optioned[2..4].copy_from_slice(&34u16.to_be_bytes());
    optioned.extend_from_slice(&[1, 1, 1, 0]);
    optioned[10..12].copy_from_slice(&[0, 0]);
    let checksum = internet_checksum(&optioned);
    optioned[10..12].copy_from_slice(&checksum.to_be_bytes());
    optioned.extend_from_slice(&plain[20..]);
    let read = datagram::read(&optioned, Checksum::Ready).expect("a datagram");
    assert_eq!(read.payload.bytes(), b"xy");
    assert_eq!(read.destination, SocketAddrV4::new(Ipv4Addr::BROADCAST, 67));
}

/// Verifies: REQ-DHCP-3. Technique: boundary. Oracle: specification (RFC
/// 768: a checksum of nought says none was computed).
#[test]
fn a_checksum_of_nought_says_none_was_computed() {
    let mut unchecked = broadcast_of(b"payload");
    unchecked[26..28].copy_from_slice(&[0, 0]);
    assert_eq!(
        datagram::read(&unchecked, Checksum::Ready).map(|read| read.payload.bytes()),
        Ok(&b"payload"[..])
    );
}

/// Verifies: REQ-DHCP-3. Technique: decision-table. Oracle: specification
/// (packet(7)'s `TP_STATUS_CSUMNOTREADY`; the IP header's checksum always).
#[test]
fn a_checksum_left_to_the_card_is_passed_over_only_where_the_kernel_says_so() {
    // As a stack leaves it to a card's offload: the pseudo-header's sum
    // alone, which a virtual card never completes.
    let mut offloaded = broadcast_of(b"payload");
    let mut pseudo = offloaded[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 17, 0, 15]);
    let partial = !internet_checksum(&pseudo);
    offloaded[26..28].copy_from_slice(&partial.to_be_bytes());
    assert_eq!(
        datagram::read(&offloaded, Checksum::Ready),
        Err(Error::Checksum)
    );
    assert_eq!(
        datagram::read(&offloaded, Checksum::NotReady).map(|read| read.payload.bytes()),
        Ok(&b"payload"[..])
    );
    // The IP header's checksum is the stack's own, held all the same.
    offloaded[10] ^= 1;
    assert_eq!(
        datagram::read(&offloaded, Checksum::NotReady),
        Err(Error::HeaderChecksum)
    );
}

/// Verifies: REQ-DHCP-4. Technique: boundary. Oracle: specification (RFC
/// 768: a computed nought is sent as all ones).
#[test]
fn a_computed_checksum_of_nought_is_sent_as_all_ones() {
    // A payload whose sum makes UDP's checksum nought: found by trying the
    // two bytes at its end, as RFC 768 sends it all ones then.
    let found = (0..=u16::MAX)
        .map(|tail| {
            let payload = tail.to_be_bytes();
            (payload, broadcast_of(&payload))
        })
        .find(|(_, written)| written[26..28] == [0xff, 0xff])
        .expect("a payload whose checksum computes to nought");
    assert_eq!(
        datagram::read(&found.1, Checksum::Ready).map(|read| read.payload.bytes()),
        Ok(&found.0[..])
    );
}

/// Verifies: REQ-DHCP-3. Technique: partition. Oracle: specification (RFC
/// 791 and RFC 768: each field a stack checks).
#[test]
fn every_way_bytes_are_no_datagram_is_refused_and_said() {
    let refused = |bytes: &[u8], expected: Error, said: &str| {
        let error = datagram::read(bytes, Checksum::Ready).expect_err("no datagram");
        assert_eq!(error, expected);
        assert_eq!(error.to_string(), said);
    };
    let good = broadcast_of(b"message");
    refused(
        &[],
        Error::Short(0),
        "0 bytes are shorter than the IPv4 and UDP headers and the length they say",
    );
    refused(&good[..27], Error::Short(27), &Error::Short(27).to_string());
    let mut longer = good.clone();
    longer[2..4].copy_from_slice(&200u16.to_be_bytes());
    refused(
        &longer,
        Error::Short(good.len()),
        &Error::Short(good.len()).to_string(),
    );
    let mut shorter = good.clone();
    shorter[2..4].copy_from_slice(&27u16.to_be_bytes());
    refused(
        &shorter,
        Error::Short(good.len()),
        &Error::Short(good.len()).to_string(),
    );
    let version = "not an IPv4 header of 20 bytes or more";
    let mut six = good.clone();
    six[0] = 0x65;
    refused(&six, Error::Version, version);
    let mut small = good.clone();
    small[0] = 0x44;
    refused(&small, Error::Version, version);
    let mut header = good.clone();
    header[8] = 63;
    refused(
        &header,
        Error::HeaderChecksum,
        "the IPv4 header's checksum does not hold",
    );
    for fragment in [[0x20, 0x00], [0x00, 0x01], [0x40, 0x10]] {
        let mut fragmented = good.clone();
        fragmented[6..8].copy_from_slice(&fragment);
        fragmented[10..12].copy_from_slice(&[0, 0]);
        let checksum = internet_checksum(&fragmented[..20]);
        fragmented[10..12].copy_from_slice(&checksum.to_be_bytes());
        refused(
            &fragmented,
            Error::Fragment,
            "a fragment, which DHCP's messages never are",
        );
    }
    let mut tcp = good.clone();
    tcp[9] = 6;
    tcp[10..12].copy_from_slice(&[0, 0]);
    let checksum = internet_checksum(&tcp[..20]);
    tcp[10..12].copy_from_slice(&checksum.to_be_bytes());
    refused(&tcp, Error::Protocol(6), "protocol 6, not UDP (17)");
    let mut length = good.clone();
    length[24..26].copy_from_slice(&14u16.to_be_bytes());
    refused(
        &length,
        Error::Length,
        "UDP's length disagrees with the IPv4 packet's",
    );
    let mut payload = good.clone();
    payload[30] ^= 1;
    refused(&payload, Error::Checksum, "UDP's checksum does not hold");
}

/// Verifies: REQ-DHCP-1. Technique: boundary. Oracle: specification (RFC
/// 791, section 3.1: the total length is sixteen bits; RFC 768: UDP's eight
/// bytes).
#[test]
fn a_payload_is_carried_up_to_what_ipv4_s_total_length_says_and_refused_beyond() {
    assert_eq!(LARGEST_PAYLOAD + 20 + 8, usize::from(u16::MAX));
    let largest = vec![7; LARGEST_PAYLOAD];
    let written = broadcast_of(&largest);
    assert_eq!(written.len(), usize::from(u16::MAX));
    assert_eq!(&written[2..4], &u16::MAX.to_be_bytes(), "the total length");
    assert_eq!(
        &written[24..26],
        &(u16::MAX - 20).to_be_bytes(),
        "UDP's length"
    );
    assert_eq!(
        datagram::read(&written, Checksum::Ready).map(|read| read.payload.bytes().len()),
        Ok(LARGEST_PAYLOAD)
    );
    let beyond = vec![7; LARGEST_PAYLOAD + 1];
    let refused = Payload::new(&beyond).expect_err("one byte more than IPv4 holds");
    assert_eq!(refused, Oversized(65_508));
    assert_eq!(
        refused.to_string(),
        "a payload of 65508 bytes, where an IPv4 UDP datagram carries 65507 at most"
    );
    assert_eq!(
        Payload::new(&vec![0; 1 << 20]),
        Err(Oversized(1 << 20)),
        "and far beyond"
    );
    assert_eq!(
        Payload::new(&[]).map(Payload::bytes),
        Ok(&[][..]),
        "and none"
    );
}

/// Verifies: REQ-DHCP-1. Technique: boundary. Oracle: specification (RFC
/// 791, section 3.1: a header of up to 60 bytes is inside the total length).
#[test]
fn a_datagram_read_behind_the_longest_header_is_written_again_behind_the_shortest() {
    // The largest packet with a header of 60 bytes, its options
    // no-operations: its payload is 40 bytes short of the largest, and
    // written again behind a header of 20 it is 40 bytes shorter.
    let carried = vec![9; LARGEST_PAYLOAD - 40];
    let plain = broadcast_of(&carried);
    let mut optioned = plain[..20].to_vec();
    optioned[0] = 0x4f;
    optioned[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
    optioned.extend_from_slice(&[1; 40]);
    optioned[10..12].copy_from_slice(&[0, 0]);
    let checksum = internet_checksum(&optioned);
    optioned[10..12].copy_from_slice(&checksum.to_be_bytes());
    optioned.extend_from_slice(&plain[20..]);
    assert_eq!(optioned.len(), usize::from(u16::MAX));
    let read = datagram::read(&optioned, Checksum::Ready).expect("a datagram");
    assert_eq!(read.payload, payload(&carried));
    assert_eq!(read.bytes(), plain);
}

/// Verifies: REQ-DHCP-3. Technique: scenario. Oracle: specification (a
/// server's acknowledgement and a client's discovery as RFC 2131 sends
/// them).
#[test]
fn the_fuzzer_s_seeds_are_datagrams_a_server_and_a_client_send() {
    let seed = |name: &str| {
        std::fs::read(format!(
            "{}/../../fuzz/corpus/read_dhcp4_datagram/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed")
    };
    let ack = seed("ack.bin");
    let read = datagram::read(&ack, Checksum::Ready).expect("a datagram");
    assert_eq!(read.source.port(), 67);
    assert!(
        atomos_dhcp::message::read(read.payload.bytes()).is_ok(),
        "a DHCP message inside"
    );
    let discover = seed("discover-unchecked.bin");
    let read = datagram::read(&discover, Checksum::Ready).expect("a datagram");
    assert_eq!(read.destination, SocketAddrV4::new(Ipv4Addr::BROADCAST, 67));
    assert!(
        atomos_dhcp::message::read(read.payload.bytes()).is_ok(),
        "a DHCP message inside"
    );
}

/// Verifies: REQ-DHCP-1. Technique: boundary. Oracle: specification (RFC
/// 791's total length less both headers, 65,507, and one byte more).
#[test]
fn the_fuzzer_s_seeds_ask_for_the_largest_payload_and_one_byte_more() {
    // The fuzz target reads a payload's length from an input's first three
    // bytes, big-endian, and fills it from the rest: these two seeds stand
    // on either side of the bound, so that every run of the fuzzer starts
    // from both.
    let said = |name: &str| {
        let seed = std::fs::read(format!(
            "{}/../../fuzz/corpus/read_dhcp4_datagram/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed");
        seed[..3]
            .iter()
            .fold(0, |length, byte| length * 256 + usize::from(*byte))
    };
    let largest = said("largest-payload.bin");
    assert_eq!(largest, LARGEST_PAYLOAD);
    assert!(Payload::new(&vec![0; largest]).is_ok());
    let beyond = said("one-byte-beyond.bin");
    assert_eq!(beyond, LARGEST_PAYLOAD + 1);
    assert_eq!(Payload::new(&vec![0; beyond]), Err(Oversized(beyond)));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DHCP-2. Technique: property. Oracle: relation (a
    /// datagram written reads back as itself).
    #[test]
    fn a_udp_datagram_written_reads_back_as_itself(
        source in any::<(u32, u16)>(),
        destination in any::<(u32, u16)>(),
        payload in proptest::collection::vec(any::<u8>(), 0..700),
    ) {
        let source = SocketAddrV4::new(Ipv4Addr::from(source.0), source.1);
        let destination = SocketAddrV4::new(Ipv4Addr::from(destination.0), destination.1);
        let datagram = Datagram { source, destination, payload: self::payload(&payload) };
        let written = datagram.bytes();
        prop_assert_eq!(datagram::read(&written, Checksum::Ready), Ok(datagram));
    }

    /// Verifies: REQ-DHCP-3. Technique: property. Oracle: invariant (a
    /// payload read lies inside the bytes, behind both headers; no panic).
    #[test]
    fn any_bytes_are_a_udp_datagram_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..120),
    ) {
        if let Ok(read) = datagram::read(&bytes, Checksum::Ready) {
            prop_assert!(read.payload.bytes().len() + 28 <= bytes.len());
        }
    }
}
