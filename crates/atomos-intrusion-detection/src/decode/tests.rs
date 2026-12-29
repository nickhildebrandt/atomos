// SPDX-License-Identifier: Apache-2.0

//! The decoders' unit tests, a field at a time: Ethernet and its tags,
//! IPv4 and its options, IPv6 and its extension headers, TCP and its
//! options, UDP and ICMP, each written frame read back and each anomaly
//! said by its event. A module of its own, beside the decoders it holds.

use std::net::IpAddr;

use atomos_syscall::net::packet::Tag;

use super::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, Family, Fragment, Tags, Transport, datagram, read};
use crate::event::{DecodeEvent, Events};

/// An Ethernet frame of `ethertype` carrying `payload`, with the 802.1Q
/// tags `tags` in it, outer first.
fn ethernet(tags: &[(u16, u16)], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    for (protocol, control) in tags {
        frame.extend_from_slice(&protocol.to_be_bytes());
        frame.extend_from_slice(&control.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// An IPv4 packet from 192.0.2.1 to 198.51.100.2 of `protocol` carrying
/// `payload`, with `options` and the flags and offset `fragment`, its
/// checksum right.
fn ipv4(protocol: u8, options: &[u8], fragment: u16, payload: &[u8]) -> Vec<u8> {
    let header_length = 20 + options.len();
    let total = u16::try_from(header_length + payload.len()).expect("short");
    let words = u8::try_from(header_length / 4).expect("short");
    let mut packet = vec![0x40 | words, 0, 0, 0, 0x12, 0x34, 0, 0, 64, protocol, 0, 0];
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[6..8].copy_from_slice(&fragment.to_be_bytes());
    packet.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
    packet.extend_from_slice(options);
    let checksum = atomos_packet::checksum::checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// An IPv6 packet from `2001:db8::1` to `2001:db8::2` whose first next header
/// is `next`, carrying `rest` (its extension headers and transport).
fn ipv6(next: u8, rest: &[u8]) -> Vec<u8> {
    let length = u16::try_from(rest.len()).expect("short");
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[next, 64]);
    let source: std::net::Ipv6Addr = "2001:db8::1".parse().expect("an address");
    let destination: std::net::Ipv6Addr = "2001:db8::2".parse().expect("an address");
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(rest);
    packet
}

/// An extension header of IPv6 naming `next`, of `words` eight-byte words
/// past its first, its body `body` padded with nought.
fn extension(next: u8, words: u8, body: &[u8]) -> Vec<u8> {
    let mut header = vec![next, words];
    header.extend_from_slice(body);
    header.resize((usize::from(words) + 1) * 8, 0);
    header
}

/// A TCP segment from port 40000 to 80 with `flags`, `options` and
/// `payload`.
fn tcp(flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let length = 20 + options.len();
    let words = u8::try_from(length / 4).expect("short");
    let mut segment = vec![0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 2, words << 4, flags];
    segment.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 7]);
    segment.extend_from_slice(options);
    segment.extend_from_slice(payload);
    segment
}

/// A UDP datagram from port 5353 to 53 whose length field says `length`,
/// carrying `payload`.
fn udp(length: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let length = length.unwrap_or(u16::try_from(8 + payload.len()).expect("short"));
    let mut datagram = vec![0x14, 0xe9, 0, 53];
    datagram.extend_from_slice(&length.to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(payload);
    datagram
}

fn events(list: &[DecodeEvent]) -> Events {
    list.iter().copied().collect()
}

/// Verifies: REQ-IDS-13. Technique: partition, boundary. Oracle:
/// specification.
#[test]
fn a_frame_s_tags_are_read_outer_first_with_the_kernel_s_in_front_and_four_are_too_many() {
    let payload = ipv4(17, &[], 0, &udp(None, b"x"));
    let frame = ethernet(&[(0x8100, 0x2005)], ETHERTYPE_IPV4, &payload);
    let one = read(&frame, None);
    assert_eq!(one.tags.ids(), [5]);
    assert!(matches!(one.transport, Transport::Udp(_)));
    let qinq = ethernet(&[(0x88a8, 10), (0x8100, 20)], ETHERTYPE_IPV4, &payload);
    let two = read(&qinq, None);
    assert_eq!(two.tags.ids(), [10, 20]);
    assert_eq!(two.events, Events::NONE);
    let kernel = Some(Tag {
        protocol: 0x88a8,
        control: 0x3007,
    });
    let frame = ethernet(&[(0x8100, 8)], ETHERTYPE_IPV4, &payload);
    let behind = read(&frame, kernel);
    assert_eq!(behind.tags.ids(), [7, 8]);
    // Three, as Suricata 8 reads them (`VLAN_MAX_LAYERS`), are read; a
    // fourth is said and not read past.
    let three = read(&qinq, kernel);
    assert_eq!(three.tags.ids(), [7, 10, 20]);
    assert_eq!(three.events, Events::NONE);
    assert!(matches!(three.transport, Transport::Udp(_)));
    let triple = ethernet(
        &[(0x88a8, 10), (0x8100, 20), (0x8100, 30)],
        ETHERTYPE_IPV4,
        &payload,
    );
    let four = read(&triple, kernel);
    assert_eq!(four.tags.ids(), [7, 10, 20]);
    assert_eq!(four.events, events(&[DecodeEvent::VlanTooManyLayers]));
    assert_eq!(four.ip, None);
    assert_eq!(read(&triple, None).tags.ids(), [10, 20, 30]);
    let frame = ethernet(&[], 0x8100, &[0, 5]);
    let cut = read(&frame, None);
    assert_eq!(cut.events, events(&[DecodeEvent::VlanHeaderTooSmall]));
    assert_eq!(cut.ethertype, 0x8100);
    assert_eq!(Tags::NONE.ids(), [] as [u16; 0]);
}

/// Verifies: REQ-IDS-13. Technique: boundary. Oracle: specification.
#[test]
fn a_frame_shorter_than_an_ethernet_header_is_said_and_another_ethertype_is_not_read() {
    for length in 0..14 {
        let short = read(&[0_u8; 14][..length], None);
        assert_eq!(short.events, events(&[DecodeEvent::EthernetTooSmall]));
        assert_eq!(short.ethertype, 0);
    }
    let frame = ethernet(&[], 0x0806, &[0; 28]);
    let arp = read(&frame, None);
    assert_eq!(
        (arp.ethertype, arp.ip, arp.events),
        (0x0806, None, Events::NONE)
    );
    assert_eq!(arp.transport, Transport::None);
}

/// Verifies: REQ-IDS-14. Technique: partition. Oracle: specification.
#[test]
fn an_ipv4_packet_is_read_to_its_length_with_its_addresses_and_without_the_frame_s_padding() {
    let mut payload = ipv4(17, &[], 0, &udp(None, b"query"));
    payload.extend_from_slice(&[0; 12]);
    let frame = ethernet(&[], ETHERTYPE_IPV4, &payload);
    let packet = read(&frame, None);
    let ip = packet.ip.expect("an IP packet");
    assert_eq!(ip.family, Family::V4);
    assert_eq!(
        ip.source,
        "192.0.2.1".parse::<IpAddr>().expect("an address")
    );
    assert_eq!(
        ip.destination,
        "198.51.100.2".parse::<IpAddr>().expect("an address")
    );
    assert_eq!((ip.protocol, ip.hop_limit, ip.header.len()), (17, 64, 20));
    assert_eq!(ip.payload.len(), 8 + 5);
    let Transport::Udp(datagram) = packet.transport else {
        panic!("UDP: {packet:?}");
    };
    assert_eq!(
        (datagram.source_port, datagram.destination_port),
        (5353, 53)
    );
    assert_eq!(datagram.payload, b"query");
    assert_eq!(packet.events, Events::NONE);
}

/// Verifies: REQ-IDS-14. Technique: boundary, partition. Oracle:
/// specification.
#[test]
fn an_ipv4_header_that_does_not_read_is_said_by_what_is_wrong() {
    let good = ipv4(6, &[], 0, &tcp(0x02, &[], &[]));
    let cases: Vec<(Vec<u8>, DecodeEvent)> = vec![
        (good[..19].to_vec(), DecodeEvent::Ipv4TooSmall),
        (
            [&[0x55][..], &good[1..]].concat(),
            DecodeEvent::Ipv4WrongVersion,
        ),
        (
            [&[0x44][..], &good[1..]].concat(),
            DecodeEvent::Ipv4HeaderTooSmall,
        ),
        (
            [&good[..2], &[0, 16], &good[4..]].concat(),
            DecodeEvent::Ipv4LengthSmallerThanHeader,
        ),
        (good[..good.len() - 1].to_vec(), DecodeEvent::Ipv4Truncated),
    ];
    for (bytes, event) in cases {
        let frame = ethernet(&[], ETHERTYPE_IPV4, &bytes);
        let packet = read(&frame, None);
        assert_eq!(packet.ip, None, "{event}");
        assert!(
            packet.events.contains(event),
            "{event}: {:?}",
            packet.events
        );
    }
    let mut unchecked = good;
    unchecked[10] ^= 0xff;
    let frame = ethernet(&[], ETHERTYPE_IPV4, &unchecked);
    let packet = read(&frame, None);
    assert!(packet.ip.is_some() && matches!(packet.transport, Transport::Tcp(_)));
    assert_eq!(packet.events, events(&[DecodeEvent::Ipv4ChecksumInvalid]));
}

/// Verifies: REQ-IDS-14. Technique: boundary. Oracle: specification.
#[test]
fn an_ipv4_header_cut_in_its_options_is_said_truncated() {
    // A header of 24 bytes, its total holding it, the frame cut after 22:
    // the options the header says are not all there.
    let whole = ipv4(17, &[1, 1, 1, 0], 0, &udp(None, b"x"));
    let frame = ethernet(&[], ETHERTYPE_IPV4, &whole[..22]);
    let packet = read(&frame, None);
    assert_eq!(packet.ip, None);
    assert_eq!(packet.events, events(&[DecodeEvent::Ipv4Truncated]));
}

/// Verifies: REQ-IDS-14. Technique: decision-table. Oracle: specification.
#[test]
fn ipv4_options_are_read_and_their_anomalies_said() {
    let cases: [(&[u8], &[DecodeEvent]); 9] = [
        (&[1, 1, 1, 0], &[]),
        (&[148, 4, 0, 0], &[]),
        (&[7, 7, 4, 0, 0, 0, 0, 0], &[]),
        (
            &[131, 7, 4, 0, 0, 0, 0, 0],
            &[DecodeEvent::Ipv4OptionSourceRoute],
        ),
        (
            &[137, 7, 2, 0, 0, 0, 0, 0],
            &[
                DecodeEvent::Ipv4OptionMalformed,
                DecodeEvent::Ipv4OptionSourceRoute,
            ],
        ),
        (&[68, 4, 1, 0], &[DecodeEvent::Ipv4OptionMalformed]),
        (
            &[200, 2, 200, 2],
            &[
                DecodeEvent::Ipv4OptionUnknown,
                DecodeEvent::Ipv4OptionDuplicate,
            ],
        ),
        (&[148, 9, 0, 0], &[DecodeEvent::Ipv4OptionInvalidLength]),
        (&[148, 1, 0, 0], &[DecodeEvent::Ipv4OptionInvalidLength]),
    ];
    for (options, said) in cases {
        let frame = ethernet(&[], ETHERTYPE_IPV4, &ipv4(17, options, 0, &udp(None, &[])));
        let packet = read(&frame, None);
        assert_eq!(packet.events, events(said), "{options:?}");
        assert!(matches!(packet.transport, Transport::Udp(_)), "{options:?}");
    }
}

/// Verifies: REQ-IDS-14. Technique: partition. Oracle: specification.
#[test]
fn an_ipv4_fragment_stops_at_its_network_layer_with_what_joins_it() {
    for (field, offset, more) in [(0x2000, 0, true), (0x0003, 24, false), (0x6001, 8, true)] {
        let frame = ethernet(&[], ETHERTYPE_IPV4, &ipv4(6, &[], field, &[1, 2, 3, 4]));
        let packet = read(&frame, None);
        let ip = packet.ip.expect("an IP packet");
        assert_eq!(
            ip.fragment,
            Some(Fragment {
                identification: 0x1234,
                offset,
                more,
                protocol: 6,
                protocol_at: 9,
            })
        );
        assert_eq!(ip.payload, [1, 2, 3, 4]);
        assert_eq!(packet.transport, Transport::None);
    }
    let frame = ethernet(
        &[],
        ETHERTYPE_IPV4,
        &ipv4(6, &[], 0x4000, &tcp(0x10, &[], &[])),
    );
    let whole = read(&frame, None);
    assert_eq!(whole.ip.and_then(|ip| ip.fragment), None);
}

/// Verifies: REQ-IDS-14. Technique: partition. Oracle: specification.
#[test]
fn an_ipv6_packet_is_read_through_its_extension_headers_to_its_transport() {
    let hop_by_hop = extension(60, 0, &[1, 4, 0, 0, 0, 0]);
    let destination = extension(43, 0, &[0, 0, 0, 0, 0, 0]);
    let routing = extension(17, 0, &[4, 0, 0, 0, 0, 0]);
    let authentication = [17, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
    let rest = [hop_by_hop.clone(), destination, routing, udp(None, b"ok")].concat();
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(0, &rest));
    let packet = read(&frame, None);
    let ip = packet.ip.expect("an IP packet");
    assert_eq!(
        (ip.family, ip.protocol, ip.header.len()),
        (Family::V6, 17, 64)
    );
    assert_eq!(
        ip.destination,
        "2001:db8::2".parse::<IpAddr>().expect("an address")
    );
    assert!(matches!(packet.transport, Transport::Udp(udp) if udp.payload == b"ok"));
    assert_eq!(packet.events, Events::NONE);
    let with_authentication = [authentication.to_vec(), udp(None, b"ok")].concat();
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(51, &with_authentication));
    let packet = read(&frame, None);
    assert!(matches!(packet.transport, Transport::Udp(_)));
    assert_eq!(packet.events, Events::NONE);
}

/// Verifies: REQ-IDS-14. Technique: decision-table. Oracle: specification.
#[test]
fn ipv6_extension_headers_out_of_order_twice_or_deprecated_are_said() {
    let destination = |next| extension(next, 0, &[1, 4, 0, 0, 0, 0]);
    let cases: Vec<(u8, Vec<u8>, Vec<DecodeEvent>)> = vec![
        (
            60,
            [
                extension(0, 0, &[1, 4, 0, 0, 0, 0]),
                extension(17, 0, &[1, 4, 0, 0, 0, 0]),
                udp(None, &[]),
            ]
            .concat(),
            vec![DecodeEvent::Ipv6HopByHopNotFirst],
        ),
        (
            60,
            [
                destination(60),
                destination(60),
                destination(17),
                udp(None, &[]),
            ]
            .concat(),
            vec![DecodeEvent::Ipv6DuplicateDestination],
        ),
        (
            43,
            [extension(17, 0, &[0, 0, 0, 0, 0, 0]), udp(None, &[])].concat(),
            vec![DecodeEvent::Ipv6RoutingType0],
        ),
        (
            60,
            [extension(17, 0, &[1, 9, 0, 0, 0, 0]), udp(None, &[])].concat(),
            vec![DecodeEvent::Ipv6OptionMalformed],
        ),
        (
            60,
            [extension(17, 0, &[0, 0, 0, 0, 0, 1]), udp(None, &[])].concat(),
            vec![DecodeEvent::Ipv6OptionMalformed],
        ),
        (
            4,
            ipv4(17, &[], 0, &udp(None, &[])),
            vec![DecodeEvent::TunnelNotFollowed],
        ),
    ];
    for (next, rest, said) in cases {
        let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(next, &rest));
        let packet = read(&frame, None);
        assert_eq!(packet.events, events(&said), "{said:?}");
        assert!(packet.ip.is_some());
    }
    let mut chain = Vec::new();
    for _ in 0..9 {
        chain.extend_from_slice(&destination(60));
    }
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(60, &chain));
    let packet = read(&frame, None);
    assert!(
        packet
            .events
            .contains(DecodeEvent::Ipv6ExtensionChainTooLong)
    );
    assert_eq!(packet.transport, Transport::None);
}

/// Verifies: REQ-IDS-14. Technique: decision-table. Oracle: reference
/// implementation (Suricata 8.0.2's `decode-ipv6.c`, which says a header
/// given too often by its kind).
#[test]
fn each_ipv6_extension_header_given_too_often_is_said_by_its_kind() {
    let cases: Vec<(u8, Vec<u8>, Vec<DecodeEvent>)> = vec![
        (
            0,
            [
                extension(0, 0, &[1, 4, 0, 0, 0, 0]),
                extension(17, 0, &[1, 4, 0, 0, 0, 0]),
                udp(None, &[]),
            ]
            .concat(),
            vec![
                DecodeEvent::Ipv6HopByHopNotFirst,
                DecodeEvent::Ipv6DuplicateHopByHop,
            ],
        ),
        (
            43,
            [
                extension(43, 0, &[2, 0, 0, 0, 0, 0]),
                extension(17, 0, &[2, 0, 0, 0, 0, 0]),
                udp(None, &[]),
            ]
            .concat(),
            vec![DecodeEvent::Ipv6DuplicateRouting],
        ),
        (
            44,
            [
                vec![44, 0, 0, 0, 0, 0, 0, 1],
                vec![17, 0, 0, 0, 0, 0, 0, 2],
                udp(None, &[]),
            ]
            .concat(),
            vec![
                DecodeEvent::Ipv6AtomicFragment,
                DecodeEvent::Ipv6DuplicateFragment,
            ],
        ),
        (
            51,
            [
                vec![51, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1],
                vec![17, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2],
                udp(None, &[]),
            ]
            .concat(),
            vec![DecodeEvent::Ipv6DuplicateAuthentication],
        ),
    ];
    for (next, rest, said) in cases {
        let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(next, &rest));
        let packet = read(&frame, None);
        assert_eq!(packet.events, events(&said), "{said:?}");
        assert!(matches!(packet.transport, Transport::Udp(_)), "{said:?}");
    }
}

/// Verifies: REQ-IDS-14. Technique: boundary. Oracle: specification.
#[test]
fn an_ipv6_header_that_does_not_read_is_said_by_what_is_wrong() {
    let good = ipv6(17, &udp(None, &[]));
    let cases: Vec<(Vec<u8>, DecodeEvent)> = vec![
        (good[..39].to_vec(), DecodeEvent::Ipv6TooSmall),
        (
            [&[0x40][..], &good[1..]].concat(),
            DecodeEvent::Ipv6WrongVersion,
        ),
        (good[..good.len() - 1].to_vec(), DecodeEvent::Ipv6Truncated),
    ];
    for (bytes, event) in cases {
        let frame = ethernet(&[], ETHERTYPE_IPV6, &bytes);
        let packet = read(&frame, None);
        assert_eq!(packet.ip, None);
        assert_eq!(packet.events, events(&[event]));
    }
    // A header longer than the packet, and one cut before its length.
    for cut in [ipv6(60, &[17, 4, 0, 0, 0, 0, 0, 0]), ipv6(60, &[17])] {
        let frame = ethernet(&[], ETHERTYPE_IPV6, &cut);
        let packet = read(&frame, None);
        assert_eq!(
            packet.events,
            events(&[DecodeEvent::Ipv6ExtensionHeaderTruncated]),
            "{cut:?}"
        );
        assert_eq!(packet.transport, Transport::None, "{cut:?}");
    }
}

/// Verifies: REQ-IDS-14. Technique: partition. Oracle: specification.
#[test]
fn an_ipv6_fragment_stops_at_its_fragment_header_and_an_atomic_one_is_read_whole() {
    let destination = extension(44, 0, &[1, 4, 0, 0, 0, 0]);
    let fragment = [6, 0, 0x00, 0x19, 0xde, 0xad, 0xbe, 0xef];
    let rest = [destination.clone(), fragment.to_vec(), vec![9; 8]].concat();
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(60, &rest));
    let packet = read(&frame, None);
    let ip = packet.ip.expect("an IP packet");
    assert_eq!(
        ip.fragment,
        Some(Fragment {
            identification: 0xdead_beef,
            offset: 24,
            more: true,
            protocol: 6,
            protocol_at: 40,
        })
    );
    assert_eq!((ip.header.len(), ip.payload), (48, &[9_u8; 8][..]));
    assert_eq!(packet.transport, Transport::None);
    let mut rest = [17, 0, 0, 0, 0, 0, 0, 1].to_vec();
    rest.extend_from_slice(&udp(None, b"a"));
    let whole = ipv6(44, &rest);
    let frame = ethernet(&[], ETHERTYPE_IPV6, &whole);
    let packet = read(&frame, None);
    assert_eq!(packet.events, events(&[DecodeEvent::Ipv6AtomicFragment]));
    assert!(matches!(packet.transport, Transport::Udp(_)));
}

/// Verifies: REQ-IDS-15. Technique: partition. Oracle: specification.
#[test]
fn a_tcp_segment_s_fields_and_options_are_read() {
    let options = [
        2, 4, 0x05, 0xb4, // the maximum segment size, 1460
        1, 3, 3, 7, // no operation, a window scale of 7
        4, 2, // selective acknowledgements permitted
        8, 10, 0, 0, 0, 1, 0, 0, 0, 2, // timestamps
        5, 10, 0, 0, 0, 5, 0, 0, 0, 9, // one block
        30, 4, 0, 0, // an option of a kind not read (multipath TCP), passed over
        0, 0, // the end, padding
    ];
    let frame = ethernet(
        &[],
        ETHERTYPE_IPV4,
        &ipv4(6, &[], 0, &tcp(0x12, &options, b"GET")),
    );
    let packet = read(&frame, None);
    let Transport::Tcp(segment) = packet.transport else {
        panic!("TCP: {packet:?}");
    };
    assert_eq!((segment.source_port, segment.destination_port), (40000, 80));
    assert_eq!((segment.sequence, segment.acknowledgment), (1, 2));
    assert!(
        segment
            .flags
            .has(super::TcpFlags::SYN | super::TcpFlags::ACK)
    );
    assert!(!segment.flags.has(super::TcpFlags::FIN));
    assert_eq!((segment.window, segment.urgent), (0xffff, 7));
    assert_eq!(segment.options.maximum_segment_size, Some(1460));
    assert_eq!(segment.options.window_scale, Some(7));
    assert!(segment.options.selective_acknowledgment_permitted);
    assert_eq!(
        segment.options.timestamp,
        Some(super::Timestamp { value: 1, echo: 2 })
    );
    assert_eq!(segment.options.selective_acknowledgments.blocks(), [(5, 9)]);
    assert_eq!(segment.payload, b"GET");
    assert_eq!(packet.events, Events::NONE);
}

/// Verifies: REQ-IDS-15. Technique: decision-table. Oracle: specification.
#[test]
fn tcp_options_of_the_wrong_length_twice_or_too_large_are_said() {
    let cases: [(&[u8], &[DecodeEvent]); 7] = [
        (&[3, 3, 15, 0], &[DecodeEvent::TcpWindowScaleTooLarge]),
        (
            &[2, 4, 1, 0, 2, 4, 2, 0],
            &[DecodeEvent::TcpOptionDuplicate],
        ),
        (&[2, 3, 1, 0], &[DecodeEvent::TcpOptionInvalidLength]),
        (&[2, 9, 1, 0], &[DecodeEvent::TcpOptionInvalidLength]),
        (&[4, 1, 0, 0], &[DecodeEvent::TcpOptionInvalidLength]),
        (
            &[5, 6, 0, 0, 0, 0, 1, 1],
            &[DecodeEvent::TcpOptionInvalidLength],
        ),
        (
            &[
                5, 10, 0, 0, 0, 1, 0, 0, 0, 2, 5, 10, 0, 0, 0, 3, 0, 0, 0, 4, 1, 1, 1, 1,
            ],
            &[DecodeEvent::TcpOptionDuplicate],
        ),
    ];
    for (options, said) in cases {
        let frame = ethernet(
            &[],
            ETHERTYPE_IPV4,
            &ipv4(6, &[], 0, &tcp(0x02, options, &[])),
        );
        let packet = read(&frame, None);
        assert_eq!(packet.events, events(said), "{options:?}");
        assert!(matches!(packet.transport, Transport::Tcp(_)), "{options:?}");
    }
    let four = [
        5, 34, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7,
        0, 0, 0, 8, 1, 1,
    ];
    let frame = ethernet(
        &[],
        ETHERTYPE_IPV4,
        &ipv4(6, &[], 0, &tcp(0x10, &four, &[])),
    );
    let packet = read(&frame, None);
    let Transport::Tcp(segment) = packet.transport else {
        panic!("TCP");
    };
    assert_eq!(
        segment.options.selective_acknowledgments.blocks(),
        [(1, 2), (3, 4), (5, 6), (7, 8)]
    );
}

/// Verifies: REQ-IDS-15. Technique: boundary. Oracle: specification.
#[test]
fn a_transport_header_that_does_not_read_is_said() {
    let short_tcp = tcp(0x02, &[], &[]);
    let mut small_offset = short_tcp.clone();
    small_offset[12] = 4 << 4;
    let mut large_offset = short_tcp.clone();
    large_offset[12] = 6 << 4;
    let cases: Vec<(u8, Vec<u8>, DecodeEvent)> = vec![
        (6, short_tcp[..19].to_vec(), DecodeEvent::TcpTooSmall),
        (6, small_offset, DecodeEvent::TcpHeaderTooSmall),
        (6, large_offset, DecodeEvent::TcpHeaderTooLarge),
        (17, vec![0; 7], DecodeEvent::UdpTooSmall),
        (1, vec![8, 0, 0, 0, 0, 1, 0], DecodeEvent::Icmpv4TooSmall),
    ];
    for (protocol, transport, event) in cases {
        let frame = ethernet(&[], ETHERTYPE_IPV4, &ipv4(protocol, &[], 0, &transport));
        let packet = read(&frame, None);
        assert_eq!(packet.transport, Transport::None, "{event}");
        assert_eq!(packet.events, events(&[event]));
    }
    // ICMP for IPv6 is said apart from IPv4's.
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(58, &[128, 0, 0, 0, 0, 1, 0]));
    let packet = read(&frame, None);
    assert_eq!(packet.transport, Transport::None);
    assert_eq!(packet.events, events(&[DecodeEvent::Icmpv6TooSmall]));
    // A UDP length below its header's, and one past the packet: each said
    // as Suricata says it, the datagram read to the packet's end.
    for (length, event) in [
        (7, DecodeEvent::UdpLengthInvalid),
        (30, DecodeEvent::UdpTruncated),
    ] {
        let frame = ethernet(
            &[],
            ETHERTYPE_IPV4,
            &ipv4(17, &[], 0, &udp(Some(length), b"ab")),
        );
        let packet = read(&frame, None);
        assert!(matches!(packet.transport, Transport::Udp(udp) if udp.payload == b"ab"));
        assert_eq!(packet.events, events(&[event]));
    }
}

/// Verifies: REQ-IDS-15. Technique: partition. Oracle: specification.
#[test]
fn icmp_icmpv6_and_other_protocols_are_read_as_far_as_they_are_known() {
    let echo = [8, 0, 0, 0, 0, 1, 0, 2, b'p'];
    let frame = ethernet(&[], ETHERTYPE_IPV4, &ipv4(1, &[], 0, &echo));
    let packet = read(&frame, None);
    let Transport::Icmp(message) = packet.transport else {
        panic!("ICMP");
    };
    assert_eq!(
        (message.kind, message.code, message.rest),
        (8, 0, [0, 1, 0, 2])
    );
    assert_eq!(message.payload, b"p");
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(58, &[128, 0, 0, 0, 0, 0, 0, 0]));
    let packet = read(&frame, None);
    assert!(matches!(packet.transport, Transport::Icmp(message) if message.kind == 128));
    let frame = ethernet(&[], ETHERTYPE_IPV4, &ipv4(47, &[], 0, &[0, 0, 8, 0]));
    let packet = read(&frame, None);
    assert_eq!(packet.transport, Transport::Other(&[0, 0, 8, 0]));
    let frame = ethernet(&[], ETHERTYPE_IPV4, &ipv4(41, &[], 0, &[]));
    let packet = read(&frame, None);
    assert_eq!(packet.events, events(&[DecodeEvent::TunnelNotFollowed]));
    let frame = ethernet(&[], ETHERTYPE_IPV6, &ipv6(59, &[1, 2]));
    let packet = read(&frame, None);
    assert_eq!(packet.transport, Transport::None);
    assert_eq!(packet.events, Events::NONE);
}

/// Verifies: REQ-IDS-14. Technique: scenario. Oracle: specification.
#[test]
fn a_joined_datagram_is_read_by_its_version_and_the_checksum_is_rfc_1071_s() {
    let mut events = Events::NONE;
    let bytes = ipv4(17, &[], 0, &udp(None, b"joined"));
    let (ip, transport) = datagram(&bytes, Family::V4, &mut events);
    assert!(ip.is_some() && matches!(transport, Transport::Udp(_)));
    assert_eq!(events, Events::NONE);
    let (ip, _) = datagram(&bytes, Family::V6, &mut events);
    assert_eq!(
        (ip, events),
        (None, self::events(&[DecodeEvent::Ipv6TooSmall]))
    );
    // RFC 1071 section 3's example: the sum of 0001 f203 f4f5 f6f7 is
    // ddf2, its complement 220d; an odd byte is padded.
    assert_eq!(
        atomos_packet::checksum::checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
    assert_eq!(atomos_packet::checksum::checksum(&[0xff]), 0x00ff);
    assert_eq!(atomos_packet::checksum::checksum(&[]), 0xffff);
}
