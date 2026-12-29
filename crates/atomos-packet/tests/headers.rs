// SPDX-License-Identifier: Apache-2.0

//! Each header read and written: its fields where its RFC lays them out,
//! what no such header can be refused and said, what a capture cut read as
//! far as it goes, and any fields written read back as themselves.

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_packet::checksum::{Sum, ipv4_pseudo_header, ipv6_pseudo_header};
use atomos_packet::ethernet::{self, Frame, Tag};
use atomos_packet::{icmp, ipv4, ipv6, protocol, tcp, udp};
use proptest::prelude::*;

/// Two addresses of the documentation's range (RFC 5737).
const FROM: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const TO: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

/// Verifies: REQ-NET-831. Technique: boundary. Oracle: specification (IEEE
/// 802.3 clause 3.2: two addresses of six bytes and a type of two, the
/// payload after them; IEEE 802 clause 8.2: a group address's first bit).
#[test]
fn an_ethernet_header_is_two_addresses_and_a_type() {
    let frame = ethernet::write([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12], 0x0800, b"ip");
    assert_eq!(
        frame,
        [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x00, b'i', b'p'
        ]
    );
    assert_eq!(
        ethernet::read(&frame),
        Ok(Frame {
            destination: [1, 2, 3, 4, 5, 6],
            source: [7, 8, 9, 10, 11, 12],
            ethertype: ethernet::IPV4,
            payload: b"ip",
        })
    );
    let header = ethernet::read(&frame[..14]).expect("a header alone is a frame");
    assert_eq!(header.payload, b"");
    let error = ethernet::read(&frame[..13]).expect_err("short");
    assert_eq!(error, ethernet::Error::Short { length: 13 });
    assert_eq!(
        error.to_string(),
        "an Ethernet frame of 13 bytes is shorter than its header of 14"
    );
    assert!(ethernet::individual([0x52, 0x54, 0, 0, 0x0f, 1]));
    assert!(!ethernet::individual(ethernet::BROADCAST));
    assert!(!ethernet::individual([0x01, 0x80, 0xc2, 0, 0, 0]));
    assert_eq!(
        ethernet::colons([0x52, 0x54, 0, 0xab, 0x0f, 1]),
        "52:54:00:ab:0f:01"
    );
}

/// Verifies: REQ-NET-832. Technique: partition. Oracle: specification (IEEE
/// 802.1Q clause 9.6: the type 0x8100, then three bits of priority, one of
/// drop eligibility and twelve of VLAN, then the frame's own type).
#[test]
fn a_tag_stands_between_the_addresses_and_the_type() {
    let tag = Tag {
        priority: 5,
        drop_eligible: true,
        vlan: 0x0abc,
    };
    assert_eq!(tag.word(), 0xbabc);
    assert_eq!(Tag::read(0xbabc), tag);
    assert_eq!(Tag::of(10).word(), 10);
    let tagged = ethernet::write_tagged([1; 6], [2; 6], tag, ethernet::ARP, b"arp");
    assert_eq!(&tagged[12..18], &[0x81, 0x00, 0xba, 0xbc, 0x08, 0x06]);
    let frame = ethernet::read(&tagged).expect("a frame");
    assert_eq!(frame.ethertype, ethernet::VLAN);
    let (read, inner) = ethernet::untag(frame).expect("a tag");
    assert_eq!(read, Some(tag));
    assert_eq!(
        (inner.ethertype, inner.payload),
        (ethernet::ARP, &b"arp"[..])
    );
    // An untagged frame is as it is; a tag cut short is said.
    let plain = ethernet::read(&[0; 20]).expect("a frame");
    assert_eq!(ethernet::untag(plain), Ok((None, plain)));
    let cut = ethernet::read(&tagged[..16]).expect("a frame");
    let error = ethernet::untag(cut).expect_err("cut");
    assert_eq!(error, ethernet::Error::ShortTag { length: 2 });
    assert_eq!(
        error.to_string(),
        "a tagged Ethernet frame's payload of 2 bytes is shorter than its tag of 4"
    );
}

/// A header [`ipv4::Header::new`] makes, of `length` bytes of UDP.
fn header(length: usize) -> ipv4::Header {
    ipv4::Header::new(FROM, TO, protocol::UDP, length).expect("a payload that fits")
}

/// Verifies: REQ-NET-835. Technique: boundary. Oracle: specification (RFC
/// 791 section 3.1's layout; RFC 6864: an atomic datagram, Don't Fragment
/// and no identification; the total length sixteen bits).
#[test]
fn a_header_made_is_one_a_stack_sends_and_a_payload_beyond_it_is_refused() {
    let made = header(5);
    assert_eq!(
        made.bytes(),
        [
            0x45,
            0,
            0,
            25,
            0,
            0,
            0x40,
            0,
            64,
            17,
            made.bytes()[10],
            made.bytes()[11],
            192,
            0,
            2,
            1,
            198,
            51,
            100,
            2
        ]
    );
    assert!(Sum::of(&made.bytes()).holds());
    assert_eq!(made.length(), 20);
    assert!(!made.is_fragment() && !made.more_fragments() && made.offset() == 0);
    let largest = ipv4::Header::new(FROM, TO, protocol::UDP, ipv4::LARGEST_PAYLOAD)
        .expect("the largest payload");
    assert_eq!(largest.total_length, u16::MAX);
    let refused = ipv4::Header::new(FROM, TO, protocol::UDP, ipv4::LARGEST_PAYLOAD + 1)
        .expect_err("one byte too many");
    assert_eq!(refused, ipv4::Oversized(ipv4::LARGEST_PAYLOAD + 1));
    assert_eq!(
        refused.to_string(),
        "a payload of 65516 bytes, where an IPv4 packet carries 65515 at most"
    );
}

/// Verifies: REQ-NET-834, REQ-NET-835. Technique: partition. Oracle:
/// specification (RFC 791: the header's length in words, the options after
/// the fixed twenty bytes, the total length ending the packet; the flags
/// and the offset).
#[test]
fn a_packet_is_read_as_its_lengths_say_and_a_fragment_is_told() {
    let options = [1, 1, 1, 0];
    let unsealed = ipv4::Header {
        version: ipv4::VERSION,
        header_words: 6,
        type_of_service: 0xb8,
        total_length: 24 + 3,
        identification: 0x1234,
        fragment: ipv4::MORE_FRAGMENTS | 3,
        time_to_live: 1,
        protocol: protocol::TCP,
        checksum: 0,
        source: FROM,
        destination: TO,
    };
    let sealed = unsealed.sealed(&options);
    let mut bytes = sealed.write(&options, b"abc");
    bytes.extend([0; 9]);
    let packet = ipv4::read(&bytes).expect("a packet");
    assert_eq!(packet.header, sealed);
    assert_eq!(
        (packet.options, packet.payload),
        (&options[..], &b"abc"[..])
    );
    assert!(packet.whole() && packet.checksum_holds());
    assert!(packet.header.is_fragment() && packet.header.more_fragments());
    assert_eq!(packet.header.offset(), 3);
    // A header written unsealed is written as it is, and said not to hold.
    let bytes = unsealed.write(&options, b"abc");
    let unheld = ipv4::read(&bytes).expect("a packet");
    assert!(!unheld.checksum_holds());
    // A capture's cut: read as far as it goes, and not whole.
    let cut = ipv4::read(&bytes[..25]).expect("a packet cut short");
    assert_eq!(cut.payload, b"a");
    assert!(!cut.whole());
    // An offset alone is a fragment too.
    let later = ipv4::Header {
        fragment: 8,
        ..sealed
    };
    assert!(later.is_fragment() && !later.more_fragments());
}

/// Verifies: REQ-NET-834. Technique: partition. Oracle: specification (RFC
/// 791: version 4, a header of five words at least, a total length that
/// holds the header; the first byte says the first two, however few bytes
/// follow it).
#[test]
fn what_no_ipv4_packet_can_be_is_refused_and_said() {
    assert_eq!(ipv4::read(&[]), Err(ipv4::Error::Short(0)));
    assert_eq!(ipv4::read(&[0x45]), Err(ipv4::Error::Short(1)));
    assert_eq!(ipv4::read(&[0x65]), Err(ipv4::Error::Version(6)));
    assert_eq!(ipv4::read(&[0x44, 0]), Err(ipv4::Error::HeaderLength(16)));
    let good = header(0).write(&[], &[]);
    let altered = |at: usize, value: u8| {
        let mut bytes = good.clone();
        bytes[at] = value;
        bytes
    };
    for (bytes, refused, said) in [
        (
            good[..19].to_vec(),
            ipv4::Error::Short(19),
            "19 bytes are shorter than the IPv4 header",
        ),
        (
            altered(0, 0x65),
            ipv4::Error::Version(6),
            "an IP packet of version 6, not 4",
        ),
        (
            altered(0, 0x44),
            ipv4::Error::HeaderLength(16),
            "an IPv4 header of 16 bytes, shorter than 20",
        ),
        (
            altered(0, 0x46),
            ipv4::Error::Short(20),
            "20 bytes are shorter than the IPv4 header",
        ),
        (
            altered(3, 19),
            ipv4::Error::TotalLength {
                total: 19,
                header: 20,
            },
            "an IPv4 packet of 19 bytes in all, shorter than its header of 20",
        ),
    ] {
        assert_eq!(ipv4::read(&bytes), Err(refused), "{bytes:02x?}");
        assert_eq!(refused.to_string(), said);
    }
}

/// Verifies: REQ-NET-836. Technique: partition. Oracle: specification (RFC
/// 8200 section 3: version 6, eight bits of traffic class, twenty of flow
/// label, the payload's length, the next header, the hop limit, two
/// addresses of sixteen bytes).
#[test]
fn an_ipv6_header_is_read_and_written_and_a_short_one_refused() {
    let header = ipv6::Header {
        version: ipv6::VERSION,
        traffic_class: 0xab,
        flow_label: 0x0c_def0,
        payload_length: 3,
        next_header: protocol::UDP,
        hop_limit: 255,
        source: Ipv6Addr::LOCALHOST,
        destination: "2001:db8::2".parse().expect("an address"),
    };
    let mut bytes = header.write(b"abc");
    assert_eq!(&bytes[..8], &[0x6a, 0xbc, 0xde, 0xf0, 0, 3, 17, 255]);
    bytes.extend([0; 4]);
    let packet = ipv6::read(&bytes).expect("a packet");
    assert_eq!((packet.header, packet.payload), (header, &b"abc"[..]));
    assert!(packet.whole());
    let cut = ipv6::read(&bytes[..41]).expect("a packet cut short");
    assert!(!cut.whole());
    assert_eq!(ipv6::read(&bytes[..39]), Err(ipv6::Error::Short(39)));
    let mut four = bytes.clone();
    four[0] = 0x45;
    assert_eq!(ipv6::read(&four), Err(ipv6::Error::Version(4)));
    assert_eq!(
        ipv6::Error::Short(39).to_string(),
        "39 bytes are shorter than IPv6's header of 40"
    );
    assert_eq!(
        ipv6::Error::Version(4).to_string(),
        "an IP packet of version 4, not 6"
    );
}

/// Verifies: REQ-NET-834, REQ-NET-836. Technique: partition. Oracle:
/// specification (RFC 791 and RFC 8200: the version the header's first four
/// bits; a writer of raw fields writes another as asked, which the reader
/// refuses).
#[test]
fn a_version_is_written_as_given_and_read_only_as_its_own() {
    let made = header(0);
    assert_eq!(made.version, ipv4::VERSION);
    let forged = ipv4::Header { version: 6, ..made }.write(&[], &[]);
    assert_eq!(forged[0], 0x65);
    assert_eq!(ipv4::read(&forged), Err(ipv4::Error::Version(6)));
    assert_eq!(
        ipv4::Header {
            version: 0xf4,
            ..made
        }
        .bytes()[0],
        0x45
    );
    let six = ipv6::Header {
        version: ipv6::VERSION,
        traffic_class: 0,
        flow_label: 0,
        payload_length: 0,
        next_header: protocol::UDP,
        hop_limit: 1,
        source: Ipv6Addr::LOCALHOST,
        destination: Ipv6Addr::LOCALHOST,
    };
    let forged = ipv6::Header { version: 4, ..six }.write(&[]);
    assert_eq!(forged[0], 0x40);
    assert_eq!(ipv6::read(&forged), Err(ipv6::Error::Version(4)));
    assert_eq!(
        ipv6::Header {
            version: 0xf6,
            ..six
        }
        .bytes()[0],
        0x60
    );
}

/// Verifies: REQ-NET-837. Technique: boundary. Oracle: specification (RFC
/// 768: the ports, the length of header and data, a checksum over the
/// pseudo-header whose computed nought is sent as all ones; RFC 8200
/// section 8.1 for IPv6).
#[test]
fn a_udp_datagram_is_read_and_its_checksum_sealed_and_held() {
    let pseudo = ipv4_pseudo_header(FROM, TO, protocol::UDP, 11);
    let header = udp::Header {
        source_port: 68,
        destination_port: 67,
        length: 11,
        checksum: 0,
    }
    .sealed(pseudo, b"abc");
    let mut bytes = header.write(b"abc");
    assert_eq!(&bytes[..6], &[0, 68, 0, 67, 0, 11]);
    bytes.extend([0; 5]);
    let datagram = udp::read(&bytes).expect("a datagram");
    assert_eq!((datagram.header, datagram.data), (header, &b"abc"[..]));
    assert!(datagram.whole() && datagram.checksum_holds(pseudo));
    assert!(!datagram.checksum_holds(ipv4_pseudo_header(FROM, FROM, protocol::UDP, 11)));
    let cut = udp::read(&bytes[..9]).expect("a datagram cut short");
    assert!(!cut.whole());
    assert_eq!(udp::read(&bytes[..7]), Err(udp::Error::Short(7)));
    let mut lying = bytes.clone();
    lying[5] = 7;
    assert_eq!(udp::read(&lying), Err(udp::Error::Length(7)));
    assert_eq!(
        udp::Error::Short(7).to_string(),
        "7 bytes are shorter than UDP's header of 8"
    );
    assert_eq!(
        udp::Error::Length(7).to_string(),
        "a UDP datagram of 7 bytes in all, shorter than its header of 8"
    );
    // A checksum that computes to nought is sent as all ones: the data's
    // last two bytes chosen to make it so.
    let base = udp::Header {
        source_port: 1,
        destination_port: 2,
        length: 10,
        checksum: 0,
    };
    let pseudo = ipv4_pseudo_header(FROM, TO, protocol::UDP, 10);
    let found = (0..=u16::MAX)
        .map(u16::to_be_bytes)
        .find(|data| pseudo.then(&base.bytes()).then(data).checksum() == 0)
        .expect("data whose checksum computes to nought");
    let sealed = base.sealed(pseudo, &found);
    assert_eq!(sealed.checksum, 0xffff);
    // And over IPv6, whose pseudo-header is its own.
    let (six_from, six_to): (Ipv6Addr, Ipv6Addr) = (
        "2001:db8::1".parse().expect("an address"),
        "2001:db8::2".parse().expect("an address"),
    );
    let pseudo = ipv6_pseudo_header(six_from, six_to, protocol::UDP, 11);
    let six = header.sealed(pseudo, b"abc");
    let bytes = six.write(b"abc");
    let read = udp::read(&bytes).expect("a datagram");
    assert!(read.checksum_holds(pseudo));
}

/// Verifies: REQ-NET-838. Technique: partition. Oracle: specification (RFC
/// 9293 section 3.1: the ports, sequence and acknowledgement numbers, the
/// data offset, the flags, the window, the checksum over the pseudo-header
/// and the urgent pointer; the options' list).
#[test]
fn a_tcp_segment_is_read_with_its_options_and_its_checksum_held() {
    let options = [2, 4, 0x05, 0xb4, 1, 3, 3, 7];
    let pseudo = ipv4_pseudo_header(FROM, TO, protocol::TCP, 28 + 2);
    let header = tcp::Header {
        source_port: 40_000,
        destination_port: 443,
        sequence: 0x0102_0304,
        acknowledgement: 0x0506_0708,
        header_words: 7,
        // The last reserved bit, AccECN's: kept as it is.
        reserved: 1,
        flags: tcp::SYN | tcp::ACK,
        window: 64_240,
        checksum: 0,
        urgent: 9,
    }
    .sealed(pseudo, &options, b"hi");
    let bytes = header.write(&options, b"hi");
    assert_eq!(
        &bytes[..20],
        &[
            0x9c, 0x40, 1, 0xbb, 1, 2, 3, 4, 5, 6, 7, 8, 0x71, 0x12, 0xfa, 0xf0, bytes[16],
            bytes[17], 0, 9
        ]
    );
    let segment = tcp::read(&bytes).expect("a segment");
    assert_eq!(
        (segment.header, segment.options, segment.data),
        (header, &options[..], &b"hi"[..])
    );
    assert!(segment.checksum_holds(pseudo));
    assert!(segment.header.has(tcp::SYN | tcp::ACK) && !segment.header.has(tcp::RST));
    assert_eq!(segment.header.length(), 28);
    assert_eq!(
        tcp::options(&options).collect::<Vec<_>>(),
        [(2, &[0x05, 0xb4][..]), (1, &[][..]), (3, &[7][..])]
    );
    assert_eq!(tcp::window_scale(&options), Some(7));
    // What no segment can be.
    assert_eq!(tcp::read(&bytes[..19]), Err(tcp::Error::Short(19)));
    assert_eq!(tcp::read(&bytes[..27]), Err(tcp::Error::Short(27)));
    let mut small = bytes.clone();
    small[12] = 4 << 4;
    assert_eq!(tcp::read(&small), Err(tcp::Error::HeaderLength(16)));
    // The data offset says so as soon as its byte is there.
    assert_eq!(tcp::read(&small[..13]), Err(tcp::Error::HeaderLength(16)));
    assert_eq!(tcp::read(&small[..12]), Err(tcp::Error::Short(12)));
    assert_eq!(
        tcp::Error::Short(19).to_string(),
        "19 bytes are shorter than the TCP header"
    );
    assert_eq!(
        tcp::Error::HeaderLength(16).to_string(),
        "a TCP header of 16 bytes, shorter than 20"
    );
}

/// Verifies: REQ-NET-838. Technique: partition. Oracle: specification (RFC
/// 9293 section 3.1: kind 0 ends the list, kind 1 is a byte alone, every
/// other kind says its length, two at least, within the header; RFC 7323
/// section 2.2: the window scale is kind 3 of three bytes).
#[test]
fn the_options_are_read_as_far_as_the_list_goes() {
    for (options, scale) in [
        (&[3, 3, 14][..], Some(14)),
        (&[1, 1, 1, 3, 3, 9][..], Some(9)),
        // A kind 3 of another length is no scale, and is passed over.
        (&[3, 4, 7, 0, 3, 3, 9][..], Some(9)),
        // The end of the list, before the scale.
        (&[0, 3, 3, 7][..], None),
        (&[1; 12][..], None),
        (&[2, 4, 0x05, 0xb4, 4, 2][..], None),
        // A length of 0 or 1, which no option but kinds 0 and 1 has.
        (&[2, 0, 3, 3, 7][..], None),
        (&[2, 1, 3, 3, 7][..], None),
        // A length that runs past the list, or a length byte beyond it.
        (&[2, 4, 0x05, 0xb4, 8, 10, 0, 0, 0, 1, 3, 3][..], None),
        (&[1, 1, 2][..], None),
        (&[3, 3][..], None),
        (&[][..], None),
    ] {
        assert_eq!(tcp::window_scale(options), scale, "{options:?}");
    }
    assert_eq!(
        tcp::options(&[4, 2, 0, 3, 3, 7]).collect::<Vec<_>>(),
        [(4, &[][..])]
    );
}

/// Verifies: REQ-NET-839. Technique: partition. Oracle: specification (RFC
/// 792: type, code, checksum over the message, an echo's identifier and
/// sequence number; RFC 4443 section 2.3: `ICMPv6`'s checksum over IPv6's
/// pseudo-header too).
#[test]
fn an_icmp_echo_is_read_with_its_identifier_and_its_checksum() {
    let from = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let to = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let pseudo = ipv6_pseudo_header(from, to, protocol::ICMPV6, 12);
    let six = icmp::Header {
        kind: 128,
        code: 0,
        checksum: 0,
        rest: [0, 7, 0, 1],
    }
    .sealed_over(pseudo, b"ping");
    let bytes = six.write(b"ping");
    let message = icmp::read(&bytes).expect("a message");
    assert!(message.checksum_holds(pseudo));
    assert!(!message.checksum_holds(Sum::NOTHING));

    let header = icmp::Header {
        kind: icmp::ECHO_REQUEST,
        code: 0,
        checksum: 0,
        rest: [0x12, 0x34, 0, 1],
    }
    .sealed(b"ping");
    let bytes = header.write(b"ping");
    assert!(Sum::of(&bytes).holds());
    let message = icmp::read(&bytes).expect("a message");
    assert_eq!((message.header, message.body), (header, &b"ping"[..]));
    assert!(message.checksum_holds(Sum::NOTHING));
    assert_eq!(message.header.identifier(), 0x1234);
    assert_eq!(icmp::read(&bytes[..7]), Err(icmp::Short(7)));
    assert_eq!(
        icmp::Short(7).to_string(),
        "7 bytes are shorter than ICMP's header of 8"
    );
    assert_eq!(icmp::ECHO_REPLY, 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NET-763, REQ-NET-831, REQ-NET-832, REQ-NET-835,
    /// REQ-NET-836, REQ-NET-837, REQ-NET-838, REQ-NET-839. Technique:
    /// property. Oracle: relation (every header written from any fields
    /// reads back as those fields, each cut to its bits).
    #[test]
    fn any_fields_written_read_back_as_themselves(
        addresses in any::<([u8; 6], [u8; 6])>(),
        words in any::<(u16, u16, u16, u16)>(),
        long in any::<(u32, u32)>(),
        bytes in any::<(u8, u8, u8, u8)>(),
        tag in (0_u8..8, any::<bool>(), 0_u16..4096),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let (destination, source) = addresses;
        let (first, second, third, fourth) = words;
        let (byte, other, third_byte, fourth_byte) = bytes;
        let frame = ethernet::write(destination, source, first, &payload);
        prop_assert_eq!(
            ethernet::read(&frame),
            Ok(Frame { destination, source, ethertype: first, payload: &payload })
        );
        let tag = Tag { priority: tag.0, drop_eligible: tag.1, vlan: tag.2 };
        let tagged = ethernet::write_tagged(destination, source, tag, first, &payload);
        let (read, inner) = ethernet::untag(ethernet::read(&tagged).expect("a frame"))
            .expect("a tag");
        prop_assert_eq!((read, inner.ethertype, inner.payload), (Some(tag), first, &payload[..]));

        let header = ipv4::Header {
            version: ipv4::VERSION,
            header_words: 5,
            type_of_service: byte,
            total_length: u16::try_from(20 + payload.len()).expect("small"),
            identification: second,
            fragment: third,
            time_to_live: other,
            protocol: third_byte,
            checksum: fourth,
            source: Ipv4Addr::from(long.0),
            destination: Ipv4Addr::from(long.1),
        };
        let bytes = header.write(&[], &payload);
        let packet = ipv4::read(&bytes).expect("a packet");
        prop_assert_eq!((packet.header, packet.payload), (header, &payload[..]));

        let six = ipv6::Header {
            version: ipv6::VERSION,
            traffic_class: byte,
            flow_label: long.0 & 0x000f_ffff,
            payload_length: u16::try_from(payload.len()).expect("small"),
            next_header: other,
            hop_limit: third_byte,
            source: Ipv6Addr::from(u128::from(long.0)),
            destination: Ipv6Addr::from(u128::from(long.1) << 64),
        };
        let bytes = six.write(&payload);
        let packet = ipv6::read(&bytes).expect("a packet");
        prop_assert_eq!((packet.header, packet.payload), (six, &payload[..]));

        let datagram = udp::Header {
            source_port: first,
            destination_port: second,
            length: u16::try_from(8 + payload.len()).expect("small"),
            checksum: fourth,
        };
        let bytes = datagram.write(&payload);
        let read = udp::read(&bytes).expect("a datagram");
        prop_assert_eq!((read.header, read.data), (datagram, &payload[..]));

        let segment = tcp::Header {
            source_port: first,
            destination_port: second,
            sequence: long.0,
            acknowledgement: long.1,
            header_words: 5,
            reserved: byte >> 4,
            flags: byte,
            window: third,
            checksum: fourth,
            urgent: first ^ second,
        };
        let bytes = segment.write(&[], &payload);
        let read = tcp::read(&bytes).expect("a segment");
        prop_assert_eq!((read.header, read.data), (segment, &payload[..]));

        let message = icmp::Header { kind: byte, code: other, checksum: fourth, rest: [byte, other, third_byte, fourth_byte] };
        let bytes = message.write(&payload);
        let read = icmp::read(&bytes).expect("a message");
        prop_assert_eq!((read.header, read.body), (message, &payload[..]));
    }

    /// Verifies: REQ-NET-831, REQ-NET-834, REQ-NET-836, REQ-NET-837,
    /// REQ-NET-838, REQ-NET-839. Technique: property. Oracle: invariant
    /// (whatever arrives is read or refused, never a panic; what is read
    /// lies within the bytes and its own lengths, and is written again as
    /// the bytes it was read from, every bit of every field kept).
    #[test]
    fn any_bytes_are_read_within_their_lengths_and_written_again_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..120),
    ) {
        if let Ok(frame) = ethernet::read(&bytes) {
            prop_assert_eq!(
                ethernet::write(frame.destination, frame.source, frame.ethertype, frame.payload),
                &bytes[..]
            );
            if let Ok((Some(tag), inner)) = ethernet::untag(frame) {
                prop_assert_eq!(
                    ethernet::write_tagged(inner.destination, inner.source, tag, inner.ethertype, inner.payload),
                    &bytes[..]
                );
            }
        }
        if let Ok(packet) = ipv4::read(&bytes) {
            let length = packet.header.length();
            prop_assert!(length + packet.payload.len() <= usize::from(packet.header.total_length));
            prop_assert_eq!(
                packet.header.write(packet.options, packet.payload),
                &bytes[..length + packet.payload.len()]
            );
        }
        if let Ok(packet) = ipv6::read(&bytes) {
            prop_assert!(packet.payload.len() <= usize::from(packet.header.payload_length));
            prop_assert_eq!(
                packet.header.write(packet.payload),
                &bytes[..ipv6::HEADER + packet.payload.len()]
            );
        }
        if let Ok(datagram) = udp::read(&bytes) {
            prop_assert!(udp::HEADER + datagram.data.len() <= usize::from(datagram.header.length));
            prop_assert_eq!(
                datagram.header.write(datagram.data),
                &bytes[..udp::HEADER + datagram.data.len()]
            );
        }
        if let Ok(segment) = tcp::read(&bytes) {
            prop_assert_eq!(segment.header.length() + segment.data.len(), bytes.len());
            prop_assert_eq!(segment.header.write(segment.options, segment.data), &bytes[..]);
            for (_, value) in tcp::options(segment.options) {
                prop_assert!(value.len() <= segment.options.len());
            }
        }
        if let Ok(message) = icmp::read(&bytes) {
            prop_assert_eq!(message.header.write(message.body), &bytes[..]);
        }
    }
}
