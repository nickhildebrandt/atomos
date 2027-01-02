// SPDX-License-Identifier: Apache-2.0

//! Each header read and written: its fields where its RFC lays them out,
//! what no such header can be refused and said, what a capture cut read as
//! far as it goes, and any fields written read back as themselves.

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_packet::checksum::{Sum, ipv4_pseudo_header, ipv6_pseudo_header};
use atomos_packet::discovery::{self, Discovered, Kept, Malformed, RouterAdvertisement};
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

/// Verifies: REQ-NET-832. Technique: partition. Oracle: specification (IEEE
/// 802.1Q clause 9.5: a service tag's type 0x88a8, its control information
/// a customer tag's).
#[test]
fn a_service_tag_is_read_where_either_kind_is_asked_for() {
    let inner = ethernet::write_tagged([1; 6], [2; 6], Tag::of(20), ethernet::IPV4, b"ip");
    let mut stacked = inner[..12].to_vec();
    stacked.extend(ethernet::SERVICE_VLAN.to_be_bytes());
    stacked.extend(Tag::of(10).word().to_be_bytes());
    stacked.extend(&inner[12..]);
    let frame = ethernet::read(&stacked).expect("a frame");
    // A reader of customer tags passes a service tag over.
    assert_eq!(ethernet::untag(frame), Ok((None, frame)));
    let (outer, frame) = ethernet::untag_any(frame).expect("a service tag");
    assert_eq!(
        (outer, frame.ethertype),
        (Some(Tag::of(10)), ethernet::VLAN)
    );
    let (customer, frame) = ethernet::untag_any(frame).expect("a customer tag");
    assert_eq!(
        (customer, frame.ethertype, frame.payload),
        (Some(Tag::of(20)), ethernet::IPV4, &b"ip"[..])
    );
    assert_eq!(ethernet::untag_any(frame), Ok((None, frame)));
    let cut = ethernet::read(&stacked[..16]).expect("a frame");
    assert_eq!(
        ethernet::untag_any(cut),
        Err(ethernet::Error::ShortTag { length: 2 })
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
        // A header of 24 bytes whose total says 20: the total, in the
        // fixed bytes, is judged before the options the bytes do not hold.
        (
            altered(0, 0x46),
            ipv4::Error::TotalLength {
                total: 20,
                header: 24,
            },
            "an IPv4 packet of 20 bytes in all, shorter than its header of 24",
        ),
        // And with a total that holds them, the options cut short.
        (
            [&[0x46][..], &good[1..3], &[24], &good[4..]].concat(),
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

/// Verifies: REQ-NET-836. Technique: partition, boundary. Oracle:
/// specification (RFC 8200 section 4.2: `Pad1` pads one byte and `PadN` the
/// rest, so that a header of options is whole words of eight; section 4.4:
/// a routing header's length the same; section 4.5: a fragment header's
/// offset above two reserved bits and `M`).
#[test]
fn an_extension_header_is_written_whole_words_and_reads_back() {
    // A body that fills the first word: no padding.
    let filled = ipv6::write_extension(ipv6::HOP_BY_HOP, protocol::TCP, &[0xc2, 4, 1, 2, 3, 4]);
    assert_eq!(filled, [protocol::TCP, 0, 0xc2, 4, 1, 2, 3, 4]);
    // One byte short: a Pad1.
    let one = ipv6::write_extension(
        ipv6::DESTINATION_OPTIONS,
        protocol::UDP,
        &[0xc2, 3, 1, 2, 3],
    );
    assert_eq!(one, [protocol::UDP, 0, 0xc2, 3, 1, 2, 3, ipv6::PAD1]);
    // Two to seven short: a PadN of what is left, its data nought.
    let empty = ipv6::write_extension(ipv6::DESTINATION_OPTIONS, protocol::UDP, &[]);
    assert_eq!(empty, [protocol::UDP, 0, ipv6::PADN, 4, 0, 0, 0, 0]);
    let two = ipv6::write_extension(
        ipv6::HOP_BY_HOP,
        protocol::UDP,
        &[0xc2, 6, 1, 2, 3, 4, 5, 6, 7, 8],
    );
    assert_eq!(two.len(), 16);
    assert_eq!(two[1], 1, "two words, the first not counted");
    assert_eq!(&two[12..], [ipv6::PADN, 2, 0, 0]);
    for written in [&filled, &one, &empty, &two] {
        let read = ipv6::extension(ipv6::HOP_BY_HOP, written).expect("read back");
        assert_eq!(read.length(), written.len());
        assert!(!ipv6::options(read.body).malformed());
    }
    // A routing header is padded with noughts, as it carries no options.
    let routing = ipv6::write_extension(ipv6::ROUTING, protocol::TCP, &[0, 0]);
    assert_eq!(routing, [protocol::TCP, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        ipv6::extension(ipv6::ROUTING, &routing)
            .expect("read back")
            .routing_type(),
        Some(0)
    );
    // A fragment header's eight bytes read back as their fields.
    let fragment = ipv6::Fragment {
        offset: 0x1fff,
        more: true,
        identification: 0x0102_0304,
    };
    let written = fragment.write(protocol::UDP);
    assert_eq!(written, [protocol::UDP, 0, 0xff, 0xf9, 1, 2, 3, 4]);
    let read = ipv6::extension(ipv6::FRAGMENT, &written).expect("read back");
    assert_eq!(
        (read.next_header, read.fragment()),
        (protocol::UDP, Some(fragment))
    );
}

/// Verifies: REQ-NET-836. Technique: partition, boundary. Oracle:
/// specification (RFC 8200 section 4: a hop-by-hop, routing or destination
/// options header's length in words of eight bytes past its first, a
/// fragment header's eight bytes, its offset's thirteen bits and `M`;
/// RFC 4302 section 2.2: an authentication header's in words of four past
/// its first two; section 4.2: Pad1 alone, every other option a type, a
/// length and that much data).
#[test]
fn an_extension_header_is_read_by_its_kind_and_a_short_one_refused() {
    for kind in [
        ipv6::HOP_BY_HOP,
        ipv6::ROUTING,
        ipv6::FRAGMENT,
        ipv6::AUTHENTICATION,
        ipv6::DESTINATION_OPTIONS,
    ] {
        assert!(ipv6::is_extension(kind), "{kind}");
    }
    for kind in [ipv6::NO_NEXT_HEADER, protocol::TCP, protocol::ICMPV6] {
        assert!(!ipv6::is_extension(kind), "{kind}");
        assert_eq!(
            ipv6::extension(kind, &[0; 8]),
            Err(ipv6::NoExtension::Kind(kind))
        );
    }
    // A destination options header of two words, a PadN and an option of
    // type 0xc2 in it, then UDP.
    let bytes = [17, 1, 1, 2, 0, 0, 0xc2, 4, 1, 2, 3, 4, 0, 1, 0, 0, 9, 9];
    let options = ipv6::extension(ipv6::DESTINATION_OPTIONS, &bytes).expect("a header");
    assert_eq!(
        (options.kind, options.next_header, options.length()),
        (ipv6::DESTINATION_OPTIONS, protocol::UDP, 16)
    );
    assert_eq!(options.body, &bytes[2..16]);
    assert_eq!((options.routing_type(), options.fragment()), (None, None));
    let mut read = ipv6::options(options.body);
    assert_eq!(
        read.by_ref().collect::<Vec<_>>(),
        [
            (1, &[0, 0][..]),
            (0xc2, &[1, 2, 3, 4][..]),
            (ipv6::PAD1, &[][..]),
            (1, &[][..]),
            (ipv6::PAD1, &[][..])
        ]
    );
    assert!(!read.malformed());
    for cut in [&[0xc2][..], &[0xc2, 3, 1, 2][..]] {
        let mut read = ipv6::options(cut);
        assert_eq!(read.by_ref().count(), 0, "{cut:?}");
        assert!(read.malformed(), "{cut:?}");
        assert_eq!(read.next(), None, "{cut:?}: read to its end once");
    }
    // A routing header says its type.
    let routing = ipv6::extension(ipv6::ROUTING, &[6, 0, 0, 1, 0, 0, 0, 0]).expect("a header");
    assert_eq!(
        (routing.next_header, routing.routing_type()),
        (protocol::TCP, Some(0))
    );
    // A fragment header: eight bytes whatever its length byte says.
    let fragment = ipv6::extension(
        ipv6::FRAGMENT,
        &[17, 0xff, 0x05, 0x39, 0xde, 0xad, 0xbe, 0xef, 7],
    )
    .expect("a header");
    assert_eq!(fragment.length(), 8);
    assert_eq!(
        fragment.fragment(),
        Some(ipv6::Fragment {
            offset: 0x0539 >> 3,
            more: true,
            identification: 0xdead_beef,
        })
    );
    assert_eq!(fragment.routing_type(), None);
    // An authentication header of four words past its first two: 24 bytes.
    let mut authentication = vec![6, 4];
    authentication.resize(24, 0);
    let read = ipv6::extension(ipv6::AUTHENTICATION, &authentication).expect("a header");
    assert_eq!(read.length(), 24);
    assert_eq!(
        ipv6::extension(ipv6::AUTHENTICATION, &authentication[..23]),
        Err(ipv6::NoExtension::Short {
            kind: ipv6::AUTHENTICATION,
            length: 23
        })
    );
    // Too short for its length byte, or for its length.
    for (kind, bytes) in [
        (ipv6::HOP_BY_HOP, &[17][..]),
        (ipv6::HOP_BY_HOP, &[17, 0, 0, 0, 0, 0, 0][..]),
        (ipv6::FRAGMENT, &[17, 0, 0, 0, 0, 0, 0][..]),
    ] {
        let error = ipv6::extension(kind, bytes).expect_err("short");
        assert_eq!(
            error,
            ipv6::NoExtension::Short {
                kind,
                length: bytes.len()
            }
        );
    }
    assert_eq!(
        ipv6::NoExtension::Kind(6).to_string(),
        "next header 6 names no extension header"
    );
    assert_eq!(
        ipv6::NoExtension::Short { kind: 0, length: 1 }.to_string(),
        "1 bytes are shorter than the extension header of next header 0"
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
    // The header comes with the refusal, for a reader that says such a
    // datagram rather than passing it over.
    let refused = udp::Error::Length(udp::Header {
        length: 7,
        ..header
    });
    assert_eq!(udp::read(&lying), Err(refused));
    assert_eq!(
        udp::Error::Short(7).to_string(),
        "7 bytes are shorter than UDP's header of 8"
    );
    assert_eq!(
        refused.to_string(),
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
    // Where the reading stopped is said: at the end of the list or of the
    // bytes, or at an option that cannot be -- a length byte missing, below
    // two, or past the list.
    for (options, malformed) in [
        (&[0, 2, 0][..], false),
        (&[1, 4, 2][..], false),
        (&[][..], false),
        (&[2][..], true),
        (&[2, 1, 0, 0][..], true),
        (&[4, 2, 2, 5, 0][..], true),
    ] {
        let mut read = tcp::options(options);
        read.by_ref().for_each(drop);
        assert_eq!(read.malformed(), malformed, "{options:?}");
        assert_eq!(read.next(), None, "{options:?}: read to its end once");
    }
    assert_eq!((tcp::END, tcp::NO_OPERATION), (0, 1));
}

/// Verifies: REQ-NET-834. Technique: partition. Oracle: specification (RFC
/// 791 section 3.1: an option's type, then its length counting both bytes
/// and its data; type 0 ends the list, type 1 is a byte alone -- TCP's
/// layout, RFC 9293 section 3.1).
#[test]
fn ipv4_options_are_read_in_the_layout_tcp_shares() {
    // Record route of seven bytes, its pointer 4, then a no-operation and
    // a router alert.
    let options = [7, 7, 4, 0, 0, 0, 0, 1, 148, 4, 0, 0];
    let mut read = ipv4::options(&options);
    assert_eq!(
        read.by_ref().collect::<Vec<_>>(),
        [(7, &[4, 0, 0, 0, 0][..]), (1, &[][..]), (148, &[0, 0][..])]
    );
    assert!(!read.malformed());
    let mut cut = ipv4::options(&options[..10]);
    assert_eq!(cut.by_ref().count(), 2);
    assert!(cut.malformed(), "a router alert past the header");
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

/// The options of a router advertisement a router of RFC 4861's example
/// sends: a prefix valid for thirty days and preferred for seven, a
/// recursive DNS server for half an hour, and its link's MTU, which has no
/// lifetime.
fn advertised_options() -> Vec<u8> {
    let prefix = Discovered {
        kind: discovery::PREFIX_INFORMATION,
        body: &[
            [64, 0xc0].as_slice(),
            &2_592_000_u32.to_be_bytes(),
            &604_800_u32.to_be_bytes(),
            &[0; 4],
            &Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0).octets(),
        ]
        .concat(),
    };
    let servers = Discovered {
        kind: discovery::RECURSIVE_DNS_SERVERS,
        body: &[
            [0, 0].as_slice(),
            &1_800_u32.to_be_bytes(),
            &Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0x53).octets(),
        ]
        .concat(),
    };
    let mtu = Discovered {
        kind: 5,
        body: &[0, 0, 0, 0, 0x05, 0xdc],
    };
    [prefix.write(), servers.write(), mtu.write()].concat()
}

/// Verifies: REQ-NET-853. Technique: example, boundary. Oracle:
/// specification (RFC 4861 section 4.2: the hop limit, the flags and the
/// router lifetime in the four bytes past the checksum, then the reachable
/// time and the retransmission timer; section 4.6: options of a type and a
/// length in units of eight bytes; section 4.6.2's valid lifetime, RFC
/// 8106 section 5.1's lifetime).
#[test]
fn a_router_advertisement_is_read_with_its_options_and_its_longest_lifetime() {
    let options = advertised_options();
    let advertised = RouterAdvertisement {
        hop_limit: 64,
        flags: 0x40,
        router_lifetime: 1_800,
        reachable_time: 30_000,
        retransmission_timer: 1_000,
        options: &options,
    };
    let from = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let to = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let (header, body) = advertised.write();
    let length = u32::try_from(icmp::HEADER + body.len()).expect("small");
    let header = header.sealed_over(
        ipv6_pseudo_header(from, to, protocol::ICMPV6, length),
        &body,
    );
    let bytes = header.write(&body);
    assert_eq!(&bytes[..2], [discovery::ROUTER_ADVERTISEMENT, 0]);
    assert_eq!(&bytes[4..8], [64, 0x40, 0x07, 0x08]);
    assert_eq!(bytes.len(), 16 + 32 + 24 + 8);
    let message = icmp::read(&bytes).expect("a message");
    assert!(message.checksum_holds(ipv6_pseudo_header(from, to, protocol::ICMPV6, length)));
    let read = discovery::read(message).expect("an advertisement");
    assert_eq!(read, advertised);
    let kinds: Vec<(u8, Option<u32>)> = read
        .options()
        .map(|option| {
            let option = option.expect("an option");
            (option.kind, option.lifetime())
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (discovery::PREFIX_INFORMATION, Some(2_592_000)),
            (discovery::RECURSIVE_DNS_SERVERS, Some(1_800)),
            (5, None),
        ]
    );
    assert_eq!(read.longest_lifetime(), Some(2_592_000));
    // The router lifetime alone where no option has a longer one.
    let bare = RouterAdvertisement {
        options: &[],
        ..advertised
    };
    assert_eq!(bare.longest_lifetime(), Some(1_800));
    // A route's and a search list's lifetimes, and for ever.
    for (kind, body) in [
        (
            discovery::ROUTE_INFORMATION,
            [&[48, 0][..], &discovery::INFINITE.to_be_bytes()].concat(),
        ),
        (
            discovery::DNS_SEARCH_LIST,
            [&[0, 0][..], &discovery::INFINITE.to_be_bytes()].concat(),
        ),
    ] {
        let option = Discovered { kind, body: &body }.write();
        let one = RouterAdvertisement {
            options: &option,
            ..advertised
        };
        assert_eq!(one.longest_lifetime(), Some(discovery::INFINITE), "{kind}");
    }
}

/// Verifies: REQ-NET-853. Technique: partition, boundary. Oracle:
/// specification (RFC 4861 section 4.2's fixed part of eight bytes;
/// section 4.6: a receiver discards a message with an option of length
/// nought, or one running past the message).
#[test]
fn what_no_router_advertisement_can_be_is_refused_and_said() {
    let header = |kind| icmp::Header {
        kind,
        code: 0,
        checksum: 0,
        rest: [64, 0, 0, 0],
    };
    let solicitation = header(133).write(&[0; 8]);
    assert_eq!(
        discovery::read(icmp::read(&solicitation).expect("a message")),
        Err(Malformed::Type(133))
    );
    let short = header(discovery::ROUTER_ADVERTISEMENT).write(&[0; 7]);
    assert_eq!(
        discovery::read(icmp::read(&short).expect("a message")),
        Err(Malformed::Short(7))
    );
    let options = |options: &[u8]| {
        let bytes = header(discovery::ROUTER_ADVERTISEMENT).write(&[&[0; 8][..], options].concat());
        let read: Vec<_> = discovery::read(icmp::read(&bytes).expect("a message"))
            .expect("an advertisement")
            .options()
            .map(|option| option.map(|option| option.kind))
            .collect();
        let longest = RouterAdvertisement {
            hop_limit: 0,
            flags: 0,
            router_lifetime: 0,
            reachable_time: 0,
            retransmission_timer: 0,
            options,
        }
        .longest_lifetime();
        (read, longest)
    };
    let mtu = [5, 1, 0, 0, 0, 0, 0x05, 0xdc];
    // A second option of length nought, at byte 8.
    let (read, longest) = options(&[&mtu[..], &[3, 0, 0, 0]].concat());
    assert_eq!(read[1], Err(Malformed::Empty(8)));
    assert_eq!(read.len(), 2);
    assert_eq!(longest, None);
    // One running past the message.
    let (read, longest) = options(&[3, 4, 0, 0, 0, 0, 0, 0]);
    assert_eq!(read, [Err(Malformed::Overrun(0))]);
    assert_eq!(longest, None);
    // A lone byte after a whole option.
    let (read, _) = options(&[&mtu[..], &[25]].concat());
    assert_eq!(read[1], Err(Malformed::Overrun(8)));
    // None at all.
    assert_eq!(options(&[]), (Vec::new(), Some(0)));
    // A lifetime's option too short to hold it has none.
    assert_eq!(
        Discovered {
            kind: discovery::RECURSIVE_DNS_SERVERS,
            body: &[0, 0, 0],
        }
        .lifetime(),
        None
    );
    assert_eq!(
        Malformed::Empty(8).to_string(),
        "the option at byte 8 of the options has a length of nought"
    );
    assert_eq!(
        Malformed::Short(7).to_string(),
        "a router advertisement's body of 7 bytes is shorter than its fixed part of 8"
    );
    assert_eq!(
        Malformed::Type(133).to_string(),
        "an ICMPv6 message of type 133, not a router advertisement's 134"
    );
    assert_eq!(
        Malformed::Overrun(0).to_string(),
        "the option at byte 0 of the options runs past the message"
    );
    assert_eq!(discovery::FIXED, 8);
}

/// Verifies: REQ-NET-853. Technique: partition, boundary. Oracle: IANA's
/// registry "IPv6 Neighbor Discovery Option Formats" (its assigned types:
/// 1 to 21, 23 to 42, 138, 139, 144, 253 and 254) and each option's RFC
/// as this project holds it: RFC 8781 sections 4 and 4.1 (a NAT64
/// prefix's lifetime in units of eight seconds, the option ignored at
/// another length or a prefix length code past 5), RFC 9463 section 6.1
/// (an encrypted resolver's lifetime past its two bytes of priority), RFC
/// 8910 section 2.3 and RFC 9685 section 10 (a captive portal's address
/// and an uptime keep nothing for a time).
#[test]
fn every_assigned_option_type_says_what_it_keeps_and_a_type_not_assigned_keeps_nothing() {
    let assigned: Vec<u8> = discovery::OPTIONS
        .iter()
        .map(|(kind, _, _)| *kind)
        .collect();
    let registry: Vec<u8> = (1..=21)
        .chain(23..=42)
        .chain([138, 139, 144, 253, 254])
        .collect();
    assert_eq!(assigned, registry);
    for (kind, kept, rfc) in discovery::OPTIONS {
        assert_eq!(discovery::kept(kind), Some(kept), "{kind}");
        assert!(rfc.starts_with("RFC "), "{kind}: {rfc}");
    }
    for unassigned in [0, 22, 43, 137, 140, 143, 145, 252, 255] {
        assert_eq!(discovery::kept(unassigned), None, "{unassigned}");
        let option = Discovered {
            kind: unassigned,
            body: &[0xff; 30],
        };
        assert_eq!(option.lifetime(), None, "{unassigned}");
    }
    // A NAT64 prefix: 8191 units of eight seconds, the longest.
    let prefix = |field: u16, length: usize| {
        let mut body = field.to_be_bytes().to_vec();
        body.resize(length, 0x64);
        body
    };
    let lifetime = |body: &[u8]| {
        Discovered {
            kind: discovery::PREF64,
            body,
        }
        .lifetime()
    };
    assert_eq!(lifetime(&prefix(0xfff8, 14)), Some(65_528));
    assert_eq!(lifetime(&prefix((225 << 3) | 5, 14)), Some(1_800));
    assert_eq!(lifetime(&prefix(0, 14)), Some(0));
    // A prefix length code past 5, or a length other than two units:
    // ignored by a host, so no lifetime.
    assert_eq!(lifetime(&prefix((225 << 3) | 6, 14)), None);
    assert_eq!(lifetime(&prefix(225 << 3, 22)), None);
    assert_eq!(lifetime(&prefix(225 << 3, 6)), None);
    assert_eq!(lifetime(&[0x07]), None);
    // An encrypted resolver's, past its priority; for ever.
    let resolver = |lifetime: u32| {
        Discovered {
            kind: discovery::ENCRYPTED_DNS,
            body: &[&[0, 1][..], &lifetime.to_be_bytes(), &[0; 8]].concat(),
        }
        .lifetime()
    };
    assert_eq!(resolver(3_600), Some(3_600));
    assert_eq!(resolver(discovery::INFINITE), Some(discovery::INFINITE));
    // A captive portal and an uptime keep nothing for a time; an option
    // whose text the project lacks gives none either, said as unread.
    for kind in [37, 42, 5] {
        assert_eq!(discovery::kept(kind), Some(Kept::Nothing), "{kind}");
        let option = Discovered {
            kind,
            body: &[0xff; 14],
        };
        assert_eq!(option.lifetime(), None, "{kind}");
    }
    for kind in [8, 21, 34, 35, 41] {
        assert_eq!(discovery::kept(kind), Some(Kept::Unread), "{kind}");
        let option = Discovered {
            kind,
            body: &[0xff; 30],
        };
        assert_eq!(option.lifetime(), None, "{kind}");
    }
    // The longest of an advertisement counts each of them.
    let options = [
        Discovered {
            kind: discovery::PREF64,
            body: &prefix(8_191 << 3, 14),
        }
        .write(),
        Discovered {
            kind: 21,
            body: &[0xff; 30],
        }
        .write(),
    ]
    .concat();
    let advertised = RouterAdvertisement {
        hop_limit: 64,
        flags: 0,
        router_lifetime: 0,
        reachable_time: 0,
        retransmission_timer: 0,
        options: &options,
    };
    assert_eq!(advertised.longest_lifetime(), Some(65_528));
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

    /// Verifies: REQ-NET-831, REQ-NET-832, REQ-NET-834, REQ-NET-836,
    /// REQ-NET-837, REQ-NET-838, REQ-NET-839. Technique: property. Oracle:
    /// invariant (whatever arrives is read or refused, never a panic; what
    /// is read lies within the bytes and its own lengths, and is written
    /// again as the bytes it was read from, every bit of every field kept).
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
            for (_, value) in ipv4::options(packet.options) {
                prop_assert!(value.len() + 2 <= packet.options.len());
            }
        }
        if let Ok(frame) = ethernet::read(&bytes)
            && let Ok((tag, inner)) = ethernet::untag_any(frame)
        {
            let stacked = matches!(frame.ethertype, ethernet::VLAN | ethernet::SERVICE_VLAN);
            prop_assert_eq!(tag.is_some(), stacked);
            prop_assert!(inner.payload.len() + 4 * usize::from(stacked) == frame.payload.len());
        }
        for kind in [ipv6::HOP_BY_HOP, ipv6::ROUTING, ipv6::FRAGMENT, ipv6::AUTHENTICATION, ipv6::DESTINATION_OPTIONS] {
            if let Ok(extension) = ipv6::extension(kind, &bytes) {
                prop_assert!(extension.length() <= bytes.len());
                prop_assert_eq!(extension.body, &bytes[2..extension.length()]);
                for (_, data) in ipv6::options(extension.body) {
                    prop_assert!(data.len() + 2 <= extension.body.len());
                }
            }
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

    /// Verifies: REQ-NET-853. Technique: property. Oracle: invariant
    /// (whatever options arrive are read or refused, never a panic; each
    /// option's body lies within the bytes, and the options read end where
    /// the bytes do or at the one that is refused).
    #[test]
    fn any_options_are_read_within_the_bytes_or_refused_once(
        options in proptest::collection::vec(any::<u8>(), 0..96),
    ) {
        let advertised = RouterAdvertisement {
            hop_limit: 255,
            flags: 0,
            router_lifetime: 0,
            reachable_time: 0,
            retransmission_timer: 0,
            options: &options,
        };
        let mut length = 0;
        let mut refused = 0;
        for option in advertised.options() {
            match option {
                Ok(option) => {
                    let range = options.as_ptr_range();
                    let body = option.body.as_ptr_range();
                    prop_assert!(range.start <= body.start && body.end <= range.end);
                    length += 2 + option.body.len();
                }
                Err(_) => refused += 1,
            }
        }
        prop_assert!(refused <= 1);
        prop_assert!(length <= options.len());
        prop_assert_eq!(refused == 0, length == options.len());
        prop_assert_eq!(advertised.longest_lifetime().is_some(), refused == 0);
    }

}
