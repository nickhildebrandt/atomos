// SPDX-License-Identifier: Apache-2.0

//! One frame walked through its layers: each kind of frame a wire carries
//! read as what it is, a layer that cannot be read said beside the one that
//! could, and any bytes walked without a panic. The frames are written here
//! field by field as IEEE 802.3, IEEE 802.1Q, RFC 826, RFC 791, RFC 8200,
//! RFC 792, RFC 768 and RFC 9293 lay them out.

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_packet::arp::{Operation, Packet};
use atomos_packet::ethernet::{self, Tag};
use atomos_packet::frame::{self, Network, Transport};
use atomos_packet::{arp, icmp, ipv4, ipv6, protocol, tcp, udp};
use proptest::prelude::*;

/// The two cards.
const CARD: ethernet::Address = [0x02, 0, 0, 0, 0, 1];
const PEER: ethernet::Address = [0x02, 0, 0, 0, 0, 2];

/// An IPv4 packet of `protocol` carrying `payload`, its flags and offset
/// `fragment`.
fn ipv4_of(protocol: u8, fragment: u16, payload: &[u8]) -> Vec<u8> {
    ipv4::Header {
        fragment,
        ..ipv4::Header::new(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            protocol,
            payload.len(),
        )
        .expect("small")
    }
    .write(&[], payload)
}

/// A frame from the card to its peer of `ethertype` carrying `payload`.
fn framed(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    ethernet::write(PEER, CARD, ethertype, payload)
}

/// A UDP datagram from port 68 to 67 carrying `data`.
fn datagram(data: &[u8]) -> Vec<u8> {
    udp::Header {
        source_port: 68,
        destination_port: 67,
        length: u16::try_from(udp::HEADER + data.len()).expect("small"),
        checksum: 0,
    }
    .write(data)
}

/// Verifies: REQ-NET-840. Technique: partition. Oracle: specification (the
/// type of each frame and the protocol of each packet name what follows).
#[test]
fn each_kind_of_frame_is_walked_to_what_it_carries() {
    let request = Packet::probe(CARD, Ipv4Addr::new(192, 0, 2, 9));
    let bytes = arp::frame(ethernet::BROADCAST, CARD, &request);
    let walked = frame::walk(&bytes).expect("a frame");
    assert_eq!(
        (
            walked.destination,
            walked.source,
            walked.tag,
            walked.ethertype
        ),
        (ethernet::BROADCAST, CARD, None, ethernet::ARP)
    );
    assert_eq!(walked.network, Network::Arp(request));

    let udp = framed(ethernet::IPV4, &ipv4_of(protocol::UDP, 0, &datagram(b"x")));
    let Some(frame::Frame {
        network: Network::Ipv4(packet, Transport::Udp(read)),
        ..
    }) = frame::walk(&udp)
    else {
        panic!("no UDP in IPv4: {udp:02x?}");
    };
    assert_eq!(
        (packet.header.protocol, read.data),
        (protocol::UDP, &b"x"[..])
    );

    let segment = tcp::Header {
        source_port: 1,
        destination_port: 2,
        sequence: 0,
        acknowledgement: 0,
        header_words: 5,
        reserved: 0,
        flags: tcp::SYN,
        window: 0,
        checksum: 0,
        urgent: 0,
    }
    .write(&[], &[]);
    let bytes = framed(
        ethernet::IPV4,
        &ipv4_of(protocol::TCP, ipv4::DONT_FRAGMENT, &segment),
    );
    let walked = frame::walk(&bytes).expect("a frame");
    assert!(matches!(
        walked.network,
        Network::Ipv4(_, Transport::Tcp(read)) if read.header.has(tcp::SYN)
    ));

    let echo = icmp::Header {
        kind: icmp::ECHO_REQUEST,
        code: 0,
        checksum: 0,
        rest: [0, 7, 0, 1],
    }
    .write(&[]);
    let bytes = framed(ethernet::IPV4, &ipv4_of(protocol::ICMP, 0, &echo));
    let walked = frame::walk(&bytes).expect("a frame");
    assert!(matches!(
        walked.network,
        Network::Ipv4(_, Transport::Icmp(read)) if read.header.identifier() == 7
    ));

    // A fragment that does not begin its datagram; another protocol; a
    // transport whose header is cut.
    for (packet, transport) in [
        (
            ipv4_of(protocol::UDP, 1, &datagram(b"x")),
            Transport::Fragment,
        ),
        (ipv4_of(47, 0, b"gre"), Transport::Other(47)),
        (
            ipv4_of(protocol::UDP, 0, b"cut"),
            Transport::Unread(protocol::UDP),
        ),
        (
            ipv4_of(protocol::TCP, 0, b"cut"),
            Transport::Unread(protocol::TCP),
        ),
        (
            ipv4_of(protocol::ICMP, 0, b"cut"),
            Transport::Unread(protocol::ICMP),
        ),
    ] {
        let bytes = framed(ethernet::IPV4, &packet);
        let walked = frame::walk(&bytes).expect("a frame");
        assert!(
            matches!(walked.network, Network::Ipv4(_, read) if read == transport),
            "{walked:?}"
        );
    }
}

/// Verifies: REQ-NET-840, REQ-NET-832, REQ-NET-836. Technique: partition.
/// Oracle: specification (IEEE 802.1Q: the frame's type behind its tag;
/// RFC 8200: the next header names what follows the fixed header).
#[test]
fn a_tagged_frame_and_ipv6_are_walked_behind_their_headers() {
    let six = ipv6::Header {
        version: ipv6::VERSION,
        traffic_class: 0,
        flow_label: 0,
        payload_length: u16::try_from(udp::HEADER + 1).expect("small"),
        next_header: protocol::UDP,
        hop_limit: 255,
        source: Ipv6Addr::LOCALHOST,
        destination: Ipv6Addr::LOCALHOST,
    }
    .write(&datagram(b"y"));
    let tagged = ethernet::write_tagged(PEER, CARD, Tag::of(10), ethernet::IPV6, &six);
    let walked = frame::walk(&tagged).expect("a frame");
    assert_eq!(
        (walked.tag, walked.ethertype),
        (Some(Tag::of(10)), ethernet::IPV6)
    );
    assert!(matches!(
        walked.network,
        Network::Ipv6(_, Transport::Udp(read)) if read.data == b"y"
    ));
    // ICMPv6 is IPv6's ICMP; ICMP's own number is another protocol there.
    let mut neighbour = six.clone();
    neighbour[6] = protocol::ICMPV6;
    let bytes = framed(ethernet::IPV6, &neighbour);
    let walked = frame::walk(&bytes).expect("a frame");
    assert!(matches!(
        walked.network,
        Network::Ipv6(_, Transport::Icmp(_))
    ));
    let mut four = six.clone();
    four[6] = protocol::ICMP;
    let bytes = framed(ethernet::IPV6, &four);
    let walked = frame::walk(&bytes).expect("a frame");
    assert!(matches!(
        walked.network,
        Network::Ipv6(_, Transport::Other(protocol::ICMP))
    ));
}

/// Verifies: REQ-NET-840. Technique: partition. Oracle: specification (a
/// frame of ARP's, IPv4's or IPv6's type, or a tag, whose header cannot be
/// read holds none of them; any other type is the caller's to walk on).
#[test]
fn a_layer_that_cannot_be_read_is_said_and_another_type_handed_on() {
    for (ethertype, payload) in [
        (ethernet::ARP, &[0, 1][..]),
        (ethernet::IPV4, &[0x45, 0][..]),
        (ethernet::IPV6, &[0x60][..]),
        (ethernet::VLAN, &[0][..]),
    ] {
        let bytes = framed(ethertype, payload);
        let walked = frame::walk(&bytes).expect("a frame");
        assert_eq!(
            (walked.ethertype, walked.network),
            (ethertype, Network::Unread)
        );
    }
    let session = framed(ethernet::PPPOE_SESSION, &[0x11, 0, 0, 1, 0, 0]);
    let walked = frame::walk(&session).expect("a frame");
    assert_eq!(walked.network, Network::Other(&[0x11, 0, 0, 1, 0, 0]));
    assert_eq!(frame::walk(&session[..13]), None);
    // An IPv4 packet carried in another layer, walked from its own header.
    let inner = ipv4_of(protocol::UDP, 0, &datagram(b"z"));
    assert!(matches!(
        frame::ipv4(&inner),
        Network::Ipv4(_, Transport::Udp(read)) if read.data == b"z"
    ));
    assert_eq!(frame::network(0x88cc, b"lldp"), Network::Other(b"lldp"));
    assert_eq!(
        frame::walk(&framed(
            ethernet::ARP,
            &Packet {
                operation: Operation::Reply,
                ..Packet::probe(CARD, Ipv4Addr::LOCALHOST)
            }
            .bytes()
        ))
        .map(|walked| matches!(walked.network, Network::Arp(_))),
        Some(true)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NET-840. Technique: property. Oracle: invariant (any
    /// bytes are walked, or are shorter than a frame's header, and what is
    /// walked lies within them).
    #[test]
    fn any_bytes_are_walked_within_their_frame(
        ethertype in prop::sample::select(vec![ethernet::ARP, ethernet::IPV4, ethernet::IPV6, ethernet::VLAN, 0x8864]),
        tag in any::<bool>(),
        payload in proptest::collection::vec(any::<u8>(), 0..100),
    ) {
        let bytes = if tag {
            ethernet::write_tagged(PEER, CARD, Tag::of(5), ethertype, &payload)
        } else {
            framed(ethertype, &payload)
        };
        let walked = frame::walk(&bytes).expect("a frame");
        let carried = match walked.network {
            Network::Ipv4(packet, _) => packet.header.length() + packet.payload.len(),
            Network::Ipv6(packet, _) => ipv6::HEADER + packet.payload.len(),
            Network::Other(other) => other.len(),
            Network::Arp(_) => arp::LENGTH,
            Network::Unread => 0,
        };
        prop_assert!(carried <= payload.len());
    }
}
