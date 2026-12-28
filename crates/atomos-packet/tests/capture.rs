// SPDX-License-Identifier: Apache-2.0

//! Captures in pcap's format, read and written; and every frame of a
//! capture tcpdump made of Linux's own stack, walked and held field by
//! field to what tshark read of it (`fixtures/capture/make-fixtures.sh`): the
//! reference implementations of the file and of every header, none of them
//! atomos's.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use atomos_hardware_address::HardwareAddress;
use atomos_packet::checksum::{Sum, ipv4_pseudo_header, ipv6_pseudo_header};
use atomos_packet::frame::{self, Network, Transport};
use atomos_packet::{arp, capture, ethernet, icmp, ipv4, ipv6, protocol, tcp, udp};
use proptest::prelude::*;

/// The capture tcpdump wrote, and tshark's reading of it.
const LINUX: &[u8] = include_bytes!("fixtures/capture/linux.pcap");
const READ_BY_TSHARK: &str = include_str!("fixtures/capture/linux.tsv");

/// `frames` as a capture of Ethernet, each kept whole and crossed at its
/// index's second.
fn written(frames: &[&[u8]]) -> Vec<u8> {
    let mut bytes = capture::header(capture::ETHERNET, 65_535).to_vec();
    for (at, frame) in (0_u32..).zip(frames) {
        let length = u32::try_from(frame.len()).expect("small");
        bytes.extend(capture::record((at, 500_000), frame, length).expect("a record"));
    }
    bytes
}

/// Verifies: REQ-NET-841. Technique: partition. Oracle: specification
/// (draft-ietf-opsawg-pcap section 4: the magic number in the file's byte
/// order, the version 2.4, the snapshot length and the link type; each
/// record its time, the bytes kept and the length that crossed).
#[test]
fn a_capture_written_is_read_back_record_by_record() {
    let bytes = written(&[b"first frame", b"second"]);
    assert_eq!(
        &bytes[..24],
        &[
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0
        ]
    );
    let read = capture::read(&bytes).expect("a capture");
    assert_eq!(
        (read.link_type(), read.snapshot_length()),
        (capture::ETHERNET, 65_535)
    );
    assert_eq!(read.fractions_per_second(), 1_000_000);
    let records: Vec<_> = read.records().collect();
    assert_eq!(records.len(), 2);
    assert_eq!(
        (records[0].at_byte, records[0].seconds, records[0].fraction),
        (24, 0, 500_000)
    );
    assert_eq!(
        (records[1].at_byte, records[1].kept),
        (24 + 16 + 11, &b"second"[..])
    );
    assert!(!records[0].cut());
    // A record that kept less than crossed says so; one the file's end
    // cuts ends the capture.
    let mut shorter = capture::header(capture::ETHERNET, 4).to_vec();
    shorter.extend(capture::record((1, 2), b"four", 60).expect("a record"));
    shorter.extend(&capture::record((1, 3), b"lost", 4).expect("a record")[..10]);
    let read = capture::read(&shorter).expect("a capture");
    let records: Vec<_> = read.records().collect();
    assert_eq!(records.len(), 1);
    assert!(records[0].cut());
    assert_eq!(
        capture::Oversized(5).to_string(),
        "a frame of 5 bytes, longer than a pcap record says"
    );
}

/// Verifies: REQ-NET-841. Technique: partition. Oracle: specification (the
/// magic numbers 0xa1b2c3d4 of microseconds and 0xa1b23c4d of nanoseconds,
/// in either byte order; anything else, or less than a header, is no
/// capture).
#[test]
fn both_byte_orders_and_both_precisions_are_read_and_nothing_else() {
    let little = written(&[b"frame"]);
    // The same capture big-endian: every number of the header and the
    // record turned.
    let mut big = little.clone();
    for at in [0, 8, 12, 16, 20, 24, 28, 32, 36] {
        big[at..at + 4].reverse();
    }
    big[4..6].reverse();
    big[6..8].reverse();
    for bytes in [&little, &big] {
        let read = capture::read(bytes).expect("a capture");
        assert_eq!(read.link_type(), capture::ETHERNET);
        let record = read.records().next().expect("a record");
        assert_eq!(
            (record.fraction, record.kept, record.length),
            (500_000, &b"frame"[..], 5)
        );
    }
    let mut nano = little.clone();
    nano[..4].copy_from_slice(&0xa1b2_3c4d_u32.to_le_bytes());
    assert_eq!(
        capture::read(&nano)
            .expect("a capture")
            .fractions_per_second(),
        1_000_000_000
    );
    big[..4].copy_from_slice(&0xa1b2_3c4d_u32.to_be_bytes());
    assert_eq!(
        capture::read(&big)
            .expect("a capture")
            .fractions_per_second(),
        1_000_000_000
    );
    assert_eq!(capture::read(&little[..23]), Err(capture::Error::Short));
    assert_eq!(capture::read(&[0; 24]), Err(capture::Error::NotPcap));
    assert_eq!(
        capture::Error::Short.to_string(),
        "a capture shorter than its header"
    );
    assert_eq!(capture::Error::NotPcap.to_string(), "not a pcap capture");
}

/// One frame's row of tshark's reading: each field by its name, absent
/// where it is empty.
struct Row<'a>(BTreeMap<&'a str, &'a str>);

impl Row<'_> {
    /// The field `name`, where tshark read it.
    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).copied().filter(|value| !value.is_empty())
    }

    /// The field `name` as a number, decimal or hexadecimal as tshark
    /// writes it.
    fn number(&self, name: &str) -> Option<u64> {
        self.get(name).map(|value| {
            value.strip_prefix("0x").map_or_else(
                || value.parse().expect("a decimal number"),
                |hexadecimal| u64::from_str_radix(hexadecimal, 16).expect("a hexadecimal number"),
            )
        })
    }

    /// Whether tshark found the checksum `name` good (Wireshark's
    /// `PROTO_CHECKSUM_E_GOOD`, 1).
    fn good(&self, name: &str) -> bool {
        self.get(name) == Some("1")
    }
}

/// tshark's reading, a row a frame.
fn tshark_rows() -> Vec<Row<'static>> {
    let mut lines = READ_BY_TSHARK.lines();
    let names: Vec<&str> = lines.next().expect("a header").split('\t').collect();
    lines
        .map(|line| Row(names.iter().copied().zip(line.split('\t')).collect()))
        .collect()
}

/// Wireshark's `PROTO_CHECKSUM_E_UNVERIFIED`: a checksum not checked.
const UNVERIFIED: &str = "2";
/// IPv6's hop-by-hop options header (RFC 8200 section 4.3).
const HOP_BY_HOP: u8 = 0;
/// IPv6's fragment header (RFC 8200 section 4.5).
const FRAGMENT: u8 = 44;

/// A length, as tshark's number.
fn wide_count(value: usize) -> Option<u64> {
    u64::try_from(value).ok()
}

/// `datagram` held to `row` -- quoted in an ICMP error where tshark reads
/// one there -- its ports and length, and its checksum over `pseudo`, the
/// pseudo-header of the packet that carries it.
fn udp_of(row: &Row<'_>, datagram: &udp::Datagram<'_>, pseudo: Sum) {
    let header = datagram.header;
    assert_eq!(
        row.number("udp.srcport"),
        Some(u64::from(header.source_port))
    );
    assert_eq!(
        row.number("udp.dstport"),
        Some(u64::from(header.destination_port))
    );
    assert_eq!(row.number("udp.length"), Some(u64::from(header.length)));
    assert_eq!(
        row.good("udp.checksum.status"),
        datagram.checksum_holds(pseudo)
    );
}

/// What tshark counted of each kind, to hold that the capture held each.
type Seen = BTreeMap<&'static str, usize>;

/// `walked`'s addresses, its tag and its type held to `row`.
fn ethernet_of(row: &Row<'_>, walked: &frame::Frame<'_>, seen: &mut Seen) {
    assert_eq!(
        row.get("eth.dst"),
        Some(HardwareAddress(walked.destination).to_string().as_str())
    );
    assert_eq!(
        row.get("eth.src"),
        Some(HardwareAddress(walked.source).to_string().as_str())
    );
    let Some(tag) = walked.tag else {
        assert_eq!(row.number("eth.type"), Some(u64::from(walked.ethertype)));
        return;
    };
    assert_eq!(row.number("eth.type"), Some(u64::from(ethernet::VLAN)));
    assert_eq!(row.number("vlan.id"), Some(u64::from(tag.vlan)));
    assert_eq!(row.number("vlan.etype"), Some(u64::from(walked.ethertype)));
    *seen.entry("tagged").or_default() += 1;
}

/// ARP's `packet` held to `row`.
fn arp_of(row: &Row<'_>, packet: &arp::Packet) {
    let operation = if packet.operation == arp::Operation::Request {
        1
    } else {
        2
    };
    assert_eq!(row.number("arp.opcode"), Some(operation));
    assert_eq!(
        row.get("arp.src.hw_mac"),
        Some(HardwareAddress(packet.sender_hardware).to_string().as_str())
    );
    assert_eq!(
        row.get("arp.src.proto_ipv4"),
        Some(packet.sender_address.to_string().as_str())
    );
    assert_eq!(
        row.get("arp.dst.proto_ipv4"),
        Some(packet.target_address.to_string().as_str())
    );
}

/// ICMP's `message`, in `packet`, held to `row`: an error quotes the packet
/// it answers, whose UDP fields are tshark's. A message whose first
/// fragment this is has its checksum over the whole, which neither reads.
fn icmp_of(row: &Row<'_>, packet: &ipv4::Packet<'_>, message: &icmp::Message<'_>, seen: &mut Seen) {
    let header = message.header;
    assert_eq!(row.number("icmp.type"), Some(u64::from(header.kind)));
    assert_eq!(row.number("icmp.code"), Some(u64::from(header.code)));
    if header.kind == icmp::ECHO_REQUEST || header.kind == icmp::ECHO_REPLY {
        assert_eq!(
            row.number("icmp.ident"),
            Some(u64::from(header.identifier()))
        );
    }
    if packet.header.more_fragments() {
        assert_eq!(row.get("icmp.checksum.status"), Some(UNVERIFIED));
        *seen.entry("first fragment").or_default() += 1;
    } else {
        assert_eq!(
            row.good("icmp.checksum.status"),
            message.checksum_holds(Sum::NOTHING)
        );
    }
    if let Network::Ipv4(quoted, Transport::Udp(datagram)) = frame::ipv4(message.body) {
        let pseudo = ipv4_pseudo_header(
            quoted.header.source,
            quoted.header.destination,
            protocol::UDP,
            datagram.header.length,
        );
        udp_of(row, &datagram, pseudo);
        *seen.entry("quoted").or_default() += 1;
    }
    *seen.entry("icmp").or_default() += 1;
}

/// TCP's `segment` held to `row`, its checksum over `pseudo`.
fn tcp_of(row: &Row<'_>, segment: &tcp::Segment<'_>, pseudo: Sum) {
    let tcp = segment.header;
    assert_eq!(row.number("tcp.srcport"), Some(u64::from(tcp.source_port)));
    assert_eq!(
        row.number("tcp.dstport"),
        Some(u64::from(tcp.destination_port))
    );
    assert_eq!(row.number("tcp.seq_raw"), Some(u64::from(tcp.sequence)));
    assert_eq!(
        row.number("tcp.ack_raw"),
        Some(u64::from(tcp.acknowledgement))
    );
    assert_eq!(row.number("tcp.hdr_len"), wide_count(tcp.length()));
    assert_eq!(row.number("tcp.flags"), Some(u64::from(tcp.flags)));
    assert_eq!(
        row.number("tcp.window_size_value"),
        Some(u64::from(tcp.window))
    );
    assert_eq!(
        row.number("tcp.options.wscale.shift"),
        tcp::window_scale(segment.options).map(u64::from)
    );
    assert_eq!(row.number("tcp.len"), wide_count(segment.data.len()));
    assert_eq!(
        row.good("tcp.checksum.status"),
        segment.checksum_holds(pseudo)
    );
}

/// IPv4's `packet` and its `transport` held to `row`.
fn ipv4_held(row: &Row<'_>, packet: &ipv4::Packet<'_>, transport: &Transport<'_>, seen: &mut Seen) {
    let header = packet.header;
    assert_eq!(row.number("ip.hdr_len"), wide_count(header.length()));
    assert_eq!(row.number("ip.len"), Some(u64::from(header.total_length)));
    assert_eq!(row.number("ip.id"), Some(u64::from(header.identification)));
    assert_eq!(
        row.number("ip.flags"),
        Some(u64::from(header.fragment >> 13))
    );
    assert_eq!(row.number("ip.ttl"), Some(u64::from(header.time_to_live)));
    assert_eq!(row.number("ip.proto"), Some(u64::from(header.protocol)));
    assert_eq!(row.good("ip.checksum.status"), packet.checksum_holds());
    assert_eq!(row.get("ip.src"), Some(header.source.to_string().as_str()));
    assert_eq!(
        row.get("ip.dst"),
        Some(header.destination.to_string().as_str())
    );
    assert!(packet.whole());
    let pseudo = |protocol| {
        ipv4_pseudo_header(
            header.source,
            header.destination,
            protocol,
            u16::try_from(packet.payload.len()).expect("small"),
        )
    };
    if header.length() > ipv4::LEAST_HEADER {
        *seen.entry("options").or_default() += 1;
    }
    match transport {
        Transport::Icmp(message) => icmp_of(row, packet, message, seen),
        // Not the first: tshark reads it no further either.
        Transport::Fragment => {
            for transport in ["icmp.type", "udp.srcport", "tcp.srcport"] {
                assert_eq!(row.get(transport), None);
            }
            *seen.entry("fragment").or_default() += 1;
        }
        Transport::Udp(datagram) => {
            udp_of(row, datagram, pseudo(protocol::UDP));
            *seen.entry("udp").or_default() += 1;
        }
        Transport::Tcp(segment) => {
            tcp_of(row, segment, pseudo(protocol::TCP));
            *seen.entry("tcp").or_default() += 1;
        }
        other => panic!("{other:?}"),
    }
}

/// IPv6's `packet` and its `transport` held to `row`.
fn ipv6_held(row: &Row<'_>, packet: &ipv6::Packet<'_>, transport: &Transport<'_>, seen: &mut Seen) {
    let header = packet.header;
    assert_eq!(
        row.number("ipv6.plen"),
        Some(u64::from(header.payload_length))
    );
    assert_eq!(row.number("ipv6.nxt"), Some(u64::from(header.next_header)));
    assert_eq!(row.number("ipv6.hlim"), Some(u64::from(header.hop_limit)));
    assert_eq!(
        row.get("ipv6.src").map(str::parse::<IpAddr>),
        Some(Ok(IpAddr::V6(header.source)))
    );
    assert_eq!(
        row.get("ipv6.dst").map(str::parse::<IpAddr>),
        Some(Ok(IpAddr::V6(header.destination)))
    );
    assert!(packet.whole());
    let pseudo = |protocol, length| {
        ipv6_pseudo_header(
            header.source,
            header.destination,
            protocol,
            u32::from(length),
        )
    };
    match transport {
        Transport::Udp(datagram) => {
            udp_of(row, datagram, pseudo(protocol::UDP, header.payload_length));
            *seen.entry("udp over ipv6").or_default() += 1;
        }
        // ICMPv6, whose message has ICMP's form: an error quotes the
        // packet it answers.
        Transport::Icmp(message) => {
            assert_eq!(
                row.number("icmpv6.type"),
                Some(u64::from(message.header.kind))
            );
            assert_eq!(
                row.number("icmpv6.code"),
                Some(u64::from(message.header.code))
            );
            assert_eq!(
                row.good("icmpv6.checksum.status"),
                message.checksum_holds(pseudo(protocol::ICMPV6, header.payload_length))
            );
            if let Network::Ipv6(quoted, Transport::Udp(datagram)) =
                frame::network(ethernet::IPV6, message.body)
            {
                let pseudo = ipv6_pseudo_header(
                    quoted.header.source,
                    quoted.header.destination,
                    protocol::UDP,
                    u32::from(datagram.header.length),
                );
                udp_of(row, &datagram, pseudo);
                *seen.entry("quoted over ipv6").or_default() += 1;
            }
            *seen.entry("icmpv6").or_default() += 1;
        }
        // A hop-by-hop options header, before multicast listener reports.
        Transport::Other(HOP_BY_HOP) => {}
        // A fragment header: what is behind it is the fragment's.
        Transport::Other(FRAGMENT) => *seen.entry("ipv6 fragment").or_default() += 1,
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-NET-763, REQ-NET-831, REQ-NET-832, REQ-NET-833,
/// REQ-NET-834, REQ-NET-836, REQ-NET-837, REQ-NET-838, REQ-NET-839,
/// REQ-NET-840, REQ-NET-841, REQ-NET-830. Technique: differential. Oracle: reference
/// (tcpdump's file of what Linux sent, read by tshark: every frame's
/// addresses and types, its tag, ARP's fields, IPv4's and IPv6's, ICMP's,
/// UDP's and TCP's, and whether each checksum holds).
#[test]
fn every_frame_linux_sent_reads_as_tshark_reads_it() {
    let read = capture::read(LINUX).expect("tcpdump's capture");
    assert_eq!(read.link_type(), capture::ETHERNET);
    let records: Vec<_> = read.records().collect();
    let rows = tshark_rows();
    assert_eq!(records.len(), rows.len());
    let mut seen = Seen::new();
    for (record, row) in records.iter().zip(&rows) {
        let number = row.get("frame.number").expect("a number");
        assert_eq!(
            row.number("frame.len"),
            Some(u64::from(record.length)),
            "{number}"
        );
        assert_eq!(row.number("frame.cap_len"), wide_count(record.kept.len()));
        let walked = frame::walk(record.kept).expect("a frame");
        ethernet_of(row, &walked, &mut seen);
        match &walked.network {
            Network::Arp(packet) => {
                arp_of(row, packet);
                *seen.entry("arp").or_default() += 1;
            }
            Network::Ipv4(packet, transport) => ipv4_held(row, packet, transport, &mut seen),
            Network::Ipv6(packet, transport) => ipv6_held(row, packet, transport, &mut seen),
            other => panic!("frame {number}: {other:?}"),
        }
    }
    // Every kind the capture was made to hold, held.
    for kind in [
        "arp",
        "first fragment",
        "fragment",
        "icmp",
        "icmpv6",
        "ipv6 fragment",
        "options",
        "quoted",
        "quoted over ipv6",
        "tagged",
        "tcp",
        "udp",
        "udp over ipv6",
    ] {
        assert!(
            seen.get(kind).is_some_and(|count| *count > 0),
            "no {kind}: {seen:?}"
        );
    }
    // The handshake's SYN offers Linux's window scale, 7.
    assert!(
        rows.iter()
            .any(|row| row.number("tcp.options.wscale.shift") == Some(7))
    );
    assert_eq!(
        Ipv4Addr::new(192, 0, 2, 1).to_string(),
        rows.iter()
            .find_map(|row| row.get("arp.src.proto_ipv4"))
            .expect("an ARP request")
    );
}

/// What `cut`, the transport of a packet cut to `kept` bytes of its payload,
/// is beside `whole`, the same transport read whole, of `protocol`: its
/// header where the bytes hold it, the protocol unread where they do not.
fn held_as_far_as_kept(whole: Transport<'_>, cut: Transport<'_>, kept: usize, protocol: u8) {
    match whole {
        Transport::Tcp(segment) if kept >= segment.header.length() => assert!(
            matches!(cut, Transport::Tcp(read) if read.header == segment.header
                && read.options == segment.options
                && segment.data.starts_with(read.data)),
            "{cut:?}"
        ),
        Transport::Udp(datagram) if kept >= udp::HEADER => assert!(
            matches!(cut, Transport::Udp(read) if read.header == datagram.header
                && datagram.data.starts_with(read.data)),
            "{cut:?}"
        ),
        Transport::Icmp(message) if kept >= icmp::HEADER => assert!(
            matches!(cut, Transport::Icmp(read) if read.header == message.header
                && message.body.starts_with(read.body)),
            "{cut:?}"
        ),
        Transport::Tcp(_) | Transport::Udp(_) | Transport::Icmp(_) => {
            assert_eq!(cut, Transport::Unread(protocol));
        }
        Transport::Fragment | Transport::Unread(_) | Transport::Other(_) => assert_eq!(cut, whole),
    }
}

/// Verifies: REQ-NET-840, REQ-NET-832, REQ-NET-834, REQ-NET-836. Technique:
/// boundary. Oracle: relation (every frame Linux sent, cut at every length
/// a capture could have kept, reads as the whole frame reads for every
/// header the kept bytes hold, and as unread past them).
#[test]
fn every_frame_linux_sent_cut_anywhere_reads_as_far_as_it_was_kept() {
    let read = capture::read(LINUX).expect("tcpdump's capture");
    for record in read.records() {
        let whole = frame::walk(record.kept).expect("a frame");
        let start = ethernet::HEADER + whole.tag.map_or(0, |_| ethernet::TAG);
        for kept in ethernet::HEADER..record.kept.len() {
            let cut = frame::walk(&record.kept[..kept]).expect("a frame");
            assert_eq!(
                (cut.destination, cut.source),
                (whole.destination, whole.source)
            );
            if kept < start {
                assert_eq!(
                    (cut.tag, cut.ethertype, cut.network),
                    (None, ethernet::VLAN, Network::Unread)
                );
                continue;
            }
            assert_eq!((cut.tag, cut.ethertype), (whole.tag, whole.ethertype));
            let payload = kept - start;
            match (whole.network, cut.network) {
                (Network::Arp(packet), Network::Arp(read)) => {
                    assert!(payload >= arp::LENGTH);
                    assert_eq!(read, packet);
                }
                (Network::Arp(_), Network::Unread) => assert!(payload < arp::LENGTH),
                (Network::Ipv4(packet, carried), Network::Ipv4(read, transport)) => {
                    assert_eq!((read.header, read.options), (packet.header, packet.options));
                    assert!(packet.payload.starts_with(read.payload));
                    held_as_far_as_kept(
                        carried,
                        transport,
                        read.payload.len(),
                        packet.header.protocol,
                    );
                }
                (Network::Ipv4(packet, _), Network::Unread) => {
                    assert!(payload < packet.header.length());
                }
                (Network::Ipv6(packet, carried), Network::Ipv6(read, transport)) => {
                    assert_eq!(read.header, packet.header);
                    assert!(packet.payload.starts_with(read.payload));
                    held_as_far_as_kept(
                        carried,
                        transport,
                        read.payload.len(),
                        packet.header.next_header,
                    );
                }
                (Network::Ipv6(..), Network::Unread) => assert!(payload < ipv6::HEADER),
                (whole, cut) => panic!("{whole:?} cut to {cut:?}"),
            }
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NET-841. Technique: property. Oracle: invariant (any
    /// bytes after a capture's header are read as records that follow one
    /// another within them, never a panic).
    #[test]
    fn any_bytes_are_read_as_records_within_them(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let mut file = capture::header(capture::ETHERNET, 100).to_vec();
        file.extend(&bytes);
        let read = capture::read(&file).expect("a capture");
        let mut after = capture::HEADER;
        for record in read.records() {
            prop_assert_eq!(record.at_byte, after);
            after += capture::RECORD_HEADER + record.kept.len();
            prop_assert!(after <= file.len());
        }
    }
}
