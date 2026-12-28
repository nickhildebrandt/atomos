// SPDX-License-Identifier: Apache-2.0

//! The decoders' properties: any bytes decode as far as they read and
//! never panic, every slice handed out lying within the frame; and a frame
//! written from random fields -- tags, IPv4 or IPv6, TCP with options or
//! UDP -- reads back as those fields, without an event.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_intrusion_detection::decode::{Family, Transport, internet_checksum, read};
use atomos_intrusion_detection::event::Events;
use atomos_syscall::net::packet::Tag;
use proptest::prelude::*;

/// Whether `inner` lies within `outer`.
fn within(inner: &[u8], outer: &[u8]) -> bool {
    let (outer, inner) = (outer.as_ptr_range(), inner.as_ptr_range());
    inner.start == inner.end || (outer.start <= inner.start && inner.end <= outer.end)
}

/// A frame's fields, written by [`written`].
#[derive(Debug, Clone)]
struct Fields {
    tags: Vec<u16>,
    source: IpAddr,
    destination: IpAddr,
    ports: (u16, u16),
    tcp: Option<(u32, u16, Option<u16>, Option<u8>)>,
    payload: Vec<u8>,
}

fn fields() -> impl Strategy<Value = Fields> {
    let addresses = prop_oneof![
        (any::<u32>(), any::<u32>()).prop_map(|(one, other)| (
            IpAddr::V4(Ipv4Addr::from(one)),
            IpAddr::V4(Ipv4Addr::from(other))
        )),
        (any::<u128>(), any::<u128>()).prop_map(|(one, other)| (
            IpAddr::V6(Ipv6Addr::from(one)),
            IpAddr::V6(Ipv6Addr::from(other))
        )),
    ];
    let tcp = proptest::option::of((
        any::<u32>(),
        0..0x1000_u16,
        proptest::option::of(any::<u16>()),
        proptest::option::of(0..=14_u8),
    ));
    (
        proptest::collection::vec(0..0x1000_u16, 0..=2),
        addresses,
        (any::<u16>(), any::<u16>()),
        tcp,
        proptest::collection::vec(any::<u8>(), 0..300),
    )
        .prop_map(
            |(tags, (source, destination), ports, tcp, payload)| Fields {
                tags,
                source,
                destination,
                ports,
                tcp,
                payload,
            },
        )
}

/// The frame of `fields`, every length and IPv4's checksum right.
fn written(fields: &Fields) -> Vec<u8> {
    let mut transport = Vec::new();
    transport.extend_from_slice(&fields.ports.0.to_be_bytes());
    transport.extend_from_slice(&fields.ports.1.to_be_bytes());
    let protocol = if let Some((sequence, flags, segment_size, scale)) = fields.tcp {
        let mut options = Vec::new();
        if let Some(size) = segment_size {
            options.extend_from_slice(&[2, 4]);
            options.extend_from_slice(&size.to_be_bytes());
        }
        if let Some(scale) = scale {
            options.extend_from_slice(&[1, 3, 3, scale]);
        }
        let words = u8::try_from(5 + options.len() / 4).expect("short");
        transport.extend_from_slice(&sequence.to_be_bytes());
        transport.extend_from_slice(&[0, 0, 0, 0]);
        let field = u16::from(words) << 12 | flags;
        transport.extend_from_slice(&field.to_be_bytes());
        transport.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        transport.extend_from_slice(&options);
        6
    } else {
        let length = u16::try_from(8 + fields.payload.len()).expect("short");
        transport.extend_from_slice(&length.to_be_bytes());
        transport.extend_from_slice(&[0, 0]);
        17
    };
    transport.extend_from_slice(&fields.payload);
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    for tag in &fields.tags {
        frame.extend_from_slice(&[0x81, 0]);
        frame.extend_from_slice(&tag.to_be_bytes());
    }
    match (fields.source, fields.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            frame.extend_from_slice(&[0x08, 0x00]);
            let total = u16::try_from(20 + transport.len()).expect("short");
            let mut header = vec![0x45, 0];
            header.extend_from_slice(&total.to_be_bytes());
            header.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
            header.extend_from_slice(&source.octets());
            header.extend_from_slice(&destination.octets());
            let checksum = internet_checksum(&header);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            frame.extend_from_slice(&header);
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            frame.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
            let length = u16::try_from(transport.len()).expect("short");
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&[protocol, 64]);
            frame.extend_from_slice(&source.octets());
            frame.extend_from_slice(&destination.octets());
        }
        _ => unreachable!("one family"),
    }
    frame.extend_from_slice(&transport);
    frame
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-13. Technique: property. Oracle: invariant.
    #[test]
    fn any_bytes_decode_as_far_as_they_read_within_the_frame(
        frame in proptest::collection::vec(any::<u8>(), 0..200),
        kernel in proptest::option::of(any::<u16>()),
    ) {
        let tag = kernel.map(|control| Tag { protocol: 0x8100, control });
        let packet = read(&frame, tag);
        prop_assert!(packet.tags.ids().len() <= 2);
        if let Some(ip) = packet.ip {
            prop_assert!(within(ip.header, &frame) && within(ip.payload, &frame));
            if ip.fragment.is_some() {
                prop_assert_eq!(packet.transport, Transport::None);
            }
        } else {
            prop_assert_eq!(packet.transport, Transport::None);
        }
    }

    /// Verifies: REQ-IDS-14, REQ-IDS-15. Technique: property. Oracle:
    /// round trip.
    #[test]
    fn a_frame_written_from_its_fields_reads_back_as_them(fields in fields()) {
        let frame = written(&fields);
        let packet = read(&frame, None);
        prop_assert_eq!(packet.events, Events::NONE);
        prop_assert_eq!(packet.tags.ids(), fields.tags.as_slice());
        let ip = packet.ip.expect("an IP packet");
        prop_assert_eq!(ip.family == Family::V4, fields.source.is_ipv4());
        prop_assert_eq!((ip.source, ip.destination), (fields.source, fields.destination));
        prop_assert_eq!(ip.fragment, None);
        match (packet.transport, fields.tcp) {
            (Transport::Tcp(segment), Some((sequence, flags, segment_size, scale))) => {
                prop_assert_eq!((segment.source_port, segment.destination_port), fields.ports);
                prop_assert_eq!(segment.sequence, sequence);
                prop_assert_eq!(segment.flags.0, flags);
                prop_assert_eq!(segment.options.maximum_segment_size, segment_size);
                prop_assert_eq!(segment.options.window_scale, scale);
                prop_assert_eq!(segment.payload, fields.payload.as_slice());
            }
            (Transport::Udp(datagram), None) => {
                prop_assert_eq!((datagram.source_port, datagram.destination_port), fields.ports);
                prop_assert_eq!(datagram.payload, fields.payload.as_slice());
            }
            (other, _) => {
                return Err(TestCaseError::fail(format!("{other:?} for {fields:?}")));
            }
        }
    }
}
