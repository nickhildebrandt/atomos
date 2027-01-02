// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-13, REQ-IDS-14, REQ-IDS-15, REQ-IDS-39. Technique: property.
//! Oracle: invariant.
//!
//! A frame the intrusion detection engine reads from a capture socket
//! (roadmap M5.256; section 7: every parser boundary), read by
//! `atomos_intrusion_detection::decode::read` from Ethernet to its
//! transport, with the 802.1Q tag the kernel took off it made from the
//! input's first three bytes: anyone on a served network writes the rest.
//! Every header is read by `atomos-packet` (decision 0440) -- its Ethernet,
//! tags, IPv4 and its options, IPv6 and its extension headers and their
//! options, TCP and its options, UDP and ICMP --, so this target is theirs
//! too as the engine reaches them.
//!
//! What reads holds to the frame: every slice it hands out lies within
//! the frame's bytes and within its layer's length, at most three tags, an
//! IPv4 header of 20 to 60 bytes, a fragment's offset a multiple of eight,
//! a TCP header's options within its length, and a fragment read no
//! further than its network layer. Never a panic; every anomaly the engine
//! judges is an event.
//!
//! Its seeds are a SYN with options, a double-tagged UDP query behind a
//! kernel's tag, an IPv4 first fragment with a source route, an IPv6
//! fragment behind hop-by-hop and destination options, a router
//! advertisement, another server's DHCP offer and a client's request
//! naming another server; and the ways round the link's watch closes
//! (linkcontrolplane2): a DHCP offer's first fragment, an acknowledgement
//! from another port than a server's, and a router advertisement whose
//! every lifetime is nought beside a NAT64 prefix and a captive portal.
//!
//! A server of the link a frame says (roadmap M5.285) is read off it too,
//! by the way it came -- the input's first byte's fourth bit says a frame
//! this machine sent -- with 192.168.1.1 this machine's own address, a
//! partner at 02:00:00:00:00:02 with 192.168.1.2, and no offer of this
//! machine's seen: a frame it sent is never one, and an offer only one it
//! sent; a DHCP server's address is IPv4's, a router's IPv6's with a
//! lifetime said; a server heard in fragments is a first IPv4 fragment's
//! whose transport was never read, one heard from the partner's card that
//! card's, and one a client chose by this machine's own identifier that
//! identifier's. A DHCP message is read by `atomos-dhcp`'s codec and a
//! router advertisement and its options' lifetimes by `atomos-packet`, so
//! this target is theirs too as the engine reaches them.
//!
//! Checksums: IPv4's header checksum is read and an event said where it
//! does not add up; the frame is read on either way, as a target reads
//! it. Where the input's first byte has its third bit set, an untagged
//! frame's IPv4 header checksum is recomputed by `checksummed` before the
//! frame is read, so that the header that adds up is read as often as
//! the one that does not. No other transport checksum is checked: a copy
//! of the traffic is read as it is. A router advertisement is taken as a
//! host takes one, its `ICMPv6` checksum holding over IPv6's
//! pseudo-header: where the input's first byte has its fifth bit set, an
//! untagged frame's `ICMPv6` checksum is recomputed by
//! `icmpv6_checksummed` before the frame is read.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_intrusion_detection::decode::link::{self, Direction, Evidence, Judged, Lifetime, Role};
use atomos_intrusion_detection::decode::{Family, MOST_TAGS, Transport, read};
use atomos_intrusion_detection::network::Partner;
use atomos_syscall::net::packet::Tag;

/// Whether `inner` lies within `outer`.
fn within(inner: &[u8], outer: &[u8]) -> bool {
    let (outer, inner) = (outer.as_ptr_range(), inner.as_ptr_range());
    inner.start == inner.end || (outer.start <= inner.start && inner.end <= outer.end)
}

/// `frame`'s IPv4 header checksum set to the one that adds up, where it
/// is an untagged frame of IPv4 whose header the frame holds.
fn checksummed(frame: &mut [u8]) {
    if frame.get(12..14) != Some(&[0x08, 0x00][..]) {
        return;
    }
    let Some(first) = frame.get(14) else {
        return;
    };
    let end = 14 + usize::from(first & 0x0f) * 4;
    let Some(header) = frame.get_mut(14..end) else {
        return;
    };
    if header.len() < 20 {
        return;
    }
    header[10..12].copy_from_slice(&[0, 0]);
    let checksum = atomos_packet::checksum::checksum(header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// `frame`'s `ICMPv6` checksum set to the one that holds over IPv6's
/// pseudo-header, where it is an untagged frame of IPv6 whose next header
/// is `ICMPv6` and whose message the frame holds as its length says.
fn icmpv6_checksummed(frame: &mut [u8]) {
    if frame.get(12..14) != Some(&[0x86, 0xdd][..]) || frame.get(20) != Some(&58) {
        return;
    }
    let (Some(length), Some(source), Some(destination)) = (
        frame.get(18..20).and_then(|bytes| bytes.first_chunk::<2>()),
        frame
            .get(22..38)
            .and_then(|bytes| bytes.first_chunk::<16>()),
        frame
            .get(38..54)
            .and_then(|bytes| bytes.first_chunk::<16>()),
    ) else {
        return;
    };
    let length = u16::from_be_bytes(*length);
    let (source, destination) = (Ipv6Addr::from(*source), Ipv6Addr::from(*destination));
    let Some(message) = frame.get_mut(54..54 + usize::from(length)) else {
        return;
    };
    if message.len() < 8 {
        return;
    }
    message[2..4].copy_from_slice(&[0, 0]);
    let checksum =
        atomos_packet::checksum::ipv6_pseudo_header(source, destination, 58, u32::from(length))
            .then(message)
            .checksum();
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
}

/// One run: a tag from the first three bytes where the first is odd, the
/// rest as one frame.
fn exercise(data: &[u8]) {
    let Some((head, frame)) = data.split_first_chunk::<3>() else {
        return;
    };
    let tag = (head[0] & 1 == 1).then(|| Tag {
        protocol: if head[0] & 2 == 2 { 0x88a8 } else { 0x8100 },
        control: u16::from_be_bytes([head[1], head[2]]),
    });
    let mut owned = Vec::new();
    let frame = if head[0] & (4 | 16) == 0 {
        frame
    } else {
        owned.extend_from_slice(frame);
        if head[0] & 4 == 4 {
            checksummed(&mut owned);
        }
        if head[0] & 16 == 16 {
            icmpv6_checksummed(&mut owned);
        }
        &owned[..]
    };
    let packet = read(frame, tag);
    let direction = if head[0] & 8 == 8 {
        Direction::Sent
    } else {
        Direction::Arrived
    };
    let own = Ipv4Addr::new(192, 168, 1, 1);
    let partner = Partner {
        card: [2, 0, 0, 0, 0, 2],
        addresses: vec![Ipv4Addr::new(192, 168, 1, 2)],
    };
    let judged = Judged {
        own: &[own],
        partners: std::slice::from_ref(&partner),
        offered: &|_| false,
    };
    if link::offer(&packet, direction).is_some() {
        assert_eq!(direction, Direction::Sent);
    }
    if let Some(server) = link::server(&packet, direction, &judged) {
        assert_eq!(direction, Direction::Arrived);
        match server.role {
            Role::DhcpServer => assert!(matches!(server.address, IpAddr::V4(_))),
            Role::Ipv6Router => {
                assert!(matches!(server.address, IpAddr::V6(_)));
                assert_ne!(server.lifetime, Lifetime::Unsaid);
            }
        }
        match server.evidence {
            Evidence::Fragmented(card) => {
                let fragment = packet.ip.and_then(|ip| ip.fragment);
                assert!(fragment.is_some_and(|fragment| fragment.offset == 0));
                assert_eq!(packet.transport, Transport::None);
                assert_eq!(card, packet.source);
            }
            Evidence::Partner(card) => assert_eq!(card, partner.card),
            Evidence::Unoffered(_) => assert_eq!(server.address, IpAddr::V4(own)),
            Evidence::Sent(card) => assert_eq!(card, packet.source),
            Evidence::Named(_) => assert_ne!(server.address, IpAddr::V4(own)),
        }
    }
    assert!(packet.tags.ids().len() <= MOST_TAGS);
    assert!(packet.tags.ids().iter().all(|id| *id <= 0x0fff));
    let Some(ip) = packet.ip else {
        assert_eq!(packet.transport, Transport::None);
        return;
    };
    assert!(within(ip.header, frame) && within(ip.payload, frame));
    if ip.family == Family::V4 {
        assert!((20..=60).contains(&ip.header.len()));
    }
    if let Some(fragment) = ip.fragment {
        assert_eq!(fragment.offset % 8, 0);
        assert_eq!(packet.transport, Transport::None);
        return;
    }
    match packet.transport {
        Transport::Tcp(segment) => assert!(within(segment.payload, ip.payload)),
        Transport::Udp(datagram) => assert!(within(datagram.payload, ip.payload)),
        Transport::Icmp(message) => assert!(within(message.payload, ip.payload)),
        Transport::Other(bytes) => assert!(within(bytes, ip.payload)),
        Transport::None => {}
    }
    for event in packet.events.iter() {
        assert!(event.word().contains('.'));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
