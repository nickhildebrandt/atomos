// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-13, REQ-IDS-14, REQ-IDS-15. Technique: property.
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
//! kernel's tag, an IPv4 first fragment with a source route, and an IPv6
//! fragment behind hop-by-hop and destination options.
//!
//! Checksums: IPv4's header checksum is read and an event said where it
//! does not add up; the frame is read on either way, as a target reads
//! it. Where the input's first byte has its third bit set, an untagged
//! frame's IPv4 header checksum is recomputed by `checksummed` before the
//! frame is read, so that the header that adds up is read as often as
//! the one that does not. No transport checksum is checked: a copy of the
//! traffic is read as it is.

use atomos_intrusion_detection::decode::{Family, MOST_TAGS, Transport, read};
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
    let frame = if head[0] & 4 == 4 {
        owned.extend_from_slice(frame);
        checksummed(&mut owned);
        &owned[..]
    } else {
        frame
    };
    let packet = read(frame, tag);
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
