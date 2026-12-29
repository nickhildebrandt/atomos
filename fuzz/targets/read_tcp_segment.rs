// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TEST-747, REQ-NET-834, REQ-NET-838. Technique: property.
//! Oracle: relation (a header read is written again as the bytes it was
//! read from; its payload is what its total length says, as far as the
//! bytes go).
//!
//! What the test daemon's prober reads off a network's wire on a packet socket
//! (§7: every parser boundary): a TCP segment inside its IPv4 packet, the
//! headers and the lengths each says, and the options -- the prober's
//! reading (`atomos_testd::segment::read`) and, under it, `atomos-packet`'s,
//! the one reader of a packet's headers (decision 0440). Anybody on the
//! wire may send it; the reading ends in a segment or in an error. What is
//! read is the IPv4 header, its length, version, protocol and fragment,
//! and the TCP header's ports, offset, flags, window and options.
//!
//! Checksums: none: neither reader holds the IPv4 header's checksum or the
//! segment's -- a card may leave them to the kernel -- so a mutated input
//! is read whatever its checksums; each header sealed again holds its own.

use atomos_packet::checksum::{Sum, ipv4_pseudo_header};
use atomos_packet::{ipv4, protocol, tcp};
use atomos_testd::segment;

/// One run: the bytes as what a packet socket handed over.
fn exercise(data: &[u8]) {
    let _ = segment::read(data);
    let Ok(packet) = ipv4::read(data) else {
        return;
    };
    let header = packet.header;
    let length = header.length();
    let written = header.write(packet.options, packet.payload);
    assert_eq!(written, data[..length + packet.payload.len()]);
    assert!(packet.payload.len() <= usize::from(header.total_length) - length);
    assert!(
        Sum::of(&header.sealed(packet.options).bytes())
            .then(packet.options)
            .holds()
    );
    let Ok(segment) = tcp::read(packet.payload) else {
        return;
    };
    let tcp = segment.header;
    assert_eq!(
        tcp.write(segment.options, segment.data),
        packet.payload,
        "a segment is written back as it was read"
    );
    let pseudo = ipv4_pseudo_header(
        header.source,
        header.destination,
        protocol::TCP,
        u16::try_from(packet.payload.len()).unwrap_or(u16::MAX),
    );
    let sealed = tcp::Segment {
        header: tcp.sealed(pseudo, segment.options, segment.data),
        ..segment
    };
    assert!(sealed.checksum_holds(pseudo));
    for (kind, value) in tcp::options(segment.options) {
        assert!(kind != tcp::END && value.len() <= segment.options.len());
    }
    let _ = tcp::window_scale(segment.options);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
