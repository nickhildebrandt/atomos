// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-833. Technique: property. Oracle: relation (a packet
//! read is its first 28 bytes written again).
//!
//! What conflict detection and link-local addressing read off a link (§7:
//! every parser boundary; M21.8): an ARP packet for IPv4 over Ethernet
//! (RFC 826), as RFC 5227 hears it, read by `atomos-packet`, the one reader
//! of a packet's headers (decision 0440). Anybody on the segment may send one;
//! the reading ends in a packet or in an error.
//!
//! A packet read is its first 28 bytes written again.
//!
//! Checksums: none.

use atomos_packet::arp;

/// One run: the bytes as an ARP packet after its Ethernet header.
fn exercise(data: &[u8]) {
    if let Ok(packet) = arp::read(data) {
        assert_eq!(&packet.bytes()[..], &data[..28]);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
