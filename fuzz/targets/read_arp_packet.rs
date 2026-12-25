// SPDX-License-Identifier: Apache-2.0

//! What conflict detection and link-local addressing read off a link (§7:
//! every parser boundary; M21.8): an ARP packet for IPv4 over Ethernet
//! (RFC 826), as RFC 5227 hears it. Anybody on the segment may send one;
//! the reading ends in a packet or in an error.
//!
//! A packet read is its first 28 bytes written again.
//!
//! Checksums: none.

use atomos_dhcp::arp;

/// One run: the bytes as an ARP packet after its Ethernet header.
fn exercise(data: &[u8]) {
    if let Ok(packet) = arp::read(data) {
        assert_eq!(&packet.bytes()[..], &data[..28]);
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_arp_packet: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
