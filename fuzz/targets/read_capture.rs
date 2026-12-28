// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-840, REQ-NET-841. Technique: property. Oracle:
//! invariant (every record within the capture's bytes, in order; every
//! layer walked within its frame; each verdict said once; no panic).
//!
//! A run's capture of a machine's card, as `atomos test` reads it to
//! classify what crossed the wires (`traffic:encrypted`, STD-SEC-59; §7:
//! every parser boundary): pcap's header and records, a record the capture
//! cut told by its own length, each frame's Ethernet, VLAN, ARP, IPv4,
//! IPv6, TCP, UDP and ICMP headers walked by `atomos-packet`, the one
//! reader of a packet's headers (decision 0440), a PPPoE session's by
//! `atomos-pppoe`'s, the resolvers a DHCP reply's
//! options or an IPCP Configure-Ack name, and multicast DNS's datagrams as
//! atomos-dns reads them, whole or as far as they were kept -- whatever a
//! frame's lengths claim. What it reads is classified against a
//! router's declaration -- the reflector's ports among it, on the office's
//! network it provides -- by the card the first frame came from, names
//! asked over TLS or of the network it joins by the capture's length, each
//! verdict once, and nothing panics.
//!
//! Checksums: none.

use atomos_config::expectations::traffic::{Declared, NamesAsked, Speaks, classified, read};
use atomos_config::schema::firewall::Port;
use atomos_hardware_address::HardwareAddress;
use atomos_packet::frame::{self, Network};
use atomos_packet::{capture, ethernet, ipv6};

/// One run: the bytes as a capture, each frame walked, and what its frames
/// are classified as.
fn exercise(data: &[u8]) {
    walk(data);
    let Ok(captured) = read(data) else {
        return;
    };
    // The card of the first record's frame, where it has one: the machine.
    let card: [u8; 6] = data
        .get(24 + 16 + 6..24 + 16 + 12)
        .and_then(|bytes| bytes.try_into().ok())
        .unwrap_or([0x52, 0x54, 0, 0, 0, 0]);
    let declared = Declared {
        answers: vec![
            (Port::tcp(22), Speaks::Ssh),
            (Port::udp(53), Speaks::Dns),
            (Port::udp(67), Speaks::Dhcp),
            (Port::udp(123), Speaks::Ntp),
            (Port::tcp(4460), Speaks::Tls),
            (Port::udp(51820), Speaks::WireGuard),
            (Port::udp(5353), Speaks::Discovery),
            (Port::udp(1900), Speaks::Discovery),
        ],
        names: if data.len() % 2 == 0 {
            NamesAsked::OverTls
        } else {
            NamesAsked::OfTheNetwork
        },
        // The office's network, provided: the reflector's links.
        provides: vec![(std::net::Ipv4Addr::new(192, 168, 10, 1), 24)],
        // The resolver of the project's machine that runs the office's
        // network, as a machine on it asks it.
        project_resolvers: vec![std::net::Ipv4Addr::new(192, 168, 10, 254)],
        // And the project's names its own resolver asks it for.
        project_zones: vec!["office.example.com".to_owned()],
    };
    let verdicts = classified(&captured, &[HardwareAddress(card)], &declared);
    let mut once: Vec<String> = verdicts.iter().map(ToString::to_string).collect();
    once.sort();
    once.dedup();
    assert_eq!(
        once.len(),
        verdicts.len(),
        "a verdict said twice: {verdicts:?}"
    );
}

/// The capture's records, each within the bytes after the one before it,
/// and each frame's layers within the frame.
fn walk(data: &[u8]) {
    let Ok(read) = capture::read(data) else {
        return;
    };
    let mut after = capture::HEADER;
    for record in read.records() {
        assert_eq!(record.at_byte, after, "records follow one another");
        after = record.at_byte + capture::RECORD_HEADER + record.kept.len();
        assert!(after <= data.len());
        let Some(walked) = frame::walk(record.kept) else {
            assert!(record.kept.len() < ethernet::HEADER);
            continue;
        };
        let carried = match walked.network {
            Network::Ipv4(packet, _) => packet.header.length() + packet.payload.len(),
            Network::Ipv6(packet, _) => ipv6::HEADER + packet.payload.len(),
            Network::Other(payload) => payload.len(),
            Network::Arp(_) | Network::Unread => 0,
        };
        assert!(carried <= record.kept.len(), "a layer within its frame");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
