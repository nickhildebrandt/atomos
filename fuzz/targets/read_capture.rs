// SPDX-License-Identifier: Apache-2.0

//! A run's capture of a machine's card, as `atomos test` reads it to
//! classify what crossed the wires (`traffic:encrypted`, STD-SEC-59; §7:
//! every parser boundary): pcap's header and records, a record the capture
//! cut told by its own length, each frame's Ethernet, VLAN, PPPoE, ARP,
//! IPv4, IPv6, TCP, UDP and ICMP headers, the resolvers a DHCP reply's
//! options or an IPCP Configure-Ack name, and multicast DNS's datagrams as
//! atomos-dns reads them, whole or as far as they were kept -- whatever a
//! frame's lengths claim. What it reads is classified against a
//! router's declaration -- the reflector's ports among it, on the office's
//! network it provides -- by the card the first frame came from, names
//! asked over TLS or of the network it joins by the capture's length, each
//! verdict once, and nothing panics.
//!
//! Checksums: none.

use atomos_config::expectations::traffic::{Card, Declared, NamesAsked, Speaks, classified, read};
use atomos_config::schema::firewall::Port;

/// One run: the bytes as a capture, and what its frames are classified as.
fn exercise(data: &[u8]) {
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
    let verdicts = classified(&captured, &[Card(card)], &declared);
    let mut once: Vec<String> = verdicts.iter().map(ToString::to_string).collect();
    once.sort();
    once.dedup();
    assert_eq!(
        once.len(),
        verdicts.len(),
        "a verdict said twice: {verdicts:?}"
    );
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_capture: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
