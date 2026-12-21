// SPDX-License-Identifier: Apache-2.0

//! What the tests of the crate share: the addresses a virtual router
//! holds, an advertisement made of them, and Wireshark's dissector asked
//! about a packet or a frame.

#![allow(
    dead_code,
    reason = "each test file links the helpers it uses, and not every file uses every one"
)]

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use atomos_vrrp::advertisement::{Advertisement, Interval};

/// A virtual router's addresses.
pub(crate) const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// See [`FIRST`].
pub(crate) const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

/// pcap's link type of a packet from its IPv4 header on (`LINKTYPE_IPV4`).
pub(crate) const IPV4: u32 = 228;
/// pcap's link type of an Ethernet frame (`LINKTYPE_ETHERNET`).
pub(crate) const ETHERNET: u32 = 1;

/// The advertisement of the virtual router `id` at `priority`, every
/// second, for `addresses`.
#[must_use]
pub(crate) fn advertisement(id: u8, priority: u8, addresses: &[Ipv4Addr]) -> Advertisement {
    Advertisement {
        id,
        priority,
        interval: Interval::SECOND,
        addresses: addresses.to_vec(),
    }
}

/// What tshark says, in full, of the IPv4 `packet`.
#[must_use]
pub(crate) fn tshark(packet: &[u8]) -> String {
    dissected(IPV4, packet)
}

/// What tshark says, in full, of `bytes` of the pcap link type `link`,
/// handed it as a capture of one packet on its standard input.
#[must_use]
pub(crate) fn dissected(link: u32, bytes: &[u8]) -> String {
    let mut capture = Vec::new();
    // pcap's header (version 2.4, no zone, a snapshot of 64 KiB), then
    // one record at the epoch, whole.
    capture.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
    capture.extend_from_slice(&2u16.to_le_bytes());
    capture.extend_from_slice(&4u16.to_le_bytes());
    capture.extend_from_slice(&[0; 8]);
    capture.extend_from_slice(&65_535u32.to_le_bytes());
    capture.extend_from_slice(&link.to_le_bytes());
    let length = u32::try_from(bytes.len()).expect("a packet of the tests is short");
    capture.extend_from_slice(&[0; 8]);
    capture.extend_from_slice(&length.to_le_bytes());
    capture.extend_from_slice(&length.to_le_bytes());
    capture.extend_from_slice(bytes);
    let mut child = Command::new("tshark")
        .args([
            "-n",
            "-V",
            "-o",
            "vrrp.v3_checksum_as_in_v2:FALSE",
            "-o",
            "ip.check_checksum:TRUE",
            "-r",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("tshark runs: {}", atomos_journal::said(&error)));
    child
        .stdin
        .take()
        .expect("its standard input is a pipe")
        .write_all(&capture)
        .unwrap_or_else(|error| {
            panic!(
                "tshark is handed the capture: {}",
                atomos_journal::said(&error)
            )
        });
    let out = child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("tshark ends: {}", atomos_journal::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "tshark: {}{said}",
        String::from_utf8_lossy(&out.stderr)
    );
    said
}

/// The lab's shared link, its virtual address and the members' addresses
/// on it.
pub(crate) const VIRTUAL: Ipv4Addr = FIRST;
/// See [`VIRTUAL`].
pub(crate) const LAN_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
/// See [`VIRTUAL`].
pub(crate) const LAN_B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
/// A stranger's address on the shared link.
pub(crate) const STRANGER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 66);
/// The members' addresses on the link of their own.
pub(crate) const PAIR_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// See [`PAIR_A`].
pub(crate) const PAIR_B: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
/// The virtual router's id.
pub(crate) const ID: u8 = 10;
/// The shared link's place, and the link of the members' own.
pub(crate) const LAN: usize = 0;
/// See [`LAN`].
pub(crate) const PAIR: usize = 1;
/// Member a's priority, and b's.
pub(crate) const PRIORITY_A: u8 = 200;
/// See [`PRIORITY_A`].
pub(crate) const PRIORITY_B: u8 = 100;

/// Which member of the lab's pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Member {
    /// The primary, of the higher priority.
    A,
    /// The other.
    B,
}

/// The configuration of `member` of the lab's pair: one virtual router on
/// the shared link, and the link of their own as the second way where
/// `dedicated` says so.
#[must_use]
pub(crate) fn pair(member: Member, dedicated: bool) -> atomos_vrrp::router::Configuration {
    use atomos_vrrp::router::{Configuration, Group, Link, PREEMPTION_DELAY, Peer};
    let (own, peer) = match member {
        Member::A => ((PRIORITY_A, LAN_A, PAIR_A), (PRIORITY_B, LAN_B, PAIR_B)),
        Member::B => ((PRIORITY_B, LAN_B, PAIR_B), (PRIORITY_A, LAN_A, PAIR_A)),
    };
    let mut links = vec![Link { own: own.1 }];
    let mut addresses = vec![peer.1];
    if dedicated {
        links.push(Link { own: own.2 });
        addresses.push(peer.2);
    }
    Configuration {
        priority: own.0,
        interval: Interval::SECOND,
        preemption_delay: PREEMPTION_DELAY,
        links,
        peer: Peer {
            priority: peer.0,
            addresses,
        },
        groups: vec![Group {
            id: ID,
            link: LAN,
            addresses: vec![VIRTUAL],
        }],
        dedicated: dedicated.then_some(PAIR),
    }
}
