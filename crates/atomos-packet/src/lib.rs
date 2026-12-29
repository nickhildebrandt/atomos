// SPDX-License-Identifier: Apache-2.0

//! A packet on the wire, read and written once (decision 0440).
//!
//! - **The headers**, each a module of its own: Ethernet II and its IEEE
//!   802.1Q tag ([`ethernet`]), ARP for IPv4 over Ethernet ([`arp`]),
//!   IPv4 ([`ipv4`]) and IPv6's fixed header ([`ipv6`]), ICMP ([`icmp`]),
//!   UDP ([`udp`]) and TCP with its options ([`tcp`]). A reader refuses
//!   only what no such header can be and reads the rest as far as the
//!   bytes go, saying whether they held all its lengths say; a writer
//!   writes the fields it is given as they are -- a test that forges a
//!   lying length or a wrong checksum writes them so -- and `sealed`
//!   computes the checksum that holds.
//! - **The Internet checksum** ([`checksum`], RFC 1071), over a message in
//!   parts, with IPv4's and IPv6's pseudo-headers.
//! - **A frame walked** ([`frame`]) through its layers, every one as far
//!   as it can be read: what a capture's classification and a test's
//!   prober read off a wire.
//! - **Captures in pcap's format** ([`capture`]), read and written.
//!
//! A leaf with no input or output: the DHCP client and its conflict
//! detection, the PPPoE client, the provider simulator, the test daemon's
//! prober and forged frames and the classification of a run's captures
//! read and write a packet one way, and inherit nothing through it. PPPoE's own header and PPP are `atomos-pppoe`'s
//! (decision 0145), DHCP's messages `atomos-dhcp`'s (decision 0137); the
//! XDP program's reader in C stays apart by nature.
//!
//! A UDP datagram in an IPv4 packet in a frame, written and walked back:
//!
//! ```
//! use std::net::Ipv4Addr;
//!
//! use atomos_packet::checksum::ipv4_pseudo_header;
//! use atomos_packet::frame::{self, Network, Transport};
//! use atomos_packet::{ethernet, ipv4, protocol, udp};
//!
//! let (from, to) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
//! let data = b"hello";
//! let length = u16::try_from(udp::HEADER + data.len())?;
//! let datagram = udp::Header {
//!     source_port: 40_000,
//!     destination_port: 53,
//!     length,
//!     checksum: 0,
//! }
//! .sealed(ipv4_pseudo_header(from, to, protocol::UDP, length), data)
//! .write(data);
//! let packet = ipv4::Header::new(from, to, protocol::UDP, datagram.len())?.write(&[], &datagram);
//! let bytes = ethernet::write(ethernet::BROADCAST, [0x02, 0, 0, 0, 0, 1], ethernet::IPV4, &packet);
//!
//! let walked = frame::walk(&bytes).ok_or("no frame")?;
//! let Network::Ipv4(packet, Transport::Udp(datagram)) = walked.network else {
//!     return Err("no UDP datagram in IPv4".into());
//! };
//! assert!(packet.checksum_holds() && packet.whole());
//! assert!(datagram.checksum_holds(ipv4_pseudo_header(from, to, protocol::UDP, length)));
//! assert_eq!((datagram.header.destination_port, datagram.data), (53, &data[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod arp;
pub mod capture;
pub mod checksum;
pub mod ethernet;
pub mod frame;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
pub mod tcp;
pub mod udp;

/// The protocols an IPv4 packet carries and an IPv6 header names next, by
/// IANA's Assigned Internet Protocol Numbers.
pub mod protocol {
    /// ICMP (RFC 792).
    pub const ICMP: u8 = 1;
    /// TCP (RFC 9293).
    pub const TCP: u8 = 6;
    /// UDP (RFC 768).
    pub const UDP: u8 = 17;
    /// `ICMPv6` (RFC 4443).
    pub const ICMPV6: u8 = 58;
}
