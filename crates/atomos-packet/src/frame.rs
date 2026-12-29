// SPDX-License-Identifier: Apache-2.0

//! One Ethernet frame walked through its layers, as far as they can be
//! read: its addresses, its IEEE 802.1Q tag, and what it carries -- ARP, an
//! IPv4 or an IPv6 packet and the ICMP message, UDP datagram or TCP segment
//! in it -- or the payload of any other type, which the caller walks on
//! (PPPoE's session stage is `atomos-pppoe`'s, and the IPv4 packet it
//! carries is walked here again by [`ipv4()`]).
//!
//! A frame is anybody's on the wire, and a capture may have kept only its
//! first bytes: every layer is read as far as its bytes go, a packet whose
//! transport cannot be read says so ([`Transport::Unread`]) beside the
//! header that was, and no input stops the walk but one shorter than the
//! frame's header.

use crate::ethernet::{self, Address, Tag};
use crate::{arp, icmp, ipv4, ipv6, protocol, tcp, udp};

/// A frame, walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Where it was sent.
    pub destination: Address,
    /// Who sent it.
    pub source: Address,
    /// Its IEEE 802.1Q tag, where it has one.
    pub tag: Option<Tag>,
    /// The type of what it carries, behind the tag where it has one -- the
    /// tag's own for a tag cut short.
    pub ethertype: u16,
    /// What it carries.
    pub network: Network<'a>,
}

/// What a frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network<'a> {
    /// ARP for IPv4 over Ethernet.
    Arp(arp::Packet),
    /// An IPv4 packet and what it carries.
    Ipv4(ipv4::Packet<'a>, Transport<'a>),
    /// An IPv6 packet and what follows its fixed header.
    Ipv6(ipv6::Packet<'a>, Transport<'a>),
    /// A tag, ARP, IPv4 or IPv6 by its type, whose header cannot be read.
    Unread,
    /// The payload of any other type, padding included.
    Other(&'a [u8]),
}

/// What an IP packet carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport<'a> {
    /// A TCP segment.
    Tcp(tcp::Segment<'a>),
    /// A UDP datagram.
    Udp(udp::Datagram<'a>),
    /// An ICMP message.
    Icmp(icmp::Message<'a>),
    /// A fragment that does not begin its datagram: what its transport's
    /// header says is in the first (RFC 791 section 3.2).
    Fragment,
    /// A protocol read here, by its number, whose header cannot be read.
    Unread(u8),
    /// Any other protocol, by its number -- an IPv6 extension header's
    /// among them.
    Other(u8),
}

/// The frame `bytes` are, walked; none where they are shorter than its
/// header.
#[must_use]
pub fn walk(bytes: &[u8]) -> Option<Frame<'_>> {
    let frame = ethernet::read(bytes).ok()?;
    let Ok((tag, inner)) = ethernet::untag(frame) else {
        return Some(Frame {
            destination: frame.destination,
            source: frame.source,
            tag: None,
            ethertype: frame.ethertype,
            network: Network::Unread,
        });
    };
    Some(Frame {
        destination: frame.destination,
        source: frame.source,
        tag,
        ethertype: inner.ethertype,
        network: network(inner.ethertype, inner.payload),
    })
}

/// What a payload of `ethertype` carries.
#[must_use]
pub fn network(ethertype: u16, payload: &[u8]) -> Network<'_> {
    match ethertype {
        ethernet::ARP => arp::read(payload).map_or(Network::Unread, Network::Arp),
        ethernet::IPV4 => ipv4(payload),
        ethernet::IPV6 => ipv6::read(payload).map_or(Network::Unread, |packet| {
            let carried = transport(packet.header.next_header, protocol::ICMPV6, packet.payload);
            Network::Ipv6(packet, carried)
        }),
        _ => Network::Other(payload),
    }
}

/// The IPv4 packet `bytes` begin with, and what it carries.
#[must_use]
pub fn ipv4(bytes: &[u8]) -> Network<'_> {
    ipv4::read(bytes).map_or(Network::Unread, |packet| {
        let carried = if packet.header.offset() == 0 {
            transport(packet.header.protocol, protocol::ICMP, packet.payload)
        } else {
            Transport::Fragment
        };
        Network::Ipv4(packet, carried)
    })
}

/// What `payload` of `protocol` is, where the network's ICMP is the
/// protocol `icmp`: ICMP's in IPv4, `ICMPv6`'s in IPv6.
fn transport(protocol: u8, icmp: u8, payload: &[u8]) -> Transport<'_> {
    let unread = Transport::Unread(protocol);
    match protocol {
        protocol::TCP => tcp::read(payload).map_or(unread, Transport::Tcp),
        protocol::UDP => udp::read(payload).map_or(unread, Transport::Udp),
        ours if ours == icmp => icmp::read(payload).map_or(unread, Transport::Icmp),
        other => Transport::Other(other),
    }
}
