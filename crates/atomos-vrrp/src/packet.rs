// SPDX-License-Identifier: Apache-2.0

//! The IPv4 packet an advertisement arrives in, as a raw socket of VRRP's
//! protocol hears it: from the IP header on (raw(7)).
//!
//! The reader takes what RFC 9568's receiver may take of the packet
//! (section 7.1): IPv4, its header's checksum holding, not a fragment (an
//! advertisement is a few dozen bytes, sent whole, and a reassembler would
//! be a parser of its own), protocol 112, a time to live of exactly 255 --
//! so that it was sent on the link it arrived on, as nothing a router
//! forwards keeps that --, sent to VRRP's group and from an address a
//! member can have, never a group's, the broadcast or nought's. Bytes after
//! the packet's length are not the packet's. Then the advertisement it
//! carries ([`crate::advertisement::read`]).
//!
//! The writer writes what the kernel sends for a raw socket of protocol
//! 112 told the time to live and the group: a header of twenty bytes with
//! Don't Fragment, DSCP's class selector 6 (network control, RFC 2474) and
//! the time to live 255, to the group -- a stranger's packet, made whole,
//! for the tests and the fuzzer; a member's engine hands the kernel the
//! advertisement alone ([`crate::advertisement::Advertisement::bytes`]).

use std::net::Ipv4Addr;

use crate::advertisement::{self, Advertisement, GROUP, PROTOCOL, TIME_TO_LIVE, sum};

/// The header's length without options.
const HEADER: usize = 20;

/// DSCP's class selector 6, network control (RFC 2474), in the type of
/// service's byte.
const NETWORK_CONTROL: u8 = 0xc0;

/// What a member hears: who sent which advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// The sender's address, which section 6.4 compares a tie by.
    pub source: Ipv4Addr,
    /// The advertisement.
    pub advertisement: Advertisement,
}

/// Why bytes are no packet a member may take an advertisement from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its header, or than its length says.
    #[error("{0} bytes are shorter than the IPv4 header and the length it says")]
    Short(usize),
    /// Not IPv4, or a header length below the least.
    #[error("not an IPv4 header of 20 bytes or more")]
    Version,
    /// The header's checksum does not hold.
    #[error("the IPv4 header's checksum does not hold")]
    HeaderChecksum,
    /// A fragment.
    #[error("a fragment, which an advertisement never is")]
    Fragment,
    /// Not VRRP.
    #[error("protocol {0}, not VRRP (112)")]
    Protocol(u8),
    /// A time to live other than 255: sent from beyond the link, or not as
    /// VRRP sends.
    #[error("a time to live of {0}, where VRRP's is 255 (RFC 9568, section 7.1)")]
    TimeToLive(u8),
    /// Sent elsewhere than to VRRP's group.
    #[error("sent to {0}, not to VRRP's group 224.0.0.18")]
    Destination(Ipv4Addr),
    /// From an address no member can have.
    #[error("sent from {0}, which no member can have")]
    Source(Ipv4Addr),
    /// The advertisement it carries is refused.
    #[error("its advertisement is refused")]
    Advertisement(#[from] advertisement::Error),
}

/// What the packet `input` carries, from its IPv4 header on.
///
/// # Errors
///
/// Where it is none a member may take: see [`Error`].
pub fn read(input: &[u8]) -> Result<Heard, Error> {
    let first = *input.first().ok_or(Error::Short(input.len()))?;
    let header = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header < HEADER {
        return Err(Error::Version);
    }
    if input.len() < header {
        return Err(Error::Short(input.len()));
    }
    let total = usize::from(u16::from_be_bytes([input[2], input[3]]));
    if total < header || total > input.len() {
        return Err(Error::Short(input.len()));
    }
    let packet = &input[..total];
    if sum(&packet[..header], 0) != 0xffff {
        return Err(Error::HeaderChecksum);
    }
    // More fragments (0x2000), or an offset: a fragment.
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return Err(Error::Fragment);
    }
    if packet[9] != PROTOCOL {
        return Err(Error::Protocol(packet[9]));
    }
    if packet[8] != TIME_TO_LIVE {
        return Err(Error::TimeToLive(packet[8]));
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if destination != GROUP {
        return Err(Error::Destination(destination));
    }
    if source.is_unspecified()
        || source.is_multicast()
        || source.is_broadcast()
        || source.is_loopback()
    {
        return Err(Error::Source(source));
    }
    Ok(Heard {
        source,
        advertisement: advertisement::read(&packet[header..], source, destination)?,
    })
}

/// `advertisement` from `source`, as the kernel sends it to VRRP's group:
/// the IPv4 packet whole.
#[must_use]
pub fn bytes(source: Ipv4Addr, advertisement: &Advertisement) -> Vec<u8> {
    let message = advertisement.bytes(source, GROUP);
    // A message is at most 8 bytes and 255 addresses, well within IPv4's.
    let total = u16::try_from(HEADER + message.len()).unwrap_or(u16::MAX);
    let mut packet = Vec::with_capacity(usize::from(total));
    packet.extend_from_slice(&[0x45, NETWORK_CONTROL]);
    packet.extend_from_slice(&total.to_be_bytes());
    // No identification, no fragment: Don't Fragment set (RFC 6864, section
    // 4.1: an atomic datagram's identification is not used).
    packet.extend_from_slice(&[0, 0, 0x40, 0, TIME_TO_LIVE, PROTOCOL, 0, 0]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&GROUP.octets());
    let checksum = !sum(&packet, 0);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(&message);
    packet
}
