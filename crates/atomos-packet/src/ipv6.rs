// SPDX-License-Identifier: Apache-2.0

//! An IPv6 packet's fixed header (RFC 8200 section 3): its version, traffic
//! class and flow label, the payload's length, the next header, the hop
//! limit and the two addresses -- forty bytes -- and the payload its length
//! says, as far as the bytes go. Extension headers are the payload's: a
//! reader that walks them is the caller's.

use std::net::Ipv6Addr;

/// IPv6's version, which the first four bits of its header say.
pub const VERSION: u8 = 6;

/// The fixed header's length.
pub const HEADER: usize = 40;

/// An IPv6 fixed header's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The version, four bits: [`VERSION`] in every header [`read`] takes;
    /// another written as given, for a test that forges one.
    pub version: u8,
    /// The traffic class: DSCP's six bits, and ECN's two.
    pub traffic_class: u8,
    /// The flow label, twenty bits.
    pub flow_label: u32,
    /// The payload's length: what follows the fixed header.
    pub payload_length: u16,
    /// The next header: the payload's protocol or its first extension
    /// header ([`crate::protocol`]).
    pub next_header: u8,
    /// The hop limit.
    pub hop_limit: u8,
    /// Where it comes from.
    pub source: Ipv6Addr,
    /// Where it goes.
    pub destination: Ipv6Addr,
}

impl Header {
    /// Its forty bytes, as the wire has them: each field cut to its bits.
    #[must_use]
    pub fn bytes(&self) -> [u8; HEADER] {
        let word = (u32::from(self.version & 0x0f) << 28)
            | (u32::from(self.traffic_class) << 20)
            | (self.flow_label & 0x000f_ffff);
        let mut bytes = [0; HEADER];
        let (first, rest) = bytes.split_at_mut(4);
        first.copy_from_slice(&word.to_be_bytes());
        let (length, rest) = rest.split_at_mut(2);
        length.copy_from_slice(&self.payload_length.to_be_bytes());
        let (limits, addresses) = rest.split_at_mut(2);
        limits.copy_from_slice(&[self.next_header, self.hop_limit]);
        let (source, destination) = addresses.split_at_mut(16);
        source.copy_from_slice(&self.source.octets());
        destination.copy_from_slice(&self.destination.octets());
        bytes
    }

    /// The packet of this header and `payload`, every field as it is. Its
    /// carrier is the block ipv6firewall2 (coretech-r32), whose
    /// `atomos-modules` test `tests/ipv6.rs` writes IPv6's header by hand
    /// and moves onto this one, whichever of the two lands second; until
    /// then the leaf's own tests are its users.
    #[must_use]
    pub fn write(&self, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(HEADER + payload.len());
        packet.extend(self.bytes());
        packet.extend(payload);
        packet
    }
}

/// An IPv6 packet as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Its fixed header.
    pub header: Header,
    /// What follows it, as far as the bytes go and no further than its
    /// payload length.
    pub payload: &'a [u8],
}

impl Packet<'_> {
    /// Whether the bytes held all its payload length says.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.payload.len() == usize::from(self.header.payload_length)
    }
}

/// Why bytes are no IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer bytes than the fixed header.
    #[error("{0} bytes are shorter than IPv6's header of 40")]
    Short(usize),
    /// Another version than 6.
    #[error("an IP packet of version {0}, not 6")]
    Version(u8),
}

/// The IPv6 packet `bytes` begin with.
///
/// # Errors
///
/// [`Error`]: fewer bytes than the fixed header, or another version.
pub fn read(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    let short = || Error::Short(bytes.len());
    let (word, rest) = bytes.split_first_chunk::<4>().ok_or_else(short)?;
    let version = word[0] >> 4;
    if version != VERSION {
        return Err(Error::Version(version));
    }
    let word = u32::from_be_bytes(*word);
    let (length, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
    let (&[next_header, hop_limit], rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
    let (source, rest) = rest.split_first_chunk::<16>().ok_or_else(short)?;
    let (destination, rest) = rest.split_first_chunk::<16>().ok_or_else(short)?;
    let payload_length = u16::from_be_bytes(*length);
    let [_, _, _, traffic_class] = (word >> 20).to_be_bytes();
    Ok(Packet {
        header: Header {
            version,
            traffic_class,
            flow_label: word & 0x000f_ffff,
            payload_length,
            next_header,
            hop_limit,
            source: Ipv6Addr::from(*source),
            destination: Ipv6Addr::from(*destination),
        },
        payload: rest.get(..usize::from(payload_length)).unwrap_or(rest),
    })
}
