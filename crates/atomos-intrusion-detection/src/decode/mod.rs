// SPDX-License-Identifier: Apache-2.0

//! A frame read from Ethernet down to its transport: the tags of IEEE
//! 802.1Q and 802.1ad, IPv4 with its options (RFC 791) and IPv6 with its
//! extension headers (RFC 8200), then TCP with its options (RFC 9293,
//! RFC 7323, RFC 2018), UDP (RFC 768), ICMP (RFC 792) and ICMP for IPv6
//! (RFC 4443) -- every field borrowed from the frame, nothing copied.
//!
//! **Every length is checked, and nothing panics.** A reader of a copy of
//! hostile traffic is handed frames no endpoint would send; it reads each
//! as far as it can be read and says the rest by [`DecodeEvent`]s: a layer
//! that cannot be read at all stops the frame at the layer above it, a
//! field that is odd but readable (a checksum that does not add up, an
//! unknown option, a deprecated routing header) is read as a target would
//! read it and said. A fragment stops at its network layer: its transport
//! is read once the defragmenter has joined its datagram
//! ([`datagram`] reads the joined bytes).
//!
//! The kernel takes the outer tag off a frame where the card can, and says
//! it beside the frame ([`atomos_syscall::net::packet::Tag`]); [`read`]
//! puts it back in front of the tags the frame still carries, so that a
//! frame says the same virtual networks whatever the card did.

mod ipv4;
mod ipv6;
mod transport;

use std::net::IpAddr;

use atomos_syscall::net::packet::Tag;

use crate::event::{DecodeEvent, Events};

pub(crate) use ipv6::transport_at;
pub use transport::{Icmp, SelectiveAcknowledgments, Tcp, TcpFlags, TcpOptions, Timestamp, Udp};

/// The Ethernet type of IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// The Ethernet type of IPv6.
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
/// The Ethernet type of an 802.1Q tag.
const ETHERTYPE_VLAN: u16 = 0x8100;
/// The Ethernet type of an 802.1ad (`QinQ`) outer tag.
const ETHERTYPE_QINQ: u16 = 0x88a8;
/// The most tags a frame is read through, Suricata 8's three
/// (`VLAN_MAX_LAYERS`), so that its `vlan.too_many_layers` is said of the
/// frames Suricata says it of: an outer, an inner, and one more.
pub const MOST_TAGS: usize = 3;

/// The virtual networks a frame came on, outer first: at most
/// [`MOST_TAGS`] twelve-bit numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Tags {
    ids: [u16; MOST_TAGS],
    count: u8,
}

impl Tags {
    /// No tag.
    pub const NONE: Self = Self {
        ids: [0; MOST_TAGS],
        count: 0,
    };

    /// The networks' numbers, outer first.
    #[must_use]
    pub fn ids(&self) -> &[u16] {
        &self.ids[..usize::from(self.count)]
    }

    /// The set with `id` added inside the others; `false` where it holds
    /// [`MOST_TAGS`] already.
    fn push(&mut self, id: u16) -> bool {
        let Some(slot) = self.ids.get_mut(usize::from(self.count)) else {
            return false;
        };
        *slot = id & 0x0fff;
        self.count += 1;
        true
    }
}

/// An IP packet's family, as the version its header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// A fragment of an IP datagram: what joins it to the others of its
/// datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fragment {
    /// The datagram's identification: IPv4's sixteen bits, IPv6's
    /// thirty-two.
    pub identification: u32,
    /// Where the fragment's data begins in the datagram's, in bytes.
    pub offset: u16,
    /// Whether more fragments follow it (`MF`, IPv6's `M`).
    pub more: bool,
    /// The protocol the datagram's data is of: IPv4's protocol, or the
    /// next header IPv6's fragment header names.
    pub protocol: u8,
    /// Where in [`Ip::header`] the byte lies that names the fragment
    /// header (IPv6), to be set to [`Fragment::protocol`] in the joined
    /// datagram; IPv4's protocol byte.
    pub protocol_at: u16,
}

/// An IP packet's network layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip<'a> {
    /// IPv4 or IPv6.
    pub family: Family,
    /// Its source.
    pub source: IpAddr,
    /// Its destination.
    pub destination: IpAddr,
    /// The protocol of what it carries: past IPv6's extension headers.
    pub protocol: u8,
    /// Its time to live, or IPv6's hop limit.
    pub hop_limit: u8,
    /// Its header: IPv4's with its options; IPv6's fixed header and the
    /// extension headers before a fragment header or the transport (a
    /// fragment's unfragmentable part).
    pub header: &'a [u8],
    /// What it carries past its headers: the transport's bytes, or a
    /// fragment's data. Bounded by the packet's own length, never the
    /// frame's padding.
    pub payload: &'a [u8],
    /// Where it is a fragment, what joins it to its datagram.
    pub fragment: Option<Fragment>,
}

/// A packet's transport layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport<'a> {
    /// None read: no IP packet, a fragment, an unreadable header, or IPv6's
    /// "no next header".
    None,
    /// TCP.
    Tcp(Tcp<'a>),
    /// UDP.
    Udp(Udp<'a>),
    /// ICMP or ICMP for IPv6.
    Icmp(Icmp<'a>),
    /// Another protocol, its bytes unread.
    Other(&'a [u8]),
}

/// A frame read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The virtual networks it came on.
    pub tags: Tags,
    /// The Ethernet type past its tags; nought where the frame is too short.
    pub ethertype: u16,
    /// Its IP packet, where it holds one that reads.
    pub ip: Option<Ip<'a>>,
    /// Its transport.
    pub transport: Transport<'a>,
    /// What was odd in it.
    pub events: Events,
}

/// Reads a big-endian `u16` at `at`, where the bytes hold one.
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk::<2>)
        .map(|pair| u16::from_be_bytes(*pair))
}

/// Reads a big-endian `u32` at `at`, where the bytes hold one.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk::<4>)
        .map(|word| u32::from_be_bytes(*word))
}

/// The frame `frame`, received with the tag `tag` the kernel took off it,
/// read as far as it reads.
#[must_use]
pub fn read(frame: &[u8], tag: Option<Tag>) -> Packet<'_> {
    let mut packet = Packet {
        tags: Tags::NONE,
        ethertype: 0,
        ip: None,
        transport: Transport::None,
        events: Events::NONE,
    };
    if let Some(tag) = tag {
        packet.tags.push(tag.network());
    }
    let Some(mut ethertype) = u16_at(frame, 12) else {
        packet.events.insert(DecodeEvent::EthernetTooSmall);
        return packet;
    };
    let mut at = 14;
    while ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ {
        let (Some(control), Some(inner)) = (u16_at(frame, at), u16_at(frame, at + 2)) else {
            packet.events.insert(DecodeEvent::VlanHeaderTooSmall);
            packet.ethertype = ethertype;
            return packet;
        };
        if !packet.tags.push(control) {
            packet.events.insert(DecodeEvent::VlanTooManyLayers);
            packet.ethertype = ethertype;
            return packet;
        }
        ethertype = inner;
        at += 4;
    }
    packet.ethertype = ethertype;
    let rest = frame.get(at..).unwrap_or_default();
    let family = match ethertype {
        ETHERTYPE_IPV4 => Family::V4,
        ETHERTYPE_IPV6 => Family::V6,
        _ => return packet,
    };
    let (ip, transport) = datagram(rest, family, &mut packet.events);
    packet.ip = ip;
    packet.transport = transport;
    packet
}

/// The IP packet `bytes` of `version` -- a frame's network layer, or a
/// datagram the defragmenter joined --, and its transport where it is no
/// fragment; what was odd added to `events`.
pub fn datagram<'a>(
    bytes: &'a [u8],
    family: Family,
    events: &mut Events,
) -> (Option<Ip<'a>>, Transport<'a>) {
    let ip = match family {
        Family::V4 => ipv4::read(bytes, events),
        Family::V6 => ipv6::read(bytes, events),
    };
    let transport = match ip {
        Some(ip) if ip.fragment.is_none() => transport::read(&ip, events),
        _ => Transport::None,
    };
    (ip, transport)
}

/// The Internet checksum (RFC 1071) of `bytes`: the ones' complement of
/// the ones' complement sum of its 16-bit words, an odd last byte padded
/// with nought.
#[must_use]
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let (words, last) = bytes.as_chunks::<2>();
    let mut sum: u64 = words
        .iter()
        .map(|word| u64::from(u16::from_be_bytes(*word)))
        .sum();
    if let Some(byte) = last.first() {
        sum += u64::from(*byte) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests;
