// SPDX-License-Identifier: Apache-2.0

//! The IPv4 and UDP around a DHCP message where no stack wraps it: what a
//! client sends and hears on a packet socket before it has an address (RFC
//! 2131, section 4.1), from its IP header on -- the kernel adds and takes
//! away the link's (`SOCK_DGRAM`, packet(7)).
//!
//! The reader takes only what a stack would have delivered: IPv4 with a
//! header whose checksum holds, not a fragment (a DHCP message is sent
//! whole, and a reassembler is a parser of its own nobody needs), UDP whose
//! length agrees with the packet's and whose checksum holds where the sender
//! computed one (RFC 768: nought says it did not) and the kernel says it is
//! ready ([`Checksum`]). Bytes after the IP packet's length -- an Ethernet
//! frame's padding -- are not the packet's.
//!
//! The writer sends as n-dhcp4 and systemd-networkd send: no options, a time
//! to live of 64, DSCP's class selector 6 (network control, RFC 2474), and
//! UDP's checksum computed. It is total: what a datagram carries is a
//! [`Payload`], made only where it fits behind the headers -- by
//! [`Payload::new`], which refuses more, and by [`read`], whose total
//! length bounds what it reads -- so that no payload reaches a length the
//! headers cannot say (CONTRIBUTING §6, a writer of a wire format is total).

use std::net::{Ipv4Addr, SocketAddrV4};

/// IP's protocol number of UDP.
const UDP: u8 = 17;

/// The header's length without options, and UDP's.
const IP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// The most a datagram carries: what IPv4's total length, sixteen bits
/// (RFC 791, section 3.1), leaves behind a header without options and
/// UDP's.
pub const LARGEST_PAYLOAD: usize = 65_535 - IP_HEADER - UDP_HEADER;

/// The time to live of what the writer sends.
const TIME_TO_LIVE: u8 = 64;

/// DSCP's class selector 6, network control (RFC 2474), in the type of
/// service's byte.
const NETWORK_CONTROL: u8 = 0xc0;

/// Whether UDP's checksum is ready to be held to what a datagram carries.
///
/// A stack that sends a datagram with its checksum left to the card's
/// offload writes only the pseudo-header's sum into it; a virtual card --
/// a pair of virtual wire, a bridge's port of a machine's own containers --
/// never completes it, and a packet socket hears the frame as it was sent.
/// The kernel says so of each frame (`TP_STATUS_CSUMNOTREADY` in the
/// auxiliary data, packet(7)), and a client reads it as systemd-networkd
/// and dhcpcd do: the checksum held where it is ready, passed over where it
/// is not -- the kernel's own stack, which delivered such a datagram to a
/// socket of its own unverified, does no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    /// Complete: held to what the datagram carries.
    Ready,
    /// Not complete, as the kernel said of the frame, or the reader cannot
    /// know -- a packet socket read without the kernel's auxiliary data:
    /// passed over.
    NotReady,
}

/// An IPv4 UDP datagram's addresses and payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// Where it came from.
    pub source: SocketAddrV4,
    /// Where it goes.
    pub destination: SocketAddrV4,
    /// What it carries.
    pub payload: Payload<'a>,
}

/// What a datagram carries: [`LARGEST_PAYLOAD`] bytes at most, so that the
/// writer's lengths hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// The total length of the IPv4 packet the writer makes of them:
    /// the bytes behind a header without options and UDP's.
    total: u16,
}

/// A payload longer than a datagram carries, by its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a payload of {0} bytes, where an IPv4 UDP datagram carries {LARGEST_PAYLOAD} at most")]
pub struct Oversized(pub usize);

impl<'a> Payload<'a> {
    /// `bytes`, where a datagram carries them.
    ///
    /// # Errors
    ///
    /// [`Oversized`], for more than [`LARGEST_PAYLOAD`].
    pub fn new(bytes: &'a [u8]) -> Result<Self, Oversized> {
        // IPv4's total length is sixteen bits: the bound is the one the
        // header says.
        let total = u16::try_from(IP_HEADER + UDP_HEADER + bytes.len())
            .map_err(|_| Oversized(bytes.len()))?;
        Ok(Self { bytes, total })
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// Why bytes are no IPv4 UDP datagram a stack would deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its headers, or than its length says.
    #[error("{0} bytes are shorter than the IPv4 and UDP headers and the length they say")]
    Short(usize),
    /// Not IPv4, or a header length below the least.
    #[error("not an IPv4 header of 20 bytes or more")]
    Version,
    /// The header's checksum does not hold.
    #[error("the IPv4 header's checksum does not hold")]
    HeaderChecksum,
    /// A fragment.
    #[error("a fragment, which DHCP's messages never are")]
    Fragment,
    /// Not UDP.
    #[error("protocol {0}, not UDP (17)")]
    Protocol(u8),
    /// UDP's length disagrees with the packet's.
    #[error("UDP's length disagrees with the IPv4 packet's")]
    Length,
    /// UDP's checksum does not hold.
    #[error("UDP's checksum does not hold")]
    Checksum,
}

/// The datagram `input` holds, from its IPv4 header on, its UDP checksum
/// held to it as `checksum` says.
///
/// # Errors
///
/// Where it is none a stack would deliver: see [`Error`].
pub fn read(input: &[u8], checksum: Checksum) -> Result<Datagram<'_>, Error> {
    let first = *input.first().ok_or(Error::Short(input.len()))?;
    let header = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header < IP_HEADER {
        return Err(Error::Version);
    }
    if input.len() < header + UDP_HEADER {
        return Err(Error::Short(input.len()));
    }
    let total = usize::from(u16::from_be_bytes([input[2], input[3]]));
    if total < header + UDP_HEADER || total > input.len() {
        return Err(Error::Short(input.len()));
    }
    let packet = &input[..total];
    if sum(&packet[..header], 0) != 0xffff {
        return Err(Error::HeaderChecksum);
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    // More fragments (0x2000), or an offset: a fragment.
    if fragment & 0x3fff != 0 {
        return Err(Error::Fragment);
    }
    if packet[9] != UDP {
        return Err(Error::Protocol(packet[9]));
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let udp = &packet[header..];
    let length = u16::from_be_bytes([udp[4], udp[5]]);
    if usize::from(length) != udp.len() {
        return Err(Error::Length);
    }
    if checksum == Checksum::Ready
        && u16::from_be_bytes([udp[6], udp[7]]) != 0
        && sum(udp, pseudo_header(source, destination, udp.len())) != 0xffff
    {
        return Err(Error::Checksum);
    }
    Ok(Datagram {
        source: SocketAddrV4::new(source, u16::from_be_bytes([udp[0], udp[1]])),
        destination: SocketAddrV4::new(destination, u16::from_be_bytes([udp[2], udp[3]])),
        payload: Payload {
            bytes: &udp[UDP_HEADER..],
            // UDP's length is the packet's total less a header of 20 bytes
            // or more, so a header of 20 before it keeps the sum within
            // sixteen bits.
            total: length + 20,
        },
    })
}

impl Datagram<'_> {
    /// The datagram as an IPv4 packet, from its IP header on.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let Self {
            source,
            destination,
            payload,
        } = self;
        let total = payload.total;
        let mut packet = Vec::with_capacity(usize::from(total));
        packet.extend_from_slice(&[0x45, NETWORK_CONTROL]);
        packet.extend_from_slice(&total.to_be_bytes());
        // No identification, no fragment: Don't Fragment set (RFC 6864,
        // section 4.1: an atomic datagram's identification is not used).
        packet.extend_from_slice(&[0, 0, 0x40, 0, TIME_TO_LIVE, UDP, 0, 0]);
        packet.extend_from_slice(&source.ip().octets());
        packet.extend_from_slice(&destination.ip().octets());
        let checksum = !sum(&packet, 0);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        // The total is of a header of 20 bytes and UDP's 8 at least.
        let length = total - 20;
        packet.extend_from_slice(&source.port().to_be_bytes());
        packet.extend_from_slice(&destination.port().to_be_bytes());
        packet.extend_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(payload.bytes);
        let checksum = !sum(
            &packet[IP_HEADER..],
            pseudo_header(*source.ip(), *destination.ip(), usize::from(length)),
        );
        // A computed nought is sent as all ones (RFC 768).
        let checksum = if checksum == 0 { 0xffff } else { checksum };
        packet[IP_HEADER + 6..IP_HEADER + 8].copy_from_slice(&checksum.to_be_bytes());
        packet
    }
}

/// The sum of UDP's pseudo-header, in ones' complement, folded.
fn pseudo_header(source: Ipv4Addr, destination: Ipv4Addr, length: usize) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&source.octets());
    pseudo[4..8].copy_from_slice(&destination.octets());
    pseudo[9] = UDP;
    // UDP's length fits two bytes, which the reader and the writer hold.
    pseudo[10..].copy_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    sum(&pseudo, 0)
}

/// The Internet checksum's sum of `bytes` and `start` (RFC 1071): ones'
/// complement over sixteen-bit words, an odd last byte padded with nought.
fn sum(bytes: &[u8], start: u16) -> u16 {
    let mut total = u32::from(start);
    for pair in bytes.chunks(2) {
        // A chunk holds one byte at least.
        let word = u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]);
        total += u32::from(word);
        total = (total & 0xffff) + (total >> 16);
    }
    // Folded after every word, so it fits.
    u16::try_from(total).unwrap_or(u16::MAX)
}
