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
//!
//! The headers, their fields and both checksums are read and written by
//! `atomos-packet`, the one reader and writer of a packet's headers
//! (decision 0440); what a stack delivers and what a client sends is this
//! module's.

use std::net::SocketAddrV4;

use atomos_packet::checksum::ipv4_pseudo_header;
use atomos_packet::{ipv4, protocol, udp};

/// The header's length without options, and UDP's.
const IP_HEADER: usize = ipv4::LEAST_HEADER;
const UDP_HEADER: usize = udp::HEADER;

/// The most a datagram carries: what IPv4's total length, sixteen bits
/// (RFC 791, section 3.1), leaves behind a header without options and
/// UDP's.
pub const LARGEST_PAYLOAD: usize = 65_535 - IP_HEADER - UDP_HEADER;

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

atomos_error::error! {
    /// A payload longer than a datagram carries, by its length.
    #[error("a payload of {0} bytes, where an IPv4 UDP datagram carries {LARGEST_PAYLOAD} at most")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Oversized(pub usize);
}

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

atomos_error::error! {
    /// Why bytes are no IPv4 UDP datagram a stack would deliver.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}

/// The datagram `input` holds, from its IPv4 header on, its UDP checksum
/// held to it as `checksum` says.
///
/// # Errors
///
/// Where it is none a stack would deliver: see [`Error`].
pub fn read(input: &[u8], checksum: Checksum) -> Result<Datagram<'_>, Error> {
    let short = Error::Short(input.len());
    let packet = ipv4::read(input).map_err(|refused| match refused {
        ipv4::Error::Version(_) | ipv4::Error::HeaderLength(_) => Error::Version,
        ipv4::Error::Short(_) | ipv4::Error::TotalLength { .. } => short,
    })?;
    if !packet.whole() || packet.payload.len() < UDP_HEADER {
        return Err(short);
    }
    if !packet.checksum_holds() {
        return Err(Error::HeaderChecksum);
    }
    let header = packet.header;
    if header.is_fragment() {
        return Err(Error::Fragment);
    }
    if header.protocol != protocol::UDP {
        return Err(Error::Protocol(header.protocol));
    }
    let read = udp::read(packet.payload).map_err(|_| Error::Length)?;
    let length = read.header.length;
    if usize::from(length) != packet.payload.len() {
        return Err(Error::Length);
    }
    if checksum == Checksum::Ready
        && read.header.checksum != 0
        && !read.checksum_holds(ipv4_pseudo_header(
            header.source,
            header.destination,
            protocol::UDP,
            length,
        ))
    {
        return Err(Error::Checksum);
    }
    Ok(Datagram {
        source: SocketAddrV4::new(header.source, read.header.source_port),
        destination: SocketAddrV4::new(header.destination, read.header.destination_port),
        payload: Payload {
            bytes: read.data,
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
        // The total is of a header of 20 bytes and UDP's 8 at least.
        let length = payload.total - 20;
        let datagram = udp::Header {
            source_port: source.port(),
            destination_port: destination.port(),
            length,
            checksum: 0,
        }
        .sealed(
            ipv4_pseudo_header(*source.ip(), *destination.ip(), protocol::UDP, length),
            payload.bytes,
        )
        .write(payload.bytes);
        ipv4::Header {
            version: ipv4::VERSION,
            header_words: 5,
            type_of_service: NETWORK_CONTROL,
            total_length: payload.total,
            // No identification, no fragment: Don't Fragment set (RFC 6864,
            // section 4.1: an atomic datagram's identification is not used).
            identification: 0,
            fragment: ipv4::DONT_FRAGMENT,
            time_to_live: ipv4::TIME_TO_LIVE,
            protocol: protocol::UDP,
            checksum: 0,
            source: *source.ip(),
            destination: *destination.ip(),
        }
        .sealed(&[])
        .write(&[], &datagram)
    }
}
