// SPDX-License-Identifier: Apache-2.0

//! An IPv4 packet (RFC 791 section 3.1): its header of twenty bytes and its
//! options, and the payload its total length says.
//!
//! The reader refuses only what no packet can be -- another version, a
//! header shorter than twenty bytes or than the bytes given, a total length
//! below the header's -- and reads the payload as far as the bytes go: a
//! packet a capture cut is read as far as it was kept, and says so
//! ([`Packet::whole`]). Bytes after the total length, an Ethernet frame's
//! padding, are not the packet's. Whether the header's checksum holds, and
//! whether the packet is a fragment, is the caller's to ask. Each field is
//! judged as soon as its bytes are there: the total length, in the twenty
//! fixed bytes, before options the bytes may not hold. The options are read
//! as their list lays them out ([`options`]).
//!
//! The writer writes the fields it is given, as they are: a header that
//! lies about its length, or whose checksum is wrong, is written as asked,
//! which a test that forges packets needs. A header made by [`Header::new`]
//! is one a stack sends -- its lengths the payload's, its checksum sealed.

use std::net::Ipv4Addr;

use crate::checksum::Sum;
use crate::options::{self as list, Options};

/// IPv4's version, which the first four bits of its header say.
pub const VERSION: u8 = 4;

/// The least header: twenty bytes, no options.
pub const LEAST_HEADER: usize = 20;

/// The most a packet carries behind a header without options: what the
/// sixteen bits of the total length leave.
pub const LARGEST_PAYLOAD: usize = 65_535 - LEAST_HEADER;

/// The flag Don't Fragment, in [`Header::fragment`].
pub const DONT_FRAGMENT: u16 = 0x4000;

/// The flag More Fragments, in [`Header::fragment`].
pub const MORE_FRAGMENTS: u16 = 0x2000;

/// The time to live a header made by [`Header::new`] carries: Linux's
/// default (`net.ipv4.ip_default_ttl`).
pub const TIME_TO_LIVE: u8 = 64;

/// An IPv4 header's fields, as the wire has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The version, four bits: [`VERSION`] in every header [`read`] takes;
    /// another written as given, for a test that forges one.
    pub version: u8,
    /// The header's length in words of four bytes, four bits: 5 without
    /// options.
    pub header_words: u8,
    /// The type of service: DSCP's six bits, and ECN's two (RFC 2474, RFC
    /// 3168).
    pub type_of_service: u8,
    /// The packet's length, header included.
    pub total_length: u16,
    /// The identification the fragments of one datagram share.
    pub identification: u16,
    /// The flags and the fragment offset, as the wire has them: the
    /// reserved bit, [`DONT_FRAGMENT`], [`MORE_FRAGMENTS`] and thirteen bits
    /// of offset in units of eight bytes.
    pub fragment: u16,
    /// The time to live.
    pub time_to_live: u8,
    /// The protocol of the payload ([`crate::protocol`]).
    pub protocol: u8,
    /// The header's checksum.
    pub checksum: u16,
    /// Where it comes from.
    pub source: Ipv4Addr,
    /// Where it goes.
    pub destination: Ipv4Addr,
}

atomos_error::error! {
    /// A payload longer than a packet carries behind a header without options,
    /// by its length.
    #[error("a payload of {0} bytes, where an IPv4 packet carries {LARGEST_PAYLOAD} at most")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Oversized(pub usize);
}

impl Header {
    /// The header a stack sends `payload_length` bytes of `protocol` from
    /// `source` to `destination` with: no options, the type of service
    /// nought, not to be fragmented and no identification (RFC 6864
    /// section 4.1: an atomic datagram's is not used), a time to live of
    /// [`TIME_TO_LIVE`], its lengths the payload's and its checksum sealed.
    ///
    /// # Errors
    ///
    /// [`Oversized`], for more than [`LARGEST_PAYLOAD`].
    pub fn new(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        payload_length: usize,
    ) -> Result<Self, Oversized> {
        let total_length =
            u16::try_from(LEAST_HEADER + payload_length).map_err(|_| Oversized(payload_length))?;
        Ok(Self {
            version: VERSION,
            header_words: 5,
            type_of_service: 0,
            total_length,
            identification: 0,
            fragment: DONT_FRAGMENT,
            time_to_live: TIME_TO_LIVE,
            protocol,
            checksum: 0,
            source,
            destination,
        }
        .sealed(&[]))
    }

    /// The header's length in bytes, as its field says.
    #[must_use]
    #[inline]
    pub fn length(&self) -> usize {
        usize::from(self.header_words & 0x0f) * 4
    }

    /// Whether more fragments of its datagram follow it.
    #[must_use]
    #[inline]
    pub fn more_fragments(&self) -> bool {
        self.fragment & MORE_FRAGMENTS != 0
    }

    /// Where its payload lies in its datagram, in units of eight bytes.
    #[must_use]
    #[inline]
    pub fn offset(&self) -> u16 {
        self.fragment & 0x1fff
    }

    /// Whether it is a fragment of a datagram: more follow it, or it does
    /// not begin the datagram.
    #[must_use]
    #[inline]
    pub fn is_fragment(&self) -> bool {
        self.more_fragments() || self.offset() != 0
    }

    /// Its twenty fixed bytes, as the wire has them.
    #[must_use]
    pub fn bytes(&self) -> [u8; LEAST_HEADER] {
        let Self {
            version,
            header_words,
            type_of_service,
            total_length,
            identification,
            fragment,
            time_to_live,
            protocol,
            checksum,
            source,
            destination,
        } = *self;
        let [total_high, total_low] = total_length.to_be_bytes();
        let [identification_high, identification_low] = identification.to_be_bytes();
        let [fragment_high, fragment_low] = fragment.to_be_bytes();
        let [checksum_high, checksum_low] = checksum.to_be_bytes();
        let fields = [
            ((version & 0x0f) << 4) | (header_words & 0x0f),
            type_of_service,
            total_high,
            total_low,
            identification_high,
            identification_low,
            fragment_high,
            fragment_low,
            time_to_live,
            protocol,
            checksum_high,
            checksum_low,
        ];
        let mut bytes = [0; LEAST_HEADER];
        let all = fields
            .into_iter()
            .chain(source.octets())
            .chain(destination.octets());
        for (place, byte) in bytes.iter_mut().zip(all) {
            *place = byte;
        }
        bytes
    }

    /// The header with the checksum that holds over it and `options`.
    #[must_use]
    pub fn sealed(self, options: &[u8]) -> Self {
        let unsealed = Self {
            checksum: 0,
            ..self
        };
        Self {
            checksum: Sum::of(&unsealed.bytes()).then(options).checksum(),
            ..self
        }
    }

    /// The packet of this header, `options` and `payload`, every field as
    /// it is.
    #[must_use]
    pub fn write(&self, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(LEAST_HEADER + options.len() + payload.len());
        packet.extend(self.bytes());
        packet.extend(options);
        packet.extend(payload);
        packet
    }
}

/// An IPv4 packet as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Its header.
    pub header: Header,
    /// Its options: the header's bytes after its twenty fixed ones.
    pub options: &'a [u8],
    /// What it carries, as far as the bytes read go and no further than
    /// its total length.
    pub payload: &'a [u8],
}

impl Packet<'_> {
    /// Whether the bytes held all its total length says.
    #[must_use]
    #[inline]
    pub fn whole(&self) -> bool {
        self.header.length() + self.payload.len() == usize::from(self.header.total_length)
    }

    /// Whether its header's checksum holds.
    #[must_use]
    pub fn checksum_holds(&self) -> bool {
        Sum::of(&self.header.bytes()).then(self.options).holds()
    }
}

atomos_error::error! {
    /// Why bytes are no IPv4 packet.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Fewer bytes than twenty, or than the header's length.
        #[error("{0} bytes are shorter than the IPv4 header")]
        Short(usize),
        /// Another version than 4.
        #[error("an IP packet of version {0}, not 4")]
        Version(u8),
        /// A header's length below twenty bytes.
        #[error("an IPv4 header of {0} bytes, shorter than 20")]
        HeaderLength(usize),
        /// A total length below the header's.
        #[error("an IPv4 packet of {total} bytes in all, shorter than its header of {header}")]
        TotalLength {
            /// The total length it says.
            total: usize,
            /// Its header's length.
            header: usize,
        },
    }
}

/// The IPv4 packet `bytes` begin with.
///
/// # Errors
///
/// [`Error`]: another version, a header too short or cut off, or a total
/// length below the header's.
#[inline]
pub fn read(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    let short = || Error::Short(bytes.len());
    // The first byte is judged as soon as it is there: a version or a
    // header length no IPv4 header has refuses the bytes however few.
    if let Some(first) = bytes.first() {
        if first >> 4 != VERSION {
            return Err(Error::Version(first >> 4));
        }
        let length = usize::from(first & 0x0f) * 4;
        if length < LEAST_HEADER {
            return Err(Error::HeaderLength(length));
        }
    }
    let (fixed, rest) = bytes
        .split_first_chunk::<LEAST_HEADER>()
        .ok_or_else(short)?;
    let [
        first,
        type_of_service,
        total_high,
        total_low,
        identification_high,
        identification_low,
        fragment_high,
        fragment_low,
        time_to_live,
        protocol,
        checksum_high,
        checksum_low,
        addresses @ ..,
    ] = *fixed;
    let [source @ .., _, _, _, _] = addresses;
    let [_, _, _, _, destination @ ..] = addresses;
    let header = Header {
        version: first >> 4,
        header_words: first & 0x0f,
        type_of_service,
        total_length: u16::from_be_bytes([total_high, total_low]),
        identification: u16::from_be_bytes([identification_high, identification_low]),
        fragment: u16::from_be_bytes([fragment_high, fragment_low]),
        time_to_live,
        protocol,
        checksum: u16::from_be_bytes([checksum_high, checksum_low]),
        source: Ipv4Addr::from(source),
        destination: Ipv4Addr::from(destination),
    };
    let length = header.length();
    let total = usize::from(header.total_length);
    if total < length {
        return Err(Error::TotalLength {
            total,
            header: length,
        });
    }
    let (options, rest) = rest
        .split_at_checked(length - LEAST_HEADER)
        .ok_or_else(short)?;
    let payload = rest.get(..total - length).unwrap_or(rest);
    Ok(Packet {
        header,
        options,
        payload,
    })
}

/// The options of `options`, a header's bytes after its twenty fixed ones
/// ([`Packet::options`]), each its type and the bytes after its type and
/// length -- none for a no-operation -- as far as the list can be read
/// (RFC 791 section 3.1): it ends at the end of the list, at the end of
/// the bytes, and at an option whose length is below two or runs past them,
/// which [`Options::malformed`] says.
#[must_use]
#[inline]
pub fn options(options: &[u8]) -> Options<'_> {
    list::read(options)
}
