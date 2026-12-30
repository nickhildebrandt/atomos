// SPDX-License-Identifier: Apache-2.0

//! An IPv6 packet's fixed header (RFC 8200 section 3): its version, traffic
//! class and flow label, the payload's length, the next header, the hop
//! limit and the two addresses -- forty bytes -- and the payload its length
//! says, as far as the bytes go. The extension headers that may follow it
//! (RFC 8200 section 4; RFC 4302's authentication header) are the
//! payload's, read one at a time as the caller walks them ([`extension`]),
//! a hop-by-hop or destination options header's options too ([`options`]):
//! what their order, their number or a deprecated kind means is the
//! caller's.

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
    #[inline]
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
#[inline]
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

/// The next header of a hop-by-hop options header (RFC 8200 section 4.3).
pub const HOP_BY_HOP: u8 = 0;
/// The next header of a routing header (RFC 8200 section 4.4).
pub const ROUTING: u8 = 43;
/// The next header of a fragment header (RFC 8200 section 4.5).
pub const FRAGMENT: u8 = 44;
/// The next header of an authentication header (RFC 4302).
pub const AUTHENTICATION: u8 = 51;
/// The next header that says nothing follows (RFC 8200 section 4.7).
pub const NO_NEXT_HEADER: u8 = 59;
/// The next header of a destination options header (RFC 8200 section 4.6).
pub const DESTINATION_OPTIONS: u8 = 60;
/// The option that is a byte of padding alone (RFC 8200 section 4.2).
pub const PAD1: u8 = 0;

/// Whether `next_header` names an extension header [`extension`] reads:
/// hop-by-hop options, routing, fragment, authentication or destination
/// options.
#[must_use]
#[inline]
pub fn is_extension(next_header: u8) -> bool {
    matches!(
        next_header,
        HOP_BY_HOP | ROUTING | FRAGMENT | AUTHENTICATION | DESTINATION_OPTIONS
    )
}

/// An extension header as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    /// Its kind: the next header that named it.
    pub kind: u8,
    /// The next header it names: the protocol after it, or another
    /// extension header.
    pub next_header: u8,
    /// What follows its first two bytes -- the next header, and its length
    /// or, in a fragment header, a reserved byte --, as far as its length
    /// says.
    pub body: &'a [u8],
}

impl Extension<'_> {
    /// Its length in bytes, its first two included.
    #[must_use]
    #[inline]
    pub fn length(&self) -> usize {
        2 + self.body.len()
    }

    /// A routing header's routing type, the first byte of its body.
    #[must_use]
    #[inline]
    pub fn routing_type(&self) -> Option<u8> {
        match (self.kind, self.body.first()) {
            (ROUTING, Some(kind)) => Some(*kind),
            _ => None,
        }
    }

    /// A fragment header's fields.
    #[must_use]
    #[inline]
    pub fn fragment(&self) -> Option<Fragment> {
        let (FRAGMENT, Some([high, low, first, second, third, fourth])) =
            (self.kind, self.body.first_chunk::<6>().copied())
        else {
            return None;
        };
        let word = u16::from_be_bytes([high, low]);
        Some(Fragment {
            offset: word >> 3,
            more: word & 1 == 1,
            identification: u32::from_be_bytes([first, second, third, fourth]),
        })
    }
}

/// A fragment header's fields (RFC 8200 section 4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fragment {
    /// Where the fragment's data lies in its datagram's, in units of eight
    /// bytes: thirteen bits.
    pub offset: u16,
    /// Whether more fragments follow it (`M`).
    pub more: bool,
    /// The identification its datagram's fragments share.
    pub identification: u32,
}

/// Why bytes hold no extension header: beside the packet's [`Error`], the
/// condition of a header that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoExtension {
    /// A next header that names no extension header [`extension`] reads.
    #[error("next header {0} names no extension header")]
    Kind(u8),
    /// Fewer bytes than the header's length byte or than its length.
    #[error("{length} bytes are shorter than the extension header of next header {kind}")]
    Short {
        /// The header's kind.
        kind: u8,
        /// How many bytes there were.
        length: usize,
    },
}

/// The extension header of kind `kind` -- the next header that named it --
/// `bytes` begin with: a fragment header's eight bytes, an authentication
/// header's length in words of four bytes past its first two (RFC 4302
/// section 2.2), the others' in words of eight bytes past their first
/// (RFC 8200 section 4).
///
/// # Errors
///
/// [`NoExtension`]: a kind that is no extension header, or fewer bytes
/// than its length byte or its length.
#[inline]
pub fn extension(kind: u8, bytes: &[u8]) -> Result<Extension<'_>, NoExtension> {
    if !is_extension(kind) {
        return Err(NoExtension::Kind(kind));
    }
    let short = NoExtension::Short {
        kind,
        length: bytes.len(),
    };
    let (&[next_header, words], rest) = bytes.split_first_chunk::<2>().ok_or(short)?;
    let length = match kind {
        FRAGMENT => 8,
        AUTHENTICATION => (usize::from(words) + 2) * 4,
        _ => (usize::from(words) + 1) * 8,
    };
    let body = rest.get(..length - 2).ok_or(short)?;
    Ok(Extension {
        kind,
        next_header,
        body,
    })
}

/// The option that pads with its data's bytes, all nought (RFC 8200
/// section 4.2).
pub const PADN: u8 = 1;

impl Fragment {
    /// The fragment header of these fields naming `next_header`, its eight
    /// bytes as the wire has them: the next header, a reserved byte of
    /// nought, the offset's thirteen bits above two reserved bits and `M`,
    /// and the identification (RFC 8200 section 4.5).
    #[must_use]
    pub fn write(self, next_header: u8) -> [u8; 8] {
        let [high, low] = ((self.offset << 3) | u16::from(self.more)).to_be_bytes();
        let [first, second, third, fourth] = self.identification.to_be_bytes();
        [next_header, 0, high, low, first, second, third, fourth]
    }
}

/// The extension header of kind `kind` naming `next_header`, of length
/// counted in words of eight bytes -- a hop-by-hop options, routing or
/// destination options header (RFC 8200 sections 4.3, 4.4 and 4.6) --
/// with `body` after its first two bytes: padded with [`PAD1`] or
/// [`PADN`] to the next whole word where `kind` holds options, so that
/// what [`extension`] reads back is `body` and its padding.
#[must_use]
pub fn write_extension(kind: u8, next_header: u8, body: &[u8]) -> Vec<u8> {
    let mut header = vec![next_header, 0];
    header.extend_from_slice(body);
    let short = (8 - header.len() % 8) % 8;
    if matches!(kind, HOP_BY_HOP | DESTINATION_OPTIONS) {
        match short {
            0 => {}
            1 => header.push(PAD1),
            // At most seven: a PadN of six bytes of data at most.
            _ => {
                header.extend([PADN, u8::try_from(short - 2).unwrap_or(0)]);
                header.resize(header.len() + short - 2, 0);
            }
        }
    } else {
        header.resize(header.len() + short, 0);
    }
    // A header of at most 2,048 bytes says its words in one byte; a longer
    // body is written as it is, its length byte cut, for a test that forges
    // one.
    header[1] = u8::try_from(header.len() / 8 - 1).unwrap_or(u8::MAX);
    header
}

/// The options of a hop-by-hop or destination options header's body, each
/// its type and data -- none for [`PAD1`] -- as far as the body can be read
/// (RFC 8200 section 4.2).
#[derive(Debug, Clone)]
pub struct Options<'a> {
    /// What is left of the body.
    rest: &'a [u8],
    /// Whether the reading stopped at an option that runs past the body.
    malformed: bool,
}

impl Options<'_> {
    /// Whether the reading stopped at an option whose length byte is
    /// missing or whose data runs past the body, rather than at its end.
    /// Said once the options are read.
    #[must_use]
    #[inline]
    pub fn malformed(&self) -> bool {
        self.malformed
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&kind, after) = self.rest.split_first()?;
        if kind == PAD1 {
            self.rest = after;
            return Some((kind, &[]));
        }
        let read = after
            .split_first()
            .and_then(|(length, after)| after.split_at_checked(usize::from(*length)));
        let Some((data, rest)) = read else {
            self.rest = &[];
            self.malformed = true;
            return None;
        };
        self.rest = rest;
        Some((kind, data))
    }
}

/// The options of `body`, a hop-by-hop or destination options header's
/// ([`Extension::body`]).
#[must_use]
#[inline]
pub fn options(body: &[u8]) -> Options<'_> {
    Options {
        rest: body,
        malformed: false,
    }
}
