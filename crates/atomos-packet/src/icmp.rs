// SPDX-License-Identifier: Apache-2.0

//! An ICMP message's header (RFC 792; `ICMPv6`'s has the same form, RFC 4443
//! section 2.1): its type, its code, its checksum, and four bytes whose
//! meaning the type gives -- an echo's identifier and sequence number among
//! them -- then the message's body.

use crate::checksum::Sum;

/// The header's length.
pub const HEADER: usize = 8;

/// The type of an echo reply (RFC 792).
pub const ECHO_REPLY: u8 = 0;

/// The type of an echo request (RFC 792).
pub const ECHO_REQUEST: u8 = 8;

/// An ICMP header's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The message's type.
    pub kind: u8,
    /// Its code.
    pub code: u8,
    /// The checksum over the message.
    pub checksum: u16,
    /// The four bytes the type gives a meaning to.
    pub rest: [u8; 4],
}

impl Header {
    /// An echo's identifier, which its reply carries back: the first two of
    /// [`Header::rest`].
    #[must_use]
    pub fn identifier(&self) -> u16 {
        let [high, low, _, _] = self.rest;
        u16::from_be_bytes([high, low])
    }

    /// Its eight bytes, as the wire has them.
    #[must_use]
    pub fn bytes(&self) -> [u8; HEADER] {
        let [high, low] = self.checksum.to_be_bytes();
        let mut bytes = [self.kind, self.code, high, low, 0, 0, 0, 0];
        let [_, _, _, _, rest @ ..] = &mut bytes;
        *rest = self.rest;
        bytes
    }

    /// The header with the checksum that holds over itself and `body`, an
    /// ICMP message's (RFC 792: over the message alone, no pseudo-header).
    #[must_use]
    pub fn sealed(self, body: &[u8]) -> Self {
        self.sealed_over(Sum::NOTHING, body)
    }

    /// The header with the checksum that holds over `pseudo_header`, the
    /// network's pseudo-header summed, itself and `body`: an `ICMPv6`
    /// message's over IPv6's pseudo-header (RFC 4443 section 2.3).
    #[must_use]
    pub fn sealed_over(self, pseudo_header: Sum, body: &[u8]) -> Self {
        let unsealed = Self {
            checksum: 0,
            ..self
        };
        Self {
            checksum: pseudo_header.then(&unsealed.bytes()).then(body).checksum(),
            ..self
        }
    }

    /// The message of this header and `body`, every field as it is.
    #[must_use]
    pub fn write(&self, body: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(HEADER + body.len());
        message.extend(self.bytes());
        message.extend(body);
        message
    }
}

/// An ICMP message as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    /// Its header.
    pub header: Header,
    /// What follows the header.
    pub body: &'a [u8],
}

impl Message<'_> {
    /// Whether its checksum holds over `pseudo_header`, the network's
    /// pseudo-header summed -- [`Sum::NOTHING`] for ICMP's, IPv6's for
    /// `ICMPv6`'s.
    #[must_use]
    pub fn checksum_holds(&self, pseudo_header: Sum) -> bool {
        pseudo_header
            .then(&self.header.bytes())
            .then(self.body)
            .holds()
    }
}

atomos_error::error! {
    /// Bytes shorter than an ICMP header, by their length.
    #[error("{0} bytes are shorter than ICMP's header of 8")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Short(pub usize);
}

/// The ICMP message `bytes` are.
///
/// # Errors
///
/// [`Short`], for fewer bytes than the header.
#[inline]
pub fn read(bytes: &[u8]) -> Result<Message<'_>, Short> {
    let (header, body) = bytes
        .split_first_chunk::<HEADER>()
        .ok_or(Short(bytes.len()))?;
    let [kind, code, high, low, rest @ ..] = *header;
    Ok(Message {
        header: Header {
            kind,
            code,
            checksum: u16::from_be_bytes([high, low]),
            rest,
        },
        body,
    })
}
