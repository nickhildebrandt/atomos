// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/shared.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records.

//! What an endpoint and its connections hand each other -- the events
//! either way -- and the values both read off the wire: the connection ID
//! (RFC 9000 section 5.1) and the ECN codepoint of a datagram.

use std::{fmt, net::SocketAddr};

use bytes::{Buf, BufMut, BytesMut};

use crate::{Instant, MAX_CID_SIZE, ResetToken, coding::ReadCoded, packet::PartialDecode};

/// An event an endpoint hands one of its connections.
#[derive(Debug)]
pub struct ConnectionEvent(pub(crate) ConnectionEventInner);

/// What a [`ConnectionEvent`] says.
#[derive(Debug)]
pub(crate) enum ConnectionEventInner {
    /// A datagram has been received for the Connection
    Datagram(DatagramConnectionEvent),
    /// New connection identifiers have been issued for the Connection
    NewIdentifiers(Vec<IssuedCid>, Instant),
}

/// Variant of [`ConnectionEventInner`].
#[derive(Debug)]
pub(crate) struct DatagramConnectionEvent {
    pub(crate) now: Instant,
    pub(crate) remote: SocketAddr,
    pub(crate) ecn: Option<EcnCodepoint>,
    pub(crate) first_decode: PartialDecode,
    pub(crate) remaining: Option<BytesMut>,
}

/// An event a connection hands its endpoint.
#[derive(Debug)]
pub struct EndpointEvent(pub(crate) EndpointEventInner);

impl EndpointEvent {
    /// The event that a `Connection` will hand its endpoint no more events.
    ///
    /// It tells an `Endpoint` that a `Connection` has gone outside the
    /// usual course of its states, as when its user dropped it.
    #[must_use]
    pub fn drained() -> Self {
        Self(EndpointEventInner::Drained)
    }
}

/// What an [`EndpointEvent`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EndpointEventInner {
    /// The connection has been drained
    Drained,
    /// The reset token and/or address eligible for generating resets has been updated
    ResetToken(SocketAddr, ResetToken),
    /// The connection needs connection identifiers
    NeedIdentifiers(Instant, u64),
    /// Stop routing connection ID for this sequence number to the connection
    /// When `bool == true`, a new connection ID will be issued to peer
    RetireConnectionId(Instant, u64, bool),
}

/// A connection ID (RFC 9000 section 5.1): at most 20 bytes, which name a
/// connection to the end that chose them.
///
/// It names a connection's packets on the wire, as a tool such as Wireshark
/// shows them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId {
    /// How many of `bytes` it is, at most [`MAX_CID_SIZE`].
    len: u8,
    /// Its bytes, those beyond `len` zero.
    bytes: [u8; MAX_CID_SIZE],
}

impl ConnectionId {
    /// The ID of `bytes`, of which it takes the first 20 at most.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        let length = bytes.len().min(MAX_CID_SIZE);
        let mut id = Self::of_length(length);
        id.bytes[..length].copy_from_slice(&bytes[..length]);
        id
    }

    /// The ID of the next `len` bytes of `buffer`, taken from it: at most
    /// 20, and at most what `buffer` holds, which a caller makes sure of
    /// first.
    pub fn from_buffer(buffer: &mut (impl Buf + ?Sized), len: usize) -> Self {
        let length = len.min(MAX_CID_SIZE).min(buffer.remaining());
        let mut id = Self::of_length(length);
        buffer.copy_to_slice(&mut id.bytes[..length]);
        id
    }

    /// The ID of `length` zero bytes, `length` at most [`MAX_CID_SIZE`].
    fn of_length(length: usize) -> Self {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "each caller holds the length to MAX_CID_SIZE, 20"
        )]
        let len = length as u8;
        Self {
            len,
            bytes: [0; MAX_CID_SIZE],
        }
    }

    /// Reads the ID a long header carries (RFC 9000 section 17.2): its
    /// length in a byte, then its bytes. None where the buffer ends first or
    /// the length is above 20, which this version of QUIC refuses.
    pub(crate) fn decode_long(buffer: &mut impl Buf) -> Option<Self> {
        let len = usize::from(buffer.get::<u8>().ok()?);
        if len > MAX_CID_SIZE || buffer.remaining() < len {
            None
        } else {
            Some(Self::from_buffer(buffer, len))
        }
    }

    /// Writes the ID as a long header carries it: its length in a byte,
    /// then its bytes.
    pub(crate) fn encode_long(&self, buffer: &mut impl BufMut) {
        buffer.put_u8(self.len);
        buffer.put_slice(self);
    }
}

impl ::std::ops::Deref for ConnectionId {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&**self))
    }
}

/// Explicit congestion notification codepoint
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcnCodepoint {
    /// The ECT(0) codepoint, indicating that an endpoint is ECN-capable
    Ect0 = 0b10,
    /// The ECT(1) codepoint, indicating that an endpoint is ECN-capable
    Ect1 = 0b01,
    /// The CE codepoint, signalling that congestion was experienced
    Ce = 0b11,
}

impl EcnCodepoint {
    /// The codepoint of the two low bits of `x`, none for Not-ECT.
    #[must_use]
    pub fn from_bits(x: u8) -> Option<Self> {
        match x & 0b11 {
            0b10 => Some(Self::Ect0),
            0b01 => Some(Self::Ect1),
            0b11 => Some(Self::Ce),
            _ => None,
        }
    }

    /// Whether the codepoint is a CE, signalling that congestion was experienced
    #[must_use]
    pub fn is_ce(self) -> bool {
        matches!(self, Self::Ce)
    }
}

/// A connection ID an endpoint issued to a connection: its sequence number,
/// the ID and the token that resets the connection it names.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IssuedCid {
    pub(crate) sequence: u64,
    pub(crate) id: ConnectionId,
    pub(crate) reset_token: ResetToken,
}
