// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/lib.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records.

//! QUIC's transport (RFC 9000, RFC 9002) without input or output: quinn-proto
//! adopted (D-20261224-1338), its cryptography the QUIC provider of
//! `atomos-cryptography` over OpenSSL alone (RFC 9001; D-20261224-1337).
//!
//! It holds no socket and reads no clock: an [`Endpoint`] is the protocol's
//! state of one socket -- it is handed each datagram that came and the time,
//! and answers what to send and when to be asked again -- and each
//! [`Connection`] the state of one connection: its packets, streams, loss
//! recovery and congestion control, address validation and the
//! amplification limit, connection IDs and the Retry token. A program's own
//! loop does the input and output.
//!
//! The link attestation between two atomos devices speaks it
//! (D-20261224-1337): its [`link::Transport`] puts the [`prefilter`] in
//! front of an endpoint, which reads every datagram before the endpoint
//! does, so that a port is silent to everyone without the project's
//! contact key.
//!
//! A device's transport and a stranger's, whose contact key is another:
//! the stranger's first Initial is dropped before the endpoint reads it,
//! and nothing is sent back.
//!
//! ```
//! use std::net::SocketAddr;
//! use std::num::{NonZeroU32, NonZeroUsize};
//! use std::sync::Arc;
//! use std::time::Instant;
//!
//! use atomos_cryptography::quic::{ContactKey, Link};
//! use atomos_quic::crypto::Cryptography;
//! use atomos_quic::link::{Received, Transport};
//! use atomos_quic::prefilter::{Budgets, Dropped, Rate};
//! use atomos_secret::SecretBox;
//! use bytes::BytesMut;
//!
//! /// The cryptography of the project whose contact key is 32 times `byte`.
//! fn project(byte: u8) -> Result<Cryptography, Box<dyn std::error::Error>> {
//!     let link = Link::new(&ContactKey::new(SecretBox::new(Box::new([byte; 32]))))?;
//!     Ok(Cryptography::new(Arc::new(link), Vec::new()))
//! }
//!
//! let rate = Rate {
//!     per_second: NonZeroU32::new(100).ok_or("a rate")?,
//!     burst: NonZeroU32::new(10).ok_or("a burst")?,
//! };
//! let budgets = Budgets {
//!     per_source: rate,
//!     overall: rate,
//!     sources: NonZeroUsize::new(64).ok_or("a table")?,
//!     first_destinations: NonZeroUsize::new(64).ok_or("a table")?,
//! };
//! let now = Instant::now();
//! let device: SocketAddr = "192.0.2.1:4433".parse()?;
//! let stranger_at: SocketAddr = "198.51.100.7:50000".parse()?;
//! let mut answering = Transport::new(&project(7)?, budgets, now)?;
//! let mut stranger = Transport::new(&project(8)?, budgets, now)?;
//! let (_, mut attempt) = stranger.connect(now, device)?;
//! let mut datagram = Vec::new();
//! let initial = attempt
//!     .poll_transmit(now, 1, &mut datagram)
//!     .ok_or("an Initial")?;
//! datagram.truncate(initial.size);
//! let mut answer = Vec::new();
//! let received = answering.receive(
//!     now,
//!     stranger_at,
//!     None,
//!     None,
//!     BytesMut::from(&datagram[..]),
//!     &mut answer,
//! );
//! assert!(matches!(received, Received::Dropped(Dropped::Foreign)));
//! assert!(answer.is_empty());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod cid_generator;
mod cid_queue;
pub mod coding;
mod config;
pub mod congestion;
mod connection;
pub mod crypto;
mod endpoint;
mod frame;
pub mod link;
mod packet;
pub mod payload;
pub mod prefilter;
mod range_set;
mod shared;
mod token;
mod transport_error;
pub mod transport_parameters;
mod varint;

use std::{
    net::{IpAddr, SocketAddr},
    ops,
};

use crate::frame::Frame;
use crate::token::ResetToken;

pub use crate::cid_generator::{InvalidCid, Unmade};
pub use crate::config::{
    AckFrequencyConfig, ClientConfig, EndpointConfig, IdleTimeout, Misconfigured,
    MtuDiscoveryConfig, ServerConfig, TransportConfig,
};
pub use crate::connection::{
    Chunk, Chunks, ClosedStream, Connection, ConnectionStats, Datagrams, Event, FrameStats, Lost,
    PathStats, RecvStream, RttEstimator, SendStream, ShouldTransmit, StreamEvent, Streams,
    UdpStats, Unfinished, Unread, Unreadable, Unsent, Unwritten,
};
pub use crate::endpoint::{
    ConnectionHandle, DatagramEvent, Endpoint, Incoming, Unaccepted, Unretried, Unstarted,
};
pub use crate::frame::{ApplicationClose, ConnectionClose, Datagram, FrameType};
pub use crate::packet::{
    ConnectionIdParser, FixedLengthConnectionIdParser, LongType, PartialDecode, ProtectedHeader,
    ProtectedInitialHeader, Undecoded,
};
pub use crate::shared::{ConnectionEvent, ConnectionId, EcnCodepoint, EndpointEvent};
pub use crate::transport_error::{Code as TransportErrorCode, Error as TransportError};
pub use crate::varint::{VarInt, VarIntBoundsExceeded};
pub(crate) use std::time::{Duration, Instant};

/// Whether an endpoint was the initiator of a connection
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    /// The initiator of a connection
    Client = 0,
    /// The acceptor of a connection
    Server = 1,
}

impl Side {
    /// Whether it is the client.
    #[inline]
    #[must_use]
    pub fn is_client(self) -> bool {
        self == Self::Client
    }

    /// Whether it is the server.
    #[inline]
    #[must_use]
    pub fn is_server(self) -> bool {
        self == Self::Server
    }
}

impl ops::Not for Side {
    type Output = Self;
    fn not(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Whether a stream communicates data in both directions or only from the initiator
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dir {
    /// Data flows in both directions
    Bi = 0,
    /// Data flows only from the stream's initiator
    Uni = 1,
}

impl Dir {
    fn iter() -> impl Iterator<Item = Self> {
        [Self::Bi, Self::Uni].iter().copied()
    }
}

/// Identifier for a stream within a particular connection
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u64);

impl StreamId {
    /// A new `StreamId`.
    ///
    /// The index is below 2^60, as every count of streams is
    /// (`MAX_STREAM_COUNT`); its higher bits are not taken, so that the
    /// ID stays below 2^62.
    #[must_use]
    pub fn new(initiator: Side, dir: Dir, index: u64) -> Self {
        Self(((index & (MAX_STREAM_COUNT - 1)) << 2) | ((dir as u64) << 1) | initiator as u64)
    }
    /// Which side of a connection initiated the stream
    #[must_use]
    pub fn initiator(self) -> Side {
        if self.0 & 0x1 == 0 {
            Side::Client
        } else {
            Side::Server
        }
    }
    /// Which directions data flows in
    #[must_use]
    pub fn dir(self) -> Dir {
        if self.0 & 0x2 == 0 { Dir::Bi } else { Dir::Uni }
    }
    /// Distinguishes streams of the same initiator and directionality
    #[must_use]
    pub fn index(self) -> u64 {
        self.0 >> 2
    }
}

impl From<StreamId> for VarInt {
    fn from(id: StreamId) -> Self {
        // Below 2^62 by every way a stream ID is made.
        Self(id.0)
    }
}

impl coding::Codec for StreamId {
    fn decode<B: bytes::Buf>(buffer: &mut B) -> Result<Self, coding::UnexpectedEnd> {
        VarInt::decode(buffer).map(|x| Self(x.into_inner()))
    }
    fn encode<B: bytes::BufMut>(&self, buffer: &mut B) {
        VarInt::from(*self).encode(buffer);
    }
}

/// An outgoing packet
#[derive(Debug)]
#[must_use]
pub struct Transmit {
    /// The socket this datagram should be sent to
    pub destination: SocketAddr,
    /// Explicit congestion notification bits to set on the packet
    pub ecn: Option<EcnCodepoint>,
    /// Amount of data written to the caller-supplied buffer
    pub size: usize,
    /// The segment size if this transmission contains multiple datagrams.
    /// This is `None` if the transmit only contains a single datagram
    pub segment_size: Option<usize>,
    /// Optional source IP address for the datagram
    pub src_ip: Option<IpAddr>,
}

//
// Useful internal constants
//

/// The maximum number of CIDs we bother to issue per connection
const LOC_CID_COUNT: u64 = 8;
const RESET_TOKEN_SIZE: usize = 16;
const MAX_CID_SIZE: usize = 20;
const MIN_INITIAL_SIZE: u16 = 1200;
/// <https://www.rfc-editor.org/rfc/rfc9000.html#name-datagram-size>
const INITIAL_MTU: u16 = 1200;
const MAX_UDP_PAYLOAD: u16 = 65527;
const TIMER_GRANULARITY: Duration = Duration::from_millis(1);
/// Maximum number of streams that can be uniquely identified by a stream ID
const MAX_STREAM_COUNT: u64 = 1 << 60;

#[cfg(test)]
mod tests;
