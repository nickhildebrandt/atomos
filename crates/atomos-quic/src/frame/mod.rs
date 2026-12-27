// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/frame.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records.

//! QUIC's frames (RFC 9000 sections 12.4 and 19, RFC 9221, and the ACK
//! frequency draft): their types, the reader of a packet's payload as a
//! sequence of frames ([`Iter`]) and the writer of each.
//!
//! Every byte the reader takes comes from a peer anywhere on the network:
//! it refuses what RFC 9000's grammar does not hold with the transport
//! error the RFC names for it, and stops at the first frame it refuses;
//! it panics on no input. Which frames a packet of each type may carry
//! (RFC 9000 section 12.5, table 3) the connection holds, which knows the
//! packet's type.

use std::{
    fmt, mem,
    ops::{Range, RangeInclusive},
};

use bytes::{Buf, BufMut, Bytes};
use tinyvec::TinyVec;

use crate::{
    Dir, MAX_CID_SIZE, RESET_TOKEN_SIZE, ResetToken, StreamId, TransportError, TransportErrorCode,
    VarInt,
    coding::{self, ReadCoded, UnexpectedEnd, WriteCoded},
    range_set::ArrayRangeSet,
    shared::{ConnectionId, EcnCodepoint},
};

/// A QUIC frame type (RFC 9000 section 12.4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FrameType(u64);

impl FrameType {
    /// The flags of a STREAM frame's type, where it is one.
    fn stream(self) -> Option<StreamInfo> {
        if STREAM_TYS.contains(&self.0) {
            Some(StreamInfo(u8::try_from(self.0).ok()?))
        } else {
            None
        }
    }

    /// The flag of a DATAGRAM frame's type, where it is one.
    fn datagram(self) -> Option<DatagramInfo> {
        if DATAGRAM_TYS.contains(&self.0) {
            Some(DatagramInfo(u8::try_from(self.0).ok()?))
        } else {
            None
        }
    }
}

impl coding::Codec for FrameType {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, coding::UnexpectedEnd> {
        Ok(Self(buffer.get_var()?))
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.write_var(self.0);
    }
}

impl fmt::Debug for FrameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.word() {
            Some(word) => f.write_str(word),
            None => write!(f, "Type({:02x})", self.0),
        }
    }
}

impl fmt::Display for FrameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.word() {
            Some(word) => f.write_str(word),
            None if STREAM_TYS.contains(&self.0) => f.write_str("STREAM"),
            None if DATAGRAM_TYS.contains(&self.0) => f.write_str("DATAGRAM"),
            None => write!(f, "<unknown {:02x}>", self.0),
        }
    }
}

/// A frame of a size bounded whatever it holds.
pub(crate) trait FrameStruct {
    /// Smallest number of bytes this type of frame is guaranteed to fit within.
    const SIZE_BOUND: usize;
}

/// The frame types of one value each, written once: the macro makes of the
/// one list each type's constant and its word, so that the two cannot
/// part. STREAM's eight types and DATAGRAM's two are ranges of their own.
macro_rules! frame_types {
    {$($name:ident = $value:expr,)*} => {
        impl FrameType {
            $(
            #[doc = concat!("The frame type `", stringify!($name), "`.")]
            pub(crate) const $name: FrameType = FrameType($value);
            )*

            /// The name the frame type is written with, where it is one of
            /// a single value.
            fn word(self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    }
}

/// The flags of a STREAM frame's type (RFC 9000 section 19.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamInfo(u8);

impl StreamInfo {
    /// Whether the frame ends the stream.
    fn fin(self) -> bool {
        self.0 & 0x01 != 0
    }
    /// Whether the frame carries its data's length.
    fn len(self) -> bool {
        self.0 & 0x02 != 0
    }
    /// Whether the frame carries its data's offset.
    fn off(self) -> bool {
        self.0 & 0x04 != 0
    }
}

/// The flag of a DATAGRAM frame's type (RFC 9221 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DatagramInfo(u8);

impl DatagramInfo {
    /// Whether the frame carries its data's length.
    fn len(self) -> bool {
        self.0 & 0x01 != 0
    }
}

frame_types! {
    PADDING = 0x00,
    PING = 0x01,
    ACK = 0x02,
    ACK_ECN = 0x03,
    RESET_STREAM = 0x04,
    STOP_SENDING = 0x05,
    CRYPTO = 0x06,
    NEW_TOKEN = 0x07,
    // STREAM
    MAX_DATA = 0x10,
    MAX_STREAM_DATA = 0x11,
    MAX_STREAMS_BIDI = 0x12,
    MAX_STREAMS_UNI = 0x13,
    DATA_BLOCKED = 0x14,
    STREAM_DATA_BLOCKED = 0x15,
    STREAMS_BLOCKED_BIDI = 0x16,
    STREAMS_BLOCKED_UNI = 0x17,
    NEW_CONNECTION_ID = 0x18,
    RETIRE_CONNECTION_ID = 0x19,
    PATH_CHALLENGE = 0x1a,
    PATH_RESPONSE = 0x1b,
    CONNECTION_CLOSE = 0x1c,
    APPLICATION_CLOSE = 0x1d,
    HANDSHAKE_DONE = 0x1e,
    // ACK Frequency
    ACK_FREQUENCY = 0xaf,
    IMMEDIATE_ACK = 0x1f,
    // DATAGRAM
}

/// The eight STREAM frame types, their low three bits flags.
const STREAM_TYS: RangeInclusive<u64> = RangeInclusive::new(0x08, 0x0f);
/// The two DATAGRAM frame types, their low bit a flag.
const DATAGRAM_TYS: RangeInclusive<u64> = RangeInclusive::new(0x30, 0x31);

/// A frame as the reader read it from a packet's payload.
#[derive(Debug)]
pub(crate) enum Frame {
    Padding,
    Ping,
    Ack(Ack),
    ResetStream(ResetStream),
    StopSending(StopSending),
    Crypto(Crypto),
    NewToken(NewToken),
    Stream(Stream),
    MaxData(VarInt),
    MaxStreamData {
        id: StreamId,
        offset: u64,
    },
    MaxStreams {
        dir: Dir,
        count: u64,
    },
    DataBlocked {
        #[expect(
            dead_code,
            reason = "read to hold the frame to its grammar; the connection acts on the frame's arrival alone (RFC 9000 section 19.12)"
        )]
        offset: u64,
    },
    StreamDataBlocked {
        id: StreamId,
        #[expect(
            dead_code,
            reason = "read to hold the frame to its grammar; the connection acts on the frame's arrival alone (RFC 9000 section 19.13)"
        )]
        offset: u64,
    },
    StreamsBlocked {
        dir: Dir,
        limit: u64,
    },
    NewConnectionId(NewConnectionId),
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge(u64),
    PathResponse(u64),
    Close(Close),
    Datagram(Datagram),
    AckFrequency(AckFrequency),
    ImmediateAck,
    HandshakeDone,
}

impl Frame {
    /// The frame's type; for a STREAM frame the one its offset and end say,
    /// with no length.
    pub(crate) fn ty(&self) -> FrameType {
        match *self {
            Self::Padding => FrameType::PADDING,
            Self::ResetStream(_) => FrameType::RESET_STREAM,
            Self::Close(Close::Connection(_)) => FrameType::CONNECTION_CLOSE,
            Self::Close(Close::Application(_)) => FrameType::APPLICATION_CLOSE,
            Self::MaxData(_) => FrameType::MAX_DATA,
            Self::MaxStreamData { .. } => FrameType::MAX_STREAM_DATA,
            Self::MaxStreams { dir: Dir::Bi, .. } => FrameType::MAX_STREAMS_BIDI,
            Self::MaxStreams { dir: Dir::Uni, .. } => FrameType::MAX_STREAMS_UNI,
            Self::Ping => FrameType::PING,
            Self::DataBlocked { .. } => FrameType::DATA_BLOCKED,
            Self::StreamDataBlocked { .. } => FrameType::STREAM_DATA_BLOCKED,
            Self::StreamsBlocked { dir: Dir::Bi, .. } => FrameType::STREAMS_BLOCKED_BIDI,
            Self::StreamsBlocked { dir: Dir::Uni, .. } => FrameType::STREAMS_BLOCKED_UNI,
            Self::StopSending { .. } => FrameType::STOP_SENDING,
            Self::RetireConnectionId { .. } => FrameType::RETIRE_CONNECTION_ID,
            Self::Ack(_) => FrameType::ACK,
            Self::Stream(ref x) => {
                let mut ty = *STREAM_TYS.start();
                if x.fin {
                    ty |= 0x01;
                }
                if x.offset != 0 {
                    ty |= 0x04;
                }
                FrameType(ty)
            }
            Self::PathChallenge(_) => FrameType::PATH_CHALLENGE,
            Self::PathResponse(_) => FrameType::PATH_RESPONSE,
            Self::NewConnectionId { .. } => FrameType::NEW_CONNECTION_ID,
            Self::Crypto(_) => FrameType::CRYPTO,
            Self::NewToken(_) => FrameType::NEW_TOKEN,
            Self::Datagram(_) => FrameType(*DATAGRAM_TYS.start()),
            Self::AckFrequency(_) => FrameType::ACK_FREQUENCY,
            Self::ImmediateAck => FrameType::IMMEDIATE_ACK,
            Self::HandshakeDone => FrameType::HANDSHAKE_DONE,
        }
    }

    /// Whether the frame asks the peer for an acknowledgement (RFC 9002
    /// section 2): every frame but ACK, PADDING and `CONNECTION_CLOSE`.
    pub(crate) fn is_ack_eliciting(&self) -> bool {
        !matches!(*self, Self::Ack(_) | Self::Padding | Self::Close(_))
    }
}

/// A `CONNECTION_CLOSE` frame (RFC 9000 section 19.19), of either type.
#[derive(Debug, Clone)]
pub enum Close {
    /// The transport's, type 0x1c.
    Connection(ConnectionClose),
    /// The application's, type 0x1d.
    Application(ApplicationClose),
}

impl Close {
    /// Writes the frame at the end of `out`, in `max_len` bytes at most:
    /// its reason cut to fit.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        match *self {
            Self::Connection(ref x) => x.encode(out, max_len),
            Self::Application(ref x) => x.encode(out, max_len),
        }
    }

    /// Whether the transport closes, rather than the application.
    pub(crate) fn is_transport_layer(&self) -> bool {
        matches!(*self, Self::Connection(_))
    }
}

impl From<TransportError> for Close {
    fn from(x: TransportError) -> Self {
        Self::Connection(x.into())
    }
}
impl From<ConnectionClose> for Close {
    fn from(x: ConnectionClose) -> Self {
        Self::Connection(x)
    }
}
impl From<ApplicationClose> for Close {
    fn from(x: ApplicationClose) -> Self {
        Self::Application(x)
    }
}

/// Reason given by the transport for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionClose {
    /// Class of error as encoded in the specification
    pub error_code: TransportErrorCode,
    /// Type of frame that caused the close
    pub frame_type: Option<FrameType>,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl fmt::Display for ConnectionClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error_code.fmt(f)?;
        if !self.reason.as_ref().is_empty() {
            f.write_str(": ")?;
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
        }
        Ok(())
    }
}

impl From<TransportError> for ConnectionClose {
    fn from(x: TransportError) -> Self {
        Self {
            error_code: x.code,
            frame_type: x.frame,
            reason: x.reason.into(),
        }
    }
}

impl FrameStruct for ConnectionClose {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

impl ConnectionClose {
    /// Writes the frame at the end of `out`, in `max_len` bytes at most:
    /// its reason cut to fit.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        out.write(FrameType::CONNECTION_CLOSE); // 1 byte
        out.write(self.error_code); // <= 8 bytes
        let ty = self.frame_type.map_or(0, |x| x.0);
        out.write_var(ty); // <= 8 bytes
        let max_len = max_len
            .saturating_sub(3)
            .saturating_sub(VarInt::encoded_size(ty))
            .saturating_sub(VarInt::encoded_size(self.reason.len() as u64));
        let actual_len = self.reason.len().min(max_len);
        out.write_var(actual_len as u64); // <= 8 bytes
        out.put_slice(&self.reason[..actual_len]); // whatever's left
    }
}

/// Reason given by an application for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClose {
    /// Application-specific reason code
    pub error_code: VarInt,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl fmt::Display for ApplicationClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.reason.as_ref().is_empty() {
            self.error_code.fmt(f)?;
        } else {
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
            f.write_str(" (code ")?;
            self.error_code.fmt(f)?;
            f.write_str(")")?;
        }
        Ok(())
    }
}

impl FrameStruct for ApplicationClose {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

impl ApplicationClose {
    /// Writes the frame at the end of `out`, in `max_len` bytes at most:
    /// its reason cut to fit.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        out.write(FrameType::APPLICATION_CLOSE); // 1 byte
        out.write(self.error_code); // <= 8 bytes
        let max_len = max_len
            .saturating_sub(3)
            .saturating_sub(VarInt::encoded_size(self.reason.len() as u64));
        let actual_len = self.reason.len().min(max_len);
        out.write_var(actual_len as u64); // <= 8 bytes
        out.put_slice(&self.reason[..actual_len]); // whatever's left
    }
}

/// An ACK frame (RFC 9000 section 19.3): the largest packet number it
/// acknowledges, the delay, the ranges below it as the wire has them,
/// checked as the reader read them, and the ECN counts of an `ACK_ECN`.
#[derive(Clone, PartialEq, Eq)]
pub struct Ack {
    /// The largest packet number acknowledged.
    pub largest: u64,
    /// The delay, in the peer's units of its `ack_delay_exponent`.
    pub delay: u64,
    /// The first range's length and the gaps and ranges after it, as the
    /// frame wrote them; [`Ack::iter`] reads them.
    pub additional: Bytes,
    /// The ECN counts of an `ACK_ECN` frame, none for an ACK.
    pub ecn: Option<EcnCounts>,
}

impl fmt::Debug for Ack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ack")
            .field("largest", &self.largest)
            .field("delay", &self.delay)
            .field("ecn", &self.ecn)
            .field("ranges", &self.iter().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<'a> IntoIterator for &'a Ack {
    type Item = RangeInclusive<u64>;
    type IntoIter = AckIter<'a>;

    fn into_iter(self) -> AckIter<'a> {
        AckIter::new(self.largest, &self.additional[..])
    }
}

impl Ack {
    /// Writes an ACK frame, or `ACK_ECN` where `ecn` is given, of `ranges`
    /// and `delay` at the end of `buffer`. An empty `ranges` acknowledges
    /// nothing, and nothing is written.
    pub fn encode<W: BufMut>(
        delay: u64,
        ranges: &ArrayRangeSet,
        ecn: Option<&EcnCounts>,
        buffer: &mut W,
    ) {
        let mut rest = ranges.iter().rev();
        let Some(first) = rest.next() else {
            return;
        };
        let largest = first.end - 1;
        let first_size = first.end - first.start;
        buffer.write(if ecn.is_some() {
            FrameType::ACK_ECN
        } else {
            FrameType::ACK
        });
        buffer.write_var(largest);
        buffer.write_var(delay);
        buffer.write_var(ranges.len() as u64 - 1);
        buffer.write_var(first_size - 1);
        let mut prev = first.start;
        for block in rest {
            let size = block.end - block.start;
            buffer.write_var(prev - block.end - 1);
            buffer.write_var(size - 1);
            prev = block.start;
        }
        if let Some(x) = ecn {
            x.encode(buffer);
        }
    }

    /// The ranges of packet numbers acknowledged, the largest first.
    pub fn iter(&self) -> AckIter<'_> {
        self.into_iter()
    }
}

/// The ECN counts of an `ACK_ECN` frame (RFC 9000 section 19.3.2): how many
/// packets came with each codepoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcnCounts {
    /// Packets marked ECT(0).
    pub ect0: u64,
    /// Packets marked ECT(1).
    pub ect1: u64,
    /// Packets marked CE.
    pub ce: u64,
}

impl std::ops::AddAssign<EcnCodepoint> for EcnCounts {
    fn add_assign(&mut self, rhs: EcnCodepoint) {
        match rhs {
            EcnCodepoint::Ect0 => {
                self.ect0 += 1;
            }
            EcnCodepoint::Ect1 => {
                self.ect1 += 1;
            }
            EcnCodepoint::Ce => {
                self.ce += 1;
            }
        }
    }
}

impl EcnCounts {
    /// No packet of any codepoint.
    pub const ZERO: Self = Self {
        ect0: 0,
        ect1: 0,
        ce: 0,
    };

    /// Writes the counts at the end of `out`, as an `ACK_ECN` frame ends.
    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write_var(self.ect0);
        out.write_var(self.ect1);
        out.write_var(self.ce);
    }
}

/// A STREAM frame (RFC 9000 section 19.8): a piece of a stream's data at
/// its offset, and whether the stream ends with it.
#[derive(Debug, Clone)]
pub(crate) struct Stream {
    pub(crate) id: StreamId,
    pub(crate) offset: u64,
    pub(crate) fin: bool,
    pub(crate) data: Bytes,
}

impl FrameStruct for Stream {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

/// Metadata from a stream frame
#[derive(Debug, Clone)]
pub(crate) struct StreamMeta {
    pub(crate) id: StreamId,
    pub(crate) offsets: Range<u64>,
    pub(crate) fin: bool,
}

// This manual implementation exists because `Default` is not implemented for `StreamId`
impl Default for StreamMeta {
    fn default() -> Self {
        Self {
            id: StreamId(0),
            offsets: 0..0,
            fin: false,
        }
    }
}

impl StreamMeta {
    /// Writes the header of a STREAM frame of the piece at the end of
    /// `out`, its length where `length` says, the data to follow.
    pub(crate) fn encode<W: BufMut>(&self, length: bool, out: &mut W) {
        let mut ty = *STREAM_TYS.start();
        if self.offsets.start != 0 {
            ty |= 0x04;
        }
        if length {
            ty |= 0x02;
        }
        if self.fin {
            ty |= 0x01;
        }
        out.write_var(ty); // 1 byte
        out.write(self.id); // <=8 bytes
        if self.offsets.start != 0 {
            out.write_var(self.offsets.start); // <=8 bytes
        }
        if length {
            out.write_var(self.offsets.end - self.offsets.start); // <=8 bytes
        }
    }
}

/// A vector of [`StreamMeta`] with optimization for the single element case
pub(crate) type StreamMetaVec = TinyVec<[StreamMeta; 1]>;

/// A CRYPTO frame (RFC 9000 section 19.6): a piece of the handshake's data
/// at its offset.
#[derive(Debug, Clone)]
pub(crate) struct Crypto {
    pub(crate) offset: u64,
    pub(crate) data: Bytes,
}

impl Crypto {
    /// The most bytes a CRYPTO frame takes besides its data.
    pub(crate) const SIZE_BOUND: usize = 17;

    /// Writes the frame at the end of `out`.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::CRYPTO);
        out.write_var(self.offset);
        out.write_var(self.data.len() as u64);
        out.put_slice(&self.data);
    }
}

/// A `NEW_TOKEN` frame (RFC 9000 section 19.7), which a server sends and
/// atomos's never does: a client reads it and keeps nothing of it.
#[derive(Debug, Clone)]
pub(crate) struct NewToken {
    pub(crate) token: Bytes,
}

/// The reader of a packet's payload, frame after frame (RFC 9000 section
/// 12.4): each a frame, or the refusal of the first that breaks the
/// grammar, after which it reads no more.
pub(crate) struct Iter {
    bytes: Bytes,
    last_ty: Option<FrameType>,
}

impl Iter {
    /// The reader of `payload`, a packet's payload, its protection off.
    ///
    /// # Errors
    ///
    /// `PROTOCOL_VIOLATION` where `payload` is empty: a packet carries a frame
    /// at least (RFC 9000 section 12.4).
    pub(crate) fn new(payload: Bytes) -> Result<Self, TransportError> {
        if payload.is_empty() {
            // "An endpoint MUST treat receipt of a packet containing no frames as a
            // connection error of type PROTOCOL_VIOLATION."
            // https://www.rfc-editor.org/rfc/rfc9000.html#name-frames-and-frame-types
            return Err(TransportError::PROTOCOL_VIOLATION(
                "packet payload is empty",
            ));
        }

        Ok(Self {
            bytes: payload,
            last_ty: None,
        })
    }

    /// Takes a length, a variable-length integer, and as many bytes after
    /// it.
    fn take_len(&mut self) -> Result<Bytes, UnexpectedEnd> {
        let len = usize::try_from(self.bytes.get_var()?).map_err(|_| UnexpectedEnd)?;
        if len > self.bytes.remaining() {
            return Err(UnexpectedEnd);
        }
        Ok(self.bytes.split_to(len))
    }

    /// Reads the next frame.
    fn try_next(&mut self) -> Result<Frame, Refusal> {
        let before = self.bytes.remaining();
        let ty = self.bytes.get::<FrameType>()?;
        self.last_ty = Some(ty);
        // A frame's type is written in the fewest bytes that hold it (RFC
        // 9000 section 12.4).
        if before - self.bytes.remaining() != VarInt::encoded_size(ty.0) {
            return Err(Refusal::LongerType);
        }
        Ok(match ty {
            FrameType::PADDING => Frame::Padding,
            FrameType::RESET_STREAM => Frame::ResetStream(ResetStream {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
                final_offset: self.bytes.get()?,
            }),
            FrameType::CONNECTION_CLOSE => Frame::Close(Close::Connection(ConnectionClose {
                error_code: self.bytes.get()?,
                frame_type: {
                    let x = self.bytes.get_var()?;
                    if x == 0 { None } else { Some(FrameType(x)) }
                },
                reason: self.take_len()?,
            })),
            FrameType::APPLICATION_CLOSE => Frame::Close(Close::Application(ApplicationClose {
                error_code: self.bytes.get()?,
                reason: self.take_len()?,
            })),
            FrameType::MAX_DATA => Frame::MaxData(self.bytes.get()?),
            FrameType::MAX_STREAM_DATA => Frame::MaxStreamData {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            },
            FrameType::MAX_STREAMS_BIDI => Frame::MaxStreams {
                dir: Dir::Bi,
                count: self.bytes.get_var()?,
            },
            FrameType::MAX_STREAMS_UNI => Frame::MaxStreams {
                dir: Dir::Uni,
                count: self.bytes.get_var()?,
            },
            FrameType::PING => Frame::Ping,
            FrameType::DATA_BLOCKED => Frame::DataBlocked {
                offset: self.bytes.get_var()?,
            },
            FrameType::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            },
            FrameType::STREAMS_BLOCKED_BIDI => Frame::StreamsBlocked {
                dir: Dir::Bi,
                limit: self.bytes.get_var()?,
            },
            FrameType::STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
                dir: Dir::Uni,
                limit: self.bytes.get_var()?,
            },
            FrameType::STOP_SENDING => Frame::StopSending(StopSending {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
            }),
            FrameType::RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
                sequence: self.bytes.get_var()?,
            },
            FrameType::ACK | FrameType::ACK_ECN => Frame::Ack(self.read_ack(ty)?),
            FrameType::PATH_CHALLENGE => Frame::PathChallenge(self.bytes.get()?),
            FrameType::PATH_RESPONSE => Frame::PathResponse(self.bytes.get()?),
            FrameType::NEW_CONNECTION_ID => Frame::NewConnectionId(self.read_new_connection_id()?),
            FrameType::CRYPTO => {
                let offset = self.bytes.get_var()?;
                let data = self.take_len()?;
                within_the_largest_offset(offset, &data)?;
                Frame::Crypto(Crypto { offset, data })
            }
            FrameType::NEW_TOKEN => Frame::NewToken(NewToken {
                token: self.take_len()?,
            }),
            FrameType::HANDSHAKE_DONE => Frame::HandshakeDone,
            FrameType::ACK_FREQUENCY => Frame::AckFrequency(AckFrequency {
                sequence: self.bytes.get()?,
                ack_eliciting_threshold: self.bytes.get()?,
                request_max_ack_delay: self.bytes.get()?,
                reordering_threshold: self.bytes.get()?,
            }),
            FrameType::IMMEDIATE_ACK => Frame::ImmediateAck,
            _ => self.read_stream_or_datagram(ty)?,
        })
    }

    /// Reads the rest of an ACK frame, or of an `ACK_ECN` where `ty` says.
    fn read_ack(&mut self, ty: FrameType) -> Result<Ack, Refusal> {
        let largest = self.bytes.get_var()?;
        let delay = self.bytes.get_var()?;
        let extra_blocks =
            usize::try_from(self.bytes.get_var()?).map_err(|_| Refusal::Malformed)?;
        let n = scan_ack_blocks(&self.bytes, largest, extra_blocks)?;
        let additional = self.bytes.split_to(n);
        let ecn = if ty == FrameType::ACK_ECN {
            Some(EcnCounts {
                ect0: self.bytes.get_var()?,
                ect1: self.bytes.get_var()?,
                ce: self.bytes.get_var()?,
            })
        } else {
            None
        };
        Ok(Ack {
            largest,
            delay,
            additional,
            ecn,
        })
    }

    /// Reads the rest of a `NEW_CONNECTION_ID` frame (RFC 9000 section
    /// 19.15).
    fn read_new_connection_id(&mut self) -> Result<NewConnectionId, Refusal> {
        let sequence = self.bytes.get_var()?;
        let retire_prior_to = self.bytes.get_var()?;
        if retire_prior_to > sequence {
            return Err(Refusal::Malformed);
        }
        let length = usize::from(self.bytes.get::<u8>()?);
        if length > MAX_CID_SIZE || length == 0 {
            return Err(Refusal::Malformed);
        }
        if length > self.bytes.remaining() {
            return Err(Refusal::UnexpectedEnd);
        }
        let id = ConnectionId::from_buffer(&mut self.bytes, length);
        if self.bytes.remaining() < RESET_TOKEN_SIZE {
            return Err(Refusal::UnexpectedEnd);
        }
        let mut reset_token = [0; RESET_TOKEN_SIZE];
        self.bytes.copy_to_slice(&mut reset_token);
        Ok(NewConnectionId {
            sequence,
            retire_prior_to,
            id,
            reset_token: reset_token.into(),
        })
    }

    /// Reads the rest of a STREAM or a DATAGRAM frame, whose types are
    /// ranges: any other type is unknown (RFC 9000 section 12.4).
    fn read_stream_or_datagram(&mut self, ty: FrameType) -> Result<Frame, Refusal> {
        if let Some(stream) = ty.stream() {
            let id = self.bytes.get()?;
            let offset = if stream.off() {
                self.bytes.get_var()?
            } else {
                0
            };
            let data = if stream.len() {
                self.take_len()?
            } else {
                self.take_remaining()
            };
            within_the_largest_offset(offset, &data)?;
            Ok(Frame::Stream(Stream {
                id,
                offset,
                fin: stream.fin(),
                data,
            }))
        } else if let Some(datagram) = ty.datagram() {
            Ok(Frame::Datagram(Datagram {
                data: if datagram.len() {
                    self.take_len()?
                } else {
                    self.take_remaining()
                },
            }))
        } else {
            Err(Refusal::InvalidFrameId)
        }
    }

    /// Takes the rest of the payload, a frame's data that runs to its end.
    fn take_remaining(&mut self) -> Bytes {
        mem::take(&mut self.bytes)
    }
}

/// Refuses the data of a STREAM or CRYPTO frame that would run past 2^62 -
/// 1, the largest offset a stream has (RFC 9000 sections 19.6 and 19.8:
/// `FRAME_ENCODING_ERROR`).
fn within_the_largest_offset(offset: u64, data: &Bytes) -> Result<(), Refusal> {
    match offset.checked_add(data.len() as u64) {
        Some(end) if end <= VarInt::MAX.into_inner() => Ok(()),
        _ => Err(Refusal::Malformed),
    }
}

impl Iterator for Iter {
    type Item = Result<Frame, InvalidFrame>;
    fn next(&mut self) -> Option<Self::Item> {
        if !self.bytes.has_remaining() {
            return None;
        }
        match self.try_next() {
            Ok(x) => Some(Ok(x)),
            Err(refusal) => {
                // Corrupt frame, skip it and everything that follows
                self.bytes.clear();
                Some(Err(InvalidFrame {
                    ty: self.last_ty,
                    code: refusal.code(),
                    reason: refusal.reason(),
                }))
            }
        }
    }
}

/// A frame the reader refused: its type where it read one, the transport
/// error RFC 9000 names for it and why.
#[derive(Debug)]
pub(crate) struct InvalidFrame {
    pub(crate) ty: Option<FrameType>,
    pub(crate) code: TransportErrorCode,
    pub(crate) reason: &'static str,
}

impl From<InvalidFrame> for TransportError {
    fn from(invalid: InvalidFrame) -> Self {
        Self {
            code: invalid.code,
            frame: invalid.ty,
            reason: invalid.reason.to_owned(),
        }
    }
}

/// Validate exactly `n` ACK ranges in `buffer` and return the number of bytes they cover
fn scan_ack_blocks(mut buffer: &[u8], largest: u64, n: usize) -> Result<usize, Refusal> {
    let total_len = buffer.remaining();
    let first_block = buffer.get_var()?;
    let mut smallest = largest.checked_sub(first_block).ok_or(Refusal::Malformed)?;
    for _ in 0..n {
        let gap = buffer.get_var()?;
        smallest = smallest.checked_sub(gap + 2).ok_or(Refusal::Malformed)?;
        let block = buffer.get_var()?;
        smallest = smallest.checked_sub(block).ok_or(Refusal::Malformed)?;
    }
    Ok(total_len - buffer.remaining())
}

/// Why the reader refused a frame.
enum Refusal {
    /// The payload ended inside the frame.
    UnexpectedEnd,
    /// The frame's type is none RFC 9000, RFC 9221 or the ACK frequency
    /// draft defines.
    InvalidFrameId,
    /// A field holds what its frame does not allow.
    Malformed,
    /// The frame's type is written in more bytes than it needs.
    LongerType,
}

impl Refusal {
    /// The transport error RFC 9000 section 12.4 names for it.
    fn code(&self) -> TransportErrorCode {
        match *self {
            Self::UnexpectedEnd | Self::InvalidFrameId | Self::Malformed => {
                TransportErrorCode::FRAME_ENCODING_ERROR
            }
            Self::LongerType => TransportErrorCode::PROTOCOL_VIOLATION,
        }
    }

    /// Why, for a person.
    fn reason(&self) -> &'static str {
        match *self {
            Self::UnexpectedEnd => "unexpected end",
            Self::InvalidFrameId => "invalid frame ID",
            Self::Malformed => "malformed",
            Self::LongerType => "frame type not in its shortest encoding",
        }
    }
}

impl From<UnexpectedEnd> for Refusal {
    fn from(_: UnexpectedEnd) -> Self {
        Self::UnexpectedEnd
    }
}

/// The ranges of packet numbers an ACK frame acknowledges, the largest
/// first.
#[derive(Debug, Clone)]
pub struct AckIter<'a> {
    largest: u64,
    data: &'a [u8],
}

impl<'a> AckIter<'a> {
    /// The ranges below `largest` that `data`, an ACK frame's first range
    /// and the gaps and ranges after it, says.
    fn new(largest: u64, data: &'a [u8]) -> Self {
        Self { largest, data }
    }
}

impl Iterator for AckIter<'_> {
    type Item = RangeInclusive<u64>;
    fn next(&mut self) -> Option<RangeInclusive<u64>> {
        // The ranges end where the data does. The reader checked every
        // range; one that does not hold ends them all the same.
        let Some(smallest) = self
            .data
            .get_var()
            .ok()
            .and_then(|block| self.largest.checked_sub(block))
        else {
            self.data = &[];
            return None;
        };
        let largest = self.largest;
        // The next range begins a gap below this one, where there is one.
        match self
            .data
            .get_var()
            .ok()
            .and_then(|gap| smallest.checked_sub(gap))
            .and_then(|next| next.checked_sub(2))
        {
            Some(next) => self.largest = next,
            None => self.data = &[],
        }
        Some(smallest..=largest)
    }
}

/// A `RESET_STREAM` frame (RFC 9000 section 19.4): the stream, the
/// application's error code and the stream's final size.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResetStream {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
    pub(crate) final_offset: VarInt,
}

impl FrameStruct for ResetStream {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

impl ResetStream {
    /// Writes the frame at the end of `out`.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::RESET_STREAM); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code); // <= 8 bytes
        out.write(self.final_offset); // <= 8 bytes
    }
}

/// A `STOP_SENDING` frame (RFC 9000 section 19.5): the stream and the
/// application's error code.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StopSending {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
}

impl FrameStruct for StopSending {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

impl StopSending {
    /// Writes the frame at the end of `out`.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::STOP_SENDING); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code); // <= 8 bytes
    }
}

/// A `NEW_CONNECTION_ID` frame (RFC 9000 section 19.15).
#[derive(Debug, Clone, Copy)]
pub(crate) struct NewConnectionId {
    pub(crate) sequence: u64,
    pub(crate) retire_prior_to: u64,
    pub(crate) id: ConnectionId,
    pub(crate) reset_token: ResetToken,
}

impl NewConnectionId {
    /// Writes the frame at the end of `out`.
    pub(crate) fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::NEW_CONNECTION_ID);
        out.write_var(self.sequence);
        out.write_var(self.retire_prior_to);
        self.id.encode_long(out);
        out.put_slice(&self.reset_token);
    }
}

impl FrameStruct for NewConnectionId {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 1 + MAX_CID_SIZE + RESET_TOKEN_SIZE;
}

/// Smallest number of bytes this type of frame is guaranteed to fit within.
pub(crate) const RETIRE_CONNECTION_ID_SIZE_BOUND: usize = 9;

/// An unreliable datagram
#[derive(Debug, Clone)]
pub struct Datagram {
    /// Payload
    pub data: Bytes,
}

impl FrameStruct for Datagram {
    const SIZE_BOUND: usize = 1 + 8;
}

impl Datagram {
    /// Writes the frame at the end of `out`, with its length where
    /// `length` says.
    pub(crate) fn encode(&self, length: bool, out: &mut Vec<u8>) {
        out.write(FrameType(*DATAGRAM_TYS.start() | u64::from(length))); // 1 byte
        if length {
            out.write_var(self.data.len() as u64); // <= 8 bytes
        }
        out.extend_from_slice(&self.data);
    }

    /// The bytes the frame takes, with its length where `length` says.
    pub(crate) fn size(&self, length: bool) -> usize {
        1 + if length {
            VarInt::encoded_size(self.data.len() as u64)
        } else {
            0
        } + self.data.len()
    }
}

/// An `ACK_FREQUENCY` frame (the ACK frequency draft, section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AckFrequency {
    pub(crate) sequence: VarInt,
    pub(crate) ack_eliciting_threshold: VarInt,
    pub(crate) request_max_ack_delay: VarInt,
    pub(crate) reordering_threshold: VarInt,
}

impl AckFrequency {
    /// Writes the frame at the end of `buffer`.
    pub(crate) fn encode<W: BufMut>(&self, buffer: &mut W) {
        buffer.write(FrameType::ACK_FREQUENCY);
        buffer.write(self.sequence);
        buffer.write(self.ack_eliciting_threshold);
        buffer.write(self.request_max_ack_delay);
        buffer.write(self.reordering_threshold);
    }
}

#[cfg(test)]
mod tests;
