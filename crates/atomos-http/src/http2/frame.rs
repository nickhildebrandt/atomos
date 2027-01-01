// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/frame/mod.rs`, `src/frame/head.rs`,
//! `src/frame/stream_id.rs`, `src/frame/reason.rs`, `src/frame/util.rs`,
//! `src/frame/data.rs`, `src/frame/headers.rs`, `src/frame/priority.rs`,
//! `src/frame/reset.rs`, `src/frame/settings.rs`, `src/frame/ping.rs`,
//! `src/frame/go_away.rs`, `src/frame/window_update.rs`; each refusal named by
//! the error code RFC 9113 gives it, a SETTINGS frame whose length is no
//! multiple of six and an acknowledgement with a payload refused as
//! `FRAME_SIZE_ERROR`, PRIORITY read only to be judged (RFC 9113 section
//! 5.3.2), `PUSH_PROMISE` and the extended CONNECT's setting left out, and
//! every frame written into the caller's buffer are atomos's own.
//!
//! What is h2's: the frame types, their flags and their loading and writing.
//!
//! HTTP/2's frames (RFC 9113 section 6): each read from its nine bytes of
//! head and its payload, judged as the section that defines it judges it,
//! and written after a buffer the connection sends. Nothing here keeps a
//! state: what a frame means for a stream is [`super::connection`]'s.

use std::fmt;

/// How long a frame's head is (RFC 9113 section 4.1).
pub(crate) const HEAD: usize = 9;

/// The connection preface a client sends first (RFC 9113 section 3.4).
pub(crate) const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The smallest frame size an endpoint may announce, and every endpoint's
/// until it does (RFC 9113 section 6.5.2).
pub(crate) const FRAME_SIZE: u32 = 16_384;

/// The largest frame size an endpoint may announce (RFC 9113 section
/// 6.5.2).
pub(crate) const FRAME_SIZE_MOST: u32 = (1 << 24) - 1;

/// The largest flow-control window (RFC 9113 section 6.9.1).
pub(crate) const WINDOW_MOST: u32 = (1 << 31) - 1;

/// The flow-control window every stream and the connection start with
/// (RFC 9113 section 6.9.2).
pub(crate) const WINDOW: u32 = 65_535;

/// The flag that ends a stream, on DATA and HEADERS.
pub(crate) const END_STREAM: u8 = 0x1;
/// The flag that acknowledges, on SETTINGS and PING.
pub(crate) const ACK: u8 = 0x1;
/// The flag that ends a field block, on HEADERS and CONTINUATION.
pub(crate) const END_HEADERS: u8 = 0x4;
/// The flag that says a payload is padded, on DATA and HEADERS.
pub(crate) const PADDED: u8 = 0x8;
/// The flag that says HEADERS carries a priority, deprecated (RFC 9113
/// section 5.3.2) but still to be read past.
const PRIORITY: u8 = 0x20;

/// A stream's identifier: 31 bits, odd for a client's streams and even for
/// a server's, zero for the connection itself (RFC 9113 section 5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u32);

impl StreamId {
    /// The connection's own: frames that rule the connection carry it.
    pub(crate) const CONNECTION: Self = Self(0);

    /// The identifier `value` names, its reserved bit cleared, as RFC 9113
    /// section 4.1 asks of a receiver.
    pub(crate) fn of(value: u32) -> Self {
        Self(value & WINDOW_MOST)
    }

    /// Its number.
    #[must_use]
    pub fn value(self) -> u32 {
        self.0
    }

    /// Whether it is the connection's own, zero.
    pub(crate) fn is_connection(self) -> bool {
        self.0 == 0
    }

    /// Whether a client opened it: odd.
    pub(crate) fn by_client(self) -> bool {
        self.0 % 2 == 1
    }

    /// The next identifier its opener may take, none past the last.
    pub(crate) fn next(self) -> Option<Self> {
        let next = self.0.checked_add(2)?;
        (next <= WINDOW_MOST).then_some(Self(next))
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "stream {}", self.0)
    }
}

/// Why a stream or the connection ends: RFC 9113 section 7's error codes,
/// and any code another endpoint sends, kept as it came (an unknown code
/// is taken as `INTERNAL_ERROR` would be, never refused, section 7).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(u32);

impl ErrorCode {
    /// The graceful end of a stream or the connection.
    pub const NO_ERROR: Self = Self(0);
    /// A protocol error, of no more specific kind.
    pub const PROTOCOL_ERROR: Self = Self(1);
    /// An error of the endpoint's own.
    pub const INTERNAL_ERROR: Self = Self(2);
    /// Flow control was broken.
    pub const FLOW_CONTROL_ERROR: Self = Self(3);
    /// SETTINGS were not acknowledged in time.
    pub const SETTINGS_TIMEOUT: Self = Self(4);
    /// A frame came on a stream half closed.
    pub const STREAM_CLOSED: Self = Self(5);
    /// A frame of a size it may not have.
    pub const FRAME_SIZE_ERROR: Self = Self(6);
    /// A stream refused before any of it was processed: it may be asked
    /// again.
    pub const REFUSED_STREAM: Self = Self(7);
    /// A stream no longer needed.
    pub const CANCEL: Self = Self(8);
    /// The field compression's state could not be kept.
    pub const COMPRESSION_ERROR: Self = Self(9);
    /// A tunnel's connection was reset or closed abnormally.
    pub const CONNECT_ERROR: Self = Self(10);
    /// The peer behaves in a way that costs more than it may.
    pub const ENHANCE_YOUR_CALM: Self = Self(11);
    /// The transport's security is below what HTTP/2 requires.
    pub const INADEQUATE_SECURITY: Self = Self(12);
    /// The endpoint requires HTTP/1.1 for the request.
    pub const HTTP_1_1_REQUIRED: Self = Self(13);

    /// The code `value` says.
    pub(crate) fn of(value: u32) -> Self {
        Self(value)
    }

    /// Its number.
    #[must_use]
    pub fn value(self) -> u32 {
        self.0
    }

    /// Its name as RFC 9113 section 7 writes it, none for a code it does
    /// not name.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        const NAMES: [&str; 14] = [
            "NO_ERROR",
            "PROTOCOL_ERROR",
            "INTERNAL_ERROR",
            "FLOW_CONTROL_ERROR",
            "SETTINGS_TIMEOUT",
            "STREAM_CLOSED",
            "FRAME_SIZE_ERROR",
            "REFUSED_STREAM",
            "CANCEL",
            "COMPRESSION_ERROR",
            "CONNECT_ERROR",
            "ENHANCE_YOUR_CALM",
            "INADEQUATE_SECURITY",
            "HTTP_1_1_REQUIRED",
        ];
        usize::try_from(self.0)
            .ok()
            .and_then(|index| NAMES.get(index))
            .copied()
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.word() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "error code {:#x}", self.0),
        }
    }
}

/// A frame's type (RFC 9113 section 6), unknown types kept to be passed
/// over (section 5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Data,
    Headers,
    Priority,
    Reset,
    Settings,
    PushPromise,
    Ping,
    GoAway,
    WindowUpdate,
    Continuation,
    Unknown,
}

impl Kind {
    /// The type `byte` names.
    fn of(byte: u8) -> Self {
        match byte {
            0 => Self::Data,
            1 => Self::Headers,
            2 => Self::Priority,
            3 => Self::Reset,
            4 => Self::Settings,
            5 => Self::PushPromise,
            6 => Self::Ping,
            7 => Self::GoAway,
            8 => Self::WindowUpdate,
            9 => Self::Continuation,
            _ => Self::Unknown,
        }
    }

    /// Its byte on the wire; [`Kind::Unknown`] is never written.
    fn byte(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Headers => 1,
            Self::Priority => 2,
            Self::Reset => 3,
            Self::Settings => 4,
            Self::PushPromise => 5,
            Self::Ping => 6,
            Self::GoAway => 7,
            Self::WindowUpdate => 8,
            Self::Continuation => 9,
            Self::Unknown => 0xff,
        }
    }
}

/// A frame's head: its payload's length, its type, its flags and its
/// stream (RFC 9113 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) length: u32,
    pub(crate) kind: Kind,
    pub(crate) flags: u8,
    pub(crate) stream: StreamId,
}

impl Head {
    /// The head the first nine bytes of `bytes` write; none where fewer
    /// came.
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let head: &[u8; HEAD] = bytes.get(..HEAD)?.try_into().ok()?;
        Some(Self {
            length: u32::from_be_bytes([0, head[0], head[1], head[2]]),
            kind: Kind::of(head[3]),
            flags: head[4],
            stream: StreamId::of(u32::from_be_bytes([head[5], head[6], head[7], head[8]])),
        })
    }

    /// Whether it carries `flag`.
    pub(crate) fn has(self, flag: u8) -> bool {
        self.flags & flag == flag
    }

    /// Its type's name, for what is said of it.
    pub(crate) fn kind_word(self) -> &'static str {
        kind_word(self.kind)
    }
}

/// Writes a frame's head after `out`: `length` must fit in 24 bits, which
/// every caller's frame does, being bounded by the peer's frame size.
fn head(out: &mut Vec<u8>, length: usize, kind: Kind, flags: u8, stream: StreamId) {
    let length = u32::try_from(length)
        .unwrap_or(FRAME_SIZE_MOST)
        .to_be_bytes();
    out.extend_from_slice(&length[1..]);
    out.push(kind.byte());
    out.push(flags);
    out.extend_from_slice(&stream.0.to_be_bytes());
}

/// The four bytes at `at` of `payload`, big-endian; the caller has judged
/// the payload's length.
fn word(payload: &[u8], at: usize) -> u32 {
    let bytes = payload
        .get(at..at + 4)
        .and_then(|slice| slice.try_into().ok());
    u32::from_be_bytes(bytes.unwrap_or_default())
}

atomos_error::error! {
    /// Why a frame does not read: a connection error of `FRAME_SIZE_ERROR` or
    /// `PROTOCOL_ERROR`, or a stream error of `PROTOCOL_ERROR`, each as the
    /// section defining the frame says.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unreadable {
        /// A frame whose payload's length its type does not allow.
        #[error(
            "a {kind} frame of {length} bytes, a length its type does not have (RFC 9113 section 6)"
        )]
        Size {
            /// The frame's type, as RFC 9113 names it.
            kind: &'static str,
            /// Its payload's length.
            length: u32,
        },
        /// A frame larger than the frame size announced.
        #[error(
            "a frame of {length} bytes, past the {most} this endpoint announced (RFC 9113 section 4.2)"
        )]
        Large {
            /// Its payload's length.
            length: u32,
            /// The frame size announced.
            most: u32,
        },
        /// Padding as long as the payload or longer.
        #[error("a frame's padding is as long as its payload or longer (RFC 9113 section 6.1)")]
        Padding,
        /// A frame on the connection's stream that only a stream carries, or
        /// on a stream that only the connection carries.
        #[error("a {kind} frame on {stream}, where its type is not sent (RFC 9113 section 6)")]
        Stream {
            /// The frame's type.
            kind: &'static str,
            /// The stream it came on.
            stream: StreamId,
        },
        /// A setting of a value it may not take.
        #[error(
            "the setting {setting:#x} of {value}, a value it does not take (RFC 9113 section 6.5.2)"
        )]
        Setting {
            /// The setting's identifier.
            setting: u16,
            /// Its value.
            value: u32,
        },
        /// A stream that depends on itself (RFC 9113 section 5.3.1): a stream
        /// error.
        #[error("{stream} depends on itself (RFC 9113 section 5.3.1)")]
        Dependency {
            /// The stream.
            stream: StreamId,
        },
    }
}

impl Unreadable {
    /// The error code it is answered with.
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Self::Size { .. } | Self::Large { .. } => ErrorCode::FRAME_SIZE_ERROR,
            Self::Setting { setting: 4, .. } => ErrorCode::FLOW_CONTROL_ERROR,
            Self::Padding
            | Self::Stream { .. }
            | Self::Setting { .. }
            | Self::Dependency { .. } => ErrorCode::PROTOCOL_ERROR,
        }
    }
}

/// The payload of a frame that may be padded, the padding taken off: what
/// lies between the pad length's byte and the padding.
pub(crate) fn unpadded(head: Head, payload: &[u8]) -> Result<&[u8], Unreadable> {
    if !head.has(PADDED) {
        return Ok(payload);
    }
    let (&padding, rest) = payload.split_first().ok_or(Unreadable::Padding)?;
    let padding = usize::from(padding);
    if padding >= payload.len() {
        return Err(Unreadable::Padding);
    }
    Ok(&rest[..rest.len() - padding])
}

/// The field block fragment of a HEADERS frame (RFC 9113 section 6.2):
/// its padding and its deprecated priority taken off, and whether that
/// priority makes the stream depend on itself -- a stream error (section
/// 5.3.1) that is raised only after the fragment's fields are decoded, so
/// that the connection's HPACK state is kept (h2 0.4.21 resets the stream
/// without decoding them).
pub(crate) fn fragment(head: Head, payload: &[u8]) -> Result<(&[u8], bool), Unreadable> {
    let payload = unpadded(head, payload)?;
    if !head.has(PRIORITY) {
        return Ok((payload, false));
    }
    // The exclusive bit, a stream dependency and a weight (section 6.2).
    let dependency = payload.get(..5).ok_or(Unreadable::Size {
        kind: "HEADERS",
        length: head.length,
    })?;
    Ok((
        &payload[5..],
        StreamId::of(word(dependency, 0)) == head.stream,
    ))
}

/// A PRIORITY frame judged and passed over (RFC 9113 section 6.3): on a
/// stream, five bytes long, not depending on its own stream. RFC 9113
/// deprecated the priority signalling; its frames are read and their
/// content ignored. A wrong length and a dependency on itself are stream
/// errors, which the caller raises.
pub(crate) fn priority(head: Head, payload: &[u8]) -> Result<(), Unreadable> {
    if head.stream.is_connection() {
        return Err(Unreadable::Stream {
            kind: "PRIORITY",
            stream: head.stream,
        });
    }
    if payload.len() != 5 {
        return Err(Unreadable::Size {
            kind: "PRIORITY",
            length: head.length,
        });
    }
    if StreamId::of(word(payload, 0)) == head.stream {
        return Err(Unreadable::Dependency {
            stream: head.stream,
        });
    }
    Ok(())
}

/// A `RST_STREAM` frame's error code (RFC 9113 section 6.4).
pub(crate) fn reset(head: Head, payload: &[u8]) -> Result<ErrorCode, Unreadable> {
    if head.stream.is_connection() {
        return Err(Unreadable::Stream {
            kind: "RST_STREAM",
            stream: head.stream,
        });
    }
    if payload.len() != 4 {
        return Err(Unreadable::Size {
            kind: "RST_STREAM",
            length: head.length,
        });
    }
    Ok(ErrorCode::of(word(payload, 0)))
}

/// A `WINDOW_UPDATE` frame's increment (RFC 9113 section 6.9), its reserved
/// bit cleared; an increment of zero is the receiver's to judge, as a
/// stream error or a connection error by where it came.
pub(crate) fn window_update(head: Head, payload: &[u8]) -> Result<u32, Unreadable> {
    if payload.len() != 4 {
        return Err(Unreadable::Size {
            kind: "WINDOW_UPDATE",
            length: head.length,
        });
    }
    Ok(word(payload, 0) & WINDOW_MOST)
}

/// A PING frame's eight bytes (RFC 9113 section 6.7).
pub(crate) fn ping(head: Head, payload: &[u8]) -> Result<[u8; 8], Unreadable> {
    if !head.stream.is_connection() {
        return Err(Unreadable::Stream {
            kind: "PING",
            stream: head.stream,
        });
    }
    payload.try_into().map_err(|_| Unreadable::Size {
        kind: "PING",
        length: head.length,
    })
}

/// A GOAWAY frame (RFC 9113 section 6.8): the last stream its sender
/// processed, why it goes, and its debug data's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GoAway<'payload> {
    pub(crate) last: StreamId,
    pub(crate) code: ErrorCode,
    pub(crate) debug: &'payload [u8],
}

/// A GOAWAY frame read.
pub(crate) fn go_away(head: Head, payload: &[u8]) -> Result<GoAway<'_>, Unreadable> {
    if !head.stream.is_connection() {
        return Err(Unreadable::Stream {
            kind: "GOAWAY",
            stream: head.stream,
        });
    }
    if payload.len() < 8 {
        return Err(Unreadable::Size {
            kind: "GOAWAY",
            length: head.length,
        });
    }
    Ok(GoAway {
        last: StreamId::of(word(payload, 0)),
        code: ErrorCode::of(word(payload, 4)),
        debug: &payload[8..],
    })
}

/// The settings a SETTINGS frame changes (RFC 9113 section 6.5.2), each
/// none where the frame leaves it as it is. Settings of identifiers this
/// endpoint does not know are passed over, as section 6.5.2 asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Settings {
    pub(crate) header_table_size: Option<u32>,
    pub(crate) enable_push: Option<bool>,
    pub(crate) max_concurrent_streams: Option<u32>,
    pub(crate) initial_window_size: Option<u32>,
    pub(crate) max_frame_size: Option<u32>,
    pub(crate) max_header_list_size: Option<u32>,
}

/// What a SETTINGS frame says: settings, or the acknowledgement of the
/// sender's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Setting {
    Changed(Settings),
    Acknowledged,
}

/// A SETTINGS frame read and judged.
pub(crate) fn settings(head: Head, payload: &[u8]) -> Result<Setting, Unreadable> {
    if !head.stream.is_connection() {
        return Err(Unreadable::Stream {
            kind: "SETTINGS",
            stream: head.stream,
        });
    }
    if head.has(ACK) {
        // An acknowledgement carries nothing (section 6.5).
        if !payload.is_empty() {
            return Err(Unreadable::Size {
                kind: "SETTINGS",
                length: head.length,
            });
        }
        return Ok(Setting::Acknowledged);
    }
    if payload.len() % 6 != 0 {
        return Err(Unreadable::Size {
            kind: "SETTINGS",
            length: head.length,
        });
    }
    let mut settings = Settings::default();
    for setting in payload.as_chunks::<6>().0 {
        let identifier = u16::from_be_bytes([setting[0], setting[1]]);
        let value = word(setting, 2);
        let refused = Unreadable::Setting {
            setting: identifier,
            value,
        };
        match identifier {
            1 => settings.header_table_size = Some(value),
            2 if value > 1 => return Err(refused),
            2 => settings.enable_push = Some(value == 1),
            3 => settings.max_concurrent_streams = Some(value),
            4 if value > WINDOW_MOST => return Err(refused),
            4 => settings.initial_window_size = Some(value),
            5 if !(FRAME_SIZE..=FRAME_SIZE_MOST).contains(&value) => return Err(refused),
            5 => settings.max_frame_size = Some(value),
            6 => settings.max_header_list_size = Some(value),
            _ => {}
        }
    }
    Ok(Setting::Changed(settings))
}

/// Writes a SETTINGS frame of `settings` after `out`.
pub(crate) fn write_settings(out: &mut Vec<u8>, settings: &Settings) {
    let entries = [
        (1, settings.header_table_size),
        (2, settings.enable_push.map(u32::from)),
        (3, settings.max_concurrent_streams),
        (4, settings.initial_window_size),
        (5, settings.max_frame_size),
        (6, settings.max_header_list_size),
    ];
    let count = entries.iter().filter(|(_, value)| value.is_some()).count();
    head(out, count * 6, Kind::Settings, 0, StreamId::CONNECTION);
    for (identifier, value) in entries {
        if let Some(value) = value {
            out.extend_from_slice(&u16::to_be_bytes(identifier));
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Writes the acknowledgement of the peer's settings after `out`.
pub(crate) fn write_settings_acknowledgement(out: &mut Vec<u8>) {
    head(out, 0, Kind::Settings, ACK, StreamId::CONNECTION);
}

/// Writes a PING frame after `out`: an acknowledgement where `ack`.
pub(crate) fn write_ping(out: &mut Vec<u8>, payload: [u8; 8], ack: bool) {
    head(
        out,
        8,
        Kind::Ping,
        if ack { ACK } else { 0 },
        StreamId::CONNECTION,
    );
    out.extend_from_slice(&payload);
}

/// Writes a GOAWAY frame after `out`, with no debug data: what went wrong
/// is said to the caller, never to the peer.
pub(crate) fn write_go_away(out: &mut Vec<u8>, last: StreamId, code: ErrorCode) {
    head(out, 8, Kind::GoAway, 0, StreamId::CONNECTION);
    out.extend_from_slice(&last.0.to_be_bytes());
    out.extend_from_slice(&code.0.to_be_bytes());
}

/// Writes a `RST_STREAM` frame after `out`.
pub(crate) fn write_reset(out: &mut Vec<u8>, stream: StreamId, code: ErrorCode) {
    head(out, 4, Kind::Reset, 0, stream);
    out.extend_from_slice(&code.0.to_be_bytes());
}

/// Writes a `WINDOW_UPDATE` frame after `out`.
pub(crate) fn write_window_update(out: &mut Vec<u8>, stream: StreamId, increment: u32) {
    head(out, 4, Kind::WindowUpdate, 0, stream);
    out.extend_from_slice(&increment.to_be_bytes());
}

/// Writes a DATA frame of `data` after `out`, ending its stream where
/// `end`; `data` is at most the peer's frame size, as the sender cut it.
pub(crate) fn write_data(out: &mut Vec<u8>, stream: StreamId, data: &[u8], end: bool) {
    head(
        out,
        data.len(),
        Kind::Data,
        if end { END_STREAM } else { 0 },
        stream,
    );
    out.extend_from_slice(data);
}

/// Writes the field block `block` as a HEADERS frame and as many
/// CONTINUATION frames as `frame_size` cuts it into, ending its stream
/// where `end` (RFC 9113 section 4.3).
pub(crate) fn write_field_block(
    out: &mut Vec<u8>,
    stream: StreamId,
    block: &[u8],
    end: bool,
    frame_size: u32,
) {
    let most = usize::try_from(frame_size).unwrap_or(usize::MAX).max(1);
    let mut pieces = block.chunks(most);
    let first = pieces.next().unwrap_or_default();
    let alone = block.len() <= most;
    let flags = if end { END_STREAM } else { 0 } | if alone { END_HEADERS } else { 0 };
    head(out, first.len(), Kind::Headers, flags, stream);
    out.extend_from_slice(first);
    let mut rest = pieces.peekable();
    while let Some(piece) = rest.next() {
        let last = rest.peek().is_none();
        head(
            out,
            piece.len(),
            Kind::Continuation,
            if last { END_HEADERS } else { 0 },
            stream,
        );
        out.extend_from_slice(piece);
    }
}

/// The name RFC 9113 gives a frame's type, for what is said of it.
pub(crate) fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Data => "DATA",
        Kind::Headers => "HEADERS",
        Kind::Priority => "PRIORITY",
        Kind::Reset => "RST_STREAM",
        Kind::Settings => "SETTINGS",
        Kind::PushPromise => "PUSH_PROMISE",
        Kind::Ping => "PING",
        Kind::GoAway => "GOAWAY",
        Kind::WindowUpdate => "WINDOW_UPDATE",
        Kind::Continuation => "CONTINUATION",
        Kind::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ErrorCode, GoAway, HEAD, Head, Kind, Setting, Settings, StreamId, Unreadable, WINDOW_MOST,
        fragment, go_away, kind_word, ping, priority, reset, settings, unpadded, window_update,
        write_data, write_field_block, write_go_away, write_ping, write_reset, write_settings,
        write_settings_acknowledgement, write_window_update,
    };

    fn head(length: u32, kind: Kind, flags: u8, stream: u32) -> Head {
        Head {
            length,
            kind,
            flags,
            stream: StreamId::of(stream),
        }
    }

    // Ports h2 0.4.21: src/frame/mod.rs test_unpack_octets_4
    #[test]
    fn a_head_reads_as_it_is_written_and_waits_for_its_nine_bytes() {
        // Round trip over every type, the reserved bit cleared on reading
        // (RFC 9113 section 4.1).
        let mut out = Vec::new();
        write_reset(&mut out, StreamId::of(7), ErrorCode::CANCEL);
        assert_eq!(out, [0, 0, 4, 3, 0, 0, 0, 0, 7, 0, 0, 0, 8]);
        assert_eq!(
            Head::read(&out),
            Some(head(4, Kind::Reset, 0, 7)),
            "{out:?}"
        );
        assert_eq!(Head::read(&out[..HEAD - 1]), None);
        let reserved = [0, 0, 0, 0, 0, 0x80, 0, 0, 1];
        assert_eq!(
            Head::read(&reserved).map(|head| head.stream),
            Some(StreamId::of(1))
        );
        for byte in 0..=10 {
            let kind = super::Kind::of(byte);
            if kind != Kind::Unknown {
                assert_eq!(kind.byte(), byte);
            }
            assert_ne!(kind_word(kind), "");
        }
        assert_eq!(Kind::Unknown.byte(), 0xff);
    }

    #[test]
    fn a_stream_identifier_says_its_opener_and_ends_at_its_last() {
        // Ports h2 0.4.21: src/frame/stream_id.rs (no tests; its methods,
        // each one case).
        assert!(StreamId::of(1).by_client());
        assert!(!StreamId::of(2).by_client());
        assert!(StreamId::CONNECTION.is_connection());
        assert_eq!(StreamId::of(1).next(), Some(StreamId::of(3)));
        assert_eq!(StreamId::of(WINDOW_MOST).next(), None);
        assert_eq!(StreamId::of(u32::MAX), StreamId::of(WINDOW_MOST));
        assert_eq!(StreamId::of(5).to_string(), "stream 5");
        assert_eq!(StreamId::of(5).value(), 5);
    }

    #[test]
    fn every_error_code_rfc_9113_names_is_said_by_its_name_and_others_by_number() {
        // Ports h2 0.4.21: src/frame/reason.rs (no tests; its names, each
        // one case).
        assert_eq!(ErrorCode::NO_ERROR.to_string(), "NO_ERROR");
        assert_eq!(
            ErrorCode::HTTP_1_1_REQUIRED.to_string(),
            "HTTP_1_1_REQUIRED"
        );
        assert_eq!(format!("{:?}", ErrorCode::CANCEL), "CANCEL");
        assert_eq!(ErrorCode::of(0x1f).to_string(), "error code 0x1f");
        assert_eq!(ErrorCode::of(0x1f).word(), None);
        assert_eq!(ErrorCode::ENHANCE_YOUR_CALM.value(), 11);
        for (value, code) in [
            ErrorCode::NO_ERROR,
            ErrorCode::PROTOCOL_ERROR,
            ErrorCode::INTERNAL_ERROR,
            ErrorCode::FLOW_CONTROL_ERROR,
            ErrorCode::SETTINGS_TIMEOUT,
            ErrorCode::STREAM_CLOSED,
            ErrorCode::FRAME_SIZE_ERROR,
            ErrorCode::REFUSED_STREAM,
            ErrorCode::CANCEL,
            ErrorCode::COMPRESSION_ERROR,
            ErrorCode::CONNECT_ERROR,
            ErrorCode::ENHANCE_YOUR_CALM,
            ErrorCode::INADEQUATE_SECURITY,
            ErrorCode::HTTP_1_1_REQUIRED,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(u32::try_from(value).ok(), Some(code.value()));
            assert!(code.word().is_some());
        }
    }

    // Ports h2 0.4.21: src/frame/data.rs padding_overhead_no_padding
    // Ports h2 0.4.21: src/frame/data.rs padding_overhead_small
    // Ports h2 0.4.21: src/frame/data.rs padding_overhead_max_does_not_overflow
    // Ports h2 0.4.21: src/frame/data.rs padding_overhead_max_with_data
    #[test]
    fn padding_is_taken_off_and_padding_as_long_as_the_payload_refused() {
        // Boundary of RFC 9113 section 6.1: padding of the payload's whole
        // length less one byte, and of its whole length.
        let padded = head(0, Kind::Data, 0x8, 1);
        assert_eq!(unpadded(padded, &[2, b'a', 0, 0]), Ok(&b"a"[..]));
        assert_eq!(unpadded(padded, &[3, b'a', 0, 0]), Ok(&b""[..]));
        assert_eq!(unpadded(padded, &[4, b'a', 0, 0]), Err(Unreadable::Padding));
        assert_eq!(unpadded(padded, &[]), Err(Unreadable::Padding));
        // 255 bytes of padding after an empty payload: the most there is.
        let mut most = vec![255];
        most.extend([0; 255]);
        assert_eq!(unpadded(padded, &most), Ok(&b""[..]));
        assert_eq!(unpadded(head(0, Kind::Data, 0, 1), b"xy"), Ok(&b"xy"[..]));
    }

    #[test]
    fn a_headers_frame_s_priority_is_passed_over_and_a_dependency_on_itself_said() {
        // Ports h2 0.4.21: src/frame/headers.rs load's priority (no test
        // upstream). Partition: no flags, priority, priority and padding,
        // a self dependency, a priority cut short.
        let plain = head(3, Kind::Headers, 0x4, 3);
        assert_eq!(fragment(plain, b"abc"), Ok((&b"abc"[..], false)));
        let prioritised = head(8, Kind::Headers, 0x24, 3);
        assert_eq!(
            fragment(prioritised, &[0, 0, 0, 1, 16, b'a', b'b', b'c']),
            Ok((&b"abc"[..], false))
        );
        let both = head(10, Kind::Headers, 0x2c, 3);
        assert_eq!(
            fragment(both, &[2, 0, 0, 0, 1, 16, b'a', b'b', 0, 9]),
            Ok((&b"ab"[..], false))
        );
        assert_eq!(
            fragment(prioritised, &[0x80, 0, 0, 3, 16, b'x']),
            Ok((&b"x"[..], true))
        );
        assert_eq!(
            fragment(head(4, Kind::Headers, 0x20, 3), &[0, 0, 0, 1]),
            Err(Unreadable::Size {
                kind: "HEADERS",
                length: 4
            })
        );
    }

    #[test]
    fn the_control_frames_are_judged_by_their_length_and_their_stream() {
        // One case per refusal RFC 9113 section 6 names for each type.
        assert_eq!(
            priority(head(5, Kind::Priority, 0, 3), &[0, 0, 0, 1, 0]),
            Ok(())
        );
        assert_eq!(
            priority(head(5, Kind::Priority, 0, 0), &[0; 5]),
            Err(Unreadable::Stream {
                kind: "PRIORITY",
                stream: StreamId::CONNECTION
            })
        );
        assert_eq!(
            priority(head(4, Kind::Priority, 0, 3), &[0; 4]).map_err(Unreadable::code),
            Err(ErrorCode::FRAME_SIZE_ERROR)
        );
        assert_eq!(
            priority(head(5, Kind::Priority, 0, 3), &[0, 0, 0, 3, 0]).map_err(Unreadable::code),
            Err(ErrorCode::PROTOCOL_ERROR)
        );
        assert_eq!(
            reset(head(4, Kind::Reset, 0, 1), &[0, 0, 0, 8]),
            Ok(ErrorCode::CANCEL)
        );
        assert!(reset(head(4, Kind::Reset, 0, 0), &[0; 4]).is_err());
        assert!(reset(head(3, Kind::Reset, 0, 1), &[0; 3]).is_err());
        assert_eq!(
            window_update(head(4, Kind::WindowUpdate, 0, 0), &[0x80, 0, 0, 1]),
            Ok(1)
        );
        assert_eq!(
            window_update(head(4, Kind::WindowUpdate, 0, 1), &[0; 4]),
            Ok(0)
        );
        assert!(window_update(head(5, Kind::WindowUpdate, 0, 1), &[0; 5]).is_err());
        assert_eq!(ping(head(8, Kind::Ping, 0, 0), &[7; 8]), Ok([7; 8]));
        assert!(ping(head(8, Kind::Ping, 0, 1), &[7; 8]).is_err());
        assert_eq!(
            ping(head(7, Kind::Ping, 0, 0), &[7; 7]).map_err(Unreadable::code),
            Err(ErrorCode::FRAME_SIZE_ERROR)
        );
        assert_eq!(
            go_away(
                head(10, Kind::GoAway, 0, 0),
                &[0x80, 0, 0, 5, 0, 0, 0, 11, b'h', b'i']
            ),
            Ok(GoAway {
                last: StreamId::of(5),
                code: ErrorCode::ENHANCE_YOUR_CALM,
                debug: b"hi"
            })
        );
        assert!(go_away(head(8, Kind::GoAway, 0, 1), &[0; 8]).is_err());
        assert!(go_away(head(7, Kind::GoAway, 0, 0), &[0; 7]).is_err());
    }

    #[test]
    fn settings_read_as_written_unknown_ones_passed_over_and_bad_values_refused() {
        // Round trip, then RFC 9113 section 6.5's and 6.5.2's refusals,
        // each one case, each with its error code.
        let all = Settings {
            header_table_size: Some(0),
            enable_push: Some(false),
            max_concurrent_streams: Some(100),
            initial_window_size: Some(1 << 20),
            max_frame_size: Some(1 << 14),
            max_header_list_size: Some(1 << 16),
        };
        let mut out = Vec::new();
        write_settings(&mut out, &all);
        let read = Head::read(&out).expect("a head");
        assert_eq!(read.length, 36);
        assert_eq!(settings(read, &out[HEAD..]), Ok(Setting::Changed(all)));
        let mut none = Vec::new();
        write_settings(&mut none, &Settings::default());
        assert_eq!(none.len(), HEAD);
        let unknown = [0, 0x10, 0, 0, 0, 1];
        assert_eq!(
            settings(head(6, Kind::Settings, 0, 0), &unknown),
            Ok(Setting::Changed(Settings::default()))
        );
        let mut ack = Vec::new();
        write_settings_acknowledgement(&mut ack);
        assert_eq!(
            settings(Head::read(&ack).expect("a head"), &[]),
            Ok(Setting::Acknowledged)
        );
        for (flags, stream, payload, code) in [
            (1, 0, &[0, 1, 0, 0, 0, 0][..], ErrorCode::FRAME_SIZE_ERROR),
            (0, 0, &[0, 1, 0, 0, 0][..], ErrorCode::FRAME_SIZE_ERROR),
            (0, 1, &[][..], ErrorCode::PROTOCOL_ERROR),
            (0, 0, &[0, 2, 0, 0, 0, 2][..], ErrorCode::PROTOCOL_ERROR),
            (
                0,
                0,
                &[0, 4, 0x80, 0, 0, 0][..],
                ErrorCode::FLOW_CONTROL_ERROR,
            ),
            (
                0,
                0,
                &[0, 5, 0, 0, 0x3f, 0xff][..],
                ErrorCode::PROTOCOL_ERROR,
            ),
            (0, 0, &[0, 5, 1, 0, 0, 0][..], ErrorCode::PROTOCOL_ERROR),
        ] {
            let length = u32::try_from(payload.len()).unwrap_or_default();
            assert_eq!(
                settings(head(length, Kind::Settings, flags, stream), payload)
                    .map_err(Unreadable::code),
                Err(code),
                "{payload:?}"
            );
        }
    }

    #[test]
    fn a_field_block_is_cut_into_continuations_at_the_frame_size() {
        // Boundary: a block of the frame size, one byte past it, two frames
        // past it.
        let mut out = Vec::new();
        write_field_block(&mut out, StreamId::of(1), b"abcd", true, 4);
        assert_eq!(out, [0, 0, 4, 1, 5, 0, 0, 0, 1, b'a', b'b', b'c', b'd']);
        out.clear();
        write_field_block(&mut out, StreamId::of(1), b"abcde", false, 4);
        assert_eq!(
            out,
            [
                0, 0, 4, 1, 0, 0, 0, 0, 1, b'a', b'b', b'c', b'd', 0, 0, 1, 9, 4, 0, 0, 0, 1, b'e'
            ]
        );
        out.clear();
        write_field_block(&mut out, StreamId::of(3), b"abcdefghi", false, 4);
        let heads: Vec<_> = [0, 13, 26]
            .iter()
            .map(|&at| Head::read(&out[at..]).expect("a head"))
            .collect();
        assert_eq!(heads[0].kind, Kind::Headers);
        assert_eq!(heads[0].flags, 0);
        assert_eq!(heads[1].kind, Kind::Continuation);
        assert_eq!(heads[1].flags, 0);
        assert_eq!(heads[2].flags, 0x4);
        assert_eq!(heads[2].length, 1);
        out.clear();
        write_field_block(&mut out, StreamId::of(1), b"", false, 4);
        assert_eq!(out, [0, 0, 0, 1, 4, 0, 0, 0, 1]);
    }

    #[test]
    fn the_other_frames_are_written_as_rfc_9113_lays_them_out() {
        let mut out = Vec::new();
        write_ping(&mut out, [1; 8], true);
        assert_eq!(&out[..HEAD], [0, 0, 8, 6, 1, 0, 0, 0, 0]);
        out.clear();
        write_go_away(&mut out, StreamId::of(9), ErrorCode::PROTOCOL_ERROR);
        assert_eq!(out, [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 1]);
        out.clear();
        write_window_update(&mut out, StreamId::of(1), 10);
        assert_eq!(out, [0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 10]);
        out.clear();
        write_data(&mut out, StreamId::of(1), b"ok", true);
        assert_eq!(out, [0, 0, 2, 0, 1, 0, 0, 0, 1, b'o', b'k']);
        assert_eq!(
            Unreadable::Large {
                length: 20000,
                most: 16384
            }
            .to_string(),
            "a frame of 20000 bytes, past the 16384 this endpoint announced (RFC 9113 section 4.2)"
        );
    }
}
