// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/lib.rs`, `src/client.rs`, `src/server.rs`,
//! `src/share.rs`, `src/error.rs`, `src/proto/mod.rs`; its form written anew --
//! no handle, no future, no waker, one owner, events and commands by stream
//! (decision 0436) -- is atomos's own.
//!
//! What is h2's: what a client and a server may do on a connection -- open a
//! stream with a request, answer one, send content within the windows, give a
//! window back by what was consumed, end with trailers, reset, go away.
//!
//! HTTP/2 (RFC 9113) without any input or output, adopted from h2 0.4.21
//! (decision 0436; the crate's `ATTRIBUTION.md`): its frames, its field
//! compression (HPACK, RFC 7541) and its streams' state machine, every
//! flood class of 2023 to 2026 bounded by a limit the caller states.
//!
//! A connection is one machine, owned by its driver, as HTTP/1.1's are: the
//! driver gives it the bytes it read ([`Server::receive`]), takes its
//! events ([`Server::event`]) -- a request, content, trailers, a reset, a
//! window opened, the peer going away, the end -- and sends what it wrote
//! ([`Server::transmit`]). The caller answers by stream: a head, content as
//! far as the windows let it go, trailers, a reset. No queue holds a
//! caller's content: [`Server::send`] writes what the windows and
//! [`Limits::output`] allow and says how much, and an [`Event::Window`]
//! says when more may go, `transmit` when the output emptied. Every byte
//! the machine writes counts against that one bound, its own replies --
//! acknowledgements, resets, GOAWAY -- as much as the caller's content:
//! while what it wrote and has not transmitted holds [`Limits::output`] or
//! more, it takes nothing and reads no frame, so a peer that does not read
//! what it is sent stops being read, its replies never more than the bound
//! and those of one frame; content
//! that comes is handed out of the receive buffer without a copy, and
//! granted to the peer again as the caller says it consumed it
//! ([`Server::consume`]). Nothing here reads a socket, keeps a clock or
//! starts a thread: the counted limits are counted per span, and the
//! driver begins a span ([`Server::next_span`]) at its own interval.
//!
//! A message is the crate's one model, whichever version carries it: a
//! [`Request`] with its [`Authority`], a [`Response`], [`Fields`]. Server
//! push is not offered and is refused (RFC 9113 section 8.4); the priority
//! signalling RFC 9113 deprecated is read and ignored (section 5.3.2); the
//! extended CONNECT of RFC 8441 is not offered.
//!
//! The limits a server needs against the attacks HTTP/2 has seen are
//! [`Limits`]' fields: the streams a peer opens at once, counting a stream
//! it reset until the caller let its work go (Rapid Reset,
//! CVE-2023-44487; RUSTSEC-2023-0034); the resets a peer sends and those
//! this endpoint sends because of it in a span (`MadeYouReset`,
//! CVE-2025-8671; RUSTSEC-2024-0003); a field list's decoded size, 32 bytes
//! a field (the HPACK bomb, RUSTSEC-2026-0389); a field block's
//! CONTINUATION frames (RUSTSEC-2024-0332); the frames that carry nothing,
//! empty DATA among them (RUSTSEC-2026-0258); PING and SETTINGS in a span;
//! and the streams a connection opens in its life. Past a count of a
//! span, or a block's CONTINUATION frames, the connection ends with GOAWAY
//! and `ENHANCE_YOUR_CALM`; past the streams at once a stream is refused,
//! past the streams of its life the connection goes away gracefully, and a
//! field list past its limit is refused on its stream (past four times it,
//! the connection ends).
//!
//! A request that does not read as HTTP/2 carries one, or whose field list
//! is past its limit, is handed to the caller ([`Event::Malformed`]) before
//! any frame is written, its stream kept for the caller's one final
//! response -- its problem, `400` or `431` -- for at most two spans, and
//! counted with the streams this endpoint resets because of its peer.

mod connection;
mod fields;
mod frame;
mod hpack;
mod stream;

use crate::authority::{Authority, Scheme, Target};
use crate::{Fields, Invalid, Request, Response};
use connection::{Connection, Next, Pending, Side};
use fields::Message;

pub use fields::{Content, Malformed};
pub use frame::{ErrorCode, StreamId, Unreadable};
pub use hpack::Undecodable;
#[cfg(feature = "harness")]
pub use hpack::harness;

/// What a connection holds now (its [`Client::footprint`] or
/// [`Server::footprint`]): each bounded by its [`Limits`] or by the
/// protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footprint {
    /// The streams it keeps: open, or ended and still held for the
    /// caller's work.
    pub streams: usize,
    /// The streams it reset and remembers, so that what the peer sent
    /// before it learned of a reset is passed over: at most twice
    /// [`Limits::streams`], and at least 50.
    pub resets: usize,
    /// The bytes received and not yet read as frames: at most a frame of
    /// [`Limits::frame`] and its head.
    pub input: usize,
    /// The bytes written and not yet transmitted: at most
    /// [`Limits::output`] and the replies to one frame, and what a caller
    /// wrote since -- heads, and the reset after an answer to a malformed
    /// request that had not ended -- and the resets [`Server::next_span`]
    /// writes for malformed requests left unanswered.
    pub output: usize,
    /// The bytes its buffers hold allocated, used or not: the receive
    /// buffer (at most a frame and its head), the output's (as large as
    /// `output` came to be, or the buffer a `transmit` gave it in its
    /// place), and a field block's, its decoded fields' and its strings'
    /// buffers, each given back to 4 KiB once its block is read or
    /// written; the storage of its map of streams and of its queues of
    /// events, resets and window updates (not what an event waiting there
    /// owns, a request's fields, which are the caller's once taken); and
    /// the storage of its field compression's tables, the decoder's list
    /// of entries and the encoder's index and list, which keep their room
    /// once entries are evicted.
    pub buffers: usize,
    /// The bytes its field compression's two dynamic tables take, as RFC
    /// 7541 section 4.1 counts them: at most [`Limits::field_table`] (or
    /// 4,096 until the peer acknowledged it) and the 4,096 the peer's
    /// table is kept at.
    pub tables: usize,
}

/// What an endpoint takes from its peer before it refuses: each the
/// caller's value, announced in SETTINGS where RFC 9113 has a setting for
/// it and held whether or not the peer heeds it (API-1118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The streams the peer may have open at once
    /// (`SETTINGS_MAX_CONCURRENT_STREAMS`), a stream it reset counted until
    /// the caller lets its work go; one more is refused with
    /// `REFUSED_STREAM`.
    pub streams: u32,
    /// The most bytes a field list may decode to, each field counted as its
    /// name, its value and 32 bytes (`SETTINGS_MAX_HEADER_LIST_SIZE`): a
    /// server answers a request past it `431`, a client resets the stream;
    /// one past four times it ends the connection.
    pub field_list: u32,
    /// The bytes of the dynamic table the peer's field compression may
    /// use (`SETTINGS_HEADER_TABLE_SIZE`).
    pub field_table: u32,
    /// The largest frame the peer may send (`SETTINGS_MAX_FRAME_SIZE`),
    /// from 16384 to 2^24-1.
    pub frame: u32,
    /// The window each stream opens with (`SETTINGS_INITIAL_WINDOW_SIZE`),
    /// at most 2^31-1: what the peer may send on a stream before the
    /// caller consumed it.
    pub stream_window: u32,
    /// The window the connection keeps open, at most 2^31-1: what the peer
    /// may send on all streams before the caller consumed it.
    pub connection_window: u32,
    /// The CONTINUATION frames a field block may take.
    pub continuations: u32,
    /// The streams the peer resets in a span, and, apart, those this
    /// endpoint resets because of the peer, a malformed request handed to
    /// the caller among them.
    pub resets: u32,
    /// The PING frames the peer sends in a span.
    pub pings: u32,
    /// The SETTINGS frames the peer sends in a span.
    pub settings: u32,
    /// The frames that carry nothing the peer sends in a span: empty DATA
    /// frames that do not end a stream, PRIORITY frames whatever they
    /// depend on, empty CONTINUATION frames that do not end a block, frames
    /// of types this endpoint does not know, empty DATA frames on a stream
    /// reset or passed over, a field block on a stream this endpoint reset
    /// and each past the first [`Limits::streams`] on streams the peer
    /// opened after this endpoint's GOAWAY, a `WINDOW_UPDATE` on a stream
    /// closed, acknowledgements of PING frames this endpoint never sent,
    /// and GOAWAY frames after the first. A span lets one more pass for
    /// every stream that closed or was reset in it or in the span before:
    /// the frame a peer may send before it learns of the close, a round
    /// trip later.
    pub futile: u32,
    /// The streams the peer opens in the connection's life: past it the
    /// connection goes away gracefully, as nginx's `keepalive_requests`
    /// ends one.
    pub requests: u64,
    /// The interim responses (`1xx`) a stream's response may be preceded
    /// by; one more resets the stream with `ENHANCE_YOUR_CALM`. The machine
    /// holds at most one at a time: each is an event the caller takes
    /// before the next frame is read, so they are bounded in number, and
    /// each in its field list by `field_list`.
    pub interim: usize,
    /// The bytes written and not yet transmitted past which `send` takes
    /// no more content, however open the peer's windows, and the machine
    /// takes and reads nothing more: what everything it writes, the
    /// caller's content and its own replies, may hold of the connection's
    /// memory before `transmit` (the content frames' heads and the replies
    /// to one frame besides), whatever windows of up to 2^31-1 the peer
    /// announces and however few of its replies the peer reads.
    pub output: u32,
}

impl Limits {
    /// A server's limits as the study of 2026-12-25 sets them against the
    /// attacks of 2023 to 2026 (API-1118): 100 streams (nginx's 128, h2's
    /// none), a field list of 64 KiB (h2's 16 MiB was RUSTSEC-2026-0389), a
    /// table of 4 KiB, frames of 16 KiB, a stream's window of 256 KiB and
    /// the connection's of 1 MiB, 8 CONTINUATION frames to a block, 200
    /// resets, 100 PING, 20 SETTINGS and 100 frames that carry nothing a
    /// span, 1,000 streams a connection (nginx's `keepalive_requests`), 8
    /// interim responses, 2 MiB of output not yet transmitted (twice the
    /// connection's window, so that the windows bind first).
    pub const STANDARD: Self = Self {
        streams: 100,
        field_list: 64 << 10,
        field_table: 4 << 10,
        frame: 16 << 10,
        stream_window: 256 << 10,
        connection_window: 1 << 20,
        continuations: 8,
        resets: 200,
        pings: 100,
        settings: 20,
        futile: 100,
        requests: 1_000,
        interim: 8,
        output: 2 << 20,
    };

    /// The same, each value brought within what RFC 9113 allows: a frame
    /// size from 16384 to 2^24-1, windows at most 2^31-1.
    fn held(self) -> Self {
        Self {
            frame: self.frame.clamp(frame::FRAME_SIZE, frame::FRAME_SIZE_MOST),
            stream_window: self.stream_window.min(frame::WINDOW_MOST),
            connection_window: self.connection_window.min(frame::WINDOW_MOST),
            ..self
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::STANDARD
    }
}

atomos_error::error! {
    /// Why this endpoint ended the connection: a connection error of the
    /// peer's (RFC 9113 section 5.4.1), sent in GOAWAY with its code.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Violation {
        /// The client's preface, or the SETTINGS frame that must come first,
        /// did not come (RFC 9113 section 3.4).
        #[error(
            "the connection did not begin with HTTP/2's preface and SETTINGS (RFC 9113 section 3.4)"
        )]
        Preface,
        /// A frame that does not read.
        #[error("a frame does not read")]
        Frame(#[source] Unreadable),
        /// A field block that does not decode: the field compression's state
        /// is lost.
        #[error("a field block does not decode (RFC 7541)")]
        Compression(#[source] Undecodable),
        /// A frame between a field block's frames, or a CONTINUATION frame
        /// that continues no block (RFC 9113 section 6.10).
        #[error("a field block's frames were interrupted, or continued none (RFC 9113 section 6.10)")]
        Continuation,
        /// A frame on a stream that was never opened.
        #[error("a {kind} frame on a stream not yet opened (RFC 9113 section 5.1)")]
        Idle {
            /// The frame's type.
            kind: &'static str,
        },
        /// A stream opened where its opener may not open it: a number below
        /// one already used, a number used before, or one of the other
        /// side's.
        #[error("{0} was opened where its opener may not open it (RFC 9113 section 5.1.1)")]
        Opened(StreamId),
        /// A response's head on a stream this client closed and no longer
        /// keeps.
        #[error("a field block on {0}, closed (RFC 9113 section 5.1)")]
        Closed(StreamId),
        /// A `PUSH_PROMISE`, which this endpoint never enabled (RFC 9113 section
        /// 8.4).
        #[error("a PUSH_PROMISE, which this endpoint never enabled (RFC 9113 section 8.4)")]
        Push,
        /// The connection's window passed, or a `WINDOW_UPDATE` that would pass
        /// 2^31-1 (RFC 9113 section 6.9.1).
        #[error(
            "the connection's flow-control window was overrun or passed 2^31-1 (RFC 9113 section 6.9.1)"
        )]
        Flow,
        /// A `WINDOW_UPDATE` of zero on the connection (RFC 9113 section 6.9).
        #[error("a WINDOW_UPDATE of zero on the connection (RFC 9113 section 6.9)")]
        Increment,
        /// An acknowledgement of settings this endpoint did not send.
        #[error("an acknowledgement of settings this endpoint did not send (RFC 9113 section 6.5.3)")]
        Acknowledgement,
        /// More of something than the limits allow: the connection ends with
        /// `ENHANCE_YOUR_CALM`.
        #[error("the peer sent too many {0} (RFC 9113 section 10.5)")]
        Flood(&'static str),
    }
}

impl Violation {
    /// The code the connection's GOAWAY says.
    #[must_use]
    pub fn code(self) -> ErrorCode {
        match self {
            Self::Frame(why) => why.code(),
            Self::Compression(_) => ErrorCode::COMPRESSION_ERROR,
            Self::Closed(_) => ErrorCode::STREAM_CLOSED,
            Self::Flow => ErrorCode::FLOW_CONTROL_ERROR,
            Self::Flood(_) => ErrorCode::ENHANCE_YOUR_CALM,
            Self::Preface
            | Self::Continuation
            | Self::Idle { .. }
            | Self::Opened(_)
            | Self::Push
            | Self::Increment
            | Self::Acknowledgement => ErrorCode::PROTOCOL_ERROR,
        }
    }
}

/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// Gracefully: a side went away and its last stream ended, or the
    /// input ended with every stream finished.
    Closed,
    /// The input ended with a stream or a frame unfinished.
    Cut,
    /// This endpoint ended it for its peer's connection error.
    Violated(Violation),
}

atomos_error::error! {
    /// Why a command cannot be carried out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unsendable {
        /// The connection has ended.
        #[error("the connection has ended")]
        Ended,
        /// A side is going away: no new stream is opened.
        #[error("the connection is going away, and opens no new stream")]
        Going,
        /// The peer's limit of streams at once is reached.
        #[error("the peer's streams at once are all open")]
        Busy,
        /// Every stream number is spent: open a new connection.
        #[error("the connection's stream numbers are spent")]
        Spent,
        /// The stream is reset or closed.
        #[error("the stream is reset or closed")]
        Reset,
        /// Not now: a head where one was sent, content before the head or
        /// after the end.
        #[error("the stream does not take that now")]
        Order,
        /// More or less content than the length the head said.
        #[error("the content is not the length its head said")]
        Length,
        /// The head does not read as HTTP/2 carries it.
        #[error("the head cannot be sent")]
        Invalid(#[source] Invalid),
    }
}

/// A request as a server read it: its head, the one authority it asks,
/// its target's form and the length its `content-length` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    head: Request,
    authority: Authority,
    target: Target,
    length: Option<u64>,
}

impl Inbound {
    /// Its head: `:method` and `:path` as its line, its regular fields.
    #[must_use]
    pub fn head(&self) -> &Request {
        &self.head
    }

    /// The one authority it asks: `:authority`'s, or `Host`'s where it was
    /// translated from HTTP/1.1, canonical.
    #[must_use]
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Its target's form: the origin form, the asterisk of `OPTIONS`, or a
    /// `CONNECT`'s authority.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The length its `content-length` says, where it says one.
    #[must_use]
    pub fn length(&self) -> Option<u64> {
        self.length
    }
}

/// What a connection gives its caller, `H` the head it reads: a server's
/// [`Inbound`], a client's [`Response`].
#[derive(Debug)]
pub enum Event<'connection, H> {
    /// A message's head on `stream`: a request a client opened it with, or
    /// a response's final head; its content follows unless `end`.
    Head {
        /// The stream.
        stream: StreamId,
        /// The head.
        head: H,
        /// Whether the stream's content ends with it.
        end: bool,
    },
    /// An interim response (`1xx`) on a client's stream.
    Interim {
        /// The stream.
        stream: StreamId,
        /// The response.
        response: Response,
    },
    /// Content on `stream`, borrowed from the connection's buffer until the
    /// next event: say what of it was consumed with `consume`.
    Data {
        /// The stream.
        stream: StreamId,
        /// The bytes.
        data: &'connection [u8],
        /// Whether the stream's content ends with them.
        end: bool,
    },
    /// The trailers that end `stream`'s content.
    Trailers {
        /// The stream.
        stream: StreamId,
        /// The trailers.
        trailers: Fields,
    },
    /// `stream` was reset: by the peer where `remote`, else by this
    /// endpoint for the peer's stream error or the connection's end. Stop
    /// its work at once, and say so with `abandon` where it was a request
    /// the server held.
    Reset {
        /// The stream.
        stream: StreamId,
        /// Why.
        code: ErrorCode,
        /// Whether the peer reset it.
        remote: bool,
    },
    /// A message on `stream` did not read as HTTP/2 carries one, or its
    /// field list passed [`Limits::field_list`].
    ///
    /// A server's request: said before any frame is written, the stream
    /// kept for the caller's one final response -- its problem, `431` for
    /// [`Malformed::Large`] and `400` for the others (RFC 9113 section
    /// 8.1.1, RFC 6585 section 5) -- or its reset; its content is passed
    /// over. Once answered, the stream is reset (`PROTOCOL_ERROR`) where
    /// the request had not ended; unanswered when the second span after it
    /// begins, it is reset and an [`Event::Reset`] says so.
    ///
    /// A server's trailers, a client's response or trailers: the stream was
    /// reset with `PROTOCOL_ERROR`, said for the driver's diagnostics; a
    /// client's stream also says its reset.
    Malformed {
        /// The stream.
        stream: StreamId,
        /// Why.
        why: Malformed,
    },
    /// More content may be sent: on `stream`, or on every stream where
    /// none.
    Window {
        /// The stream, none for the connection.
        stream: Option<StreamId>,
    },
    /// The peer goes away: no stream above `last` was processed (those of
    /// this endpoint's were reset already), and no new one is opened.
    GoAway {
        /// The last stream it processed.
        last: StreamId,
        /// Why.
        code: ErrorCode,
        /// The frame's debug data, for the driver's diagnostics: opaque
        /// octets of the peer's, bounded by the frame's size (RFC 9113
        /// section 6.8), never acted on.
        debug: Vec<u8>,
    },
    /// The connection ended: send what it wrote, then close.
    Ended(Ending),
}

/// The event `next` is, its head made `H` by `head`: none for a head of
/// the other side's kind, which a connection never yields, a server's
/// reading requests and a client's responses.
fn event<H>(next: Next<'_>, head: impl FnOnce(Message) -> Option<H>) -> Option<Event<'_, H>> {
    Some(match next {
        Next::Data { stream, data, end } => Event::Data { stream, data, end },
        Next::Pending(pending) => match pending {
            Pending::Head {
                stream,
                message,
                end,
            } => Event::Head {
                stream,
                head: head(message)?,
                end,
            },
            Pending::Interim { stream, response } => Event::Interim { stream, response },
            Pending::Trailers { stream, trailers } => Event::Trailers { stream, trailers },
            Pending::Reset {
                stream,
                code,
                remote,
            } => Event::Reset {
                stream,
                code,
                remote,
            },
            Pending::Malformed { stream, why } => Event::Malformed { stream, why },
            Pending::Window { stream } => Event::Window { stream },
            Pending::GoAway { last, code, debug } => Event::GoAway { last, code, debug },
            Pending::Ended(ending) => Event::Ended(ending),
        },
    })
}

/// The commands both sides share, written once.
macro_rules! shared {
    () => {
        /// Takes as many of `bytes` as its buffer has room for -- a frame
        /// of the largest size it announced and its head -- and says how
        /// many: take its events, then give it the rest. It takes nothing
        /// while what it wrote and has not transmitted holds
        /// [`Limits::output`] or more: transmit first.
        pub fn receive(&mut self, bytes: &[u8]) -> usize {
            self.connection.receive(bytes)
        }

        /// The transport's input ended: the connection ends, cut where a
        /// stream or a frame was unfinished.
        pub fn end_of_input(&mut self) {
            self.connection.end_of_input();
        }

        /// Writes what it has to send after `out`.
        pub fn transmit(&mut self, out: &mut Vec<u8>) {
            self.connection.transmit(out);
        }

        /// Whether it has something to send.
        #[must_use]
        pub fn wants_transmit(&self) -> bool {
            self.connection.wants_transmit()
        }

        /// Whether the connection has ended: once what it wrote is sent,
        /// close.
        #[must_use]
        pub fn ended(&self) -> bool {
            self.connection.ended()
        }

        /// A new span of the counted limits begins: the driver calls it at
        /// its own interval (the server library each second). Without it,
        /// they count over the connection's life. A malformed request not
        /// answered by the second span after it is reset.
        pub fn next_span(&mut self) {
            self.connection.next_span();
        }

        /// The caller consumed `amount` bytes of `stream`'s content: the
        /// peer is granted them again once half its window is. A stream's
        /// content is granted again whole as the stream ends.
        pub fn consume(&mut self, stream: StreamId, amount: usize) {
            self.connection.consume(stream, amount);
        }

        /// How many bytes of content `stream` may send now: what its
        /// window, the connection's and [`Limits::output`] allow.
        #[must_use]
        pub fn capacity(&self, stream: StreamId) -> usize {
            self.connection.capacity(stream)
        }

        /// What the connection holds now, for the driver's diagnostics.
        #[must_use]
        pub fn footprint(&self) -> Footprint {
            self.connection.footprint()
        }

        /// Sends as much of `data` on `stream` as the windows and
        /// [`Limits::output`] allow and says how much: the rest waits for
        /// an [`Event::Window`], or for `transmit` where the output was
        /// full. The stream ends with the last byte where `end`.
        ///
        /// # Errors
        ///
        /// [`Unsendable`]: the stream is reset, its head was not sent or its
        /// content ended, or its content passes the length its head said.
        pub fn send(
            &mut self,
            stream: StreamId,
            data: &[u8],
            end: bool,
        ) -> Result<usize, Unsendable> {
            self.connection.send(stream, data, end)
        }

        /// Ends `stream`'s content with `trailers`.
        ///
        /// # Errors
        ///
        /// [`Unsendable`]: the stream is reset, its head was not sent, its
        /// content ended or falls short of its length, or a trailer frames,
        /// routes or rules the connection.
        pub fn finish(&mut self, stream: StreamId, trailers: &Fields) -> Result<(), Unsendable> {
            self.connection.finish(stream, trailers)
        }

        /// Resets `stream` with `code`.
        pub fn reset(&mut self, stream: StreamId, code: ErrorCode) {
            self.connection.reset(stream, code);
        }

        /// Goes away: GOAWAY with `code` and the last stream processed; the
        /// streams below it are finished, none is opened.
        pub fn go_away(&mut self, code: ErrorCode) {
            self.connection.go_away(code);
        }
    };
}

/// A client's side of an HTTP/2 connection.
#[derive(Debug)]
pub struct Client {
    connection: Connection,
}

impl Client {
    /// A connection asked over `scheme` -- `https` after ALPN chose `h2`,
    /// `http` where a route declares HTTP/2 with prior knowledge -- held to
    /// `limits`: its preface and SETTINGS written.
    #[must_use]
    pub fn new(scheme: Scheme, limits: Limits) -> Self {
        Self {
            connection: Connection::new(Side::Client, scheme, limits),
        }
    }

    /// The next event; none until more is received, or until what it wrote
    /// is transmitted where that holds [`Limits::output`] or more.
    pub fn event(&mut self) -> Option<Event<'_, Response>> {
        let next = self.connection.next()?;
        event(next, Message::response)
    }

    /// Opens a stream with `request`: `:authority` its `Host`, `:scheme`
    /// the connection's, its content as `content` says.
    ///
    /// # Errors
    ///
    /// [`Unsendable`]: the connection ended or goes away, the peer's
    /// streams at once are open, or the request holds a field the machine
    /// writes, or not exactly one `Host`.
    pub fn request(&mut self, request: &Request, content: Content) -> Result<StreamId, Unsendable> {
        self.connection.request(request, content)
    }

    /// Whether a request may be opened now.
    #[must_use]
    pub fn may_request(&self) -> bool {
        self.connection.may_request()
    }

    shared!();
}

/// A server's side of an HTTP/2 connection.
#[derive(Debug)]
pub struct Server {
    connection: Connection,
}

impl Server {
    /// A connection served over `scheme`, held to `limits`: its SETTINGS
    /// written; the client's preface is awaited.
    #[must_use]
    pub fn new(scheme: Scheme, limits: Limits) -> Self {
        Self {
            connection: Connection::new(Side::Server, scheme, limits),
        }
    }

    /// The next event; none until more is received, or until what it wrote
    /// is transmitted where that holds [`Limits::output`] or more.
    pub fn event(&mut self) -> Option<Event<'_, Inbound>> {
        let next = self.connection.next()?;
        event(next, Message::inbound)
    }

    /// An interim response (`1xx`, not `101`) on `stream`.
    ///
    /// # Errors
    ///
    /// [`Unsendable`]: the stream is reset or answered, or the response is
    /// no interim one.
    pub fn interim(&mut self, stream: StreamId, response: &Response) -> Result<(), Unsendable> {
        self.connection.interim(stream, response)
    }

    /// The response on `stream`, its content as `content` says: on a
    /// request of `HEAD`, the stream ends with it whatever `content` says,
    /// its length written where it is one. A request said
    /// [`Event::Malformed`] is answered so too, with its problem.
    ///
    /// A whole response sent before the request's content ended leaves the
    /// stream open, and counted among the streams at once, for as long as
    /// that content still comes: a caller that will not read it resets the
    /// stream with [`ErrorCode::NO_ERROR`], which asks the client to stop
    /// sending it (RFC 9113 section 8.1).
    ///
    /// # Errors
    ///
    /// [`Unsendable`]: the stream is reset or answered, or the response
    /// holds a field the machine writes, or is interim.
    pub fn respond(
        &mut self,
        stream: StreamId,
        response: &Response,
        content: Content,
    ) -> Result<(), Unsendable> {
        self.connection.respond(stream, response, content)
    }

    /// The caller let go of the work it held for `stream` after it was
    /// reset: the stream no longer counts against the streams the client
    /// may open.
    pub fn abandon(&mut self, stream: StreamId) {
        self.connection.abandon(stream);
    }

    /// How many requests the caller holds work for: those it has not
    /// answered whole or let go.
    #[must_use]
    pub fn held(&self) -> usize {
        self.connection.held()
    }

    shared!();
}
