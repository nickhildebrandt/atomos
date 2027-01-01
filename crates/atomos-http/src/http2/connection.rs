// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/codec/mod.rs`, `src/codec/framed_read.rs`,
//! `src/codec/framed_write.rs`, `src/codec/error.rs`,
//! `src/proto/connection.rs`, `src/proto/error.rs`, `src/proto/go_away.rs`,
//! `src/proto/ping_pong.rs`, `src/proto/settings.rs`,
//! `src/proto/streams/counts.rs`, `src/proto/streams/recv.rs`,
//! `src/proto/streams/send.rs`, `src/proto/streams/streams.rs`,
//! `src/proto/streams/store.rs`, `src/proto/streams/prioritize.rs`,
//! `src/proto/streams/mod.rs`; one owner in place of h2's `Arc<Mutex<Inner>>`,
//! events in place of wakers, data handed out of the receive buffer without a
//! copy and written only as far as the windows and the caller's bound of output
//! allow (so no queue of a caller's content), no frame read while that bound
//! is reached (h2 sends a pending reply before it reads on), a malformed
//! request handed to the caller to answer, a block nobody takes read only for
//! the compression's table, the limits each the caller's and
//! counted in a span the driver begins, a reset stream held against the limit
//! until the caller lets its work go, and server push left out are atomos's
//! own.
//!
//! What is h2's: which frame is a connection error and which a stream error, a
//! field block read whole across its CONTINUATION frames and bounded in their
//! number, the HPACK state kept on a malformed block, the settings applied when
//! they are acknowledged, the streams a peer may open and the ones it opens
//! past its limit refused, frames on a stream this endpoint reset passed over,
//! the budget of small DATA frames, the empty DATA frames counted, the resets
//! this endpoint sends because of the peer counted (`MadeYouReset`),
//! `content-length` against the content, and the last stream processed said in
//! GOAWAY.
//!
//! One HTTP/2 connection (RFC 9113) as one machine: bytes in, events out,
//! commands by stream, frames written into a buffer the driver sends. The
//! client and the server ([`super::Client`], [`super::Server`]) are this
//! machine seen from either side.

use std::collections::VecDeque;

use atomos_lookup::Lookup;

use super::fields::{self, Content, Expected, Malformed, Message, Read};
use super::frame::{
    self, END_HEADERS, END_STREAM, ErrorCode, FRAME_SIZE, HEAD, Head, Kind, PREFACE, Setting,
    Settings, StreamId, Unreadable, WINDOW, WINDOW_MOST,
};
use super::stream::{Half, Length, Receiving, Stream, Window};
use super::{Ending, Footprint, Limits, Unsendable, Violation, hpack};
use crate::authority::Scheme;
use crate::{Fields, Request, Response};

/// Which end of the connection this machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Server,
}

/// A DATA frame smaller than this costs the small frames' budget the
/// difference, and a larger one gives it back (h2 0.4.21's
/// `DEFAULT_DATA_FRAME_OVERHEAD_THRESHOLD`): a frame's own cost is about
/// its head and its handling, whatever its length.
const SMALL: usize = 256;

/// The small frames' budget: a hundred frames of nothing (h2 0.4.21's
/// `DEFAULT_DATA_FRAME_BUDGET`).
const BUDGET: usize = SMALL * 100;

/// The bytes each of a field block's buffers keeps once the block is read
/// or written: a common request's block fits (a browser's decodes to half
/// a KiB to two), and a larger one gives the rest back, as h2 drops its
/// block's buffer.
const KEPT: usize = 4 << 10;

/// The spans a malformed request waits for its caller's answer: the one it
/// came in, and the next whole one.
const ANSWER_SPANS: u8 = 2;

/// What the machine waits for first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// A server: the client's preface (RFC 9113 section 3.4).
    Preface,
    /// The peer's first SETTINGS frame, which must come first.
    Settings,
    /// Frames.
    Open,
    /// Nothing more: the connection has ended.
    Ended,
}

/// A field block that awaits its CONTINUATION frames.
#[derive(Debug)]
struct Partial {
    stream: StreamId,
    end_stream: bool,
    /// Whether its HEADERS frame's priority depends on its own stream.
    dependent: bool,
    block: Vec<u8>,
    continuations: u32,
}

/// What a frame's handling gives the caller.
#[derive(Debug)]
pub(crate) enum Pending {
    Head {
        stream: StreamId,
        message: Message,
        end: bool,
    },
    Interim {
        stream: StreamId,
        response: Response,
    },
    Trailers {
        stream: StreamId,
        trailers: Fields,
    },
    Reset {
        stream: StreamId,
        code: ErrorCode,
        remote: bool,
    },
    Malformed {
        stream: StreamId,
        why: Malformed,
    },
    Window {
        stream: Option<StreamId>,
    },
    GoAway {
        last: StreamId,
        code: ErrorCode,
        debug: Vec<u8>,
    },
    Ended(Ending),
}

/// What the next event is: owned, or content borrowed from the receive
/// buffer.
#[derive(Debug)]
pub(crate) enum Next<'buffer> {
    Pending(Pending),
    Data {
        stream: StreamId,
        data: &'buffer [u8],
        end: bool,
    },
}

/// A frame's handling: nothing for the caller, content in the receive
/// buffer, or a connection error.
enum Handled {
    Nothing,
    Data {
        stream: StreamId,
        start: usize,
        end_at: usize,
        end: bool,
    },
}

/// The counts a span holds (API-1118): the driver begins a new span
/// ([`Connection::next_span`]) at its own interval.
#[derive(Debug, Clone, Copy, Default)]
struct Span {
    resets_received: u32,
    resets_sent: u32,
    pings: u32,
    settings: u32,
    futile: u32,
    /// The streams that closed or were reset in it: each lets one more
    /// frame that carries nothing pass, the one a peer may send before it
    /// learns of the close (RFC 9113 sections 5.4.2 and 6.9), in this span
    /// or the next, where the round trip straddles their boundary.
    closed: u32,
    /// The streams that closed or were reset in the span before, each
    /// letting one more such frame pass in this one too.
    closed_before: u32,
}

/// The peer's settings this machine sends by.
#[derive(Debug, Clone, Copy)]
struct Peer {
    streams: u32,
    window: u32,
    frame_size: u32,
}

/// The settings this endpoint announced, and whether the peer has
/// acknowledged them: until it has, it may send by RFC 9113's defaults.
#[derive(Debug, Clone, Copy)]
struct Local {
    acknowledged: bool,
    window: u32,
    frame_size: u32,
}

/// One HTTP/2 connection.
#[derive(Debug)]
pub(crate) struct Connection {
    side: Side,
    scheme: Scheme,
    limits: Limits,
    phase: Phase,
    incoming: Vec<u8>,
    read: usize,
    outgoing: Vec<u8>,
    decoder: hpack::Decoder,
    encoder: hpack::Encoder,
    /// What a field block decodes to, kept from block to block.
    scratch: fields::Scratch,
    names: Vec<u8>,
    block: Vec<u8>,
    partial: Option<Partial>,
    /// The streams held, by the identifiers the peer chose: walked only in
    /// their order.
    streams: Lookup<u32, Stream>,
    /// Streams this endpoint reset lately, oldest first: frames the peer
    /// sent before it learned of the reset are passed over (RFC 9113
    /// section 5.4.2), as many as twice the streams allowed remembered
    /// (h2 0.4.21's `RESET_STREAM_LIMIT_MULTIPLIER`, at least its 50).
    reset: VecDeque<StreamId>,
    /// The next stream this endpoint opens; none once they are spent.
    next_local: Option<StreamId>,
    /// The lowest stream the peer may open next; none once its numbers
    /// are spent.
    next_remote: Option<StreamId>,
    /// The highest stream the peer opened that this endpoint processed.
    last_remote: StreamId,
    peer: Peer,
    local: Local,
    send_window: Window,
    receive_window: Receiving,
    /// Streams this endpoint opened and has not closed.
    opened: u32,
    /// Streams the peer opened in the connection's life.
    requests: u64,
    span: Span,
    small: usize,
    /// The field blocks read on streams the peer opened past this
    /// endpoint's GOAWAY: past `Limits::streams` of them, each is one of
    /// the frames that carry nothing.
    late: u32,
    pending: VecDeque<Pending>,
    updates: Vec<StreamId>,
    /// The last stream this endpoint said it would process, once it said
    /// it goes away.
    going: Option<StreamId>,
    /// The last stream the peer said it would process, once it said it
    /// goes away.
    gone: Option<StreamId>,
}

impl Connection {
    /// A connection's machine for `side`, over `scheme`, held to `limits`:
    /// its preface (a client's) and its SETTINGS written already.
    pub(crate) fn new(side: Side, scheme: Scheme, limits: Limits) -> Self {
        let limits = limits.held();
        let mut outgoing = Vec::with_capacity(128);
        if side == Side::Client {
            outgoing.extend_from_slice(PREFACE);
        }
        frame::write_settings(
            &mut outgoing,
            &Settings {
                header_table_size: Some(limits.field_table),
                enable_push: (side == Side::Client).then_some(false),
                max_concurrent_streams: Some(limits.streams),
                initial_window_size: Some(limits.stream_window),
                max_frame_size: Some(limits.frame),
                max_header_list_size: Some(limits.field_list),
            },
        );
        let mut receive_window = Receiving::new(WINDOW);
        receive_window.target = limits.connection_window;
        if let Some(increment) = receive_window.update() {
            frame::write_window_update(&mut outgoing, StreamId::CONNECTION, increment);
            receive_window.granted(increment);
        }
        Self {
            side,
            scheme,
            limits,
            phase: if side == Side::Server {
                Phase::Preface
            } else {
                Phase::Settings
            },
            incoming: Vec::new(),
            read: 0,
            outgoing,
            // The peer's encoder may use RFC 7541's 4096 bytes until it
            // has our setting.
            decoder: hpack::Decoder::new(limits.field_table.max(4096) as usize),
            encoder: hpack::Encoder::new(),
            scratch: fields::Scratch::default(),
            names: Vec::new(),
            block: Vec::new(),
            partial: None,
            streams: Lookup::new(),
            reset: VecDeque::new(),
            next_local: Some(StreamId::of(if side == Side::Client { 1 } else { 2 })),
            next_remote: Some(StreamId::of(if side == Side::Client { 2 } else { 1 })),
            last_remote: StreamId::CONNECTION,
            peer: Peer {
                streams: u32::MAX,
                window: WINDOW,
                frame_size: FRAME_SIZE,
            },
            local: Local {
                acknowledged: false,
                window: limits.stream_window,
                frame_size: limits.frame,
            },
            send_window: Window::new(WINDOW),
            receive_window,
            opened: 0,
            requests: 0,
            span: Span::default(),
            small: 0,
            late: 0,
            pending: VecDeque::new(),
            updates: Vec::new(),
            going: None,
            gone: None,
        }
    }

    /// How many bytes it takes of `bytes`: as many as its receive buffer
    /// has room for, one frame of the largest size and its head, so that
    /// what a peer sends ahead costs no more than that. Take the events
    /// before giving it the rest.
    pub(crate) fn receive(&mut self, bytes: &[u8]) -> usize {
        if self.phase == Phase::Ended || self.output_full() {
            return 0;
        }
        if self.read > 0 {
            self.incoming.drain(..self.read);
            self.read = 0;
        }
        let most = self.local.frame_size.max(FRAME_SIZE) as usize + HEAD;
        let taken = bytes.len().min(most.saturating_sub(self.incoming.len()));
        let needed = self.incoming.len() + taken;
        if needed > self.incoming.capacity() {
            // Grown as a vector grows, to twice its room or what is
            // needed, but never past a frame and its head.
            let grown = needed.max(2 * self.incoming.capacity()).min(most);
            self.incoming.reserve_exact(grown - self.incoming.len());
        }
        self.incoming.extend_from_slice(&bytes[..taken]);
        taken
    }

    /// The input ended: the peer closed its side of the transport.
    pub(crate) fn end_of_input(&mut self) {
        if self.phase == Phase::Ended {
            return;
        }
        let clean = self
            .streams
            .all(|_, stream| stream.receiving == Half::Closed)
            && self.partial.is_none()
            && self.read == self.incoming.len();
        let ending = if clean && (self.gone.is_some() || self.streams.is_empty()) {
            Ending::Closed
        } else {
            Ending::Cut
        };
        self.end(ending);
    }

    /// Writes what is to be sent after `out`: frames, and the window
    /// updates the caller's consumption makes due.
    pub(crate) fn transmit(&mut self, out: &mut Vec<u8>) {
        self.write_updates();
        if out.is_empty() {
            std::mem::swap(out, &mut self.outgoing);
        } else {
            out.append(&mut self.outgoing);
        }
    }

    /// Whether what it wrote and has not yet transmitted holds
    /// `Limits::output` or more: it then takes and reads nothing, so that
    /// every byte it writes, content or reply, counts against the one
    /// bound, and a peer that does not read stops being read.
    fn output_full(&self) -> bool {
        !self.outgoing.is_empty() && self.outgoing.len() >= self.limits.output as usize
    }

    /// Whether frames wait to be sent.
    pub(crate) fn wants_transmit(&self) -> bool {
        !self.outgoing.is_empty()
            || !self.updates.is_empty()
            || self.receive_window.update().is_some()
    }

    /// Whether the connection has ended.
    pub(crate) fn ended(&self) -> bool {
        self.phase == Phase::Ended
    }

    /// A new span of the counted limits begins; a malformed request still
    /// unanswered when its second span begins is reset.
    pub(crate) fn next_span(&mut self) {
        self.span = Span {
            closed_before: self.span.closed,
            ..Span::default()
        };
        let mut waited: Vec<StreamId> = Vec::new();
        for (&number, stream) in self.streams.sorted_mut() {
            if stream.sending == Half::Awaiting
                && let Some(spans) = &mut stream.malformed
            {
                *spans = spans.saturating_add(1);
                if *spans >= ANSWER_SPANS {
                    stream.reset();
                    Self::give_back(stream, &mut self.receive_window, &mut self.small);
                    waited.push(StreamId::of(number));
                }
            }
        }
        waited.sort_unstable();
        for id in waited {
            self.unanswered(id);
        }
    }

    /// The next event: owned, or content borrowed from the receive buffer
    /// until the next call.
    pub(crate) fn next(&mut self) -> Option<Next<'_>> {
        loop {
            if let Some(pending) = self.pending.pop_front() {
                return Some(Next::Pending(pending));
            }
            if self.phase == Phase::Ended {
                return None;
            }
            let handled = match self.step() {
                Ok(Some(handled)) => handled,
                Ok(None) => return None,
                Err(violation) => {
                    self.fail(violation);
                    continue;
                }
            };
            if let Handled::Data {
                stream,
                start,
                end_at,
                end,
            } = handled
            {
                return Some(Next::Data {
                    stream,
                    data: &self.incoming[start..end_at],
                    end,
                });
            }
        }
    }

    /// Reads and handles the next frame, if it has come whole.
    fn step(&mut self) -> Result<Option<Handled>, Violation> {
        if self.output_full() {
            // The replies to the frames read so far wait to be sent first.
            return Ok(None);
        }
        let available = &self.incoming[self.read..];
        if self.phase == Phase::Preface {
            let length = available.len().min(PREFACE.len());
            if available[..length] != PREFACE[..length] {
                return Err(Violation::Preface);
            }
            if length < PREFACE.len() {
                return Ok(None);
            }
            self.read += PREFACE.len();
            self.phase = Phase::Settings;
            return Ok(Some(Handled::Nothing));
        }
        let Some(head) = Head::read(available) else {
            return Ok(None);
        };
        let most = if self.local.acknowledged {
            self.local.frame_size
        } else {
            FRAME_SIZE
        };
        if head.length > most {
            return Err(Violation::Frame(Unreadable::Large {
                length: head.length,
                most,
            }));
        }
        let whole = HEAD + head.length as usize;
        if available.len() < whole {
            return Ok(None);
        }
        let start = self.read + HEAD;
        let end_at = self.read + whole;
        self.read = end_at;
        if self.phase == Phase::Settings && (head.kind != Kind::Settings || head.has(frame::ACK)) {
            return Err(Violation::Preface);
        }
        if let Some(partial) = &self.partial
            && (head.kind != Kind::Continuation || head.stream != partial.stream)
        {
            return Err(Violation::Continuation);
        }
        // The payload is handled out of the buffer, which is put back
        // whole: data is handed out of it afterwards.
        let incoming = std::mem::take(&mut self.incoming);
        let handled = self.handle(head, &incoming[start..end_at], start);
        self.incoming = incoming;
        handled.map(Some)
    }

    /// Handles one frame whose payload is `payload`, at `start` of the
    /// receive buffer.
    fn handle(&mut self, head: Head, payload: &[u8], start: usize) -> Result<Handled, Violation> {
        match head.kind {
            Kind::Data => self.data(head, payload, start),
            Kind::Headers => {
                let (fragment, dependent) =
                    frame::fragment(head, payload).map_err(Violation::Frame)?;
                self.headers(head, fragment, dependent)?;
                Ok(Handled::Nothing)
            }
            Kind::Continuation => {
                self.continuation(head, payload)?;
                Ok(Handled::Nothing)
            }
            Kind::Priority => {
                match frame::priority(head, payload) {
                    Ok(()) => self.futile()?,
                    // A wrong length is a stream error (RFC 9113 section
                    // 6.3), the second of MadeYouReset's triggers; on an
                    // idle stream, which no RST_STREAM may name (section
                    // 6.4), the connection's (section 5.4.1; the
                    // coordinator's ruling h2pad-1 of 2026-12-31).
                    Err(why @ Unreadable::Size { .. }) if self.idle(head.stream) => {
                        return Err(Violation::Frame(why));
                    }
                    Err(Unreadable::Size { .. }) => {
                        self.stream_error(head.stream, ErrorCode::FRAME_SIZE_ERROR)?;
                    }
                    Err(why) => return Err(Violation::Frame(why)),
                }
                Ok(Handled::Nothing)
            }
            Kind::Reset => {
                let code = frame::reset(head, payload).map_err(Violation::Frame)?;
                self.received_reset(head.stream, code)?;
                Ok(Handled::Nothing)
            }
            Kind::Settings => {
                let setting = frame::settings(head, payload).map_err(Violation::Frame)?;
                self.settings(setting)?;
                Ok(Handled::Nothing)
            }
            Kind::Ping => {
                let payload = frame::ping(head, payload).map_err(Violation::Frame)?;
                if head.has(frame::ACK) {
                    // This endpoint sends no PING of its own: an
                    // acknowledgement answers nothing, and carries nothing.
                    self.futile()?;
                } else {
                    self.span.pings = self.span.pings.saturating_add(1);
                    if self.span.pings > self.limits.pings {
                        return Err(Violation::Flood("PING"));
                    }
                    frame::write_ping(&mut self.outgoing, payload, true);
                }
                Ok(Handled::Nothing)
            }
            Kind::GoAway => {
                let go_away = frame::go_away(head, payload).map_err(Violation::Frame)?;
                if self.gone.is_some() {
                    // A GOAWAY after the first can only lower its last
                    // stream (a graceful one's second, RFC 9113 section
                    // 6.8): counted with the frames that carry nothing.
                    self.futile()?;
                }
                self.received_go_away(go_away.last, go_away.code, go_away.debug);
                Ok(Handled::Nothing)
            }
            Kind::WindowUpdate => {
                let increment = frame::window_update(head, payload).map_err(Violation::Frame)?;
                self.window_update(head.stream, increment)?;
                Ok(Handled::Nothing)
            }
            // This endpoint never enables push (RFC 9113 section 8.4): a
            // server's PUSH_PROMISE is a connection error, and a client's
            // any PUSH_PROMISE is.
            Kind::PushPromise => Err(Violation::Push),
            // A frame of a type this endpoint does not know is passed over
            // (section 5.5), and counted with the frames that carry
            // nothing.
            Kind::Unknown => {
                self.futile()?;
                Ok(Handled::Nothing)
            }
        }
    }

    /// One frame that carries nothing: counted in the span.
    fn futile(&mut self) -> Result<(), Violation> {
        self.span.futile = self.span.futile.saturating_add(1);
        let allowed = self
            .limits
            .futile
            .saturating_add(self.span.closed)
            .saturating_add(self.span.closed_before);
        if self.span.futile > allowed {
            return Err(Violation::Flood("frames that carry nothing"));
        }
        Ok(())
    }

    /// Whether `stream` is idle: of a number its opener has not reached.
    fn idle(&self, stream: StreamId) -> bool {
        let local = stream.by_client() == (self.side == Side::Client);
        // Once the last identifier is used (none is next), every stream
        // of the side was opened: none is idle.
        if local {
            self.next_local.is_some_and(|next| stream >= next)
        } else {
            self.next_remote.is_some_and(|next| stream >= next)
        }
    }

    /// A DATA frame.
    fn data(&mut self, head: Head, payload: &[u8], start: usize) -> Result<Handled, Violation> {
        if head.stream.is_connection() {
            return Err(Violation::Frame(Unreadable::Stream {
                kind: "DATA",
                stream: head.stream,
            }));
        }
        let data = frame::unpadded(head, payload).map_err(Violation::Frame)?;
        let flowed = head.length;
        let end = head.has(END_STREAM);
        if self.receive_window.receive(flowed).is_err() {
            return Err(Violation::Flow);
        }
        let Some(stream) = self
            .streams
            .get_mut(&head.stream.value())
            .filter(|stream| !stream.closed())
        else {
            self.data_unheld(head)?;
            return Ok(Handled::Nothing);
        };
        let refused = match stream.receiving {
            Half::Streaming => None,
            Half::Closed => Some(ErrorCode::STREAM_CLOSED),
            Half::Awaiting => Some(ErrorCode::PROTOCOL_ERROR),
        }
        .or_else(|| {
            stream
                .receive_length
                .take(data.len() as u64)
                .err()
                .map(|()| ErrorCode::PROTOCOL_ERROR)
        })
        .or_else(|| (end && !stream.receive_length.complete()).then_some(ErrorCode::PROTOCOL_ERROR))
        // The stream's window takes the frame last, once nothing else
        // refuses it: a frame refused is the connection's alone to give
        // back, never counted twice (as h2's recv.rs).
        .or_else(|| {
            stream
                .receive_window
                .receive(flowed)
                .err()
                .map(|()| ErrorCode::FLOW_CONTROL_ERROR)
        });
        if let Some(code) = refused {
            self.receive_window.consume(flowed);
            self.stream_error(head.stream, code)?;
            return Ok(Handled::Nothing);
        }
        if stream.malformed.is_some() {
            let cost = Self::passed_content(stream, &mut self.receive_window, data.len(), end);
            if cost > 0 {
                self.charge(cost)?;
            }
            self.after(head.stream);
            if data.is_empty() && !end {
                self.futile()?;
            }
            return Ok(Handled::Nothing);
        }
        // Padding is given back at once: the caller never sees it.
        let padding = flowed.saturating_sub(u32::try_from(data.len()).unwrap_or(flowed));
        stream.receive_window.consume(padding);
        let mut futile = false;
        if !end {
            if data.is_empty() {
                futile = !std::mem::take(&mut stream.empty_forgiven);
            } else {
                stream.empty_forgiven = true;
            }
        }
        if end {
            stream.receiving = Half::Closed;
        }
        // A frame that ends its stream is exempt, as in h2 0.4.21: the
        // stream ends with it.
        let charged = if !end && !data.is_empty() && data.len() < SMALL {
            SMALL - data.len()
        } else {
            0
        };
        stream.budgeted += charged;
        self.receive_window.consume(padding);
        if padding > 0 {
            self.wants_update(head.stream);
        }
        if futile {
            self.futile()?;
        }
        if charged > 0 {
            self.charge(charged)?;
        } else if !end && data.len() >= SMALL {
            self.small = self.small.saturating_sub(data.len() - SMALL);
        }
        // A padded payload's data begins after its pad length's byte.
        let data_start = start + usize::from(head.has(frame::PADDED));
        self.after(head.stream);
        Ok(Handled::Data {
            stream: head.stream,
            start: data_start,
            end_at: data_start + data.len(),
            end,
        })
    }

    /// A DATA frame on a stream no longer kept or closed: its window given
    /// back at once, since no stream takes it. What the peer sent before it
    /// learned of a reset (RFC 9113 section 5.4.2), or on a stream past this
    /// endpoint's GOAWAY (section 6.8), is passed over; on a stream never
    /// opened it is a connection error, on any other a stream error.
    fn data_unheld(&mut self, head: Head) -> Result<(), Violation> {
        self.receive_window.consume(head.length);
        if self.idle(head.stream) {
            return Err(Violation::Idle {
                kind: head.kind_word(),
            });
        }
        if self.passed_over(head.stream) || self.reset.contains(&head.stream) {
            // Passed over, an empty frame is one that carries nothing.
            if head.length == 0 {
                self.futile()?;
            }
            return Ok(());
        }
        self.stream_error(head.stream, ErrorCode::STREAM_CLOSED)
    }

    /// A HEADERS frame whose fragment is `fragment`; `dependent` where its
    /// priority makes its stream depend on itself.
    fn headers(&mut self, head: Head, fragment: &[u8], dependent: bool) -> Result<(), Violation> {
        if head.stream.is_connection() {
            return Err(Violation::Frame(Unreadable::Stream {
                kind: "HEADERS",
                stream: head.stream,
            }));
        }
        let partial = Partial {
            stream: head.stream,
            end_stream: head.has(END_STREAM),
            dependent,
            block: Vec::new(),
            continuations: 0,
        };
        if head.has(END_HEADERS) {
            let result = self.field_block(&partial, fragment);
            self.release();
            return result;
        }
        let mut block = std::mem::take(&mut self.block);
        block.clear();
        self.extend(&mut block, fragment)?;
        self.partial = Some(Partial { block, ..partial });
        Ok(())
    }

    /// A CONTINUATION frame.
    fn continuation(&mut self, head: Head, payload: &[u8]) -> Result<(), Violation> {
        let Some(mut partial) = self.partial.take() else {
            return Err(Violation::Continuation);
        };
        partial.continuations = partial.continuations.saturating_add(1);
        if partial.continuations > self.limits.continuations {
            return Err(Violation::Flood("CONTINUATION frames"));
        }
        if payload.is_empty() && !head.has(END_HEADERS) {
            self.futile()?;
        }
        self.extend(&mut partial.block, payload)?;
        if !head.has(END_HEADERS) {
            self.partial = Some(partial);
            return Ok(());
        }
        let block = std::mem::take(&mut partial.block);
        let result = self.field_block(&partial, &block);
        self.block = block;
        self.release();
        result
    }

    /// The buffers of a field block, read or written, held to `KEPT` bytes
    /// once it is done.
    fn release(&mut self) {
        self.block.clear();
        self.block.shrink_to(KEPT);
        self.names.clear();
        self.names.shrink_to(KEPT);
        self.scratch.release(KEPT);
        self.decoder.release(KEPT);
    }

    /// `fragment` added to a field block, which is bounded: four times the
    /// field list's limit (h2's `MAX_HEADER_LIST_ABUSE_MULTIPLIER`), since
    /// no block of fields within it is longer compressed.
    fn extend(&self, block: &mut Vec<u8>, fragment: &[u8]) -> Result<(), Violation> {
        if block.len() + fragment.len() > (self.limits.field_list as usize).saturating_mul(4) {
            return Err(Violation::Flood("bytes in a field block"));
        }
        block.extend_from_slice(fragment);
        Ok(())
    }

    /// Whether `id` is a stream the peer opened past the last this endpoint
    /// said it would process: its frames are passed over (RFC 9113 section
    /// 6.8), their flow control counted.
    fn passed_over(&self, id: StreamId) -> bool {
        id.by_client() != (self.side == Side::Client) && self.going.is_some_and(|last| id > last)
    }

    /// Whether the peer opens `id`: a stream of its side's numbers it has
    /// not yet reached.
    fn opens(&self, id: StreamId) -> bool {
        id.by_client() != (self.side == Side::Client) && self.idle(id)
    }

    /// A whole field block `block` of the stream `partial` names. Its
    /// fields are decoded first whatever comes of them, since the decoder's
    /// state is the connection's.
    fn field_block(&mut self, partial: &Partial, block: &[u8]) -> Result<(), Violation> {
        let id = partial.stream;
        let end = partial.end_stream;
        let reset = self.reset.contains(&id);
        // A client's peer opens no stream: one past its GOAWAY is a push,
        // refused below.
        if reset || (self.side == Side::Server && self.passed_over(id)) {
            return self.unwanted(id, block, reset);
        }
        let read = self.read_block(id, block)?;
        if self.opens(id) {
            return self.open(partial, read);
        }
        if self.idle(id) {
            return Err(Violation::Idle { kind: "HEADERS" });
        }
        let Some(stream) = self.streams.get_mut(&id.value()) else {
            // A stream no longer kept: a client's peer answers a stream it
            // ended; a server's peer opens a stream of a number below one
            // it opened since, skipped or used (RFC 9113 section 5.1.1).
            return Err(if self.side == Side::Client {
                Violation::Closed(id)
            } else {
                Violation::Opened(id)
            });
        };
        if partial.dependent {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        match stream.receiving {
            // MadeYouReset's fifth trigger: HEADERS after END_STREAM.
            Half::Closed => return self.stream_error(id, ErrorCode::STREAM_CLOSED),
            Half::Streaming if !end => return self.stream_error(id, ErrorCode::PROTOCOL_ERROR),
            Half::Streaming | Half::Awaiting => {}
        }
        if stream.malformed.is_some() {
            // A malformed request's trailers: passed over as its content.
            stream.receiving = Half::Closed;
            self.after(id);
            return Ok(());
        }
        match read {
            Read::Message(Message::Trailers(trailers)) => {
                if !stream.receive_length.complete() {
                    return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
                }
                stream.receiving = Half::Closed;
                self.pending.push_back(Pending::Trailers {
                    stream: id,
                    trailers,
                });
                self.after(id);
                Ok(())
            }
            Read::Message(Message::Response { head, length }) => {
                let status = head.status();
                if status < 200 {
                    // An interim response that ends its stream is malformed
                    // (RFC 9113 section 8.1); one past the limit is load the
                    // peer makes, and its stream is reset with
                    // ENHANCE_YOUR_CALM, as h2 pull request 1038 resets it.
                    if end {
                        return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
                    }
                    stream.interim = stream.interim.saturating_add(1);
                    if stream.interim > self.limits.interim {
                        return self.stream_error(id, ErrorCode::ENHANCE_YOUR_CALM);
                    }
                    self.pending.push_back(Pending::Interim {
                        stream: id,
                        response: head,
                    });
                    return Ok(());
                }
                if stream.receive_length == Length::Head || status == 204 || status == 304 {
                    stream.receive_length = Length::Head;
                } else if let Some(length) = length {
                    stream.receive_length = Length::Remaining(length);
                }
                if end && !stream.receive_length.complete() {
                    return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
                }
                stream.receiving = if end { Half::Closed } else { Half::Streaming };
                self.pending.push_back(Pending::Head {
                    stream: id,
                    message: Message::Response { head, length },
                    end,
                });
                self.after(id);
                Ok(())
            }
            Read::Malformed(why) => self.malformed(id, why),
            Read::Large { .. } | Read::Message(Message::Request { .. }) => {
                self.stream_error(id, ErrorCode::PROTOCOL_ERROR)
            }
        }
    }

    /// The field block `block` of the stream `id`, decoded as what that
    /// stream awaits.
    fn read_block(&mut self, id: StreamId, block: &[u8]) -> Result<Read, Violation> {
        let expected = match (self.side, self.streams.get(&id.value())) {
            (_, Some(stream)) if stream.receiving == Half::Streaming => Expected::Trailers,
            (Side::Server, _) => Expected::Request,
            (Side::Client, _) => Expected::Response,
        };
        let read = fields::read(
            &mut self.decoder,
            &mut self.scratch,
            block,
            expected,
            self.scheme,
            self.limits.field_list as usize,
        )
        .map_err(Violation::Compression)?;
        if let Read::Large { size } = read
            && size > (self.limits.field_list as usize).saturating_mul(4)
        {
            return Err(Violation::Flood("bytes in a field list"));
        }
        Ok(read)
    }

    /// A block nobody takes, on `id`: one the peer sent before it learned
    /// of a reset, `reset` (RFC 9113 section 5.4.2), or on a stream it
    /// opened past this endpoint's GOAWAY (section 6.8). It is decoded
    /// whole as any, its fields handed to nobody, so that the table stays
    /// the peer's and every string is checked (section 4.3; the
    /// coordinator's ruling h2pad-1 of 2026-12-31). One on a reset stream counts
    /// among the frames that carry nothing, and so does one past this
    /// endpoint's GOAWAY once more than `Limits::streams` of them came.
    fn unwanted(&mut self, id: StreamId, block: &[u8], reset: bool) -> Result<(), Violation> {
        self.decoder
            .decode(block, |_, _| {})
            .map_err(Violation::Compression)?;
        if self.opens(id) {
            self.next_remote = id.next();
        }
        if reset {
            self.futile()?;
        } else {
            // Past this endpoint's GOAWAY: a peer may have sent as many
            // requests as it may have open before it read it, and those
            // pass; any more is one of the frames that carry nothing.
            self.late = self.late.saturating_add(1);
            if self.late > self.limits.streams {
                self.futile()?;
            }
        }
        Ok(())
    }

    /// A stream the peer opens, `partial`'s, with its block read as `read`.
    fn open(&mut self, partial: &Partial, read: Read) -> Result<(), Violation> {
        let id = partial.stream;
        let end = partial.end_stream;
        if !id.by_client() {
            // A server opens no stream: no push here.
            return Err(Violation::Opened(id));
        }
        self.next_remote = id.next();
        if partial.dependent {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        // Open, and reset but still held by the caller's work: both are
        // counted, so that a reset never leaves more work running than the
        // streams allowed (Rapid Reset).
        let local_client = self.side == Side::Client;
        let counted = self
            .streams
            .count(|&number, _| StreamId::of(number).by_client() != local_client);
        if counted >= self.limits.streams as usize {
            return self.stream_error(id, ErrorCode::REFUSED_STREAM);
        }
        if self.requests >= self.limits.requests {
            // The connection's life is spent: this stream is refused and
            // may be asked again on another (RFC 9113 section 8.7).
            self.stream_error(id, ErrorCode::REFUSED_STREAM)?;
            self.go_away(ErrorCode::NO_ERROR);
            return Ok(());
        }
        self.requests += 1;
        self.last_remote = id;
        let message = match read {
            Read::Message(message) => message,
            Read::Large { .. } => return self.malformed_request(id, end, Malformed::Large),
            Read::Malformed(why) => return self.malformed_request(id, end, why),
        };
        let length = message.length();
        let head = message.asks_head();
        let mut stream = Stream::new(self.peer.window, self.receive_initial());
        stream.receive_length = length.map_or(Length::Unsaid, Length::Remaining);
        if end && !stream.receive_length.complete() {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        if head {
            // Its response will have no content (RFC 9110 section 9.3.2).
            stream.send_length = Length::Head;
        }
        stream.receiving = if end { Half::Closed } else { Half::Streaming };
        stream.held = true;
        self.streams.insert(id.value(), stream);
        self.pending.push_back(Pending::Head {
            stream: id,
            message,
            end,
        });
        Ok(())
    }

    /// The receiving window a new stream starts with: this endpoint's
    /// setting once acknowledged, RFC 9113's default before.
    fn receive_initial(&self) -> u32 {
        if self.local.acknowledged {
            self.local.window
        } else {
            WINDOW
        }
    }

    /// A request on `id` whose field block decoded whole and is no request
    /// this endpoint takes, `why`: counted with the streams this endpoint
    /// resets because of its peer, handed to the caller before any frame is
    /// written, and kept for the one final response the caller answers it
    /// with (RFC 9113 section 8.1.1), its content passed over. It is reset
    /// where it had not ended once answered, or where it is not answered
    /// within `ANSWER_SPANS` spans.
    fn malformed_request(
        &mut self,
        id: StreamId,
        end: bool,
        why: Malformed,
    ) -> Result<(), Violation> {
        self.caused()?;
        let mut stream = Stream::new(self.peer.window, self.receive_initial());
        stream.receiving = if end { Half::Closed } else { Half::Streaming };
        stream.held = true;
        stream.malformed = Some(0);
        self.streams.insert(id.value(), stream);
        self.pending
            .push_back(Pending::Malformed { stream: id, why });
        Ok(())
    }

    /// A malformed request whose answer did not come in time, its stream
    /// reset by `next_span`: the reset written and remembered, the caller
    /// told, its count taken when it came.
    fn unanswered(&mut self, id: StreamId) {
        frame::write_reset(&mut self.outgoing, id, ErrorCode::PROTOCOL_ERROR);
        self.remember_reset(id);
        self.pending.push_back(Pending::Reset {
            stream: id,
            code: ErrorCode::PROTOCOL_ERROR,
            remote: false,
        });
    }

    /// One stream this endpoint resets, or answers as malformed, because of
    /// its peer, counted in the span (the trigger of `MadeYouReset`).
    fn caused(&mut self) -> Result<(), Violation> {
        self.span.resets_sent = self.span.resets_sent.saturating_add(1);
        if self.span.resets_sent > self.limits.resets {
            return Err(Violation::Flood("streams this endpoint reset"));
        }
        Ok(())
    }

    /// A stream error this endpoint raises: the stream reset, counted
    /// among the resets this endpoint sends because of its peer, and the
    /// caller told where the stream was its.
    fn stream_error(&mut self, id: StreamId, code: ErrorCode) -> Result<(), Violation> {
        self.caused()?;
        frame::write_reset(&mut self.outgoing, id, code);
        self.remember_reset(id);
        if let Some(stream) = self.streams.get_mut(&id.value())
            && !stream.closed()
        {
            stream.reset();
            Self::give_back(stream, &mut self.receive_window, &mut self.small);
            self.pending.push_back(Pending::Reset {
                stream: id,
                code,
                remote: false,
            });
            self.after(id);
        }
        Ok(())
    }

    /// A message on `id` that did not read: said to the caller, and the
    /// stream reset (RFC 9113 section 8.1.1).
    fn malformed(&mut self, id: StreamId, why: Malformed) -> Result<(), Violation> {
        self.pending
            .push_back(Pending::Malformed { stream: id, why });
        self.stream_error(id, ErrorCode::PROTOCOL_ERROR)
    }

    /// `id` remembered among the streams this endpoint reset.
    fn remember_reset(&mut self, id: StreamId) {
        let most = (self.limits.streams as usize).saturating_mul(2).max(50);
        if self.reset.len() >= most {
            self.reset.pop_front();
        }
        self.reset.push_back(id);
    }

    /// A `RST_STREAM` frame.
    fn received_reset(&mut self, id: StreamId, code: ErrorCode) -> Result<(), Violation> {
        if self.idle(id) {
            return Err(Violation::Idle { kind: "RST_STREAM" });
        }
        self.span.resets_received = self.span.resets_received.saturating_add(1);
        if self.span.resets_received > self.limits.resets {
            return Err(Violation::Flood("streams the peer reset"));
        }
        let Some(stream) = self.streams.get_mut(&id.value()) else {
            return Ok(());
        };
        if stream.closed() {
            return Ok(());
        }
        stream.reset();
        Self::give_back(stream, &mut self.receive_window, &mut self.small);
        self.pending.push_back(Pending::Reset {
            stream: id,
            code,
            remote: true,
        });
        self.after(id);
        Ok(())
    }

    /// A SETTINGS frame.
    fn settings(&mut self, setting: Setting) -> Result<(), Violation> {
        let settings = match setting {
            Setting::Acknowledged => {
                if self.local.acknowledged {
                    return Err(Violation::Acknowledgement);
                }
                self.local.acknowledged = true;
                self.decoder.resize(self.limits.field_table as usize);
                let window = self.local.window;
                self.streams.change_each(|_, stream| {
                    // Both are at most 2^31-1 (`Limits::held`).
                    let _ = stream.receive_window.window.rebase(WINDOW, window);
                    stream.receive_window.target = window;
                });
                // What the caller consumed before may be granted again
                // under the new window (h2's released capacity), each
                // stream's WINDOW_UPDATE in the order of the streams.
                let ids: Vec<StreamId> = self
                    .streams
                    .sorted()
                    .into_iter()
                    .map(|(&number, _)| StreamId::of(number))
                    .collect();
                for id in ids {
                    self.wants_update(id);
                }
                return Ok(());
            }
            Setting::Changed(settings) => settings,
        };
        self.span.settings = self.span.settings.saturating_add(1);
        if self.span.settings > self.limits.settings {
            return Err(Violation::Flood("SETTINGS"));
        }
        if self.phase == Phase::Settings {
            self.phase = Phase::Open;
        }
        if self.side == Side::Client && settings.enable_push.is_some_and(|push| push) {
            return Err(Violation::Frame(Unreadable::Setting {
                setting: 2,
                value: 1,
            }));
        }
        if let Some(streams) = settings.max_concurrent_streams {
            self.peer.streams = streams;
        }
        if let Some(size) = settings.max_frame_size {
            self.peer.frame_size = size;
        }
        if let Some(size) = settings.header_table_size {
            self.encoder.resize(size as usize);
        }
        if let Some(window) = settings.initial_window_size {
            let old = self.peer.window;
            self.peer.window = window;
            // In the order of the streams, as their windows are told.
            for (&id, stream) in self.streams.sorted_mut() {
                if stream.send_window.rebase(old, window).is_err() {
                    return Err(Violation::Flow);
                }
                if window > old && stream.sending == Half::Streaming {
                    self.pending.push_back(Pending::Window {
                        stream: Some(StreamId::of(id)),
                    });
                }
            }
        }
        frame::write_settings_acknowledgement(&mut self.outgoing);
        Ok(())
    }

    /// A `WINDOW_UPDATE` frame.
    fn window_update(&mut self, id: StreamId, increment: u32) -> Result<(), Violation> {
        if id.is_connection() {
            if increment == 0 {
                return Err(Violation::Increment);
            }
            if self.send_window.grow(increment).is_err() {
                return Err(Violation::Flow);
            }
            self.pending.push_back(Pending::Window { stream: None });
            return Ok(());
        }
        if self.idle(id) {
            return Err(Violation::Idle {
                kind: "WINDOW_UPDATE",
            });
        }
        let Some(stream) = self
            .streams
            .get_mut(&id.value())
            .filter(|stream| !stream.closed())
        else {
            // On a stream closed: allowed (RFC 9113 section 6.9), and one
            // of the frames that carry nothing.
            return self.futile();
        };
        if increment == 0 {
            // MadeYouReset's first trigger: a stream error, counted.
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        if stream.send_window.grow(increment).is_err() {
            // MadeYouReset's fourth trigger.
            return self.stream_error(id, ErrorCode::FLOW_CONTROL_ERROR);
        }
        if stream.sending == Half::Streaming {
            self.pending.push_back(Pending::Window { stream: Some(id) });
        }
        Ok(())
    }

    /// A GOAWAY frame: streams this endpoint opened above `last` were not
    /// processed, and are reset for the caller to ask again elsewhere.
    fn received_go_away(&mut self, last: StreamId, code: ErrorCode, debug: &[u8]) {
        self.gone = Some(self.gone.map_or(last, |gone| gone.min(last)));
        let local_client = self.side == Side::Client;
        // In the order of the streams, which the search below needs.
        let unprocessed: Vec<StreamId> = self
            .streams
            .sorted()
            .into_iter()
            .map(|(&id, _)| StreamId::of(id))
            .filter(|&id| id > last && id.by_client() == local_client)
            .collect();
        self.pending.push_back(Pending::GoAway {
            last,
            code,
            debug: debug.to_vec(),
        });
        self.streams.change_each(|&number, stream| {
            if unprocessed.binary_search(&StreamId::of(number)).is_ok() {
                stream.reset();
            }
        });
        for id in unprocessed {
            self.pending.push_back(Pending::Reset {
                stream: id,
                code: ErrorCode::REFUSED_STREAM,
                remote: true,
            });
            self.after(id);
        }
        self.settle();
    }

    /// The small frames' budget: half the connection's window, at least
    /// a hundred frames of nothing (h2 0.4.21's automatic budget).
    fn budget(&self) -> usize {
        (self.limits.connection_window as usize / 2).max(BUDGET)
    }

    /// `cost` taken from the small frames' budget: past it, the
    /// connection's end.
    fn charge(&mut self, cost: usize) -> Result<(), Violation> {
        self.small = self.small.saturating_add(cost);
        if self.small > self.budget() {
            return Err(Violation::Flood("small DATA frames"));
        }
        Ok(())
    }

    /// A malformed request's content of `length` bytes on `stream`, the
    /// stream ended where `end`: nobody takes it, so its window is given
    /// back to the connection's at once, never the stream's again. What a
    /// small frame costs the budget of small frames is the stream's, as
    /// any stream's, given back when it closes; returned to be charged.
    fn passed_content(
        stream: &mut Stream,
        connection: &mut Receiving,
        length: usize,
        end: bool,
    ) -> usize {
        let unconsumed = stream.receive_window.unconsumed;
        stream.receive_window.consume(unconsumed);
        connection.consume(unconsumed);
        let cost = if !end && length > 0 && length < SMALL {
            SMALL - length
        } else {
            0
        };
        stream.budgeted += cost;
        if end {
            stream.receiving = Half::Closed;
        }
        cost
    }

    /// What `stream` holds of the peer's content unconsumed, given back to
    /// the connection's window and the small frames' budget: the stream
    /// takes no more, and its content will not be consumed.
    fn give_back(stream: &mut Stream, connection: &mut Receiving, small: &mut usize) {
        let unconsumed = stream.receive_window.unconsumed;
        stream.receive_window.consume(unconsumed);
        connection.consume(unconsumed);
        *small = small.saturating_sub(std::mem::take(&mut stream.budgeted));
    }

    /// The stream `id` after a change: a malformed request answered before
    /// it ended reset (RFC 9113 section 8.1.1); removed once closed and let
    /// go, counted out of this endpoint's open streams once closed.
    fn after(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get_mut(&id.value()) else {
            return;
        };
        let answered_unended = stream.malformed.is_some()
            && stream.sending == Half::Closed
            && stream.receiving != Half::Closed;
        if answered_unended {
            frame::write_reset(&mut self.outgoing, id, ErrorCode::PROTOCOL_ERROR);
            stream.reset();
            Self::give_back(stream, &mut self.receive_window, &mut self.small);
        }
        if stream.closed() && !stream.counted {
            stream.counted = true;
            self.span.closed = self.span.closed.saturating_add(1);
        }
        let gone = stream.closed() && !stream.held;
        if gone {
            Self::give_back(stream, &mut self.receive_window, &mut self.small);
            if id.by_client() == (self.side == Side::Client) {
                self.opened = self.opened.saturating_sub(1);
            }
            self.streams.remove(&id.value());
        }
        if answered_unended {
            self.remember_reset(id);
        }
        if gone {
            self.settle();
        }
    }

    /// The connection ended where it is going away and no stream is left.
    fn settle(&mut self) {
        if self.streams.is_empty()
            && self.phase != Phase::Ended
            && (self.going.is_some() || self.gone.is_some())
        {
            if self.going.is_none() {
                // The peer went away first: this endpoint says it goes
                // too before it closes (RFC 9113 section 6.8).
                frame::write_go_away(&mut self.outgoing, self.last_remote, ErrorCode::NO_ERROR);
            }
            self.end(Ending::Closed);
        }
    }

    /// The connection ends with `ending`, told once.
    fn end(&mut self, ending: Ending) {
        self.phase = Phase::Ended;
        let held: Vec<StreamId> = self
            .streams
            .sorted()
            .into_iter()
            .map(|(&id, _)| StreamId::of(id))
            .collect();
        for id in held {
            if let Some(stream) = self.streams.get(&id.value())
                && !stream.closed()
            {
                self.pending.push_back(Pending::Reset {
                    stream: id,
                    code: ErrorCode::CANCEL,
                    remote: false,
                });
            }
        }
        self.streams.clear();
        self.partial = None;
        self.pending.push_back(Pending::Ended(ending));
    }

    /// A connection error: GOAWAY with its code, and the end.
    fn fail(&mut self, violation: Violation) {
        let code = violation.code();
        frame::write_go_away(&mut self.outgoing, self.last_remote, code);
        self.end(Ending::Violated(violation));
    }

    /// This endpoint goes away: GOAWAY with `code` and the last stream it
    /// processed, the streams below it finished, no new ones taken.
    pub(crate) fn go_away(&mut self, code: ErrorCode) {
        if self.phase == Phase::Ended || self.going.is_some() {
            return;
        }
        self.going = Some(self.last_remote);
        frame::write_go_away(&mut self.outgoing, self.last_remote, code);
        self.settle();
    }

    /// `id` waits for a window update to be sent.
    fn wants_update(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id.value())
            && !stream.updating
        {
            stream.updating = true;
            self.updates.push(id);
        }
    }

    /// The window updates due, written.
    fn write_updates(&mut self) {
        if let Some(increment) = self.receive_window.update() {
            frame::write_window_update(&mut self.outgoing, StreamId::CONNECTION, increment);
            self.receive_window.granted(increment);
        }
        // The list is given back emptied, its room kept.
        let mut updates = std::mem::take(&mut self.updates);
        for id in updates.drain(..) {
            if let Some(stream) = self.streams.get_mut(&id.value()) {
                stream.updating = false;
                if stream.receiving == Half::Streaming
                    && stream.malformed.is_none()
                    && let Some(increment) = stream.receive_window.update()
                {
                    frame::write_window_update(&mut self.outgoing, id, increment);
                    stream.receive_window.granted(increment);
                }
            }
        }
        self.updates = updates;
    }

    // The caller's commands.

    /// The caller consumed `amount` bytes of `id`'s content: they are
    /// granted to the peer again once enough are.
    pub(crate) fn consume(&mut self, id: StreamId, amount: usize) {
        let amount = u32::try_from(amount).unwrap_or(WINDOW_MOST);
        let Some(stream) = self.streams.get_mut(&id.value()) else {
            return;
        };
        let held = stream.receive_window.unconsumed;
        let amount = amount.min(held);
        stream.receive_window.consume(amount);
        self.receive_window.consume(amount);
        // The small frames' cost is given back as their content is
        // consumed, in its share of what the stream held -- all of it once
        // nothing is left -- as h2 gives a frame's back as its caller takes
        // it: a caller that always keeps a tail unconsumed never lets the
        // cost grow past the frames that tail is of.
        if held > 0 {
            let share = u128::from(amount) * stream.budgeted as u128 / u128::from(held);
            let share = usize::try_from(share).unwrap_or(stream.budgeted);
            stream.budgeted -= share;
            self.small = self.small.saturating_sub(share);
        }
        self.wants_update(id);
    }

    /// Opens a stream with `request`'s head (a client).
    pub(crate) fn request(
        &mut self,
        request: &Request,
        content: Content,
    ) -> Result<StreamId, Unsendable> {
        if self.phase == Phase::Ended {
            return Err(Unsendable::Ended);
        }
        if self.gone.is_some() || self.going.is_some() {
            return Err(Unsendable::Going);
        }
        if self.opened >= self.peer.streams {
            return Err(Unsendable::Busy);
        }
        let id = self.next_local.ok_or(Unsendable::Spent)?;
        let end = content == Content::Empty;
        let mut block = std::mem::take(&mut self.block);
        block.clear();
        let written = fields::write_request(
            &mut self.encoder,
            &mut self.names,
            request,
            self.scheme,
            content,
            &mut block,
        );
        if written.is_ok() {
            frame::write_field_block(&mut self.outgoing, id, &block, end, self.peer.frame_size);
        }
        self.block = block;
        self.release();
        written.map_err(Unsendable::Invalid)?;
        self.next_local = id.next();
        self.opened += 1;
        let mut stream = Stream::new(self.peer.window, self.receive_initial());
        if request.method() == "HEAD" {
            stream.receive_length = Length::Head;
        }
        stream.sending = if end { Half::Closed } else { Half::Streaming };
        stream.send_length = match content {
            Content::Length(length) => Length::Remaining(length),
            Content::Empty | Content::Streamed => Length::Unsaid,
        };
        self.streams.insert(id.value(), stream);
        Ok(id)
    }

    /// The stream `id`, open for this endpoint's head.
    fn answering(&mut self, id: StreamId) -> Result<&mut Stream, Unsendable> {
        if self.phase == Phase::Ended {
            return Err(Unsendable::Ended);
        }
        match self.streams.get_mut(&id.value()) {
            Some(stream) if stream.sending == Half::Awaiting => Ok(stream),
            Some(stream) if stream.sending == Half::Closed && stream.receiving == Half::Closed => {
                Err(Unsendable::Reset)
            }
            Some(_) => Err(Unsendable::Order),
            None => Err(Unsendable::Reset),
        }
    }

    /// An interim response on `id` (a server).
    pub(crate) fn interim(&mut self, id: StreamId, response: &Response) -> Result<(), Unsendable> {
        if !(100..200).contains(&response.status()) || response.status() == 101 {
            return Err(Unsendable::Invalid(crate::Invalid::Status));
        }
        self.answering(id)?;
        self.write_head(
            id,
            |encoder, names, block| {
                fields::write_response(encoder, names, response, Content::Streamed, block)
            },
            false,
        )
    }

    /// The final response on `id` (a server).
    pub(crate) fn respond(
        &mut self,
        id: StreamId,
        response: &Response,
        content: Content,
    ) -> Result<(), Unsendable> {
        if response.status() < 200 {
            return Err(Unsendable::Invalid(crate::Invalid::Status));
        }
        // A response to HEAD has no content, its length said or not
        // (RFC 9110 section 9.3.2).
        let head = self.answering(id)?.send_length == Length::Head;
        let end = content == Content::Empty || head;
        self.write_head(
            id,
            |encoder, names, block| {
                fields::write_response(encoder, names, response, content, block)
            },
            end,
        )?;
        let stream = self.streams.get_mut(&id.value()).ok_or(Unsendable::Reset)?;
        stream.sending = if end { Half::Closed } else { Half::Streaming };
        stream.send_length = match content {
            Content::Length(length) if !end => Length::Remaining(length),
            Content::Empty | Content::Streamed | Content::Length(_) => Length::Unsaid,
        };
        stream.held &= !end;
        self.after(id);
        Ok(())
    }

    /// A head written by `write` as a field block on `id`.
    fn write_head(
        &mut self,
        id: StreamId,
        write: impl FnOnce(
            &mut hpack::Encoder,
            &mut Vec<u8>,
            &mut Vec<u8>,
        ) -> Result<(), crate::Invalid>,
        end: bool,
    ) -> Result<(), Unsendable> {
        let mut block = std::mem::take(&mut self.block);
        block.clear();
        let written = write(&mut self.encoder, &mut self.names, &mut block);
        if written.is_ok() {
            frame::write_field_block(&mut self.outgoing, id, &block, end, self.peer.frame_size);
        }
        self.block = block;
        self.release();
        written.map_err(Unsendable::Invalid)
    }

    /// How many bytes `id` may send now: its window, the connection's.
    pub(crate) fn capacity(&self, id: StreamId) -> usize {
        self.streams
            .get(&id.value())
            .filter(|stream| stream.sending == Half::Streaming)
            .map_or(0, |stream| {
                (stream
                    .send_window
                    .available()
                    .min(self.send_window.available()) as usize)
                    .min((self.limits.output as usize).saturating_sub(self.outgoing.len()))
            })
    }

    /// What the connection holds now.
    pub(crate) fn footprint(&self) -> Footprint {
        let (decoder_buffers, decoder_table) = self.decoder.held();
        let (encoder_table, encoder_storage) = self.encoder.held();
        Footprint {
            streams: self.streams.len(),
            resets: self.reset.len(),
            input: self.incoming.len().saturating_sub(self.read),
            output: self.outgoing.len(),
            buffers: self.incoming.capacity()
                + self.outgoing.capacity()
                + self.block.capacity()
                + self
                    .partial
                    .as_ref()
                    .map_or(0, |partial| partial.block.capacity())
                + self.names.capacity()
                + self.scratch.held()
                + decoder_buffers
                + encoder_storage
                + self.streams.capacity() * size_of::<(u32, Stream)>()
                + self.reset.capacity() * size_of::<StreamId>()
                + self.pending.capacity() * size_of::<Pending>()
                + self.updates.capacity() * size_of::<StreamId>(),
            tables: decoder_table + encoder_table,
        }
    }

    /// Sends as much of `data` on `id` as the windows allow, in frames of
    /// the peer's frame size, the stream ended where `end` and all of it
    /// was sent; says how much was.
    pub(crate) fn send(
        &mut self,
        id: StreamId,
        data: &[u8],
        end: bool,
    ) -> Result<usize, Unsendable> {
        if self.phase == Phase::Ended {
            return Err(Unsendable::Ended);
        }
        let frame_size = self.peer.frame_size as usize;
        let connection = self.send_window.available() as usize;
        let Some(stream) = self.streams.get_mut(&id.value()) else {
            return Err(Unsendable::Reset);
        };
        match stream.sending {
            Half::Streaming => {}
            Half::Closed if stream.receiving == Half::Closed => return Err(Unsendable::Reset),
            Half::Awaiting | Half::Closed => return Err(Unsendable::Order),
        }
        let output = (self.limits.output as usize).saturating_sub(self.outgoing.len());
        let room = (stream.send_window.available() as usize)
            .min(connection)
            .min(output);
        let taken = data.len().min(room);
        let ends = end && taken == data.len();
        let mut length = stream.send_length;
        if length.take(taken as u64).is_err() || (ends && !length.complete()) {
            return Err(Unsendable::Length);
        }
        stream.send_length = length;
        let sent = u32::try_from(taken).unwrap_or(WINDOW_MOST);
        stream.send_window.shrink(sent);
        self.send_window.shrink(sent);
        let mut pieces = data[..taken].chunks(frame_size.max(1)).peekable();
        if pieces.peek().is_none() && ends {
            frame::write_data(&mut self.outgoing, id, &[], true);
        }
        while let Some(piece) = pieces.next() {
            let last = pieces.peek().is_none();
            frame::write_data(&mut self.outgoing, id, piece, ends && last);
        }
        if ends {
            stream.sending = Half::Closed;
            stream.held = false;
            self.after(id);
        }
        Ok(taken)
    }

    /// Ends `id`'s content with `trailers`.
    pub(crate) fn finish(&mut self, id: StreamId, trailers: &Fields) -> Result<(), Unsendable> {
        if self.phase == Phase::Ended {
            return Err(Unsendable::Ended);
        }
        let Some(stream) = self.streams.get(&id.value()) else {
            return Err(Unsendable::Reset);
        };
        match stream.sending {
            Half::Streaming => {}
            Half::Closed if stream.receiving == Half::Closed => return Err(Unsendable::Reset),
            _ => return Err(Unsendable::Order),
        }
        if !stream.send_length.complete() {
            return Err(Unsendable::Length);
        }
        self.write_head(
            id,
            |encoder, names, block| fields::write_trailers(encoder, names, trailers, block),
            true,
        )?;
        let stream = self.streams.get_mut(&id.value()).ok_or(Unsendable::Reset)?;
        stream.sending = Half::Closed;
        stream.held = false;
        self.after(id);
        Ok(())
    }

    /// Resets `id` with `code`: the caller's own reset, not counted as
    /// one its peer caused.
    pub(crate) fn reset(&mut self, id: StreamId, code: ErrorCode) {
        let Some(stream) = self.streams.get_mut(&id.value()) else {
            return;
        };
        let open = !stream.closed();
        stream.reset();
        stream.held = false;
        Self::give_back(stream, &mut self.receive_window, &mut self.small);
        if open {
            frame::write_reset(&mut self.outgoing, id, code);
            self.remember_reset(id);
        }
        self.after(id);
    }

    /// The caller let go of the work it held for `id`, after the stream
    /// was reset.
    pub(crate) fn abandon(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id.value()) {
            if !stream.closed() {
                return;
            }
            stream.held = false;
        }
        self.after(id);
    }

    /// Whether a request may be opened now.
    pub(crate) fn may_request(&self) -> bool {
        self.phase != Phase::Ended
            && self.gone.is_none()
            && self.going.is_none()
            && self.next_local.is_some()
            && self.opened < self.peer.streams
    }

    /// How many streams the caller holds work for.
    pub(crate) fn held(&self) -> usize {
        self.streams.count(|_, stream| stream.held)
    }
}

#[cfg(test)]
mod tests {
    use super::{Connection, Next, Pending, Side};
    use crate::authority::Scheme;
    use crate::http2::frame::{StreamId, WINDOW_MOST};
    use crate::http2::{Content, Limits, Unsendable};
    use crate::{Request, RequestLine, Response, StatusLine};

    /// What `from` wrote, given to `to`, and `to`'s events as words: a
    /// head with its stream, content, an end; the others passed over.
    fn shuttle(from: &mut Connection, to: &mut Connection) -> Vec<String> {
        let mut bytes = Vec::new();
        from.transmit(&mut bytes);
        let mut rest = &bytes[..];
        let mut seen = Vec::new();
        loop {
            let taken = to.receive(rest);
            rest = &rest[taken..];
            while let Some(next) = to.next() {
                seen.push(match next {
                    Next::Data { stream, .. } => format!("data {}", stream.value()),
                    Next::Pending(Pending::Head { stream, .. }) => {
                        format!("head {}", stream.value())
                    }
                    Next::Pending(Pending::Ended(ending)) => format!("ended {ending:?}"),
                    Next::Pending(_) => "other".to_owned(),
                });
            }
            if taken == 0 || rest.is_empty() {
                seen.retain(|word| word != "other");
                return seen;
            }
        }
    }

    // Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs request_stream_id_overflows
    #[test]
    fn a_client_that_opened_its_last_stream_still_reads_its_answer() {
        // RFC 9113 section 5.1.1: an identifier is never used again, so a
        // client that opened 2^31-1 opens no more; the streams it opened
        // are not idle. Boundary: the last identifier, as h2's
        // request_stream_id_overflows starts there. Oracle: the refusal,
        // and the answer read on the last stream, not an idle stream's
        // connection error.
        let mut client = Connection::new(Side::Client, Scheme::Https, Limits::STANDARD);
        let mut server = Connection::new(Side::Server, Scheme::Https, Limits::STANDARD);
        client.next_local = Some(StreamId::of(WINDOW_MOST));
        let request = Request::new(RequestLine::new("GET", "/").expect("a line"))
            .with("Host", "a.test")
            .expect("a field");
        let last = client
            .request(&request, Content::Empty)
            .expect("the last stream");
        assert_eq!(last.value(), WINDOW_MOST);
        assert_eq!(
            client.request(&request, Content::Empty),
            Err(Unsendable::Spent)
        );
        assert!(!client.may_request());
        assert_eq!(
            shuttle(&mut client, &mut server),
            [format!("head {WINDOW_MOST}")]
        );
        let answer = Response::new(StatusLine::new(200).expect("a status"));
        server
            .respond(last, &answer, Content::Length(1))
            .expect("a response");
        assert_eq!(server.send(last, b"x", true), Ok(1));
        assert_eq!(
            shuttle(&mut server, &mut client),
            [format!("head {WINDOW_MOST}"), format!("data {WINDOW_MOST}")]
        );
        assert!(!client.ended());
    }
}
