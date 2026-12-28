// SPDX-License-Identifier: Apache-2.0

//! What the HTTP/2 tests share: a peer that writes frames by hand -- the
//! frames h2's `h2-support` crate builds, its `frames.rs` and `mock.rs`,
//! written here over bytes rather than an asynchronous pipe -- a reader of
//! the frames a machine wrote, and the events a machine gave, owned.

#![allow(dead_code, reason = "each test module uses a part of what is shared")]

use atomos_http::http2::{Client, Content, ErrorCode, Event, Inbound, Limits, Server, StreamId};
use atomos_http::{Fields, Request, RequestLine, Response, Scheme, StatusLine};

/// The client's preface.
pub(crate) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame types, as RFC 9113 section 6 numbers them.
pub(crate) const DATA: u8 = 0;
pub(crate) const HEADERS: u8 = 1;
pub(crate) const PRIORITY: u8 = 2;
pub(crate) const RST_STREAM: u8 = 3;
pub(crate) const SETTINGS: u8 = 4;
pub(crate) const PUSH_PROMISE: u8 = 5;
pub(crate) const PING: u8 = 6;
pub(crate) const GOAWAY: u8 = 7;
pub(crate) const WINDOW_UPDATE: u8 = 8;
pub(crate) const CONTINUATION: u8 = 9;

/// Flags.
pub(crate) const END_STREAM: u8 = 0x1;
pub(crate) const ACK: u8 = 0x1;
pub(crate) const END_HEADERS: u8 = 0x4;
pub(crate) const PADDED: u8 = 0x8;
pub(crate) const PRIORITY_FLAG: u8 = 0x20;

/// A frame: its head, then `payload`.
pub(crate) fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len())
        .expect("a frame's length")
        .to_be_bytes();
    let mut out = vec![length[1], length[2], length[3], kind, flags];
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A SETTINGS frame of `(identifier, value)` pairs.
pub(crate) fn settings(pairs: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (identifier, value) in pairs {
        payload.extend_from_slice(&identifier.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

/// The acknowledgement of settings.
pub(crate) fn settings_ack() -> Vec<u8> {
    frame(SETTINGS, ACK, 0, &[])
}

/// A `WINDOW_UPDATE` frame.
pub(crate) fn window_update(stream: u32, increment: u32) -> Vec<u8> {
    frame(WINDOW_UPDATE, 0, stream, &increment.to_be_bytes())
}

/// A `RST_STREAM` frame.
pub(crate) fn reset(stream: u32, code: u32) -> Vec<u8> {
    frame(RST_STREAM, 0, stream, &code.to_be_bytes())
}

/// A PING frame.
pub(crate) fn ping(flags: u8, payload: [u8; 8]) -> Vec<u8> {
    frame(PING, flags, 0, &payload)
}

/// A GOAWAY frame.
pub(crate) fn go_away(last: u32, code: u32) -> Vec<u8> {
    let mut payload = last.to_be_bytes().to_vec();
    payload.extend_from_slice(&code.to_be_bytes());
    frame(GOAWAY, 0, 0, &payload)
}

/// A PRIORITY frame making `stream` depend on `on`.
pub(crate) fn priority(stream: u32, on: u32) -> Vec<u8> {
    let mut payload = on.to_be_bytes().to_vec();
    payload.push(16);
    frame(PRIORITY, 0, stream, &payload)
}

/// A DATA frame.
pub(crate) fn data(stream: u32, bytes: &[u8], end: bool) -> Vec<u8> {
    frame(DATA, if end { END_STREAM } else { 0 }, stream, bytes)
}

/// An HPACK integer of `value` with a prefix of `bits`, the first byte's
/// other bits `first` (RFC 7541 section 5.1).
pub(crate) fn integer(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let most = (1_usize << bits) - 1;
    if value < most {
        out.push(first | u8::try_from(value).expect("below the prefix"));
        return;
    }
    out.push(first | u8::try_from(most).expect("a prefix"));
    let mut rest = value - most;
    while rest >= 128 {
        out.push(u8::try_from(rest % 128).expect("seven bits") | 0x80);
        rest /= 128;
    }
    out.push(u8::try_from(rest).expect("seven bits"));
}

/// A string literal, not Huffman-coded (RFC 7541 section 5.2).
pub(crate) fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    integer(out, 0, 7, bytes.len());
    out.extend_from_slice(bytes);
}

/// A field block of `fields`, each a literal field line without indexing
/// and with a literal name (RFC 7541 section 6.2.2): written by hand, so
/// that the machine's decoder is held to the RFC rather than to its own
/// encoder.
pub(crate) fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    block_of(
        &fields
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            .collect::<Vec<_>>(),
    )
}

/// The same of bytes.
pub(crate) fn block_of(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        out.push(0);
        string(&mut out, name);
        string(&mut out, value);
    }
    out
}

/// A HEADERS frame of `fields`, its block whole.
pub(crate) fn headers(stream: u32, fields: &[(&str, &str)], end: bool) -> Vec<u8> {
    frame(
        HEADERS,
        END_HEADERS | if end { END_STREAM } else { 0 },
        stream,
        &block(fields),
    )
}

/// A request's pseudo-header fields over HTTPS, `GET` of `path` at
/// `a.test`.
pub(crate) fn request_fields(
    method: &'static str,
    path: &'static str,
) -> Vec<(&'static str, &'static str)> {
    vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", "a.test"),
        (":path", path),
    ]
}

/// A `GET` of `path` at `a.test`.
pub(crate) fn get(path: &str) -> Request {
    request("GET", path)
}

/// A request of `method` for `path` at `a.test`.
pub(crate) fn request(method: &str, path: &str) -> Request {
    Request::new(RequestLine::new(method, path).expect("a line"))
        .with("Host", "a.test")
        .expect("a field")
}

/// A response of `status`.
pub(crate) fn response_of(status: u16) -> Response {
    Response::new(StatusLine::new(status).expect("a status"))
}

/// A frame read off what a machine wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) kind: u8,
    pub(crate) flags: u8,
    pub(crate) stream: u32,
    pub(crate) payload: Vec<u8>,
}

impl Frame {
    /// Whether it carries `flag`.
    pub(crate) fn has(&self, flag: u8) -> bool {
        self.flags & flag == flag
    }

    /// A `RST_STREAM`'s or a `GOAWAY`'s error code.
    pub(crate) fn code(&self) -> u32 {
        let at = if self.kind == GOAWAY { 4 } else { 0 };
        u32::from_be_bytes(self.payload[at..at + 4].try_into().expect("a code"))
    }

    /// A `WINDOW_UPDATE`'s increment.
    pub(crate) fn increment(&self) -> u32 {
        u32::from_be_bytes(self.payload[..4].try_into().expect("an increment"))
    }
}

/// The frames `bytes` hold, after a client's preface where they begin
/// with one.
pub(crate) fn frames(bytes: &[u8]) -> Vec<Frame> {
    let mut rest = bytes.strip_prefix(PREFACE).unwrap_or(bytes);
    let mut frames = Vec::new();
    while rest.len() >= 9 {
        let length =
            usize::try_from(u32::from_be_bytes([0, rest[0], rest[1], rest[2]])).expect("a length");
        frames.push(Frame {
            kind: rest[3],
            flags: rest[4],
            stream: u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff,
            payload: rest[9..9 + length].to_vec(),
        });
        rest = &rest[9 + length..];
    }
    assert!(rest.is_empty(), "a frame cut short: {rest:?}");
    frames
}

/// The frames of `kind` among `frames`.
pub(crate) fn of(frames: &[Frame], kind: u8) -> Vec<Frame> {
    frames
        .iter()
        .filter(|frame| frame.kind == kind)
        .cloned()
        .collect()
}

/// An event, owned: what a test compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    /// A request: its method, its target, its authority, its fields'
    /// names and values, its length, whether it ended its stream.
    Request {
        stream: u32,
        method: String,
        target: String,
        authority: String,
        fields: Vec<(String, Vec<u8>)>,
        length: Option<u64>,
        end: bool,
    },
    /// A response's final head.
    Response {
        stream: u32,
        status: u16,
        fields: Vec<(String, Vec<u8>)>,
        end: bool,
    },
    /// An interim response.
    Interim { stream: u32, status: u16 },
    /// Content.
    Data {
        stream: u32,
        data: Vec<u8>,
        end: bool,
    },
    /// Trailers.
    Trailers {
        stream: u32,
        fields: Vec<(String, Vec<u8>)>,
    },
    /// A reset.
    Reset {
        stream: u32,
        code: ErrorCode,
        remote: bool,
    },
    /// A message that did not read, and why.
    Malformed { stream: u32, why: String },
    /// A window opened.
    Window { stream: Option<u32> },
    /// The peer goes away.
    GoAway { last: u32, code: ErrorCode },
    /// The end.
    Ended(String),
}

/// `fields` owned.
fn owned(fields: &Fields) -> Vec<(String, Vec<u8>)> {
    fields
        .iter()
        .map(|field| (field.name().to_owned(), field.value().to_vec()))
        .collect()
}

/// A server's event, owned.
pub(crate) fn seen_by_server(event: Event<'_, Inbound>) -> Seen {
    match event {
        Event::Head { stream, head, end } => Seen::Request {
            stream: stream.value(),
            method: head.head().method().to_owned(),
            target: head.head().target().to_owned(),
            authority: head.authority().to_string(),
            fields: owned(head.head().fields()),
            length: head.length(),
            end,
        },
        other => seen(other.map_head()),
    }
}

/// A client's event, owned.
pub(crate) fn seen_by_client(event: Event<'_, Response>) -> Seen {
    match event {
        Event::Head { stream, head, end } => Seen::Response {
            stream: stream.value(),
            status: head.status(),
            fields: owned(head.fields()),
            end,
        },
        other => seen(other.map_head()),
    }
}

/// An event made headless, for [`seen`]: a head never comes here.
trait Headless<'connection> {
    fn map_head(self) -> Event<'connection, ()>;
}

impl<'connection, H> Headless<'connection> for Event<'connection, H> {
    fn map_head(self) -> Event<'connection, ()> {
        match self {
            Event::Head { stream, end, .. } => Event::Head {
                stream,
                head: (),
                end,
            },
            Event::Interim { stream, response } => Event::Interim { stream, response },
            Event::Data { stream, data, end } => Event::Data { stream, data, end },
            Event::Trailers { stream, trailers } => Event::Trailers { stream, trailers },
            Event::Reset {
                stream,
                code,
                remote,
            } => Event::Reset {
                stream,
                code,
                remote,
            },
            Event::Malformed { stream, why } => Event::Malformed { stream, why },
            Event::Window { stream } => Event::Window { stream },
            Event::GoAway { last, code, debug } => Event::GoAway { last, code, debug },
            Event::Ended(ending) => Event::Ended(ending),
        }
    }
}

/// An event other than a head, owned.
fn seen(event: Event<'_, ()>) -> Seen {
    match event {
        Event::Head { .. } => unreachable!("a head is seen by its side"),
        Event::Interim { stream, response } => Seen::Interim {
            stream: stream.value(),
            status: response.status(),
        },
        Event::Data { stream, data, end } => Seen::Data {
            stream: stream.value(),
            data: data.to_vec(),
            end,
        },
        Event::Trailers { stream, trailers } => Seen::Trailers {
            stream: stream.value(),
            fields: owned(&trailers),
        },
        Event::Reset {
            stream,
            code,
            remote,
        } => Seen::Reset {
            stream: stream.value(),
            code,
            remote,
        },
        Event::Malformed { stream, why } => Seen::Malformed {
            stream: stream.value(),
            why: why.to_string(),
        },
        Event::Window { stream } => Seen::Window {
            stream: stream.map(StreamId::value),
        },
        Event::GoAway { last, code, .. } => Seen::GoAway {
            last: last.value(),
            code,
        },
        Event::Ended(ending) => Seen::Ended(format!("{ending:?}")),
    }
}

/// One side's machine, as the feeding helpers drive it.
pub(crate) trait Machine {
    /// Takes what of `bytes` it has room for.
    fn take(&mut self, bytes: &[u8]) -> usize;
    /// The next event, owned, and the content it carries to consume.
    fn next_seen(&mut self) -> Option<(Seen, Option<(StreamId, usize)>)>;
    /// Consumes `amount` of `stream`'s content.
    fn consumed(&mut self, stream: StreamId, amount: usize);
    /// Writes what it has to send after `out`.
    fn written(&mut self, out: &mut Vec<u8>);
}

impl Machine for Server {
    fn take(&mut self, bytes: &[u8]) -> usize {
        self.receive(bytes)
    }

    fn next_seen(&mut self) -> Option<(Seen, Option<(StreamId, usize)>)> {
        let event = self.event()?;
        let content = match &event {
            Event::Data { stream, data, .. } => Some((*stream, data.len())),
            _ => None,
        };
        Some((seen_by_server(event), content))
    }

    fn consumed(&mut self, stream: StreamId, amount: usize) {
        self.consume(stream, amount);
    }

    fn written(&mut self, out: &mut Vec<u8>) {
        self.transmit(out);
    }
}

impl Machine for Client {
    fn take(&mut self, bytes: &[u8]) -> usize {
        self.receive(bytes)
    }

    fn next_seen(&mut self) -> Option<(Seen, Option<(StreamId, usize)>)> {
        let event = self.event()?;
        let content = match &event {
            Event::Data { stream, data, .. } => Some((*stream, data.len())),
            _ => None,
        };
        Some((seen_by_client(event), content))
    }

    fn consumed(&mut self, stream: StreamId, amount: usize) {
        self.consume(stream, amount);
    }

    fn written(&mut self, out: &mut Vec<u8>) {
        self.transmit(out);
    }
}

/// `machine` given `bytes` and its events taken, each content consumed
/// where `consuming`, nothing it wrote sent: what it holds of events
/// already where `bytes` is empty.
pub(crate) fn events_of(machine: &mut impl Machine, bytes: &[u8], consuming: bool) -> Vec<Seen> {
    let mut events = Vec::new();
    let mut rest = bytes;
    loop {
        let taken = machine.take(rest);
        rest = &rest[taken..];
        while let Some((event, content)) = machine.next_seen() {
            events.push(event);
            if let Some((stream, length)) = content
                && consuming
            {
                machine.consumed(stream, length);
            }
        }
        if taken == 0 || rest.is_empty() {
            break;
        }
    }
    events
}

/// The frames `machine` wrote since it last sent.
pub(crate) fn written_by(machine: &mut impl Machine) -> Vec<Frame> {
    let mut out = Vec::new();
    machine.written(&mut out);
    frames(&out)
}

/// A server fed `bytes` by a client written by hand: every event it gave,
/// each content consumed as it came, and every frame it wrote.
pub(crate) fn server_fed(limits: Limits, bytes: &[u8]) -> (Vec<Seen>, Vec<Frame>, Server) {
    let mut server = Server::new(Scheme::Https, limits);
    let (events, written) = feed_server(&mut server, bytes);
    (events, written, server)
}

/// `server` fed `bytes`: its events, each content consumed, and the
/// frames it wrote.
pub(crate) fn feed_server(server: &mut Server, bytes: &[u8]) -> (Vec<Seen>, Vec<Frame>) {
    let events = events_of(server, bytes, true);
    (events, written_by(server))
}

/// `server` fed `bytes` and none of its content consumed: its events and
/// the frames it wrote.
pub(crate) fn feed_server_unconsumed(server: &mut Server, bytes: &[u8]) -> (Vec<Seen>, Vec<Frame>) {
    let events = events_of(server, bytes, false);
    (events, written_by(server))
}

/// A server fed `bytes` whose caller consumes no content: its events and
/// the frames it wrote.
pub(crate) fn serve_unconsumed(limits: Limits, bytes: &[u8]) -> (Vec<Seen>, Vec<Frame>) {
    let mut server = Server::new(Scheme::Https, limits);
    feed_server_unconsumed(&mut server, bytes)
}

/// A client fed `bytes` by a server written by hand: its events, each
/// content consumed, and the frames it wrote.
pub(crate) fn feed_client(client: &mut Client, bytes: &[u8]) -> (Vec<Seen>, Vec<Frame>) {
    let events = events_of(client, bytes, true);
    (events, written_by(client))
}

/// `client` fed `bytes` and none of its content consumed: its events and
/// the frames it wrote.
pub(crate) fn feed_client_unconsumed(client: &mut Client, bytes: &[u8]) -> (Vec<Seen>, Vec<Frame>) {
    let events = events_of(client, bytes, false);
    (events, written_by(client))
}

/// A client's machine under `limits`, nothing of it sent yet: the one
/// place the tests make one.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-http's own tests of its HTTP/2 client machine (decision 0436)"
)]
pub(crate) fn new_client(limits: Limits) -> Client {
    Client::new(Scheme::Https, limits)
}

/// A client whose server's SETTINGS came, its own written frames taken.
pub(crate) fn client(limits: Limits, server_settings: &[(u16, u32)]) -> Client {
    let mut client = unacknowledged_client(limits, server_settings);
    let (events, _) = feed_client(&mut client, &settings_ack());
    assert!(
        events
            .iter()
            .all(|event| matches!(event, Seen::Window { .. })),
        "{events:?}"
    );
    client
}

/// A client whose server's SETTINGS came but not yet the acknowledgement
/// of its own: the server may still send by RFC 9113's defaults. Its
/// written frames are taken.
pub(crate) fn unacknowledged_client(limits: Limits, server_settings: &[(u16, u32)]) -> Client {
    let mut client = new_client(limits);
    written_by(&mut client);
    let (events, _) = feed_client(&mut client, &settings(server_settings));
    assert!(
        events
            .iter()
            .all(|event| matches!(event, Seen::Window { .. })),
        "{events:?}"
    );
    client
}

/// Limits with windows of `stream` and `connection` bytes.
pub(crate) fn windows(stream: u32, connection: u32) -> Limits {
    Limits {
        stream_window: stream,
        connection_window: connection,
        ..Limits::STANDARD
    }
}

/// Asserts that no frame of `kind` is among `frames`.
pub(crate) fn assert_none(frames: &[Frame], kind: u8) {
    let found = of(frames, kind);
    assert_eq!(found, Vec::<Frame>::new(), "{frames:?}");
}

/// The last stream a GOAWAY frame names.
pub(crate) fn last_stream(frame: &Frame) -> u32 {
    u32::from_be_bytes(frame.payload[..4].try_into().expect("a stream")) & 0x7fff_ffff
}

/// The window updates among `frames`, each its stream and increment.
pub(crate) fn increments(frames: &[Frame]) -> Vec<(u32, u32)> {
    of(frames, WINDOW_UPDATE)
        .iter()
        .map(|update| (update.stream, update.increment()))
        .collect()
}

/// The resets among `frames`, each its stream and code.
pub(crate) fn resets_in(frames: &[Frame]) -> Vec<(u32, u32)> {
    of(frames, RST_STREAM)
        .iter()
        .map(|reset| (reset.stream, reset.code()))
        .collect()
}

/// The `(identifier, value)` pairs a SETTINGS frame holds.
pub(crate) fn settings_in(frame: &Frame) -> Vec<(u16, u32)> {
    frame
        .payload
        .chunks(6)
        .map(|setting| {
            (
                u16::from_be_bytes([setting[0], setting[1]]),
                u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]),
            )
        })
        .collect()
}

/// The first `count` streams a client opens, 1, 3, 5 and on: the
/// identifiers a test answers by on a server fed frames written by hand.
pub(crate) fn client_streams(count: usize) -> Vec<StreamId> {
    let mut opener = new_client(Limits::STANDARD);
    (0..count)
        .map(|_| opener.request(&get("/"), Content::Empty).expect("a stream"))
        .collect()
}

/// The request `stream` the server saw, `method` of `target` at
/// `a.test`, without fields or a length.
pub(crate) fn request_seen(stream: u32, method: &str, target: &str, end: bool) -> Seen {
    Seen::Request {
        stream,
        method: method.to_owned(),
        target: target.to_owned(),
        authority: "a.test".to_owned(),
        fields: Vec::new(),
        length: None,
        end,
    }
}

/// The response `stream` the client saw, without fields.
pub(crate) fn response_seen(stream: u32, status: u16, end: bool) -> Seen {
    Seen::Response {
        stream,
        status,
        fields: Vec::new(),
        end,
    }
}

/// How the connection ended, as `Seen::Ended` says it.
pub(crate) fn ended(how: &str) -> Seen {
    Seen::Ended(how.to_owned())
}

/// The bytes a client sends to begin: its preface, its SETTINGS and the
/// acknowledgement of the server's.
pub(crate) fn opening() -> Vec<u8> {
    [PREFACE, &settings(&[]), &settings_ack()].concat()
}

/// A client and a server joined by two queues of bytes, each side's
/// events kept as they come, each content consumed as it comes unless a
/// test says otherwise.
pub(crate) struct Pair {
    pub(crate) client: Client,
    pub(crate) server: Server,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    /// Whether content is consumed as it comes.
    pub(crate) consuming: bool,
    /// The server's events, in order.
    pub(crate) served: Vec<Seen>,
    /// The client's events, in order.
    pub(crate) heard: Vec<Seen>,
    /// The frames the client wrote, in order.
    pub(crate) client_wrote: Vec<Frame>,
    /// The frames the server wrote, in order.
    pub(crate) server_wrote: Vec<Frame>,
}

impl Pair {
    /// A pair under `limits` on both sides, their prefaces and settings
    /// exchanged and their events of it cleared.
    pub(crate) fn new(limits: Limits) -> Self {
        Self::of(limits, limits)
    }

    /// A pair, the client under `client` and the server under `server`.
    pub(crate) fn of(client: Limits, server: Limits) -> Self {
        let mut pair = Self {
            client: new_client(client),
            server: Server::new(Scheme::Https, server),
            to_server: Vec::new(),
            to_client: Vec::new(),
            consuming: true,
            served: Vec::new(),
            heard: Vec::new(),
            client_wrote: Vec::new(),
            server_wrote: Vec::new(),
        };
        pair.run();
        pair.clear();
        pair
    }

    /// The events and frames kept so far forgotten.
    pub(crate) fn clear(&mut self) {
        self.served.clear();
        self.heard.clear();
        self.client_wrote.clear();
        self.server_wrote.clear();
    }

    /// Bytes moved both ways, events taken, until neither side has
    /// anything to send or to give.
    pub(crate) fn run(&mut self) {
        for _ in 0..10_000 {
            let mut moved = false;
            let before = self.to_server.len();
            self.client.transmit(&mut self.to_server);
            self.client_wrote.extend(frames(&self.to_server[before..]));
            let before = self.to_client.len();
            self.server.transmit(&mut self.to_client);
            self.server_wrote.extend(frames(&self.to_client[before..]));
            let taken = self.server.receive(&self.to_server);
            self.to_server.drain(..taken);
            moved |= taken > 0;
            while let Some(event) = self.server.event() {
                moved = true;
                if let Event::Data { stream, data, .. } = &event
                    && self.consuming
                {
                    let (stream, length) = (*stream, data.len());
                    self.served.push(seen_by_server(event));
                    self.server.consume(stream, length);
                } else {
                    self.served.push(seen_by_server(event));
                }
            }
            let taken = self.client.receive(&self.to_client);
            self.to_client.drain(..taken);
            moved |= taken > 0;
            while let Some(event) = self.client.event() {
                moved = true;
                if let Event::Data { stream, data, .. } = &event
                    && self.consuming
                {
                    let (stream, length) = (*stream, data.len());
                    self.heard.push(seen_by_client(event));
                    self.client.consume(stream, length);
                } else {
                    self.heard.push(seen_by_client(event));
                }
            }
            if !moved && !self.client.wants_transmit() && !self.server.wants_transmit() {
                return;
            }
        }
        panic!("the two sides kept writing");
    }
}
