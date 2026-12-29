// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! HTTP/1 as an observer of both directions of a connection reads it --
//! the intrusion detection engine (roadmap M5.258) -- beside the strict
//! reading of the rest of this crate, which refuses what it reads here.
//!
//! An observer may not refuse: what a client sent reaches a server, and
//! what that server makes of it is what happened. So every message is
//! read as a lenient server reads it -- a line ended by a line feed alone,
//! a field folded over lines, white space where RFC 9112 forbids it, a
//! version other than 1.1 -- and every reading two parties might not
//! share is said as an [`Ambiguity`], the same reading each time: two
//! lengths, a length beside chunks, a coding that is not chunked last, a
//! chunk size of white space or of no digit, a target with escapes that
//! servers decode apart. Where the reading itself depends on the server,
//! its [`Personality`] says how: how a target is normalized. A framing that
//! the server refuses, a tunnel and an upgrade end the reading of the
//! connection's direction; what follows is not HTTP/1, and is left.
//!
//! A head is cut by the strict reader's own tokenizer (decision 0336), so
//! that the two cannot read it apart: whatever head the strict reader
//! takes, the observer reads alike and says nothing of; whatever it
//! refuses, the observer says something of -- but HTTP/1.0, which the
//! strict reader does not speak and the observer reads as it is, and a
//! line or a head past the strict reader's limits, which are a server's
//! choice, not the grammar's, and within the observer's larger bounds,
//! and white space that no start line follows before the connection
//! ends, which holds no message for either to read.
//! What the strict reader does not judge at all -- a target's escapes,
//! which servers decode apart, two `Host` fields, a target's host other
//! than its field's -- is said of a head it takes too.
//!
//! The observer holds what a head or a chunk's size line needs until it
//! ends, within [`Bounds`], and each content's first [`Bounds::content`]
//! bytes; its caller bounds the rest by the bytes it hands it and reads
//! [`Observer::held`] for the memory it holds. Nothing here reads a socket
//! or keeps a clock.

mod body;
mod head;
mod uri;

use std::collections::VecDeque;

use body::Framed;

/// Which party of the connection sent the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// The client: requests.
    Client,
    /// The server: responses.
    Server,
}

/// Whose reading of a request target the observer follows where servers
/// read it apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Personality {
    /// RFC 3986's: the path and query percent-decoded and the path's dot
    /// segments resolved, nothing else.
    #[default]
    Rfc,
    /// Apache httpd's: as RFC 3986, and runs of slashes merged
    /// (`MergeSlashes`, on by default since 2.4.39).
    Apache,
    /// nginx's: as RFC 3986, and runs of slashes merged (`merge_slashes`,
    /// on by default).
    Nginx,
    /// IIS's: as Apache's, and a backslash taken for a slash, `%uXXXX`
    /// decoded, and the path's case folded, as IIS finds a file by a name
    /// in any case.
    Iis,
}

impl Personality {
    /// Its name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Rfc => "rfc",
            Self::Apache => "apache",
            Self::Nginx => "nginx",
            Self::Iis => "iis",
        }
    }
}

/// A reading two parties might not share, or a message the observer read
/// only in part: said each time it is met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ambiguity {
    /// A line ended by a line feed alone (RFC 9112 section 2.2).
    BareLineFeed,
    /// A carriage return inside a line.
    BareCarriageReturn,
    /// Empty lines before a start line, more than a strict reader passes
    /// over: a second before a request line, any before a status line
    /// (RFC 9112 section 2.2).
    EmptyLinesBefore,
    /// A field folded over lines (`obs-fold`, RFC 9112 section 5.2).
    Folded,
    /// A line of a head that is no field: no colon.
    FieldLineInvalid,
    /// White space between a field's name and its colon (RFC 9112 section
    /// 5.1).
    FieldNameWhiteSpace,
    /// A field's name that is no token.
    FieldNameInvalid,
    /// A field's value with a control character.
    FieldValueInvalid,
    /// More fields than the observer keeps.
    FieldsMany,
    /// More white space than one space between a start line's parts, or
    /// any around it.
    StartLineWhiteSpace,
    /// White space inside a request target.
    TargetWhiteSpace,
    /// A request target of none, or of a byte no target holds other than
    /// those said apart: a control, one beyond ASCII, a visible character
    /// no URI holds.
    TargetInvalid,
    /// A fragment (`#`) in a request target, which a client never sends.
    TargetFragment,
    /// `%00` in a target.
    PercentNul,
    /// `%2F` or `%5C` in a target: a separator some servers decode and
    /// others keep.
    PercentSeparator,
    /// `%uXXXX` in a target, which IIS decodes and no other server.
    PercentU,
    /// A `%` that begins no escape.
    PercentInvalid,
    /// A backslash in a target's path, a separator to IIS alone.
    Backslash,
    /// A method that is no token.
    MethodInvalid,
    /// A request line of no version: HTTP/0.9's form.
    VersionMissing,
    /// A version other than `HTTP/1.1` and `HTTP/1.0`.
    VersionUnusual,
    /// Two `Host` fields.
    HostRepeated,
    /// A target's host other than its `Host` field's.
    HostsDiffer,
    /// `Content-Length` beside `Transfer-Encoding` (RFC 9112 section 6.1).
    LengthAndChunked,
    /// A transfer coding other than chunked, or none at all.
    TransferCodingUnknown,
    /// Chunked as a coding twice, or not last.
    ChunkedTwice,
    /// A `Content-Length` that is no number.
    LengthInvalid,
    /// Two `Content-Length`s that differ.
    LengthsDiffer,
    /// One `Content-Length` twice.
    LengthRepeated,
    /// White space around a chunk's size.
    ChunkSizeWhiteSpace,
    /// A chunk's size that is no number: the direction is read no further.
    ChunkSizeInvalid,
    /// A chunk whose data no line end follows.
    ChunkEndMissing,
    /// A head or a line longer than its bound: the direction is read no
    /// further.
    HeadLong,
    /// A response that does not begin with a status line: the direction
    /// is read no further.
    StatusLineInvalid,
    /// A status of three digits outside 100 to 599.
    StatusInvalid,
    /// A reason phrase that is no text: a control other than a tab.
    ReasonInvalid,
    /// A response to no request.
    ResponseUnasked,
    /// More requests waiting for their responses than the observer keeps:
    /// the requests are read no further.
    RequestsMany,
    /// More responses that answer no request, or none yet, since the
    /// client's last request than the observer keeps of requests in
    /// flight: the responses are read no further.
    ResponsesMany,
    /// The connection closed within a content of a length.
    ContentShort,
    /// The connection closed within a head.
    HeadUnended,
}

impl Ambiguity {
    /// Its name, as the engine's events and the journal write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::BareLineFeed => "http_bare_line_feed",
            Self::BareCarriageReturn => "http_bare_carriage_return",
            Self::EmptyLinesBefore => "http_empty_lines_before",
            Self::Folded => "http_folded",
            Self::FieldLineInvalid => "http_field_line_invalid",
            Self::FieldNameWhiteSpace => "http_field_name_white_space",
            Self::FieldNameInvalid => "http_field_name_invalid",
            Self::FieldValueInvalid => "http_field_value_invalid",
            Self::FieldsMany => "http_fields_many",
            Self::StartLineWhiteSpace => "http_start_line_white_space",
            Self::TargetWhiteSpace => "http_target_white_space",
            Self::TargetInvalid => "http_target_invalid",
            Self::TargetFragment => "http_target_fragment",
            Self::PercentNul => "http_percent_nul",
            Self::PercentSeparator => "http_percent_separator",
            Self::PercentU => "http_percent_u",
            Self::PercentInvalid => "http_percent_invalid",
            Self::Backslash => "http_backslash",
            Self::MethodInvalid => "http_method_invalid",
            Self::VersionMissing => "http_version_missing",
            Self::VersionUnusual => "http_version_unusual",
            Self::HostRepeated => "http_host_repeated",
            Self::HostsDiffer => "http_hosts_differ",
            Self::LengthAndChunked => "http_length_and_chunked",
            Self::TransferCodingUnknown => "http_transfer_coding_unknown",
            Self::ChunkedTwice => "http_chunked_twice",
            Self::LengthInvalid => "http_length_invalid",
            Self::LengthsDiffer => "http_lengths_differ",
            Self::LengthRepeated => "http_length_repeated",
            Self::ChunkSizeWhiteSpace => "http_chunk_size_white_space",
            Self::ChunkSizeInvalid => "http_chunk_size_invalid",
            Self::ChunkEndMissing => "http_chunk_end_missing",
            Self::HeadLong => "http_head_long",
            Self::StatusLineInvalid => "http_status_line_invalid",
            Self::StatusInvalid => "http_status_invalid",
            Self::ReasonInvalid => "http_reason_invalid",
            Self::ResponseUnasked => "http_response_unasked",
            Self::RequestsMany => "http_requests_many",
            Self::ResponsesMany => "http_responses_many",
            Self::ContentShort => "http_content_short",
            Self::HeadUnended => "http_head_unended",
        }
    }
}

/// What an observer holds of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes of a line.
    pub line: usize,
    /// The most bytes of a head, or of a content's trailers.
    pub head: usize,
    /// The most fields of a head kept; more are said and left.
    pub fields: usize,
    /// The most bytes of a content kept; more are counted and left.
    pub content: usize,
    /// The most requests waiting for their responses, and the most
    /// responses since the client's last request that answer none or none
    /// yet.
    pub pending: usize,
}

impl Bounds {
    /// A line of 16 KiB, a head of 64 KiB, 256 fields, the first 100 KiB of
    /// each content -- what an intrusion detection engine of today
    /// inspects of a body by default -- and 64 requests in flight.
    pub const STANDARD: Self = Self {
        line: 16 << 10,
        head: 64 << 10,
        fields: 256,
        content: 100 << 10,
        pending: 64,
    };
}

impl Default for Bounds {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// A field, as the observer read it: its name and value without the white
/// space around them, a folded value joined by a space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Its name, in the case it came in.
    pub name: Vec<u8>,
    /// Its value.
    pub value: Vec<u8>,
}

/// A request's head, as the observer read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    /// Its request line, without its end.
    pub line: Vec<u8>,
    /// Its method.
    pub method: Vec<u8>,
    /// Its target, as it came.
    pub target: Vec<u8>,
    /// Its target's path and query, normalized as the personality's server
    /// reads them.
    pub normalized: Vec<u8>,
    /// Its version, where its line has one.
    pub version: Option<Vec<u8>>,
    /// The host it is for: its absolute target's, else its first `Host`
    /// field's, lower-case and without a port.
    pub host: Option<Vec<u8>>,
    /// Its fields.
    pub fields: Vec<Field>,
    /// The bytes of its head after its request line, as they came, to the
    /// end of the empty line that ends it.
    pub raw: Vec<u8>,
}

/// A response's head, as the observer read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    /// Its status line, without its end.
    pub line: Vec<u8>,
    /// Its version.
    pub version: Vec<u8>,
    /// Its status code, three digits.
    pub status: u16,
    /// Its reason phrase.
    pub reason: Vec<u8>,
    /// Its fields.
    pub fields: Vec<Field>,
    /// The bytes of its head after its status line, as they came.
    pub raw: Vec<u8>,
}

impl RequestHead {
    /// The value of its first field named `name`, in any case.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&[u8]> {
        first(&self.fields, name)
    }
}

impl ResponseHead {
    /// The value of its first field named `name`, in any case.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&[u8]> {
        first(&self.fields, name)
    }
}

/// The value of the first of `fields` named `name`.
fn first<'a>(fields: &'a [Field], name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|field| body::named(field, name.as_bytes()))
        .map(|field| field.value.as_slice())
}

/// What an observer saw, in the order it saw it. An exchange is a request
/// and its response, numbered from 0 in the order the requests came; a
/// response to no request takes the next number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    /// A request's head, whole.
    Request {
        /// Its exchange.
        exchange: u64,
        /// Its head.
        head: RequestHead,
    },
    /// A response's head, whole; an interim one (`1xx`) too.
    Response {
        /// Its exchange.
        exchange: u64,
        /// Its head.
        head: ResponseHead,
    },
    /// A message's content, its chunks joined, ended or cut by the
    /// connection's end.
    Content {
        /// Its exchange.
        exchange: u64,
        /// Who sent it.
        sender: Sender,
        /// Its first bytes, at most [`Bounds::content`].
        bytes: Vec<u8>,
        /// How many bytes it had in all.
        length: u64,
    },
    /// A chunked content's trailers.
    Trailers {
        /// Its exchange.
        exchange: u64,
        /// Who sent them.
        sender: Sender,
        /// Its fields.
        fields: Vec<Field>,
    },
    /// A reading two parties might not share.
    Ambiguity {
        /// The exchange it was met in.
        exchange: u64,
        /// Who sent what it was met in.
        sender: Sender,
        /// What it is.
        ambiguity: Ambiguity,
    },
}

/// Where a direction's reading stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// A head, or the trailers after a chunked content.
    Head,
    /// A content of this many bytes more.
    Length(u64),
    /// A content to the connection's close.
    Close,
    /// A chunk's size line.
    Size,
    /// This many bytes more of a chunk's data.
    Data(u64),
    /// The line end after a chunk's data.
    DataEnd,
    /// A chunked content's trailers.
    Trailers,
    /// Read no further.
    Opaque,
}

/// One direction of a connection.
#[derive(Debug)]
struct Side {
    /// Bytes of a head or line not yet ended.
    held: Vec<u8>,
    state: State,
    /// The exchange whose message is read.
    exchange: u64,
    /// The content's first bytes.
    content: Vec<u8>,
    /// How many bytes the content had in all.
    length: u64,
    /// How far `held` was searched for the end of what it waits for.
    scan: Scan,
}

impl Side {
    fn new() -> Self {
        Self {
            held: Vec::new(),
            state: State::Head,
            exchange: 0,
            content: Vec::new(),
            length: 0,
            scan: Scan::default(),
        }
    }
}

/// How far a direction's held bytes were searched for the end of a head
/// or a line, so that each byte is searched once however the bytes come:
/// a head sent a byte at a time costs its length, not its square.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Scan {
    /// The bytes searched.
    at: usize,
    /// Where the line being searched begins.
    line: usize,
    /// Whether a line not empty came: the empty lines before a start line
    /// end no head (RFC 9112 section 2.2).
    begun: bool,
    /// Where a response's first byte past the empty lines before it is,
    /// once it came: its first bytes are a status line's or none.
    start: Option<usize>,
}

/// Whether `begun`, a response's first bytes past the empty lines before
/// it, cannot begin a status line: refused at once, however they come.
fn status_line_refused(begun: &[u8]) -> bool {
    let compared = begun.len().min(5);
    !begun[..compared].eq_ignore_ascii_case(&b"HTTP/"[..compared])
}

/// What a request a response answers asked: whether a content follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    exchange: u64,
    head: bool,
    connect: bool,
}

/// Whether `byte` may stand in a token (RFC 9110 section 5.6.2), as a
/// method's and a field name's bytes do: what tells a request line of a
/// method no list names.
#[must_use]
pub fn token_byte(byte: u8) -> bool {
    crate::grammar::tchar(byte)
}

/// One connection, as an observer of both its directions reads it.
///
/// ```
/// use atomos_http::observer::{Ambiguity, Bounds, Observed, Observer, Personality, Sender};
///
/// // A request whose length two fields say apart: read as RFC 9112 reads
/// // it -- chunked wins -- and said.
/// let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
/// let mut seen = Vec::new();
/// let request = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\
///     Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
/// observer.read(Sender::Client, request, &mut seen);
/// assert!(seen.iter().any(|observed| matches!(
///     observed,
///     Observed::Ambiguity { ambiguity: Ambiguity::LengthAndChunked, .. }
/// )));
/// ```
#[derive(Debug)]
pub struct Observer {
    personality: Personality,
    bounds: Bounds,
    client: Side,
    server: Side,
    /// The requests whose responses have not begun, in order.
    asked: VecDeque<Asked>,
    /// The responses since the client's last request that answer none of
    /// them, or none yet: interim and unasked ones, bounded as requests
    /// are, so that no segment makes more messages than the bound.
    loose: usize,
    /// The next exchange's number.
    next: u64,
}

/// The host a `Host` field or an authority names, as a server cuts it
/// from whatever came: lower-case, without its port and without white
/// space.
pub(crate) fn host(authority: &[u8]) -> Vec<u8> {
    uri::authority_host(crate::grammar::trimmed(authority)).to_ascii_lowercase()
}

impl Observer {
    /// An observer of one connection, reading targets as `personality`'s
    /// server does, holding what `bounds` allow.
    #[must_use]
    pub fn new(personality: Personality, bounds: Bounds) -> Self {
        Self {
            personality,
            bounds,
            client: Side::new(),
            server: Side::new(),
            asked: VecDeque::new(),
            loose: 0,
            next: 0,
        }
    }

    /// The bytes it holds now, of every buffer.
    #[must_use]
    pub fn held(&self) -> usize {
        self.client.held.capacity()
            + self.server.held.capacity()
            + self.client.content.capacity()
            + self.server.content.capacity()
            + self.asked.capacity() * std::mem::size_of::<Asked>()
    }

    /// Whether `sender`'s direction is read no further.
    #[must_use]
    pub fn ended(&self, sender: Sender) -> bool {
        self.side(sender).state == State::Opaque
    }

    fn side(&self, sender: Sender) -> &Side {
        match sender {
            Sender::Client => &self.client,
            Sender::Server => &self.server,
        }
    }

    fn side_mut(&mut self, sender: Sender) -> &mut Side {
        match sender {
            Sender::Client => &mut self.client,
            Sender::Server => &mut self.server,
        }
    }

    /// The next bytes `sender` sent, in order: what they made the observer
    /// see appended to `out`.
    pub fn read(&mut self, sender: Sender, mut bytes: &[u8], out: &mut Vec<Observed>) {
        let bounds = self.bounds;
        loop {
            let side = self.side_mut(sender);
            if side.state == State::Opaque {
                return;
            }
            if bytes.is_empty() {
                return;
            }
            if side.held.is_empty() {
                let used = self.steps(sender, bytes, out);
                let side = self.side_mut(sender);
                if side.state != State::Opaque {
                    side.held.extend_from_slice(&bytes[used..]);
                    side.scan = Scan::default();
                }
                return;
            }
            // After held bytes no more of a segment is taken in than can end
            // what they wait for or pass its bound: the rest follows on its
            // own, never copied whole beside them.
            let most = match side.state {
                State::Head | State::Trailers => bounds.head,
                State::Size => bounds.line,
                _ => 1,
            };
            let taken = (most + 1)
                .saturating_sub(side.held.len())
                .clamp(1, bytes.len());
            side.held.extend_from_slice(&bytes[..taken]);
            bytes = &bytes[taken..];
            if !self.may_end(sender) {
                return;
            }
            let side = self.side_mut(sender);
            side.scan = Scan::default();
            let held = std::mem::take(&mut side.held);
            let used = self.steps(sender, &held, out);
            let most = bounds.head;
            let side = self.side_mut(sender);
            if side.state != State::Opaque {
                side.held = held;
                side.held.drain(..used);
                if side.held.is_empty() {
                    side.held = Vec::new();
                } else if side.held.capacity() > most && side.held.len() <= most {
                    side.held.shrink_to(most);
                }
            }
            if bytes.is_empty() {
                return;
            }
        }
    }

    /// Whether what `sender`'s direction holds may now end what it waits
    /// for -- a head or trailers, a chunk's size line -- or has passed its
    /// bound: only then is it read again, from its start.
    fn may_end(&mut self, sender: Sender) -> bool {
        let bounds = self.bounds;
        let side = self.side_mut(sender);
        let start = match side.state {
            State::Head => true,
            State::Trailers => false,
            State::Size => {
                let ended = side.held[side.scan.at..].contains(&b'\n');
                side.scan.at = side.held.len();
                return ended || side.held.len() > bounds.line;
            }
            _ => return true,
        };
        if side.held.len() > bounds.head {
            return true;
        }
        // A response's first bytes that begin no status line end it as they
        // do when they come whole; each byte is searched for them once.
        if sender == Sender::Server && start {
            if side.scan.start.is_none() {
                let from = side.scan.at;
                side.scan.start = side.held[from..]
                    .iter()
                    .position(|&byte| byte != b'\r' && byte != b'\n')
                    .map(|first| from + first);
            }
            if side
                .scan
                .start
                .is_some_and(|first| status_line_refused(&side.held[first..]))
            {
                return true;
            }
        }
        let scan = &mut side.scan;
        while let Some(end) = side.held[scan.at..].iter().position(|&byte| byte == b'\n') {
            let newline = scan.at + end;
            let line = &side.held[scan.line..newline];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() && (scan.begun || !start) || line.len() > bounds.line {
                return true;
            }
            scan.begun |= !line.iter().all(|&byte| byte == b'\r');
            scan.line = newline + 1;
            scan.at = newline + 1;
        }
        scan.at = side.held.len();
        side.held.len() - scan.line > bounds.line
    }

    /// What `bytes`, the next of `sender`'s direction, make the observer
    /// see: how many of them it used before it waits for more.
    fn steps(&mut self, sender: Sender, bytes: &[u8], out: &mut Vec<Observed>) -> usize {
        let mut used = 0;
        while used < bytes.len() {
            let rest = &bytes[used..];
            let taken = match self.side(sender).state {
                State::Opaque => return bytes.len(),
                State::Length(left) => {
                    let taken =
                        usize::try_from(left).map_or(rest.len(), |left| left.min(rest.len()));
                    self.content(sender, &rest[..taken]);
                    self.side_mut(sender).state = State::Length(left - taken as u64);
                    if left == taken as u64 {
                        self.ended_content(sender, out);
                    }
                    Some(taken)
                }
                State::Close => {
                    self.content(sender, rest);
                    Some(rest.len())
                }
                State::Data(left) => {
                    let taken =
                        usize::try_from(left).map_or(rest.len(), |left| left.min(rest.len()));
                    self.content(sender, &rest[..taken]);
                    self.side_mut(sender).state = if left == taken as u64 {
                        State::DataEnd
                    } else {
                        State::Data(left - taken as u64)
                    };
                    Some(taken)
                }
                State::Head => match sender {
                    Sender::Client => self.request(rest, out),
                    Sender::Server => self.response(rest, out),
                },
                State::Size => self.size(sender, rest, out),
                State::DataEnd => self.data_end(sender, rest, out),
                State::Trailers => self.trailers(sender, rest, out),
            };
            match taken {
                Some(taken) => used += taken,
                None => return used,
            }
        }
        used
    }

    /// The connection's direction of `sender` ended: a content to its close
    /// ends with it, and anything else not ended is said.
    pub fn close(&mut self, sender: Sender, out: &mut Vec<Observed>) {
        let side = self.side(sender);
        match side.state {
            State::Close => self.ended_content(sender, out),
            State::Length(_) | State::Data(_) | State::Size | State::DataEnd | State::Trailers => {
                self.say(sender, Ambiguity::ContentShort, out);
                self.ended_content(sender, out);
            }
            State::Head if !side.held.iter().all(u8::is_ascii_whitespace) => {
                // A request's head not ended is the next request's, said of
                // the exchange it begins, as a head past its bound is.
                if matches!(sender, Sender::Client) {
                    self.client.exchange = self.next;
                }
                self.say(sender, Ambiguity::HeadUnended, out);
            }
            State::Head | State::Opaque => {}
        }
        let side = self.side_mut(sender);
        side.state = State::Opaque;
        side.held = Vec::new();
    }

    fn say(&self, sender: Sender, ambiguity: Ambiguity, out: &mut Vec<Observed>) {
        out.push(Observed::Ambiguity {
            exchange: self.side(sender).exchange,
            sender,
            ambiguity,
        });
    }

    fn said(&self, sender: Sender, ambiguities: Vec<Ambiguity>, out: &mut Vec<Observed>) {
        for ambiguity in ambiguities {
            self.say(sender, ambiguity, out);
        }
    }

    /// `bytes` of a content, kept within the bound and counted.
    fn content(&mut self, sender: Sender, bytes: &[u8]) {
        let bound = self.bounds.content;
        let side = self.side_mut(sender);
        let room = bound.saturating_sub(side.content.len()).min(bytes.len());
        side.content.extend_from_slice(&bytes[..room]);
        side.length += bytes.len() as u64;
    }

    /// The content read ended: said, and the next head awaited.
    fn ended_content(&mut self, sender: Sender, out: &mut Vec<Observed>) {
        let side = self.side_mut(sender);
        let bytes = std::mem::take(&mut side.content);
        let length = std::mem::take(&mut side.length);
        side.state = State::Head;
        out.push(Observed::Content {
            exchange: side.exchange,
            sender,
            bytes,
            length,
        });
    }

    /// The head of the request `bytes` begin with, read: how many bytes
    /// it took, none where it has not ended.
    fn request(&mut self, bytes: &[u8], out: &mut Vec<Observed>) -> Option<usize> {
        let mut ambiguities = Vec::new();
        let (lines, used) = match head::lines(bytes, &self.bounds, Some(1), &mut ambiguities) {
            head::Ended::Whole(lines, used) => (lines, used),
            head::Ended::Waiting => return None,
            head::Ended::Long => {
                self.client.exchange = self.next;
                self.say(Sender::Client, Ambiguity::HeadLong, out);
                self.client.state = State::Opaque;
                return Some(bytes.len());
            }
        };
        let exchange = self.next;
        self.next += 1;
        self.client.exchange = exchange;
        self.loose = 0;
        let line = &bytes[lines[0].clone()];
        let (method, target, version) = head::request_line(line, &mut ambiguities);
        if method.is_empty() || !method.iter().all(|&byte| token_byte(byte)) {
            ambiguities.push(Ambiguity::MethodInvalid);
        }
        match version {
            None => ambiguities.push(Ambiguity::VersionMissing),
            Some(b"HTTP/1.1" | b"HTTP/1.0") => {}
            Some(_) => ambiguities.push(Ambiguity::VersionUnusual),
        }
        let fields = head::fields(bytes, &lines[1..], self.bounds.fields, &mut ambiguities);
        let read = uri::read(target, self.personality, &mut ambiguities);
        let hosts: Vec<&Field> = fields
            .iter()
            .filter(|field| body::named(field, b"host"))
            .collect();
        if hosts.len() > 1 {
            ambiguities.push(Ambiguity::HostRepeated);
        }
        let field_host = hosts.first().map(|field| host(&field.value));
        if let (Some(target), Some(field)) = (&read.host, &field_host)
            && target != field
        {
            ambiguities.push(Ambiguity::HostsDiffer);
        }
        let framed = body::framed(&fields, true, &mut ambiguities);
        let raw_start = lines[0].end;
        let head = RequestHead {
            line: line.to_vec(),
            method: method.to_vec(),
            target: target.to_vec(),
            normalized: read.normalized,
            version: version.map(<[u8]>::to_vec),
            host: read.host.or(field_host),
            fields,
            raw: bytes[raw_start..used]
                .strip_prefix(b"\r\n")
                .or_else(|| bytes[raw_start..used].strip_prefix(b"\n"))
                .unwrap_or(&bytes[raw_start..used])
                .to_vec(),
        };
        let connect = head.method.eq_ignore_ascii_case(b"CONNECT");
        let asked_head = head.method.eq_ignore_ascii_case(b"HEAD");
        out.push(Observed::Request { exchange, head });
        self.said(Sender::Client, ambiguities, out);
        if self.asked.len() == self.bounds.pending {
            self.say(Sender::Client, Ambiguity::RequestsMany, out);
            self.client.state = State::Opaque;
            return Some(bytes.len());
        }
        self.asked.push_back(Asked {
            exchange,
            head: asked_head,
            connect,
        });
        self.begin(Sender::Client, framed);
        Some(used)
    }

    /// The content that follows a head framed so begun.
    fn begin(&mut self, sender: Sender, framed: Framed) {
        let side = self.side_mut(sender);
        side.content = Vec::new();
        side.length = 0;
        side.state = match framed {
            Framed::Empty => State::Head,
            Framed::Length(length) => State::Length(length),
            Framed::Chunked => State::Size,
            Framed::Close => State::Close,
            Framed::Opaque => State::Opaque,
        };
    }

    /// The head of the response `bytes` begin with, read: how many bytes
    /// it took, none where it has not ended.
    fn response(&mut self, bytes: &[u8], out: &mut Vec<Observed>) -> Option<usize> {
        let mut ambiguities = Vec::new();
        // Empty lines before a status line are passed over, as by a client
        // that looks for its start (RFC 9112 section 2.2).
        let blank = bytes
            .iter()
            .take_while(|&&byte| byte == b'\r' || byte == b'\n')
            .count();
        let begun = &bytes[blank..];
        if blank == bytes.len() && bytes.len() <= self.bounds.head {
            return None;
        }
        if status_line_refused(begun) {
            self.say(Sender::Server, Ambiguity::StatusLineInvalid, out);
            self.server.state = State::Opaque;
            return Some(bytes.len());
        }
        let (lines, used) = match head::lines(bytes, &self.bounds, Some(0), &mut ambiguities) {
            head::Ended::Whole(lines, used) => (lines, used),
            head::Ended::Waiting => return None,
            head::Ended::Long => {
                self.say(Sender::Server, Ambiguity::HeadLong, out);
                self.server.state = State::Opaque;
                return Some(bytes.len());
            }
        };
        let line = &bytes[lines[0].clone()];
        let (version, status, reason) = head::status_line(line, &mut ambiguities);
        let code = match status {
            [a, b, c] if [a, b, c].iter().all(|digit| digit.is_ascii_digit()) => {
                u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0')
            }
            _ => {
                self.say(Sender::Server, Ambiguity::StatusLineInvalid, out);
                self.server.state = State::Opaque;
                return Some(bytes.len());
            }
        };
        if !(100..=599).contains(&code) {
            ambiguities.push(Ambiguity::StatusInvalid);
        }
        if !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") {
            ambiguities.push(Ambiguity::VersionUnusual);
        }
        let interim = (100..200).contains(&code) && code != 101;
        let asked = if interim {
            self.asked.front().copied()
        } else {
            self.asked.pop_front()
        };
        if interim || asked.is_none() {
            if self.loose == self.bounds.pending {
                self.say(Sender::Server, Ambiguity::ResponsesMany, out);
                self.server.state = State::Opaque;
                return Some(bytes.len());
            }
            self.loose += 1;
        }
        let fields = head::fields(bytes, &lines[1..], self.bounds.fields, &mut ambiguities);
        let asked = asked.unwrap_or_else(|| {
            ambiguities.push(Ambiguity::ResponseUnasked);
            let exchange = self.next;
            if !interim {
                self.next += 1;
            }
            Asked {
                exchange,
                head: false,
                connect: false,
            }
        });
        self.server.exchange = asked.exchange;
        let raw_start = lines[0].end;
        let raw = &bytes[raw_start..used];
        let head = ResponseHead {
            line: line.to_vec(),
            version: version.to_vec(),
            status: code,
            reason: reason.to_vec(),
            raw: raw
                .strip_prefix(b"\r\n")
                .or_else(|| raw.strip_prefix(b"\n"))
                .unwrap_or(raw)
                .to_vec(),
            fields,
        };
        let framed = if interim {
            Framed::Empty
        } else if code == 101 || asked.connect && (200..300).contains(&code) {
            // An upgrade or a tunnel: neither direction is HTTP/1 after it.
            self.tunnelled(out);
            Framed::Opaque
        } else if asked.head || code == 204 || code == 304 {
            Framed::Empty
        } else {
            body::framed(&head.fields, false, &mut ambiguities)
        };
        out.push(Observed::Response {
            exchange: asked.exchange,
            head,
        });
        self.said(Sender::Server, ambiguities, out);
        self.begin(Sender::Server, framed);
        Some(used)
    }

    /// The client's direction carries another protocol from here: a
    /// content it was within ends short, and what it holds is let go.
    fn tunnelled(&mut self, out: &mut Vec<Observed>) {
        // A request's content is never framed to the close: any it was
        // within is cut short.
        if !matches!(self.client.state, State::Head | State::Opaque) {
            self.say(Sender::Client, Ambiguity::ContentShort, out);
            self.ended_content(Sender::Client, out);
        }
        self.client.state = State::Opaque;
        self.client.held = Vec::new();
    }

    /// The line that ends where `bytes` hold its line feed: its content
    /// and how many bytes it took; a line feed alone said.
    fn line<'a>(
        &self,
        sender: Sender,
        bytes: &'a [u8],
        out: &mut Vec<Observed>,
    ) -> Option<(&'a [u8], usize)> {
        let end = bytes.iter().position(|&byte| byte == b'\n')?;
        let line = bytes[..end].strip_suffix(b"\r").unwrap_or_else(|| {
            self.say(sender, Ambiguity::BareLineFeed, out);
            &bytes[..end]
        });
        Some((line, end + 1))
    }

    /// The chunk's size line `bytes` begin with, read.
    fn size(&mut self, sender: Sender, bytes: &[u8], out: &mut Vec<Observed>) -> Option<usize> {
        let Some((line, used)) = self.line(sender, bytes, out) else {
            if bytes.len() > self.bounds.line {
                self.say(sender, Ambiguity::ChunkSizeInvalid, out);
                self.ended_content(sender, out);
                self.side_mut(sender).state = State::Opaque;
                return Some(bytes.len());
            }
            return None;
        };
        let mut ambiguities = Vec::new();
        let read = body::chunk_size(line, &mut ambiguities);
        self.said(sender, ambiguities, out);
        let side = self.side_mut(sender);
        match read {
            Some(0) => side.state = State::Trailers,
            Some(length) => side.state = State::Data(length),
            None => {
                self.say(sender, Ambiguity::ChunkSizeInvalid, out);
                self.ended_content(sender, out);
                self.side_mut(sender).state = State::Opaque;
                return Some(bytes.len());
            }
        }
        Some(used)
    }

    /// The line end after a chunk's data, read.
    fn data_end(&mut self, sender: Sender, bytes: &[u8], out: &mut Vec<Observed>) -> Option<usize> {
        let used = match bytes {
            [b'\r'] => return None,
            [b'\r', b'\n', ..] => 2,
            [b'\n', ..] => {
                self.say(sender, Ambiguity::BareLineFeed, out);
                1
            }
            _ => {
                self.say(sender, Ambiguity::ChunkEndMissing, out);
                0
            }
        };
        self.side_mut(sender).state = State::Size;
        Some(used)
    }

    /// The trailers after a chunked content, read; the content ended.
    fn trailers(&mut self, sender: Sender, bytes: &[u8], out: &mut Vec<Observed>) -> Option<usize> {
        let mut ambiguities = Vec::new();
        let (lines, used) = match head::lines(bytes, &self.bounds, None, &mut ambiguities) {
            head::Ended::Whole(lines, used) => (lines, used),
            head::Ended::Waiting => return None,
            head::Ended::Long => {
                self.say(sender, Ambiguity::HeadLong, out);
                self.ended_content(sender, out);
                self.side_mut(sender).state = State::Opaque;
                return Some(bytes.len());
            }
        };
        let fields = head::fields(bytes, &lines, self.bounds.fields, &mut ambiguities);
        self.said(sender, ambiguities, out);
        let exchange = self.side(sender).exchange;
        self.ended_content(sender, out);
        if !fields.is_empty() {
            out.push(Observed::Trailers {
                exchange,
                sender,
                fields,
            });
        }
        Some(used)
    }
}

#[cfg(test)]
mod tests;
