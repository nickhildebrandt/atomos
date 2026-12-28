// SPDX-License-Identifier: Apache-2.0

//! HTTP/1 through `atomos-http`'s observer (decisions 0336, 0395): each
//! request's and response's buffers made from its head as the observer
//! read it, each content's from its bytes -- a response's content coding
//! decoded by `atomos-archive-decoder` within a bound, what decoded kept
//! where the rest does not.

use std::io::Read as _;

use atomos_archive_decoder::Decoder;
use atomos_archive_methods::{Deflate, Gzip, Zlib};
use atomos_budget::Budget;
use atomos_http::observer::{
    Field, Observed, Observer, Personality, RequestHead, ResponseHead, Sender,
};

use crate::buffer::{Buffer, Inspected};
use crate::event::Event;
use crate::{Bounds, Direction, Holding, Output};

/// One HTTP flow.
#[derive(Debug)]
pub struct Flow {
    observer: Observer,
    budget: Budget,
    bounds: Bounds,
    holding: Holding,
    /// The content codings the server's last final response named, which
    /// its content, the next the server sends, is decoded of: at most
    /// [`CODINGS`] and one more.
    codings: Vec<Vec<u8>>,
    /// The last exchange the observer saw: what the flow's budget running
    /// out is said in.
    exchange: u64,
    ended: bool,
}

/// The most content codings a response's content is decoded through:
/// servers code a content once, and a chain longer than this is a bomb
/// of layers. A response that names more is kept as it came, and said.
pub const CODINGS: usize = 2;

/// The fields of `fields` named alike joined into one, `, ` between their
/// values, in the order each name first came.
fn joined(fields: &[Field]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut joined: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for field in fields {
        match joined
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&field.name))
        {
            Some((_, value)) => {
                value.extend_from_slice(b", ");
                value.extend_from_slice(&field.value);
            }
            None => joined.push((field.name.clone(), field.value.clone())),
        }
    }
    joined
}

/// The buffers a message's fields make, for `direction`'s message.
fn fields(
    fields: &[Field],
    start: &[u8],
    raw: &[u8],
    direction: Direction,
    push: &mut impl FnMut(Buffer, Vec<u8>),
) {
    let joined = joined(fields);
    let mut header = Vec::new();
    let mut header_names = b"\r\n".to_vec();
    for (name, value) in &joined {
        let mut line = name.clone();
        line.extend_from_slice(b": ");
        line.extend_from_slice(value);
        header.extend_from_slice(&line);
        header.extend_from_slice(b"\r\n");
        header_names.extend_from_slice(name);
        header_names.extend_from_slice(b"\r\n");
        push(
            match direction {
                Direction::ToServer => Buffer::HttpRequestHeader,
                Direction::ToClient => Buffer::HttpResponseHeader,
            },
            line,
        );
    }
    header_names.extend_from_slice(b"\r\n");
    push(Buffer::HttpHeader, header);
    push(Buffer::HttpHeaderNames, header_names);
    push(Buffer::HttpHeaderRaw, raw.to_vec());
    let mut whole = start.to_vec();
    whole.extend_from_slice(b"\r\n");
    whole.extend_from_slice(raw);
    push(Buffer::HttpStart, whole);
    let named = |wanted: &str| {
        joined
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted.as_bytes()))
            .map(|(_, value)| value.clone())
    };
    let by_name: &[(&str, Buffer)] = match direction {
        Direction::ToServer => &[
            ("user-agent", Buffer::HttpUserAgent),
            ("cookie", Buffer::HttpCookie),
            ("content-type", Buffer::HttpContentType),
            ("content-length", Buffer::HttpContentLen),
            ("referer", Buffer::HttpReferer),
            ("accept", Buffer::HttpAccept),
            ("accept-encoding", Buffer::HttpAcceptEnc),
            ("accept-language", Buffer::HttpAcceptLang),
            ("connection", Buffer::HttpConnection),
        ],
        Direction::ToClient => &[
            ("set-cookie", Buffer::HttpCookie),
            ("content-type", Buffer::HttpContentType),
            ("content-length", Buffer::HttpContentLen),
            ("connection", Buffer::HttpConnection),
            ("server", Buffer::HttpServer),
            ("location", Buffer::HttpLocation),
        ],
    };
    for (name, buffer) in by_name {
        if let Some(value) = named(name) {
            push(*buffer, value);
        }
    }
}

impl Flow {
    /// An HTTP flow whose memory and work `budget` bounds, held to
    /// `bounds`, its targets read as RFC 3986 reads them.
    #[must_use]
    pub fn new(budget: Budget, bounds: Bounds) -> Self {
        Self::with(budget, bounds, Personality::Rfc)
    }

    /// An HTTP flow whose targets are read as `personality`'s server reads
    /// them.
    #[must_use]
    pub fn with(budget: Budget, bounds: Bounds, personality: Personality) -> Self {
        Self {
            observer: Observer::new(personality, bounds.http),
            holding: Holding::new(&budget),
            budget,
            bounds,
            codings: Vec::new(),
            exchange: 0,
            ended: false,
        }
    }

    /// The bytes it holds beyond the observer's: the codings kept.
    fn codings_held(&self) -> usize {
        self.codings.capacity() * std::mem::size_of::<Vec<u8>>()
            + self.codings.iter().map(Vec::capacity).sum::<usize>()
    }

    /// The next bytes of `direction`, in order, and what they made it
    /// see, into `out`.
    pub fn read(&mut self, direction: Direction, bytes: &[u8], out: &mut Output) {
        // A direction the observer reads no further is not read: its bytes
        // cost nothing.
        if self.ended || self.observer.ended(sender(direction)) {
            return;
        }
        // What the observer may come to hold, reserved before it reads: each
        // of its buffers grows to at most twice what it held and what of
        // the bytes it keeps -- no more than a head and a content's bound --
        // and a response's head names at most a line of codings.
        let kept = bytes
            .len()
            .min(self.bounds.http.head + self.bounds.http.content + 1);
        let ahead = 2 * (self.observer.held() + kept) + self.codings_held() + self.bounds.http.line;
        if self.budget.spend(bytes.len() as u64).is_err() || !self.holding.to(ahead) {
            self.exhausted(direction, out);
            return;
        }
        let mut observed = Vec::new();
        self.observer.read(sender(direction), bytes, &mut observed);
        if self.hand_on(observed, out) {
            self.holding
                .settle(self.observer.held() + self.codings_held());
        }
    }

    /// The flow's `direction` ended: a content to its close ends with it.
    pub fn close(&mut self, direction: Direction, out: &mut Output) {
        if self.ended {
            return;
        }
        let mut observed = Vec::new();
        self.observer.close(sender(direction), &mut observed);
        self.hand_on(observed, out);
    }

    /// The budget had no more while `direction` was read: said, and the
    /// flow read no further.
    fn exhausted(&mut self, direction: Direction, out: &mut Output) {
        out.note(self.exchange, direction, [Event::Exhausted]);
        self.ended = true;
        self.observer = Observer::new(Personality::Rfc, self.bounds.http);
        self.codings = Vec::new();
        self.holding.release();
    }

    /// What the observer saw, as buffers and events: false where the
    /// flow's budget ran out on the way, and the flow was read no further.
    fn hand_on(&mut self, observed: Vec<Observed>, out: &mut Output) -> bool {
        for seen in observed {
            let (Observed::Request { exchange, .. }
            | Observed::Response { exchange, .. }
            | Observed::Content { exchange, .. }
            | Observed::Trailers { exchange, .. }
            | Observed::Ambiguity { exchange, .. }) = &seen;
            self.exchange = *exchange;
            match seen {
                Observed::Request { exchange, head } => request(exchange, &head, out),
                Observed::Response { exchange, head } => self.response(exchange, &head, out),
                Observed::Content {
                    exchange,
                    sender: Sender::Client,
                    bytes,
                    length,
                } => {
                    if length > bytes.len() as u64 {
                        out.note(exchange, Direction::ToServer, [Event::HttpBodyCut]);
                    }
                    push(
                        out,
                        exchange,
                        Direction::ToServer,
                        Buffer::HttpRequestBody,
                        bytes,
                    );
                }
                Observed::Content {
                    exchange,
                    sender: Sender::Server,
                    bytes,
                    length,
                } => {
                    let cut = length > bytes.len() as u64;
                    if cut {
                        out.note(exchange, Direction::ToClient, [Event::HttpBodyCut]);
                    }
                    let codings = std::mem::take(&mut self.codings);
                    let Some(decoded) = self.decoded(exchange, bytes, &codings, cut, out) else {
                        self.exhausted(Direction::ToClient, out);
                        return false;
                    };
                    push(
                        out,
                        exchange,
                        Direction::ToClient,
                        Buffer::HttpResponseBody,
                        decoded.clone(),
                    );
                    push(
                        out,
                        exchange,
                        Direction::ToClient,
                        Buffer::FileData,
                        decoded,
                    );
                }
                Observed::Trailers { .. } => {}
                Observed::Ambiguity {
                    exchange,
                    sender,
                    ambiguity,
                } => out.note(exchange, direction(sender), [Event::Http(ambiguity)]),
            }
        }
        true
    }

    /// A response's head, as buffers; a final response's codings kept for
    /// its content.
    fn response(&mut self, exchange: u64, head: &ResponseHead, out: &mut Output) {
        // A final response's codings replace the last one's: the
        // server's content that follows is this response's.
        if head.status >= 200 {
            let codings: Vec<Vec<u8>> = head
                .fields
                .iter()
                .filter(|field| field.name.eq_ignore_ascii_case(b"content-encoding"))
                .flat_map(|field| field.value.split(|&byte| byte == b','))
                .map(<[u8]>::trim_ascii)
                .filter(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
                .take(CODINGS + 1)
                .map(<[u8]>::to_ascii_lowercase)
                .collect();
            self.codings = codings;
        }
        let mut put = |buffer, bytes| push(out, exchange, Direction::ToClient, buffer, bytes);
        put(Buffer::HttpStatusCode, head.status.to_string().into_bytes());
        put(Buffer::HttpStatusMessage, head.reason.clone());
        put(Buffer::HttpResponseLine, head.line.clone());
        put(Buffer::HttpProtocol, head.version.clone());
        fields(
            &head.fields,
            &head.line,
            &head.raw,
            Direction::ToClient,
            &mut put,
        );
    }

    /// `bytes` decoded of `codings`, the last applied first: what decoded
    /// where a coding does not decode whole, as it came where a coding is
    /// one the observer does not decode or the codings are more than
    /// [`CODINGS`]. Each decoding's memory is reserved of the budget before
    /// it is taken and what it gave spent as work: none where the budget
    /// has no more. A content `cut` short of its length decodes in part,
    /// which its cut already said.
    fn decoded(
        &mut self,
        exchange: u64,
        mut bytes: Vec<u8>,
        codings: &[Vec<u8>],
        cut: bool,
        out: &mut Output,
    ) -> Option<Vec<u8>> {
        let mut say = |event| out.note(exchange, Direction::ToClient, [event]);
        if codings.len() > CODINGS {
            say(Event::HttpBodyUndecoded);
            return Some(bytes);
        }
        for coding in codings.iter().rev() {
            let bounds = self.bounds.decoded;
            let held = self.observer.held() + self.codings_held() + bytes.capacity();
            let decoding =
                usize::try_from(bounds.memory_bytes.saturating_add(bounds.expanded_bytes))
                    .unwrap_or(usize::MAX);
            if !self.holding.to(held.saturating_add(decoding)) {
                return None;
            }
            let decoder = match coding.as_slice() {
                b"gzip" | b"x-gzip" => Decoder::new(Gzip::default(), bytes.as_slice(), bounds),
                // `deflate` is zlib's format (RFC 9110 section 8.4.1.2);
                // servers that send raw deflate under its name are read too.
                b"deflate" if zlib(&bytes) => {
                    Decoder::new(Zlib::default(), bytes.as_slice(), bounds)
                }
                b"deflate" => Decoder::new(Deflate::default(), bytes.as_slice(), bounds),
                _ => {
                    say(Event::HttpCodingUnknown);
                    return Some(bytes);
                }
            };
            let (plain, refused) = drained(decoder);
            if self.budget.spend(plain.len() as u64).is_err() {
                return None;
            }
            match refused {
                None => {}
                Some(atomos_archive_decoder::Error::Expanded { .. }) => {
                    say(Event::HttpBodyCut);
                }
                Some(_) if cut => {}
                Some(_) => say(Event::HttpBodyUndecoded),
            }
            bytes = plain;
        }
        Some(bytes)
    }
}

/// Whether `bytes` begin with a zlib header (RFC 1950 section 2.2): the
/// method deflate and a check that makes the two bytes a multiple of 31.
fn zlib(bytes: &[u8]) -> bool {
    matches!(bytes, [method, flags, ..] if method & 0x0f == 8 && (u16::from(*method) << 8 | u16::from(*flags)) % 31 == 0)
}

/// Everything `decoder` hands on until it ends or refuses, and why it
/// refused, where it did.
fn drained(mut decoder: Decoder<'_>) -> (Vec<u8>, Option<atomos_archive_decoder::Error>) {
    let mut plain = Vec::new();
    let mut piece = [0_u8; 8192];
    loop {
        match decoder.read(&mut piece) {
            Ok(0) => return (plain, None),
            Ok(read) => plain.extend_from_slice(&piece[..read]),
            Err(_) => return (plain, decoder.refused().cloned()),
        }
    }
}

/// A request's head, as buffers.
fn request(exchange: u64, head: &RequestHead, out: &mut Output) {
    let mut put = |buffer, bytes| push(out, exchange, Direction::ToServer, buffer, bytes);
    put(Buffer::HttpMethod, head.method.clone());
    put(Buffer::HttpUri, head.normalized.clone());
    put(Buffer::HttpUriRaw, head.target.clone());
    put(
        Buffer::HttpProtocol,
        head.version.clone().unwrap_or_default(),
    );
    put(Buffer::HttpRequestLine, head.line.clone());
    if let Some(host) = &head.host {
        put(Buffer::HttpHost, host.clone());
    }
    if let Some(host) = head.field("host") {
        put(Buffer::HttpHostRaw, host.to_vec());
    }
    fields(
        &head.fields,
        &head.line,
        &head.raw,
        Direction::ToServer,
        &mut put,
    );
}

/// Who sends what goes `direction`.
fn sender(direction: Direction) -> Sender {
    match direction {
        Direction::ToServer => Sender::Client,
        Direction::ToClient => Sender::Server,
    }
}

/// The direction `sender`'s bytes go.
fn direction(sender: Sender) -> Direction {
    match sender {
        Sender::Client => Direction::ToServer,
        Sender::Server => Direction::ToClient,
    }
}

fn push(out: &mut Output, transaction: u64, direction: Direction, buffer: Buffer, bytes: Vec<u8>) {
    out.buffers.push(Inspected {
        transaction,
        direction,
        buffer,
        bytes,
    });
}

#[cfg(test)]
mod tests;
