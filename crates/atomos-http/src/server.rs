// SPDX-License-Identifier: Apache-2.0

//! Follows `ureq-proto`: `src/server/amended.rs`, `src/server/mod.rs`,
//! `src/server/provres.rs`, `src/server/recvbody.rs`, `src/server/recvreq.rs`,
//! `src/server/send100.rs`, `src/server/sendbody.rs`, `src/server/sendres.rs`,
//! `src/close_reason.rs`, `src/error.rs`; the head read by decision 0336's
//! reader, `Host` and the authority judged, an expectation other than
//! `100-continue` refused, a content left unread read off or the connection
//! closed, and HTTP/1.1 alone are atomos's own.
//!
//! A server's side of HTTP/1.1 (RFC 9112 section 9), one exchange at a
//! time on one connection, as a machine of states each a type of its own:
//! a transition consumes the state it leaves, so that a step out of order
//! -- an answer before the request is read, a second answer, a connection
//! reused after its content was left unread or after a refusal -- cannot
//! be written. Adopted from ureq-proto's server (decision 0395; its
//! states `RecvRequest`, `Send100`, `RecvBody`, `ProvideResponse`,
//! `SendResponse`, `SendBody` and `Cleanup`), read onto this crate's one
//! reader of heads and its strict framing.
//!
//! ```text
//!   Receiving --read--> Arrival { request, next }
//!                          |
//!       +------------------+------------------+
//!       v                  v                  v
//!   Expecting --go_on--> Content --answer--> Answer --respond--> Sending
//!       |                  |                  ^   \                |
//!       +----answer--------+---abandon--------+    +--> Done <--finish
//!                                                       |
//!                         Receiving <--next-------------+
//! ```
//!
//! What a server refuses it refuses whole: a request it cannot read, frame
//! or route is answered by [`Refused::answer`] -- `400`, `413`, `414`,
//! `417`, `431` or `505`, each with `Connection: close` -- and the
//! connection closes, since what followed the refused bytes cannot be told
//! apart from a smuggled request (API-1116).
//!
//! One exchange, as a driver goes through it -- a request whose chunked
//! content waits for `100 Continue`, read in what pieces come, and an
//! answer in chunks -- after ureq-proto 0.7.2's example of its server:
//!
//! ```
//! use atomos_http::server::{After, Heard, Next, Receiving, Responded};
//! use atomos_http::{Fields, Framing, Limits, MessageLimits, Response, Scheme, StatusLine};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let limits = MessageLimits {
//!     head: Limits::STANDARD,
//!     length: 1 << 20,
//!     extension: 256,
//!     trailers: 4 << 10,
//!     interim: 4,
//! };
//! let input = b"POST /my-path HTTP/1.1\r\nHost: example.test\r\n\
//!     Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n";
//! let Heard::Arrived(arrival) = Receiving::new(limits, Scheme::Https).read(input)? else {
//!     return Err("the head is whole".into());
//! };
//! assert_eq!(arrival.taken, input.len());
//! assert_eq!(arrival.request.head().target(), "/my-path");
//! let Next::Expecting(expecting) = arrival.next else {
//!     return Err("the request expects 100-continue".into());
//! };
//! let mut out = Vec::new();
//! let mut content = expecting.go_on(&mut out);
//! assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
//!
//! // The content, read as far as it has come, again and again.
//! let mut held = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
//! let mut body = Vec::new();
//! while !content.ended() {
//!     let piece = content.read(&held)?;
//!     body.extend_from_slice(&held[piece.content]);
//!     held.drain(..piece.taken);
//! }
//! assert_eq!(body, b"hello");
//!
//! let answer = Response::new(StatusLine::new(200)?).with("Content-Type", "text/plain")?;
//! out.clear();
//! let responded = content.answer().respond(&answer, Framing::Chunked, &mut out)?;
//! let Responded::Sending(mut sending) = responded else {
//!     return Err("a chunked answer has content to send".into());
//! };
//! sending.write(b"hello world", &mut out)?;
//! let done = sending.finish(&Fields::default(), &mut out)?;
//! assert!(out.ends_with(b"\r\n\r\nb\r\nhello world\r\n0\r\n\r\n"));
//! // The exchange ended whole: the connection carries the next request.
//! assert!(matches!(done.next(), After::Next(_)));
//! # Ok(())
//! # }
//! ```

use crate::authority::{Authority, Hostless, Scheme, Target};
use crate::content::{Decoder, Encoder, Malformed, Piece, Unwritten};
use crate::framing::{self, Delimitation, Framing, Method, Unframed};
use crate::grammar::{self, Unended};
use crate::response::phrase;
use crate::{Error, Fields, Head, Invalid, MessageLimits, Request, Response};

atomos_error::error! {
    /// Why a server refuses a request, and so answers it and closes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// Its request line is longer than the limit (RFC 9112 section 3).
        #[error("the request line is longer than {most} bytes")]
        Line {
            /// The limit.
            most: usize,
        },
        /// Its head does not read.
        #[error("the request's head does not read")]
        Head(#[source] Error),
        /// Its content's framing does not read.
        #[error("the request's content is not framed as one reading allows")]
        Unframed(#[source] Unframed),
        /// It names no authority the server may take.
        #[error("the request names no authority the server takes")]
        Hostless(#[source] Hostless),
        /// It expects what the server does not give: anything but
        /// `100-continue` (RFC 9110 section 10.1.1).
        #[error("the request expects something other than 100-continue (RFC 9110 section 10.1.1)")]
        Expectation,
        /// Its content does not read.
        #[error("the request's content does not read")]
        Content(#[source] Malformed),
    }
}

impl Refused {
    /// The status it is answered with: `505` for a version other than
    /// HTTP/1.1, `414` for a request line past its limit, `431` for
    /// fields past theirs, the trailers' among them, `413` for content past
    /// its, `417` for an expectation, `400` for everything else.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::Head(Error::Version) => 505,
            Self::Line { .. } => 414,
            Self::Head(Error::Long { .. } | Error::Large { .. } | Error::Crowded { .. })
            | Self::Content(Malformed::Trailers(
                Error::Long { .. } | Error::Large { .. } | Error::Crowded { .. },
            )) => 431,
            Self::Unframed(Unframed::Large { .. })
            | Self::Content(Malformed::Long { .. } | Malformed::Extensions { .. }) => 413,
            Self::Expectation => 417,
            _ => 400,
        }
    }

    /// The answer it is given, written whole: its status, `Connection:
    /// close`, and no content. The connection closes once it is sent.
    #[must_use]
    pub fn answer(&self) -> Vec<u8> {
        let status = self.status();
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(b"HTTP/1.1 ");
        out.extend_from_slice(status.to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(phrase(status).as_bytes());
        out.extend_from_slice(b"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        out
    }
}

/// Why a server closes its connection after an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    /// The client asked for it: `Connection: close`.
    Client,
    /// The server asked for it: [`Answer::closing`].
    Server,
    /// The request's content was not read to its end: what follows could
    /// be its rest as well as the next request (Kettle's 0.CL).
    Unread,
    /// The connection became a tunnel: a `2xx` to `CONNECT`.
    Tunnel,
    /// The connection switched protocols: a `101` to `Upgrade`.
    Switched,
}

/// What an exchange carries from state to state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Exchange {
    limits: MessageLimits,
    scheme: Scheme,
    /// How far a head not ended yet was read.
    unended: Unended,
    kind: Method,
    /// The first reason to close, where there is one.
    close: Option<Close>,
    /// Whether the request offered to switch protocols.
    upgrade: bool,
}

impl Exchange {
    /// `reason` to close, unless an earlier one stands.
    fn closing(&mut self, reason: Close) {
        self.close.get_or_insert(reason);
    }
}

/// A request as a server read it: its head, the one authority it asks,
/// its target's form and its content's framing. Made only by
/// [`Receiving::read`], so that what a proxy forwards was read
/// ([`crate::forwarding`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    head: Request,
    authority: Authority,
    target: Target,
    framing: Framing,
    expects: bool,
    /// The protocols it offers to switch to, as one list.
    offer: Option<String>,
}

impl Inbound {
    /// Its head.
    #[must_use]
    pub fn head(&self) -> &Request {
        &self.head
    }

    /// The one authority it asks: its target's where it names one,
    /// `Host`'s otherwise, canonical.
    #[must_use]
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Its target's form.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// How its content is framed.
    #[must_use]
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// Whether it expects `100-continue` before its content.
    #[must_use]
    pub fn expects(&self) -> bool {
        self.expects
    }

    /// Whether it offers to switch protocols: `Upgrade` listing protocols,
    /// named in `Connection` (RFC 9110 section 7.8).
    #[must_use]
    pub fn upgrade(&self) -> bool {
        self.offer.is_some()
    }

    /// The protocols it offers to switch to, every `Upgrade`'s elements
    /// written as one list, where it offers any.
    pub(crate) fn offer(&self) -> Option<&str> {
        self.offer.as_deref()
    }
}

/// The protocols `fields` offer to switch to (RFC 9110 section 7.8,
/// `Upgrade = #protocol`): the elements of every `Upgrade` as one list,
/// where `Connection` names `upgrade` and they are one protocol or more,
/// each a name and perhaps a version, tokens both. None otherwise: an
/// empty list offers nothing, and an element that is no protocol makes
/// the offer one the server passes over, as section 7.8 lets it pass over
/// any.
fn offered(fields: &Fields) -> Option<String> {
    if !fields.lists("Connection", "upgrade") {
        return None;
    }
    let mut offer = String::new();
    for element in fields.elements("Upgrade") {
        let (name, version) = match element.iter().position(|&byte| byte == b'/') {
            Some(slash) => (&element[..slash], Some(&element[slash + 1..])),
            None => (element, None),
        };
        if !grammar::token(name) || !version.is_none_or(grammar::token) {
            return None;
        }
        if !offer.is_empty() {
            offer.push_str(", ");
        }
        // Tokens are ASCII, a byte a character.
        offer.extend(element.iter().map(|&byte| char::from(byte)));
    }
    (!offer.is_empty()).then_some(offer)
}

/// Waiting for a request's head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receiving {
    exchange: Exchange,
}

/// A request's head read: the request, how many bytes it took, and the
/// state that comes next.
#[derive(Debug)]
pub struct Arrival {
    /// The request.
    pub request: Inbound,
    /// How many bytes of the input its head took.
    pub taken: usize,
    /// What comes next.
    pub next: Next,
}

/// What a server does after a request's head.
#[derive(Debug)]
pub enum Next {
    /// The request expects `100-continue` and frames content: let it come,
    /// or answer first.
    Expecting(Expecting),
    /// The request's content comes.
    Content(Content),
    /// The request has no content: answer it.
    Answer(Answer),
}

/// What a reading of a request's head came to.
#[expect(
    clippy::large_enum_variant,
    reason = "made once a reading and taken apart at once, never kept; a box would cost an \
              allocation a request"
)]
#[derive(Debug)]
pub enum Heard {
    /// Its head has not ended: read again with more of it.
    Waiting(Receiving),
    /// Its head was read.
    Arrived(Arrival),
}

impl Receiving {
    /// A connection's first exchange, of `scheme`, held to `limits`.
    #[must_use]
    pub fn new(limits: MessageLimits, scheme: Scheme) -> Self {
        Self {
            exchange: Exchange {
                limits,
                scheme,
                unended: Unended::default(),
                kind: Method::Other,
                close: None,
                upgrade: false,
            },
        }
    }

    /// The request whose head begins `input`.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the head does not read, its content's framing or its
    /// authority does not, or it expects what no server gives. Answer it
    /// with [`Refused::answer`], and close.
    pub fn read(self, input: &[u8]) -> Result<Heard, Refused> {
        let mut exchange = self.exchange;
        if exchange.unended.waits(input, &exchange.limits.head) {
            return Ok(Heard::Waiting(Self { exchange }));
        }
        let Some(whole) = Request::read(input, &exchange.limits.head).map_err(|why| match why {
            // The request line is the first, or the second after the one
            // empty line a server passes over (RFC 9112 section 2.2).
            Error::Long { line, most } if line == 1 + usize::from(input.starts_with(b"\r\n")) => {
                Refused::Line { most }
            }
            why => Refused::Head(why),
        })?
        else {
            exchange.unended = Unended::after(input);
            return Ok(Heard::Waiting(Self { exchange }));
        };
        exchange.unended = Unended::default();
        let head = whole.head;
        let fields = head.fields();
        let framing =
            framing::request(fields, exchange.limits.length).map_err(Refused::Unframed)?;
        let target = Target::read(head.method(), head.target()).map_err(Refused::Hostless)?;
        let host = match fields.count("Host") {
            0 => return Err(Refused::Hostless(Hostless::Missing)),
            1 => fields.get("Host").unwrap_or_default(),
            _ => return Err(Refused::Hostless(Hostless::Repeated)),
        };
        let host = Authority::read(host, exchange.scheme).map_err(Refused::Hostless)?;
        let authority = match &target {
            Target::Absolute { authority, .. } | Target::Authority(authority) => authority.clone(),
            Target::Origin | Target::Asterisk => host,
        };
        let expects = match fields.count("Expect") {
            0 => false,
            1 if fields
                .get("Expect")
                .is_some_and(|value| value.eq_ignore_ascii_case(b"100-continue")) =>
            {
                true
            }
            _ => return Err(Refused::Expectation),
        };
        exchange.kind = Method::of(head.method());
        if exchange.kind == Method::Connect && !framing.is_empty() {
            return Err(Refused::Unframed(Unframed::Contentless));
        }
        if fields.lists("Connection", "close") {
            exchange.closing(Close::Client);
        }
        let offer = offered(fields);
        exchange.upgrade = offer.is_some();
        let next = if framing.is_empty() {
            Next::Answer(Answer {
                exchange,
                unread: None,
            })
        } else if expects {
            Next::Expecting(Expecting { exchange, framing })
        } else {
            Next::Content(Content {
                exchange,
                decoder: Decoder::new(Delimitation::Framed(framing), exchange.limits),
            })
        };
        Ok(Heard::Arrived(Arrival {
            request: Inbound {
                head,
                authority,
                target,
                framing,
                expects: expects && !framing.is_empty(),
                offer,
            },
            taken: whole.length,
            next,
        }))
    }
}

/// A request that expects `100-continue` before its content (RFC 9110
/// section 10.1.1).
#[derive(Debug)]
pub struct Expecting {
    exchange: Exchange,
    framing: Framing,
}

impl Expecting {
    /// Let the content come: `100 Continue` written after `out`.
    #[must_use]
    pub fn go_on(self, out: &mut Vec<u8>) -> Content {
        out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        Content {
            exchange: self.exchange,
            decoder: Decoder::new(Delimitation::Framed(self.framing), self.exchange.limits),
        }
    }

    /// Answer before the content comes. Whether the client then sends it
    /// or not cannot be told, so the connection closes after the answer.
    #[must_use]
    pub fn answer(mut self) -> Answer {
        self.exchange.closing(Close::Unread);
        Answer {
            exchange: self.exchange,
            unread: None,
        }
    }
}

/// A request's content coming.
#[derive(Debug)]
pub struct Content {
    exchange: Exchange,
    decoder: Decoder,
}

impl Content {
    /// The content that begins `input` ([`Decoder::read`]).
    ///
    /// # Errors
    ///
    /// [`Refused::Content`]: the content does not read. Answer it with
    /// [`Refused::answer`], and close.
    pub fn read(&mut self, input: &[u8]) -> Result<Piece, Refused> {
        self.decoder.read(input).map_err(Refused::Content)
    }

    /// Whether the content has ended.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.decoder.ended()
    }

    /// The trailer section, once the content has ended.
    #[must_use]
    pub fn trailers(&self) -> &Fields {
        self.decoder.trailers()
    }

    /// Answer the request: after its content's end, the connection kept;
    /// before it, closed, since what follows could be its rest as well as
    /// the next request.
    #[must_use]
    pub fn answer(mut self) -> Answer {
        if !self.decoder.ended() {
            self.exchange.closing(Close::Unread);
        }
        Answer {
            exchange: self.exchange,
            unread: None,
        }
    }

    /// Answer the request before its content's end, and read the rest off
    /// after the answer, so that the connection is kept where the client
    /// sends it whole: the reader of the rest is [`Done::next`]'s.
    #[must_use]
    pub fn answer_early(self) -> Answer {
        let unread = (!self.decoder.ended()).then_some(self.decoder);
        Answer {
            exchange: self.exchange,
            unread,
        }
    }
}

/// A request read, to be answered.
#[derive(Debug)]
pub struct Answer {
    exchange: Exchange,
    /// Content to read off after the answer.
    unread: Option<Decoder>,
}

/// What an answer's head came to.
#[derive(Debug)]
pub enum Responded {
    /// Its content comes next.
    Sending(Sending),
    /// It has no content: the exchange is done.
    Done(Done),
}

impl Answer {
    /// The same, its connection closed after the answer: `Connection:
    /// close` written with it.
    #[must_use]
    pub fn closing(mut self) -> Self {
        self.exchange.closing(Close::Server);
        self
    }

    /// `response` written after `out`, its content framed as `framing`
    /// says: the framing's field and, where the connection closes,
    /// `Connection: close` written by the machine, never by the caller
    /// (RFC 9112 section 6.3).
    ///
    /// No content follows a response to `HEAD`, a `204` or a `304`, whose
    /// framing field, where one is given, speaks of another response; a
    /// `2xx` to `CONNECT` has neither content nor framing and makes the
    /// connection a tunnel. A response with content says its end: one
    /// without a framing that has content is written with
    /// `Content-Length: 0`, never left to read to the close.
    ///
    /// # Errors
    ///
    /// [`Invalid::Framing`] for a field of the machine's own in
    /// `response`, or for content where none may be; [`Invalid::Status`]
    /// for an interim status -- `100` is [`Expecting::go_on`]'s, `101`
    /// [`Answer::switch`]'s.
    pub fn respond(
        mut self,
        response: &Response,
        framing: Framing,
        out: &mut Vec<u8>,
    ) -> Result<Responded, Invalid> {
        framing::unowned(response.fields())?;
        let status = response.status();
        if status < 200 {
            return Err(Invalid::Status);
        }
        let exchange = &mut self.exchange;
        let tunnel = exchange.kind == Method::Connect && status < 300;
        let contentless = status == 204 || status == 304 || exchange.kind == Method::Head;
        if (tunnel || status == 204) && framing != Framing::Empty {
            return Err(Invalid::Framing {
                name: framing.field(),
            });
        }
        if tunnel {
            // The tunnel is what the connection carries now, whatever else
            // would have closed it.
            exchange.close = Some(Close::Tunnel);
        }
        response.write_open(out);
        match framing {
            Framing::Empty if !contentless && !tunnel => Framing::Length(0).write(out),
            framing => framing.write(out),
        }
        if exchange.close.is_some_and(|close| close != Close::Tunnel) {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        let done = Done {
            exchange: self.exchange,
            unread: self.unread,
        };
        Ok(if contentless || framing.is_empty() {
            Responded::Done(done)
        } else {
            Responded::Sending(Sending {
                encoder: Encoder::new(framing),
                done,
            })
        })
    }

    /// `response`, a `101`, written after `out` with `Upgrade: protocol`
    /// and `Connection: upgrade`: the connection switches to `protocol`
    /// after it (RFC 9110 sections 7.8 and 15.2.2), to a request that
    /// offered to switch and whose content was read whole.
    ///
    /// # Errors
    ///
    /// [`Invalid::Status`] for a status other than `101`, or a request
    /// that offered no switch or left content unread; [`Invalid::Framing`]
    /// for a field of the machine's own in `response`;
    /// [`Invalid::FieldValue`] for a protocol that is no field value.
    pub fn switch(
        mut self,
        response: &Response,
        protocol: &str,
        out: &mut Vec<u8>,
    ) -> Result<Done, Invalid> {
        framing::unowned(response.fields())?;
        let exchange = &mut self.exchange;
        if response.status() != 101
            || !exchange.upgrade
            || self.unread.is_some()
            || exchange.close == Some(Close::Unread)
        {
            return Err(Invalid::Status);
        }
        if protocol.is_empty() || !crate::grammar::value(protocol.as_bytes()) {
            return Err(Invalid::FieldValue);
        }
        exchange.close = Some(Close::Switched);
        response.write_open(out);
        crate::write_field(out, b"Upgrade", protocol.as_bytes());
        out.extend_from_slice(b"Connection: upgrade\r\n\r\n");
        Ok(Done {
            exchange: self.exchange,
            unread: None,
        })
    }
}

/// An answer's content going out.
#[derive(Debug)]
pub struct Sending {
    encoder: Encoder,
    done: Done,
}

impl Sending {
    /// `data`, written after `out` as the answer's framing frames it.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Excess`]: more than the length the answer said.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Unwritten> {
        self.encoder.write(data, out)
    }

    /// The content's end, written after `out`, `trailers` with it where it
    /// is chunked.
    ///
    /// # Errors
    ///
    /// [`Unwritten`]: less than the length said, or trailers where the
    /// content is not chunked. The connection cannot be kept: close it.
    pub fn finish(self, trailers: &Fields, out: &mut Vec<u8>) -> Result<Done, Unwritten> {
        self.encoder.finish(trailers, out)?;
        Ok(self.done)
    }
}

/// An exchange done.
#[derive(Debug)]
pub struct Done {
    exchange: Exchange,
    unread: Option<Decoder>,
}

/// What follows a done exchange on its connection.
#[derive(Debug)]
pub enum After {
    /// The next request.
    Next(Receiving),
    /// The rest of the request's content, to read off before the next
    /// request.
    Discarding(Discarding),
    /// No request: close, for this reason -- or, after a tunnel's `2xx`
    /// or a `101`, hand the connection to what it carries now.
    Close(Close),
}

impl Done {
    /// What follows on the connection.
    #[must_use]
    pub fn next(self) -> After {
        let exchange = Exchange {
            kind: Method::Other,
            upgrade: false,
            ..self.exchange
        };
        match (self.exchange.close, self.unread) {
            (Some(reason), _) => After::Close(reason),
            (None, Some(decoder)) => After::Discarding(Discarding { exchange, decoder }),
            (None, None) => After::Next(Receiving { exchange }),
        }
    }

    /// Why the connection closes after it, where it does.
    #[must_use]
    pub fn close(&self) -> Option<Close> {
        self.exchange.close
    }
}

/// The rest of an answered request's content, read off.
#[derive(Debug)]
pub struct Discarding {
    exchange: Exchange,
    decoder: Decoder,
}

/// What reading off a content came to.
#[derive(Debug)]
pub enum Discarded {
    /// More is to come: read again with more.
    More {
        /// The state, to read on with.
        discarding: Discarding,
        /// How many bytes of the input were taken.
        taken: usize,
    },
    /// The content has ended: the next request follows.
    Ended {
        /// The next request's state.
        receiving: Receiving,
        /// How many bytes of the input were taken.
        taken: usize,
    },
}

impl Discarding {
    /// The content that begins `input`, taken and dropped.
    ///
    /// # Errors
    ///
    /// [`Malformed`]: it does not read; close.
    pub fn read(mut self, input: &[u8]) -> Result<Discarded, Malformed> {
        let mut taken = 0;
        loop {
            let piece = self.decoder.read(&input[taken..])?;
            taken += piece.taken;
            if self.decoder.ended() {
                return Ok(Discarded::Ended {
                    receiving: Receiving {
                        exchange: self.exchange,
                    },
                    taken,
                });
            }
            if piece.taken == 0 {
                return Ok(Discarded::More {
                    discarding: self,
                    taken,
                });
            }
        }
    }
}
