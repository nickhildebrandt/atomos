// SPDX-License-Identifier: Apache-2.0

//! The server's machine held to RFC 9112 section 9's model of a connection
//! (model-based testing, §7): a connection of up to eight requests,
//! pipelined in one stream -- each of a method among `GET`, `POST`, `PUT`,
//! `HEAD` and `OPTIONS`, its content framed by none, a length or chunks,
//! with or without `Connection: close` and `Expect: 100-continue` -- is
//! served by a driver that answers each as its exchange decides: after
//! reading its content, before it (`Content::answer`,
//! `Expecting::answer`), or before it with the rest read off
//! (`answer_early`), with content framed by none, a length or chunks, its
//! connection closed by the server or kept.
//!
//! A reference model, written here from RFC 9112 sections 6.3, 9.3 and 9.6
//! and RFC 9110 section 10.1.1 and knowing nothing of the machine but what
//! the driver decides, predicts what the machine must come to: which
//! requests are read -- every one, up to and including the first after
//! which the connection must close -- and why it closes; the answers
//! written in the requests' order, `100 Continue` before an answer only
//! where the content was let come, `Connection: close` on the last answer
//! alone and only where the connection closes, every answer framed by its
//! own fields and one to `HEAD` without content; and the content read of
//! each request answered after it. What the machine wrote is read back by
//! httparse, the reference reader, and a chunked content by a decoder of
//! the test's own. The same stream fed in pieces of any size comes to the
//! same requests, the same bytes written and the same close as the stream
//! fed whole.

mod common;

use atomos_error::said;
use atomos_http::server::{self, After, Close, Discarded, Next, Responded};
use atomos_http::{Fields, Framing, Response, Scheme, StatusLine};
use proptest::prelude::*;

use common::LIMITS;

/// A request hidden in a content: one that must never be read as a
/// request, whatever the server decides.
const SMUGGLED: &[u8] = b"GET /smuggled HTTP/1.1\r\nHost: model.test\r\n\r\n";

/// A request's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Post,
    Put,
    Head,
    Options,
}

impl Method {
    /// The method as a request line writes it.
    fn word(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
        }
    }
}

/// A message's content and how it is framed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Body {
    /// No framing field, and so no content.
    Empty,
    /// `Content-Length`, and its bytes.
    Length(Vec<u8>),
    /// `Transfer-Encoding: chunked`, and its chunks, none of them empty.
    Chunked(Vec<Vec<u8>>),
}

impl Body {
    /// Its content, its chunks joined.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Empty => Vec::new(),
            Self::Length(bytes) => bytes.clone(),
            Self::Chunked(chunks) => chunks.concat(),
        }
    }

    /// Whether a request framed so has a content for the server to read
    /// (RFC 9112 section 6.3): a length of a byte or more, or chunks --
    /// none of them is still a last chunk and a trailer section.
    fn framed(&self) -> bool {
        match self {
            Self::Empty => false,
            Self::Length(bytes) => !bytes.is_empty(),
            Self::Chunked(_) => true,
        }
    }
}

/// When the server answers a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// Once its content is read whole: 100 Continue first where it expects
    /// one.
    AfterContent,
    /// At once, its content unread: `Content::answer` or
    /// `Expecting::answer`.
    Early,
    /// At once, and the content read off after the answer:
    /// `Content::answer_early`, after 100 Continue where it expects one.
    ReadOff,
}

/// One exchange: the request the client sends, and what the server
/// decides of it.
#[derive(Debug, Clone)]
struct Exchange {
    method: Method,
    body: Body,
    /// `Connection: close` on the request.
    close: bool,
    /// `Expect: 100-continue` on the request.
    expect: bool,
    when: When,
    /// The answer's content.
    reply: Body,
    /// `Answer::closing`: the server closes after it.
    closing: bool,
}

/// What a connection came to: predicted by the model, or seen of the
/// machine.
#[derive(Debug, PartialEq, Eq, Default)]
struct Course {
    /// The requests read, each `method target`, in order.
    requests: Vec<String>,
    /// Each request's content as the server read it before its answer.
    contents: Vec<Vec<u8>>,
    /// The answers written, in order.
    answers: Vec<Answered>,
    /// Why the connection closed; none where it waits for the next
    /// request.
    close: Option<Close>,
}

/// An answer as it was written.
#[derive(Debug, PartialEq, Eq)]
struct Answered {
    /// The request it answers, by its place in the stream (its
    /// `X-Request` field).
    request: usize,
    /// Whether `100 Continue` came before it.
    continued: bool,
    /// Its status.
    status: u16,
    /// Whether it says `Connection: close`.
    close: bool,
    /// How its fields frame its content.
    framing: Said,
    /// The content that follows its head.
    content: Vec<u8>,
}

/// How an answer's fields frame its content.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    /// Neither field.
    Nothing,
    /// `Content-Length`.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
}

/// What RFC 9112 says the connection of `exchanges` comes to.
fn predicted(exchanges: &[Exchange]) -> Course {
    let mut outcome = Course::default();
    for (index, exchange) in exchanges.iter().enumerate() {
        outcome
            .requests
            .push(format!("{} /{index}", exchange.method.word()));
        let framed = exchange.body.framed();
        // RFC 9110 section 10.1.1: 100 Continue for a request that expects
        // it, has content, and whose content the server lets come.
        let continued = exchange.expect && framed && exchange.when != When::Early;
        outcome
            .contents
            .push(if exchange.when == When::AfterContent {
                exchange.body.bytes()
            } else {
                Vec::new()
            });
        // RFC 9112 section 9.6: the client's close is the first reason; a
        // content left unread leaves the next request's beginning unknown
        // (section 9.3, Kettle's 0.CL); the server's own close the last.
        let close = if exchange.close {
            Some(Close::Client)
        } else if framed && exchange.when == When::Early {
            Some(Close::Unread)
        } else if exchange.closing {
            Some(Close::Server)
        } else {
            None
        };
        // RFC 9112 section 6.3, rule 1, and RFC 9110 section 9.3.2: an
        // answer to HEAD has no content, its fields those a GET's would
        // have; any other is framed by its own fields, never by the
        // connection's close, which would end a connection kept.
        let head = exchange.method == Method::Head;
        let framing = match &exchange.reply {
            Body::Empty if head => Said::Nothing,
            Body::Empty => Said::Length(0),
            Body::Length(bytes) => Said::Length(length(bytes)),
            Body::Chunked(_) => Said::Chunked,
        };
        outcome.answers.push(Answered {
            request: index,
            continued,
            status: 200,
            close: close.is_some(),
            framing,
            content: if head {
                Vec::new()
            } else {
                exchange.reply.bytes()
            },
        });
        if close.is_some() {
            outcome.close = close;
            break;
        }
    }
    outcome
}

/// The length of `bytes`, as a field says it.
fn length(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).expect("a length fits sixty-four bits")
}

/// The request of `exchange`, the `index`-th, as its client writes it.
fn request_written(index: usize, exchange: &Exchange) -> Vec<u8> {
    let mut out = format!(
        "{} /{index} HTTP/1.1\r\nHost: model.test\r\n",
        exchange.method.word()
    )
    .into_bytes();
    match &exchange.body {
        Body::Empty => {}
        Body::Length(bytes) => {
            out.extend_from_slice(format!("Content-Length: {}\r\n", bytes.len()).as_bytes());
        }
        Body::Chunked(_) => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    if exchange.close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    if exchange.expect {
        out.extend_from_slice(b"Expect: 100-continue\r\n");
    }
    out.extend_from_slice(b"\r\n");
    match &exchange.body {
        Body::Empty => {}
        Body::Length(bytes) => out.extend_from_slice(bytes),
        Body::Chunked(chunks) => {
            for chunk in chunks {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
        }
    }
    out
}

/// Where the driven machine stands between two inputs.
#[derive(Debug)]
enum Stand {
    /// Waiting for a request's head.
    Receiving(server::Receiving),
    /// Reading a request's content, to answer after it.
    Reading(server::Content),
    /// Reading an answered request's content off.
    Discarding(server::Discarding),
    /// Closed, for this reason.
    Closed(Close),
}

/// A driver of the server's machine over one connection, answering each
/// request as its exchange decides, and what it saw.
struct Driver<'plan> {
    exchanges: &'plan [Exchange],
    stand: Option<Stand>,
    requests: Vec<String>,
    contents: Vec<Vec<u8>>,
    written: Vec<u8>,
}

impl<'plan> Driver<'plan> {
    /// A new connection, its requests to be answered as `exchanges` say.
    fn new(exchanges: &'plan [Exchange]) -> Self {
        Self {
            exchanges,
            stand: Some(Stand::Receiving(server::Receiving::new(
                LIMITS,
                Scheme::Http,
            ))),
            requests: Vec::new(),
            contents: Vec::new(),
            written: Vec::new(),
        }
    }

    /// Whether the connection has closed.
    fn closed(&self) -> bool {
        matches!(self.stand, Some(Stand::Closed(_)))
    }

    /// `input` read as far as the machine takes it: how many of its bytes
    /// it took.
    fn feed(&mut self, input: &[u8]) -> Result<usize, TestCaseError> {
        let mut at = 0;
        loop {
            let stand = self
                .stand
                .take()
                .ok_or_else(|| TestCaseError::fail("the machine was lost"))?;
            let next = match stand {
                Stand::Closed(close) => {
                    self.stand = Some(Stand::Closed(close));
                    return Ok(at);
                }
                Stand::Receiving(receiving) => match receiving.read(&input[at..]) {
                    Ok(server::Heard::Waiting(receiving)) => {
                        self.stand = Some(Stand::Receiving(receiving));
                        return Ok(at);
                    }
                    Ok(server::Heard::Arrived(arrival)) => {
                        at += arrival.taken;
                        self.arrived(arrival)?
                    }
                    Err(refused) => return Err(TestCaseError::fail(said(&refused))),
                },
                Stand::Reading(mut content) => {
                    let piece = content
                        .read(&input[at..])
                        .map_err(|refused| TestCaseError::fail(said(&refused)))?;
                    let taken = piece.taken;
                    if let Some(read) = self.contents.last_mut() {
                        read.extend_from_slice(&input[at..][piece.content]);
                    }
                    at += taken;
                    if content.ended() {
                        self.answer(content.answer())?
                    } else if taken == 0 {
                        self.stand = Some(Stand::Reading(content));
                        return Ok(at);
                    } else {
                        Stand::Reading(content)
                    }
                }
                Stand::Discarding(discarding) => match discarding.read(&input[at..]) {
                    Ok(Discarded::More { discarding, taken }) => {
                        self.stand = Some(Stand::Discarding(discarding));
                        return Ok(at + taken);
                    }
                    Ok(Discarded::Ended { receiving, taken }) => {
                        at += taken;
                        Stand::Receiving(receiving)
                    }
                    Err(malformed) => return Err(TestCaseError::fail(said(&malformed))),
                },
            };
            self.stand = Some(next);
        }
    }

    /// A request's head read: the request answered, or its content let
    /// come, as its exchange decides.
    fn arrived(&mut self, arrival: server::Arrival) -> Result<Stand, TestCaseError> {
        let head = arrival.request.head();
        self.requests
            .push(format!("{} {}", head.method(), head.target()));
        self.contents.push(Vec::new());
        let exchanges = self.exchanges;
        let Some(exchange) = exchanges.get(self.requests.len() - 1) else {
            return Err(TestCaseError::fail(format!(
                "a request no client sent was read: {:?}",
                self.requests
            )));
        };
        match arrival.next {
            Next::Answer(answer) => self.answer(answer),
            Next::Expecting(expecting) => match exchange.when {
                When::Early => self.answer(expecting.answer()),
                When::AfterContent => Ok(Stand::Reading(expecting.go_on(&mut self.written))),
                When::ReadOff => {
                    let content = expecting.go_on(&mut self.written);
                    self.answer(content.answer_early())
                }
            },
            Next::Content(content) => match exchange.when {
                When::Early => self.answer(content.answer()),
                When::AfterContent => Ok(Stand::Reading(content)),
                When::ReadOff => self.answer(content.answer_early()),
            },
        }
    }

    /// The last request read answered `200`, its `X-Request` field its
    /// place, with the content its exchange decides.
    fn answer(&mut self, answer: server::Answer) -> Result<Stand, TestCaseError> {
        let index = self.requests.len() - 1;
        let exchanges = self.exchanges;
        let exchange = &exchanges[index];
        let answer = if exchange.closing {
            answer.closing()
        } else {
            answer
        };
        let response = Response::new(StatusLine::new(200).expect("a status"))
            .with("X-Request", index.to_string())
            .expect("a field");
        let framing = match &exchange.reply {
            Body::Empty => Framing::Empty,
            Body::Length(bytes) => Framing::Length(length(bytes)),
            Body::Chunked(_) => Framing::Chunked,
        };
        let failed = |why: &dyn std::error::Error| TestCaseError::fail(said(why));
        let done = match answer
            .respond(&response, framing, &mut self.written)
            .map_err(|invalid| failed(&invalid))?
        {
            Responded::Done(done) => done,
            Responded::Sending(mut sending) => {
                let pieces = match &exchange.reply {
                    Body::Empty => Vec::new(),
                    Body::Length(bytes) => {
                        let (first, second) = bytes.split_at(bytes.len() / 2);
                        vec![first, second]
                    }
                    Body::Chunked(chunks) => chunks.iter().map(Vec::as_slice).collect(),
                };
                for piece in pieces {
                    sending
                        .write(piece, &mut self.written)
                        .map_err(|unwritten| failed(&unwritten))?;
                }
                sending
                    .finish(&Fields::default(), &mut self.written)
                    .map_err(|unwritten| failed(&unwritten))?
            }
        };
        Ok(match done.next() {
            After::Next(receiving) => Stand::Receiving(receiving),
            After::Discarding(discarding) => Stand::Discarding(discarding),
            After::Close(close) => Stand::Closed(close),
        })
    }

    /// What the connection came to, its answers read back from what the
    /// machine wrote.
    fn outcome(&self) -> Result<Course, TestCaseError> {
        let close = match &self.stand {
            Some(Stand::Closed(close)) => Some(*close),
            Some(Stand::Receiving(_)) => None,
            other => {
                return Err(TestCaseError::fail(format!(
                    "the connection's stream ended inside a request: {other:?}"
                )));
            }
        };
        Ok(Course {
            requests: self.requests.clone(),
            contents: self.contents.clone(),
            answers: answers(&self.written, self.exchanges)?,
            close,
        })
    }
}

/// The answers `output` holds, read by httparse, each content by its
/// fields -- none for one to `HEAD`, known by the request its `X-Request`
/// field names among `exchanges`.
fn answers(mut output: &[u8], exchanges: &[Exchange]) -> Result<Vec<Answered>, TestCaseError> {
    let mut answers = Vec::new();
    let mut continued = false;
    while !output.is_empty() {
        let mut fields = [httparse::EMPTY_HEADER; 16];
        let mut head = httparse::Response::new(&mut fields);
        let taken = match head.parse(output) {
            Ok(httparse::Status::Complete(taken)) => taken,
            Ok(httparse::Status::Partial) => {
                return Err(TestCaseError::fail("an answer's head was cut short"));
            }
            Err(error) => return Err(TestCaseError::fail(said(&error))),
        };
        prop_assert_eq!(head.version, Some(1));
        let status = head.code.unwrap_or_default();
        let values = |name: &str| -> Vec<&[u8]> {
            head.headers
                .iter()
                .filter(|field| field.name.eq_ignore_ascii_case(name))
                .map(|field| field.value)
                .collect()
        };
        output = &output[taken..];
        if status == 100 {
            prop_assert!(!continued, "two 100 Continue before one answer");
            prop_assert!(head.headers.is_empty(), "100 Continue with fields");
            continued = true;
            continue;
        }
        let request = match values("X-Request").as_slice() {
            [value] => std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse::<usize>().ok()),
            _ => None,
        }
        .ok_or_else(|| TestCaseError::fail("an answer names no request"))?;
        let close = match values("Connection").as_slice() {
            [] => false,
            [value] if value.eq_ignore_ascii_case(b"close") => true,
            other => return Err(TestCaseError::fail(format!("Connection: {other:?}"))),
        };
        let framing = match (
            values("Content-Length").as_slice(),
            values("Transfer-Encoding").as_slice(),
        ) {
            ([], []) => Said::Nothing,
            ([value], []) => Said::Length(
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| text.parse().ok())
                    .ok_or_else(|| TestCaseError::fail("a length that is no number"))?,
            ),
            ([], [value]) if value.eq_ignore_ascii_case(b"chunked") => Said::Chunked,
            other => return Err(TestCaseError::fail(format!("a framing of {other:?}"))),
        };
        let to_head = exchanges
            .get(request)
            .is_some_and(|exchange| exchange.method == Method::Head);
        let (content, taken) = match framing {
            _ if to_head => (Vec::new(), 0),
            Said::Nothing => (output.to_vec(), output.len()),
            Said::Length(length) => {
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                let content = output
                    .get(..length)
                    .ok_or_else(|| TestCaseError::fail("a content cut short"))?;
                (content.to_vec(), length)
            }
            Said::Chunked => dechunked_by_hand(output)
                .ok_or_else(|| TestCaseError::fail("chunks that do not read"))?,
        };
        output = &output[taken..];
        answers.push(Answered {
            request,
            continued,
            status,
            close,
            framing,
            content,
        });
        continued = false;
    }
    prop_assert!(!continued, "100 Continue and no answer after it");
    Ok(answers)
}

/// The chunked content that begins `input`, its trailer section empty,
/// and how many bytes it took (RFC 9112 section 7.1): none where it does
/// not read.
fn dechunked_by_hand(input: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut content = Vec::new();
    let mut at = 0;
    loop {
        let end = at + input[at..].windows(2).position(|pair| pair == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&input[at..end]).ok()?, 16).ok()?;
        at = end + 2;
        if size == 0 {
            return (input.get(at..at + 2)? == b"\r\n").then_some((content, at + 2));
        }
        content.extend_from_slice(input.get(at..at + size)?);
        at += size;
        if input.get(at..at + 2)? != b"\r\n" {
            return None;
        }
        at += 2;
    }
}

/// A content's bytes: any, or a request hidden in them.
fn content_bytes(least: usize) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => proptest::collection::vec(any::<u8>(), least..24),
        1 => Just(SMUGGLED.to_vec()),
    ]
}

/// A content, framed by none, a length or chunks.
fn body() -> impl Strategy<Value = Body> {
    prop_oneof![
        Just(Body::Empty),
        content_bytes(0).prop_map(Body::Length),
        proptest::collection::vec(content_bytes(1), 0..4).prop_map(Body::Chunked),
    ]
}

/// A choice made now and then.
fn seldom() -> impl Strategy<Value = bool> {
    prop_oneof![5 => Just(false), 1 => Just(true)]
}

/// An exchange: a request and the server's decision on it.
fn any_exchange() -> impl Strategy<Value = Exchange> {
    (
        prop_oneof![
            Just(Method::Get),
            Just(Method::Post),
            Just(Method::Put),
            Just(Method::Head),
            Just(Method::Options),
        ],
        body(),
        seldom(),
        any::<bool>(),
        prop_oneof![
            3 => Just(When::AfterContent),
            1 => Just(When::Early),
            2 => Just(When::ReadOff),
        ],
        body(),
        seldom(),
    )
        .prop_map(
            |(method, body, close, expect, when, reply, closing)| Exchange {
                method,
                body,
                close,
                expect,
                when,
                reply,
                closing,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-HTTP-16, REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition,
    /// property, metamorphic. Oracle: specification (a model written from RFC 9112 and 9110).
    #[test]
    fn a_connection_is_served_as_rfc_9112_s_model_predicts_whole_and_in_pieces(
        exchanges in proptest::collection::vec(any_exchange(), 1..=8),
        cuts in proptest::collection::vec(1_usize..=32, 1..16),
    ) {
        let stream: Vec<u8> = exchanges
            .iter()
            .enumerate()
            .flat_map(|(index, exchange)| request_written(index, exchange))
            .collect();
        let expected = predicted(&exchanges);

        let mut whole = Driver::new(&exchanges);
        let taken = whole.feed(&stream)?;
        let seen = whole.outcome()?;
        prop_assert_eq!(&seen, &expected);
        if expected.close.is_none() {
            prop_assert_eq!(taken, stream.len(), "a connection kept takes every byte");
        }

        // Metamorphic: the same stream in pieces, as a network cuts it.
        let mut pieces = Driver::new(&exchanges);
        let mut held = Vec::new();
        let mut at = 0;
        for cut in cuts.iter().cycle() {
            if at == stream.len() || pieces.closed() {
                break;
            }
            let end = (at + cut).min(stream.len());
            held.extend_from_slice(&stream[at..end]);
            at = end;
            let taken = pieces.feed(&held)?;
            held.drain(..taken);
        }
        prop_assert_eq!(&pieces.outcome()?, &seen);
        prop_assert_eq!(&pieces.written, &whole.written);
    }
}
