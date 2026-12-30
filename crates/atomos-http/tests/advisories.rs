// SPDX-License-Identifier: Apache-2.0

//! Every published advisory and attack class of HTTP/1's framing that an
//! HTTP/1.1 library can meet, one test each, named as what atomos does
//! about it (the study httpcore, sections 5 and 9 of its libraries and
//! section 1 of its security; API-1116). Each test feeds the attack's
//! bytes, as its advisory or paper describes them and reconstructed to
//! the least that shows them, through the machine that meets them -- the
//! server's, the client's, or the intermediary's rules -- and asserts the
//! refusal by its name and status, or the safe reading; and each feeds a
//! message of the same shape that is no attack, which passes. That pair is
//! the test's breaker: it shows the test tells the attack from the
//! legitimate message, rather than refusing everything alike.
//!
//! Not applicable here, and why:
//!
//! - Pingora's RUSTSEC-2025-0070 (`MadeYouReset`, CVE-2025-8671) and
//!   RUSTSEC-2026-0389 (h2's defaults: a 16 MiB header list, unlimited
//!   streams, HPACK bombs) are HTTP/2's alone: no stream, reset or header
//!   compression exists in HTTP/1. The block that brings HTTP/2, 03-http2,
//!   carries them.
//! - actix-http's RUSTSEC-2026-0448 (unbounded decompression) and
//!   RUSTSEC-2026-0455 (Brotli's large windows) are a content coding's:
//!   atomos-http decodes no content coding (API-1117), and a
//!   `Transfer-Encoding` other than `chunked` alone is refused
//!   (`Unframed::Coding`).

mod common;

use atomos_error::said;
use atomos_http::forwarding::{self, Forwarded, Pseudonym, Unforwardable};
use atomos_http::{
    Error, Fields, Framing, Head, Hostless, Invalid, Limits, Malformed, MessageLimits, Request,
    RequestLine, Response, Scheme, StatusLine, Unframed, client, server,
};

use common::{LIMITS, idle};

/// A request a client must never see read as one: what every smuggling
/// attack below hides inside another request.
const SMUGGLED: &[u8] = b"GET /admin HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// A request that follows another on its connection, legitimately.
const NEXT: &[u8] = b"GET /next HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// How a server's reading of a connection's bytes ended.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    /// It refused a request, answers it, and closes.
    Refused(server::Refused),
    /// It closes after an answer, for this reason.
    Closed(server::Close),
    /// It waits for more: the next request, or the rest of one.
    Waiting,
}

/// What a server made of a connection's bytes, each request's content
/// read whole before it is answered `200`.
#[derive(Debug)]
struct Served {
    /// The requests it read, each `method target`, in order.
    requests: Vec<String>,
    /// What it wrote.
    written: Vec<u8>,
    /// How it ended.
    ending: Ending,
}

/// `input`, a connection's bytes, served over plain HTTP as a server that
/// answers every request after its content serves it.
fn serve(input: &[u8]) -> Served {
    let mut served = Served {
        requests: Vec::new(),
        written: Vec::new(),
        ending: Ending::Waiting,
    };
    let mut receiving = server::Receiving::new(LIMITS, Scheme::Http);
    let mut at = 0;
    loop {
        let arrival = match receiving.read(&input[at..]) {
            Ok(server::Heard::Arrived(arrival)) => arrival,
            Ok(server::Heard::Waiting(_)) => return served,
            Err(refused) => {
                served.ending = Ending::Refused(refused);
                return served;
            }
        };
        let head = arrival.request.head();
        served
            .requests
            .push(format!("{} {}", head.method(), head.target()));
        at += arrival.taken;
        let content = match arrival.next {
            server::Next::Answer(answer) => Ok(Some(answer)),
            server::Next::Expecting(expecting) => {
                whole(expecting.go_on(&mut served.written), input, &mut at)
            }
            server::Next::Content(content) => whole(content, input, &mut at),
        };
        let answer = match content {
            Ok(Some(answer)) => answer,
            Ok(None) => return served,
            Err(refused) => {
                served.ending = Ending::Refused(refused);
                return served;
            }
        };
        match answered_empty(answer, &mut served.written).next() {
            server::After::Next(next) => receiving = next,
            server::After::Close(close) => {
                served.ending = Ending::Closed(close);
                return served;
            }
            server::After::Discarding(_) => panic!("nothing was answered early"),
        }
    }
}

/// `content` read from `input` at `at` to its end, `at` moved past it:
/// the request to answer, or none where the input ends first.
fn whole(
    mut content: server::Content,
    input: &[u8],
    at: &mut usize,
) -> Result<Option<server::Answer>, server::Refused> {
    loop {
        let piece = content.read(&input[*at..])?;
        *at += piece.taken;
        if content.ended() {
            return Ok(Some(content.answer()));
        }
        if piece.taken == 0 {
            return Ok(None);
        }
    }
}

/// A `200` and no more.
fn ok() -> Response {
    Response::new(StatusLine::new(200).expect("a status"))
}

/// `answer` answered `200` without content, written after `written`.
fn answered_empty(answer: server::Answer, written: &mut Vec<u8>) -> server::Done {
    match answer.respond(&ok(), Framing::Empty, written) {
        Ok(server::Responded::Done(done)) => done,
        Ok(server::Responded::Sending(_)) => panic!("an answer without content sends none"),
        Err(invalid) => panic!("{}", said(&invalid)),
    }
}

/// The request whose head begins `input`, read by a server over plain
/// HTTP.
fn plain_arrival(input: &[u8]) -> server::Arrival {
    match server::Receiving::new(LIMITS, Scheme::Http).read(input) {
        Ok(server::Heard::Arrived(arrival)) => arrival,
        Ok(server::Heard::Waiting(_)) => {
            panic!("{:?} is no whole head", String::from_utf8_lossy(input))
        }
        Err(refused) => panic!("{}", said(&refused)),
    }
}

/// Whether `bytes` hold `part`.
fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

/// `input` served and refused as `why`, answered `status` and closed,
/// after the requests `read`.
fn refused(input: &[u8], why: server::Refused, status: u16, read: &[&str]) {
    let served = serve(input);
    let lossy = String::from_utf8_lossy(input);
    assert_eq!(served.requests, read, "{lossy:?}");
    assert_eq!(why.status(), status, "{}", said(&why));
    let answer = why.answer();
    assert!(
        answer.starts_with(format!("HTTP/1.1 {status} ").as_bytes())
            && holds(&answer, b"\r\nConnection: close\r\n"),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
    assert_eq!(served.ending, Ending::Refused(why), "{lossy:?}");
}

/// `input` served whole, every request in `read` read and the server
/// waiting for the next.
fn kept(input: &[u8], read: &[&str]) {
    let served = serve(input);
    let lossy = String::from_utf8_lossy(input);
    assert_eq!(served.ending, Ending::Waiting, "{lossy:?}");
    assert_eq!(served.requests, read, "{lossy:?}");
}

/// A `POST` with `fields` and then `rest`: its content, and what follows.
fn posted(fields: &str, rest: &[u8]) -> Vec<u8> {
    [
        format!("POST / HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").as_bytes(),
        rest,
    ]
    .concat()
}

/// A chunked `POST` whose content is `chunks`.
fn chunked(chunks: &[u8]) -> Vec<u8> {
    posted("Transfer-Encoding: chunked\r\n", chunks)
}

/// `forwarded` sent on a new connection to the next hop: the bytes its
/// head is written as.
fn sent(forwarded: Forwarded) -> Vec<u8> {
    let mut out = Vec::new();
    let requesting = forwarded
        .send(idle())
        .unwrap_or_else(|invalid| panic!("{}", said(&invalid)));
    let _sent = requesting.send(&mut out);
    out
}

/// The pseudonym the proxy of these tests goes by in `Via`.
fn via() -> Pseudonym {
    Pseudonym::new("gateway").unwrap_or_else(|invalid| panic!("{}", said(&invalid)))
}

/// The head of `input`, read by a server and forwarded.
fn forwarded(input: &[u8]) -> Vec<u8> {
    let request = plain_arrival(input).request;
    sent(Forwarded::request(&request, &via()).unwrap_or_else(|why| panic!("{}", said(&why))))
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition, boundary.
/// Oracle: specification.
///
/// RUSTSEC-2025-0037 (CVE-2025-4366, GHSA-93c7-7xqw-w357), upstream
/// Pingora's `pingora-proxy`. Class: on a cache hit the proxy answered
/// without draining the request's content, and read what remained of it as
/// the next request -- smuggling and cache poisoning. atomos: an answer
/// before the content's end closes the connection (`Close::Unread`), or,
/// through `Content::answer_early`, reads the content off whole
/// (`Discarding`) before the next request: its bytes are never read as a
/// request.
#[test]
fn an_answer_before_the_content_s_end_closes_or_reads_the_content_off() {
    let head = format!(
        "POST /cached HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n",
        SMUGGLED.len()
    );
    let input = [head.as_bytes(), SMUGGLED, NEXT].concat();

    // Answered at once, as a cache hit is: the connection closes.
    let server::Next::Content(content) = plain_arrival(&input).next else {
        panic!("a request with content has its content come");
    };
    let mut written = Vec::new();
    let done = answered_empty(content.answer(), &mut written);
    assert_eq!(done.close(), Some(server::Close::Unread));
    assert!(holds(&written, b"\r\nConnection: close\r\n"));
    assert!(matches!(
        done.next(),
        server::After::Close(server::Close::Unread)
    ));

    // Answered at once and the rest read off: the next request is the one
    // after the content, however the content is cut.
    for cut in [0, 1, SMUGGLED.len() / 2, SMUGGLED.len() - 1] {
        let arrived = plain_arrival(&input);
        let mut at = arrived.taken;
        let server::Next::Content(content) = arrived.next else {
            panic!("a request with content has its content come");
        };
        let mut written = Vec::new();
        let done = answered_empty(content.answer_early(), &mut written);
        assert_eq!(done.close(), None);
        assert!(!holds(&written, b"Connection: close"));
        let server::After::Discarding(discarding) = done.next() else {
            panic!("an early answer that keeps its connection reads the content off");
        };
        let discarding = match discarding.read(&input[at..at + cut]) {
            Ok(server::Discarded::More { discarding, taken }) => {
                assert_eq!(taken, cut);
                at += taken;
                discarding
            }
            Ok(server::Discarded::Ended { .. }) => panic!("{cut}: the content had not ended"),
            Err(malformed) => panic!("{}", said(&malformed)),
        };
        let receiving = match discarding.read(&input[at..]) {
            Ok(server::Discarded::Ended { receiving, taken }) => {
                assert_eq!(at + taken, head.len() + SMUGGLED.len(), "{cut}");
                at += taken;
                receiving
            }
            Ok(server::Discarded::More { .. }) => panic!("{cut}: the content had ended"),
            Err(malformed) => panic!("{}", said(&malformed)),
        };
        match receiving.read(&input[at..]) {
            Ok(server::Heard::Arrived(next)) => assert_eq!(next.request.head().target(), "/next"),
            Ok(server::Heard::Waiting(_)) => panic!("the next request is whole"),
            Err(refused) => panic!("{}", said(&refused)),
        }
    }

    // The breaker: the content read whole before the answer keeps the
    // connection, and the same bytes come to the same two requests.
    let served = serve(&input);
    assert_eq!(served.requests, ["POST /cached", "GET /next"]);
    assert_eq!(served.ending, Ending::Waiting);
    assert!(!holds(&served.written, b"Connection: close"));
}

/// Verifies: REQ-HTTP-19, REQ-HTTP-21. Technique: state-transition, partition.
/// Oracle: specification.
///
/// RUSTSEC-2026-0033 (CVE-2026-2833, GHSA-xq2h-p299-vjwv), upstream
/// Pingora's `pingora-core`. Class: the bytes after a request offering
/// `Upgrade` were forwarded to the next hop as the tunnel's before its
/// `101` came -- a request smuggled to a backend that declined the switch.
/// atomos: the server's machine takes nothing past a head without content;
/// a forwarded offer is the client machine's own `Upgrade`, nothing after
/// it; what follows a declined offer is read as a request by the proxy's
/// own reader; and a tunnel is made only by `Answer::switch`, to a request
/// that offered one and whose content was read whole.
#[test]
fn nothing_after_an_offer_to_switch_is_taken_before_its_101_and_a_tunnel_is_the_machine_s() {
    let offer =
        b"GET /chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let input = [&offer[..], SMUGGLED].concat();
    let arrived = plain_arrival(&input);
    assert_eq!(arrived.taken, offer.len());
    assert!(arrived.request.upgrade());
    let forwarded =
        Forwarded::request(&arrived.request, &via()).unwrap_or_else(|why| panic!("{}", said(&why)));
    assert_eq!(forwarded.upgrade(), Some("websocket"));
    let requesting = forwarded
        .send(idle())
        .unwrap_or_else(|invalid| panic!("{}", said(&invalid)));
    let mut out = Vec::new();
    let client::Sent::Receiving(receiving) = requesting.send(&mut out) else {
        panic!("an offer without content has none to upload");
    };
    assert_eq!(
        out,
        b"GET /chat HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 gateway\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
    );

    // The next hop declines: both connections stay HTTP, and the bytes that
    // followed the offer are a request the proxy reads and judges itself.
    match receiving.read(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") {
        Ok(client::Heard::Final {
            next: client::Downloaded::Done(done),
            ..
        }) => assert_eq!(done.close(), None),
        Ok(other) => panic!("a final answer without content ends the exchange: {other:?}"),
        Err(failed) => panic!("{}", said(&failed)),
    }
    let server::Next::Answer(answer) = arrived.next else {
        panic!("an offer without content is answered at once");
    };
    let server::After::Next(receiving) = answered_empty(answer, &mut Vec::new()).next() else {
        panic!("a declined offer keeps the connection");
    };
    match receiving.read(&input[offer.len()..]) {
        Ok(server::Heard::Arrived(next)) => assert_eq!(next.request.head().target(), "/admin"),
        Ok(server::Heard::Waiting(_)) => panic!("the next request is whole"),
        Err(refused) => panic!("{}", said(&refused)),
    }

    // The next hop switches: the tunnel is the machine's, after its 101.
    let switching = Response::new(StatusLine::new(101).expect("a status"));
    let server::Next::Answer(answer) = plain_arrival(&input).next else {
        panic!("an offer without content is answered at once");
    };
    let mut written = Vec::new();
    let done = answer
        .switch(&switching, "websocket", &mut written)
        .unwrap_or_else(|invalid| panic!("{}", said(&invalid)));
    assert_eq!(done.close(), Some(server::Close::Switched));
    assert_eq!(
        written,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
    );

    // The breaker: no tunnel to a request that offered none, nor one whose
    // content is unread, on either side.
    let unoffered = b"GET /chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n";
    let arrived = plain_arrival(unoffered);
    assert!(!arrived.request.upgrade());
    let server::Next::Answer(answer) = arrived.next else {
        panic!("a request without content is answered at once");
    };
    assert_eq!(
        answer
            .switch(&switching, "websocket", &mut Vec::new())
            .err(),
        Some(Invalid::Status)
    );
    let unread = b"POST /chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 5\r\n\r\nhello";
    let server::Next::Content(content) = plain_arrival(unread).next else {
        panic!("a request with content has its content come");
    };
    assert_eq!(
        content
            .answer_early()
            .switch(&switching, "websocket", &mut Vec::new())
            .err(),
        Some(Invalid::Status)
    );
    let mut out = Vec::new();
    let request = Request::new(RequestLine::new("GET", "/chat").expect("a line"))
        .with("Host", "a.test")
        .expect("a field");
    let requesting = idle()
        .request(request, Framing::Empty)
        .unwrap_or_else(|invalid| panic!("{}", said(&invalid)));
    let client::Sent::Receiving(receiving) = requesting.send(&mut out) else {
        panic!("a request without content waits for its answer");
    };
    assert_eq!(
        receiving
            .read(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n")
            .err(),
        Some(client::Failed::Unoffered)
    );
}

/// Verifies: REQ-HTTP-4, REQ-HTTP-8. Technique: partition. Oracle: specification.
///
/// RUSTSEC-2026-0034 (CVE-2026-2835, GHSA-hj7x-879w-vrp7), upstream
/// Pingora's `pingora-core`. Class: an HTTP/1.0 request's content read to
/// the connection's close, and a request of several `Transfer-Encoding`
/// values framed as one reader and not another frames it -- smuggling.
/// atomos: HTTP/1.0 is refused `505`; a request is never read to the
/// close -- without framing it has no content; and a `Transfer-Encoding`
/// other than one field of `chunked` alone is refused `400`.
#[test]
fn http_1_0_and_two_codings_are_refused_and_no_request_is_read_to_the_close() {
    let ancient = [
        &b"POST / HTTP/1.0\r\nHost: a.test\r\nConnection: close\r\n\r\n"[..],
        SMUGGLED,
    ]
    .concat();
    refused(&ancient, server::Refused::Head(Error::Version), 505, &[]);
    for codings in [
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n",
        "Transfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked, identity\r\n",
        "Transfer-Encoding: gzip, chunked\r\n",
    ] {
        refused(
            &posted(codings, b"0\r\n\r\n"),
            server::Refused::Unframed(Unframed::Coding),
            400,
            &[],
        );
    }

    // The breaker: HTTP/1.1 without framing has no content, so what follows
    // is the next request; one field of chunked alone frames the content.
    kept(&posted("", NEXT), &["POST /", "GET /next"]);
    kept(
        &chunked(&[&b"5\r\nhello\r\n0\r\n\r\n"[..], NEXT].concat()),
        &["POST /", "GET /next"],
    );
}

/// Verifies: REQ-HTTP-15. Technique: partition. Oracle: specification.
///
/// RUSTSEC-2026-0035 (CVE-2026-2836, GHSA-f93w-pcj3-rggc), upstream
/// Pingora's `pingora-cache`. Class: the default cache key left out the
/// request's `Host`, so one host's answer was served for another's --
/// cache poisoning. atomos: a request read names one canonical authority
/// (`Inbound::authority`), the key every routing, certificate and cache
/// takes; `Host` is read exactly once.
#[test]
fn every_request_names_one_canonical_authority_and_two_hosts_never_share_one() {
    let authority = |host: &str| {
        let input = format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n");
        plain_arrival(input.as_bytes())
            .request
            .authority()
            .to_string()
    };
    assert_eq!(authority("good.test"), "good.test");
    assert_ne!(authority("evil.test"), authority("good.test"));
    assert_ne!(authority("good.test:8080"), authority("good.test"));
    for repeated in [
        "GET /x HTTP/1.1\r\nHost: good.test\r\nHost: evil.test\r\n\r\n",
        "GET /x HTTP/1.1\r\nHost: good.test\r\nhost: good.test\r\n\r\n",
    ] {
        refused(
            repeated.as_bytes(),
            server::Refused::Hostless(Hostless::Repeated),
            400,
            &[],
        );
    }
    refused(
        b"GET /x HTTP/1.1\r\n\r\n",
        server::Refused::Hostless(Hostless::Missing),
        400,
        &[],
    );
    refused(
        b"GET /x HTTP/1.1\r\nHost: good.test@evil.test\r\n\r\n",
        server::Refused::Hostless(Hostless::Userinfo),
        400,
        &[],
    );

    // The breaker: one host written several ways is one key.
    for written in ["GOOD.test", "good.test.", "good.test:80", "good.test:"] {
        assert_eq!(authority(written), "good.test", "{written}");
    }
}

/// Verifies: REQ-HTTP-15, REQ-HTTP-25. Technique: partition. Oracle: specification.
///
/// RUSTSEC-2026-0388 (CVE-2026-105298, GHSA-mgg9-6xw2-jfgp), upstream
/// Pingora's `pingora-core`. Class: a request whose `:authority` and `Host`
/// differ was judged by one and forwarded by the other -- cache poisoning
/// and a bypassed access rule. atomos, in HTTP/1's terms: an absolute-form
/// target's authority wins over `Host` (RFC 9112 section 3.2.2), and the
/// forwarded request's `Host` is that one authority, its target in the
/// origin form: the next hop cannot be told another host.
#[test]
fn the_target_s_authority_wins_over_host_and_is_the_one_forwarded() {
    let attack = b"GET http://good.test/x HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    assert_eq!(
        plain_arrival(attack).request.authority().to_string(),
        "good.test"
    );
    let out = forwarded(attack);
    assert_eq!(
        out,
        b"GET /x HTTP/1.1\r\nHost: good.test\r\nVia: 1.1 gateway\r\n\r\n"
    );
    assert!(!holds(&out, b"evil"));
    assert_eq!(
        forwarded(b"GET http://good.test:8080/x HTTP/1.1\r\nHost: good.test\r\n\r\n"),
        b"GET /x HTTP/1.1\r\nHost: good.test:8080\r\nVia: 1.1 gateway\r\n\r\n"
    );

    // The breaker: a target and a Host that agree forward alike, and a
    // target that names no authority leaves it to Host.
    assert_eq!(
        forwarded(b"GET http://good.test/x HTTP/1.1\r\nHost: good.test\r\n\r\n"),
        out
    );
    assert_eq!(
        forwarded(b"GET /x HTTP/1.1\r\nHost: evil.test\r\n\r\n"),
        b"GET /x HTTP/1.1\r\nHost: evil.test\r\nVia: 1.1 gateway\r\n\r\n"
    );
}

/// Verifies: REQ-HTTP-25, REQ-HTTP-27. Technique: partition. Oracle: specification.
///
/// RUSTSEC-2026-0390 (CVE-2026-105299, GHSA-vx4q-2c55-cvmg), upstream
/// Pingora's `pingora-proxy`. Class: hop-by-hop fields, and the fields
/// `Connection` names, forwarded to an HTTP/1 upstream -- an end-to-end
/// field dropped or an internal one passed by a client's say-so. atomos:
/// `Forwarded` and `forwarding::response` rebuild the head without every
/// field of the connection and every field `Connection` names; the framing
/// and connection fields are the forwarding machine's own.
#[test]
fn the_connection_s_fields_and_those_it_names_are_never_forwarded() {
    let attack = b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive, X-Internal-Auth\r\nX-Internal-Auth: admin\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nTE: trailers\r\nTrailer: X-Sum\r\nUpgrade: h2c\r\nProxy-Authorization: Basic YQ==\r\nAccept: */*\r\n\r\n";
    assert_eq!(
        forwarded(attack),
        b"GET / HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\nVia: 1.1 gateway\r\n\r\n"
    );
    let answer = |input: &[u8]| {
        Response::read(input, &Limits::STANDARD)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .expect("a whole head")
            .head
    };
    let asked = plain_arrival(attack).request;
    let passed = forwarding::response(answer(
        b"HTTP/1.1 200 OK\r\nConnection: X-Backend-Secret\r\nX-Backend-Secret: s\r\nKeep-Alive: timeout=5\r\nProxy-Authenticate: Basic\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n",
    ), &asked, &via())
    .unwrap_or_else(|why| panic!("{}", said(&why)));
    assert_eq!(
        passed.head().fields(),
        &Fields::default()
            .with("Content-Type", "text/plain")
            .and_then(|fields| fields.with("Via", "1.1 gateway"))
            .expect("fields")
    );
    assert_eq!(passed.framing(), Framing::Chunked);

    // The breaker: the same fields, no connection naming them, are
    // end-to-end and pass.
    assert_eq!(
        forwarded(
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Internal-Auth: admin\r\nAccept: */*\r\n\r\n"
        ),
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Internal-Auth: admin\r\nAccept: */*\r\nVia: 1.1 gateway\r\n\r\n"
    );
    let passed = forwarding::response(
        answer(b"HTTP/1.1 200 OK\r\nX-Backend-Secret: s\r\nContent-Type: text/plain\r\n\r\n"),
        &asked,
        &via(),
    )
    .unwrap_or_else(|why| panic!("{}", said(&why)));
    assert_eq!(passed.head().fields().text("x-backend-secret"), Some("s"));
}

/// Verifies: REQ-HTTP-8. Technique: decision-table, partition. Oracle: specification.
///
/// CVE-2026-73051 (GHSA-xhj4-vrgc-hr34), upstream actix-http, fixed in
/// 3.12.1. Class: CL.TE request smuggling -- a request with both
/// `Content-Length` and `Transfer-Encoding`, framed by one at the front
/// and by the other behind it. atomos: both fields are refused
/// (`Unframed::Both`, `400`), whichever comes first and whatever the
/// coding, and the connection closes.
#[test]
fn a_request_framed_by_both_a_length_and_chunks_is_refused() {
    let smuggling = [&b"0\r\n\r\n"[..], b"G"].concat();
    for fields in [
        "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 6\r\n",
        "Content-Length: 6\r\nTransfer-Encoding: xchunked\r\n",
        "Content-Length: 6\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n",
    ] {
        refused(
            &posted(fields, &smuggling),
            server::Refused::Unframed(Unframed::Both),
            400,
            &[],
        );
    }

    // The breaker: either field alone frames the same bytes, and the byte
    // after the content begins the next request.
    let content = posted("Content-Length: 5\r\n", b"0\r\n\r\nG");
    let served = serve(&content);
    assert_eq!(served.requests, ["POST /"]);
    assert_eq!(served.ending, Ending::Waiting);
    let served = serve(&chunked(&smuggling));
    assert_eq!(served.requests, ["POST /"]);
    assert_eq!(served.ending, Ending::Waiting);
}

/// Verifies: REQ-HTTP-12. Technique: partition. Oracle: specification.
///
/// RUSTSEC-2026-0446 (CVE-2026-134342), upstream actix-http, fixed in
/// 3.20.2. Class: a malformed trailer section after the last chunk read
/// leniently, so that a request hidden in it, or a framing field in it,
/// was taken differently by two parties -- smuggling. atomos: the trailer
/// section is read by the head's strict reader, held to its limit, and
/// refused (`Malformed::Trailers`, `400`) where a line is no field; a
/// trailer is kept apart from the head, never merged into its framing, and
/// one that would frame, route or rule the connection is refused
/// (`Malformed::Untrailed`, RFC 9110 section 6.5.1).
#[test]
fn a_malformed_trailer_section_is_refused_and_a_trailer_never_frames() {
    for (trailers, why) in [
        (SMUGGLED, Error::FieldLine { line: 1 }),
        (b"X-Sum : 1\r\n\r\n", Error::FieldName { line: 1 }),
        (b" X-Sum: 1\r\n\r\n", Error::Folded { line: 1 }),
        (b"X-Sum: 1\r\n  2\r\n\r\n", Error::Folded { line: 2 }),
    ] {
        refused(
            &chunked(&[&b"0\r\n"[..], trailers].concat()),
            server::Refused::Content(Malformed::Trailers(why)),
            400,
            &["POST /"],
        );
    }

    // A framing field among the trailers is refused, never read as a
    // length for what follows.
    let framing = format!("0\r\nContent-Length: {}\r\n\r\n", SMUGGLED.len());
    refused(
        &chunked(&[framing.as_bytes(), NEXT].concat()),
        server::Refused::Content(Malformed::Untrailed {
            name: "Content-Length",
        }),
        400,
        &["POST /"],
    );
    let input = chunked(b"0\r\nX-Sum: 1\r\n\r\n");
    let arrived = plain_arrival(&input);
    let server::Next::Content(mut content) = arrived.next else {
        panic!("a chunked request has its content come");
    };
    let piece = content
        .read(&input[arrived.taken..])
        .unwrap_or_else(|refused| panic!("{}", said(&refused)));
    assert_eq!(arrived.taken + piece.taken, input.len());
    assert!(content.ended());
    assert_eq!(content.trailers().text("x-sum"), Some("1"));
    assert_eq!(arrived.request.head().fields().get("X-Sum"), None);
}

/// Verifies: REQ-HTTP-1, REQ-HTTP-12. Technique: partition. Oracle: specification.
///
/// RUSTSEC-2026-0552 (CVE-2026-150303), upstream actix-http, fixed in
/// 3.21.1. Class: a line feed alone taken for a line's end in the trailer
/// section, where another party reads on -- smuggling. atomos: a line
/// feed alone is refused wherever it stands, in a trailer section
/// (`Malformed::BareLineFeed`) as in a head (`Error::BareLineFeed`), both
/// `400`.
#[test]
fn a_line_feed_alone_in_a_trailer_section_is_refused() {
    for trailers in [
        &b"\n"[..],
        b"X-Sum: 1\n\r\n",
        b"X-Sum: 1\r\n\n",
        b"\nGET /admin HTTP/1.1\r\nHost: a.test\r\n\r\n",
    ] {
        refused(
            &chunked(&[&b"0\r\n"[..], trailers].concat()),
            server::Refused::Content(Malformed::BareLineFeed),
            400,
            &["POST /"],
        );
    }
    refused(
        b"GET / HTTP/1.1\r\nHost: a.test\nX: y\r\n\r\n",
        server::Refused::Head(Error::BareLineFeed { line: 2 }),
        400,
        &[],
    );

    // The breaker: the same trailer section ended by carriage returns and
    // line feeds reads.
    kept(
        &chunked(&[&b"0\r\nX-Sum: 1\r\n\r\n"[..], NEXT].concat()),
        &["POST /", "GET /next"],
    );
}

/// Verifies: REQ-HTTP-11. Technique: syntax, partition. Oracle: specification.
///
/// RUSTSEC-2026-0553 (CVE-2026-140392), upstream actix-http, fixed in
/// 3.21.3. Class: a chunk extension's quoted string read as ending the
/// chunk's line -- or as running past it -- differently from another
/// party, so that a body ended early and its rest was read as a request.
/// atomos: a chunk's line ends at its first line feed, a carriage return
/// before it; its extensions are held to RFC 9112 section 7.1.1's grammar,
/// a quoted string closed on the line; anything else is refused
/// (`Malformed::ChunkLine` or `BareLineFeed`, `400`).
#[test]
fn a_quoted_chunk_extension_never_ends_a_chunk_s_line_otherwise() {
    let hidden = [
        &b"2;x=\"\r\n0\r\n\r\n"[..],
        SMUGGLED,
        b"\"\r\nhi\r\n0\r\n\r\n",
    ]
    .concat();
    refused(
        &chunked(&hidden),
        server::Refused::Content(Malformed::ChunkLine),
        400,
        &["POST /"],
    );
    for (chunks, why) in [
        (
            &b"2;x=\"a\nb\"\r\nhi\r\n0\r\n\r\n"[..],
            Malformed::BareLineFeed,
        ),
        (
            b"2;x=\"a\rb\"\r\nhi\r\n0\r\n\r\n",
            Malformed::BareCarriageReturn,
        ),
        (b"2;x=\"a\"b\r\nhi\r\n0\r\n\r\n", Malformed::ChunkLine),
        (b"2;x=\"a\\\"\r\nhi\r\n0\r\n\r\n", Malformed::ChunkLine),
    ] {
        refused(
            &chunked(chunks),
            server::Refused::Content(why),
            400,
            &["POST /"],
        );
    }

    // The breaker: a quoted string that holds a quote, a semicolon and an
    // equals sign, closed on its line, reads, and the chunk's data is the
    // content.
    let quoted = [&b"2;x=\"a;b=\\\"c\\\"\"\r\nhi\r\n0\r\n\r\n"[..], NEXT].concat();
    kept(&chunked(&quoted), &["POST /", "GET /next"]);
    let input = chunked(&quoted);
    let arrived = plain_arrival(&input);
    let server::Next::Content(mut content) = arrived.next else {
        panic!("a chunked request has its content come");
    };
    let rest = &input[arrived.taken..];
    let piece = content
        .read(rest)
        .unwrap_or_else(|refused| panic!("{}", said(&refused)));
    assert_eq!(&rest[piece.content], b"hi");
}

/// What feeding a head to a server a byte at a time came to.
#[derive(Debug, PartialEq, Eq)]
enum Fed {
    /// Refused once so many bytes had come.
    Refused(usize, server::Refused),
    /// Read once so many bytes had come.
    Arrived(usize),
    /// Waited for to the input's end.
    Waiting,
}

/// `input` fed to a server held to `limits` a byte at a time, as a slow
/// peer sends it.
fn trickled(input: &[u8], limits: MessageLimits) -> Fed {
    for end in 1..=input.len() {
        match server::Receiving::new(limits, Scheme::Http).read(&input[..end]) {
            Ok(server::Heard::Waiting(_)) => {}
            Ok(server::Heard::Arrived(_)) => return Fed::Arrived(end),
            Err(refused) => return Fed::Refused(end, refused),
        }
    }
    Fed::Waiting
}

/// Verifies: REQ-HTTP-2, REQ-HTTP-17. Technique: boundary. Oracle: specification.
///
/// RUSTSEC-2026-0554 (CVE-2026-140393), upstream actix-http, fixed in
/// 3.21.2. Class: a header-timeout bypass -- a head sent slowly, a byte at
/// a time, held its connection open past the server's limit on a head's
/// time. atomos: the machines keep no clock; the clock is the driver's
/// (block 04-httpserver). What holds here is that a head is bounded in
/// bytes and refused the moment a line or the head outgrows its limit,
/// before the line or the head ends: a slow peer costs a bounded buffer,
/// never an unbounded one.
#[test]
fn a_head_is_refused_the_moment_it_outgrows_its_limit_however_slowly_it_comes() {
    let limits = MessageLimits {
        head: Limits {
            line: 64,
            fields: 8,
            head: 256,
        },
        ..LIMITS
    };
    let start = b"GET / HTTP/1.1\r\n";
    let endless_line = [&start[..], b"X-Slow: ", &[b'a'; 200]].concat();
    assert_eq!(
        trickled(&endless_line, limits),
        Fed::Refused(
            start.len() + 65,
            server::Refused::Head(Error::Long { line: 2, most: 64 })
        )
    );
    assert_eq!(
        server::Refused::Head(Error::Long { line: 2, most: 64 }).status(),
        431
    );
    let endless_target = [&b"GET /"[..], &[b'a'; 200]].concat();
    let target_refused = server::Refused::Line { most: 64 };
    assert_eq!(
        trickled(&endless_target, limits),
        Fed::Refused(65, target_refused.clone())
    );
    assert_eq!(target_refused.status(), 414);
    let crowded = [&start[..], &b"A: 1\r\n".repeat(20)].concat();
    let crowd_refused = server::Refused::Head(Error::Crowded { most: 8 });
    assert_eq!(
        trickled(&crowded, limits),
        Fed::Refused(start.len() + 9 * 6, crowd_refused.clone())
    );
    assert_eq!(crowd_refused.status(), 431);
    let padding = [&b"X-Pad: "[..], &[b'a'; 50], b"\r\n"].concat();
    let large = [&start[..], &padding.repeat(8)].concat();
    let large_refused = server::Refused::Head(Error::Large { most: 256 });
    assert_eq!(
        trickled(&large, limits),
        Fed::Refused(256, large_refused.clone())
    );
    assert_eq!(large_refused.status(), 431);

    // The breaker: a head at every limit, sent as slowly, is waited for to
    // its last byte and read.
    let at_limit = [
        &start[..],
        b"Host: a.test\r\nX-Slow: ",
        &[b'a'; 56],
        b"\r\n\r\n",
    ]
    .concat();
    assert_eq!(trickled(&at_limit, limits), Fed::Arrived(at_limit.len()));
    assert_eq!(
        trickled(&at_limit[..at_limit.len() - 1], limits),
        Fed::Waiting
    );
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition, partition.
/// Oracle: specification.
///
/// Kettle, "HTTP/1.1 must die" (`PortSwigger`, 2025): 0.CL. Class: an
/// early-response gadget -- a server that answers before a request's
/// content has come and keeps the connection, so that the content a front
/// end sends on is read as the next request. atomos: an answer before the
/// content's end, `Content::answer` or `Expecting::answer`, writes
/// `Connection: close` and closes (`Close::Unread`); a server that keeps
/// the connection reads the content off first (`answer_early`).
#[test]
fn an_answer_before_the_content_closes_the_connection_with_it() {
    let input = posted(&format!("Content-Length: {}\r\n", SMUGGLED.len()), SMUGGLED);
    let server::Next::Content(content) = plain_arrival(&input).next else {
        panic!("a request with content has its content come");
    };
    let mut written = Vec::new();
    let done = answered_empty(content.answer(), &mut written);
    assert_eq!(
        written,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    assert!(matches!(
        done.next(),
        server::After::Close(server::Close::Unread)
    ));

    // A request that expects 100-continue answered without it: whether the
    // content comes after all cannot be told.
    let expecting = posted(
        &format!(
            "Content-Length: {}\r\nExpect: 100-continue\r\n",
            SMUGGLED.len()
        ),
        SMUGGLED,
    );
    let server::Next::Expecting(waiting) = plain_arrival(&expecting).next else {
        panic!("a request that expects 100-continue waits for it");
    };
    let mut written = Vec::new();
    let done = answered_empty(waiting.answer(), &mut written);
    assert!(!holds(&written, b"100 Continue"));
    assert!(holds(&written, b"\r\nConnection: close\r\n"));
    assert_eq!(done.close(), Some(server::Close::Unread));

    // The breaker: the content read before the answer keeps the
    // connection, and what follows is the next request.
    let served = serve(&[input.as_slice(), NEXT].concat());
    assert_eq!(served.requests, ["POST /", "GET /next"]);
    assert_eq!(served.ending, Ending::Waiting);
    assert!(!holds(&served.written, b"Connection: close"));
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-25. Technique: partition. Oracle: specification.
///
/// Kettle, "HTTP/1.1 must die" (`PortSwigger`, 2025): CL.0. Class: a
/// server that takes a request of a method meant without content --
/// `GET`, or `HEAD` and `CONNECT` as ureq-proto 0.7.2's server, adopted
/// here, did -- to have none whatever its `Content-Length` says, and reads
/// the content as the next request. atomos: a request's content is framed
/// by its fields alone, whatever its method (RFC 9112 section 6.3), a
/// `CONNECT` with content is refused (`Unframed::Contentless`, `400`:
/// RFC 9110 section 9.3.6 gives it none, and its bytes would be the
/// tunnel's to one party and the request's to another), and a proxy
/// forwards no `GET`, `HEAD` or `OPTIONS` with content
/// (`Unforwardable::Content`, `400`).
#[test]
fn a_content_on_a_method_meant_without_one_is_read_as_content_never_as_a_request() {
    let length = format!("Content-Length: {}\r\n", SMUGGLED.len());
    for (line, read) in [
        ("GET / HTTP/1.1\r\nHost: a.test\r\n", "GET /"),
        ("HEAD / HTTP/1.1\r\nHost: a.test\r\n", "HEAD /"),
        ("OPTIONS * HTTP/1.1\r\nHost: a.test\r\n", "OPTIONS *"),
    ] {
        let input = [line.as_bytes(), length.as_bytes(), b"\r\n", SMUGGLED].concat();
        kept(&input, &[read]);
        assert_eq!(
            Forwarded::request(&plain_arrival(&input).request, &via()),
            Err(Unforwardable::Content)
        );
    }
    assert_eq!(Unforwardable::Content.status(), 400);
    let tunnel = [
        b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n",
        length.as_bytes(),
        b"\r\n",
        SMUGGLED,
    ]
    .concat();
    refused(
        &tunnel,
        server::Refused::Unframed(Unframed::Contentless),
        400,
        &[],
    );

    // The breaker: the same bytes after a GET without a length are the
    // next request, pipelined.
    let pipelined = [&b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"[..], SMUGGLED].concat();
    kept(&pipelined, &["GET /", "GET /admin"]);
}

/// Verifies: REQ-HTTP-1, REQ-HTTP-16. Technique: partition. Oracle: specification.
///
/// Kettle, "HTTP/1.1 must die" (`PortSwigger`, 2025), and Akamai's
/// CVE-2025-32094: an obfuscated `Expect`. Class: an `Expect` written so
/// that one party reads `100-continue` and another does not -- a value
/// with a word before it, a field twice, a field folded or with white
/// space before its colon -- so that the two disagree on whether content
/// follows. atomos: `Expect` is read once, its value `100-continue` alone
/// in any case; any other is refused `417`, and a field the head's reader
/// refuses is refused `400`.
#[test]
fn an_expectation_other_than_100_continue_alone_is_refused_however_it_is_written() {
    let expecting = |expect: &str| posted(&format!("Content-Length: 5\r\n{expect}"), b"hello");
    for expect in [
        "Expect: y 100-continue\r\n",
        "Expect: 100-continue\r\nExpect: 100-continue\r\n",
        "Expect: 100-continue, 100-continue\r\n",
        "Expect: 100-continuex\r\n",
        "Expect: 100-continue;x=1\r\n",
        "Expect: x-100-continue\r\n",
    ] {
        refused(&expecting(expect), server::Refused::Expectation, 417, &[]);
    }
    for (expect, error) in [
        ("Expect:\r\n 100-continue\r\n", Error::Folded { line: 5 }),
        ("Expect : 100-continue\r\n", Error::FieldName { line: 4 }),
        ("Expect: 100-continue\n", Error::BareLineFeed { line: 4 }),
    ] {
        refused(&expecting(expect), server::Refused::Head(error), 400, &[]);
    }

    // The breaker: 100-continue in any case, the white space around a
    // value not its own, is the expectation, and is let come.
    for expect in [
        "Expect: 100-continue\r\n",
        "Expect: 100-Continue\r\n",
        "Expect: 100-continue \r\n",
        "Expect:\t100-continue\r\n",
    ] {
        let input = expecting(expect);
        assert!(
            matches!(plain_arrival(&input).next, server::Next::Expecting(_)),
            "{expect:?}"
        );
        let served = serve(&input);
        assert!(
            served
                .written
                .starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n")
        );
        assert_eq!(served.ending, Ending::Waiting);
    }
}

/// A client's request without content, sent: the state that reads its
/// answer.
fn asked() -> client::Receiving {
    let request = Request::new(RequestLine::new("GET", "/").expect("a line"))
        .with("Host", "a.test")
        .expect("a field");
    let requesting = idle()
        .request(request, Framing::Empty)
        .unwrap_or_else(|invalid| panic!("{}", said(&invalid)));
    match requesting.send(&mut Vec::new()) {
        client::Sent::Receiving(receiving) => receiving,
        other => panic!("a request without content waits for its answer: {other:?}"),
    }
}

/// The final answer that `input` gives `receiving`, interim ones passed
/// over, and the bytes their heads took.
fn final_after_interim(
    mut receiving: client::Receiving,
    input: &[u8],
) -> Result<(Response, usize), client::Failed> {
    let mut at = 0;
    loop {
        match receiving.read(&input[at..])? {
            client::Heard::Waiting {
                receiving: next,
                taken,
            } => {
                assert!(taken > 0, "the answer is whole");
                at += taken;
                receiving = next;
            }
            client::Heard::Final {
                response, taken, ..
            } => return Ok((response, at + taken)),
            client::Heard::Switched { .. } => panic!("no switch was offered"),
        }
    }
}

/// Verifies: REQ-HTTP-9, REQ-HTTP-20. Technique: boundary, partition. Oracle: specification.
///
/// Kettle, "HTTP/1.1 must die" (`PortSwigger`, 2025): a second header
/// block. Class: an interim answer's head carrying fields that a party
/// takes for the final answer's -- a field the front end strips from the
/// final head passed through in the block before it. atomos: the client
/// passes over interim answers (`1xx`), bounded in number, refuses one
/// that frames content, and the final answer's fields are its own head's
/// alone.
#[test]
fn an_interim_answer_s_fields_never_become_the_final_answer_s() {
    let interim = b"HTTP/1.1 103 Early Hints\r\nSet-Cookie: session=attacker\r\nLink: </a>\r\n\r\n";
    let last = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let input = [&interim[..], last].concat();
    let (response, taken) =
        final_after_interim(asked(), &input).unwrap_or_else(|failed| panic!("{}", said(&failed)));
    assert_eq!(response.status(), 200);
    assert_eq!(response.fields().get("Set-Cookie"), None);
    assert_eq!(response.fields().get("Link"), None);
    assert_eq!(taken, input.len() - 2);
    // An interim answer's framing field frames nothing: the final answer
    // follows its empty line (RFC 9112 section 6.3, rule 1).
    let framed_interim =
        b"HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
    let (framed_final, framed_taken) = final_after_interim(asked(), framed_interim)
        .unwrap_or_else(|failed| panic!("{}", said(&failed)));
    assert_eq!(
        (framed_final.status(), framed_taken),
        (200, framed_interim.len())
    );
    let flood = [interim.repeat(5).as_slice(), last].concat();
    assert_eq!(
        final_after_interim(asked(), &flood).err(),
        Some(client::Failed::Interim { most: 4 })
    );

    // The breaker: the same field in the final head is the final answer's,
    // and four interim answers are within the bound.
    let own = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=attacker\r\nContent-Length: 2\r\n\r\nok";
    let input = [interim.repeat(4).as_slice(), own].concat();
    let (response, _) =
        final_after_interim(asked(), &input).unwrap_or_else(|failed| panic!("{}", said(&failed)));
    assert_eq!(
        response.fields().text("set-cookie"),
        Some("session=attacker")
    );
}

/// Verifies: REQ-HTTP-8. Technique: partition. Oracle: specification.
///
/// The HTTP Garden (arXiv 2405.17737, 2024): `Transfer-Encoding: ,chunked`
/// and `chunked,`. Class: a list with an empty element read as `chunked`
/// by some parties (Azure CDN, nghttpx) and not by others -- smuggling.
/// atomos: `Transfer-Encoding` is one field of `chunked` alone, the white
/// space around a value not its own; anything else is refused
/// (`Unframed::Coding`, `400`).
#[test]
fn a_coding_list_with_an_empty_element_is_refused_not_read_as_chunked() {
    for coding in [
        ",chunked",
        "chunked,",
        "chunked, ",
        ", chunked",
        "chunked,,",
    ] {
        refused(
            &posted(&format!("Transfer-Encoding: {coding}\r\n"), b"0\r\n\r\n"),
            server::Refused::Unframed(Unframed::Coding),
            400,
            &[],
        );
    }

    // The breaker: chunked alone, in any case and with white space around
    // it, frames chunks.
    for coding in ["chunked", "Chunked", " chunked "] {
        kept(
            &posted(
                &format!("Transfer-Encoding: {coding}\r\n"),
                &[&b"0\r\n\r\n"[..], NEXT].concat(),
            ),
            &["POST /", "GET /next"],
        );
    }
}

/// Verifies: REQ-HTTP-1. Technique: partition. Oracle: specification.
///
/// The HTTP Garden (arXiv 2405.17737, 2024): white space before a field's
/// colon. Class: `Transfer-Encoding : chunked` read as the field by one
/// party and as another field by the next -- smuggling (RFC 9112 section
/// 5.1 tells a server to refuse it). atomos: refused `400`
/// (`Error::FieldName`).
#[test]
fn white_space_before_a_field_s_colon_is_refused() {
    for field in [
        "Transfer-Encoding : chunked\r\n",
        "Transfer-Encoding\t: chunked\r\n",
        "Content-Length : 5\r\n",
    ] {
        refused(
            &posted(field, b"0\r\n\r\n"),
            server::Refused::Head(Error::FieldName { line: 3 }),
            400,
            &[],
        );
    }

    // The breaker: the colon directly after the name reads.
    kept(
        &posted(
            "Transfer-Encoding: chunked\r\n",
            &[&b"0\r\n\r\n"[..], NEXT].concat(),
        ),
        &["POST /", "GET /next"],
    );
}

/// Verifies: REQ-HTTP-1. Technique: partition. Oracle: specification.
///
/// The HTTP Garden (arXiv 2405.17737, 2024): a field folded over lines
/// (`obs-fold`). Class: a value continued on a line that begins with white
/// space, joined by one party and read as a field of its own, or dropped,
/// by another -- smuggling, a `Transfer-Encoding` or `Host` that one party
/// sees and the next does not. atomos: refused `400` (`Error::Folded`), as
/// RFC 9112 section 5.2 lets a server.
#[test]
fn a_field_folded_over_lines_is_refused() {
    for (fields, line) in [
        ("Transfer-Encoding:\r\n chunked\r\n", 4),
        ("Transfer-Encoding: identity\r\n\tchunked\r\n", 4),
        ("X-Note: a\r\n Transfer-Encoding: chunked\r\n", 4),
    ] {
        refused(
            &posted(fields, b"0\r\n\r\n"),
            server::Refused::Head(Error::Folded { line }),
            400,
            &[],
        );
    }
    refused(
        b"GET / HTTP/1.1\r\nHost: a.test\r\n evil.test\r\n\r\n",
        server::Refused::Head(Error::Folded { line: 3 }),
        400,
        &[],
    );

    // The breaker: the same fields, each on a line of its own, read.
    kept(
        &posted(
            "X-Note: a\r\nTransfer-Encoding: chunked\r\n",
            &[&b"0\r\n\r\n"[..], NEXT].concat(),
        ),
        &["POST /", "GET /next"],
    );
}

/// Verifies: REQ-HTTP-11. Technique: syntax, partition. Oracle: specification.
///
/// The HTTP Garden (arXiv 2405.17737, 2024): a chunk's size with white
/// space before or after it, or written `0x`. Class: a size that one
/// party reads as hexadecimal digits with something it passes over and
/// another reads otherwise -- Puma's chunk delimiter CVE among them. atomos:
/// a chunk's line is hexadecimal digits, then extensions alone, white
/// space only before a `;` (RFC 9112 section 7.1.1); anything else is
/// refused (`Malformed::ChunkLine`, `400`).
#[test]
fn a_chunk_size_with_white_space_or_a_prefix_is_refused() {
    for line in [
        &b" 5\r\n"[..],
        b"5 \r\n",
        b"5\t\r\n",
        b"\t5\r\n",
        b"0x5\r\n",
        b"0X5\r\n",
        b"+5\r\n",
        b"5 5\r\n",
    ] {
        refused(
            &chunked(&[line, &b"hello\r\n0\r\n\r\n"[..]].concat()),
            server::Refused::Content(Malformed::ChunkLine),
            400,
            &["POST /"],
        );
    }

    // The breaker: digits alone, leading zeros and upper case among them,
    // and white space before an extension's `;`, read.
    for line in [&b"5\r\n"[..], b"05\r\n", b"5 ;a=b\r\n", b"5\t;a\r\n"] {
        kept(
            &chunked(&[line, &b"hello\r\n0\r\n\r\n"[..], NEXT].concat()),
            &["POST /", "GET /next"],
        );
    }
    kept(
        &chunked(&[&b"A\r\n0123456789\r\n0\r\n\r\n"[..], NEXT].concat()),
        &["POST /", "GET /next"],
    );
}

/// Verifies: REQ-HTTP-11, REQ-HTTP-14. Technique: boundary. Oracle: specification.
///
/// The HTTP Garden (arXiv 2405.17737, 2024): a chunk's size that
/// overflows. Class: a size past what the reader's integer holds, wrapped
/// to a small one by one party -- a body ended early and its rest read as
/// a request. atomos: a size of more than sixteen digits is refused
/// before its line ends (`Malformed::ChunkSize`, `400`), and sizes that
/// add up past the content's limit as the chunk that passes it is
/// announced (`Malformed::Long`, `413`).
#[test]
fn a_chunk_size_past_sixty_four_bits_or_the_limit_is_refused() {
    let wrapped = [&b"10000000000000005\r\nhello\r\n0\r\n\r\n"[..], SMUGGLED].concat();
    refused(
        &chunked(&wrapped),
        server::Refused::Content(Malformed::ChunkSize),
        400,
        &["POST /"],
    );
    refused(
        &chunked(b"000000000000000000"),
        server::Refused::Content(Malformed::ChunkSize),
        400,
        &["POST /"],
    );
    let most = LIMITS.length;
    for line in [&b"ffffffffffffffff\r\n"[..], b"100001\r\n"] {
        refused(
            &chunked(line),
            server::Refused::Content(Malformed::Long { most }),
            413,
            &["POST /"],
        );
    }
    // Half the limit, 0x80000 bytes, a chunk: two fill it.
    let half = vec![b'x'; 0x8_0000];
    let passing = [&b"80000\r\n"[..], &half, b"\r\n80001\r\n"].concat();
    refused(
        &chunked(&passing),
        server::Refused::Content(Malformed::Long { most }),
        413,
        &["POST /"],
    );

    // The breaker: sixteen digits read, and sizes that add up to the limit
    // exactly.
    kept(
        &chunked(&[&b"0000000000000005\r\nhello\r\n0\r\n\r\n"[..], NEXT].concat()),
        &["POST /", "GET /next"],
    );
    let filling = [
        &b"80000\r\n"[..],
        &half,
        b"\r\n80000\r\n",
        &half,
        b"\r\n0\r\n\r\n",
        NEXT,
    ]
    .concat();
    kept(&chunked(&filling), &["POST /", "GET /next"]);
}

/// Verifies: REQ-HTTP-8, REQ-HTTP-14. Technique: partition, boundary. Oracle: specification.
///
/// The HTTP Garden (arXiv 2405.17737, 2024): a negative `Content-Length`.
/// Class: a length that is no number of digits alone -- negative, signed,
/// a list, past sixty-four bits -- read as some number by one party
/// (Mongoose looped on `-1`). atomos: `Content-Length` is one field of
/// digits alone that fits sixty-four bits, refused otherwise
/// (`Unframed::Length`, `400`), and a length past the reader's limit
/// before a byte of it is read (`Unframed::Large`, `413`).
#[test]
fn a_length_that_is_no_number_of_digits_alone_is_refused() {
    for length in [
        "-1",
        "-0",
        "+5",
        "5, 5",
        "5,",
        " 5,5",
        "0x5",
        "5.0",
        "",
        "18446744073709551616",
    ] {
        refused(
            &posted(&format!("Content-Length: {length}\r\n"), b"hello"),
            server::Refused::Unframed(Unframed::Length),
            400,
            &[],
        );
    }
    let large = Unframed::Large {
        length: LIMITS.length + 1,
        most: LIMITS.length,
    };
    refused(
        &posted(&format!("Content-Length: {}\r\n", LIMITS.length + 1), b""),
        server::Refused::Unframed(large),
        413,
        &[],
    );

    // The breaker: digits alone, a leading zero and white space around them
    // among them, read.
    for length in ["5", "05", " 5 "] {
        kept(
            &posted(
                &format!("Content-Length: {length}\r\n"),
                &[&b"hello"[..], NEXT].concat(),
            ),
            &["POST /", "GET /next"],
        );
    }
}

/// Verifies: REQ-HTTP-2. Technique: boundary. Oracle: specification.
///
/// ureq-proto 0.6.4 (fixed upstream in 0.7.0 by
/// ureq-proto pull request 44, no advisory): its reader of a response's head expected a field
/// name to fit in the reader's own table and aborted the reading process
/// on one of 65,536 bytes -- a remote abort of any client that read a
/// server's answer. Class: a field past the reader's limits taken for a
/// broken invariant. atomos: the one reader of heads measures every line
/// and counts every field against its limits before it holds one, and
/// refuses an answer past them by name; nothing in it panics.
#[test]
fn a_field_past_the_reader_s_limits_is_refused_by_name_never_aborts() {
    let long = format!("HTTP/1.1 200 OK\r\n{}: x\r\n\r\n", "N".repeat(65_536));
    assert_eq!(
        asked().read(long.as_bytes()).err(),
        Some(client::Failed::Head(Error::Long {
            line: 2,
            most: Limits::STANDARD.line
        }))
    );
    let crowded = format!("HTTP/1.1 200 OK\r\n{}\r\n", "A: 1\r\n".repeat(101));
    assert_eq!(
        asked().read(crowded.as_bytes()).err(),
        Some(client::Failed::Head(Error::Crowded {
            most: Limits::STANDARD.fields
        }))
    );

    // The breaker: a name as long as a line may be, and as many fields as
    // the limit allows, are read.
    let name = "N".repeat(Limits::STANDARD.line - ": x".len());
    let longest = format!("HTTP/1.1 200 OK\r\n{name}: x\r\nContent-Length: 0\r\n\r\n");
    let (response, _) = final_after_interim(asked(), longest.as_bytes())
        .unwrap_or_else(|failed| panic!("{}", said(&failed)));
    assert_eq!(response.fields().text(&name), Some("x"));
    let full = format!(
        "HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n",
        "A: 1\r\n".repeat(Limits::STANDARD.fields - 1)
    );
    let (response, _) = final_after_interim(asked(), full.as_bytes())
        .unwrap_or_else(|failed| panic!("{}", said(&failed)));
    assert_eq!(response.status(), 200);
}

// Ports ureq-proto 0.7.3: chunk.rs test_dechunk_size_hidden_request
/// Verifies: REQ-HTTP-11. Technique: partition. Oracle: specification (RFC
/// 9112 sections 2.2 and 7.1).
///
/// ureq-proto issue 72 (fixed in 0.7.3, commit 074f1a9): a chunk's line
/// ended by a line feed alone, `2;` and its line feed, makes a reader that
/// ends the line there and one that waits for the carriage return frame
/// different chunks: the first's chunk of `0x24` bytes holds a request the
/// second reads as the next one. atomos: a line feed alone ends no line
/// of the framing (`Malformed::BareLineFeed`, `400`), and nothing after it
/// is read as a request. The breaker: the same chunks with their lines
/// whole are content, and the request after them the next.
#[test]
fn a_chunk_s_line_ended_by_a_line_feed_alone_hides_no_request() {
    refused(
        &chunked(b"2;\nxx\r\n24\r\n0\r\n\r\nGET /b HTTP/1.1\r\nhost: evil\r\n\r\n\r\n0\r\n\r\n"),
        server::Refused::Content(Malformed::BareLineFeed),
        400,
        &["POST /"],
    );
    kept(
        &chunked(&[&b"2;a\r\nxx\r\n0\r\n\r\n"[..], NEXT].concat()),
        &["POST /", "GET /next"],
    );
}
