// SPDX-License-Identifier: Apache-2.0

//! The server's machine (decision 0395) held to what it promises, through
//! its public states alone: every test of ureq-proto 0.7.2's server that
//! asserts strict HTTP/1.1, ported onto atomos's types -- its expected
//! values made atomos's where atomos is deliberately stricter or writes
//! otherwise; what atomos does with the trigger of every rule hyper 1.13.1
//! holds on a server's side, each row named by its rule (where hyper is
//! lenient atomos refuses); and the machine's own rules -- the one
//! authority, the target's form tied to its method, an expectation, a
//! refusal's status and bytes, the fields the machine writes itself, a
//! tunnel, a switch, content read by ranges of the driver's input and an
//! early answer's rest read off -- so that every line of `src/server.rs`
//! is run by a test that asserts what it does.

mod common;

use std::error::Error as _;

use atomos_error::said;
use atomos_http::server::{
    After, Answer, Arrival, Close, Content, Discarded, Done, Expecting, Heard, Next, Receiving,
    Refused, Responded, Sending,
};
use atomos_http::{
    Authority, Error, Fields, Framing, Hostless, Invalid, Malformed, Response, Scheme, StatusLine,
    Target, Unframed, Unwritten,
};

use common::LIMITS;

/// A request without content, asked of `a.test`.
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// A request whose answer has no content.
const HEAD: &[u8] = b"HEAD / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// A request for a tunnel.
const CONNECT: &[u8] = b"CONNECT a.test:8443 HTTP/1.1\r\nHost: a.test:8443\r\n\r\n";

/// A request whose client closes the connection after its answer.
const CLOSING: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";

/// The fields a server's machine writes itself, which a caller's head may
/// not hold.
const OWN: [&str; 9] = [
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
    "Upgrade",
    "Expect",
    "TE",
    "Trailer",
    "Keep-Alive",
    "Proxy-Connection",
];

/// A connection's first exchange over TLS, held to the tests' limits.
fn receiving() -> Receiving {
    Receiving::new(LIMITS, Scheme::Https)
}

/// The beginning of `input` as a person reads it, in a failed case.
fn escaped(input: &[u8]) -> String {
    String::from_utf8_lossy(&input[..input.len().min(120)]).into_owned()
}

/// Bytes written, as text to compare.
fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

/// The request whose head begins `input`, read whole by `receiving`.
fn arrival_on(receiving: Receiving, input: &[u8]) -> Arrival {
    match receiving.read(input) {
        Ok(Heard::Arrived(arrival)) => arrival,
        Ok(Heard::Waiting(_)) => panic!("{:?} was waited on", escaped(input)),
        Err(refused) => panic!("{:?} was refused: {}", escaped(input), said(&refused)),
    }
}

/// The request whose head begins `input`, read whole by a first exchange.
fn arrival(input: &[u8]) -> Arrival {
    arrival_on(receiving(), input)
}

/// Why the request whose head begins `input` is refused.
fn refusal(input: &[u8]) -> Refused {
    match receiving().read(input) {
        Err(refused) => refused,
        Ok(heard) => panic!("{:?} was taken: {heard:?}", escaped(input)),
    }
}

/// The answer that follows a request without content.
fn answer_of(next: Next) -> Answer {
    match next {
        Next::Answer(answer) => answer,
        other => panic!("{other:?} where the answer was due"),
    }
}

/// The content that follows a request's head.
fn content_of(next: Next) -> Content {
    match next {
        Next::Content(content) => content,
        other => panic!("{other:?} where the content was due"),
    }
}

/// The expectation that follows a request's head.
fn expecting_of(next: Next) -> Expecting {
    match next {
        Next::Expecting(expecting) => expecting,
        other => panic!("{other:?} where an expectation was due"),
    }
}

/// A response of `status` and `fields`.
fn response(status: u16, fields: &[(&str, &str)]) -> Response {
    fields
        .iter()
        .try_fold(
            Response::new(StatusLine::new(status).expect("a status")),
            |response, (name, value)| response.with(name, value),
        )
        .expect("fields of the grammar")
}

/// `response` written by `answer` as `framing` frames it: the bytes, and
/// what came of it.
fn written(answer: Answer, response: &Response, framing: Framing) -> (Vec<u8>, Responded) {
    let mut out = Vec::new();
    let responded = answer
        .respond(response, framing, &mut out)
        .expect("an answer the machine writes");
    (out, responded)
}

/// The exchange an answer without content ends.
fn done_of(responded: Responded) -> Done {
    match responded {
        Responded::Done(done) => done,
        Responded::Sending(sending) => panic!("{sending:?} where the exchange was done"),
    }
}

/// The content an answer's head announced.
fn sending_of(responded: Responded) -> Sending {
    match responded {
        Responded::Sending(sending) => sending,
        Responded::Done(done) => panic!("{done:?} where content was due"),
    }
}

/// What follows a done exchange, as a test compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    Next,
    Discarding,
    Close(Close),
}

/// What follows `done` on its connection.
fn then(done: Done) -> Then {
    match done.next() {
        After::Next(_) => Then::Next,
        After::Discarding(_) => Then::Discarding,
        After::Close(close) => Then::Close(close),
    }
}

/// The request `request`, which has no content, answered with `response`
/// framed as `framing`, which has none either: the bytes written, and what
/// follows.
fn exchange(request: &[u8], response: &Response, framing: Framing) -> (String, Then) {
    let (out, responded) = written(answer_of(arrival(request).next), response, framing);
    (text(&out), then(done_of(responded)))
}

/// The content that begins `input`, read until a reading takes nothing,
/// as a driver reads it: the bytes taken, and the content among them.
fn drained(content: &mut Content, input: &[u8]) -> (usize, Vec<u8>) {
    let mut taken = 0;
    let mut found = Vec::new();
    loop {
        let piece = content
            .read(&input[taken..])
            .unwrap_or_else(|refused| panic!("the content was refused: {}", said(&refused)));
        found.extend_from_slice(&input[taken..][piece.content]);
        taken += piece.taken;
        if piece.taken == 0 {
            return (taken, found);
        }
    }
}

// --- ureq-proto 0.7.2's server, ported ------------------------------------

// Ports ureq-proto 0.7.2: server/mod.rs get_simple
/// Verifies: REQ-HTTP-3, REQ-HTTP-10. Technique: state-transition. Oracle: specification.
#[test]
fn a_get_is_read_and_answered_with_the_framing_its_caller_states() {
    // State transition: Receiving -> Answer -> Sending, the bytes exact.
    // ureq-proto chunks an answer it is told no length of, and writes its
    // framing first; atomos writes the framing its caller states, after the
    // caller's fields.
    let input = b"GET /page HTTP/1.1\r\nhost: test.local\r\n\r\n";
    let Arrival {
        request,
        taken,
        next,
    } = arrival(input);
    assert_eq!(taken, 40);
    assert_eq!(request.head().method(), "GET");
    assert_eq!(request.head().target(), "/page");
    let (out, responded) = written(
        answer_of(next),
        &response(200, &[("content-type", "text/plain")]),
        Framing::Chunked,
    );
    assert_eq!(
        text(&out),
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    sending_of(responded);
}

// Ports ureq-proto 0.7.2: server/mod.rs post_with_100_continue, server/test/state_send_100.rs accept_100_continue
/// Verifies: REQ-HTTP-16, REQ-HTTP-8. Technique: state-transition. Oracle: specification.
#[test]
fn an_expectation_is_met_with_100_continue_and_the_chunks_are_read() {
    // State transition: Receiving -> Expecting -> Content, `100 Continue`
    // written whole, 25 bytes.
    let input = b"POST /upload HTTP/1.1\r\nhost: test.local\r\nexpect: 100-continue\r\ntransfer-encoding: chunked\r\n\r\n";
    let Arrival {
        request,
        taken,
        next,
    } = arrival(input);
    assert_eq!(taken, 93);
    assert_eq!(request.head().target(), "/upload");
    assert_eq!(
        request.head().fields().get("expect"),
        Some(&b"100-continue"[..])
    );
    assert!(request.expects());
    let mut out = Vec::new();
    let mut content = expecting_of(next).go_on(&mut out);
    assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(out.len(), 25);
    assert_eq!(
        drained(&mut content, b"5\r\nhello\r\n"),
        (10, b"hello".to_vec())
    );
    assert!(!content.ended());
    assert_eq!(drained(&mut content, b"0\r\n\r\n"), (5, Vec::new()));
    assert!(content.ended());
}

// Ports ureq-proto 0.7.2: server/mod.rs post_with_content_length, server/test/state_recv_body.rs read_content_length_body
/// Verifies: REQ-HTTP-8, REQ-HTTP-18. Technique: partition. Oracle: specification.
#[test]
fn a_length_s_content_is_read_whole_and_ends_there() {
    let input = b"POST /data HTTP/1.1\r\nhost: test.local\r\ncontent-length: 11\r\n\r\n";
    let Arrival {
        request,
        taken,
        next,
    } = arrival(input);
    assert_eq!(taken, 61);
    assert_eq!(request.head().target(), "/data");
    let mut content = content_of(next);
    assert_eq!(
        drained(&mut content, b"Hello World"),
        (11, b"Hello World".to_vec())
    );
    assert!(content.ended());
}

// Ports ureq-proto 0.7.2: server/mod.rs head_response_with_representation_length
/// Verifies: REQ-HTTP-9, REQ-HTTP-3. Technique: partition. Oracle: specification.
#[test]
fn a_head_s_answer_says_the_length_it_would_have_and_sends_none() {
    let input = b"HEAD /status HTTP/1.1\r\nhost: test.local\r\n\r\n";
    let Arrival { taken, next, .. } = arrival(input);
    assert_eq!(taken, 43);
    let (out, responded) = written(answer_of(next), &response(200, &[]), Framing::Length(1000));
    assert_eq!(
        text(&out),
        "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
    );
    assert_eq!(then(done_of(responded)), Then::Next);
}

// Ports ureq-proto 0.7.2: server/mod.rs post_streaming, post_streaming_after_end, server/test/state_recv_body.rs read_chunked_body, read_after_end
/// Verifies: REQ-HTTP-8, REQ-HTTP-11. Technique: partition. Oracle: specification.
#[test]
fn chunks_are_read_to_the_last_and_nothing_after_it() {
    let input = b"POST /upload HTTP/1.1\r\nhost: test.local\r\ntransfer-encoding: chunked\r\n\r\n";
    let Arrival { taken, next, .. } = arrival(input);
    assert_eq!(taken, 71);
    let mut content = content_of(next);
    assert_eq!(
        drained(&mut content, b"5\r\nhello\r\n"),
        (10, b"hello".to_vec())
    );
    assert_eq!(drained(&mut content, b"0\r\n\r\n"), (5, Vec::new()));
    assert!(content.ended());
    assert_eq!(drained(&mut content, b"more data"), (0, Vec::new()));
    let mut whole = content_of(arrival(input).next);
    assert_eq!(
        drained(&mut whole, b"b\r\nhello world\r\n0\r\n\r\n"),
        (21, b"hello world".to_vec())
    );
    assert!(whole.ended());
}

// Ports ureq-proto 0.7.2: server/mod.rs post_small_input, server/test/state_recv_request.rs incomplete_request, cannot_proceed_without_request
/// Verifies: REQ-HTTP-2. Technique: state-transition. Oracle: specification.
#[test]
fn every_beginning_of_a_head_is_waited_for_and_read_once_whole() {
    // State transition: a head not ended keeps the machine Receiving, the
    // one state that reads; nothing follows before a head is read.
    let whole = b"POST /upload HTTP/1.1\r\nhost: test.local\r\n\r\n";
    let mut state = receiving();
    // The third beginning ends no line and holds no carriage return: it is
    // waited on again without a reading.
    for input in [
        &b""[..],
        b"POST /upload",
        b"POST /upload HTTP/1.1",
        b"POST /upload HTTP/1.1\r\n",
        b"POST /upload HTTP/1.1\r\nhost: test.local\r\n",
    ] {
        state = match state.read(input) {
            Ok(Heard::Waiting(state)) => state,
            Ok(Heard::Arrived(arrival)) => panic!("{:?} arrived: {arrival:?}", escaped(input)),
            Err(refused) => panic!("{:?} was refused: {}", escaped(input), said(&refused)),
        };
    }
    let Arrival { request, taken, .. } = arrival_on(state, whole);
    assert_eq!(taken, 43);
    assert_eq!(request.head().method(), "POST");
    let parse = b"GET /path HTTP/1.1\r\nhost: example.com\r\n";
    assert!(matches!(receiving().read(parse), Ok(Heard::Waiting(_))));
}

// Ports ureq-proto 0.7.2: server/mod.rs post_with_short_content_length, post_streaming_too_much, post_with_short_body_input
/// Verifies: REQ-HTTP-8, REQ-HTTP-13. Technique: boundary. Oracle: specification.
#[test]
fn a_length_s_content_takes_its_length_and_no_byte_more() {
    // Boundary: input past the length is the next request's, never taken.
    let head = |length: u64| {
        format!("POST /upload HTTP/1.1\r\nhost: test.local\r\ncontent-length: {length}\r\n\r\n")
    };
    let Arrival { taken, next, .. } = arrival(head(2).as_bytes());
    assert_eq!(taken, 62);
    let mut content = content_of(next);
    assert_eq!(drained(&mut content, b"hello"), (2, b"he".to_vec()));
    assert!(content.ended());
    let mut content = content_of(arrival(head(5).as_bytes()).next);
    assert_eq!(
        drained(&mut content, b"hello world"),
        (5, b"hello".to_vec())
    );
    let Arrival { taken, next, .. } = arrival(head(11).as_bytes());
    assert_eq!(taken, 63);
    let mut content = content_of(next);
    let mut read = Vec::new();
    for (part, length) in [(&b"He"[..], 2), (b"llo ", 4), (b"World", 5)] {
        assert!(!content.ended());
        let (taken, found) = drained(&mut content, part);
        assert_eq!(taken, length);
        read.extend_from_slice(&found);
    }
    assert_eq!(read, b"Hello World");
    assert!(content.ended());
}

// Ports ureq-proto 0.7.2: server/mod.rs non_standard_method_is_ok
/// Verifies: REQ-HTTP-1, REQ-HTTP-3. Technique: partition. Oracle: specification.
#[test]
fn an_extension_method_is_read_and_answered() {
    let input = b"FNORD /page HTTP/1.1\r\nhost: test.local\r\n\r\n";
    let Arrival { request, next, .. } = arrival(input);
    assert_eq!(request.head().method(), "FNORD");
    let (out, responded) = written(answer_of(next), &response(200, &[]), Framing::Empty);
    assert_eq!(text(&out), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    done_of(responded);
}

// Ports ureq-proto 0.7.2: server/mod.rs connect
/// Verifies: REQ-HTTP-5, REQ-HTTP-15, REQ-HTTP-19. Technique: partition, state-transition.
/// Oracle: specification.
#[test]
fn a_2xx_to_connect_is_written_bare_and_makes_the_connection_a_tunnel() {
    // ureq-proto takes `CONNECT example.com`, a target without the port
    // RFC 9110 section 9.3.6 requires; atomos refuses it, and reads the
    // target with its port.
    assert_eq!(
        refusal(b"CONNECT example.com HTTP/1.1\r\nhost: example.com\r\n\r\n"),
        Refused::Hostless(Hostless::Form)
    );
    let input = b"CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\n\r\n";
    let Arrival {
        request,
        taken,
        next,
    } = arrival(input);
    assert_eq!(taken, input.len());
    assert_eq!(request.head().method(), "CONNECT");
    // The port is the target's, kept though it is the connection's
    // scheme's own: the tunnel is opened to the port asked.
    let Target::Authority(authority) = request.target() else {
        panic!("{:?} is no tunnel's target", request.target());
    };
    assert_eq!(
        (authority.to_string(), authority.port()),
        ("example.com:443".to_owned(), Some(443))
    );
    assert_eq!(request.authority(), authority);
    let (out, responded) = written(answer_of(next), &response(200, &[]), Framing::Empty);
    assert_eq!(text(&out), "HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(then(done_of(responded)), Then::Close(Close::Tunnel));
}

// Ports ureq-proto 0.7.2: server/mod.rs connect_send_body_fails
/// Verifies: REQ-HTTP-18, REQ-HTTP-17, REQ-HTTP-9. Technique: partition. Oracle: specification.
#[test]
fn a_connect_with_content_is_refused_and_its_2xx_frames_none() {
    // ureq-proto ignores a CONNECT's Content-Length; atomos refuses a
    // CONNECT that frames content (RFC 9110 section 9.3.6), so that its
    // bytes are never the tunnel's to one party and the request's to
    // another. A length of none is no content; a 2xx frames none.
    for framing in ["content-length: 1024", "transfer-encoding: chunked"] {
        let input = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\n{framing}\r\n\r\n"
        );
        assert_eq!(
            refusal(input.as_bytes()),
            Refused::Unframed(Unframed::Contentless),
            "{framing}"
        );
    }
    assert_eq!(Refused::Unframed(Unframed::Contentless).status(), 400);
    let none =
        b"CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\ncontent-length: 0\r\n\r\n";
    let Arrival { request, next, .. } = arrival(none);
    assert_eq!(request.framing(), Framing::Length(0));
    let mut out = Vec::new();
    assert_eq!(
        answer_of(next)
            .respond(&response(200, &[]), Framing::Length(1024), &mut out)
            .map(|_| ()),
        Err(Invalid::Framing {
            name: "Content-Length"
        })
    );
    assert_eq!(text(&out), "");
}

// Ports ureq-proto 0.7.2: server/amended.rs response_rejects_content_length_with_listed_chunked, server/test/state_provide_response.rs representation_headers_reject_content_length_and_transfer_encoding_together
/// Verifies: REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn a_response_that_frames_itself_twice_is_refused() {
    // A caller states one framing; fields that say another are the
    // machine's own and refused, whatever their values.
    for (request, status) in [(GET, 200), (HEAD, 200), (GET, 304)] {
        for coding in ["gzip, chunked", "chunked, gzip"] {
            let caller = response(
                status,
                &[("Transfer-Encoding", coding), ("Content-Length", "5")],
            );
            let mut out = Vec::new();
            let refused =
                answer_of(arrival(request).next).respond(&caller, Framing::Empty, &mut out);
            assert_eq!(
                refused.map(|_| ()),
                Err(Invalid::Framing {
                    name: "Content-Length"
                }),
                "{status} {coding}"
            );
            assert_eq!(text(&out), "");
        }
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs parse_request, malformed_request
/// Verifies: REQ-HTTP-1, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn a_request_head_is_read_with_the_bytes_it_took_or_refused() {
    let Arrival { request, taken, .. } =
        arrival(b"GET /path HTTP/1.1\r\nhost: example.com\r\n\r\n");
    assert_eq!(taken, 41);
    assert_eq!(request.head().target(), "/path");
    assert_eq!(request.head().method(), "GET");
    assert_eq!(request.head().fields().text("Host"), Some("example.com"));
    assert_eq!(request.authority().to_string(), "example.com");
    let refused = refusal(b"GET /path INVALID/1.1\r\nhost: example.com\r\n\r\n");
    assert_eq!(refused, Refused::Head(Error::RequestLine));
    assert_eq!(refused.status(), 400);
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs proceed_to_send_100, proceed_to_recv_body, proceed_to_provide_response, proceed_to_provide_response_with_zero_length, proceed_to_recv_body_with_get, proceed_to_send_100_with_get_chunked
/// Verifies: REQ-HTTP-18, REQ-HTTP-16. Technique: partition, state-transition.
/// Oracle: specification.
#[test]
fn the_framing_and_the_expectation_choose_the_state_after_a_head() {
    // Partition: no content, content, content expected; the framing alone
    // decides, never the method.
    let head = |method: &str, fields: &str| {
        format!("{method} /path HTTP/1.1\r\nhost: example.com\r\n{fields}\r\n").into_bytes()
    };
    for (method, fields) in [
        ("POST", "content-length: 5\r\nexpect: 100-continue\r\n"),
        (
            "GET",
            "transfer-encoding: chunked\r\nexpect: 100-continue\r\n",
        ),
    ] {
        expecting_of(arrival(&head(method, fields)).next);
    }
    for (method, fields) in [
        ("POST", "content-length: 5\r\n"),
        ("GET", "content-length: 5\r\n"),
    ] {
        content_of(arrival(&head(method, fields)).next);
    }
    for (method, fields) in [("GET", ""), ("POST", "content-length: 0\r\n")] {
        answer_of(arrival(&head(method, fields)).next);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs proceed_to_provide_response_with_head_expect, unframed_request_with_expect_skips_100_continue
/// Verifies: REQ-HTTP-16. Technique: partition. Oracle: specification.
#[test]
fn an_expectation_without_content_is_answered_straight_away() {
    // No content is to come, so no `100 Continue` is owed.
    for input in [
        &b"HEAD /path HTTP/1.1\r\nhost: example.com\r\nexpect: 100-continue\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nhost: example.com\r\nexpect: 100-continue\r\n\r\n",
        b"POST / HTTP/1.1\r\nhost: example.com\r\nexpect: 100-continue\r\ncontent-length: 0\r\n\r\n",
    ] {
        let Arrival { request, next, .. } = arrival(input);
        assert!(!request.expects(), "{:?}", escaped(input));
        answer_of(next);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs duplicate_differing_content_length_is_rejected, content_length_with_sign_is_rejected, content_length_list_with_differing_values_is_rejected, empty_content_length_is_rejected
/// Verifies: REQ-HTTP-8, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn a_length_other_than_one_number_is_refused_with_400() {
    for fields in [
        "content-length: 42\r\ncontent-length: 43\r\n",
        "content-length: +42\r\n",
        "content-length: 42, 43\r\n",
        "content-length:\r\n",
    ] {
        let input = format!("POST /path HTTP/1.1\r\nhost: example.com\r\n{fields}\r\n");
        let refused = refusal(input.as_bytes());
        assert_eq!(refused, Refused::Unframed(Unframed::Length), "{fields}");
        assert_eq!(refused.status(), 400);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs unframed_requests_have_no_body
/// Verifies: REQ-HTTP-8, REQ-HTTP-34, REQ-HTTP-4. Technique: partition, state-transition.
/// Oracle: specification.
#[test]
fn a_request_without_framing_has_no_content_and_the_next_request_follows() {
    // ureq-proto reads HTTP/1.0 and HTTP/1.1 alike here; atomos refuses
    // HTTP/1.0 with 505 (the owner, D-20261226-1648).
    for method in ["POST", "PUT", "PATCH"] {
        let head = format!("{method} / HTTP/1.1\r\nhost: example.com\r\n\r\n");
        let input = format!("{head}GET /next HTTP/1.1\r\nhost: example.com\r\n\r\n");
        let Arrival { taken, next, .. } = arrival(input.as_bytes());
        assert_eq!(taken, head.len());
        let (_, responded) = written(answer_of(next), &response(200, &[]), Framing::Empty);
        let After::Next(receiving) = done_of(responded).next() else {
            panic!("{method}: the connection was not kept");
        };
        let after = arrival_on(receiving, &input.as_bytes()[taken..]);
        assert_eq!(after.request.head().target(), "/next");
        let old = format!("{method} / HTTP/1.0\r\nhost: example.com\r\n\r\n");
        assert_eq!(refusal(old.as_bytes()).status(), 505);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs request_with_non_chunked_transfer_encoding_is_rejected, strict_request_transfer_encoding, unsupported_request_transfer_coding, unsupported_coding_with_quoted_comma, malformed_unsupported_coding_is_bad_header
/// Verifies: REQ-HTTP-8, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn a_coding_other_than_chunked_alone_is_refused_with_400() {
    // ureq-proto tells a coding it does not take from a malformed one;
    // atomos reads one field of `chunked` alone and refuses every other.
    let mut codings = vec![
        "transfer-encoding: gzip\r\n".to_owned(),
        "transfer-encoding: chunked, gzip\r\n".to_owned(),
        "transfer-encoding: chunked\r\ntransfer-encoding: gzip\r\n".to_owned(),
        "transfer-encoding: chunked, chunked\r\n".to_owned(),
        "transfer-encoding: chunked;foo=bar\r\n".to_owned(),
        "transfer-encoding: \r\n".to_owned(),
        "transfer-encoding: ,\r\n".to_owned(),
        "transfer-encoding: \"chunked\"\r\n".to_owned(),
        "transfer-encoding: gzip\r\ntransfer-encoding: chunked\r\n".to_owned(),
        "transfer-encoding: gzip, ChUnKeD\r\n".to_owned(),
        "transfer-encoding: custom; key=\"a,b\", chunked\r\n".to_owned(),
        "transfer-encoding: custom; key=\"a, chunked\", chunked\r\n".to_owned(),
    ];
    for coding in ["gzip@", "gzip;", "gzip; key", "gzip; key=", "gzip garbage"] {
        codings.push(format!("transfer-encoding: {coding}, chunked\r\n"));
    }
    for fields in &codings {
        for method in ["POST", "HEAD"] {
            let input = format!(
                "{method} / HTTP/1.1\r\nhost: example.com\r\n{fields}\r\nGET /next HTTP/1.1\r\nhost: example.com\r\n\r\n"
            );
            let refused = refusal(input.as_bytes());
            assert_eq!(
                refused,
                Refused::Unframed(Unframed::Coding),
                "{method} {fields}"
            );
            assert_eq!(refused.status(), 400);
        }
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs request_with_transfer_encoding_and_content_length_is_rejected, head_and_connect_reject_conflicting_body_headers, transfer_encoding_and_content_length_conflict_even_for_invalid_codings
/// Verifies: REQ-HTTP-8, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn a_coding_beside_a_length_is_refused_whatever_either_says() {
    let mut cases = vec![
        (
            "POST",
            "transfer-encoding: chunked\r\ncontent-length: 5\r\n".to_owned(),
        ),
        (
            "POST",
            "content-length: 5\r\ntransfer-encoding: chunked\r\n".to_owned(),
        ),
        (
            "POST",
            "transfer-encoding: chunked\r\ncontent-length: 0\r\n".to_owned(),
        ),
        (
            "HEAD",
            "transfer-encoding: chunked\r\ncontent-length: 5\r\n".to_owned(),
        ),
        (
            "CONNECT",
            "transfer-encoding: chunked\r\ncontent-length: 5\r\n".to_owned(),
        ),
    ];
    for coding in ["gzip", "gzip, chunked", "chunked, gzip", ""] {
        cases.push((
            "POST",
            format!("transfer-encoding: {coding}\r\ncontent-length: 5\r\n"),
        ));
    }
    for (method, fields) in &cases {
        let input = format!("{method} / HTTP/1.1\r\nhost: example.com\r\n{fields}\r\n");
        let refused = refusal(input.as_bytes());
        assert_eq!(
            refused,
            Refused::Unframed(Unframed::Both),
            "{method} {fields}"
        );
        assert_eq!(refused.status(), 400);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_request.rs chunked_request_transfer_encoding
/// Verifies: REQ-HTTP-8. Technique: partition. Oracle: specification.
#[test]
fn chunked_in_any_case_frames_a_request_and_a_list_around_it_is_refused() {
    // ureq-proto passes over a list's empty elements (RFC 9110 section
    // 5.6.1); atomos reads one field of `chunked` alone and refuses a list.
    for coding in ["chunked", "ChUnKeD"] {
        let input =
            format!("POST / HTTP/1.1\r\nhost: example.com\r\ntransfer-encoding: {coding}\r\n\r\n");
        let Arrival { request, next, .. } = arrival(input.as_bytes());
        assert_eq!(request.framing(), Framing::Chunked);
        content_of(next);
    }
    for fields in [
        "transfer-encoding: chunked,\r\n",
        "transfer-encoding: , chunked\r\n",
        "transfer-encoding: \r\ntransfer-encoding: chunked\r\n",
        "transfer-encoding: chunked ,  , \r\n",
    ] {
        let input = format!("POST / HTTP/1.1\r\nhost: example.com\r\n{fields}\r\n");
        assert_eq!(
            refusal(input.as_bytes()),
            Refused::Unframed(Unframed::Coding),
            "{fields}"
        );
    }
}

// Ports ureq-proto 0.7.2: server/test/state_send_100.rs reject_100_continue, server/test/state_provide_response.rs provide_response_after_reject_100, provide_final_non_error_response_after_reject_100
/// Verifies: REQ-HTTP-16, REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition.
/// Oracle: specification.
#[test]
fn an_expectation_answered_first_closes_after_any_final_answer() {
    // State transition: Expecting -> Answer, the content never let come;
    // whether the client sends it cannot be told, so the connection closes.
    let input = b"POST /path HTTP/1.1\r\nHost: a.test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (status, framing, phrase) in [
        (400, Framing::Empty, "Bad Request"),
        (200, Framing::Length(0), "OK"),
        (302, Framing::Length(0), "Found"),
    ] {
        let answer = expecting_of(arrival(input).next).answer();
        let (out, responded) = written(
            answer,
            &response(status, &[("content-type", "text/plain")]),
            framing,
        );
        assert_eq!(
            text(&out),
            format!(
                "HTTP/1.1 {status} {phrase}\r\ncontent-type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        );
        assert_eq!(then(done_of(responded)), Then::Close(Close::Unread));
    }
    let answer = expecting_of(arrival(input).next).answer();
    let (out, responded) = written(answer, &response(304, &[]), Framing::Length(0));
    assert_eq!(
        text(&out),
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    done_of(responded);
}

// Ports ureq-proto 0.7.2: server/test/state_provide_response.rs error_when_providing_informational_after_reject_100, forbidden_status_body_headers_still_rejected
/// Verifies: REQ-HTTP-9. Technique: partition. Oracle: specification.
#[test]
fn an_interim_status_and_a_204_with_content_are_refused_as_answers() {
    let expect = b"POST /path HTTP/1.1\r\nHost: a.test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    for status in [100, 102, 103] {
        let mut out = Vec::new();
        let answer = expecting_of(arrival(expect).next).answer();
        let refused = answer.respond(&response(status, &[]), Framing::Empty, &mut out);
        assert_eq!(refused.map(|_| ()), Err(Invalid::Status), "{status}");
        assert_eq!(text(&out), "");
    }
    for request in [GET, HEAD] {
        for (status, why) in [
            (100, Invalid::Status),
            (101, Invalid::Status),
            (
                204,
                Invalid::Framing {
                    name: "Content-Length",
                },
            ),
        ] {
            let mut out = Vec::new();
            let refused = answer_of(arrival(request).next).respond(
                &response(status, &[]),
                Framing::Length(1_048_576),
                &mut out,
            );
            assert_eq!(refused.map(|_| ()), Err(why), "{status}");
            assert_eq!(text(&out), "");
        }
    }
}

// Ports ureq-proto 0.7.2: server/test/state_provide_response.rs provide_successful_response, provide_error_response, provide_response_with_content_length, provide_response_with_chunked_encoding
/// Verifies: REQ-HTTP-3, REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn an_answer_is_written_with_its_status_its_fields_and_its_framing() {
    for (status, framing, said, phrase) in [
        (200, Framing::Chunked, "Transfer-Encoding: chunked", "OK"),
        (
            404,
            Framing::Chunked,
            "Transfer-Encoding: chunked",
            "Not Found",
        ),
        (200, Framing::Length(11), "Content-Length: 11", "OK"),
    ] {
        let (out, responded) = written(
            answer_of(arrival(GET).next),
            &response(status, &[("content-type", "text/plain")]),
            framing,
        );
        assert_eq!(
            text(&out),
            format!("HTTP/1.1 {status} {phrase}\r\ncontent-type: text/plain\r\n{said}\r\n\r\n")
        );
        sending_of(responded);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_provide_response.rs provide_response_with_signed_content_length_is_rejected, provide_response_with_content_length_list_is_rejected
/// Verifies: REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn a_length_given_as_a_caller_s_field_is_refused_whatever_its_value() {
    // A length is stated as a framing, a number: one that is no number
    // cannot be stated, and the field is the machine's to write.
    for value in ["+42", "42, 42", "42"] {
        let mut out = Vec::new();
        let refused = answer_of(arrival(GET).next).respond(
            &response(200, &[("content-length", value)]),
            Framing::Empty,
            &mut out,
        );
        assert_eq!(
            refused.map(|_| ()),
            Err(Invalid::Framing {
                name: "Content-Length"
            }),
            "{value}"
        );
    }
}

// Ports ureq-proto 0.7.2: server/test/state_provide_response.rs representation_headers_without_body, server/test/state_send_response.rs proceed_to_cleanup
/// Verifies: REQ-HTTP-9, REQ-HTTP-3. Technique: partition. Oracle: specification.
#[test]
fn head_and_304_write_the_framing_they_speak_of_and_end_the_exchange() {
    for (request, status, phrase) in [(HEAD, 200, "OK"), (GET, 304, "Not Modified")] {
        for (framing, field) in [
            (Framing::Length(1_048_576), "Content-Length: 1048576\r\n"),
            (Framing::Chunked, "Transfer-Encoding: chunked\r\n"),
            (Framing::Length(0), "Content-Length: 0\r\n"),
            (Framing::Empty, ""),
        ] {
            let (out, then) = exchange(request, &response(status, &[]), framing);
            assert_eq!(out, format!("HTTP/1.1 {status} {phrase}\r\n{field}\r\n"));
            assert_eq!(then, Then::Next);
        }
    }
}

// Ports ureq-proto 0.7.2: server/test/state_provide_response.rs zero_length_response_skips_send_body, server/test/state_cleanup.rs reuse_connection
/// Verifies: REQ-HTTP-3, REQ-HTTP-34. Technique: partition, state-transition.
/// Oracle: specification.
#[test]
fn a_zero_length_answer_ends_the_exchange_and_keeps_the_connection() {
    let delete = b"DELETE / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    for (request, status, phrase) in [
        (GET, 200, "OK"),
        (GET, 404, "Not Found"),
        (delete, 200, "OK"),
    ] {
        let (out, then) = exchange(request, &response(status, &[]), Framing::Length(0));
        assert_eq!(
            out,
            format!("HTTP/1.1 {status} {phrase}\r\nContent-Length: 0\r\n\r\n")
        );
        assert_eq!(then, Then::Next);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_send_response.rs write_response, proceed_to_send_body
/// Verifies: REQ-HTTP-3. Technique: state-transition. Oracle: specification.
#[test]
fn an_answer_s_head_is_written_whole_and_its_content_follows() {
    let (out, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Empty,
    );
    assert!(text(&out).starts_with("HTTP/1.1 200 OK\r\n"));
    done_of(responded);
    let (out, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[("content-type", "text/plain")]),
        Framing::Length(5),
    );
    assert!(out.ends_with(b"\r\n\r\n"));
    sending_of(responded);
}

// Ports ureq-proto 0.7.2: server/test/state_recv_body.rs read_chunked_body_in_parts
/// Verifies: REQ-HTTP-11, REQ-HTTP-13. Technique: partition. Oracle: specification.
#[test]
fn chunks_fed_in_parts_are_each_read_in_order() {
    // ureq-proto stops at each chunk's end when asked; atomos's reader stops
    // at each chunk's data, and a driver reads on until nothing is taken.
    let input = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut content = content_of(arrival(input).next);
    for (part, taken, found) in [
        (&b"5\r\nhello\r\n"[..], 10, &b"hello"[..]),
        (b"6\r\n world\r\n", 11, b" world"),
    ] {
        assert_eq!(drained(&mut content, part), (taken, found.to_vec()));
        assert!(!content.ended());
    }
    assert_eq!(drained(&mut content, b"0\r\n\r\n"), (5, Vec::new()));
    assert!(content.ended());
}

// Ports ureq-proto 0.7.2: server/test/state_recv_body.rs proceed_to_provide_response, proceed_before_body_ended, abandon_completed_body_allows_reuse
/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition. Oracle: specification.
#[test]
fn an_answer_after_the_content_keeps_the_connection_and_before_it_closes() {
    // State transition: Content -> Answer, ended or not. ureq-proto panics
    // on an answer before the end; atomos closes the connection after it.
    let input = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 11\r\n\r\n";
    for (part, follows) in [
        (&b"hello world"[..], Then::Next),
        (b"hello", Then::Close(Close::Unread)),
    ] {
        let mut content = content_of(arrival(input).next);
        drained(&mut content, part);
        let (out, responded) = written(content.answer(), &response(200, &[]), Framing::Length(0));
        assert_eq!(
            text(&out).contains("Connection: close"),
            follows != Then::Next
        );
        assert_eq!(then(done_of(responded)), follows);
    }
}

// Ports ureq-proto 0.7.2: server/test/state_recv_body.rs abandon_unread_body
/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: partition. Oracle: specification.
#[test]
fn content_left_unread_closes_the_connection_however_it_is_framed() {
    // Partition: a length or chunks, expected or not, partly read or not.
    for chunked in [false, true] {
        for expect in [false, true] {
            for partial in [false, true] {
                let framing = if chunked {
                    "Transfer-Encoding: chunked\r\n"
                } else {
                    "Content-Length: 5\r\n"
                };
                let expectation = if expect {
                    "Expect: 100-continue\r\n"
                } else {
                    ""
                };
                let input =
                    format!("POST / HTTP/1.1\r\nHost: a.test\r\n{framing}{expectation}\r\n");
                let next = arrival(input.as_bytes()).next;
                let mut content = if expect {
                    expecting_of(next).go_on(&mut Vec::new())
                } else {
                    content_of(next)
                };
                if partial {
                    let part: &[u8] = if chunked { b"5\r\nhe" } else { b"he" };
                    drained(&mut content, part);
                }
                let (out, responded) =
                    written(content.answer(), &response(200, &[]), Framing::Length(0));
                assert!(text(&out).ends_with("Connection: close\r\n\r\n"));
                let done = done_of(responded);
                assert_eq!(done.close(), Some(Close::Unread));
                assert_eq!(then(done), Then::Close(Close::Unread));
            }
        }
    }
}

// Ports ureq-proto 0.7.2: server/test/state_send_body.rs write_response_body, proceed_to_cleanup
/// Verifies: REQ-HTTP-8, REQ-HTTP-34. Technique: state-transition. Oracle: specification.
#[test]
fn a_length_s_content_is_written_as_it_is_and_then_the_exchange_ends() {
    let (_, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Length(13),
    );
    let mut sending = sending_of(responded);
    let mut out = Vec::new();
    sending
        .write(b"Hello, world!", &mut out)
        .expect("the content");
    assert_eq!(out, b"Hello, world!");
    let done = sending
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(out, b"Hello, world!");
    assert_eq!(then(done), Then::Next);
}

// Ports ureq-proto 0.7.2: server/test/state_send_body.rs write_chunked_response_body, chunked_finish_waits_for_output_capacity
/// Verifies: REQ-HTTP-11, REQ-HTTP-13. Technique: syntax. Oracle: specification.
#[test]
fn chunks_are_written_in_lower_case_hexadecimal_and_ended_once() {
    let (_, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Chunked,
    );
    let mut sending = sending_of(responded);
    let mut out = Vec::new();
    sending.write(b"Hello, world!", &mut out).expect("a chunk");
    assert_eq!(out, b"d\r\nHello, world!\r\n");
    out.clear();
    sending.write(b"hi", &mut out).expect("a chunk");
    assert_eq!(out, b"2\r\nhi\r\n");
    out.clear();
    // The end is written by finish alone, which consumes the state: no
    // second end can follow.
    sending
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(out, b"0\r\n\r\n");
}

// Ports ureq-proto 0.7.2: server/test/state_send_body.rs proceed_before_finished_panics, error_writing_after_finished, error_writing_more_than_content_length
/// Verifies: REQ-HTTP-8. Technique: boundary. Oracle: specification.
#[test]
fn a_length_s_content_is_held_to_its_length_both_ways() {
    // Boundary: short of the length, at it, past it. ureq-proto panics on
    // ending short; atomos refuses, and the connection is to close.
    let sending = |length| {
        let (_, responded) = written(
            answer_of(arrival(GET).next),
            &response(200, &[]),
            Framing::Length(length),
        );
        sending_of(responded)
    };
    let mut out = Vec::new();
    assert_eq!(
        sending(100)
            .finish(&Fields::default(), &mut out)
            .map(|_| ()),
        Err(Unwritten::Short { left: 100 })
    );
    let mut whole = sending(13);
    whole
        .write(b"Hello, world!", &mut out)
        .expect("the content");
    assert_eq!(
        whole.write(b"More data", &mut out),
        Err(Unwritten::Excess { length: 13 })
    );
    let mut short = sending(10);
    out.clear();
    assert_eq!(
        short.write(b"Hello, world!", &mut out),
        Err(Unwritten::Excess { length: 10 })
    );
    assert_eq!(text(&out), "");
}

// Ports ureq-proto 0.7.2: server/test/state_cleanup.rs close_due_to_client_connection_close, close_due_to_client_connection_close_capitalized, close_due_to_client_connection_close_in_list
/// Verifies: REQ-HTTP-34, REQ-HTTP-7. Technique: partition. Oracle: specification.
#[test]
fn a_client_s_close_in_any_case_or_list_closes_after_the_answer() {
    for value in ["close", "Close", "keep-alive, close"] {
        let input = format!("GET /path HTTP/1.1\r\nHost: a.test\r\nConnection: {value}\r\n\r\n");
        let (out, then) = exchange(input.as_bytes(), &response(200, &[]), Framing::Length(0));
        assert_eq!(
            out, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "{value}"
        );
        assert_eq!(then, Then::Close(Close::Client), "{value}");
    }
}

// Ports ureq-proto 0.7.2: server/test/state_cleanup.rs close_due_to_server_connection_close, close_due_to_server_connection_close_token
/// Verifies: REQ-HTTP-10, REQ-HTTP-34. Technique: partition. Oracle: specification.
#[test]
fn a_server_closes_by_asking_the_machine_and_never_by_a_field() {
    // ureq-proto reads `Connection: close` off the caller's response;
    // atomos refuses the field and takes the closing from `closing`.
    for value in ["close", "Close", "upgrade, Close"] {
        let mut out = Vec::new();
        let refused = answer_of(arrival(GET).next).respond(
            &response(200, &[("connection", value)]),
            Framing::Length(0),
            &mut out,
        );
        assert_eq!(
            refused.map(|_| ()),
            Err(Invalid::Framing { name: "Connection" }),
            "{value}"
        );
    }
    let (out, responded) = written(
        answer_of(arrival(GET).next).closing(),
        &response(200, &[]),
        Framing::Length(0),
    );
    assert_eq!(
        text(&out),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(then(done_of(responded)), Then::Close(Close::Server));
}

// Ports ureq-proto 0.7.2: server/test/http10.rs http11_without_length_is_still_chunked
/// Verifies: REQ-HTTP-3, REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn an_answer_without_content_says_its_length_and_chunks_only_when_told() {
    // ureq-proto chunks an HTTP/1.1 answer it is told no length of; atomos
    // writes `Content-Length: 0` for no content, and chunks when told to.
    let (out, follows) = exchange(GET, &response(200, &[]), Framing::Empty);
    assert_eq!(out, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(follows, Then::Next);
    let (mut out, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Chunked,
    );
    let mut sending = sending_of(responded);
    sending.write(b"hello", &mut out).expect("a chunk");
    let done = sending
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(
        text(&out),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    );
    assert_eq!(then(done), Then::Next);
}

// --- hyper 1.13.1's rules, a server's side --------------------------------

/// What a server's machine is to make of a head.
#[derive(Debug)]
enum Made {
    /// Refused, answered with the status.
    Refused(u16, Refused),
    /// Read as the reading says.
    Read(Reading),
    /// Waited on for more.
    Waiting,
}

/// What of a head read a row holds the machine to.
#[derive(Debug)]
struct Reading {
    method: &'static str,
    target: &'static str,
    /// The one authority, as `Host` writes it.
    authority: &'static str,
    framing: Framing,
    expects: bool,
    upgrade: bool,
    /// How many bytes of the input follow the head.
    after: usize,
    /// Fields, and the values they are read with.
    fields: &'static [(&'static str, &'static [u8])],
}

/// A head of `method` and `target` read, asking `authority`, without
/// content, expectation or offer, nothing after it.
fn read(method: &'static str, target: &'static str, authority: &'static str) -> Made {
    Made::Read(reading(method, target, authority))
}

/// The reading [`read`] makes, to be changed by a row.
fn reading(method: &'static str, target: &'static str, authority: &'static str) -> Reading {
    Reading {
        method,
        target,
        authority,
        framing: Framing::Empty,
        expects: false,
        upgrade: false,
        after: 0,
        fields: &[],
    }
}

/// A head refused as no head, answered with `status`.
fn unread(status: u16, error: Error) -> Made {
    Made::Refused(status, Refused::Head(error))
}

/// A head whose framing is refused with 400.
fn unframed(why: Unframed) -> Made {
    Made::Refused(400, Refused::Unframed(why))
}

/// A head whose authority is refused with 400.
fn hostless(why: Hostless) -> Made {
    Made::Refused(400, Refused::Hostless(why))
}

/// Each row's head read by a first exchange and held to the row, a failure
/// named by the row's rule.
fn judged(rows: &[(&str, Vec<u8>, Made)]) {
    for (rule, input, made) in rows {
        match (made, receiving().read(input)) {
            (Made::Refused(status, why), Err(refused)) => {
                assert_eq!(refused, *why, "{rule}: {}", said(&refused));
                assert_eq!(refused.status(), *status, "{rule}");
            }
            (Made::Waiting, Ok(Heard::Waiting(_))) => {}
            (Made::Read(reading), Ok(Heard::Arrived(arrival))) => {
                let request = &arrival.request;
                assert_eq!(
                    (
                        request.head().method(),
                        request.head().target(),
                        request.authority().to_string().as_str(),
                        request.framing(),
                        request.expects(),
                        request.upgrade(),
                        input.len() - arrival.taken,
                    ),
                    (
                        reading.method,
                        reading.target,
                        reading.authority,
                        reading.framing,
                        reading.expects,
                        reading.upgrade,
                        reading.after,
                    ),
                    "{rule}"
                );
                for (name, value) in reading.fields {
                    assert_eq!(request.head().fields().get(name), Some(*value), "{rule}");
                }
            }
            (made, Err(refused)) => panic!(
                "{rule}: refused with {} where {made:?} was due: {}",
                refused.status(),
                said(&refused)
            ),
            (made, Ok(heard)) => panic!("{rule}: {heard:?} where {made:?} was due"),
        }
    }
}

/// Verifies: REQ-HTTP-1, REQ-HTTP-17. Technique: syntax, partition.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_line_rules_are_held_strictly_by_the_server() {
    // H-01 to H-07: where hyper skips empty lines without end and takes a
    // line feed alone, atomos passes over one empty line and refuses both.
    judged(&[
        (
            "H-01",
            b"\r\n\n\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::BareLineFeed { line: 2 }),
        ),
        (
            "H-01",
            b"\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            read("GET", "/", "a.test"),
        ),
        (
            "H-01",
            b"\r\n\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::RequestLine),
        ),
        (
            "H-01",
            b"\rGET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::BareCarriageReturn { line: 1 }),
        ),
        (
            "H-02",
            b"GET / HTTP/1.1\nHost: a.test\n\n".to_vec(),
            unread(400, Error::BareLineFeed { line: 1 }),
        ),
        (
            "H-03",
            b"GET / HTTP/1.1\rX\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::BareCarriageReturn { line: 1 }),
        ),
        (
            "H-03",
            b"GET / HTTP/1.1\r\nHost: a.test\rX\r\n\r\n".to_vec(),
            unread(400, Error::BareCarriageReturn { line: 2 }),
        ),
        (
            "H-04",
            b"G@T / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Method),
        ),
        (
            "H-04",
            b" / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Method),
        ),
        (
            "H-05",
            b"get / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            read("get", "/", "a.test"),
        ),
        (
            "H-06",
            b"GET  / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::RequestLine),
        ),
        (
            "H-06",
            b"GET  HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Target),
        ),
        (
            "H-07",
            b"GET /a\x7fb HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Target),
        ),
    ]);
}

/// Verifies: REQ-HTTP-4, REQ-HTTP-5, REQ-HTTP-17. Technique: syntax, partition.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_target_and_version_rules_are_held_strictly_by_the_server() {
    // H-08 to H-13. A target holds the characters a URI holds
    // (`src/grammar.rs`, RFC 3986 section 2): `<`, `"`, `{`, `}` and `|` are
    // refused, where hyper refuses `<`, `>` and `` ` `` alone (H-08); a
    // byte past ASCII and a fragment are refused too, where hyper takes and
    // cuts them.
    let long = format!(
        "GET /{} HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "a".repeat(65_534)
    );
    judged(&[
        (
            "H-08",
            b"GET /a<b HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Target),
        ),
        (
            "H-08",
            b"GET a/b HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            hostless(Hostless::Form),
        ),
        (
            "H-09",
            b"GET /\"{}| HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Target),
        ),
        (
            "H-09",
            b"GET /a-b._~!$&'()*+,;=:@%20?c/d HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            read("GET", "/a-b._~!$&'()*+,;=:@%20?c/d", "a.test"),
        ),
        (
            "H-09",
            b"GET /\xc3\xa4 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Target),
        ),
        (
            "H-10",
            b"GET /a#b HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::Target),
        ),
        (
            "H-11",
            long.into_bytes(),
            Made::Refused(414, Refused::Line { most: 8192 }),
        ),
        (
            "H-12",
            b"GET / HTTP/1.2\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(505, Error::Version),
        ),
        (
            "H-12",
            b"GET / HTTP/1.0\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(505, Error::Version),
        ),
        (
            "H-12",
            b"GET / http/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            unread(400, Error::RequestLine),
        ),
        (
            "H-13",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
            unread(505, Error::Version),
        ),
    ]);
}

/// Verifies: REQ-HTTP-1, REQ-HTTP-7. Technique: syntax, partition.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_field_rules_are_held_strictly_by_the_server() {
    // H-19 to H-26: a field's name a token directly before its colon, no
    // field folded, a value text -- obs-text among it, read as opaque.
    judged(&[
        (
            "H-19",
            b"GET / HTTP/1.1\r\nHost: a.test\r\n:x\r\n\r\n".to_vec(),
            unread(400, Error::FieldName { line: 3 }),
        ),
        (
            "H-20",
            b"GET / HTTP/1.1\r\nHost : a.test\r\n\r\n".to_vec(),
            unread(400, Error::FieldName { line: 2 }),
        ),
        (
            "H-22",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nA: b\r\n c\r\n\r\n".to_vec(),
            unread(400, Error::Folded { line: 4 }),
        ),
        (
            "H-24",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nA: b\x00c\r\n\r\n".to_vec(),
            unread(400, Error::FieldValue { line: 3 }),
        ),
        (
            "H-25",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nA: \xff\r\n\r\n".to_vec(),
            Made::Read(Reading {
                fields: &[("A", b"\xff")],
                ..reading("GET", "/", "a.test")
            }),
        ),
        (
            "H-26",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nA:\t b \t\r\nB:\r\n\r\n".to_vec(),
            Made::Read(Reading {
                fields: &[("A", b"b"), ("B", b"")],
                ..reading("GET", "/", "a.test")
            }),
        ),
    ]);
}

/// Verifies: REQ-HTTP-2, REQ-HTTP-14, REQ-HTTP-17. Technique: boundary.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_limits_are_held_by_the_server_with_431_and_an_empty_line_waited_on() {
    // H-27 to H-31, at the tests' limits: 100 fields, a line of 8 KiB, a
    // head of 64 KiB.
    let start = "GET / HTTP/1.1\r\nHost: a.test\r\n";
    let line = format!("X: {}\r\n", "a".repeat(7997));
    judged(&[
        (
            "H-27",
            format!("{start}{}\r\n", "X: 1\r\n".repeat(100)).into_bytes(),
            unread(431, Error::Crowded { most: 100 }),
        ),
        (
            "H-28",
            format!("{start}{}: b\r\n\r\n", "A".repeat(65_536)).into_bytes(),
            unread(
                431,
                Error::Long {
                    line: 3,
                    most: 8192,
                },
            ),
        ),
        (
            "H-29",
            format!("{start}{}\r\n", line.repeat(9)).into_bytes(),
            unread(431, Error::Large { most: 65_536 }),
        ),
        (
            "H-30",
            format!("{start}{}X: {}", line.repeat(8), "a".repeat(1500)).into_bytes(),
            unread(431, Error::Large { most: 65_536 }),
        ),
        ("H-31", b"\r\n".to_vec(), Made::Waiting),
    ]);
}

/// Verifies: REQ-HTTP-8, REQ-HTTP-14, REQ-HTTP-17. Technique: partition, boundary.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_length_rules_are_held_strictly_by_the_server() {
    // H-32 to H-38: one field of one number; a list of equal lengths and
    // equal fields refused as well; a length above the reader's limit 413.
    let posted =
        |fields: &str| format!("POST / HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").into_bytes();
    let mut rows = vec![
        (
            "H-32",
            b"POST / HTTP/1.1\r\nHost: a.test\r\n\r\nxyz".to_vec(),
            Made::Read(Reading {
                after: 3,
                ..reading("POST", "/", "a.test")
            }),
        ),
        (
            "H-34",
            posted("Content-Length: 5, 5\r\n"),
            unframed(Unframed::Length),
        ),
        (
            "H-35",
            posted("Content-Length: 18446744073709551616\r\n"),
            unframed(Unframed::Length),
        ),
        (
            "H-36",
            posted("Content-Length: 18446744073709551614\r\n"),
            Made::Refused(
                413,
                Refused::Unframed(Unframed::Large {
                    length: u64::MAX - 1,
                    most: 1 << 20,
                }),
            ),
        ),
        (
            "H-37",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0005\r\n\r\nhello".to_vec(),
            Made::Read(Reading {
                framing: Framing::Length(5),
                after: 5,
                ..reading("POST", "/", "a.test")
            }),
        ),
        (
            "H-38",
            posted("Content-Length: 1\r\nContent-Length: 2\r\n"),
            unframed(Unframed::Length),
        ),
        (
            "H-38",
            posted("Content-Length: 1\r\nContent-Length: 1\r\n"),
            unframed(Unframed::Length),
        ),
    ];
    for value in ["+5", "-5", "5 5", "5, 5", ""] {
        rows.push((
            "H-33",
            posted(&format!("Content-Length: {value}\r\n")),
            unframed(Unframed::Length),
        ));
    }
    judged(&rows);
}

/// Verifies: REQ-HTTP-8, REQ-HTTP-4, REQ-HTTP-17. Technique: partition.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_coding_rules_are_held_strictly_by_the_server() {
    // H-39 to H-44: one field of `chunked` alone, never beside a length,
    // whatever the order; HTTP/1.0 refused with 505 before its fields.
    let posted =
        |fields: &str| format!("POST / HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").into_bytes();
    judged(&[
        (
            "H-39",
            b"POST / HTTP/1.0\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            unread(505, Error::Version),
        ),
        (
            "H-40",
            posted("Transfer-Encoding: chunked, gzip\r\n"),
            unframed(Unframed::Coding),
        ),
        (
            "H-41",
            posted("Transfer-Encoding: chunked, chunked\r\n"),
            unframed(Unframed::Coding),
        ),
        (
            "H-42",
            posted("Transfer-Encoding: foo, chunked\r\n"),
            unframed(Unframed::Coding),
        ),
        (
            "H-43",
            posted("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n"),
            unframed(Unframed::Both),
        ),
        (
            "H-44",
            posted("Content-Length: x\r\nTransfer-Encoding: chunked\r\n"),
            unframed(Unframed::Both),
        ),
        (
            "H-44",
            posted("Transfer-Encoding: chunked\r\nContent-Length: x\r\n"),
            unframed(Unframed::Both),
        ),
    ]);
}

/// Verifies: REQ-HTTP-16, REQ-HTTP-17, REQ-HTTP-19. Technique: partition.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_expectation_and_upgrade_rules_are_held_strictly_by_the_server() {
    // H-46 to H-50: `100-continue` in any case, once; any other
    // expectation 417; an offer to switch only with `Connection: upgrade`.
    let posted =
        |fields: &str| format!("POST / HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").into_bytes();
    judged(&[
        (
            "H-46",
            posted("Expect: 100-Continue\r\nContent-Length: 1\r\n"),
            Made::Read(Reading {
                framing: Framing::Length(1),
                expects: true,
                ..reading("POST", "/", "a.test")
            }),
        ),
        (
            "H-46",
            posted("Expect: 100-continue\r\nExpect: 100-continue\r\nContent-Length: 1\r\n"),
            Made::Refused(417, Refused::Expectation),
        ),
        (
            "H-47",
            posted("Expect: foo\r\n"),
            Made::Refused(417, Refused::Expectation),
        ),
        (
            "H-48",
            b"POST / HTTP/1.0\r\nHost: a.test\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n"
                .to_vec(),
            unread(505, Error::Version),
        ),
        (
            "H-49",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
                .to_vec(),
            Made::Read(Reading {
                upgrade: true,
                ..reading("GET", "/", "a.test")
            }),
        ),
        (
            "H-49",
            CONNECT.to_vec(),
            read("CONNECT", "a.test:8443", "a.test:8443"),
        ),
        (
            "H-50",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n".to_vec(),
            read("GET", "/", "a.test"),
        ),
    ]);
}

/// Verifies: REQ-HTTP-15, REQ-HTTP-5. Technique: partition. Oracle: specification (hyper's table).
#[test]
fn hyper_s_host_and_form_rules_are_held_strictly_by_the_server() {
    // H-51 and H-52: where hyper checks no Host and ties no target's form
    // to its method, atomos refuses with 400.
    judged(&[
        (
            "H-51",
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            hostless(Hostless::Missing),
        ),
        (
            "H-51",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: a.test\r\n\r\n".to_vec(),
            hostless(Hostless::Repeated),
        ),
        (
            "H-51",
            b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n".to_vec(),
            hostless(Hostless::Malformed(atomos_uri::Error {
                fault: atomos_uri::Fault::LabelByte(b' '),
                offset: 1,
            })),
        ),
        (
            "H-51",
            b"GET https://b.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            read("GET", "https://b.test/x", "b.test"),
        ),
        (
            "H-52",
            b"GET * HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            hostless(Hostless::Form),
        ),
        (
            "H-52",
            b"GET a.example:80 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            hostless(Hostless::Form),
        ),
        (
            "H-52",
            b"CONNECT / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            hostless(Hostless::Form),
        ),
    ]);
}

/// What a server's machine is to write for an answer -- the bytes and what
/// follows them -- or why it refuses to.
type Answered = Result<(&'static str, Then), Invalid>;

/// A row of answers: its rule, the request, the response, its framing,
/// its content, and what the machine is to write.
type AnswerRow<'row> = (
    &'row str,
    &'row [u8],
    Response,
    Framing,
    &'row [u8],
    Answered,
);

/// Each row's request read, answered with the row's response framed as its
/// framing says, its content written whole, and held to the row.
fn answered_as(rows: &[AnswerRow<'_>]) {
    for (rule, request, response, framing, content, answered) in rows {
        let mut out = Vec::new();
        let got = answer_of(arrival(request).next)
            .respond(response, *framing, &mut out)
            .map(|responded| match responded {
                Responded::Done(done) => then(done),
                Responded::Sending(mut sending) => {
                    sending
                        .write(content, &mut out)
                        .expect("content within its length");
                    then(
                        sending
                            .finish(&Fields::default(), &mut out)
                            .expect("content to its length"),
                    )
                }
            });
        assert_eq!(
            got.map(|follows| (text(&out), follows)),
            (*answered).map(|(bytes, follows)| (bytes.to_owned(), follows)),
            "{rule}"
        );
    }
}

/// A caller's length refused, as the machine's own field.
const LENGTH: Invalid = Invalid::Framing {
    name: "Content-Length",
};

/// Verifies: REQ-HTTP-9, REQ-HTTP-19. Technique: partition. Oracle: specification (hyper's table).
#[test]
fn hyper_s_rules_for_an_interim_a_tunnel_and_a_204_are_held_by_the_server() {
    // H-80 to H-82: an interim status is no answer; a tunnel's 2xx and a
    // 204 frame nothing, a HEAD's answer its length.
    answered_as(&[
        (
            "H-80",
            GET,
            response(103, &[]),
            Framing::Empty,
            b"",
            Err(Invalid::Status),
        ),
        (
            "H-81",
            CONNECT,
            response(200, &[("Content-Length", "0")]),
            Framing::Empty,
            b"",
            Err(LENGTH),
        ),
        (
            "H-81",
            CONNECT,
            response(200, &[]),
            Framing::Length(0),
            b"",
            Err(LENGTH),
        ),
        (
            "H-81",
            CONNECT,
            response(200, &[]),
            Framing::Empty,
            b"",
            Ok(("HTTP/1.1 200 OK\r\n\r\n", Then::Close(Close::Tunnel))),
        ),
        (
            "H-81",
            CONNECT,
            response(407, &[]),
            Framing::Empty,
            b"",
            Ok((
                "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                Then::Next,
            )),
        ),
        (
            "H-82",
            GET,
            response(204, &[]),
            Framing::Length(5),
            b"",
            Err(LENGTH),
        ),
        (
            "H-82",
            GET,
            response(204, &[]),
            Framing::Empty,
            b"",
            Ok(("HTTP/1.1 204 No Content\r\n\r\n", Then::Next)),
        ),
        (
            "H-82",
            HEAD,
            response(200, &[]),
            Framing::Length(5),
            b"",
            Ok(("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", Then::Next)),
        ),
        (
            "H-82",
            GET,
            response(304, &[]),
            Framing::Empty,
            b"",
            Ok(("HTTP/1.1 304 Not Modified\r\n\r\n", Then::Next)),
        ),
    ]);
}

/// Verifies: REQ-HTTP-10, REQ-HTTP-3. Technique: partition. Oracle: specification (hyper's table).
#[test]
fn hyper_s_rules_for_a_caller_s_framing_are_held_by_the_server() {
    // H-83 to H-88: a caller states the framing and never writes its
    // field; no content is said with `Content-Length: 0`, never left to
    // the close.
    answered_as(&[
        (
            "H-83",
            GET,
            response(204, &[("Content-Length", "5")]),
            Framing::Empty,
            b"",
            Err(LENGTH),
        ),
        (
            "H-84",
            GET,
            response(200, &[("content-length", "x")]),
            Framing::Empty,
            b"",
            Err(LENGTH),
        ),
        (
            "H-85",
            GET,
            response(200, &[]),
            Framing::Empty,
            b"",
            Ok(("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", Then::Next)),
        ),
        (
            "H-86",
            GET,
            response(
                200,
                &[("Content-Length", "3"), ("Transfer-Encoding", "chunked")],
            ),
            Framing::Empty,
            b"",
            Err(LENGTH),
        ),
        (
            "H-87",
            GET,
            response(200, &[("Transfer-Encoding", "gzip")]),
            Framing::Chunked,
            b"",
            Err(Invalid::Framing {
                name: "Transfer-Encoding",
            }),
        ),
        (
            "H-88",
            GET,
            response(200, &[]),
            Framing::Chunked,
            b"hello",
            Ok((
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                Then::Next,
            )),
        ),
    ]);
}

/// Verifies: REQ-HTTP-34, REQ-HTTP-10, REQ-HTTP-3. Technique: partition.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_rules_for_the_connection_and_the_status_line_are_held_by_the_server() {
    // H-45, H-89, H-90 and H-95: a client's close sticks and is answered
    // with `Connection: close`, which a caller never writes itself; a
    // status no phrase names is written with an empty one.
    let both =
        b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n";
    let closed = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    answered_as(&[
        (
            "H-45",
            both,
            response(200, &[]),
            Framing::Empty,
            b"",
            Ok((closed, Then::Close(Close::Client))),
        ),
        (
            "H-89",
            CLOSING,
            response(200, &[]),
            Framing::Empty,
            b"",
            Ok((closed, Then::Close(Close::Client))),
        ),
        (
            "H-90",
            GET,
            response(200, &[("Connection", "close")]),
            Framing::Empty,
            b"",
            Err(Invalid::Framing { name: "Connection" }),
        ),
        (
            "H-95",
            GET,
            response(299, &[]),
            Framing::Empty,
            b"",
            Ok(("HTTP/1.1 299 \r\nContent-Length: 0\r\n\r\n", Then::Next)),
        ),
    ]);
}

/// A row of contents: its rule, the framing, the writes, the trailers, and
/// the content the machine is to write after the head, or why it refuses.
type ContentRow<'row> = (
    &'row str,
    Framing,
    &'row [&'row [u8]],
    &'row Fields,
    Result<&'row str, Unwritten>,
);

/// Verifies: REQ-HTTP-12, REQ-HTTP-13. Technique: partition, boundary.
/// Oracle: specification (hyper's table).
#[test]
fn hyper_s_rules_for_an_answer_s_content_are_held_by_the_server() {
    // H-91, H-93 and H-94: trailers written as given, sizes in lower-case
    // hexadecimal, a length held both ways where hyper cuts an excess.
    let expires = Fields::default()
        .with("Expires", "never")
        .expect("a trailer");
    let none = Fields::default();
    let rows: [ContentRow<'_>; 5] = [
        (
            "H-91",
            Framing::Chunked,
            &[b"hello"],
            &expires,
            Ok("5\r\nhello\r\n0\r\nExpires: never\r\n\r\n"),
        ),
        (
            "H-93",
            Framing::Chunked,
            &[b"0123456789"],
            &none,
            Ok("a\r\n0123456789\r\n0\r\n\r\n"),
        ),
        (
            "H-94",
            Framing::Length(3),
            &[b"hello"],
            &none,
            Err(Unwritten::Excess { length: 3 }),
        ),
        (
            "H-94",
            Framing::Length(5),
            &[b"hel"],
            &none,
            Err(Unwritten::Short { left: 2 }),
        ),
        (
            "H-94",
            Framing::Length(5),
            &[b"hel", b"lo"],
            &none,
            Ok("hello"),
        ),
    ];
    for (rule, framing, data, trailers, expected) in rows {
        let (_, responded) = written(answer_of(arrival(GET).next), &response(200, &[]), framing);
        let mut sending = sending_of(responded);
        let mut out = Vec::new();
        let result = data
            .iter()
            .try_for_each(|data| sending.write(data, &mut out))
            .and_then(|()| sending.finish(trailers, &mut out).map(|_| ()));
        assert_eq!(
            result.map(|()| text(&out)),
            expected.map(str::to_owned),
            "{rule}"
        );
    }
}

// --- atomos's own rules of the machine ------------------------------------

/// Verifies: REQ-HTTP-15, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn a_host_missing_repeated_or_naming_a_user_is_refused_with_400() {
    // Partition of RFC 9112 section 3.2's Host, the absolute form needing
    // one as well, and of RFC 9110 section 4.2.4's user information.
    for (input, why) in [
        (&b"GET / HTTP/1.1\r\n\r\n"[..], Hostless::Missing),
        (b"GET https://a.test/ HTTP/1.1\r\n\r\n", Hostless::Missing),
        (
            b"GET / HTTP/1.1\r\nHost: a.test\r\nhost: b.test\r\n\r\n",
            Hostless::Repeated,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: user@a.test\r\n\r\n",
            Hostless::Userinfo,
        ),
        (
            b"GET https://u@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            Hostless::Userinfo,
        ),
    ] {
        let refused = refusal(input);
        assert_eq!(refused, Refused::Hostless(why), "{:?}", escaped(input));
        assert_eq!(refused.status(), 400);
        assert_eq!(
            refused.answer(),
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }
}

/// Verifies: REQ-HTTP-15. Technique: partition. Oracle: specification.
#[test]
fn the_absolute_form_s_authority_wins_over_host_and_both_are_canonical() {
    // Equivalence classes of one authority: case, a trailing dot, the
    // scheme's own port -- the target's scheme for the absolute form.
    let input = b"GET https://Example.TEST.:443/a?b HTTP/1.1\r\nHost: other.test\r\n\r\n";
    let Arrival { request, .. } = arrival(input);
    assert_eq!(request.authority().to_string(), "example.test");
    let Target::Absolute {
        scheme,
        authority,
        path,
    } = request.target()
    else {
        panic!("{:?} is no absolute form", request.target());
    };
    assert_eq!(*scheme, Scheme::Https);
    assert_eq!(authority, request.authority());
    assert_eq!(&request.head().target()[*path..], "/a?b");
    for (input, canonical) in [
        (
            &b"GET http://a.test:443/ HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
            "a.test:443",
        ),
        (
            b"GET /x HTTP/1.1\r\nHost: Other.TEST.:443\r\n\r\n",
            "other.test",
        ),
        (
            b"GET /x HTTP/1.1\r\nHost: a.test:8443\r\n\r\n",
            "a.test:8443",
        ),
        (
            b"GET /x HTTP/1.1\r\nHost: [2001:DB8:0::1]:443\r\n\r\n",
            "[2001:db8::1]",
        ),
    ] {
        let Arrival { request, .. } = arrival(input);
        assert_eq!(
            request.authority().to_string(),
            canonical,
            "{:?}",
            escaped(input)
        );
    }
    assert_eq!(arrival(GET).request.target(), &Target::Origin);
}

/// Verifies: REQ-HTTP-5, REQ-HTTP-15. Technique: partition. Oracle: specification.
#[test]
fn connect_takes_the_authority_form_with_its_port_and_nothing_else_does() {
    // Partition of RFC 9110 section 9.3.6's `host:port` against the other
    // forms and against a port left out.
    let Arrival { request, .. } = arrival(CONNECT);
    assert_eq!(
        request.target(),
        &Target::Authority(Authority::read(b"a.test:8443", Scheme::Https).expect("an authority"))
    );
    assert_eq!(request.authority().port(), Some(8443));
    for (target, why) in [
        ("a.test", Hostless::Form),
        ("a.test:", Hostless::Form),
        ("/a.test:443", Hostless::Form),
        (
            "http://a.test:443/",
            Hostless::Malformed(atomos_uri::Error {
                fault: atomos_uri::Fault::Port("//a.test:443/".to_owned()),
                offset: 5,
            }),
        ),
        ("u@a.test:443", Hostless::Userinfo),
    ] {
        let input = format!("CONNECT {target} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        assert_eq!(
            refusal(input.as_bytes()),
            Refused::Hostless(why),
            "{target}"
        );
    }
    assert_eq!(
        refusal(b"GET a.test:443 HTTP/1.1\r\nHost: a.test\r\n\r\n"),
        Refused::Hostless(Hostless::Form)
    );
}

/// Verifies: REQ-HTTP-5, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn the_asterisk_is_taken_with_options_alone_and_a_fragment_never() {
    let Arrival { request, next, .. } = arrival(b"OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n");
    assert_eq!(request.target(), &Target::Asterisk);
    assert_eq!(request.authority().to_string(), "a.test");
    answer_of(next);
    for input in [
        &b"GET * HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
        b"DELETE * HTTP/1.1\r\nHost: a.test\r\n\r\n",
    ] {
        let refused = refusal(input);
        assert_eq!(
            refused,
            Refused::Hostless(Hostless::Form),
            "{:?}",
            escaped(input)
        );
        assert_eq!(refused.status(), 400);
    }
    // A fragment is no request target's: refused as the line is read.
    for input in [
        &b"GET /a#b HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
        b"GET https://a.test/a#b HTTP/1.1\r\nHost: a.test\r\n\r\n",
        b"OPTIONS *#x HTTP/1.1\r\nHost: a.test\r\n\r\n",
    ] {
        assert_eq!(
            refusal(input),
            Refused::Head(Error::Target),
            "{:?}",
            escaped(input)
        );
    }
}

/// Verifies: REQ-HTTP-16, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn an_expectation_other_than_100_continue_is_refused_with_417() {
    // Partition: another expectation, one listed beside 100-continue, two
    // fields; with content and without.
    for fields in [
        "Expect: foo\r\nContent-Length: 1\r\n",
        "Expect: foo\r\n",
        "Expect: 100-continue, foo\r\nContent-Length: 1\r\n",
        "Expect: 100-continue\r\nexpect: 100-continue\r\nContent-Length: 1\r\n",
    ] {
        let input = format!("POST / HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n");
        let refused = refusal(input.as_bytes());
        assert_eq!(refused, Refused::Expectation, "{fields}");
        assert_eq!(refused.status(), 417);
        assert_eq!(
            refused.answer(),
            b"HTTP/1.1 417 Expectation Failed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }
}

/// Verifies: REQ-HTTP-16. Technique: state-transition. Oracle: specification.
#[test]
fn going_on_writes_exactly_100_continue_after_what_the_driver_holds() {
    let input =
        b"PUT / HTTP/1.1\r\nHost: a.test\r\nExpect: 100-CONTINUE\r\nContent-Length: 3\r\n\r\nabc";
    let Arrival {
        request,
        taken,
        next,
    } = arrival(input);
    assert!(request.expects());
    let mut out = b"held".to_vec();
    let mut content = expecting_of(next).go_on(&mut out);
    assert_eq!(out, b"heldHTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(drained(&mut content, &input[taken..]), (3, b"abc".to_vec()));
    let (out, responded) = written(content.answer(), &response(201, &[]), Framing::Empty);
    assert_eq!(
        text(&out),
        "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"
    );
    assert_eq!(then(done_of(responded)), Then::Next);
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition. Oracle: specification.
#[test]
fn an_early_answer_reads_the_rest_off_and_keeps_the_connection() {
    // State transition: Content -> Answer -> Done -> Discarding ->
    // Receiving, the rest read off in two parts.
    let input = b"POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: 11\r\n\r\nHello WorldGET /next HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let Arrival { taken, next, .. } = arrival(input);
    let mut content = content_of(next);
    let piece = content.read(&input[taken..taken + 2]).expect("a part");
    let at = taken + piece.taken;
    let (out, responded) = written(content.answer_early(), &response(413, &[]), Framing::Empty);
    assert_eq!(
        text(&out),
        "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n"
    );
    let done = done_of(responded);
    assert_eq!(done.close(), None);
    let After::Discarding(discarding) = done.next() else {
        panic!("the rest is not read off");
    };
    let Ok(Discarded::More {
        discarding,
        taken: part,
    }) = discarding.read(&input[at..at + 3])
    else {
        panic!("a part of the rest was not taken");
    };
    assert_eq!(part, 3);
    let Ok(Discarded::Ended {
        receiving,
        taken: rest,
    }) = discarding.read(&input[at + 3..])
    else {
        panic!("the rest did not end");
    };
    assert_eq!(rest, 6);
    let after = arrival_on(receiving, &input[at + 9..]);
    assert_eq!(after.request.head().target(), "/next");
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-11. Technique: partition. Oracle: specification.
#[test]
fn an_early_answer_s_chunks_are_read_off_whole_or_refused() {
    let chunked = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    let discarding = || {
        let content = content_of(arrival(chunked).next);
        let (_, responded) = written(content.answer_early(), &response(200, &[]), Framing::Empty);
        let After::Discarding(discarding) = done_of(responded).next() else {
            panic!("the rest is not read off");
        };
        discarding
    };
    let Ok(Discarded::Ended { taken, .. }) =
        discarding().read(b"5\r\nhello\r\n0\r\n\r\nGET / HTTP/1.1\r\n")
    else {
        panic!("the chunks did not end");
    };
    assert_eq!(taken, 15);
    let Ok(Discarded::More { taken, .. }) = discarding().read(b"5\r\nhe") else {
        panic!("a beginning was not waited on");
    };
    assert_eq!(taken, 5);
    assert_eq!(
        discarding().read(b"x\r\n").map(|_| ()),
        Err(Malformed::ChunkLine)
    );
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition. Oracle: specification.
#[test]
fn an_early_answer_after_the_end_or_to_a_closing_client_reads_nothing_off() {
    let input = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\nhi";
    let Arrival { taken, next, .. } = arrival(input);
    let mut content = content_of(next);
    drained(&mut content, &input[taken..]);
    let (_, responded) = written(content.answer_early(), &response(200, &[]), Framing::Empty);
    assert_eq!(then(done_of(responded)), Then::Next);
    let closing =
        b"POST / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nContent-Length: 2\r\n\r\n";
    let content = content_of(arrival(closing).next);
    let (out, responded) = written(content.answer_early(), &response(200, &[]), Framing::Empty);
    assert!(text(&out).ends_with("Connection: close\r\n\r\n"));
    assert_eq!(then(done_of(responded)), Then::Close(Close::Client));
}

/// Verifies: REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn every_refusal_is_answered_with_its_status_and_a_close() {
    // Partition of Refused::status's arms, each answer's bytes exact.
    for (refused, status, phrase) in [
        (
            Refused::Head(Error::Version),
            505,
            "HTTP Version Not Supported",
        ),
        (Refused::Line { most: 8 }, 414, "URI Too Long"),
        (
            Refused::Head(Error::Long { line: 2, most: 8 }),
            431,
            "Request Header Fields Too Large",
        ),
        (
            Refused::Head(Error::Large { most: 8 }),
            431,
            "Request Header Fields Too Large",
        ),
        (
            Refused::Head(Error::Crowded { most: 1 }),
            431,
            "Request Header Fields Too Large",
        ),
        (
            Refused::Content(Malformed::Trailers(Error::Large { most: 8 })),
            431,
            "Request Header Fields Too Large",
        ),
        (
            Refused::Content(Malformed::Trailers(Error::Long { line: 1, most: 8 })),
            431,
            "Request Header Fields Too Large",
        ),
        (
            Refused::Content(Malformed::Trailers(Error::Crowded { most: 1 })),
            431,
            "Request Header Fields Too Large",
        ),
        (
            Refused::Content(Malformed::Trailers(Error::FieldLine { line: 1 })),
            400,
            "Bad Request",
        ),
        (Refused::Head(Error::RequestLine), 400, "Bad Request"),
        (
            Refused::Unframed(Unframed::Large { length: 2, most: 1 }),
            413,
            "Content Too Large",
        ),
        (Refused::Unframed(Unframed::Both), 400, "Bad Request"),
        (Refused::Hostless(Hostless::Missing), 400, "Bad Request"),
        (Refused::Expectation, 417, "Expectation Failed"),
        (
            Refused::Content(Malformed::Long { most: 1 }),
            413,
            "Content Too Large",
        ),
        (
            Refused::Content(Malformed::Extensions { most: 1 }),
            413,
            "Content Too Large",
        ),
        (Refused::Content(Malformed::ChunkLine), 400, "Bad Request"),
    ] {
        assert_eq!(refused.status(), status, "{}", said(&refused));
        assert_eq!(
            text(&refused.answer()),
            format!("HTTP/1.1 {status} {phrase}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
            "{}",
            said(&refused)
        );
    }
}

/// Verifies: REQ-HTTP-11, REQ-HTTP-14, REQ-HTTP-17. Technique: partition, boundary.
/// Oracle: specification.
#[test]
fn a_content_that_does_not_read_is_refused_and_its_status_says_why() {
    let chunked = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut content = content_of(arrival(chunked).next);
    let refused = content.read(b"x\r\n").map(|_| ());
    assert_eq!(refused, Err(Refused::Content(Malformed::ChunkLine)));
    let mut content = content_of(arrival(chunked).next);
    let long = format!("{:x}\r\n", (1_u64 << 20) + 1);
    assert_eq!(
        content
            .read(long.as_bytes())
            .map_err(|refused| refused.status())
            .map(|_| ()),
        Err(413)
    );
}

/// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
#[test]
fn every_refusal_says_what_is_refused_and_its_cause() {
    for (refused, caused) in [
        (Refused::Head(Error::Version), true),
        (Refused::Unframed(Unframed::Both), true),
        (Refused::Hostless(Hostless::Missing), true),
        (Refused::Expectation, false),
        (Refused::Content(Malformed::ChunkLine), true),
    ] {
        let message = refused.to_string();
        assert!(message.starts_with("the request"), "{message}");
        assert_eq!(refused.source().is_some(), caused, "{}", said(&refused));
    }
}

/// Verifies: REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn respond_refuses_every_field_the_machine_writes_itself() {
    // Partition of the machine's own fields, each named in any case.
    for name in OWN {
        let lower = name.to_ascii_lowercase();
        let caller = response(200, &[("Server", "atomos"), (lower.as_str(), "x")]);
        let mut out = Vec::new();
        let refused = answer_of(arrival(GET).next).respond(&caller, Framing::Empty, &mut out);
        assert_eq!(
            refused.map(|_| ()),
            Err(Invalid::Framing { name }),
            "{name}"
        );
        assert_eq!(text(&out), "");
    }
}

/// Verifies: REQ-HTTP-19, REQ-HTTP-34. Technique: partition, boundary. Oracle: specification.
#[test]
fn a_2xx_to_connect_makes_a_tunnel_and_any_other_answer_keeps_the_connection() {
    // Partition: the 2xx boundaries, a 3xx and a 4xx; framing refused on a
    // tunnel.
    for (status, phrase) in [(200, "OK"), (204, "No Content"), (299, "")] {
        let (out, then) = exchange(CONNECT, &response(status, &[]), Framing::Empty);
        assert_eq!(out, format!("HTTP/1.1 {status} {phrase}\r\n\r\n"));
        assert_eq!(then, Then::Close(Close::Tunnel));
    }
    for (status, phrase) in [
        (300, "Multiple Choices"),
        (407, "Proxy Authentication Required"),
    ] {
        let (out, then) = exchange(CONNECT, &response(status, &[]), Framing::Empty);
        assert_eq!(
            out,
            format!("HTTP/1.1 {status} {phrase}\r\nContent-Length: 0\r\n\r\n")
        );
        assert_eq!(then, Then::Next);
    }
}

/// Verifies: REQ-HTTP-34, REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn the_first_reason_to_close_is_kept_and_connection_close_written_once() {
    let (out, follows) = exchange(CLOSING, &response(200, &[]), Framing::Empty);
    assert_eq!(out.matches("Connection: close").count(), 1);
    assert_eq!(follows, Then::Close(Close::Client));
    let (out, responded) = written(
        answer_of(arrival(CLOSING).next).closing(),
        &response(200, &[]),
        Framing::Empty,
    );
    assert_eq!(text(&out).matches("Connection: close").count(), 1);
    assert_eq!(done_of(responded).close(), Some(Close::Client));
    let expect =
        b"PUT / HTTP/1.1\r\nHost: a.test\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n";
    let answer = expecting_of(arrival(expect).next).answer().closing();
    let (_, responded) = written(answer, &response(200, &[]), Framing::Empty);
    assert_eq!(done_of(responded).close(), Some(Close::Unread));
    let (_, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Empty,
    );
    assert_eq!(done_of(responded).close(), None);
}

/// A request that offers to switch to `websocket`.
const OFFER: &[u8] =
    b"GET /chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";

/// Verifies: REQ-HTTP-19, REQ-HTTP-10. Technique: state-transition. Oracle: specification.
#[test]
fn a_switch_writes_101_with_the_protocol_and_hands_the_connection_on() {
    let Arrival { request, next, .. } = arrival(OFFER);
    assert!(request.upgrade());
    let mut out = Vec::new();
    let done = answer_of(next)
        .switch(
            &response(
                101,
                &[("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")],
            ),
            "websocket",
            &mut out,
        )
        .expect("a switch");
    assert_eq!(
        text(&out),
        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
    );
    assert_eq!(done.close(), Some(Close::Switched));
    assert_eq!(then(done), Then::Close(Close::Switched));
    // A 101 through respond is refused: it is switch's.
    let mut out = Vec::new();
    let refused =
        answer_of(arrival(OFFER).next).respond(&response(101, &[]), Framing::Empty, &mut out);
    assert_eq!(refused.map(|_| ()), Err(Invalid::Status));
    // An offer with content, read whole first, switches too.
    let posted = b"POST / HTTP/1.1\r\nHost: a.test\r\nUpgrade: h2c\r\nConnection: upgrade\r\nContent-Length: 2\r\n\r\nhi";
    let Arrival { taken, next, .. } = arrival(posted);
    let mut content = content_of(next);
    drained(&mut content, &posted[taken..]);
    let switched = content
        .answer()
        .switch(&response(101, &[]), "h2c", &mut Vec::new());
    assert_eq!(switched.map(|done| done.close()), Ok(Some(Close::Switched)));
}

/// Verifies: REQ-HTTP-19, REQ-HTTP-10, REQ-HTTP-3. Technique: partition. Oracle: specification.
#[test]
fn a_switch_is_refused_without_an_offer_a_101_a_protocol_or_the_whole_content() {
    // Partition of switch's refusals, one condition broken at a time.
    let switch = |answer: Answer, status: u16, fields: &[(&str, &str)], protocol: &str| {
        answer
            .switch(&response(status, fields), protocol, &mut Vec::new())
            .map(|_| ())
    };
    let offered = || answer_of(arrival(OFFER).next);
    assert_eq!(
        switch(offered(), 101, &[("Upgrade", "websocket")], "websocket"),
        Err(Invalid::Framing { name: "Upgrade" })
    );
    assert_eq!(
        switch(offered(), 200, &[], "websocket"),
        Err(Invalid::Status)
    );
    let unoffered = b"GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n";
    assert_eq!(
        switch(answer_of(arrival(unoffered).next), 101, &[], "websocket"),
        Err(Invalid::Status)
    );
    // An `Upgrade` that lists no protocol, or something that is none, is no
    // offer however `Connection` names it (RFC 9110 section 7.8, `Upgrade
    // = #protocol`): the server passes over it.
    for upgrade in ["", ",", " , ", "web socket", "websocket/", "/13", "a/b/c"] {
        let listless = format!(
            "GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: {upgrade}\r\nConnection: upgrade\r\n\r\n"
        );
        let Arrival { request, next, .. } = arrival(listless.as_bytes());
        assert!(!request.upgrade(), "{upgrade:?}");
        assert_eq!(
            switch(answer_of(next), 101, &[], "websocket"),
            Err(Invalid::Status),
            "{upgrade:?}"
        );
    }
    let versioned =
        b"GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: , websocket/13\r\nConnection: upgrade\r\n\r\n";
    assert!(arrival(versioned).request.upgrade());
    let posted = b"POST / HTTP/1.1\r\nHost: a.test\r\nUpgrade: h2c\r\nConnection: upgrade\r\nContent-Length: 2\r\n\r\n";
    let early = content_of(arrival(posted).next).answer_early();
    assert_eq!(switch(early, 101, &[], "h2c"), Err(Invalid::Status));
    let unread = content_of(arrival(posted).next).answer();
    assert_eq!(switch(unread, 101, &[], "h2c"), Err(Invalid::Status));
    for protocol in ["", " websocket", "web\r\nsocket"] {
        assert_eq!(
            switch(offered(), 101, &[], protocol),
            Err(Invalid::FieldValue),
            "{protocol:?}"
        );
    }
}

/// Verifies: REQ-HTTP-19, REQ-HTTP-34. Technique: state-transition. Oracle: specification.
#[test]
fn a_declined_offer_keeps_the_connection_and_the_next_request_offers_nothing() {
    // State transition: an offer answered with 200 leaves the next
    // exchange without one, so that it cannot switch.
    let input = [OFFER, GET].concat();
    let Arrival { taken, next, .. } = arrival(&input);
    let (_, responded) = written(answer_of(next), &response(200, &[]), Framing::Empty);
    let After::Next(receiving) = done_of(responded).next() else {
        panic!("the connection was not kept");
    };
    let after = arrival_on(receiving, &input[taken..]);
    assert!(!after.request.upgrade());
    assert_eq!(
        answer_of(after.next)
            .switch(&response(101, &[]), "websocket", &mut Vec::new())
            .map(|_| ()),
        Err(Invalid::Status)
    );
}

/// Verifies: REQ-HTTP-12, REQ-HTTP-13. Technique: partition. Oracle: specification.
#[test]
fn sending_writes_chunks_and_trailers_and_holds_a_length_to_no_trailers() {
    let (_, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Chunked,
    );
    let mut sending = sending_of(responded);
    let mut out = Vec::new();
    sending.write(b"", &mut out).expect("nothing");
    assert_eq!(text(&out), "", "an empty write ended the chunks early");
    sending.write(&[b'p'; 26], &mut out).expect("a chunk");
    let trailers = Fields::default()
        .with("Expires", "never")
        .and_then(|fields| fields.with("Digest", "x"))
        .expect("trailers");
    let done = sending.finish(&trailers, &mut out).expect("its end");
    assert_eq!(
        text(&out),
        format!(
            "1a\r\n{}\r\n0\r\nExpires: never\r\nDigest: x\r\n\r\n",
            "p".repeat(26)
        )
    );
    assert_eq!(then(done), Then::Next);
    let (_, responded) = written(
        answer_of(arrival(GET).next),
        &response(200, &[]),
        Framing::Length(2),
    );
    let mut sending = sending_of(responded);
    sending.write(b"hi", &mut Vec::new()).expect("the content");
    assert_eq!(
        sending.finish(&trailers, &mut Vec::new()).map(|_| ()),
        Err(Unwritten::Trailers)
    );
}

/// Verifies: REQ-HTTP-34, REQ-HTTP-18. Technique: state-transition. Oracle: specification.
#[test]
fn pipelined_requests_in_one_buffer_are_read_in_order_each_on_its_own() {
    // State transition: Receiving -> ... -> Done -> Receiving, thrice; a
    // HEAD's kind is not the next GET's, whose answer says its length.
    let input = b"HEAD /a HTTP/1.1\r\nHost: a.test\r\n\r\nGET /b HTTP/1.1\r\nHost: a.test\r\n\r\nPOST /c HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabc";
    let Heard::Waiting(mut state) = receiving().read(&input[..10]).expect("a beginning") else {
        panic!("a beginning was not waited on");
    };
    let mut at = 0;
    for (target, framing, head) in [
        (
            "/a",
            Framing::Length(5),
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        ),
        (
            "/b",
            Framing::Empty,
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "/c",
            Framing::Empty,
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
    ] {
        let Arrival {
            request,
            taken,
            next,
        } = arrival_on(state, &input[at..]);
        assert_eq!(request.head().target(), target);
        at += taken;
        let answer = match next {
            Next::Content(mut content) => {
                let (taken, found) = drained(&mut content, &input[at..]);
                assert_eq!(found, b"abc");
                at += taken;
                content.answer()
            }
            next => answer_of(next),
        };
        let (out, responded) = written(answer, &response(200, &[]), framing);
        assert_eq!(text(&out), head, "{target}");
        let After::Next(next) = done_of(responded).next() else {
            panic!("{target}: the connection was not kept");
        };
        state = next;
    }
    assert_eq!(at, input.len());
}

/// Verifies: REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-13. Technique: partition. Oracle: specification.
#[test]
fn a_request_s_content_is_named_by_ranges_of_the_driver_s_input() {
    // Zero copy: each piece names where its content lies in the input it
    // was given; the trailers are kept apart.
    let input = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n";
    let Arrival { taken, next, .. } = arrival(input);
    let mut content = content_of(next);
    let mut at = taken;
    let mut pieces = Vec::new();
    loop {
        let piece = content.read(&input[at..]).expect("the content");
        if !piece.content.is_empty() {
            pieces.push((at + piece.content.start)..(at + piece.content.end));
        }
        at += piece.taken;
        if piece.taken == 0 {
            break;
        }
    }
    assert_eq!(pieces, [taken + 3..taken + 8, taken + 13..taken + 19]);
    assert_eq!(&input[pieces[0].clone()], b"hello");
    assert_eq!(&input[pieces[1].clone()], b" world");
    assert!(content.ended());
    assert_eq!(at, input.len());
    assert_eq!(content.trailers().text("x-sum"), Some("1"));
}

/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: partition. Oracle: specification.
#[test]
fn a_get_or_head_with_a_length_has_its_content_read_never_taken_as_a_request() {
    // ureq-proto 0.7.2's server takes a HEAD's Content-Length as no content
    // and ignores a CONNECT's: the bytes after the head are then read as the
    // next request, while a proxy before it reads them as content -- the
    // CL.0 desync. atomos frames a request by its fields alone (RFC 9112
    // section 6.3), whatever its method, and refuses a CONNECT's
    // (a_connect_with_content_is_refused_and_its_2xx_frames_none).
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n";
    for (head, status, framing) in [
        ("GET / HTTP/1.1\r\nHost: a.test", 200, Framing::Empty),
        ("HEAD / HTTP/1.1\r\nHost: a.test", 200, Framing::Length(5)),
    ] {
        let input = format!(
            "{head}\r\nContent-Length: {}\r\n\r\n{smuggled}GET /next HTTP/1.1\r\nHost: a.test\r\n\r\n",
            smuggled.len()
        );
        let input = input.as_bytes();
        let Arrival { taken, next, .. } = arrival(input);
        let mut content = content_of(next);
        let (length, found) = drained(&mut content, &input[taken..]);
        assert_eq!(
            (length, text(&found)),
            (smuggled.len(), smuggled.to_owned()),
            "{head}"
        );
        let (_, responded) = written(content.answer(), &response(status, &[]), framing);
        let After::Next(receiving) = done_of(responded).next() else {
            panic!("{head}: the connection was not kept");
        };
        let after = arrival_on(receiving, &input[taken + length..]);
        assert_eq!(after.request.head().target(), "/next", "{head}");
    }
}

// --- found by these tests, and mended (2026-12-26) ----------------------------

/// Verifies: REQ-HTTP-2, REQ-HTTP-17. Technique: partition. Oracle: specification.
#[test]
fn a_request_line_past_its_limit_after_an_empty_line_is_answered_414() {
    // The request line is line 2 after the one empty line passed over; it
    // is still the request line, answered 414, not a field's 431.
    let input = format!(
        "\r\nGET /{} HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "a".repeat(9000)
    );
    let refused = refusal(input.as_bytes());
    assert_eq!(refused, Refused::Line { most: 8192 });
    assert_eq!(refused.status(), 414, "{}", said(&refused));
}

/// Verifies: REQ-HTTP-5, REQ-HTTP-15. Technique: partition. Oracle: specification.
#[test]
fn connect_refuses_an_ip_literal_without_its_port() {
    // RFC 9110 section 9.3.6 requires the port; a colon inside the
    // brackets is the literal's own, never the port's separator.
    let refused = receiving()
        .read(b"CONNECT [2001:db8::1] HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n")
        .map(|_| ());
    assert_eq!(refused, Err(Refused::Hostless(Hostless::Form)));
}

/// Verifies: REQ-HTTP-9, REQ-HTTP-31. Technique: partition. Oracle: specification.
#[test]
fn chunks_where_no_content_may_be_are_refused_by_the_field_they_would_write() {
    // `Invalid::Framing` names the field that would have been written:
    // chunks on a 204 or a tunnel's 2xx are `Transfer-Encoding`.
    for request in [GET, CONNECT] {
        let mut out = Vec::new();
        let refused = answer_of(arrival(request).next).respond(
            &response(204, &[]),
            Framing::Chunked,
            &mut out,
        );
        assert_eq!(
            refused.map(|_| ()),
            Err(Invalid::Framing {
                name: "Transfer-Encoding"
            })
        );
    }
}

/// Verifies: REQ-HTTP-12. Technique: partition. Oracle: specification.
#[test]
fn a_framing_field_among_the_trailers_is_refused() {
    // Hyper's H-92: RFC 9110 section 6.5.1 forbids a sender a trailer
    // field its definition does not allow there, and a framing field is the
    // machine's own to write; nothing of the end is written.
    for name in ["Content-Length", "Transfer-Encoding"] {
        let (_, responded) = written(
            answer_of(arrival(GET).next),
            &response(200, &[]),
            Framing::Chunked,
        );
        let trailers = Fields::default().with(name, "5").expect("a trailer");
        let mut out = Vec::new();
        let finished = sending_of(responded).finish(&trailers, &mut out);
        assert_eq!(
            finished.map(|_| ()),
            Err(Unwritten::Untrailed { name }),
            "{name} written among the trailers: {:?}",
            text(&out)
        );
        assert_eq!(out, b"");
    }
}

// --- ureq-proto 0.7.3's server, ported ------------------------------------

/// A request that looks like a second one, 31 bytes: the content a request
/// carries in upstream's case of a content its method passes over.
const HIDDEN: &[u8] = b"GET /b HTTP/1.1\r\nhost: evil\r\n\r\n";

// Ports ureq-proto 0.7.3: server/test/state_cleanup.rs reuse_connection_after_forced_head_body, reuse_connection_after_method_without_body
/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition, partition.
/// Oracle: specification (RFC 9112 section 6.3, decision 0395 point 3).
///
/// A `HEAD`'s content is framed like any method's: read to its end, it
/// leaves the connection fit for the next request, which upstream reaches
/// only by forcing its server to read it. A `HEAD` and a `CONNECT` without
/// content -- no framing, or a length of nought -- keep it too (the
/// `CONNECT` answered `404`, which opens no tunnel); a length written as a
/// list, `00, 0`, which upstream merges, is refused here (`400`).
#[test]
fn a_head_s_content_is_read_like_any_and_a_request_without_content_keeps_its_connection() {
    let input = b"HEAD /path HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    let Arrival { taken, next, .. } = arrival(input);
    let mut content = content_of(next);
    assert_eq!(
        drained(&mut content, &input[taken..]),
        (5, b"hello".to_vec())
    );
    assert!(content.ended());
    let (_, responded) = written(content.answer(), &response(404, &[]), Framing::Empty);
    assert_eq!(then(done_of(responded)), Then::Next);
    for target in ["HEAD /a", "CONNECT a:443"] {
        for field in ["", "Content-Length: 0\r\n"] {
            let request = format!("{target} HTTP/1.1\r\nHost: a\r\n{field}\r\n");
            let (_, then) = exchange(request.as_bytes(), &response(404, &[]), Framing::Empty);
            assert_eq!(then, Then::Next, "{target} {field:?}");
        }
        let listed = format!("{target} HTTP/1.1\r\nHost: a\r\nContent-Length: 00, 0\r\n\r\n");
        let refused = refusal(listed.as_bytes());
        assert_eq!(refused, Refused::Unframed(Unframed::Length), "{target}");
        assert_eq!(refused.status(), 400, "{target}");
    }
}

// Ports ureq-proto 0.7.3: server/test/state_cleanup.rs close_due_to_body_ignored_by_method
/// Verifies: REQ-HTTP-18, REQ-HTTP-34. Technique: state-transition, partition.
/// Oracle: specification (RFC 9110 section 9.3.6, decision 0395 points 3 and 5).
///
/// Upstream's server passes over a `HEAD`'s and a `CONNECT`'s content and
/// since 0.7.3 closes the connection after it, so that the bytes it left
/// are not read as a request. atomos reads such bytes as what they are:
/// a `HEAD`'s length or chunks frame its content -- read, it is the content
/// and never a request; answered before it is read, the connection closes
/// or the rest is read off -- and a `CONNECT` with content is refused
/// (`400`), as is a length written as a list.
#[test]
fn a_content_on_head_is_never_read_as_the_next_request_and_one_on_connect_is_refused() {
    assert_eq!(HIDDEN.len(), 31);
    let lengthy = [
        b"HEAD /a HTTP/1.1\r\nHost: a\r\nContent-Length: 31\r\n\r\n".as_slice(),
        HIDDEN,
    ]
    .concat();
    let Arrival { taken, next, .. } = arrival(&lengthy);
    let mut content = content_of(next);
    assert_eq!(
        drained(&mut content, &lengthy[taken..]),
        (31, HIDDEN.to_vec())
    );
    let (_, responded) = written(content.answer(), &response(404, &[]), Framing::Empty);
    assert_eq!(then(done_of(responded)), Then::Next);
    let unread = content_of(arrival(&lengthy).next).answer();
    let (_, responded) = written(unread, &response(404, &[]), Framing::Empty);
    assert_eq!(then(done_of(responded)), Then::Close(Close::Unread));
    let early = content_of(arrival(&lengthy).next).answer_early();
    let (_, responded) = written(early, &response(404, &[]), Framing::Empty);
    assert_eq!(then(done_of(responded)), Then::Discarding);
    // In chunks, the hidden request is no chunk's line: refused as content.
    let chunked = [
        b"HEAD /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        HIDDEN,
    ]
    .concat();
    let Arrival { taken, next, .. } = arrival(&chunked);
    assert_eq!(
        content_of(next).read(&chunked[taken..]).err(),
        Some(Refused::Content(Malformed::ChunkLine))
    );
    let listed = [
        b"HEAD /a HTTP/1.1\r\nHost: a\r\nContent-Length: 031, 31\r\n\r\n".as_slice(),
        HIDDEN,
    ]
    .concat();
    assert_eq!(refusal(&listed), Refused::Unframed(Unframed::Length));
    for (field, why) in [
        ("Content-Length: 31", Unframed::Contentless),
        ("Content-Length: 031, 31", Unframed::Length),
        ("Transfer-Encoding: chunked", Unframed::Contentless),
    ] {
        let request = [
            format!("CONNECT a:443 HTTP/1.1\r\nHost: a\r\n{field}\r\n\r\n").as_bytes(),
            HIDDEN,
        ]
        .concat();
        let refused = refusal(&request);
        assert_eq!(refused, Refused::Unframed(why), "{field}");
        assert_eq!(refused.status(), 400, "{field}");
    }
}
