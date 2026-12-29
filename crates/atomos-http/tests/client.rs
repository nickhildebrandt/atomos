// SPDX-License-Identifier: Apache-2.0

//! The client's machine held to what it promises (decision 0395): a request
//! is written exactly as its line, the caller's fields and the machine's own
//! after them, its content framed as the caller said and never past it; an
//! answer is read strictly -- interim answers passed over up to their limit,
//! a switch taken only for an offer, a content framed by one reading alone
//! -- and a connection is handed back only by an exchange that left it fit.
//! Its upstream's tests are ported here, each expected value adapted where
//! atomos is stricter (ureq-proto 0.7.2), and each of hyper 1.13.1's rules
//! of a client's reading and writing is held to what atomos makes of its
//! trigger, the strict reading where hyper's is lenient.

mod common;

use std::error::Error as _;

use atomos_error::said;
use atomos_http::client::{
    Awaited, Awaiting, Close, Done, Downloaded, Downloading, Failed, Heard, Receiving, Requesting,
    Sent, Uploading,
};
use atomos_http::{
    Error, Fields, Framing, Invalid, Malformed, Piece, Request, RequestLine, Response, Unframed,
    Unwritten,
};

use common::{LIMITS, idle};

/// The authority every request here asks.
const HOST: (&str, &str) = ("Host", "a.test");

/// A final answer without content, its connection kept.
const OK_EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// Upstream's answer: a length of 123 and a type, 66 bytes.
const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\nContent-Type: text/plain\r\n\r\n";

/// The interim answer that ends a wait for `100-continue`.
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// An interim answer that ends no wait.
const PROCESSING: &[u8] = b"HTTP/1.1 102 Processing\r\n\r\n";

/// An interim answer with a field.
const EARLY: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n";

/// A request by `method` for `target`, with `fields`.
fn built(method: &str, target: &str, fields: &[(&str, &str)]) -> Request {
    let line = RequestLine::new(method, target).expect("a request line of the grammar");
    fields
        .iter()
        .try_fold(Request::new(line), |request, (name, value)| {
            request.with(name, value)
        })
        .expect("fields of the grammar")
}

/// `request`, its content framed as `framing`, to be sent on a new
/// connection.
fn framed(request: Request, framing: Framing) -> Requesting {
    idle()
        .request(request, framing)
        .unwrap_or_else(|invalid| panic!("{}", said(&invalid)))
}

/// `requesting` sent: its head as written, and what comes next.
fn send(requesting: Requesting) -> (Vec<u8>, Sent) {
    let mut out = Vec::new();
    let next = requesting.send(&mut out);
    (out, next)
}

/// The state that reads the answer, where the request has no content.
fn then_receiving(sent: Sent) -> Receiving {
    match sent {
        Sent::Receiving(receiving) => receiving,
        other => panic!("the request does not wait for its answer: {other:?}"),
    }
}

/// The state that writes the content, where nothing is waited for.
fn then_uploading(sent: Sent) -> Uploading {
    match sent {
        Sent::Uploading(uploading) => uploading,
        other => panic!("the request does not send its content: {other:?}"),
    }
}

/// The state that waits for `100 Continue`.
fn then_awaiting(sent: Sent) -> Awaiting {
    match sent {
        Sent::Awaiting(awaiting) => awaiting,
        other => panic!("the request does not wait for 100 Continue: {other:?}"),
    }
}

/// A `GET` sent, its answer to come.
fn asked_get() -> Receiving {
    then_receiving(send(framed(built("GET", "/", &[HOST]), Framing::Empty)).1)
}

/// A `HEAD` sent, its answer to come.
fn asked_head() -> Receiving {
    then_receiving(send(framed(built("HEAD", "/", &[HOST]), Framing::Empty)).1)
}

/// A `CONNECT` sent, its answer to come.
fn asked_connect() -> Receiving {
    let request = built("CONNECT", "a.test:443", &[("Host", "a.test:443")]);
    then_receiving(send(framed(request, Framing::Empty)).1)
}

/// A `GET` that offers to switch to `websocket` sent, its answer to come.
fn asked_upgrade() -> Receiving {
    let requesting = framed(built("GET", "/chat", &[HOST]), Framing::Empty)
        .upgrading("websocket")
        .expect("a protocol");
    then_receiving(send(requesting).1)
}

/// A `GET` that asks its connection closed sent, its answer to come.
fn asked_closing() -> Receiving {
    then_receiving(send(framed(built("GET", "/", &[HOST]), Framing::Empty).closing()).1)
}

/// A `PUT` of `framing` that expects `100-continue`, its head sent.
fn asked_put(framing: Framing) -> Awaiting {
    then_awaiting(send(framed(built("PUT", "/", &[HOST]), framing).expecting()).1)
}

/// The final answer `heard` holds: its head, the bytes its head took, and
/// what follows it.
fn final_answer(heard: Heard) -> (Response, usize, Downloaded) {
    match heard {
        Heard::Final {
            response,
            taken,
            next,
        } => (response, taken, next),
        other => panic!("no final answer: {other:?}"),
    }
}

/// The reader of an answer's content.
fn its_content(next: Downloaded) -> Downloading {
    match next {
        Downloaded::Content(downloading) => downloading,
        Downloaded::Done(done) => panic!("the answer has no content: {done:?}"),
    }
}

/// The exchange done, for an answer without content.
fn its_end(next: Downloaded) -> Done {
    match next {
        Downloaded::Done(done) => done,
        Downloaded::Content(downloading) => panic!("the answer has content: {downloading:?}"),
    }
}

/// `receiving` past the interim answer `input` is, every byte of it taken.
fn past(receiving: Receiving, input: &[u8]) -> Receiving {
    match receiving
        .read(input)
        .unwrap_or_else(|failed| panic!("{}", said(&failed)))
    {
        Heard::Waiting { receiving, taken } if taken == input.len() => receiving,
        other => panic!("the interim answer was not passed over: {other:?}"),
    }
}

/// `awaiting` past the interim answer `input` is, every byte of it taken.
fn awaited_past(awaiting: Awaiting, input: &[u8]) -> Awaiting {
    match awaiting
        .read(input)
        .unwrap_or_else(|failed| panic!("{}", said(&failed)))
    {
        Awaited::Waiting { awaiting, taken } if taken == input.len() => awaiting,
        other => panic!("the interim answer was not passed over: {other:?}"),
    }
}

/// What an answer came to.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The input ended inside a head.
    Waiting,
    /// A `101`: how many bytes of the input the exchange took.
    Switched { taken: usize },
    /// A final answer: its status, its content, and whether its connection
    /// carries the next request with the bytes the input held beyond it.
    Answered {
        status: u16,
        content: Vec<u8>,
        next: Result<(), Close>,
    },
    /// The exchange failed.
    Failed(Failed),
}

/// The answer `input` holds, interim ones passed over, read by `receiving`
/// as a driver reads it, and the connection closed after `input`.
fn answered(receiving: Receiving, input: &[u8]) -> Outcome {
    answer_read(receiving, input).unwrap_or_else(Outcome::Failed)
}

/// What [`answered`] says, its failure apart.
fn answer_read(receiving: Receiving, input: &[u8]) -> Result<Outcome, Failed> {
    let mut receiving = receiving;
    let mut at = 0;
    loop {
        match receiving.read(&input[at..])? {
            Heard::Waiting { taken: 0, .. } => return Ok(Outcome::Waiting),
            Heard::Waiting {
                receiving: next,
                taken,
            } => {
                receiving = next;
                at += taken;
            }
            Heard::Switched { taken, .. } => return Ok(Outcome::Switched { taken: at + taken }),
            Heard::Final {
                response,
                taken,
                next,
            } => {
                at += taken;
                let (content, done) = match next {
                    Downloaded::Done(done) => (Vec::new(), done),
                    Downloaded::Content(downloading) => downloaded(downloading, input, &mut at)?,
                };
                return Ok(Outcome::Answered {
                    status: response.status(),
                    content,
                    next: done.next(input.len() - at).map(drop),
                });
            }
        }
    }
}

/// The content `downloading` reads from `input` at `at` on, and the
/// exchange done: finished where the content ended, the connection closed
/// after `input` where it has not.
fn downloaded(
    mut downloading: Downloading,
    input: &[u8],
    at: &mut usize,
) -> Result<(Vec<u8>, Done), Failed> {
    let mut content = Vec::new();
    loop {
        let Piece {
            taken,
            content: range,
        } = downloading.read(&input[*at..])?;
        content.extend_from_slice(&input[*at..][range]);
        *at += taken;
        if taken == 0 {
            break;
        }
    }
    let done = if downloading.ended() {
        downloading.finish()?
    } else {
        downloading.close()?
    };
    Ok((content, done))
}

/// A final answer of `status` and `content`, its connection's fate `next`.
fn answer(status: u16, content: &[u8], next: Result<(), Close>) -> Outcome {
    Outcome::Answered {
        status,
        content: content.to_vec(),
        next,
    }
}

// Ports ureq-proto 0.7.2: client/mod.rs get_simple, head_simple, head_without_body; client/test/state_send_request.rs write_request, proceed_without_body; client/test/state_prepare.rs proceed_without_amended_headers
/// Verifies: REQ-HTTP-3, REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn a_request_without_content_is_written_whole_and_its_answer_read_next() {
    // Partition: a length of none, and no framing, by GET and by HEAD;
    // nothing is written but the caller's line and fields and the framing's
    // own field.
    for (method, framing, written) in [
        (
            "GET",
            Framing::Length(0),
            &b"GET /page HTTP/1.1\r\nHost: foo.test\r\nContent-Length: 0\r\n\r\n"[..],
        ),
        (
            "HEAD",
            Framing::Empty,
            b"HEAD /page HTTP/1.1\r\nHost: foo.test\r\n\r\n",
        ),
    ] {
        let (out, next) = send(framed(
            built(method, "/page", &[("Host", "foo.test")]),
            framing,
        ));
        assert_eq!(out, written, "{method}");
        assert_eq!(
            answered(then_receiving(next), OK_EMPTY),
            answer(200, b"", Ok(())),
            "{method}"
        );
    }
    let (out, next) = send(framed(
        built("GET", "/", &[("Host", "q.test")]),
        Framing::Empty,
    ));
    assert_eq!(out, b"GET / HTTP/1.1\r\nHost: q.test\r\n\r\n");
    assert_eq!(out.len(), 32);
    assert!(matches!(next, Sent::Receiving(_)));
}

// Ports ureq-proto 0.7.2: client/mod.rs post_simple, post_with_short_content_length, post_with_short_body_input, post_streaming_with_size, post_streaming_too_much; client/test/state_send_body.rs write_with_content_length, write_with_content_length_empty_slices; error.rs test_body_larger_than_content_length
/// Verifies: REQ-HTTP-8, REQ-HTTP-13. Technique: boundary. Oracle: specification.
#[test]
fn a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it() {
    // Boundary: the length's bytes written in any pieces, a piece past it
    // refused with nothing of it written, an empty piece writing nothing.
    let post = |length| {
        send(framed(
            built("POST", "/page", &[("Host", "f.test")]),
            Framing::Length(length),
        ))
    };
    let (mut out, next) = post(5);
    assert_eq!(
        out,
        b"POST /page HTTP/1.1\r\nHost: f.test\r\nContent-Length: 5\r\n\r\n"
    );
    let head = out.len();
    let mut uploading = then_uploading(next);
    uploading.write(b"", &mut out).expect("nothing");
    assert_eq!(out.len(), head);
    uploading.write(b"ha", &mut out).expect("a part");
    uploading.write(b"ha", &mut out).expect("a part");
    assert_eq!(
        uploading.write(b"llo", &mut out),
        Err(Unwritten::Excess { length: 5 })
    );
    uploading.write(b"l", &mut out).expect("the rest");
    uploading.write(b"", &mut out).expect("nothing");
    uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(&out[head..], b"hahal");

    let (mut out, next) = post(5);
    let mut uploading = then_uploading(next);
    uploading.write(b"hallo", &mut out).expect("the whole");
    assert_eq!(
        uploading.write(b"hallo", &mut out),
        Err(Unwritten::Excess { length: 5 })
    );
    assert_eq!(
        uploading.write(b"too much data", &mut out),
        Err(Unwritten::Excess { length: 5 })
    );
    uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert!(out.ends_with(b"\r\n\r\nhallo"));

    let (mut out, next) = post(2);
    let mut uploading = then_uploading(next);
    assert_eq!(
        uploading.write(b"hallo", &mut out),
        Err(Unwritten::Excess { length: 2 })
    );
    uploading.write(b"ha", &mut out).expect("the whole");
    uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert!(out.ends_with(b"Content-Length: 2\r\n\r\nha"));
}

// Ports ureq-proto 0.7.2: client/mod.rs post_with_chunked, post_streaming, post_without_body; client/test/state_send_body.rs write_with_chunked
/// Verifies: REQ-HTTP-8, REQ-HTTP-13. Technique: partition. Oracle: specification.
#[test]
fn a_request_s_content_is_written_as_chunks_and_ended_by_the_last() {
    // Round trip of the framing: each piece one chunk, its size in
    // lower-case hexadecimal digits, an empty piece nothing (upstream ends
    // the content with it; here `finish` alone does).
    let (mut out, next) = send(framed(
        built("POST", "/page", &[("Host", "f.test")]),
        Framing::Chunked,
    ));
    assert_eq!(
        out,
        b"POST /page HTTP/1.1\r\nHost: f.test\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    assert_eq!(out.len(), 65);
    let mut uploading = then_uploading(next);
    let mut written = |data: &[u8], out: &mut Vec<u8>| {
        let before = out.len();
        uploading.write(data, out).expect("a chunk");
        out[before..].to_vec()
    };
    assert_eq!(written(b"hallo", &mut out), b"5\r\nhallo\r\n");
    assert_eq!(written(b"hel", &mut out), b"3\r\nhel\r\n");
    assert_eq!(written(b"lo", &mut out), b"2\r\nlo\r\n");
    assert_eq!(written(b"", &mut out), b"");
    let before = out.len();
    uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(&out[before..], b"0\r\n\r\n");

    // No framing given: no content, and the answer comes next.
    let (out, next) = send(framed(
        built("POST", "/page", &[("Host", "f.test")]),
        Framing::Empty,
    ));
    assert_eq!(out, b"POST /page HTTP/1.1\r\nHost: f.test\r\n\r\n");
    assert!(matches!(next, Sent::Receiving(_)));
}

// Ports ureq-proto 0.7.2: client/test/state_send_request.rs proceed_with_body, proceed_with_await_100, proceed_without_body_and_expect_100
/// Verifies: REQ-HTTP-10, REQ-HTTP-23. Technique: state-transition. Oracle: specification.
#[test]
fn a_sent_request_goes_on_as_its_content_and_its_expectation_call_for() {
    // State transition: Requesting -> Uploading, Awaiting or Receiving.
    let post = || framed(built("POST", "/", &[HOST]), Framing::Length(5));
    assert!(matches!(send(post()).1, Sent::Uploading(_)));
    let (out, next) = send(post().expecting());
    assert!(out.ends_with(b"Content-Length: 5\r\nExpect: 100-continue\r\n\r\n"));
    assert!(matches!(next, Sent::Awaiting(_)));
    let (out, next) = send(framed(built("GET", "/", &[HOST]), Framing::Empty).expecting());
    assert_eq!(out, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
    assert!(matches!(next, Sent::Receiving(_)));
}

// Ports ureq-proto 0.7.2: client/test/state_send_request.rs conflicting_body_headers_are_rejected; error.rs test_too_many_host_headers, test_signed_content_length_header, test_list_content_length_header, test_too_many_content_length_headers, test_bad_content_length_header; client/rawheaders.rs raw_headers_still_participate_in_protocol_validation
/// Verifies: REQ-HTTP-10, REQ-HTTP-15. Technique: partition. Oracle: specification.
#[test]
fn a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused() {
    // Partition: every framing upstream refuses as malformed, conflicting
    // or repeated is refused here as given at all -- the framing is the
    // machine's to write -- and a Host given twice in any case.
    let content_length = Invalid::Framing {
        name: "Content-Length",
    };
    for (fields, why) in [
        (
            &[
                HOST,
                ("Content-Length", "5"),
                ("Transfer-Encoding", "chunked"),
            ][..],
            content_length,
        ),
        (
            &[
                HOST,
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", "5"),
            ],
            content_length,
        ),
        (&[HOST, ("Content-Length", "+10")], content_length),
        (&[HOST, ("Content-Length", "42, 42")], content_length),
        (&[HOST, ("Content-Length", "1, 2")], content_length),
        (
            &[HOST, ("Content-Length", "10"), ("Content-Length", "20")],
            content_length,
        ),
        (&[HOST, ("Content-Length", "not-a-number")], content_length),
        (
            &[("HOST", "a.test"), ("host", "a.test")],
            Invalid::FieldValue,
        ),
        (&[HOST, HOST], Invalid::FieldValue),
    ] {
        assert_eq!(
            idle()
                .request(built("POST", "/", fields), Framing::Empty)
                .err(),
            Some(why),
            "{fields:?}"
        );
    }
}

// Ports ureq-proto 0.7.2: client/rawheaders.rs validates_names_and_values; error.rs test_bad_header
/// Verifies: REQ-HTTP-3. Technique: partition. Oracle: specification.
#[test]
fn a_field_s_name_and_value_and_a_target_are_held_to_their_grammar() {
    // Partition: names with no token's bytes, values that would end the
    // line or hold a control, a target with a space.
    let line = RequestLine::new("GET", "/").expect("a request line");
    for name in [
        "",
        "X Bad",
        "X:Bad",
        "X\r\nInjected",
        "\u{e9}",
        "Invalid\0Header",
    ] {
        assert_eq!(
            Request::new(line.clone()).with(name, "x").err(),
            Some(Invalid::FieldName),
            "{name:?}"
        );
    }
    for value in ["bad\r\nInjected: yes", "bad\n", "bad\0"] {
        assert_eq!(
            Request::new(line.clone()).with("X", value).err(),
            Some(Invalid::FieldValue),
            "{value:?}"
        );
    }
    assert_eq!(RequestLine::new("GET", "bad uri"), Err(Invalid::Target));
}

// Ports ureq-proto 0.7.2: client/test/state_prepare.rs proceed_with_amended_headers; client/rawheaders.rs typed_and_raw_headers_keep_map_order_incrementally, preserves_mixed_duplicates_and_typed_headers_incrementally
/// Verifies: REQ-HTTP-3. Technique: partition. Oracle: specification.
#[test]
fn fields_are_written_in_the_order_and_the_case_they_were_given() {
    // Upstream groups fields by name, as its map iterates them; here the
    // caller's order is the order written, names interleaved as given.
    let fields = [
        HOST,
        ("Cookie", "name=bar"),
        ("x-first", "one"),
        ("x-second", "middle"),
        ("Cookie", "name2=baz"),
        ("x-first", "two"),
    ];
    let (out, _) = send(framed(built("GET", "/", &fields), Framing::Empty));
    assert_eq!(
        String::from_utf8_lossy(&out),
        "GET / HTTP/1.1\r\nHost: a.test\r\nCookie: name=bar\r\nx-first: one\r\n\
         x-second: middle\r\nCookie: name2=baz\r\nx-first: two\r\n\r\n"
    );
    let request = Request::new(RequestLine::new("GET", "/").expect("a request line"))
        .with("Host", "q.test")
        .and_then(|request| request.with("x-secret", "typed"))
        .and_then(|request| request.with("X-SECRET", "one"))
        .and_then(|request| request.with("x-SeCrEt", b"\xff"))
        .and_then(|request| request.with("x-secret", "last"))
        .expect("fields of the grammar");
    let (out, _) = send(framed(request, Framing::Empty));
    assert_eq!(
        out,
        b"GET / HTTP/1.1\r\nHost: q.test\r\nx-secret: typed\r\nX-SECRET: one\r\n\
          x-SeCrEt: \xff\r\nx-secret: last\r\n\r\n"
    );
}

// Ports ureq-proto 0.7.2: client/mod.rs connect; client/test/state_cleanup.rs successful_connect_is_not_reusable
/// Verifies: REQ-HTTP-9, REQ-HTTP-24. Technique: state-transition. Oracle: specification.
#[test]
fn a_connect_is_written_in_authority_form_and_its_tunnel_ends_the_exchange() {
    // State transition: a 2xx to CONNECT has no content, and the
    // connection is the tunnel's from then on.
    let request = built("CONNECT", "example.com:80", &[("Host", "example.com:80")]);
    let (out, next) = send(framed(request, Framing::Empty));
    assert_eq!(
        out,
        b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n"
    );
    let (response, taken, next) = final_answer(
        then_receiving(next)
            .read(b"HTTP/1.1 200 OK\r\n\r\n")
            .expect("an answer"),
    );
    assert_eq!(
        (response.status(), taken, response.fields().len()),
        (200, 19, 0)
    );
    assert_eq!(its_end(next).close(), Some(Close::Tunnel));
    assert_eq!(
        answered(asked_connect(), b"HTTP/1.1 204 No Content\r\n\r\n"),
        answer(204, b"", Err(Close::Tunnel))
    );
}

// Ports ureq-proto 0.7.2: client/mod.rs connect_send_body_fails
/// Verifies: REQ-HTTP-18. Technique: partition. Oracle: specification (RFC 9110 section 9.3.6).
#[test]
fn a_connect_request_is_refused_content() {
    // RFC 9110 section 9.3.6 -- "A CONNECT request message does not have
    // content": the framing is refused by the field it would write.
    for (framing, name) in [
        (Framing::Length(1024), "Content-Length"),
        (Framing::Chunked, "Transfer-Encoding"),
    ] {
        let request = built("CONNECT", "a.test:443", &[("Host", "a.test:443")]);
        assert_eq!(
            idle().request(request, framing).map(|_| ()),
            Err(Invalid::Framing { name }),
            "CONNECT with {framing:?} was taken"
        );
    }
}

// Ports ureq-proto 0.7.2: error.rs test_bad_host_header
/// Verifies: REQ-HTTP-15. Technique: partition. Oracle: specification (RFC 9110 section 7.2).
#[test]
fn a_host_that_names_no_authority_is_refused_from_the_caller() {
    // Host is `uri-host [ ":" port ]` (RFC 9110 section 7.2), and a sender
    // generates no element outside its grammar (section 2.2): the machine
    // sends no Host atomos's own server refuses (Hostless::Malformed,
    // Hostless::Userinfo).
    for host in [&b"\xff\xfe"[..], b"user@a.test", b"a b", b"a.test:http"] {
        let request = Request::new(RequestLine::new("GET", "/").expect("a request line"))
            .with("Host", host)
            .expect("a value of the grammar");
        assert_eq!(
            idle().request(request, Framing::Empty).map(|_| ()),
            Err(Invalid::FieldValue),
            "Host {:?} was taken",
            String::from_utf8_lossy(host)
        );
    }
}

// Ports ureq-proto 0.7.2: client/test/state_await_100.rs proceed_without_100_continue, proceed_after_100_continue, proceed_after_100_continue_with_headers
/// Verifies: REQ-HTTP-23, REQ-HTTP-24. Technique: state-transition. Oracle: specification.
#[test]
fn a_request_awaiting_continue_sends_its_content_on_a_100_or_once_it_waits_no_longer() {
    // State transition: Awaiting -> Uploading by a 100, its every byte
    // taken, or by proceed; the connection is kept either way.
    let awaiting = asked_put(Framing::Length(5));
    let mut uploading = awaiting.proceed();
    let mut out = Vec::new();
    uploading.write(b"hello", &mut out).expect("the content");
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(answered(receiving, OK_EMPTY), answer(200, b"", Ok(())));

    let with_field = b"HTTP/1.1 100 Continue\r\nAlt-Svc: h3=\":443\"; ma=2592000\r\n\r\n";
    for interim in [CONTINUE, with_field] {
        let awaited = asked_put(Framing::Length(5))
            .read(interim)
            .expect("an interim answer");
        let Awaited::Continue { uploading, taken } = awaited else {
            panic!("no continue: {awaited:?}");
        };
        assert_eq!(taken, interim.len());
        let mut out = Vec::new();
        let mut uploading = uploading;
        uploading.write(b"hello", &mut out).expect("the content");
        assert_eq!(out, b"hello");
    }
}

// Ports ureq-proto 0.7.2: client/test/state_await_100.rs consume_102_processing_and_continue_waiting, consume_103_early_hints_and_continue_waiting, consume_multiple_1xx_then_100_continue
/// Verifies: REQ-HTTP-20, REQ-HTTP-23. Technique: state-transition. Oracle: specification.
#[test]
fn an_interim_answer_while_awaiting_continue_is_passed_over_and_the_wait_goes_on() {
    // State transition: Awaiting -> Awaiting for a 102 or a 103, each byte
    // of it taken, then a 100 ends the wait.
    let awaiting = awaited_past(asked_put(Framing::Chunked), PROCESSING);
    let awaiting = awaited_past(awaiting, EARLY);
    let awaited = awaiting.read(CONTINUE).expect("an interim answer");
    assert!(
        matches!(awaited, Awaited::Continue { taken: 25, .. }),
        "{awaited:?}"
    );
}

// Ports ureq-proto 0.7.2: client/test/state_await_100.rs proceed_after_403, proceed_after_200, proceed_after_403_with_headers; client/test/state_cleanup.rs close_due_to_not_100_continue
/// Verifies: REQ-HTTP-2, REQ-HTTP-23. Technique: state-transition. Oracle: specification.
#[test]
fn a_final_answer_while_awaiting_continue_leaves_the_content_unsent_and_closes() {
    // State transition: Awaiting -> Answered. Upstream leaves the answer
    // for the next state; here it is read where it stands. A head not
    // whole decides nothing yet.
    for input in [
        &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
        b"HTTP/1.1 200 Ok\r\n\r\n",
    ] {
        let awaited = asked_put(Framing::Length(5))
            .read(input)
            .expect("an answer");
        let Awaited::Answered(heard) = awaited else {
            panic!("no answer: {awaited:?}");
        };
        let (_, taken, next) = final_answer(heard);
        assert_eq!(taken, input.len());
        let done = its_content(next).close().expect("a content to the close");
        assert_eq!(done.close(), Some(Close::Unsent));
    }
    let partial = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n";
    let awaited = asked_put(Framing::Length(5))
        .read(partial)
        .expect("a beginning");
    let Awaited::Waiting { awaiting, taken: 0 } = awaited else {
        panic!("not waited for: {awaited:?}");
    };
    // More of a line not ended is waited on again, without a reading.
    let longer = [&partial[..], b"X-A: b"].concat();
    let awaited = awaiting.read(&longer).expect("more of a beginning");
    let Awaited::Waiting { awaiting, taken: 0 } = awaited else {
        panic!("not waited for: {awaited:?}");
    };
    let whole = [&longer[..], b"\r\n\r\n", &[b'x'; 100]].concat();
    let Awaited::Answered(heard) = awaiting.read(&whole).expect("an answer") else {
        panic!("no answer");
    };
    let (response, taken, next) = final_answer(heard);
    assert_eq!((response.status(), taken), (403, longer.len() + 4));
    assert_eq!(response.fields().text("x-a"), Some("b"));
    let mut downloading = its_content(next);
    let piece = downloading.read(&whole[taken..]).expect("the content");
    assert_eq!(
        piece,
        Piece {
            taken: 100,
            content: 0..100
        }
    );
    let done = downloading.finish().expect("its end");
    assert_eq!(done.next(0).err(), Some(Close::Unsent));
}

// Ports ureq-proto 0.7.2: client/test/state_await_100.rs switching_protocols_101_stops_body_send
/// Verifies: REQ-HTTP-21, REQ-HTTP-22. Technique: partition, state-transition. Oracle:
/// specification (RFC 9110 section 7.8).
#[test]
fn a_switch_is_taken_for_an_offer_alone_and_only_after_the_continue_it_expected() {
    // Partition: a 101 to a request that offered a switch and expected
    // 100-continue -- while it waits, after it sent its content without the
    // 100, after the 100 came -- and to one that offered none. Upstream
    // 0.7.3 takes the first for a switch; RFC 9110 section 7.8 has the
    // server send the 100 first, so atomos refuses it.
    let switching =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let offered = || {
        let requesting = framed(built("PUT", "/", &[HOST]), Framing::Length(5))
            .expecting()
            .upgrading("websocket")
            .expect("a protocol");
        then_awaiting(send(requesting).1)
    };
    assert_eq!(offered().read(switching).err(), Some(Failed::Uncontinued));
    let mut uploading = offered().proceed();
    let mut out = Vec::new();
    uploading.write(b"hello", &mut out).expect("the content");
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(receiving.read(switching).err(), Some(Failed::Uncontinued));
    let awaited = offered().read(CONTINUE).expect("the 100");
    let Awaited::Continue {
        mut uploading,
        taken,
    } = awaited
    else {
        panic!("no 100: {awaited:?}");
    };
    assert_eq!(taken, CONTINUE.len());
    uploading.write(b"hello", &mut out).expect("the content");
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    let Heard::Switched { response, taken } = receiving.read(switching).expect("the switch") else {
        panic!("no switch after the 100");
    };
    assert_eq!((response.status(), taken), (101, switching.len()));
    // A 100 that comes after the content was sent without waiting pays the
    // debt as well: it is passed over, and the switch after it taken.
    let mut uploading = offered().proceed();
    uploading.write(b"hello", &mut out).expect("the content");
    let receiving = past(
        uploading
            .finish(&Fields::default(), &mut out)
            .expect("its end"),
        CONTINUE,
    );
    assert!(matches!(
        receiving.read(switching),
        Ok(Heard::Switched { .. })
    ));
    assert_eq!(
        asked_put(Framing::Length(5)).read(switching).err(),
        Some(Failed::Unoffered)
    );
}

// Ports ureq-proto 0.7.2: client/test/state_recv_response.rs receive_incomplete_response, receive_complete_response
/// Verifies: REQ-HTTP-2, REQ-HTTP-7. Technique: boundary. Oracle: specification.
#[test]
fn an_answer_is_waited_for_until_its_head_is_whole_and_then_read_with_its_fields() {
    // Boundary: every beginning of the head waited for, nothing taken; the
    // whole head taken to its empty line.
    for end in 0..RESPONSE.len() {
        let heard = asked_get().read(&RESPONSE[..end]).expect("a beginning");
        assert!(
            matches!(heard, Heard::Waiting { taken: 0, .. }),
            "{end}: {heard:?}"
        );
    }
    let (response, taken, next) = final_answer(asked_get().read(RESPONSE).expect("an answer"));
    assert_eq!(taken, 66);
    assert_eq!(response.status(), 200);
    assert_eq!(response.fields().text("content-length"), Some("123"));
    assert_eq!(response.fields().text("Content-Type"), Some("text/plain"));
    assert!(!its_content(next).ended());
}

// Ports ureq-proto 0.7.2: client/test/state_recv_response.rs prepended_100_continue, expect_100_without_100_continue, unsolicited_100_continue_on_get, unsolicited_102_processing, unsolicited_103_early_hints, multiple_1xx_responses_in_sequence, multiple_103_before_final_response; error.rs test_100_continue_with_headers_is_accepted
/// Verifies: REQ-HTTP-2, REQ-HTTP-20. Technique: state-transition. Oracle: specification.
#[test]
fn interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not() {
    // State transition: Receiving -> Receiving per interim answer, each
    // byte of it taken; one not whole yet takes nothing.
    let mut uploading = asked_put(Framing::Length(2)).proceed();
    let mut out = Vec::new();
    uploading.write(b"hi", &mut out).expect("the content");
    let mut receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    // The second beginning ends no line and holds no carriage return: it
    // is waited on again without a reading.
    for beginning in [
        &b"HTTP/1.1 100"[..],
        b"HTTP/1.1 100 Continue",
        b"HTTP/1.1 100 Continue\r\n",
    ] {
        let heard = receiving.read(beginning).expect("a beginning");
        let Heard::Waiting {
            receiving: waiting,
            taken: 0,
        } = heard
        else {
            panic!("not waited for: {heard:?}");
        };
        receiving = waiting;
    }
    let receiving = past(receiving, CONTINUE);
    let (_, taken, _) = final_answer(receiving.read(RESPONSE).expect("an answer"));
    assert_eq!(taken, 66);

    let awaited = asked_put(Framing::Length(2))
        .read(RESPONSE)
        .expect("an answer");
    let Awaited::Answered(heard) = awaited else {
        panic!("no answer: {awaited:?}");
    };
    assert_eq!(final_answer(heard).1, 66);

    let alt_svc: &[u8] = b"HTTP/1.1 100 Continue\r\nAlt-Svc: h3=\":443\"; ma=2592000\r\n\r\n";
    for interims in [
        &[CONTINUE][..],
        &[PROCESSING],
        &[EARLY],
        &[alt_svc],
        &[EARLY, CONTINUE, PROCESSING],
        &[EARLY, EARLY],
    ] {
        let input = [interims.concat().as_slice(), OK_EMPTY].concat();
        assert_eq!(
            answered(asked_get(), &input),
            answer(200, b"", Ok(())),
            "{:?}",
            String::from_utf8_lossy(&input)
        );
    }
}

// Ports ureq-proto 0.7.2: client/test/state_recv_response.rs switching_protocols_101_returned
/// Verifies: REQ-HTTP-21. Technique: state-transition. Oracle: specification.
#[test]
fn a_switch_answers_an_offer_and_leaves_what_follows_it_to_the_new_protocol() {
    // State transition: Receiving -> Switched; the head's fields are seen,
    // the bytes after it not taken.
    let switching =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let input = [&switching[..], b"\x81\x05hello"].concat();
    let heard = asked_upgrade().read(&input).expect("an answer");
    let Heard::Switched { response, taken } = heard else {
        panic!("no switch: {heard:?}");
    };
    assert_eq!(taken, switching.len());
    assert_eq!(response.fields().text("upgrade"), Some("websocket"));
    assert_eq!(asked_get().read(&input).err(), Some(Failed::Unoffered));
}

// Ports ureq-proto 0.7.2: client/test/state_recv_response.rs duplicate_differing_content_length_is_rejected, content_length_list_with_differing_values_is_rejected, content_length_with_sign_is_rejected, empty_content_length_is_rejected
/// Verifies: REQ-HTTP-8. Technique: partition. Oracle: specification.
#[test]
fn an_answer_s_length_other_than_one_field_of_one_number_is_refused() {
    // Partition of Content-Length's faults; equal lengths repeated, which
    // upstream merges (RFC 9110 section 8.6's MAY), are refused too.
    for lengths in [
        &["42", "43"][..],
        &["42, 43"],
        &["+42"],
        &[""],
        &["42", "042"],
        &["42, 42"],
    ] {
        let fields: Vec<String> = lengths
            .iter()
            .map(|length| format!("Content-Length: {length}\r\n"))
            .collect();
        let input = format!("HTTP/1.1 200 OK\r\n{}\r\n", fields.concat());
        assert_eq!(
            asked_get().read(input.as_bytes()).err(),
            Some(Failed::Unframed(Unframed::Length)),
            "{lengths:?}"
        );
    }
}

// Ports ureq-proto 0.7.2: client/test/state_recv_body.rs recv_body_close_delimited; client/test/state_cleanup.rs close_due_to_close_delimited_body
/// Verifies: REQ-HTTP-9, REQ-HTTP-24. Technique: state-transition. Oracle: specification.
#[test]
fn a_content_to_the_close_is_read_whole_and_ended_by_the_close_alone() {
    // State transition: Downloading -> Done by close alone; finish before
    // the close is refused, as for any content not ended.
    let answer_head = b"HTTP/1.1 200 OK\r\n\r\n";
    let (_, _, next) = final_answer(asked_get().read(answer_head).expect("an answer"));
    let mut downloading = its_content(next);
    // Said at the head, before any of the content.
    assert!(downloading.close_delimited());
    assert_eq!(
        downloading.read(b"hello").expect("content"),
        Piece {
            taken: 5,
            content: 0..5
        }
    );
    assert!(!downloading.ended());
    let done = downloading.close().expect("its end");
    assert_eq!(done.close(), Some(Close::Delimited));
    assert_eq!(done.next(0).err(), Some(Close::Delimited));

    let (_, _, next) = final_answer(asked_get().read(answer_head).expect("an answer"));
    assert_eq!(
        its_content(next).finish().err(),
        Some(Failed::Content(Malformed::Truncated))
    );
    // A content its length frames leaves the connection to the next.
    let framed = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    let (_, _, next) = final_answer(asked_get().read(framed).expect("an answer"));
    assert!(!its_content(next).close_delimited());
}

// Ports ureq-proto 0.7.2: client/test/state_recv_body.rs recv_body_chunked_partial, recv_body_chunked_full
/// Verifies: REQ-HTTP-11, REQ-HTTP-13. Technique: state-transition. Oracle: specification.
#[test]
fn an_answer_s_chunks_are_read_as_they_come_each_chunk_s_data_where_it_lies() {
    // State transition per reading: a chunk's line waited for whole, its
    // data handed on in place, the chunk's end and the last chunk read on.
    // Upstream copies chunks out together; a reading here names one chunk's
    // data, so a whole content takes one reading per chunk and one for its
    // end.
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let reader = || its_content(final_answer(asked_get().read(chunked).expect("an answer")).2);
    let mut downloading = reader();
    for (input, taken, content, ended) in [
        (&b"5\r"[..], 0, 0..0, false),
        (b"5\r\nhel", 6, 3..6, false),
        (b"lo", 2, 0..2, false),
        (b"\r\n", 2, 2..2, false),
        (b"0\r\n\r\n", 5, 5..5, true),
    ] {
        let piece = downloading.read(input).expect("content");
        assert_eq!(piece, Piece { taken, content }, "{input:?}");
        assert_eq!(downloading.ended(), ended, "{input:?}");
    }
    let mut downloading = reader();
    let input = b"5\r\nhello\r\n0\r\n\r\n";
    let first = downloading.read(input).expect("content");
    assert_eq!(
        first,
        Piece {
            taken: 8,
            content: 3..8
        }
    );
    let second = downloading.read(&input[8..]).expect("its end");
    assert_eq!(
        second,
        Piece {
            taken: 7,
            content: 7..7
        }
    );
    assert!(downloading.ended());
    assert_eq!(downloading.finish().expect("done").close(), None);
}

// Ports ureq-proto 0.7.2: client/test/state_recv_body.rs recv_body_content_length
/// Verifies: REQ-HTTP-8, REQ-HTTP-13. Technique: boundary. Oracle: specification.
#[test]
fn an_answer_s_length_is_read_across_readings_to_its_end() {
    let (_, _, next) = final_answer(
        asked_get()
            .read(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            .expect("an answer"),
    );
    let mut downloading = its_content(next);
    assert_eq!(
        downloading.read(b"hel").expect("content"),
        Piece {
            taken: 3,
            content: 0..3
        }
    );
    assert!(!downloading.ended());
    assert_eq!(
        downloading.read(b"loNEXT").expect("content"),
        Piece {
            taken: 2,
            content: 0..2
        }
    );
    assert!(downloading.ended());
}

// Ports ureq-proto 0.7.2: error.rs test_chunk_len_not_ascii, test_chunk_len_not_a_number, test_chunk_expected_crlf
/// Verifies: REQ-HTTP-11. Technique: partition. Oracle: specification.
#[test]
fn a_malformed_chunk_line_in_an_answer_fails_the_exchange() {
    // Partition: a size of no digit, of letters past f, digits followed by
    // what no extension is -- one refusal for all three, ChunkLine.
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for body in [
        &b"\xff\r\ndata\r\n"[..],
        b"xyz\r\ndata\r\n",
        b"5abcdefghijabcdefghijabcdefghij\r\n",
    ] {
        let input = [&chunked[..], body].concat();
        assert_eq!(
            answered(asked_get(), &input),
            Outcome::Failed(Failed::Content(Malformed::ChunkLine)),
            "{body:?}"
        );
    }
}

// Ports ureq-proto 0.7.2: client/test/state_cleanup.rs reuse_without_send_body, reuse_with_send_body, reuse_without_recv_body
/// Verifies: REQ-HTTP-9, REQ-HTTP-24. Technique: partition. Oracle: specification.
#[test]
fn a_framed_exchange_leaves_its_connection_fit_for_the_next_request() {
    // Partition: content in neither direction, in the answer alone, in both;
    // an answer to HEAD with neither framing field.
    let hello = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    assert_eq!(answered(asked_get(), hello), answer(200, b"hello", Ok(())));
    assert_eq!(
        answered(asked_head(), b"HTTP/1.1 200 OK\r\n\r\n"),
        answer(200, b"", Ok(()))
    );
    let mut uploading =
        then_uploading(send(framed(built("POST", "/", &[HOST]), Framing::Length(2))).1);
    let mut out = Vec::new();
    uploading.write(b"hi", &mut out).expect("the content");
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(answered(receiving, hello), answer(200, b"hello", Ok(())));
}

// Ports ureq-proto 0.7.2: client/test/state_cleanup.rs close_due_to_client_connection_close, close_due_to_client_connection_close_capitalized, amended_connection_close_must_close
/// Verifies: REQ-HTTP-10, REQ-HTTP-24. Technique: partition. Oracle: specification.
#[test]
fn the_client_s_close_is_written_by_the_machine_and_ends_the_connection() {
    // A caller's Connection field is refused in any case and any list (the
    // machine writes it); closing writes it, and the connection closes
    // whatever the answer.
    for value in ["close", "Close", "keep-alive, Close"] {
        assert_eq!(
            idle()
                .request(
                    built("GET", "/", &[HOST, ("connection", value)]),
                    Framing::Empty
                )
                .err(),
            Some(Invalid::Framing { name: "Connection" }),
            "{value}"
        );
    }
    let (out, _) = send(framed(built("GET", "/", &[HOST]), Framing::Empty).closing());
    assert_eq!(
        out,
        b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(
        answered(asked_closing(), OK_EMPTY),
        answer(200, b"", Err(Close::Client))
    );
}

// Ports ureq-proto 0.7.2: client/test/state_cleanup.rs close_due_to_server_connection_close, close_due_to_server_connection_close_capitalized, close_due_to_server_connection_close_in_list
/// Verifies: REQ-HTTP-7, REQ-HTTP-24. Technique: partition. Oracle: specification.
#[test]
fn the_server_s_close_in_any_case_and_any_list_ends_the_connection() {
    // Partition of Connection's lists: the element alone, in another case,
    // among others, in a second field; a near miss keeps the connection.
    for fields in [
        &b"Connection: close\r\n"[..],
        b"Connection: Close\r\n",
        b"Connection: keep-alive, close\r\n",
        b"Connection: keep-alive\r\nConnection: close\r\n",
    ] {
        let input = [
            &b"HTTP/1.1 200 OK\r\n"[..],
            fields,
            b"Content-Length: 0\r\n\r\n",
        ]
        .concat();
        assert_eq!(
            answered(asked_get(), &input),
            answer(200, b"", Err(Close::Server)),
            "{fields:?}"
        );
    }
    let closed = b"HTTP/1.1 200 OK\r\nConnection: closed\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(answered(asked_get(), closed), answer(200, b"", Ok(())));
}

// Ports ureq-proto 0.7.2: error.rs test_http_parse_fail, test_http_parse_too_many_headers
/// Verifies: REQ-HTTP-1, REQ-HTTP-2. Technique: partition. Oracle: specification.
#[test]
fn an_answer_s_head_that_does_not_read_fails_the_exchange() {
    // Partition: a status line without its space, a head past its limit of
    // fields.
    assert_eq!(
        asked_get().read(b"HTTP/1.1200 OK\r\n\r\n").err(),
        Some(Failed::Head(Error::StatusLine))
    );
    let fields: Vec<String> = (0..1_000)
        .map(|field| format!("X-Header-{field}: value\r\n"))
        .collect();
    let input = format!("HTTP/1.1 200 OK\r\n{}\r\n", fields.concat());
    assert_eq!(
        asked_get().read(input.as_bytes()).err(),
        Some(Failed::Head(Error::Crowded {
            most: LIMITS.head.fields
        }))
    );
}

/// Verifies: REQ-HTTP-10, REQ-HTTP-15. Technique: partition. Oracle: specification.
#[test]
fn every_field_the_machine_writes_is_refused_from_its_caller_in_any_case() {
    // Partition: each of the nine fields that frame a message or rule its
    // connection, as RFC 9110 spells it, in lower and in upper case.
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
    for name in OWN {
        for spelt in [
            name.to_owned(),
            name.to_ascii_lowercase(),
            name.to_ascii_uppercase(),
        ] {
            let request = built("POST", "/", &[HOST, ("Accept", "*/*"), (&spelt, "x")]);
            assert_eq!(
                idle().request(request, Framing::Empty).err(),
                Some(Invalid::Framing { name }),
                "{spelt}"
            );
        }
    }
    assert_eq!(
        idle().request(built("GET", "/", &[]), Framing::Empty).err(),
        Some(Invalid::FieldValue)
    );
}

/// Verifies: REQ-HTTP-3, REQ-HTTP-10. Technique: partition. Oracle: specification.
#[test]
fn the_machine_writes_its_own_fields_after_the_caller_s_exactly() {
    // Partition of what a request asks of its connection -- nothing, its
    // close, a switch, both -- and of its content: none, none by length,
    // some by length or by chunks, an expectation where there is content.
    let cases = [
        (Framing::Empty, false, false, None, "", "receiving"),
        (Framing::Empty, true, false, None, "", "receiving"),
        (
            Framing::Length(0),
            true,
            false,
            None,
            "Content-Length: 0\r\n",
            "receiving",
        ),
        (
            Framing::Length(5),
            true,
            false,
            None,
            "Content-Length: 5\r\nExpect: 100-continue\r\n",
            "awaiting",
        ),
        (
            Framing::Chunked,
            false,
            true,
            None,
            "Transfer-Encoding: chunked\r\nConnection: close\r\n",
            "uploading",
        ),
        (
            Framing::Empty,
            false,
            false,
            Some("websocket"),
            "Upgrade: websocket\r\nConnection: upgrade\r\n",
            "receiving",
        ),
        (
            Framing::Chunked,
            true,
            true,
            Some("h2c"),
            "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\nUpgrade: h2c\r\n\
             Connection: upgrade, close\r\n",
            "awaiting",
        ),
    ];
    for (framing, expecting, closing, protocol, own, state) in cases {
        let mut requesting = framed(built("PUT", "/x", &[HOST]), framing);
        if expecting {
            requesting = requesting.expecting();
        }
        if closing {
            requesting = requesting.closing();
        }
        if let Some(protocol) = protocol {
            requesting = requesting.upgrading(protocol).expect("a protocol");
        }
        let (out, next) = send(requesting);
        assert_eq!(
            String::from_utf8_lossy(&out),
            format!("PUT /x HTTP/1.1\r\nHost: a.test\r\n{own}\r\n")
        );
        let reached = match next {
            Sent::Awaiting(_) => "awaiting",
            Sent::Uploading(_) => "uploading",
            Sent::Receiving(_) => "receiving",
        };
        assert_eq!(reached, state, "{own:?}");
    }
    for protocol in ["", " websocket", "websocket\t", "web\r\nsocket", "a\0b"] {
        assert_eq!(
            framed(built("GET", "/", &[HOST]), Framing::Empty)
                .upgrading(protocol)
                .err(),
            Some(Invalid::FieldValue),
            "{protocol:?}"
        );
    }
}

/// Verifies: REQ-HTTP-14, REQ-HTTP-20. Technique: boundary. Oracle: specification.
#[test]
fn interim_answers_are_held_to_their_limit_while_awaiting_and_after() {
    // Boundary: as many interim answers as the limit passed over, one more
    // refused, in either state.
    let mut awaiting = asked_put(Framing::Length(1));
    for _ in 0..LIMITS.interim {
        awaiting = awaited_past(awaiting, PROCESSING);
    }
    assert_eq!(
        awaiting.read(PROCESSING).err(),
        Some(Failed::Interim {
            most: LIMITS.interim
        })
    );
    let mut receiving = asked_get();
    for _ in 0..LIMITS.interim {
        receiving = past(receiving, EARLY);
    }
    assert_eq!(
        receiving.read(CONTINUE).err(),
        Some(Failed::Interim {
            most: LIMITS.interim
        })
    );
}

/// Verifies: REQ-HTTP-20. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn interim_answers_are_counted_over_the_whole_exchange_but_the_100_that_ends_the_wait() {
    // State transition: Awaiting -> Uploading -> Receiving, the count
    // carried along; the 100 that ends the wait is not counted, one after
    // it is.
    let awaiting = awaited_past(asked_put(Framing::Length(1)), PROCESSING);
    let awaiting = awaited_past(awaiting, EARLY);
    let Awaited::Continue { mut uploading, .. } =
        awaiting.read(CONTINUE).expect("an interim answer")
    else {
        panic!("no continue");
    };
    let mut out = Vec::new();
    uploading.write(b"x", &mut out).expect("the content");
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    let receiving = past(past(receiving, CONTINUE), PROCESSING);
    assert_eq!(
        receiving.read(EARLY).err(),
        Some(Failed::Interim {
            most: LIMITS.interim
        })
    );
}

/// Verifies: REQ-HTTP-1, REQ-HTTP-2, REQ-HTTP-9. Technique: partition. Oracle: specification.
#[test]
fn an_interim_answer_s_framing_fields_frame_nothing_and_a_head_that_does_not_read_fails_the_wait() {
    // Partition: a framing field on a 100, a 102, a 103 or a 101, whatever
    // the state -- held to the grammar, and no content read (RFC 9112
    // section 6.3, rule 1); one that does not read; a head that does not
    // read while awaiting; a beginning of one waited for.
    let continued = b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n";
    assert!(matches!(
        asked_put(Framing::Chunked).read(continued),
        Ok(Awaited::Continue { taken, .. }) if taken == continued.len()
    ));
    let processing = b"HTTP/1.1 102 Processing\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(matches!(
        asked_put(Framing::Chunked).read(processing),
        Ok(Awaited::Waiting { taken, .. }) if taken == processing.len()
    ));
    past(
        asked_get(),
        b"HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\n",
    );
    let switched = b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n";
    assert!(matches!(
        asked_upgrade().read(switched),
        Ok(Heard::Switched { taken, .. }) if taken == switched.len()
    ));
    assert_eq!(
        asked_get()
            .read(b"HTTP/1.1 103 Early Hints\r\nContent-Length: 5, 5\r\n\r\n")
            .err(),
        Some(Failed::Unframed(Unframed::Length))
    );
    assert_eq!(
        asked_put(Framing::Chunked)
            .read(b"HTTP/1.1 100 Continue\n\n")
            .err(),
        Some(Failed::Head(Error::BareLineFeed { line: 1 }))
    );
    let awaited = asked_put(Framing::Chunked)
        .read(b"HTTP/1.1 10")
        .expect("a beginning");
    assert!(
        matches!(awaited, Awaited::Waiting { taken: 0, .. }),
        "{awaited:?}"
    );
}

/// Verifies: REQ-HTTP-8, REQ-HTTP-12, REQ-HTTP-24. Technique: partition. Oracle: specification.
#[test]
fn an_upload_is_finished_refused_or_abandoned_as_its_framing_allows() {
    // Partition of an upload's ends: short of its length, trailers on a
    // length, trailers on chunks, abandoned for an early answer.
    let upload = |framing| then_uploading(send(framed(built("POST", "/", &[HOST]), framing)).1);
    let mut out = Vec::new();
    let mut short = upload(Framing::Length(5));
    short.write(b"hel", &mut out).expect("a part");
    assert_eq!(
        short.finish(&Fields::default(), &mut out).err(),
        Some(Unwritten::Short { left: 2 })
    );
    let trailers = Fields::default()
        .with("Expires", "never")
        .expect("a trailer");
    let mut whole = upload(Framing::Length(3));
    whole.write(b"abc", &mut out).expect("the content");
    assert_eq!(
        whole.finish(&trailers, &mut out).err(),
        Some(Unwritten::Trailers)
    );

    let (mut out, next) = send(framed(built("POST", "/", &[HOST]), Framing::Chunked));
    let head = out.len();
    let mut chunked = then_uploading(next);
    chunked.write(b"abc", &mut out).expect("a chunk");
    let receiving = chunked.finish(&trailers, &mut out).expect("its end");
    assert_eq!(&out[head..], b"3\r\nabc\r\n0\r\nExpires: never\r\n\r\n");
    assert_eq!(answered(receiving, OK_EMPTY), answer(200, b"", Ok(())));

    let mut abandoned = upload(Framing::Length(1_000));
    abandoned
        .write(b"the first part", &mut out)
        .expect("a part");
    let too_large = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        answered(abandoned.abandon(), too_large),
        answer(413, b"", Err(Close::Unsent))
    );
}

/// Verifies: REQ-HTTP-9, REQ-HTTP-11, REQ-HTTP-12. Technique: partition. Oracle: specification.
#[test]
fn a_download_is_finished_only_once_its_content_has_ended() {
    // Partition: a length not read whole, finished and closed; chunks read
    // whole with their trailers, kept apart; chunks that do not read.
    let length = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    let reader =
        |input: &[u8]| its_content(final_answer(asked_get().read(input).expect("an answer")).2);
    let mut early = reader(length);
    early.read(b"hel").expect("a part");
    assert_eq!(
        early.finish().err(),
        Some(Failed::Content(Malformed::Truncated))
    );
    let mut cut = reader(length);
    cut.read(b"hel").expect("a part");
    assert_eq!(
        cut.close().err(),
        Some(Failed::Content(Malformed::Truncated))
    );

    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut downloading = reader(chunked);
    assert!(downloading.trailers().is_empty());
    let body = b"3\r\nabc\r\n0\r\nExpires: never\r\nX-Checksum: 9\r\n\r\n";
    let mut at = 0;
    while !downloading.ended() {
        at += downloading.read(&body[at..]).expect("content").taken;
    }
    assert_eq!(at, body.len());
    assert_eq!(downloading.trailers().text("expires"), Some("never"));
    assert_eq!(downloading.trailers().text("X-Checksum"), Some("9"));
    assert_eq!(downloading.finish().expect("done").next(0).err(), None);

    let mut framing_trailer = reader(chunked);
    framing_trailer.read(b"3\r\nabc").expect("a chunk");
    assert_eq!(
        framing_trailer
            .read(b"\r\n0\r\nContent-Length: 9\r\n\r\n")
            .err(),
        Some(Failed::Content(Malformed::Untrailed {
            name: "Content-Length"
        }))
    );

    let mut broken = reader(chunked);
    assert_eq!(
        broken.read(b"3\r\nabcX"),
        Ok(Piece {
            taken: 6,
            content: 3..6
        })
    );
    assert_eq!(
        broken.read(b"X").err(),
        Some(Failed::Content(Malformed::ChunkEnd))
    );
}

/// Verifies: REQ-HTTP-24. Technique: state-transition. Oracle: specification.
#[test]
fn a_done_exchange_hands_its_connection_back_only_with_nothing_left_over() {
    // State transition: Done -> Idle where no byte came beyond the answer,
    // and that connection carries the next exchange; bytes no request asked
    // for close it, and a reason to close stands before them.
    let (_, taken, next) = final_answer(asked_get().read(OK_EMPTY).expect("an answer"));
    assert_eq!(taken, OK_EMPTY.len());
    let done = its_end(next);
    assert_eq!(done.close(), None);
    let fit = done.next(0).expect("a connection fit for the next");
    assert_eq!(fit, idle());
    let requesting = fit
        .request(built("GET", "/again", &[HOST]), Framing::Empty)
        .expect("a request");
    let (out, next) = send(requesting);
    assert_eq!(out, b"GET /again HTTP/1.1\r\nHost: a.test\r\n\r\n");
    assert_eq!(
        answered(then_receiving(next), OK_EMPTY),
        answer(200, b"", Ok(()))
    );

    let left_over = [OK_EMPTY, b"HTTP"].concat();
    assert_eq!(
        answered(asked_get(), &left_over),
        answer(200, b"", Err(Close::Excess))
    );
    assert_eq!(
        answered(asked_closing(), &left_over),
        answer(200, b"", Err(Close::Client))
    );
}

/// Verifies: REQ-HTTP-24. Technique: partition. Oracle: specification.
#[test]
fn the_first_reason_to_close_is_the_one_kept() {
    // Partition of reasons met together: the client's before the server's,
    // an unsent content before the server's, a tunnel before the server's,
    // the server's before a content to the close.
    let close = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        answered(asked_closing(), close),
        answer(200, b"", Err(Close::Client))
    );
    let awaited = asked_put(Framing::Length(5))
        .read(close)
        .expect("an answer");
    let Awaited::Answered(heard) = awaited else {
        panic!("no answer: {awaited:?}");
    };
    assert_eq!(its_end(final_answer(heard).2).close(), Some(Close::Unsent));
    assert_eq!(
        answered(
            asked_connect(),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        ),
        answer(200, b"", Err(Close::Tunnel))
    );
    assert_eq!(
        answered(
            asked_get(),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it"
        ),
        answer(200, b"all of it", Err(Close::Server))
    );
}

/// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
#[test]
fn every_failure_says_what_and_the_cause_beneath_it() {
    let cases = [
        (
            Failed::Head(Error::Version),
            "the answer's head does not read",
            Some(Error::Version.to_string()),
        ),
        (
            Failed::Unframed(Unframed::Both),
            "the answer's content is not framed as one reading allows",
            Some(Unframed::Both.to_string()),
        ),
        (
            Failed::Content(Malformed::Truncated),
            "the answer's content does not read",
            Some(Malformed::Truncated.to_string()),
        ),
        (
            Failed::Interim { most: 4 },
            "the server sent more than 4 interim answers",
            None,
        ),
        (
            Failed::Unoffered,
            "the server switched protocols where the request offered no switch",
            None,
        ),
        (
            Failed::Uncontinued,
            "the server switched protocols before the 100 Continue the request expected",
            None,
        ),
    ];
    for (failed, says, cause) in cases {
        assert_eq!(failed.to_string(), says);
        assert_eq!(failed.source().map(ToString::to_string), cause);
        let whole = said(&failed);
        let expected = match &cause {
            Some(cause) => format!("{says}: {cause}"),
            None => says.to_owned(),
        };
        assert_eq!(whole, expected);
    }
}

/// What an answer is expected to come to, as a table writes it.
#[derive(Debug, Clone, Copy)]
enum Expected {
    /// The input ended inside a head.
    Waiting,
    /// A `101` that took so many bytes.
    Switched(usize),
    /// A final answer: its status, its content, its connection's fate.
    Answered(u16, &'static [u8], Result<(), Close>),
    /// The exchange failed.
    Failed(Failed),
}

impl Expected {
    /// The outcome it says.
    fn outcome(self) -> Outcome {
        match self {
            Self::Waiting => Outcome::Waiting,
            Self::Switched(taken) => Outcome::Switched { taken },
            Self::Answered(status, content, next) => answer(status, content, next),
            Self::Failed(failed) => Outcome::Failed(failed),
        }
    }
}

/// One of hyper's rules of a client's reading: its H-id, the request the
/// answer answers, the answer as it came before its connection closed, and
/// what atomos makes of it.
type AnswerRule = (&'static str, fn() -> Receiving, &'static [u8], Expected);

/// hyper 1.13.1's rules of a side C, each row named by its H-id.
const ANSWER_RULES: &[AnswerRule] = &[
    ("H-01", asked_get, b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", Expected::Failed(Failed::Head(Error::StatusLine))),
    ("H-02", asked_get, b"HTTP/1.1 200 OK\nContent-Length: 0\n\n", Expected::Failed(Failed::Head(Error::BareLineFeed { line: 1 }))),
    ("H-03", asked_get, b"HTTP/1.1 200 OK\rX\r\n\r\n", Expected::Failed(Failed::Head(Error::BareCarriageReturn { line: 1 }))),
    ("H-14", asked_get, b"HTTP/1.2 200 OK\r\n\r\n", Expected::Failed(Failed::Head(Error::Version))),
    ("H-15", asked_get, b"hello", Expected::Waiting),
    ("H-15", asked_get, b"hello\r\n\r\n", Expected::Failed(Failed::Head(Error::StatusLine))),
    ("H-16", asked_get, b"HTTP/1.1 20 OK\r\n\r\n", Expected::Failed(Failed::Head(Error::Status))),
    ("H-16", asked_get, b"HTTP/1.1 099 X\r\n\r\n", Expected::Failed(Failed::Head(Error::Status))),
    ("H-16", asked_get, b"HTTP/1.1 600 X\r\n\r\n", Expected::Failed(Failed::Head(Error::Status))),
    ("H-17", asked_get, b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-18", asked_get, b"HTTP/1.1 200 O\x01K\r\n\r\n", Expected::Failed(Failed::Head(Error::Reason))),
    ("H-19", asked_get, b"HTTP/1.1 200 OK\r\n:x\r\n\r\n", Expected::Failed(Failed::Head(Error::FieldName { line: 2 }))),
    ("H-21", asked_get, b"HTTP/1.1 200 OK\r\nFoo : b\r\n\r\n", Expected::Failed(Failed::Head(Error::FieldName { line: 2 }))),
    ("H-23", asked_get, b"HTTP/1.1 200 OK\r\nA: b\r\n c\r\n\r\n", Expected::Failed(Failed::Head(Error::Folded { line: 3 }))),
    ("H-24", asked_get, b"HTTP/1.1 200 OK\r\nA: b\x00c\r\n\r\n", Expected::Failed(Failed::Head(Error::FieldValue { line: 2 }))),
    ("H-25", asked_get, b"HTTP/1.1 200 OK\r\nA: \xff\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-26", asked_get, b"HTTP/1.1 200 OK\r\nA:\t b \t\r\nB:\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-35", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Length))),
    ("H-36", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551614\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Large { length: 18_446_744_073_709_551_614, most: LIMITS.length }))),
    ("H-37", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 0005\r\n\r\nhello", Expected::Answered(200, b"hello", Ok(()))),
    ("H-53", asked_get, b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-53", asked_get, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-54", asked_get, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nDATA", Expected::Failed(Failed::Unoffered)),
    ("H-54", asked_upgrade, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nDATA", Expected::Switched(48)),
    ("H-55", asked_get, b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", Expected::Answered(204, b"", Ok(()))),
    ("H-55", asked_get, b"HTTP/1.1 204 No Content\r\n\r\n", Expected::Answered(204, b"", Ok(()))),
    ("H-55", asked_get, b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", Expected::Answered(304, b"", Ok(()))),
    ("H-55", asked_get, b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", Expected::Answered(304, b"", Ok(()))),
    ("H-56", asked_head, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-56", asked_head, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-57", asked_connect, b"HTTP/1.1 200 OK\r\n\r\n", Expected::Answered(200, b"", Err(Close::Tunnel))),
    ("H-57", asked_connect, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Err(Close::Tunnel))),
    ("H-57", asked_connect, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n", Expected::Answered(200, b"", Err(Close::Tunnel))),
    ("H-57", asked_connect, b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", Expected::Answered(407, b"", Ok(()))),
    ("H-58", asked_get, b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Expected::Failed(Failed::Head(Error::Version))),
    ("H-59", asked_get, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabc", Expected::Failed(Failed::Unframed(Unframed::Coding))),
    ("H-59", asked_get, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Coding))),
    ("H-59", asked_get, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Coding))),
    ("H-59", asked_get, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding:  ChUnKeD \r\n\r\n0\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Coding))),
    ("H-59", asked_get, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n3\r\nabc\r\n0\r\n\r\n", Expected::Answered(200, b"abc", Ok(()))),
    ("H-60", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Both))),
    ("H-61", asked_get, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n", Expected::Failed(Failed::Unframed(Unframed::Both))),
    ("H-62", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 3, 4\r\n\r\nabc", Expected::Failed(Failed::Unframed(Unframed::Length))),
    ("H-62", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\n\r\nabc", Expected::Failed(Failed::Unframed(Unframed::Length))),
    ("H-62", asked_get, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", Expected::Failed(Failed::Unframed(Unframed::Length))),
    ("H-63", asked_get, b"HTTP/1.1 200 OK\r\n\r\nabc", Expected::Answered(200, b"abc", Err(Close::Delimited))),
    ("H-64", asked_get, b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", Expected::Failed(Failed::Head(Error::Version))),
    ("H-64", asked_get, b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Err(Close::Server))),
    ("H-64", asked_get, b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n", Expected::Answered(200, b"", Ok(()))),
    ("H-79", asked_get, b"HTTP/1.1 200 OK\r\n\r\nab", Expected::Answered(200, b"ab", Err(Close::Delimited))),
];

/// Verifies: REQ-HTTP-1, REQ-HTTP-4, REQ-HTTP-8, REQ-HTTP-9, REQ-HTTP-21, REQ-HTTP-24.
/// Technique: decision-table. Oracle: specification (hyper 1.13.1's rules, read strictly).
#[test]
fn hyper_s_rules_of_reading_an_answer_are_held_to_the_strict_reading() {
    for &(id, asked, input, expected) in ANSWER_RULES {
        assert_eq!(
            answered(asked(), input),
            expected.outcome(),
            "{id}: {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

/// Verifies: REQ-HTTP-7. Technique: partition. Oracle: specification.
#[test]
fn hyper_s_rules_of_an_answer_s_field_values_are_held_as_the_grammar_reads_them() {
    // H-25: obs-text taken, opaque; H-26: white space around a value left
    // out, an empty value read.
    for (id, input, name, value) in [
        (
            "H-25",
            &b"HTTP/1.1 200 OK\r\nA: \xff\r\nContent-Length: 0\r\n\r\n"[..],
            "A",
            &b"\xff"[..],
        ),
        (
            "H-26",
            b"HTTP/1.1 200 OK\r\nA:\t b \t\r\nB:\r\nContent-Length: 0\r\n\r\n",
            "A",
            b"b",
        ),
        (
            "H-26",
            b"HTTP/1.1 200 OK\r\nA:\t b \t\r\nB:\r\nContent-Length: 0\r\n\r\n",
            "B",
            b"",
        ),
    ] {
        let (response, _, _) = final_answer(asked_get().read(input).expect("an answer"));
        assert_eq!(response.fields().get(name), Some(value), "{id}");
    }
}

/// Verifies: REQ-HTTP-2, REQ-HTTP-14. Technique: boundary. Oracle: specification.
#[test]
fn hyper_s_limits_of_an_answer_s_head_are_held_by_atomos_s_own() {
    // Boundary of each of the head's limits, one past it.
    let head = |lines: &[String], ended: bool| {
        let mut input = b"HTTP/1.1 200 OK\r\n".to_vec();
        for line in lines {
            input.extend_from_slice(line.as_bytes());
            input.extend_from_slice(b"\r\n");
        }
        if ended {
            input.extend_from_slice(b"\r\n");
        }
        input
    };
    let many = vec!["X: 1".to_owned(); LIMITS.head.fields + 1];
    let long_name = vec![format!("{}: b", "A".repeat(65_536))];
    let large: Vec<String> = (0..70)
        .map(|field| format!("X-{field}: {}", "v".repeat(1_000)))
        .collect();
    let rows = [
        (
            "H-27",
            head(&many, true),
            Error::Crowded {
                most: LIMITS.head.fields,
            },
        ),
        (
            "H-28",
            head(&long_name, true),
            Error::Long {
                line: 2,
                most: LIMITS.head.line,
            },
        ),
        (
            "H-29",
            head(&large, true),
            Error::Large {
                most: LIMITS.head.head,
            },
        ),
        (
            "H-30",
            head(&large, false),
            Error::Large {
                most: LIMITS.head.head,
            },
        ),
    ];
    for (id, input, error) in rows {
        assert_eq!(
            asked_get().read(&input).err(),
            Some(Failed::Head(error)),
            "{id}"
        );
    }
    let at_the_limit = head(&many[1..], true);
    assert_eq!(
        answered(asked_get(), &at_the_limit),
        answer(200, b"", Err(Close::Delimited)),
        "H-27"
    );
}

/// A request as its caller builds it, and the content it sends.
#[derive(Debug)]
struct Upload {
    /// Its method; its target is `/`.
    method: &'static str,
    /// Its fields.
    fields: &'static [(&'static str, &'static str)],
    /// Its content's framing.
    framing: Framing,
    /// Whether it asks its connection closed.
    closing: bool,
    /// Its content, in the pieces written.
    pieces: &'static [&'static [u8]],
    /// Its trailers.
    trailers: &'static [(&'static str, &'static str)],
}

/// A `GET` of no content, the base of the rows below.
const GET: Upload = Upload {
    method: "GET",
    fields: &[HOST],
    framing: Framing::Empty,
    closing: false,
    pieces: &[],
    trailers: &[],
};

/// Why a request was not sent whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unsent {
    /// Its head was refused.
    Invalid(Invalid),
    /// Its content was refused.
    Unwritten(Unwritten),
}

/// What `upload` writes on its connection.
fn uploaded(upload: &Upload) -> Result<Vec<u8>, Unsent> {
    let request = built(upload.method, "/", upload.fields);
    let requesting = idle()
        .request(request, upload.framing)
        .map_err(Unsent::Invalid)?;
    let requesting = if upload.closing {
        requesting.closing()
    } else {
        requesting
    };
    let (mut out, next) = send(requesting);
    if let Sent::Uploading(mut uploading) = next {
        for piece in upload.pieces {
            uploading
                .write(piece, &mut out)
                .map_err(Unsent::Unwritten)?;
        }
        let trailers = upload
            .trailers
            .iter()
            .try_fold(Fields::default(), |fields, (name, value)| {
                fields.with(name, value)
            })
            .expect("trailers of the grammar");
        uploading
            .finish(&trailers, &mut out)
            .map_err(Unsent::Unwritten)?;
    }
    Ok(out)
}

/// One of hyper's rules of a client's writing: its H-id, the request, and
/// what atomos writes of it.
type RequestRule = (&'static str, Upload, Result<&'static [u8], Unsent>);

/// hyper 1.13.1's rules of a side E-C, each row named by its H-id.
const REQUEST_RULES: &[RequestRule] = &[
    ("H-92", Upload { method: "POST", framing: Framing::Chunked, pieces: &[b"hallo"], trailers: &[("Expires", "never")], ..GET }, Ok(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhallo\r\n0\r\nExpires: never\r\n\r\n")),
    ("H-93", Upload { method: "POST", framing: Framing::Chunked, pieces: &[b"0123456789"], ..GET }, Ok(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n")),
    ("H-94", Upload { method: "POST", framing: Framing::Length(3), pieces: &[b"hello"], ..GET }, Err(Unsent::Unwritten(Unwritten::Excess { length: 3 }))),
    ("H-94", Upload { method: "POST", framing: Framing::Length(5), pieces: &[b"hel"], ..GET }, Err(Unsent::Unwritten(Unwritten::Short { left: 2 }))),
    ("H-96", GET, Ok(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")),
    ("H-96", Upload { fields: &[HOST, ("Content-Length", "0")], ..GET }, Err(Unsent::Invalid(Invalid::Framing { name: "Content-Length" }))),
    ("H-97", Upload { method: "POST", framing: Framing::Length(2), pieces: &[b"hi"], ..GET }, Ok(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\nhi")),
    ("H-98", Upload { method: "POST", fields: &[HOST, ("Transfer-Encoding", "gzip")], framing: Framing::Chunked, ..GET }, Err(Unsent::Invalid(Invalid::Framing { name: "Transfer-Encoding" }))),
    ("H-98", Upload { method: "POST", fields: &[HOST, ("Content-Length", "5")], framing: Framing::Chunked, ..GET }, Err(Unsent::Invalid(Invalid::Framing { name: "Content-Length" }))),
    ("H-99", Upload { method: "POST", framing: Framing::Chunked, pieces: &[b"hallo"], ..GET }, Ok(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhallo\r\n0\r\n\r\n")),
    ("H-99", Upload { framing: Framing::Chunked, pieces: &[b"hallo"], ..GET }, Ok(b"GET / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhallo\r\n0\r\n\r\n")),
    ("H-99", Upload { method: "POST", framing: Framing::Length(5), pieces: &[b"hallo"], ..GET }, Ok(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhallo")),
    ("H-100", Upload { closing: true, ..GET }, Ok(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")),
    ("H-101", Upload { fields: &[], ..GET }, Err(Unsent::Invalid(Invalid::FieldValue))),
    ("H-101", Upload { fields: &[HOST, ("host", "b.test")], ..GET }, Err(Unsent::Invalid(Invalid::FieldValue))),
];

/// Verifies: REQ-HTTP-3, REQ-HTTP-8, REQ-HTTP-10, REQ-HTTP-12, REQ-HTTP-15, REQ-HTTP-24.
/// Technique: decision-table. Oracle: specification (hyper 1.13.1's rules, read strictly).
#[test]
fn hyper_s_rules_of_writing_a_request_are_held_to_the_strict_writing() {
    // H-97: no version is chosen -- every request line is HTTP/1.1, and
    // an unknown length is never sent as none.
    for (id, upload, expected) in REQUEST_RULES {
        assert_eq!(
            uploaded(upload),
            expected.map(<[u8]>::to_vec),
            "{id}: {upload:?}"
        );
    }
    // H-100: the close the request asked for stands whatever the answer.
    assert_eq!(
        answered(
            asked_closing(),
            b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"
        ),
        answer(200, b"", Err(Close::Client)),
        "H-100"
    );
}

/// Verifies: REQ-HTTP-12. Technique: partition. Oracle: specification (RFC 9110 section 6.5.1).
#[test]
fn a_trailer_that_frames_routes_or_rules_the_connection_is_refused_from_the_caller() {
    // H-92: hyper drops such a trailer silently; atomos refuses it whole,
    // nothing of the end written (RFC 9110 section 6.5.1: a sender MUST NOT
    // generate a trailer its definition does not permit there). Partition:
    // each such field, after a trailer that may be one, in any case.
    for name in [
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Expect",
        "TE",
        "Trailer",
        "Keep-Alive",
        "Proxy-Connection",
        "Host",
    ] {
        for spelt in [name.to_owned(), name.to_ascii_lowercase()] {
            let uploading =
                then_uploading(send(framed(built("POST", "/", &[HOST]), Framing::Chunked)).1);
            let trailers = Fields::default()
                .with("Expires", "never")
                .and_then(|trailers| trailers.with(&spelt, "5"))
                .expect("trailers of the grammar");
            let mut out = Vec::new();
            assert_eq!(
                uploading.finish(&trailers, &mut out).err(),
                Some(Unwritten::Untrailed { name }),
                "H-92: {spelt}"
            );
            assert_eq!(out, b"", "H-92: {spelt}");
        }
    }
}

/// `downloading` fed `input`, every byte of it taken, piece by piece.
fn fed_whole(downloading: &mut Downloading, input: &[u8]) {
    let mut at = 0;
    while at < input.len() {
        let piece = downloading
            .read(&input[at..])
            .unwrap_or_else(|failed| panic!("{}", said(&failed)));
        assert!(piece.taken > 0, "{input:?} from {at}");
        at += piece.taken;
    }
}

// Item 2 of the brief httpsclient: a reader over a link that never
// closes asks for no byte past an answer's end: what is certain to come
// of the content is known at every step, at least one byte while it has
// not ended, and none once it has; and the trailer section alone left
// is said, so that a close there is judged as RFC 9112 section 9.8 lets
// a client judge it. Each framing's states are walked through; by RFC
// 9112 sections 6.2, 7.1 and 6.3 rule 8 the least a content's rest can
// be is its length left, a chunk's data and its line end and a last
// chunk and empty trailer section (7 bytes), one byte of a line or of a
// close-delimited content. What is left of a content its length frames
// is said as well, and of no other (RFC 9112 section 6.3, rule 6): a
// client says by it how much of an answer it had.
/// Verifies: REQ-HTTP-9. Technique: state-transition. Oracle: specification.
#[test]
fn what_is_certain_to_come_of_a_content_is_known_at_every_step() {
    let (_, _, next) = final_answer(
        asked_get()
            .read(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            .unwrap_or_else(|failed| panic!("{}", said(&failed))),
    );
    let mut length = its_content(next);
    assert_eq!((length.certain(), length.trailing()), (5, false));
    assert_eq!(length.left(), Some(5));
    fed_whole(&mut length, b"ab");
    assert_eq!((length.certain(), length.left()), (3, Some(3)));
    fed_whole(&mut length, b"cde");
    assert!(length.ended());
    assert_eq!((length.certain(), length.left()), (0, None));

    let (_, _, next) = final_answer(
        asked_get()
            .read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap_or_else(|failed| panic!("{}", said(&failed))),
    );
    let mut chunked = its_content(next);
    assert_eq!((chunked.certain(), chunked.trailing()), (1, false));
    fed_whole(&mut chunked, b"3\r\n");
    assert_eq!((chunked.certain(), chunked.left()), (3 + 7, None));
    fed_whole(&mut chunked, b"abc\r\n");
    assert_eq!((chunked.certain(), chunked.trailing()), (1, false));
    fed_whole(&mut chunked, b"0\r\n");
    assert_eq!((chunked.certain(), chunked.trailing()), (1, true));
    fed_whole(&mut chunked, b"\r\n");
    assert!(chunked.ended());
    assert_eq!((chunked.certain(), chunked.trailing()), (0, false));

    let (_, _, next) = final_answer(
        asked_get()
            .read(b"HTTP/1.1 200 OK\r\n\r\n")
            .unwrap_or_else(|failed| panic!("{}", said(&failed))),
    );
    let mut closing = its_content(next);
    fed_whole(&mut closing, b"anything");
    assert_eq!((closing.certain(), closing.trailing()), (1, false));
    assert_eq!(closing.left(), None);
}

// --- ureq-proto 0.7.3's client, ported ------------------------------------

// Ports ureq-proto 0.7.3: body.rs response_transfer_encoding_overrides_content_length; client/test/state_cleanup.rs forced_head_body_with_non_final_chunked_requires_close
/// Verifies: REQ-HTTP-8, REQ-HTTP-9. Technique: decision-table, partition. Oracle:
/// specification (decision 0395 point 3).
///
/// Upstream frames an answer's content by its last coding -- `gzip,
/// chunked` in chunks, any other list to the close -- the length beside it
/// passed over, and reads a `HEAD`'s answer framed `chunked, gzip` to the
/// close where asked; atomos reads `chunked` alone, so each row of
/// upstream's table is refused here: with a length beside it as both
/// fields, without one as a coding other than `chunked` alone, on a
/// `HEAD`'s answer too (its framing fields must still read, RFC 9112
/// section 6.3 rule 1), and in HTTP/1.0 as its version.
#[test]
fn an_answer_framed_by_a_list_of_codings_is_refused_whatever_its_last_coding() {
    let lists: [&[&str]; 5] = [
        &["gzip, chunked"],
        &["chunked, gzip"],
        &["chunked", "gzip"],
        &["gzip"],
        &["", " , "],
    ];
    for list in lists {
        let codings: String = list
            .iter()
            .flat_map(|coding| ["Transfer-Encoding: ", *coding, "\r\n"])
            .collect();
        let lengthy = format!("HTTP/1.1 200 OK\r\n{codings}Content-Length: 5\r\n\r\nhello");
        assert_eq!(
            asked_get().read(lengthy.as_bytes()).err(),
            Some(Failed::Unframed(Unframed::Both)),
            "{list:?}"
        );
        let bare = format!("HTTP/1.1 200 OK\r\n{codings}\r\n");
        assert_eq!(
            asked_get().read(bare.as_bytes()).err(),
            Some(Failed::Unframed(Unframed::Coding)),
            "{list:?}"
        );
        assert_eq!(
            asked_head().read(bare.as_bytes()).err(),
            Some(Failed::Unframed(Unframed::Coding)),
            "{list:?}"
        );
    }
    assert_eq!(
        asked_get()
            .read(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")
            .err(),
        Some(Failed::Head(Error::Version))
    );
}

// Ports ureq-proto 0.7.3: client/test/state_recv_response.rs interim_response_ignores_body_framing
/// Verifies: REQ-HTTP-9, REQ-HTTP-20. Technique: partition. Oracle: specification
/// (decision 0395 point 3).
///
/// Upstream passes over an interim answer whose length is no number;
/// atomos holds a `1xx`'s framing fields to their grammar though they
/// frame nothing (RFC 9110 section 8.6 lets no `1xx` send a length), so
/// upstream's input fails the exchange, waiting or not, while the same
/// answer with a length that reads is passed over and the wait goes on.
#[test]
fn an_interim_answer_whose_length_is_no_number_fails_the_exchange() {
    let unread = b"HTTP/1.1 103 Early Hints\r\nContent-Length: invalid\r\n\r\n";
    assert_eq!(
        asked_get().read(unread).err(),
        Some(Failed::Unframed(Unframed::Length))
    );
    assert_eq!(
        asked_put(Framing::Length(2)).read(unread).err(),
        Some(Failed::Unframed(Unframed::Length))
    );
    let read = b"HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\n";
    let heard = asked_get().read(read).expect("passed over");
    assert!(
        matches!(heard, Heard::Waiting { taken, .. } if taken == read.len()),
        "{heard:?}"
    );
}

// Ports ureq-proto 0.7.3: client/test/state_recv_response.rs empty_location_waits_for_complete_response
/// Verifies: REQ-HTTP-2. Technique: boundary. Oracle: specification.
///
/// A redirect's head that has not ended, its `Location` empty, is waited
/// for and nothing of it taken: the machine reads only whole heads, and
/// what a `Location` asks is the one client's to judge above it.
#[test]
fn a_redirect_s_head_not_yet_ended_is_waited_for_whatever_its_location() {
    let heard = asked_get()
        .read(b"HTTP/1.1 302 Found\r\nLocation:\r\n")
        .expect("a beginning");
    assert!(
        matches!(heard, Heard::Waiting { taken: 0, .. }),
        "{heard:?}"
    );
}

// Ports ureq-proto 0.7.3: client/test/state_cleanup.rs http10_transfer_encoding_prevents_keep_alive_even_for_head, http10_transfer_encoding_prevents_keep_alive_on_interim_responses
/// Verifies: REQ-HTTP-4. Technique: partition. Oracle: specification (decision
/// 0395 point 2).
///
/// Upstream keeps reading HTTP/1.0 and closes its connection where an
/// answer of it names `Transfer-Encoding`, on a `HEAD` and on an interim
/// answer too; atomos reads no HTTP/1.0 (the owner, D-20261226-1648): the
/// same answers fail the exchange by their version, final or interim,
/// waiting for `100 Continue` or after it.
#[test]
fn an_answer_in_http_1_0_fails_the_exchange_however_it_frames_itself() {
    let final_answer =
        b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        asked_head().read(final_answer).err(),
        Some(Failed::Head(Error::Version))
    );
    let interim = b"HTTP/1.0 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        asked_put(Framing::Length(2)).read(interim).err(),
        Some(Failed::Head(Error::Version))
    );
    let mut uploading = asked_put(Framing::Length(2)).proceed();
    let mut out = Vec::new();
    uploading.write(b"hi", &mut out).expect("the content");
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(
        receiving.read(interim).err(),
        Some(Failed::Head(Error::Version))
    );
}
