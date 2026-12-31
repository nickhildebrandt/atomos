// SPDX-License-Identifier: Apache-2.0

//! Requests and responses over one connection: heads, content, trailers,
//! interim responses, `HEAD`, `CONNECT`, several streams at once, and the
//! heads a side refuses to send or to take (RFC 9113 section 8; h2's
//! `client_request.rs`, `server.rs`, `trailers.rs`,
//! `informational_responses.rs`).

use atomos_http::http2::{
    Content, ErrorCode, Event, Limits, Malformed, Server, StreamId, Unsendable,
};
use atomos_http::{Fields, Invalid, Request, RequestLine, Scheme, Target};

use crate::support::{
    DATA, END_HEADERS, END_STREAM, Frame, GOAWAY, HEADERS, PADDED, Pair, RST_STREAM, Seen,
    assert_none, block, client, client_streams, data, events_of, feed_client, feed_server, frame,
    get, headers, of, opening, request, request_fields, request_seen, resets_in, response_of,
    response_seen, server_fed, settings_in, window_update, written_by,
};

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs serve_request
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs handshake
// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs client_poll_informational_responses_none
// Ports h2 0.4.21: tests/h2-tests/tests/prioritization.rs single_stream_send_large_body
// Ports h2 0.4.21: src/frame/headers.rs test_non_option_and_non_connect_requests_include_path_and_scheme
#[test]
fn a_request_is_answered_with_content_over_one_stream() {
    // State transition: idle, open, half closed (remote) on the server,
    // closed by the response's end; both prefaces and settings first.
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&get("/page"), Content::Empty)
        .expect("a stream");
    assert_eq!(stream.value(), 1);
    pair.run();
    assert_eq!(pair.served, [request_seen(1, "GET", "/page", true)]);
    pair.server
        .respond(stream, &response_of(200), Content::Length(5))
        .expect("a response");
    assert_eq!(pair.server.send(stream, b"hello", true), Ok(5));
    pair.run();
    assert_eq!(
        pair.heard,
        [
            Seen::Response {
                stream: 1,
                status: 200,
                fields: vec![("content-length".to_owned(), b"5".to_vec())],
                end: false,
            },
            Seen::Data {
                stream: 1,
                data: b"hello".to_vec(),
                end: true,
            },
        ]
    );
    assert_eq!(pair.server.held(), 0);
    // Both halves closed: the stream is gone, and a command on it says so.
    assert_eq!(pair.server.send(stream, b"x", true), Err(Unsendable::Reset));
    let next = pair
        .client
        .request(&get("/next"), Content::Empty)
        .expect("a stream");
    assert_eq!(next.value(), 3);
}

// Ports h2 0.4.21: tests/h2-tests/tests/trailers.rs send_trailers_immediately
// Ports h2 0.4.21: tests/h2-tests/tests/trailers.rs recv_trailers_only
#[test]
fn a_request_s_content_is_sent_by_its_length_and_trailers_end_it() {
    // RFC 9113 section 8.1: content within its length, trailers ending it,
    // both ways; boundary: short of the length and past it refused.
    let mut pair = Pair::new(Limits::STANDARD);
    let upload = request("POST", "/upload")
        .with("Content-Type", "text/plain")
        .expect("a field");
    let stream = pair
        .client
        .request(&upload, Content::Length(6))
        .expect("a stream");
    assert_eq!(pair.client.send(stream, b"abc", false), Ok(3));
    assert_eq!(
        pair.client.finish(stream, &Fields::default()),
        Err(Unsendable::Length),
        "three of six bytes"
    );
    assert_eq!(
        pair.client.send(stream, b"defg", true),
        Err(Unsendable::Length)
    );
    assert_eq!(pair.client.send(stream, b"def", false), Ok(3));
    let trailers = Fields::default().with("X-Sum", "6").expect("a field");
    assert_eq!(pair.client.finish(stream, &trailers), Ok(()));
    pair.run();
    assert_eq!(
        pair.served,
        [
            Seen::Request {
                stream: 1,
                method: "POST".to_owned(),
                target: "/upload".to_owned(),
                authority: "a.test".to_owned(),
                fields: vec![
                    ("content-type".to_owned(), b"text/plain".to_vec()),
                    ("content-length".to_owned(), b"6".to_vec()),
                ],
                length: Some(6),
                end: false,
            },
            Seen::Data {
                stream: 1,
                data: b"abc".to_vec(),
                end: false,
            },
            Seen::Data {
                stream: 1,
                data: b"def".to_vec(),
                end: false,
            },
            Seen::Trailers {
                stream: 1,
                fields: vec![("x-sum".to_owned(), b"6".to_vec())],
            },
        ]
    );
    pair.server
        .respond(stream, &response_of(204), Content::Streamed)
        .expect("a response");
    let answer = Fields::default().with("Grpc-Status", "0").expect("a field");
    pair.server.finish(stream, &answer).expect("trailers");
    pair.run();
    assert_eq!(
        pair.heard,
        [
            response_seen(1, 204, false),
            Seen::Trailers {
                stream: 1,
                fields: vec![("grpc-status".to_owned(), b"0".to_vec())],
            },
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/trailers.rs send_trailers_rejects_connection_specific_headers
#[test]
fn a_trailer_that_frames_routes_or_rules_the_connection_is_not_sent() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    for name in ["Connection", "Content-Length", "Host", "Transfer-Encoding"] {
        let trailers = Fields::default().with(name, "x").expect("a field");
        assert!(
            matches!(
                pair.client.finish(stream, &trailers),
                Err(Unsendable::Invalid(Invalid::Framing { .. }))
            ),
            "{name}"
        );
    }
    // The breaker: a trailer of the content's own is sent.
    let trailers = Fields::default().with("Digest", "x").expect("a field");
    assert_eq!(pair.client.finish(stream, &trailers), Ok(()));
}

#[test]
fn a_request_s_cookie_crumbs_are_one_field_and_a_response_s_set_cookies_stay_apart() {
    // RFC 9113 section 8.2.3: a request's cookie may come as several
    // fields, each a crumb, which are joined by "; " before the request
    // goes on; RFC 6265 section 3: set-cookie is never joined. Oracle: the
    // fields handed over, the joined field where the first crumb stood.
    let mut fields = request_fields("GET", "/");
    fields.extend([
        ("cookie", "session=1"),
        ("accept", "*/*"),
        ("cookie", "theme=dark"),
        ("cookie", "lang=en"),
    ]);
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[opening(), headers(1, &fields, true)].concat(),
    );
    let [Seen::Request { fields, .. }] = &events[..] else {
        panic!("one request: {events:?}");
    };
    assert_eq!(
        fields,
        &[
            (
                "cookie".to_owned(),
                b"session=1; theme=dark; lang=en".to_vec()
            ),
            ("accept".to_owned(), b"*/*".to_vec()),
        ]
    );
    // The breakers: one crumb is the field as it came; a response's
    // set-cookie fields stay apart.
    let mut one = request_fields("GET", "/");
    one.push(("cookie", "session=1"));
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[opening(), headers(1, &one, true)].concat(),
    );
    assert!(
        matches!(&events[..], [Seen::Request { fields, .. }] if fields == &[("cookie".to_owned(), b"session=1".to_vec())]),
        "{events:?}"
    );
    let mut asking = client(Limits::STANDARD, &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let (events, _) = feed_client(
        &mut asking,
        &headers(
            1,
            &[
                (":status", "200"),
                ("set-cookie", "a=1"),
                ("set-cookie", "b=2"),
            ],
            true,
        ),
    );
    assert!(
        matches!(&events[..], [Seen::Response { fields, .. }] if fields.len() == 2),
        "{events:?}"
    );
}

#[test]
fn a_trailer_received_that_frames_or_routes_the_message_makes_it_malformed() {
    // RFC 9110 section 6.5.1: framing, routing and the connection's fields
    // are not trailers; received, the message is malformed (RFC 9113
    // section 8.1.1), its stream reset. Oracle: the events, the reset; the
    // breaker, a trailer of the content's own, received.
    for (name, malformed) in [("content-length", true), ("host", true), ("digest", false)] {
        let mut server = Server::new(Scheme::Https, Limits::STANDARD);
        let bytes = [
            opening(),
            headers(1, &request_fields("POST", "/"), false),
            headers(1, &[(name, "1")], true),
        ]
        .concat();
        let (events, written) = feed_server(&mut server, &bytes);
        assert_eq!(events[0], request_seen(1, "POST", "/", false), "{name}");
        if malformed {
            assert!(
                matches!(
                    &events[1..],
                    [
                        Seen::Malformed { stream: 1, .. },
                        Seen::Reset {
                            stream: 1,
                            remote: false,
                            ..
                        }
                    ]
                ),
                "{name}: {events:?}"
            );
            assert_eq!(resets_in(&written), [(1, 1)], "{name}");
        } else {
            assert!(
                matches!(&events[1..], [Seen::Trailers { stream: 1, .. }]),
                "{name}: {events:?}"
            );
            assert_none(&written, RST_STREAM);
        }
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs send_100_continue
// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs send_103_early_hints
// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs send_multiple_informational_responses
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs early_hints
#[test]
fn interim_responses_come_before_the_final_one() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    pair.run();
    pair.server
        .interim(stream, &response_of(100))
        .expect("100 Continue");
    let hints = response_of(103)
        .with("Link", "</a.css>; rel=preload")
        .expect("a field");
    pair.server
        .interim(stream, &hints)
        .expect("103 Early Hints");
    pair.run();
    pair.client.send(stream, b"x", true).expect("content");
    pair.server
        .respond(stream, &response_of(200), Content::Empty)
        .expect("a response");
    pair.run();
    assert_eq!(
        pair.heard,
        [
            Seen::Interim {
                stream: 1,
                status: 100
            },
            Seen::Interim {
                stream: 1,
                status: 103
            },
            response_seen(1, 200, true),
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs invalid_informational_status_returns_error
#[test]
fn an_interim_response_is_one_of_1xx_but_101_and_a_final_one_is_not() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    for status in [101, 200, 404] {
        assert_eq!(
            pair.server.interim(stream, &response_of(status)),
            Err(Unsendable::Invalid(Invalid::Status)),
            "{status}"
        );
    }
    for status in [100, 101, 199] {
        assert_eq!(
            pair.server
                .respond(stream, &response_of(status), Content::Empty),
            Err(Unsendable::Invalid(Invalid::Status)),
            "{status}"
        );
    }
    // A field that frames the message or rules the connection is the
    // machine's own, in a final response as in an interim one; refused,
    // the stream still waits for its head.
    for name in ["Connection", "Transfer-Encoding"] {
        let framed = response_of(200).with(name, "x").expect("a field");
        assert!(
            matches!(
                pair.server.respond(stream, &framed, Content::Empty),
                Err(Unsendable::Invalid(Invalid::Framing { .. }))
            ),
            "{name}"
        );
        assert!(
            matches!(
                pair.server
                    .interim(stream, &response_of(103).with(name, "x").expect("a field")),
                Err(Unsendable::Invalid(Invalid::Framing { .. }))
            ),
            "{name}"
        );
    }
    assert_eq!(
        pair.server
            .respond(stream, &response_of(200), Content::Empty),
        Ok(())
    );
}

// Ports h2 0ef48bf: tests/h2-tests/tests/informational_responses.rs client_resets_stream_when_informational_buffer_is_full
#[test]
fn more_interim_responses_than_the_limit_reset_the_stream() {
    // Boundary: the limit's number passes, one more resets the stream
    // with ENHANCE_YOUR_CALM, the code h2 pull request 1038 resets with:
    // a run of interim responses is load the peer makes, no protocol
    // error (RFC 9110 section 15.2 bounds their number nowhere). Oracle:
    // both sides' events.
    let limits = Limits {
        interim: 2,
        ..Limits::STANDARD
    };
    let mut pair = Pair::new(limits);
    let stream = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    for _ in 0..3 {
        pair.server
            .interim(stream, &response_of(102))
            .expect("an interim response");
    }
    pair.run();
    assert_eq!(
        pair.heard,
        [
            Seen::Interim {
                stream: 1,
                status: 102
            },
            Seen::Interim {
                stream: 1,
                status: 102
            },
            Seen::Reset {
                stream: 1,
                code: ErrorCode::ENHANCE_YOUR_CALM,
                remote: false
            },
        ]
    );
    assert_eq!(
        pair.served.last(),
        Some(&Seen::Reset {
            stream: 1,
            code: ErrorCode::ENHANCE_YOUR_CALM,
            remote: true
        })
    );
}

#[test]
fn an_interim_response_that_ends_its_stream_is_malformed_whatever_the_count() {
    // Decision table over (END_STREAM: set / not) x (the count: within
    // the limit / past it), a server's frames written by hand: RFC 9113
    // section 8.1 makes an interim response with END_STREAM malformed, a
    // PROTOCOL_ERROR on its stream, before the count is asked; the count
    // past the limit alone is ENHANCE_YOUR_CALM (h2 pull request 1038).
    // Oracle: the events and the RST_STREAM frames' codes.
    let answered = |before: usize, last_ends: bool| {
        let mut asking = client(
            Limits {
                interim: 2,
                ..Limits::STANDARD
            },
            &[],
        );
        asking.request(&get("/"), Content::Empty).expect("a stream");
        written_by(&mut asking);
        let mut answers = Vec::new();
        for _ in 0..before {
            answers.extend(headers(1, &[(":status", "103")], false));
        }
        answers.extend(headers(1, &[(":status", "103")], last_ends));
        let (events, written) = feed_client(&mut asking, &answers);
        (events.last().cloned(), resets_in(&written))
    };
    let reset = |code| {
        Some(Seen::Reset {
            stream: 1,
            code,
            remote: false,
        })
    };
    let interim = Some(Seen::Interim {
        stream: 1,
        status: 103,
    });
    // Within the limit: the second passes, or ends its stream malformed.
    assert_eq!(answered(1, false), (interim, Vec::new()));
    assert_eq!(
        answered(1, true),
        (reset(ErrorCode::PROTOCOL_ERROR), vec![(1, 1)])
    );
    // Past it: the third is load, or malformed first where it ends.
    assert_eq!(
        answered(2, false),
        (reset(ErrorCode::ENHANCE_YOUR_CALM), vec![(1, 11)])
    );
    assert_eq!(
        answered(2, true),
        (reset(ErrorCode::PROTOCOL_ERROR), vec![(1, 1)])
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs allow_empty_data_for_head
#[test]
fn a_response_to_head_carries_its_length_and_no_content() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("HEAD", "/file"), Content::Empty)
        .expect("a stream");
    pair.run();
    // The server says the length a GET would have; the stream ends with
    // the head whatever the caller asked.
    pair.server
        .respond(stream, &response_of(200), Content::Length(1000))
        .expect("a response");
    assert_eq!(pair.server.send(stream, b"x", true), Err(Unsendable::Reset));
    pair.run();
    assert_eq!(
        pair.heard,
        [Seen::Response {
            stream: 1,
            status: 200,
            fields: vec![("content-length".to_owned(), b"1000".to_vec())],
            end: true,
        }]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs reject_none_zero_content_length_header_with_end_stream
#[test]
fn a_response_that_ends_short_of_its_length_resets_the_stream() {
    // Written by hand: a server of this crate cannot say one length and
    // send another.
    let lying = frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &block(&[(":status", "200"), ("content-length", "5")]),
    );
    let mut pair = Pair::new(Limits::STANDARD);
    pair.client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    let (events, written) = crate::support::feed_client(&mut pair.client, &lying);
    assert_eq!(
        events,
        [Seen::Reset {
            stream: 1,
            code: ErrorCode::PROTOCOL_ERROR,
            remote: false
        }]
    );
    assert_eq!(of(&written, RST_STREAM).len(), 1);
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs request_options_with_star
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs http_2_connect_request_omit_scheme_and_path_fields
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs serve_connect
// Ports h2 0.4.21: src/frame/headers.rs test_connect_request_pseudo_headers_omits_path_and_scheme
// Ports h2 0.4.21: src/frame/headers.rs test_options_request_with_empty_path_has_asterisk_as_pseudo_path
#[test]
fn options_asks_the_server_with_an_asterisk_and_connect_an_authority_alone() {
    let mut pair = Pair::new(Limits::STANDARD);
    let options = Request::new(RequestLine::new("OPTIONS", "*").expect("a line"))
        .with("Host", "a.test")
        .expect("a field");
    pair.client
        .request(&options, Content::Empty)
        .expect("a stream");
    let connect = Request::new(RequestLine::new("CONNECT", "b.test:443").expect("a line"))
        .with("Host", "b.test:443")
        .expect("a field");
    pair.client
        .request(&connect, Content::Streamed)
        .expect("a stream");
    pair.run();
    let blocks: Vec<_> = of(&pair.client_wrote, HEADERS);
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        pair.served,
        [
            Seen::Request {
                stream: 1,
                method: "OPTIONS".to_owned(),
                target: "*".to_owned(),
                authority: "a.test".to_owned(),
                fields: Vec::new(),
                length: None,
                end: true,
            },
            Seen::Request {
                stream: 3,
                method: "CONNECT".to_owned(),
                target: "b.test:443".to_owned(),
                authority: "b.test:443".to_owned(),
                fields: Vec::new(),
                length: None,
                end: false,
            },
        ]
    );
}

#[test]
fn a_connect_request_is_its_authority_alone_and_takes_no_scheme_nor_path() {
    // RFC 9113 section 8.5, by hand: :scheme or :path on CONNECT is
    // malformed, and so is a CONNECT without :authority.
    let tunnel = |fields: &[(&str, &str)]| {
        let (events, written, _) = server_fed(
            Limits::STANDARD,
            &[opening(), headers(1, fields, false)].concat(),
        );
        (events, of(&written, RST_STREAM))
    };
    let (events, resets) = tunnel(&[(":method", "CONNECT"), (":authority", "b.test:443")]);
    assert!(matches!(&events[..], [Seen::Request { target, .. }] if target == "b.test:443"));
    assert_eq!(resets, Vec::<Frame>::new());
    // Its target is the authority form; the limits a server is made with
    // by default are the standard ones.
    assert_eq!(Limits::default(), Limits::STANDARD);
    let mut server = Server::new(Scheme::Https, Limits::default());
    let bytes = [
        opening(),
        headers(
            1,
            &[(":method", "CONNECT"), (":authority", "b.test:443")],
            false,
        ),
    ]
    .concat();
    assert_eq!(server.receive(&bytes), bytes.len());
    let mut forms = Vec::new();
    while let Some(event) = server.event() {
        if let Event::Head { head, .. } = event {
            forms.push(matches!(head.target(), Target::Authority(authority) if authority.to_string() == "b.test:443"));
        }
    }
    assert_eq!(forms, [true]);
    for fields in [
        &[
            (":method", "CONNECT"),
            (":authority", "b.test:443"),
            (":path", "/"),
        ][..],
        &[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "b.test:443"),
        ],
        &[(":method", "CONNECT")],
        &[(":method", "CONNECT"), (":authority", "b.test")],
        // A tunnel has no content of a length (RFC 9110 section 9.3.6).
        &[
            (":method", "CONNECT"),
            (":authority", "b.test:443"),
            ("content-length", "0"),
        ],
    ] {
        let (events, resets) = tunnel(fields);
        assert!(
            matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
            "{fields:?}: {events:?}"
        );
        // Handed to the caller to answer before any frame is written.
        assert_eq!(resets, Vec::<Frame>::new(), "{fields:?}");
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs request_with_connection_headers
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs http_11_request_without_scheme_or_authority
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs http_2_request_without_scheme_or_authority
#[test]
fn a_request_that_would_not_read_is_not_sent() {
    let mut pair = Pair::new(Limits::STANDARD);
    for name in [
        "Connection",
        "Transfer-Encoding",
        "Upgrade",
        "TE",
        "Keep-Alive",
        "Content-Length",
    ] {
        let request = get("/").with(name, "x").expect("a field");
        assert!(
            matches!(
                pair.client.request(&request, Content::Empty),
                Err(Unsendable::Invalid(Invalid::Framing { .. }))
            ),
            "{name}"
        );
    }
    let hostless = Request::new(RequestLine::new("GET", "/").expect("a line"));
    assert_eq!(
        pair.client.request(&hostless, Content::Empty),
        Err(Unsendable::Invalid(Invalid::Forwarding { name: "Host" }))
    );
    let twice = get("/").with("Host", "b.test").expect("a field");
    assert_eq!(
        pair.client.request(&twice, Content::Empty),
        Err(Unsendable::Invalid(Invalid::Forwarding { name: "Host" }))
    );
    // None of them opened a stream: the next is the first.
    assert_eq!(
        pair.client
            .request(&get("/"), Content::Empty)
            .map(StreamId::value),
        Ok(1)
    );
}

/// A field list written by hand, each name and value.
type FieldList = Vec<(&'static str, &'static str)>;

/// `base` with `field` added, at its end or, where `first`, before all.
fn added(
    base: &[(&'static str, &'static str)],
    field: (&'static str, &'static str),
    first: bool,
) -> FieldList {
    let mut fields = base.to_vec();
    if first {
        fields.insert(0, field);
    } else {
        fields.push(field);
    }
    fields
}

/// `base` without the field `name`.
fn without(base: &[(&'static str, &'static str)], name: &str) -> FieldList {
    base.iter()
        .copied()
        .filter(|(field, _)| *field != name)
        .collect()
}

/// A request's pseudo-header fields: `method` of `path` at `authority`
/// over `scheme`.
fn pseudo(
    method: &'static str,
    scheme: &'static str,
    authority: &'static str,
    path: &'static str,
) -> FieldList {
    vec![
        (":method", method),
        (":scheme", scheme),
        (":authority", authority),
        (":path", path),
    ]
}

/// Malformed requests of RFC 9113 section 8.1.1, each named, made from
/// the well-formed `base`.
fn malformed_requests(base: &[(&'static str, &'static str)]) -> Vec<(&'static str, FieldList)> {
    vec![
        (
            "a connection-specific field",
            added(base, ("connection", "close"), false),
        ),
        ("te other than trailers", added(base, ("te", "gzip"), false)),
        ("a capital letter", added(base, ("X-Big", "1"), false)),
        (
            "a value with a line feed",
            added(base, ("x", "a\nb"), false),
        ),
        (
            "a value with white space around it",
            added(base, ("x", " a"), false),
        ),
        (
            "a pseudo-header after a regular one",
            added(base, ("x", "1"), true),
        ),
        (
            "a pseudo-header twice",
            added(base, (":path", "/again"), false),
        ),
        (
            "a response's pseudo-header",
            added(base, (":status", "200"), true),
        ),
        (
            "an unknown pseudo-header",
            added(base, (":protocol", "websocket"), true),
        ),
        ("no :path", without(base, ":path")),
        ("no :method", without(base, ":method")),
        ("no :scheme", without(base, ":scheme")),
        ("no authority", without(base, ":authority")),
        (
            "an authority with user information",
            pseudo("GET", "https", "user@a.test", "/"),
        ),
        ("another scheme", pseudo("GET", "http", "a.test", "/")),
        ("an empty path", pseudo("GET", "https", "a.test", "")),
        (
            "an absolute path",
            pseudo("GET", "https", "a.test", "https://a.test/"),
        ),
        (
            "a method that is no token",
            pseudo("G T", "https", "a.test", "/"),
        ),
        ("two lengths that differ", {
            let mut fields = added(base, ("content-length", "1"), false);
            fields.push(("content-length", "2"));
            fields
        }),
        (
            "a length that is no number",
            added(base, ("content-length", "1x"), false),
        ),
    ]
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs recv_connection_header
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs recv_invalid_authority
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs request_without_authority
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs server_error_on_status_in_request
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs request_without_path
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs reject_informational_status_header_in_request
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs reject_pseudo_protocol_on_non_connect_request
#[test]
fn a_malformed_request_is_handed_out_before_any_frame_and_answered_by_its_caller() {
    // Partition of RFC 9113 section 8.1.1's malformed requests: each is
    // handed to the caller, why it is malformed with it, before any frame
    // is written, its stream kept for the caller's problem (the
    // coordinator's ruling h2answers-1 (1)(c), API-500); the request had
    // ended, so the answer closes the stream and nothing follows it (RFC
    // 9113 section 5.1). The next request on the connection is read (the
    // breaker). Oracle: the events, the frames written before and after
    // the answer, the streams held.
    let mut base = request_fields("GET", "/");
    let cases = malformed_requests(&base);
    base.push(("te", "trailers"));
    let first = client_streams(1)[0];
    for (case, fields) in cases {
        let bytes = [
            opening(),
            headers(1, &fields, true),
            headers(3, &base, true),
        ]
        .concat();
        let (events, written, mut server) = server_fed(Limits::STANDARD, &bytes);
        assert_none(&written, RST_STREAM);
        assert_none(&written, HEADERS);
        assert!(
            matches!(&events[..], [Seen::Malformed { stream: 1, why }, Seen::Request { stream: 3, fields, .. }] if why.contains("(RFC 91") && fields == &[("te".to_owned(), b"trailers".to_vec())]),
            "{case}: {events:?}"
        );
        assert_eq!(server.held(), 2, "{case}");
        server
            .respond(first, &response_of(400), Content::Empty)
            .expect("the problem's head");
        let answer: Vec<_> = written_by(&mut server)
            .iter()
            .map(|frame| (frame.kind, frame.stream, frame.flags))
            .collect();
        assert_eq!(answer, [(HEADERS, 1, END_HEADERS | END_STREAM)], "{case}");
        assert_eq!(server.held(), 1, "{case}");
    }
    // Each refusal is said with its section.
    assert!(
        Malformed::Connection { name: "connection" }
            .to_string()
            .contains("RFC 9113 section 8.2.2")
    );
}

#[test]
fn a_request_translated_from_http_1_1_names_its_authority_by_host() {
    // RFC 9113 section 8.3.1: :authority may be left out where Host
    // carries the authority; where both come they agree (RUSTSEC-2026-0388,
    // in `advisories`).
    let fields = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "B.Test:443"),
    ];
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[opening(), headers(1, &fields, true)].concat(),
    );
    assert!(
        matches!(&events[..], [Seen::Request { authority, .. }] if authority == "b.test"),
        "{events:?}"
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs response_missing_status
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs malformed_response_headers_dont_unlink_stream
#[test]
fn a_malformed_response_is_reset_and_the_connection_kept() {
    for fields in [
        &[("x", "1")][..],
        &[(":status", "2000")],
        &[(":status", "abc")],
        &[(":status", "101")],
        &[(":status", "200"), (":path", "/")],
        &[(":status", "200"), ("Upper", "x")],
    ] {
        let mut pair = Pair::new(Limits::STANDARD);
        pair.client
            .request(&get("/"), Content::Empty)
            .expect("a stream");
        let second = pair
            .client
            .request(&get("/two"), Content::Empty)
            .expect("a stream");
        pair.run();
        let mut client = pair.client;
        let bytes = [
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &block(fields)),
            headers(3, &[(":status", "200")], true),
        ]
        .concat();
        let (events, written) = crate::support::feed_client(&mut client, &bytes);
        assert!(
            matches!(&events[0], Seen::Malformed { stream: 1, .. }),
            "{fields:?}: {events:?}"
        );
        assert_eq!(
            events[1..],
            [
                Seen::Reset {
                    stream: 1,
                    code: ErrorCode::PROTOCOL_ERROR,
                    remote: false
                },
                response_seen(3, 200, true),
            ],
            "{fields:?}"
        );
        assert_eq!(of(&written, RST_STREAM).len(), 1);
        assert_eq!(second.value(), 3);
    }
}

#[test]
fn several_streams_are_answered_in_any_order() {
    let mut pair = Pair::new(Limits::STANDARD);
    let streams: Vec<_> = (0..5)
        .map(|index| {
            pair.client
                .request(&get(&format!("/{index}")), Content::Empty)
                .expect("a stream")
        })
        .collect();
    pair.run();
    assert_eq!(pair.served.len(), 5);
    for &stream in streams.iter().rev() {
        pair.server
            .respond(stream, &response_of(200), Content::Streamed)
            .expect("a response");
    }
    for (index, &stream) in streams.iter().enumerate() {
        let body = format!("body {index}");
        pair.server
            .send(stream, body.as_bytes(), true)
            .expect("content");
    }
    pair.run();
    let bodies: Vec<_> = pair
        .heard
        .iter()
        .filter_map(|event| match event {
            Seen::Data { stream, data, .. } => Some((*stream, data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        bodies,
        [
            (1, b"body 0".to_vec()),
            (3, b"body 1".to_vec()),
            (5, b"body 2".to_vec()),
            (7, b"body 3".to_vec()),
            (9, b"body 4".to_vec()),
        ]
    );
    let heads: Vec<_> = pair
        .heard
        .iter()
        .filter_map(|event| match event {
            Seen::Response { stream, .. } => Some(*stream),
            _ => None,
        })
        .collect();
    assert_eq!(heads, [9, 7, 5, 3, 1]);
}

#[test]
fn a_command_out_of_order_is_refused_and_changes_nothing() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    pair.run();
    assert_eq!(
        pair.server.send(stream, b"x", false),
        Err(Unsendable::Order)
    );
    assert_eq!(
        pair.server.finish(stream, &Fields::default()),
        Err(Unsendable::Order)
    );
    pair.server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a response");
    assert_eq!(
        pair.server
            .respond(stream, &response_of(200), Content::Empty),
        Err(Unsendable::Order)
    );
    assert_eq!(
        pair.server.interim(stream, &response_of(100)),
        Err(Unsendable::Order)
    );
    pair.server.send(stream, b"", true).expect("the end");
    assert_eq!(
        pair.server.send(stream, b"x", false),
        Err(Unsendable::Order)
    );
    assert_eq!(
        pair.server.finish(stream, &Fields::default()),
        Err(Unsendable::Order)
    );
    pair.run();
    assert_eq!(
        pair.heard,
        [
            response_seen(1, 200, false),
            Seen::Data {
                stream: 1,
                data: Vec::new(),
                end: true
            }
        ]
    );
    // The request's own half still streams.
    assert_eq!(pair.client.send(stream, b"late", true), Ok(4));
    pair.run();
    assert_eq!(pair.server.held(), 0);
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs informational_while_local_streaming
#[test]
fn interim_and_final_responses_come_while_the_request_still_streams() {
    // RFC 9113 section 8.1: a server may answer before the request ended,
    // and the request's content goes on after. State transition: open,
    // answered, the request ended, the response ended; oracle: the
    // client's events and the DATA it writes.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    written_by(&mut asking);
    let answer = [
        headers(1, &[(":status", "103")], false),
        headers(1, &[(":status", "200"), ("content-length", "2")], false),
    ]
    .concat();
    let (events, _) = feed_client(&mut asking, &answer);
    assert_eq!(
        events,
        [
            Seen::Interim {
                stream: 1,
                status: 103
            },
            Seen::Response {
                stream: 1,
                status: 200,
                fields: vec![("content-length".to_owned(), b"2".to_vec())],
                end: false,
            },
        ]
    );
    assert_eq!(asking.send(stream, b"hello", true), Ok(5));
    let sent = of(&written_by(&mut asking), DATA);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].has(END_STREAM));
    let (events, _) = feed_client(&mut asking, &data(1, b"ok", true));
    assert_eq!(
        events,
        [Seen::Data {
            stream: 1,
            data: b"ok".to_vec(),
            end: true
        }]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs validate_multiple_content_length_headers
#[test]
fn a_response_s_lengths_must_all_say_one_number() {
    // RFC 9110 section 8.6 and RFC 9113 section 8.1.1: several
    // content-length fields are one length where each says the same
    // number, and malformed otherwise. Partition: agreeing (leading zeros
    // too), differing, not a number, past 2^64-1; for GET and for HEAD,
    // whose response carries no content. Oracle: the client's events and
    // its RST_STREAM.
    let cases = [
        (["2", "2", "2"], true),
        (["2", "02", "002"], true),
        (["2", "3", "2"], false),
        (["2", "2", "3"], false),
        (["2", "2", "invalid"], false),
        (["2", "2", "18446744073709551616"], false),
    ];
    for method in ["GET", "HEAD"] {
        for (values, valid) in cases {
            let mut asking = client(Limits::STANDARD, &[]);
            asking
                .request(&request(method, "/"), Content::Empty)
                .expect("a stream");
            let mut fields = vec![(":status", "200")];
            fields.extend(values.iter().map(|value| ("content-length", *value)));
            let body: &[u8] = if method == "HEAD" { b"" } else { b"ok" };
            let answer = [headers(1, &fields, false), data(1, body, true)].concat();
            let (events, written) = feed_client(&mut asking, &answer);
            if valid {
                assert!(
                    matches!(&events[..], [Seen::Response { end: false, .. }, Seen::Data { end: true, data, .. }] if data == body),
                    "{method} {values:?}: {events:?}"
                );
                assert_none(&written, RST_STREAM);
            } else {
                assert!(
                    matches!(&events[0], Seen::Malformed { stream: 1, .. }),
                    "{method} {values:?}: {events:?}"
                );
                assert_eq!(
                    events[1..],
                    [Seen::Reset {
                        stream: 1,
                        code: ErrorCode::PROTOCOL_ERROR,
                        remote: false
                    }],
                    "{method} {values:?}"
                );
                assert_eq!(resets_in(&written), [(1, 1)], "{method} {values:?}");
            }
        }
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs recv_too_big_headers
#[test]
fn a_response_past_the_client_s_field_list_resets_its_stream() {
    // RFC 9113 section 6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE counts each
    // field as its name, its value and 32 bytes; a response past the
    // client's is reset with PROTOCOL_ERROR, the connection kept.
    // Boundary: `:status: 200` counts 42 bytes, so a list of 42 takes it
    // and one of 41 does not. Oracle: events and RST_STREAM frames.
    let limited = |list: u32| {
        let mut asking = client(
            Limits {
                field_list: list,
                ..Limits::STANDARD
            },
            &[],
        );
        for _ in 0..2 {
            asking.request(&get("/"), Content::Empty).expect("a stream");
        }
        written_by(&mut asking);
        let answers = [
            headers(1, &[(":status", "200")], true),
            headers(3, &[(":status", "200")], false),
        ]
        .concat();
        feed_client(&mut asking, &answers)
    };
    let (events, written) = limited(41);
    let refused = |stream| Seen::Reset {
        stream,
        code: ErrorCode::PROTOCOL_ERROR,
        remote: false,
    };
    assert_eq!(events, [refused(1), refused(3)]);
    // h2 resets only stream 3, stream 1 being closed by the response's
    // END_STREAM; atomos resets both, as RFC 9113 section 8.1.1 asks of a
    // message it refuses, and the server ignores a reset of a stream it
    // closed (section 5.1).
    assert_eq!(resets_in(&written), [(1, 1), (3, 1)]);
    assert_none(&written, GOAWAY);
    let (events, written) = limited(42);
    assert_eq!(
        events,
        [response_seen(1, 200, true), response_seen(3, 200, false)]
    );
    assert_none(&written, RST_STREAM);
}

// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs client_poll_informational_responses
#[test]
fn an_interim_response_carries_its_fields_to_the_client() {
    // RFC 9110 section 15.2: an interim response has fields of its own
    // (103's `link`). Oracle: the event itself, whose response the owned
    // form does not keep.
    let mut asking = client(Limits::STANDARD, &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let bytes = [
        headers(
            1,
            &[(":status", "103"), ("link", "</style.css>; rel=preload")],
            false,
        ),
        headers(1, &[(":status", "200")], true),
    ]
    .concat();
    assert_eq!(asking.receive(&bytes), bytes.len());
    match asking.event() {
        Some(Event::Interim { stream, response }) => {
            assert_eq!((stream.value(), response.status()), (1, 103));
            assert_eq!(
                response.fields().get("link"),
                Some(&b"</style.css>; rel=preload"[..])
            );
        }
        other => panic!("not an interim response: {other:?}"),
    }
    assert_eq!(
        events_of(&mut asking, &[], true),
        [response_seen(1, 200, true)]
    );
}

// Ports h2 0ef48bf: tests/h2-tests/tests/informational_responses.rs client_resets_stream_when_informational_byte_budget_is_exceeded
#[test]
fn an_interim_response_past_the_field_list_resets_only_its_stream() {
    // h2 bounds the bytes of a stream's interim responses together and
    // resets the stream with ENHANCE_YOUR_CALM past them; atomos bounds
    // their number (`interim`) and each one's field list (`field_list`),
    // past which the stream is reset with PROTOCOL_ERROR as for any head.
    // Boundary: a hint of 3000 bytes within 4 KiB, one of 5000 past it;
    // the other stream answered either way (the breaker).
    let hinted = |length: usize| {
        let mut asking = client(
            Limits {
                field_list: 4 << 10,
                ..Limits::STANDARD
            },
            &[],
        );
        for _ in 0..2 {
            asking.request(&get("/"), Content::Empty).expect("a stream");
        }
        written_by(&mut asking);
        let hint = "a".repeat(length);
        let answers = [
            headers(1, &[(":status", "103"), ("x-hint", &hint)], false),
            headers(3, &[(":status", "200")], true),
        ]
        .concat();
        feed_client(&mut asking, &answers)
    };
    let (events, written) = hinted(5_000);
    assert_eq!(
        events,
        [
            Seen::Reset {
                stream: 1,
                code: ErrorCode::PROTOCOL_ERROR,
                remote: false
            },
            response_seen(3, 200, true),
        ]
    );
    assert_eq!(resets_in(&written), [(1, 1)]);
    assert_none(&written, GOAWAY);
    let (events, _) = hinted(3_000);
    assert_eq!(
        events,
        [
            Seen::Interim {
                stream: 1,
                status: 103
            },
            response_seen(3, 200, true),
        ]
    );
}

// Ports h2 0ef48bf: tests/h2-tests/tests/informational_responses.rs client_uses_lower_header_list_size_for_informational_byte_budget
#[test]
fn interim_responses_are_handed_out_one_at_a_time_and_never_queued() {
    // h2 pull request 1038 bounds the bytes of the interim responses a
    // stream queues until its caller polls them -- 1 MiB, or the field
    // list's limit where that is less -- and resets the stream past them:
    // there, three hints of 1,500 bytes under a limit of 4 KiB reset it.
    // This machine queues none: it reads no frame while an event waits,
    // so each interim response is the caller's before the next frame is
    // decoded, and what it holds is one frame's bytes and one event. The
    // three pass; each is bounded by the field list (the test above), and
    // their number by `interim` (the tests before it). Oracle: the events,
    // and the input the machine leaves unread while an event waits.
    let mut asking = client(
        Limits {
            field_list: 4 << 10,
            ..Limits::STANDARD
        },
        &[],
    );
    asking.request(&get("/"), Content::Empty).expect("a stream");
    written_by(&mut asking);
    let hint = "a".repeat(1_500);
    let hinted = headers(1, &[(":status", "103"), ("x-hint", &hint)], false);
    let answers = [hinted.as_slice(), &hinted, &hinted].concat();
    assert_eq!(asking.receive(&answers), answers.len());
    for left in (0..3).rev() {
        match asking.event() {
            Some(Event::Interim { stream, response }) => {
                assert_eq!((stream.value(), response.status()), (1, 103));
            }
            other => panic!("not an interim response: {other:?}"),
        }
        assert_eq!(asking.footprint().input, left * hinted.len());
    }
    assert!(asking.event().is_none());
    assert_none(&written_by(&mut asking), RST_STREAM);
}

// Ports h2 0.4.21: tests/h2-tests/tests/informational_responses.rs informational_responses_with_body_streaming
#[test]
fn interim_responses_go_between_the_request_s_content() {
    // RFC 9110 section 15.2: interim responses may come while the request's
    // content is still sent. State transition, both sides joined; oracle:
    // each side's events in order.
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    pair.run();
    pair.server
        .interim(stream, &response_of(100))
        .expect("100 Continue");
    pair.run();
    pair.client.send(stream, b"chunk1", false).expect("content");
    pair.run();
    let hints = response_of(103)
        .with("Link", "</resource.js>; rel=preload")
        .expect("a field");
    pair.server
        .interim(stream, &hints)
        .expect("103 Early Hints");
    pair.run();
    pair.client.send(stream, b"chunk2", true).expect("content");
    pair.run();
    pair.server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a response");
    pair.server
        .send(stream, b"response data", true)
        .expect("content");
    pair.run();
    let content = |data: &[u8], end: bool| Seen::Data {
        stream: 1,
        data: data.to_vec(),
        end,
    };
    assert_eq!(
        pair.heard,
        [
            Seen::Interim {
                stream: 1,
                status: 100
            },
            Seen::Interim {
                stream: 1,
                status: 103
            },
            response_seen(1, 200, false),
            content(b"response data", true),
        ]
    );
    assert_eq!(
        pair.served,
        [
            request_seen(1, "POST", "/", false),
            content(b"chunk1", false),
            content(b"chunk2", true),
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs too_big_headers_sends_431
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs too_big_headers_sends_reset_after_431_if_not_eos
#[test]
fn a_request_past_the_field_list_is_handed_out_to_be_answered_431() {
    // RFC 9113 section 6.5.2 and RFC 6585 section 5: a request past the
    // announced SETTINGS_MAX_HEADER_LIST_SIZE is handed to the caller as
    // `Malformed::Large`, before any frame is written, to be answered `431`
    // with its problem (the coordinator's ruling h2answers-1 (1)(c)); its
    // fields never are. Boundary: a GET counts 172 bytes, one more field of
    // 53 passes a list of 200; the GET alone is read (the breaker).
    // Partition: the request ended by its head, and not. Oracle: the frames
    // written, h2's -- no reset after the 431 where the request had ended,
    // since nothing but PRIORITY goes on a closed stream (RFC 9113 section
    // 5.1), one where it had not -- and the status a client reads off them.
    let limits = Limits {
        field_list: 200,
        ..Limits::STANDARD
    };
    let mut fields = request_fields("GET", "/");
    fields.push(("some-header", "some-value"));
    let first = client_streams(1)[0];
    for end in [true, false] {
        let (events, written, mut server) =
            server_fed(limits, &[opening(), headers(1, &fields, end)].concat());
        assert!(settings_in(&written[0]).contains(&(6, 200)));
        assert_eq!(
            events,
            [Seen::Malformed {
                stream: 1,
                why: Malformed::Large.to_string()
            }],
            "{end}"
        );
        assert_none(&written, HEADERS);
        assert_none(&written, RST_STREAM);
        server
            .respond(first, &response_of(431), Content::Empty)
            .expect("the problem's head");
        let written = written_by(&mut server);
        let answered: Vec<_> = written
            .iter()
            .filter(|frame| frame.kind == HEADERS || frame.kind == RST_STREAM)
            .map(|frame| (frame.kind, frame.stream, frame.flags))
            .collect();
        let mut expected = vec![(HEADERS, 1, END_HEADERS | END_STREAM)];
        if !end {
            expected.push((RST_STREAM, 1, 0));
            assert_eq!(resets_in(&written), [(1, 1)]);
        }
        assert_eq!(answered, expected, "{end}");
        assert_none(&written, GOAWAY);
        assert_eq!(server.held(), 0, "{end}");
    }
    let (events, _, _) = server_fed(
        limits,
        &[opening(), headers(1, &request_fields("GET", "/"), true)].concat(),
    );
    assert_eq!(events, [request_seen(1, "GET", "/", true)]);
    let mut pair = Pair::of(Limits::STANDARD, limits);
    let large = get("/").with("Some-Header", "some-value").expect("a field");
    let stream = pair
        .client
        .request(&large, Content::Empty)
        .expect("a stream");
    pair.run();
    pair.server
        .respond(stream, &response_of(431), Content::Empty)
        .expect("the problem's head");
    pair.run();
    assert_eq!(pair.heard, [response_seen(1, 431, true)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs pending_accept_recv_illegal_content_length_data
#[test]
fn content_past_its_length_resets_the_request_s_stream() {
    // RFC 9113 section 8.1.1: content past what content-length said is
    // malformed, a stream error of PROTOCOL_ERROR. Boundary: one byte of
    // one passes (the breaker), five of one are refused. Oracle: events
    // and RST_STREAM.
    let mut post = request_fields("POST", "/");
    post.push(("content-length", "1"));
    let sent = |content: &[u8]| {
        server_fed(
            Limits::STANDARD,
            &[opening(), headers(1, &post, false), data(1, content, true)].concat(),
        )
    };
    let (events, written, _) = sent(b"hello");
    assert!(
        matches!(
            &events[0],
            Seen::Request {
                stream: 1,
                length: Some(1),
                end: false,
                ..
            }
        ),
        "{events:?}"
    );
    assert_eq!(
        events[1..],
        [Seen::Reset {
            stream: 1,
            code: ErrorCode::PROTOCOL_ERROR,
            remote: false
        }]
    );
    assert_eq!(resets_in(&written), [(1, 1)]);
    assert_none(&written, GOAWAY);
    let (events, written, _) = sent(b"h");
    assert_eq!(
        events[1..],
        [Seen::Data {
            stream: 1,
            data: b"h".to_vec(),
            end: true
        }]
    );
    assert_none(&written, RST_STREAM);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs no_error_response_body_delivered_before_rst
#[test]
fn a_response_longer_than_the_window_goes_whole_before_the_reset_that_ends_its_request() {
    // RFC 9113 section 8.1: a server that answered whole before the
    // request ended resets the request's stream with NO_ERROR, after its
    // last DATA. State transition across a window spent and granted again;
    // oracle: the frames on the stream, in order.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events.len(), 1);
    server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a response");
    let body = vec![0; 98_304];
    assert_eq!(server.send(stream, &body, true), Ok(65_535));
    let mut wrote = written_by(&mut server);
    let grants = [window_update(0, 65_535), window_update(1, 65_535)].concat();
    let (events, written) = feed_server(&mut server, &grants);
    assert_eq!(
        events,
        [
            Seen::Window { stream: None },
            Seen::Window { stream: Some(1) }
        ]
    );
    wrote.extend(written);
    assert_eq!(server.send(stream, &body[65_535..], true), Ok(32_769));
    server.reset(stream, ErrorCode::NO_ERROR);
    wrote.extend(written_by(&mut server));
    let on_stream: Vec<_> = wrote
        .iter()
        .filter(|frame| frame.stream == 1 && frame.kind != HEADERS)
        .map(|frame| (frame.kind, frame.payload.len(), frame.flags))
        .collect();
    assert_eq!(
        on_stream,
        [
            (DATA, 16_384, 0),
            (DATA, 16_384, 0),
            (DATA, 16_384, 0),
            (DATA, 16_383, 0),
            (DATA, 16_384, 0),
            (DATA, 16_384, 0),
            (DATA, 1, END_STREAM),
            (RST_STREAM, 4, 0),
        ]
    );
    assert_eq!(resets_in(&wrote), [(1, 0)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs sends_reset_no_error_when_req_body_is_dropped
#[test]
fn a_server_that_answered_before_the_request_ended_resets_it_with_no_error() {
    // RFC 9113 section 8.1: the response whole, then RST_STREAM(NO_ERROR)
    // so that the client stops sending; the client keeps the response and
    // is told of the reset. Oracle: the server's frames in order and the
    // client's events.
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    pair.run();
    pair.server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a response");
    assert_eq!(pair.server.send(stream, &vec![0; 32_768], true), Ok(32_768));
    pair.server.reset(stream, ErrorCode::NO_ERROR);
    pair.run();
    let order: Vec<_> = pair
        .server_wrote
        .iter()
        .filter(|frame| frame.stream == 1)
        .map(|frame| (frame.kind, frame.has(END_STREAM)))
        .collect();
    assert_eq!(
        order,
        [
            (HEADERS, false),
            (DATA, false),
            (DATA, true),
            (RST_STREAM, false)
        ]
    );
    let half = |end: bool| Seen::Data {
        stream: 1,
        data: vec![0; 16_384],
        end,
    };
    assert_eq!(
        pair.heard,
        [
            response_seen(1, 200, false),
            half(false),
            half(true),
            Seen::Reset {
                stream: 1,
                code: ErrorCode::NO_ERROR,
                remote: true
            },
        ]
    );
    assert_eq!(pair.client.send(stream, b"x", true), Err(Unsendable::Reset));
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs data_padding
#[test]
fn padding_is_not_counted_against_a_response_s_length() {
    // RFC 9113 section 6.1: padding is no content, so content-length
    // counts the data alone. Boundary: 100 bytes of a length of 100 with
    // five of padding pass, 99 with six are short and reset. Oracle:
    // events and RST_STREAM.
    let padded = |content: usize, padding: u8| {
        let mut asking = client(Limits::STANDARD, &[]);
        asking.request(&get("/"), Content::Empty).expect("a stream");
        let mut payload = vec![padding];
        payload.extend(std::iter::repeat_n(b'z', content));
        payload.extend(std::iter::repeat_n(b'0', usize::from(padding)));
        let answer = [
            headers(1, &[(":status", "200"), ("content-length", "100")], false),
            frame(DATA, PADDED | END_STREAM, 1, &payload),
        ]
        .concat();
        feed_client(&mut asking, &answer)
    };
    let (events, written) = padded(100, 5);
    assert_eq!(
        events[1..],
        [Seen::Data {
            stream: 1,
            data: vec![b'z'; 100],
            end: true
        }]
    );
    assert_none(&written, RST_STREAM);
    let (_, written) = padded(99, 6);
    assert_eq!(resets_in(&written), [(1, 1)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs extended_connect_protocol_disabled_by_default
#[test]
fn an_extended_connect_is_malformed_as_its_setting_is_never_announced() {
    // RFC 8441 section 3: `:protocol` is allowed only once
    // SETTINGS_ENABLE_CONNECT_PROTOCOL (8) was announced, which atomos
    // never does; the request is malformed, a stream error. The plain
    // CONNECT passes (the breaker). Oracle: the settings, the events and
    // RST_STREAM.
    let (_, written, _) = server_fed(Limits::STANDARD, &opening());
    assert!(
        settings_in(&written[0])
            .iter()
            .all(|(identifier, _)| *identifier != 8)
    );
    let extended = [
        (":method", "CONNECT"),
        (":protocol", "the-bread-protocol"),
        (":scheme", "https"),
        (":authority", "a.test"),
        (":path", "/baguette"),
    ];
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), headers(1, &extended, false)].concat(),
    );
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
        "{events:?}"
    );
    // Handed to the caller to answer before any frame is written.
    assert_none(&written, RST_STREAM);
    let plain = [(":method", "CONNECT"), (":authority", "a.test:443")];
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), headers(1, &plain, false)].concat(),
    );
    assert!(
        matches!(&events[..], [Seen::Request { stream: 1, .. }]),
        "{events:?}"
    );
    assert_none(&written, RST_STREAM);
}
