// SPDX-License-Identifier: Apache-2.0

//! A request a server does not take -- malformed (RFC 9113 section 8.1.1)
//! or past its field list (section 6.5.2) -- handed to the caller before
//! any frame is written and answered with the caller's problem (the
//! coordinator's ruling h2answers-1 (1)(c) of 2026-12-30, finding
//! norms-r22-3; API-500), its stream kept for that answer two spans at
//! most; the cases of norms-r22's probe (a C peer's, read again by tshark)
//! as tests of the machine.

use atomos_http::Scheme;
use atomos_http::http2::{Content, ErrorCode, Limits, Server, Unsendable};

use crate::support::{
    DATA, END_HEADERS, END_STREAM, GOAWAY, HEADERS, RST_STREAM, Seen, client_streams, data, ended,
    feed_server, frame, headers, increments, of, opening, request_fields, request_seen, resets_in,
    response_of, server_fed, windows, written_by,
};

/// A request whose field `X-Big` has a capital letter: malformed (RFC 9113
/// section 8.2.1), the probe's `uppercase name`.
fn malformed(stream: u32, end: bool) -> Vec<u8> {
    let mut fields = request_fields("POST", "/");
    fields.push(("X-Big", "1"));
    headers(stream, &fields, end)
}

/// A request past a field list of 200 bytes: the probe's HPACK bomb, cut
/// to the least that passes the limit.
fn large(stream: u32, end: bool) -> Vec<u8> {
    let mut fields = request_fields("POST", "/");
    fields.push(("some-header", "some-value"));
    headers(stream, &fields, end)
}

/// The kinds of frame among `frames`, each with its stream and flags.
fn kinds(frames: &[crate::support::Frame]) -> Vec<(u8, u32, u8)> {
    frames
        .iter()
        .map(|frame| (frame.kind, frame.stream, frame.flags))
        .collect()
}

#[test]
fn a_request_not_taken_is_answered_by_its_caller_as_the_decision_table_says() {
    // Decision table of the ruling h2answers-1 (1)(c), rows by the field
    // block (decoded whole, a malformed request and one past the field
    // list), the request (ended by its head or not) and the answer (the
    // caller's problem, `400` or `431`, with its content). Oracle: the
    // events -- `Malformed` first, nothing written before it (the breaker:
    // a frame written before the caller is told makes the ended rows red)
    // -- and the frames after the answer: the stream closed by it where the
    // request had ended, nothing after it (RFC 9113 section 5.1, the
    // probe's 431 then RST_STREAM read by tshark); reset with
    // PROTOCOL_ERROR after it where the request had not ended (section
    // 8.1.1). The streams held, the span's count of streams this endpoint
    // reset because of the peer.
    let small = Limits {
        field_list: 200,
        ..Limits::STANDARD
    };
    let first = client_streams(1)[0];
    let problem = br#"{"status":400}"#;
    let length = u64::try_from(problem.len()).expect("a short problem");
    for (row, request, why, status, limits) in [
        (
            "malformed",
            malformed as fn(u32, bool) -> Vec<u8>,
            "capital",
            400,
            Limits::STANDARD,
        ),
        (
            "past the field list",
            large,
            "SETTINGS_MAX_HEADER_LIST_SIZE",
            431,
            small,
        ),
    ] {
        for end in [true, false] {
            let mut server = Server::new(Scheme::Https, limits);
            let (events, written) =
                feed_server(&mut server, &[opening(), request(1, end)].concat());
            assert!(
                matches!(&events[..], [Seen::Malformed { stream: 1, why: said }] if said.contains(why)),
                "{row} {end}: {events:?}"
            );
            assert_eq!(of(&written, HEADERS), Vec::new(), "{row} {end}");
            assert_eq!(of(&written, RST_STREAM), Vec::new(), "{row} {end}");
            assert_eq!(server.held(), 1, "{row} {end}");
            server
                .respond(first, &response_of(status), Content::Length(length))
                .expect("the problem's head");
            assert_eq!(
                server.send(first, problem, true),
                Ok(problem.len()),
                "{row} {end}"
            );
            let answer = kinds(&written_by(&mut server));
            let mut expected = vec![(HEADERS, 1, END_HEADERS), (DATA, 1, END_STREAM)];
            if !end {
                expected.push((RST_STREAM, 1, 0));
            }
            assert_eq!(answer, expected, "{row} {end}");
            assert_eq!(server.held(), 0, "{row} {end}");
            assert_eq!(server.footprint().streams, 0, "{row} {end}");
        }
    }
}

#[test]
fn a_request_not_taken_and_not_answered_is_reset_when_its_second_span_begins() {
    // A request not taken that the caller does not answer, malformed or
    // past the field list: kept through the span it came in and the next
    // whole one, then reset with PROTOCOL_ERROR, the caller told; its work
    // let go, nothing is held. Breaker: answered within the bound, no
    // reset.
    let small = Limits {
        field_list: 200,
        ..Limits::STANDARD
    };
    let first = client_streams(1)[0];
    for (row, request, limits) in [
        (
            "malformed",
            malformed as fn(u32, bool) -> Vec<u8>,
            Limits::STANDARD,
        ),
        ("past the field list", large, small),
    ] {
        for end in [true, false] {
            let mut server = Server::new(Scheme::Https, limits);
            let (events, _) = feed_server(&mut server, &[opening(), request(1, end)].concat());
            assert_eq!(events.len(), 1, "{row} {end}: {events:?}");
            server.next_span();
            let (events, written) = feed_server(&mut server, &[]);
            assert_eq!((events, written), (Vec::new(), Vec::new()), "{row} {end}");
            server.next_span();
            let (events, written) = feed_server(&mut server, &[]);
            assert_eq!(
                events,
                [Seen::Reset {
                    stream: 1,
                    code: ErrorCode::PROTOCOL_ERROR,
                    remote: false
                }],
                "{row} {end}"
            );
            assert_eq!(resets_in(&written), [(1, 1)], "{row} {end}");
            assert_eq!(server.held(), 1, "{row} {end}");
            server.abandon(first);
            assert_eq!(server.held(), 0, "{row} {end}");
            let mut answered = Server::new(Scheme::Https, limits);
            let (events, _) = feed_server(&mut answered, &[opening(), request(1, end)].concat());
            assert_eq!(events.len(), 1, "{row} {end}: {events:?}");
            answered.next_span();
            answered
                .respond(first, &response_of(400), Content::Empty)
                .expect("the problem's head");
            answered.next_span();
            let written = written_by(&mut answered);
            assert_eq!(
                kinds(&written)[0],
                (HEADERS, 1, END_HEADERS | END_STREAM),
                "{row} {end}"
            );
            assert_eq!(
                resets_in(&written),
                if end { vec![] } else { vec![(1, 1)] },
                "{row} {end}"
            );
            assert_eq!(answered.held(), 0, "{row} {end}");
        }
    }
}

#[test]
fn trailers_not_taken_and_a_block_that_does_not_decode_are_answered_by_the_machine() {
    // The rows of the table the caller does not answer. Malformed trailers
    // (a trailer that frames the message, RFC 9110 section 6.5.1): the
    // request was handed out, so the stream is reset alone, the caller
    // told why and of the reset, and an answer after it refused. A block
    // that does not decode (a Huffman string padded with zeros, RFC 7541
    // section 5.2): the compression's state is lost, so the connection
    // ends with COMPRESSION_ERROR (RFC 9113 section 4.3) and no request
    // is handed out. Oracle: the events and the frames written.
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, written) = feed_server(
        &mut server,
        &[
            opening(),
            headers(1, &request_fields("POST", "/"), false),
            headers(1, &[("content-length", "1")], true),
        ]
        .concat(),
    );
    assert!(
        matches!(
            &events[..],
            [
                Seen::Request { stream: 1, .. },
                Seen::Malformed { stream: 1, .. },
                Seen::Reset {
                    stream: 1,
                    code: ErrorCode::PROTOCOL_ERROR,
                    remote: false
                }
            ]
        ),
        "{events:?}"
    );
    assert_eq!(resets_in(&written), [(1, 1)]);
    let first = client_streams(1)[0];
    assert_eq!(
        server.respond(first, &response_of(400), Content::Empty),
        Err(Unsendable::Reset)
    );
    let mut fields = crate::support::block(&request_fields("GET", "/"));
    fields.extend_from_slice(&[0x00, 1, b'x', 0x81, 0x00]);
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &fields),
        ]
        .concat(),
    );
    assert_eq!(events, [ended("Violated(Compression(Huffman))")]);
    assert_eq!(of(&written, GOAWAY)[0].code(), 9, "COMPRESSION_ERROR");
    assert_eq!(of(&written, RST_STREAM), Vec::new());
}

#[test]
fn a_malformed_request_holds_its_stream_and_counts_among_the_resets_a_peer_causes() {
    // Rapid Reset and MadeYouReset held for malformed requests as for any
    // (decision 0436 points 4 and 5): a stream kept for its answer counts
    // among the streams at once, so that one more is refused until it is
    // answered; and each counts among the streams this endpoint resets
    // because of its peer in a span, so that a run of them -- each costing
    // a block's decoding -- ends the connection with ENHANCE_YOUR_CALM.
    // Boundary: the span's ten of a limit of ten pass, the eleventh ends
    // it; a new span counts anew. Oracle: the frames written, the events.
    let limits = Limits {
        streams: 1,
        resets: 10,
        ..Limits::STANDARD
    };
    let mut server = Server::new(Scheme::Https, limits);
    let (events, written) = feed_server(
        &mut server,
        &[
            opening(),
            malformed(1, true),
            headers(3, &request_fields("GET", "/"), true),
        ]
        .concat(),
    );
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
        "{events:?}"
    );
    assert_eq!(resets_in(&written), [(3, 7)], "REFUSED_STREAM");
    server
        .respond(client_streams(1)[0], &response_of(400), Content::Empty)
        .expect("the problem's head");
    let (events, _) = feed_server(&mut server, &headers(5, &request_fields("GET", "/"), true));
    assert_eq!(events, [request_seen(5, "GET", "/", true)]);

    let limits = Limits {
        resets: 10,
        ..Limits::STANDARD
    };
    let run = |count: u32| {
        let mut bytes = opening();
        for stream in (1..).step_by(2).take(count as usize) {
            bytes.extend(malformed(stream, true));
        }
        bytes
    };
    let (events, written, mut server) = server_fed(limits, &run(10));
    assert_eq!(events.len(), 10);
    assert_eq!(of(&written, GOAWAY), Vec::new());
    server.next_span();
    let mut more = Vec::new();
    for stream in (21..).step_by(2).take(10) {
        more.extend(malformed(stream, true));
    }
    let (_, written) = feed_server(&mut server, &more);
    assert_eq!(of(&written, GOAWAY), Vec::new(), "a new span counts anew");
    let (_, written, _) = server_fed(limits, &run(11));
    assert_eq!(of(&written, GOAWAY)[0].code(), 11, "ENHANCE_YOUR_CALM");
}

#[test]
fn a_malformed_request_s_content_is_passed_over_and_its_window_given_back() {
    // RFC 9113 section 8.1.1: nothing of a malformed request goes to an
    // application, its content neither; the connection's window it took
    // is granted again at once, the stream's never, and trailers that end
    // it are passed over too. Oracle: no Data event, the connection's
    // WINDOW_UPDATE once half its window came, none for the stream; then
    // the answer closes the stream with no reset, the request having ended
    // by its trailers.
    let limits = windows(64 << 10, 64 << 10);
    let mut server = Server::new(Scheme::Https, limits);
    let mut bytes = [opening(), malformed(1, false)].concat();
    for _ in 0..3 {
        bytes.extend(data(1, &[b'd'; 16 << 10], false));
    }
    bytes.extend(headers(1, &[("x-sum", "1")], true));
    let (events, written) = feed_server(&mut server, &bytes);
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
        "{events:?}"
    );
    let granted = increments(&written);
    assert!(
        granted.iter().all(|(stream, _)| *stream == 0),
        "{granted:?}"
    );
    assert!(granted.iter().map(|(_, increment)| increment).sum::<u32>() >= 32 << 10);
    server
        .respond(client_streams(1)[0], &response_of(400), Content::Empty)
        .expect("the problem's head");
    let written = written_by(&mut server);
    assert_eq!(kinds(&written), [(HEADERS, 1, END_HEADERS | END_STREAM)]);
    assert_eq!(server.held(), 0);
}

#[test]
fn a_malformed_request_s_small_frames_cost_the_budget_as_any_stream_s() {
    // h2's budget of small DATA frames (half the connection's window; with
    // a window of 65535, 32767, 255 a frame of one byte): a malformed
    // request's content is given back at once, so nothing held would give
    // the cost back, and its frames are charged all the same. Boundary:
    // the 129th frame of one byte ends the connection with
    // ENHANCE_YOUR_CALM; the breaker, frames of 256 bytes, cost nothing.
    // Oracle: GOAWAY and its code.
    for (size, ends) in [(1, true), (256, false)] {
        let mut server = Server::new(Scheme::Https, windows(65_535, 65_535));
        let mut bytes = [opening(), malformed(1, false)].concat();
        for _ in 0..129 {
            bytes.extend(data(1, &vec![b'd'; size], false));
        }
        let (_, written) = feed_server(&mut server, &bytes);
        let away = of(&written, GOAWAY);
        assert_eq!(
            away.first().map(crate::support::Frame::code),
            ends.then_some(11),
            "{size}"
        );
    }
}

#[test]
fn a_malformed_request_s_small_frames_are_given_back_when_its_stream_closes() {
    // The review of http2bound, finding 4: what a malformed request's small
    // frames cost the budget is the stream's, given back when it closes,
    // as every stream's is. Partition: two malformed requests in turn,
    // each of 100 frames of one byte (25,500 of a budget of 32,767), the
    // first ended and answered, the second not ended. Oracle: no GOAWAY.
    // The breaker: a cost never given back ends the connection in the
    // second.
    let mut server = Server::new(Scheme::Https, windows(65_535, 65_535));
    let mut first = [opening(), malformed(1, false)].concat();
    for _ in 0..100 {
        first.extend(data(1, b"d", false));
    }
    first.extend(data(1, b"", true));
    let (events, written) = feed_server(&mut server, &first);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(of(&written, GOAWAY), Vec::new());
    server
        .respond(client_streams(1)[0], &response_of(400), Content::Empty)
        .expect("the problem's head");
    assert_eq!(server.held(), 0);
    let mut second = malformed(3, false);
    for _ in 0..100 {
        second.extend(data(3, b"d", false));
    }
    let (events, written) = feed_server(&mut server, &second);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(of(&written, GOAWAY), Vec::new());
    assert!(!server.ended());
}

#[test]
fn a_malformed_request_s_empty_frames_count_among_those_that_carry_nothing() {
    // Its content passed over, an empty DATA frame that ends nothing is
    // still one of the frames that carry nothing (RUSTSEC-2026-0258's
    // kind), never forgiven. Boundary: the limit's ten pass, the eleventh
    // ends the connection with ENHANCE_YOUR_CALM. Oracle: the GOAWAY.
    let limits = Limits {
        futile: 10,
        ..Limits::STANDARD
    };
    for (count, ends) in [(10, None), (11, Some(11))] {
        let mut server = Server::new(Scheme::Https, limits);
        let mut bytes = [opening(), malformed(1, false)].concat();
        for _ in 0..count {
            bytes.extend(data(1, b"", false));
        }
        let (_, written) = feed_server(&mut server, &bytes);
        assert_eq!(
            of(&written, GOAWAY)
                .first()
                .map(crate::support::Frame::code),
            ends,
            "{count}"
        );
    }
}
