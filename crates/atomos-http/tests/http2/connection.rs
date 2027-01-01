// SPDX-License-Identifier: Apache-2.0

//! The connection itself: its preface and first SETTINGS, settings and
//! their acknowledgement, PING, GOAWAY, the frames' reading -- sizes,
//! padding, CONTINUATION, unknown types -- and the end of its input (RFC
//! 9113 sections 3.4, 4, 6; h2's `codec_read.rs`, `codec_write.rs`,
//! `ping_pong.rs`, `go_away.rs`).

use atomos_http::Scheme;
use atomos_http::http2::{
    Content, Ending, ErrorCode, Event, Limits, Server, Unsendable, Violation,
};

use crate::support::{
    ACK, CONTINUATION, DATA, END_HEADERS, END_STREAM, Frame, GOAWAY, HEADERS, PADDED, PING,
    PREFACE, PRIORITY_FLAG, PUSH_PROMISE, Pair, RST_STREAM, SETTINGS, Seen, assert_none, block,
    client, client_streams, data, ended, events_of, feed_client, feed_server, frame, get, go_away,
    headers, integer, last_stream, of, opening, ping, request_fields, resets_in, response_of,
    server_fed, settings, settings_ack, settings_in, string, written_by,
};

/// How `events` say the connection ended.
fn ending(events: &[Seen]) -> Option<&str> {
    events.iter().find_map(|event| match event {
        Seen::Ended(ending) => Some(ending.as_str()),
        _ => None,
    })
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs read_preface_in_multiple_frames
#[test]
fn the_preface_is_read_in_any_pieces_and_anything_else_ends_the_connection() {
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let bytes = [opening(), headers(1, &request_fields("GET", "/"), true)].concat();
    let mut events = Vec::new();
    for byte in &bytes {
        assert_eq!(server.receive(std::slice::from_ref(byte)), 1);
        while let Some(event) = server.event() {
            events.push(crate::support::seen_by_server(event));
        }
    }
    assert_eq!(events.len(), 1, "{events:?}");
    for wrong in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n",
    ] {
        let (events, written, server) = server_fed(Limits::STANDARD, wrong);
        assert_eq!(ending(&events), Some("Violated(Preface)"));
        assert_eq!(of(&written, GOAWAY)[0].code(), 1);
        assert!(server.ended());
    }
    // The first frame after the preface is SETTINGS, never another.
    let (events, _, _) = server_fed(Limits::STANDARD, &[PREFACE, &ping(0, [0; 8])[..]].concat());
    assert_eq!(ending(&events), Some("Violated(Preface)"));
    let (events, _, _) = server_fed(Limits::STANDARD, &[PREFACE, &settings_ack()[..]].concat());
    assert_eq!(ending(&events), Some("Violated(Preface)"));
}

// Ports h2 0.4.21: tests/h2-tests/tests/codec_write.rs client_settings_header_table_size
// Ports h2 0.4.21: tests/h2-tests/tests/codec_write.rs server_settings_header_table_size
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs client_builder_header_table_size
#[test]
fn each_side_announces_its_limits_and_acknowledges_the_other_s() {
    let mut fresh = crate::support::new_client(Limits::STANDARD);
    let mut out = Vec::new();
    fresh.transmit(&mut out);
    assert!(out.starts_with(PREFACE));
    let written = crate::support::frames(&out);
    assert_eq!(written[0].kind, SETTINGS);
    let pairs: Vec<(u16, u32)> = written[0]
        .payload
        .chunks(6)
        .map(|setting| {
            (
                u16::from_be_bytes([setting[0], setting[1]]),
                u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        [
            (1, 4096),
            (2, 0),
            (3, 100),
            (4, 256 << 10),
            (5, 16 << 10),
            (6, 64 << 10)
        ]
    );
    assert_eq!(written[1].kind, crate::support::WINDOW_UPDATE);
    // A server announces no push setting; an acknowledgement answers each
    // SETTINGS, and a second acknowledgement of one is an error.
    let (_, written, _) = server_fed(Limits::STANDARD, &opening());
    assert!(!written[0].payload.chunks(6).any(|setting| setting[1] == 2));
    assert_eq!(
        of(&written, SETTINGS)
            .iter()
            .filter(|frame| frame.has(ACK))
            .count(),
        1
    );
    let (events, _, _) = server_fed(Limits::STANDARD, &[opening(), settings_ack()].concat());
    assert_eq!(ending(&events), Some("Violated(Acknowledgement)"));
}

// Ports h2 0.4.21: tests/h2-tests/tests/push_promise.rs recv_push_when_push_disabled_is_conn_error
#[test]
fn a_server_that_enables_push_is_refused_by_its_client() {
    // RFC 9113 sections 6.5.2 and 8.4: a server may not enable push, and
    // a PUSH_PROMISE to a client that disabled it is a connection error of
    // PROTOCOL_ERROR. Oracle: the ending and the GOAWAY's code.
    let mut pair = Pair::new(Limits::STANDARD);
    let (events, written) = crate::support::feed_client(&mut pair.client, &settings(&[(2, 1)]));
    assert!(ending(&events).is_some_and(|ending| ending.starts_with("Violated(Frame")));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    // A PUSH_PROMISE is refused whatever it holds.
    let mut pair = Pair::new(Limits::STANDARD);
    pair.client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    let (events, written) = crate::support::feed_client(
        &mut pair.client,
        &frame(PUSH_PROMISE, END_HEADERS, 1, &[0, 0, 0, 2]),
    );
    assert_eq!(ending(&events), Some("Violated(Push)"));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
}

// Ports h2 0.4.21: tests/h2-tests/tests/ping_pong.rs recv_single_ping
// Ports h2 0.4.21: tests/h2-tests/tests/ping_pong.rs recv_multiple_pings
#[test]
fn a_ping_is_answered_with_its_payload_and_an_answer_is_taken_silently() {
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), ping(0, *b"abcdefgh"), ping(ACK, *b"ijklmnop")].concat(),
    );
    assert_eq!(events, Vec::<Seen>::new());
    let pongs = of(&written, PING);
    assert_eq!(pongs.len(), 1);
    assert!(pongs[0].has(ACK));
    assert_eq!(pongs[0].payload, b"abcdefgh");
    for wrong in [frame(PING, 0, 1, &[0; 8]), frame(PING, 0, 0, &[0; 7])] {
        let (events, _, _) = server_fed(Limits::STANDARD, &[opening(), wrong].concat());
        assert!(ending(&events).is_some_and(|ending| ending.starts_with("Violated(Frame")));
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs errors_if_recv_frame_exceeds_max_frame_size
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs update_max_frame_len_at_rest
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs configure_max_frame_size
#[test]
fn a_frame_past_the_announced_size_ends_the_connection_and_the_size_holds_once_acknowledged() {
    let large = Limits {
        frame: 32 << 10,
        ..Limits::STANDARD
    };
    let post = headers(1, &request_fields("POST", "/"), false);
    // Before the client acknowledged 32 KiB, 16 KiB is the size.
    let early = [
        PREFACE,
        &settings(&[])[..],
        &post,
        &data(1, &vec![0; 20_000], false),
    ]
    .concat();
    let (events, written, _) = server_fed(large, &early);
    assert!(ending(&events).is_some_and(|ending| ending.starts_with("Violated(Frame(Large")));
    assert_eq!(of(&written, GOAWAY)[0].code(), 6);
    let acknowledged = [opening(), post, data(1, &vec![0; 20_000], false)].concat();
    let (events, written, _) = server_fed(large, &acknowledged);
    assert!(of(&written, GOAWAY).is_empty(), "{events:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Seen::Data { data, .. } if data.len() == 20_000))
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_data_no_padding
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_data_empty_payload
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_data_end_stream
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_data_padding
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_data_stream_id_zero
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs window_updates_include_padded_length
#[test]
fn a_data_frame_s_padding_is_taken_off_and_given_back_to_the_window() {
    let post = headers(1, &request_fields("POST", "/"), false);
    let mut padded = vec![4];
    padded.extend_from_slice(b"hey");
    padded.extend_from_slice(&[0; 4]);
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            post.clone(),
            frame(DATA, PADDED, 1, &padded),
            data(1, b"", true),
        ]
        .concat(),
    );
    assert_eq!(
        events[1..],
        [
            Seen::Data {
                stream: 1,
                data: b"hey".to_vec(),
                end: false
            },
            Seen::Data {
                stream: 1,
                data: Vec::new(),
                end: true
            },
        ]
    );
    for wrong in [frame(DATA, PADDED, 1, &[8, 0, 0]), frame(DATA, 0, 0, b"x")] {
        let (events, written, _) =
            server_fed(Limits::STANDARD, &[opening(), post.clone(), wrong].concat());
        assert!(ending(&events).is_some());
        assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_continuation_frames
// Ports h2 0.4.21: tests/h2-tests/tests/codec_write.rs write_continuation_frames
#[test]
fn a_field_block_is_read_across_its_continuations_and_written_across_them() {
    let fields = block(&request_fields("GET", "/"));
    let (head, rest) = fields.split_at(5);
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            frame(HEADERS, END_STREAM | PADDED | PRIORITY_FLAG, 1, &{
                let mut payload = vec![2, 0, 0, 0, 0, 16];
                payload.extend_from_slice(head);
                payload.extend_from_slice(&[0, 0]);
                payload
            }),
            frame(CONTINUATION, 0, 1, &rest[..3]),
            frame(CONTINUATION, END_HEADERS, 1, &rest[3..]),
        ]
        .concat(),
    );
    assert_eq!(events.len(), 1, "{events:?}");
    // Interrupted, or continuing nothing: a connection error.
    for wrong in [
        [
            opening(),
            frame(HEADERS, END_STREAM, 1, head),
            ping(0, [0; 8]),
        ]
        .concat(),
        [
            opening(),
            frame(HEADERS, END_STREAM, 1, head),
            frame(CONTINUATION, END_HEADERS, 3, rest),
        ]
        .concat(),
        [opening(), frame(CONTINUATION, END_HEADERS, 1, rest)].concat(),
    ] {
        let (events, _, _) = server_fed(Limits::STANDARD, &wrong);
        assert_eq!(ending(&events), Some("Violated(Continuation)"));
    }
    // A response's block past the peer's frame size goes in pieces.
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    // 60,000 of `a`, five bits each in the Huffman code: 37,500 bytes,
    // three frames of 16,384 at most.
    let big = response_of(200)
        .with("x-big", "a".repeat(60_000))
        .expect("a field");
    pair.server
        .respond(stream, &big, Content::Empty)
        .expect("a response");
    pair.run();
    assert_eq!(of(&pair.server_wrote, CONTINUATION).len(), 2);
    assert!(
        matches!(&pair.heard[..], [Seen::Response { fields, .. }] if fields[0].1.len() == 60_000)
    );
}

/// A server's response on stream 1, its field block cut into `fragments`
/// -- a HEADERS frame and CONTINUATION frames -- and ended, fed to a client
/// whose field list is 4 KiB: the client's events and the frames it wrote.
fn answered_in_fragments(fragments: &[Vec<u8>]) -> (Vec<Seen>, Vec<Frame>) {
    let mut asking = client(
        Limits {
            field_list: 4 << 10,
            ..Limits::STANDARD
        },
        &[],
    );
    asking.request(&get("/"), Content::Empty).expect("a stream");
    written_by(&mut asking);
    let mut bytes = Vec::new();
    for (at, fragment) in fragments.iter().enumerate() {
        let (kind, opening) = if at == 0 {
            (HEADERS, END_STREAM)
        } else {
            (CONTINUATION, 0)
        };
        let ending = if at + 1 == fragments.len() {
            END_HEADERS
        } else {
            0
        };
        bytes.extend(frame(kind, opening | ending, 1, fragment));
    }
    feed_client(&mut asking, &bytes)
}

/// The client's reset of stream 1 for a response it refuses.
const REFUSED: Seen = Seen::Reset {
    stream: 1,
    code: ErrorCode::PROTOCOL_ERROR,
    remote: false,
};

/// A whole response that ends its stream, read: its regular fields'
/// number.
fn read_response(events: &[Seen]) -> Option<usize> {
    match events {
        [
            Seen::Response {
                status: 200,
                fields,
                end: true,
                ..
            },
        ] => Some(fields.len()),
        _ => None,
    }
}

/// Whether `events` refuse stream 1's response as malformed: said, then
/// its stream reset.
fn refused_as_malformed(events: &[Seen]) -> bool {
    matches!(events, [Seen::Malformed { stream: 1, .. }, last] if *last == REFUSED)
}

// Ports h2 025dae2: src/frame/headers.rs decoded_size_includes_all_fragments
#[test]
fn a_field_block_cut_over_continuations_is_judged_by_its_whole_size() {
    // h2 pull request 1020: h2 0.4.21 decoded a block fragment by fragment
    // and counted its size again from the fields it kept. Here a block is
    // decoded once, whole, after its last CONTINUATION frame, every field
    // counted as it is decoded (RFC 9113 section 6.5.2: a name, a value
    // and 32 bytes), so no fragment's count stands for the block's. (h2
    // 0.4.21 refused these too, every field being kept; its defect, a
    // field discarded and not counted, is the test after the next.)
    // Boundary: `:status` counts 42 bytes and each hint 1,535, so three
    // come to 4,647 -- past the 4,096 of the field list though no fragment
    // is -- and three of 1,000 bytes to 3,147, the passing twin; cut
    // between the fields, or anywhere inside them. Oracle: the client's
    // events and its RST_STREAM and GOAWAY frames.
    let hinted = |length: usize| {
        let value = "a".repeat(length);
        [
            block(&[(":status", "200"), ("x-a", &value)]),
            block(&[("x-b", &value)]),
            block(&[("x-c", &value)]),
        ]
    };
    let (events, written) = answered_in_fragments(&hinted(1_500));
    assert_eq!(events, [REFUSED]);
    assert_eq!(of(&written, RST_STREAM).len(), 1);
    assert_none(&written, GOAWAY);
    let (events, _) = answered_in_fragments(&hinted(1_000));
    assert_eq!(read_response(&events), Some(3), "{events:?}");
    for (length, passes) in [(1_500, false), (1_000, true)] {
        let whole = hinted(length).concat();
        let third = whole.len() / 3;
        let cut = [
            whole[..third].to_vec(),
            whole[third..2 * third].to_vec(),
            whole[2 * third..].to_vec(),
        ];
        let (events, _) = answered_in_fragments(&cut);
        assert_eq!(
            read_response(&events),
            passes.then_some(3),
            "{length}: {events:?}"
        );
    }
}

#[test]
fn a_malformed_field_in_one_fragment_makes_the_whole_block_malformed() {
    // h2 pull request 1020: h2 0.4.21 forgot a malformed field of one
    // fragment where the fragment ended inside a later field (between
    // fields it reset the stream before the block's end). Here the block
    // is read whole, so a connection-specific field in the first fragment
    // (RFC 9113 section 8.2.2), or a pseudo-header field after a regular
    // one across the cut (section 8.3), makes it malformed, wherever the
    // cut falls. Decision table, each refused row with its passing twin --
    // a field of another name, the order turned. Oracle: the client's
    // events and its RST_STREAM frames.
    // The block cut inside its last field, where h2 0.4.21 forgot.
    let inside = |name: &str| {
        let whole = block(&[(":status", "200"), (name, "close"), ("x-a", "12")]);
        let cut = whole.len() - 1;
        [whole[..cut].to_vec(), whole[cut..].to_vec()]
    };
    for (fragments, malformed) in [
        (inside("connection"), true),
        (inside("x-connection"), false),
        (
            [
                block(&[(":status", "200"), ("connection", "close")]),
                block(&[("x-a", "1")]),
            ],
            true,
        ),
        (
            [
                block(&[(":status", "200"), ("x-connection", "close")]),
                block(&[("x-a", "1")]),
            ],
            false,
        ),
        ([block(&[("x-a", "1")]), block(&[(":status", "200")])], true),
        (
            [block(&[(":status", "200")]), block(&[("x-a", "1")])],
            false,
        ),
    ] {
        let (events, written) = answered_in_fragments(&fragments);
        if malformed {
            assert!(refused_as_malformed(&events), "{events:?}");
            assert_eq!(resets_in(&written), [(1, 1)]);
        } else {
            assert!(read_response(&events).is_some(), "{events:?}");
            assert_none(&written, RST_STREAM);
        }
    }
}

#[test]
fn a_discarded_field_counts_toward_its_block_s_size() {
    // h2 pull request 1020: h2 0.4.21 counted no field it discarded, a
    // connection-specific one among them, so such fields decoded without
    // bound. Here every field decoded counts. One `connection` field of
    // 1,000 bytes is put in the dynamic table by the first fragment (1,042
    // bytes a copy), then referred to by one byte each in the second.
    // Boundary, `:status` counting 42 bytes: three copies (3,168 bytes)
    // are malformed and within the field list of 4,096, four (4,210) are
    // past it and refused for their size; fifteen (15,672) are within four
    // times it, still refused on the stream alone, and sixteen (16,714)
    // past it end the connection with ENHANCE_YOUR_CALM. Oracle: the
    // client's events and its GOAWAY frames.
    let discarded = |copies: usize| {
        let mut first = block(&[(":status", "200")]);
        first.push(0x40);
        string(&mut first, b"connection");
        string(&mut first, &[b'a'; 1_000]);
        let mut second = Vec::new();
        for _ in 1..copies {
            integer(&mut second, 0x80, 7, 62);
        }
        answered_in_fragments(&[first, second])
    };
    let (events, written) = discarded(3);
    assert!(refused_as_malformed(&events), "{events:?}");
    assert_none(&written, GOAWAY);
    for copies in [4, 15] {
        let (events, written) = discarded(copies);
        assert_eq!(events, [REFUSED], "{copies}");
        assert_none(&written, GOAWAY);
    }
    let (_, written) = discarded(16);
    let away = of(&written, GOAWAY);
    assert_eq!(away.len(), 1);
    assert_eq!(away[0].code(), 11, "ENHANCE_YOUR_CALM");
}

// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_goaway_with_debug_data
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_goaway_stream_id_not_zero
#[test]
fn a_go_away_s_debug_data_is_read_past_and_one_on_a_stream_refused() {
    let mut payload = 0_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(&11_u32.to_be_bytes());
    payload.extend_from_slice(b"too_many_pings");
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[opening(), frame(GOAWAY, 0, 0, &payload)].concat(),
    );
    assert_eq!(
        events,
        [
            Seen::GoAway {
                last: 0,
                code: ErrorCode::ENHANCE_YOUR_CALM
            },
            Seen::Ended("Closed".to_owned())
        ]
    );
    let (events, _, _) = server_fed(
        Limits::STANDARD,
        &[opening(), frame(GOAWAY, 0, 1, &payload)].concat(),
    );
    assert!(ending(&events).is_some_and(|ending| ending.starts_with("Violated(Frame")));
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs server_drop_connection_unexpectedly_return_unexpected_eof_err
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs server_drop_connection_after_go_away
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs client_drop_connection_without_close_notify
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs connection_close_notifies_client_poll_ready
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs connection_close_notifies_response_future
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs poll_reset_io_error
// Ports h2 0.4.21: tests/h2-tests/tests/codec_read.rs read_none
#[test]
fn the_end_of_the_input_ends_the_connection_cut_or_closed() {
    let mut pair = Pair::new(Limits::STANDARD);
    pair.client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.client.end_of_input();
    assert!(pair.client.ended());
    let events = {
        let mut events = Vec::new();
        while let Some(event) = pair.client.event() {
            events.push(crate::support::seen_by_client(event));
        }
        events
    };
    assert_eq!(
        events,
        [
            Seen::Reset {
                stream: 1,
                code: ErrorCode::CANCEL,
                remote: false
            },
            Seen::Ended("Cut".to_owned())
        ]
    );
    assert_eq!(
        pair.client.request(&get("/"), Content::Empty),
        Err(Unsendable::Ended)
    );
    assert_eq!(pair.client.receive(b"x"), 0);
    // Nothing open: the end is clean.
    let mut idle = Pair::new(Limits::STANDARD);
    idle.server.end_of_input();
    let mut events = Vec::new();
    while let Some(event) = idle.server.event() {
        events.push(crate::support::seen_by_server(event));
    }
    assert_eq!(events, [Seen::Ended("Closed".to_owned())]);
    idle.server.end_of_input();
    assert!(idle.server.event().is_none(), "said once");
}

#[test]
fn every_violation_is_said_with_its_code() {
    let said = [
        (Violation::Preface, ErrorCode::PROTOCOL_ERROR),
        (Violation::Continuation, ErrorCode::PROTOCOL_ERROR),
        (Violation::Push, ErrorCode::PROTOCOL_ERROR),
        (Violation::Increment, ErrorCode::PROTOCOL_ERROR),
        (Violation::Acknowledgement, ErrorCode::PROTOCOL_ERROR),
        (Violation::Flow, ErrorCode::FLOW_CONTROL_ERROR),
        (Violation::Flood("PING"), ErrorCode::ENHANCE_YOUR_CALM),
        (Violation::Idle { kind: "DATA" }, ErrorCode::PROTOCOL_ERROR),
    ];
    for (violation, code) in said {
        assert_eq!(violation.code(), code, "{violation}");
        assert_ne!(violation.to_string(), "");
    }
    assert_eq!(
        Violation::Flood("PING").to_string(),
        "the peer sent too many PING (RFC 9113 section 10.5)"
    );
    assert_eq!(format!("{:?}", Ending::Closed), "Closed");
}

/// A GOAWAY frame naming `last`, saying `code` and carrying `debug`.
fn go_away_saying(last: u32, code: u32, debug: &[u8]) -> Vec<u8> {
    let mut payload = last.to_be_bytes().to_vec();
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(debug);
    frame(GOAWAY, 0, 0, &payload)
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs sending_request_on_closed_connection
#[test]
fn a_head_on_the_connection_s_own_stream_ends_the_connection() {
    // RFC 9113 section 6.2: HEADERS on stream 0 is a connection error of
    // PROTOCOL_ERROR; no request opens after it. Oracle: GOAWAY, the
    // ending, request.
    let mut asking = client(Limits::STANDARD, &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let (events, _) = feed_client(&mut asking, &headers(1, &[(":status", "200")], true));
    assert_eq!(events.len(), 1, "{events:?}");
    let (events, written) = feed_client(&mut asking, &headers(0, &[(":status", "200")], true));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    assert!(ending(&events).is_some_and(|ending| ending.starts_with("Violated(Frame")));
    assert_eq!(
        asking.request(&get("/"), Content::Empty),
        Err(Unsendable::Ended)
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/go_away.rs received_go_away_does_not_hide_io_error_on_active_stream
// Ports h2 0.4.21: tests/h2-tests/tests/go_away.rs received_go_away_survives_read_error
#[test]
fn a_go_away_s_unknown_code_is_kept_through_the_end_of_the_input() {
    // RFC 9113 section 7: an unknown error code is no error of its own and
    // is said as it came. Partition: a stream left that the GOAWAY
    // processed, which the input's end then cuts; none, so the GOAWAY
    // ends the connection at once and the input's end says nothing more.
    // Oracle: the events in order, request refused.
    let mut asking = client(Limits::STANDARD, &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let (events, _) = feed_client(&mut asking, &go_away_saying(1, 0x40, b"backoff"));
    assert!(
        matches!(&events[..], [Seen::GoAway { last: 1, code }] if code.value() == 0x40),
        "{events:?}"
    );
    asking.end_of_input();
    assert_eq!(
        events_of(&mut asking, &[], true),
        [
            Seen::Reset {
                stream: 1,
                code: ErrorCode::CANCEL,
                remote: false
            },
            ended("Cut"),
        ]
    );
    let mut idle = client(Limits::STANDARD, &[]);
    let (events, _) = feed_client(&mut idle, &go_away_saying(0, 0x40, b"backoff"));
    assert!(
        matches!(&events[..], [Seen::GoAway { last: 0, code }, Seen::Ended(how)] if code.value() == 0x40 && how == "Closed"),
        "{events:?}"
    );
    assert_eq!(
        idle.request(&get("/"), Content::Empty),
        Err(Unsendable::Ended)
    );
    idle.end_of_input();
    assert_eq!(events_of(&mut idle, &[], true), Vec::<Seen>::new());
}

#[test]
fn a_go_away_s_debug_data_is_handed_to_the_caller() {
    // RFC 9113 section 6.8: GOAWAY's debug data is opaque, for
    // diagnostics: handed over as it came, empty where there is none.
    // Oracle: the event's debug data.
    for debug in [&b"backoff: too many streams"[..], b""] {
        let mut asking = client(Limits::STANDARD, &[]);
        asking.request(&get("/"), Content::Empty).expect("a stream");
        let bytes = go_away_saying(1, 0, debug);
        assert_eq!(asking.receive(&bytes), bytes.len());
        let mut said = Vec::new();
        while let Some(event) = asking.event() {
            if let Event::GoAway { debug, .. } = event {
                said.push(debug);
            }
        }
        assert_eq!(said, [debug.to_vec()]);
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/ping_pong.rs pong_has_highest_priority
#[test]
fn a_ping_is_answered_before_a_response_given_after_it() {
    // RFC 9113 section 6.7: a PING is answered as soon as may be; atomos
    // writes its answer as it reads the PING, ahead of what the caller
    // sends after. Oracle: the order of the frames of one transmit.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let bytes = [
        opening(),
        headers(1, &request_fields("POST", "/"), false),
        data(1, &vec![0; 16_384], true),
        ping(0, [1; 8]),
    ]
    .concat();
    assert_eq!(events_of(&mut server, &bytes, true).len(), 2);
    server
        .respond(stream, &response_of(200), Content::Empty)
        .expect("a response");
    let written = written_by(&mut server);
    let pong = written
        .iter()
        .position(|frame| frame.kind == PING)
        .expect("a PING answered");
    let head = written
        .iter()
        .position(|frame| frame.kind == HEADERS)
        .expect("a response");
    assert!(pong < head, "{written:?}");
    assert!(written[pong].has(ACK));
    assert_eq!(written[pong].payload, [1; 8]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs abrupt_shutdown
#[test]
fn going_away_with_an_error_names_the_last_stream_and_leaves_it_to_finish() {
    // RFC 9113 section 6.8: GOAWAY names the last stream processed and its
    // code. h2's abrupt shutdown also fails stream 1 and closes; atomos's
    // go_away is the GOAWAY alone, and the caller finishes or resets what
    // it holds. Oracle: the GOAWAY, then the clean end once stream 1 ends.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events.len(), 1);
    server.go_away(ErrorCode::PROTOCOL_ERROR);
    let away = of(&written_by(&mut server), GOAWAY);
    assert_eq!(away.len(), 1);
    assert_eq!((last_stream(&away[0]), away[0].code()), (1, 1));
    assert!(!server.ended());
    server
        .respond(stream, &response_of(200), Content::Empty)
        .expect("a response");
    let (events, _) = feed_server(&mut server, &data(1, b"", true));
    assert_eq!(
        events,
        [
            Seen::Data {
                stream: 1,
                data: Vec::new(),
                end: true
            },
            ended("Closed"),
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs client_goaway_does_not_kill_remote_initiated_streams
#[test]
fn a_client_going_away_leaves_the_server_s_answer_to_finish() {
    // RFC 9113 section 6.8: a client's GOAWAY names the server's streams
    // it processed -- none -- and leaves the requests it sent; the server
    // finishes its answer, then, as it closes, sends its own GOAWAY (an
    // endpoint SHOULD before closing, section 6.8; h2 does). h2 pull
    // request 1037 mends a promise h2 had queued when such a GOAWAY came,
    // its stream gone; this server promises nothing (server push is not
    // offered) and writes each frame whole as it arises, none waiting in a
    // queue to be scheduled, so what it writes after the GOAWAY is the
    // answer alone. Oracle: no reset, the content sent, the frames before
    // the end.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (_, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("GET", "/"), true)].concat(),
    );
    server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a response");
    written_by(&mut server);
    let (events, written) = feed_server(&mut server, &go_away(0, 0));
    assert_eq!(
        events,
        [Seen::GoAway {
            last: 0,
            code: ErrorCode::NO_ERROR
        }]
    );
    assert_none(&written, RST_STREAM);
    assert_eq!(server.send(stream, b"the response body", true), Ok(17));
    assert_eq!(events_of(&mut server, &[], true), [ended("Closed")]);
    let written = written_by(&mut server);
    let sent: Vec<_> = written
        .iter()
        .map(|frame| (frame.kind, frame.stream))
        .collect();
    assert_eq!(sent, [(DATA, 1), (GOAWAY, 0)]);
    assert_eq!(last_stream(&written[1]), 1);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs goaway_even_if_client_sent_goaway
#[test]
fn a_server_goes_away_on_its_own_after_its_client_went_away() {
    // RFC 9113 section 6.8: each side's GOAWAY is its own; the server
    // names its last stream though the client went away first. h2 goes
    // away in two steps (2^31-1 and a PING, then the last stream); atomos
    // in one. Oracle: the GOAWAY, then the clean end with no second one.
    let stream = client_streams(3)[2];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let bytes = [
        opening(),
        headers(5, &request_fields("GET", "/"), true),
        go_away(0, 0),
    ]
    .concat();
    let (events, _) = feed_server(&mut server, &bytes);
    assert!(
        matches!(
            &events[..],
            [
                Seen::Request { stream: 5, .. },
                Seen::GoAway { last: 0, .. }
            ]
        ),
        "{events:?}"
    );
    server.go_away(ErrorCode::NO_ERROR);
    let away = of(&written_by(&mut server), GOAWAY);
    assert_eq!(away.len(), 1);
    assert_eq!((last_stream(&away[0]), away[0].code()), (5, 0));
    server
        .respond(stream, &response_of(200), Content::Empty)
        .expect("a response");
    assert_eq!(events_of(&mut server, &[], true), [ended("Closed")]);
    assert!(server.ended());
    assert_none(&written_by(&mut server), GOAWAY);
}

/// h2's adversarial wire of its `remote_reset_does_not_panic_connection_driver`:
/// unknown frames, HEADERS and `RST_STREAM` on stream 4353, HEADERS of
/// flags that do not read, a `PUSH_PROMISE`.
const ADVERSARIAL_WIRE: &[u8] = &[
    0x50, 0x52, 0x49, 0x20, 0x2a, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x32, 0x2e, 0x30, 0x0d, 0x0a,
    0x0d, 0x0a, 0x53, 0x4d, 0x0d, 0x0a, 0x0d, 0x0a, // the preface
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // SETTINGS
    0x00, 0x00, 0x05, 0x87, 0xc1, 0x00, 0x00, 0x01, 0x01, 0x05, 0x94, 0x05, 0x01, 0x00, 0x00, 0x00,
    0x00, 0xc1, 0x94, 0x00, 0x00, 0x05, 0x01, // two of unknown types
    0x00, 0x00, 0x04, 0x01, 0x05, 0x00, 0x00, 0x11, 0x01, 0x83, 0x87, 0x01, 0x00, // HEADERS
    0x00, 0x00, 0x04, 0x03, 0x05, 0x00, 0x00, 0x11, 0x01, 0x83, 0x87, 0x01,
    0x00, // RST_STREAM
    0x00, 0x00, 0x05, 0x01, 0xf6, 0x00, 0x00, 0x11, 0x01, 0x01, 0x94, 0x00, 0x3d, 0x01, 0x00, 0x00,
    0x05, 0x05, 0xf6, 0x00, 0x00, 0x11, 0x01, 0x3d, 0x94, 0x81, 0x00, 0x95, 0x00, 0x00, 0x00, 0x01,
    0x05, 0x00, 0x00, 0x11, 0x01, // HEADERS, empty
];

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs remote_reset_does_not_panic_connection_driver
#[test]
fn an_adversarial_wire_ends_the_connection_without_a_panic() {
    // Robustness (a breaker of the reading): h2's recorded wire is read
    // whole, then the input ends. Oracle: no panic, the connection ended,
    // what it wrote reads as frames, at most one GOAWAY.
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let mut events = events_of(&mut server, ADVERSARIAL_WIRE, true);
    server.end_of_input();
    events.extend(events_of(&mut server, &[], true));
    assert!(matches!(events.last(), Some(Seen::Ended(_))), "{events:?}");
    assert!(server.ended());
    assert!(of(&written_by(&mut server), GOAWAY).len() <= 1);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs server_builder_header_table_size
#[test]
fn a_server_announces_its_table_size_and_reads_blocks_held_to_it() {
    // RFC 7541 section 4.2 and RFC 9113 section 6.5.2: the server's
    // SETTINGS_HEADER_TABLE_SIZE is announced; once acknowledged, a
    // lowered size must be said at the next block's start. h2 takes a
    // block without it; atomos holds the client to it, so the block to a
    // table of 0 begins with the update (0x20), and one without it is a
    // COMPRESSION_ERROR (the breaker). Partition: 0 and 10000. Oracle: the
    // settings, the request read, the response written.
    let stream = client_streams(1)[0];
    for size in [0, 10_000] {
        let limits = Limits {
            field_table: size,
            ..Limits::STANDARD
        };
        let mut fields = if size == 0 { vec![0x20] } else { Vec::new() };
        fields.extend(block(&request_fields("GET", "/")));
        let bytes = [
            opening(),
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &fields),
        ]
        .concat();
        let (events, written, mut server) = server_fed(limits, &bytes);
        assert!(settings_in(&written[0]).contains(&(1, size)), "{size}");
        assert!(
            matches!(&events[..], [Seen::Request { stream: 1, .. }]),
            "{size}: {events:?}"
        );
        server
            .respond(stream, &response_of(200), Content::Empty)
            .expect("a response");
        let answer = of(&written_by(&mut server), HEADERS);
        assert!(answer[0].has(END_STREAM), "{size}");
    }
    let limits = Limits {
        field_table: 0,
        ..Limits::STANDARD
    };
    let (_, written, _) = server_fed(
        limits,
        &[opening(), headers(1, &request_fields("GET", "/"), true)].concat(),
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 9);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs server_error_on_unclean_shutdown
#[test]
fn input_that_ends_inside_the_preface_is_cut() {
    // RFC 9113 section 3.4: the connection begins with the whole preface;
    // input that ends inside it ends the connection cut, the whole
    // opening then the end closed (the breaker). Oracle: the ending.
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    assert_eq!(events_of(&mut server, b"PRI *", true), Vec::<Seen>::new());
    server.end_of_input();
    assert_eq!(events_of(&mut server, &[], true), [ended("Cut")]);
    assert!(server.ended());
    let mut whole = Server::new(Scheme::Https, Limits::STANDARD);
    assert_eq!(events_of(&mut whole, &opening(), true), Vec::<Seen>::new());
    whole.end_of_input();
    assert_eq!(events_of(&mut whole, &[], true), [ended("Closed")]);
}

#[test]
fn a_priority_on_the_connection_s_own_stream_ends_the_connection() {
    // RFC 9113 section 6.3: PRIORITY on stream 0 is a connection error of
    // PROTOCOL_ERROR. Oracle: the ending and the GOAWAY's code.
    let (events, written, server) = server_fed(
        Limits::STANDARD,
        &[opening(), crate::support::priority(0, 1)].concat(),
    );
    assert!(
        ending(&events).is_some_and(|ending| ending.starts_with("Violated(Frame")),
        "{events:?}"
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    assert!(server.ended());
}

#[test]
fn going_away_is_said_once_and_never_after_the_end() {
    // RFC 9113 section 6.8: an endpoint's GOAWAY names the last stream it
    // processed; a second call says nothing new, nor one after the
    // connection ended. Oracle: the GOAWAY frames written.
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events.len(), 1);
    server.go_away(ErrorCode::NO_ERROR);
    server.go_away(ErrorCode::PROTOCOL_ERROR);
    let away = of(&written_by(&mut server), GOAWAY);
    assert_eq!(away.len(), 1);
    assert_eq!((last_stream(&away[0]), away[0].code()), (1, 0));
    let mut cut = Server::new(Scheme::Https, Limits::STANDARD);
    feed_server(&mut cut, &opening());
    cut.end_of_input();
    assert!(cut.ended());
    cut.go_away(ErrorCode::NO_ERROR);
    assert_none(&written_by(&mut cut), GOAWAY);
}

#[test]
fn a_command_after_the_end_or_on_a_stream_unknown_is_refused() {
    // Once the connection ended, every command on a stream is refused as
    // Ended; on a live connection, trailers for a stream it never had as
    // Reset, the stream being gone. Oracle: the errors, nothing written.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events.len(), 1);
    let unknown = client_streams(5)[4];
    assert_eq!(
        server.finish(unknown, &atomos_http::Fields::default()),
        Err(Unsendable::Reset)
    );
    server.end_of_input();
    assert!(server.ended());
    written_by(&mut server);
    assert_eq!(
        server.interim(stream, &response_of(100)),
        Err(Unsendable::Ended)
    );
    assert_eq!(
        server.respond(stream, &response_of(200), Content::Streamed),
        Err(Unsendable::Ended)
    );
    assert_eq!(server.send(stream, b"x", true), Err(Unsendable::Ended));
    assert_eq!(
        server.finish(stream, &atomos_http::Fields::default()),
        Err(Unsendable::Ended)
    );
    assert_eq!(written_by(&mut server), Vec::<crate::support::Frame>::new());
}
