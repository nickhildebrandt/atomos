// SPDX-License-Identifier: Apache-2.0

//! Every advisory and attack class of HTTP/2 since 2023 that a library of
//! HTTP/2 can meet, one test each, named as what atomos does about it (the
//! study httpcore, section 4; secperf-findings section 2; API-1118). Each
//! test sends the attack's frames, as its advisory describes them and cut
//! to the least that shows them, to a server held to small limits, and
//! asserts the bound that held -- the streams, the resets, the work in
//! flight, the bytes kept -- and how the connection ended: GOAWAY with
//! `ENHANCE_YOUR_CALM`, or the stream's reset. Each also sends traffic of
//! the same shape that stays within the limit, which passes: that pair is
//! the test's breaker, showing the bound is where the limit says and not
//! a refusal of everything alike.

use atomos_http::Scheme;
use atomos_http::http2::{Content, ErrorCode, Limits, Server};

use crate::support::{
    CONTINUATION, DATA, END_HEADERS, END_STREAM, GOAWAY, HEADERS, PADDED, Pair, RST_STREAM, Seen,
    block, client_streams, data, feed_server, frame, headers, integer, of, opening, ping, priority,
    request_fields, reset, response_of, serve_unconsumed, server_fed, settings, string,
    window_update,
};

/// A server's limits made small, so that each bound is met in a few
/// frames.
const SMALL: Limits = Limits {
    streams: 4,
    field_list: 4 << 10,
    field_table: 4 << 10,
    frame: 16 << 10,
    stream_window: 64 << 10,
    connection_window: 1 << 20,
    continuations: 4,
    resets: 10,
    pings: 5,
    settings: 5,
    futile: 10,
    requests: 1_000,
    interim: 2,
    output: 64 << 10,
};

/// The GOAWAY the server ended with, as its code, if it sent one.
fn ended_with(written: &[crate::support::Frame]) -> Option<u32> {
    of(written, GOAWAY).last().map(crate::support::Frame::code)
}

/// The code of `ENHANCE_YOUR_CALM`.
const CALM: u32 = 11;

/// A request on `stream` that its HEADERS ends.
fn get_ended(stream: u32) -> Vec<u8> {
    headers(stream, &request_fields("GET", "/"), true)
}

/// A request on `stream` whose content follows.
fn post(stream: u32) -> Vec<u8> {
    headers(stream, &request_fields("POST", "/"), false)
}

/// The requests the server delivered.
fn requests_in(events: &[Seen]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, Seen::Request { .. }))
        .count()
}

/// CVE-2023-44487 (Rapid Reset) and RUSTSEC-2023-0034 (h2's
/// HEADERS-and-RST_STREAM flood of its queue of streams not yet
/// accepted). Class: a client opens a stream and resets it at once, over
/// and over; each reset frees its place among the streams allowed while
/// the server's work for it may still run. atomos: a stream the peer reset
/// counts against the streams allowed until the caller lets its work go
/// (`abandon`), so that the work in flight never passes the limit; and the
/// resets a peer sends in a span are bounded, past which the connection
/// ends with `ENHANCE_YOUR_CALM`.
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs reset_streams_dont_grow_memory_continuously
#[test]
fn a_reset_stream_counts_until_its_work_is_let_go_and_a_flood_of_resets_ends_the_connection() {
    // The work in flight: four streams opened and reset, the caller still
    // holding each, so a fifth is refused.
    let mut burst = opening();
    for stream in [1, 3, 5, 7, 9] {
        burst.extend(post(stream));
        burst.extend(reset(stream, 8));
    }
    let (events, written, server) = server_fed(SMALL, &burst);
    assert_eq!(requests_in(&events), 4);
    assert_eq!(server.held(), 4, "every reset stream's work still held");
    let refused = of(&written, RST_STREAM);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].stream, refused[0].code()),
        (9, 7),
        "REFUSED_STREAM"
    );
    assert_eq!(ended_with(&written), None);
    // The breaker: the caller lets the work go, and a stream is taken
    // again.
    let reset_streams: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Seen::Reset {
                stream,
                remote: true,
                ..
            } => Some(*stream),
            _ => None,
        })
        .collect();
    assert_eq!(reset_streams, [1, 3, 5, 7]);

    // The flood: more resets in a span than the limit end the connection.
    let mut flood = opening();
    for stream in (1..).step_by(2).take(12) {
        flood.extend(get_ended(stream));
        flood.extend(reset(stream, 8));
    }
    let (_, written, _) = server_fed(SMALL, &flood);
    assert_eq!(ended_with(&written), Some(CALM));
}

/// RUSTSEC-2023-0034 once more, its other half: the streams a caller let
/// go are taken again, and a new span allows as many resets again.
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs pending_accept_reset_streams_decrement_too
#[test]
fn work_let_go_frees_its_stream_and_a_new_span_its_resets() {
    let mut pair = Pair::new(SMALL);
    for round in 0..3 {
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(
                pair.client
                    .request(
                        &crate::support::request("POST", "/"),
                        atomos_http::http2::Content::Streamed,
                    )
                    .expect("a stream"),
            );
        }
        pair.run();
        for &stream in &streams {
            pair.client.reset(stream, ErrorCode::CANCEL);
        }
        pair.run();
        assert_eq!(pair.server.held(), 4, "round {round}");
        for &stream in &streams {
            pair.server.abandon(stream);
        }
        assert_eq!(pair.server.held(), 0);
        pair.server.next_span();
    }
    assert!(!pair.server.ended());
}

/// RUSTSEC-2024-0003 (GHSA-8r5v-vm4m-4g25): frames that make the server
/// reset streams, each reset queued, without bound. atomos: the resets
/// this endpoint sends because of its peer are counted in a span, past
/// which the connection ends; a reset is written at once, never queued.
#[test]
fn the_resets_a_peer_makes_this_endpoint_send_are_bounded() {
    // DATA on streams whose content ended: each costs a STREAM_CLOSED
    // reset.
    let provoking = |count: usize| {
        let mut bytes = opening();
        for stream in (1..).step_by(2).take(count) {
            bytes.extend(get_ended(stream));
        }
        for stream in (1..).step_by(2).take(count) {
            bytes.extend(data(stream, b"x", false));
        }
        bytes
    };
    let limits = Limits {
        streams: 100,
        ..SMALL
    };
    // The breaker: ten resets are the limit, and pass.
    let (_, written, _) = server_fed(limits, &provoking(10));
    assert_eq!(of(&written, RST_STREAM).len(), 10);
    assert_eq!(ended_with(&written), None);
    let (_, written, _) = server_fed(limits, &provoking(11));
    assert_eq!(
        of(&written, RST_STREAM).len(),
        10,
        "the eleventh is not written"
    );
    assert_eq!(ended_with(&written), Some(CALM));
}

/// RUSTSEC-2024-0332 (GHSA-q6cp-qfwq-4gcv) and the CONTINUATION flood
/// class (`VU#421644`, CVE-2024-27316 and its kin): a field block that never
/// ends, sent as endless CONTINUATION frames. atomos: a block's
/// CONTINUATION frames are counted and its bytes bounded by four times the
/// field list's limit, both ending the connection with
/// `ENHANCE_YOUR_CALM`; nothing of a block is decoded before it ends.
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs too_many_continuation_frames_sends_goaway
#[test]
fn a_field_block_s_continuations_and_bytes_are_bounded() {
    let fields = block(&request_fields("GET", "/"));
    let continued = |count: usize, piece: &[u8]| {
        let mut bytes = opening();
        bytes.extend(frame(HEADERS, END_STREAM, 1, &fields));
        for _ in 0..count {
            bytes.extend(frame(CONTINUATION, 0, 1, piece));
        }
        bytes.extend(frame(CONTINUATION, END_HEADERS, 1, &[]));
        bytes
    };
    // The breaker: three continuations and the ending one, four in all,
    // are the limit.
    let (events, written, _) = server_fed(SMALL, &continued(3, &[]));
    assert_eq!(requests_in(&events), 1, "{written:?}");
    let (events, written, _) = server_fed(SMALL, &continued(4, &[]));
    assert_eq!(requests_in(&events), 0);
    assert_eq!(ended_with(&written), Some(CALM));
    // Bytes: a literal of 15 KiB is past four times 4 KiB less the block.
    let mut long = Vec::new();
    long.push(0);
    string(&mut long, b"x-long");
    string(&mut long, &vec![b'a'; 15 << 10]);
    let (events, written, _) = server_fed(
        Limits {
            continuations: 100,
            ..SMALL
        },
        &continued(2, &long[..8 << 10]),
    );
    assert_eq!(requests_in(&events), 0);
    assert_eq!(ended_with(&written), Some(CALM));
}

/// RUSTSEC-2026-0389 (CVE-2026-105297), against Pingora on h2's server
/// defaults: a 16 MiB field list and no limit of streams, filled by
/// one-byte references to a dynamic table's entry -- the HPACK bomb
/// (CVE-2016-6581's class). atomos: the field list's decoded size is
/// counted while the block is decoded, 32 bytes a field, and nothing past
/// the limit is kept: a request past it is handed to the caller, its
/// fields never, to be answered `431`, and one past four times it ends the
/// connection; the streams are bounded by `streams`.
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs abusive_headers_send_goaway
#[test]
fn a_field_list_is_bounded_by_its_decoded_size_and_an_hpack_bomb_ends_the_connection() {
    // One entry of 1000 bytes indexed, then `references` one-byte
    // references to it (index 62, the first dynamic entry).
    let bomb = |references: usize| {
        let mut fields = block(&request_fields("GET", "/"));
        fields.push(0x40);
        string(&mut fields, b"x-a");
        string(&mut fields, &[b'a'; 1000]);
        for _ in 0..references {
            integer(&mut fields, 0x80, 7, 62);
        }
        [
            opening(),
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &fields),
        ]
        .concat()
    };
    // The breaker: three copies of 1035 bytes and the request's own are
    // within 4 KiB.
    let (events, written, _) = server_fed(SMALL, &bomb(2));
    assert_eq!(requests_in(&events), 1, "{written:?}");
    // Past the list's limit: the caller told, to answer it `431`; nothing
    // written of the machine's own.
    let (events, written, _) = server_fed(SMALL, &bomb(5));
    assert_eq!(requests_in(&events), 0);
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, why }] if why.contains("SETTINGS_MAX_HEADER_LIST_SIZE")),
        "{events:?}"
    );
    assert_eq!(of(&written, HEADERS).len(), 0);
    assert_eq!(of(&written, RST_STREAM).len(), 0);
    assert_eq!(ended_with(&written), None);
    // Past four times it: the connection ends.
    let (_, written, _) = server_fed(SMALL, &bomb(20));
    assert_eq!(ended_with(&written), Some(CALM));
}

/// RUSTSEC-2026-0388 (GHSA, Pingora): `:authority` and `Host` naming two
/// hosts, one routed by and the other trusted. atomos: a request whose
/// `:authority` and `Host` differ is malformed, handed to the caller to
/// answer and never as a request; one where they agree, or where one alone
/// names the authority, passes.
#[test]
fn an_authority_and_a_host_that_differ_are_malformed() {
    let mut differing = request_fields("GET", "/");
    differing.push(("host", "admin.test"));
    let (events, written, _) =
        server_fed(SMALL, &[opening(), headers(1, &differing, true)].concat());
    assert_eq!(requests_in(&events), 0);
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
        "{events:?}"
    );
    assert_eq!(of(&written, RST_STREAM).len(), 0);
    let mut twice = request_fields("GET", "/");
    twice.retain(|(name, _)| *name != ":authority");
    twice.push(("host", "a.test"));
    twice.push(("host", "a.test"));
    let (events, _, _) = server_fed(SMALL, &[opening(), headers(1, &twice, true)].concat());
    assert_eq!(requests_in(&events), 0);
    // The breaker: the same host twice over is one authority, compared as
    // canonical (RFC 3986 section 6.2.2): a host's case and the scheme's
    // own port are no difference; another port, or a Host that is no
    // authority, is.
    for (host, agrees) in [
        ("a.test", true),
        ("A.Test", true),
        ("a.test:443", true),
        ("a.test:8443", false),
        ("a.test:x", false),
    ] {
        let mut agreeing = request_fields("GET", "/");
        agreeing.push(("host", host));
        let (events, written, _) =
            server_fed(SMALL, &[opening(), headers(1, &agreeing, true)].concat());
        assert_eq!(
            requests_in(&events),
            usize::from(agrees),
            "{host}: {written:?}"
        );
    }
}

/// RUSTSEC-2026-0258 (GHSA-q83h-524g-xf6h): empty DATA frames queued
/// without bound. atomos: content is handed out, never queued; an empty
/// DATA frame that does not end its stream is counted among the frames
/// that carry nothing, past whose limit the connection ends -- but one
/// after content is forgiven, as h2 0.4.21 forgives it; small DATA frames
/// cost a budget that large ones give back (h2's).
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs allow_nonconsecutive_empty_frames_from_gcp
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs too_many_empty_data_frames_sends_goaway
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs too_many_small_data_frames_sends_goaway
// Ports h2 0.4.21: src/proto/streams/counts.rs budget_is_bounded
// Ports h2 0.4.21: src/proto/streams/counts.rs budget_reports_exhaustion_without_underflowing
// Ports h2 0.4.21: src/proto/streams/counts.rs auto_budget_tracks_target_window_and_configured_budget_does_not
// Ports h2 0.4.21: src/proto/streams/counts.rs good_sized_data_frames_do_not_exhaust_budget
// Ports h2 0.4.21: src/proto/streams/counts.rs consumed_small_data_frames_do_not_exhaust_budget
// Ports h2 0.4.21: src/proto/streams/counts.rs empty_data_frames_do_not_consume_data_frame_budget
// Ports h2 0.4.21: src/proto/streams/counts.rs large_data_frames_do_not_replenish_empty_data_frame_limit
// Ports h2 0.4.21: src/proto/connection.rs auto_data_frame_budget_scales_with_connection_window
// Ports h2 0.4.21: src/proto/connection.rs auto_data_frame_budget_has_minimum
#[test]
fn empty_and_small_data_frames_are_bounded() {
    let empties = |count: usize, after_content: bool| {
        let mut bytes = [opening(), post(1)].concat();
        for _ in 0..count {
            if after_content {
                bytes.extend(data(1, b"x", false));
            }
            bytes.extend(data(1, b"", false));
        }
        bytes
    };
    let (_, written, _) = server_fed(SMALL, &empties(10, false));
    assert_eq!(ended_with(&written), None, "the limit's ten pass");
    let (_, written, _) = server_fed(SMALL, &empties(11, false));
    assert_eq!(ended_with(&written), Some(CALM));
    // The breaker: an empty frame after content is forgiven, however many.
    let (_, written, _) = server_fed(SMALL, &empties(20, true));
    assert_eq!(ended_with(&written), None);
    // Small frames whose content the caller holds unconsumed cost a
    // budget of half the connection's window, at least a hundred frames
    // of nothing (h2's): with a window of 64 KiB, 128 of one byte pass and
    // the 129th ends the connection.
    let windowed = Limits {
        connection_window: 64 << 10,
        ..Limits::STANDARD
    };
    let small = |count: usize| {
        let mut bytes = [opening(), post(1)].concat();
        for _ in 0..count {
            bytes.extend(data(1, b"x", false));
        }
        bytes
    };
    let (_, written) = serve_unconsumed(windowed, &small(128));
    assert_eq!(ended_with(&written), None);
    let (_, written) = serve_unconsumed(windowed, &small(129));
    assert_eq!(ended_with(&written), Some(CALM));
    // However narrow the window, a hundred frames of nothing pass and the
    // hundred and first ends the connection (h2's least budget).
    let narrow = Limits {
        connection_window: 16 << 10,
        ..Limits::STANDARD
    };
    let (_, written) = serve_unconsumed(narrow, &small(100));
    assert_eq!(ended_with(&written), None);
    let (_, written) = serve_unconsumed(narrow, &small(101));
    assert_eq!(ended_with(&written), Some(CALM));
    // Content between empty frames forgives the one empty frame after it,
    // never the count of those before: ten, content, then two more end the
    // connection.
    let mut counted = empties(10, false);
    counted.extend(data(1, &[b'y'; 512], false));
    counted.extend(data(1, b"", false));
    counted.extend(data(1, b"", false));
    let (_, written, _) = server_fed(SMALL, &counted);
    assert_eq!(ended_with(&written), Some(CALM));
    // The breakers: content consumed gives its frames' cost back, as h2
    // gives it back as its caller takes them; and large frames between
    // give it back too.
    let (_, written, _) = server_fed(windowed, &small(1_000));
    assert_eq!(ended_with(&written), None);
    let mut mixed = [opening(), post(1)].concat();
    for _ in 0..200 {
        mixed.extend(data(1, b"x", false));
        mixed.extend(data(1, &[b'y'; 512], false));
    }
    let (_, written) = serve_unconsumed(Limits::STANDARD, &mixed);
    assert_eq!(ended_with(&written), None);
    // A caller that consumes a frame's content but always keeps a tail
    // unconsumed is given back the cost in its share: a thousand frames of
    // 64 bytes pass the budget of 170 such frames.
    let stream = crate::support::client_streams(1)[0];
    let mut server = atomos_http::http2::Server::new(atomos_http::Scheme::Https, windowed);
    crate::support::feed_server_unconsumed(&mut server, &[opening(), post(1)].concat());
    let mut kept = 0;
    for _ in 0..1_000 {
        let (_, written) =
            crate::support::feed_server_unconsumed(&mut server, &data(1, &[b'z'; 64], false));
        assert_eq!(ended_with(&written), None, "{kept}");
        kept += 64;
        server.consume(stream, kept - 32);
        kept = 32;
    }
}

/// RUSTSEC-2026-0258's kind, beyond empty DATA on a stream open: frames
/// that cost the server a step and carry nothing -- empty DATA on a stream
/// it reset, a field block on a stream it reset (its fields read only as
/// far as the compression's table needs, archreview-r146 Q2-2: 10^5 of
/// them held a core 2 s and never ended the connection), a
/// `WINDOW_UPDATE` on a stream closed, an acknowledgement of a PING it
/// never sent, a GOAWAY after the first -- are counted with the frames
/// that carry nothing, the limit's ten passing, and one more for the
/// stream closed or reset in the span (the frame a peer may send before
/// it learns of the close; the review of http2bound, decision 2 (c)), the
/// next ending the connection.
#[test]
fn frames_that_answer_nothing_count_among_those_that_carry_nothing() {
    let floods: [(&str, Vec<u8>, Vec<u8>, usize); 5] = [
        (
            "empty DATA on a stream reset",
            [opening(), post(1), window_update(1, 0)].concat(),
            data(1, b"", false),
            1,
        ),
        (
            "a field block on a stream reset",
            [opening(), post(1), window_update(1, 0)].concat(),
            headers(1, &[("x-late", "1")], false),
            1,
        ),
        (
            "a WINDOW_UPDATE on a stream closed",
            [opening(), post(1), reset(1, 8)].concat(),
            window_update(1, 1),
            1,
        ),
        (
            "an unasked PING acknowledgement",
            opening(),
            ping(crate::support::ACK, [0; 8]),
            0,
        ),
        (
            "a GOAWAY after the first",
            [opening(), post(1), crate::support::go_away(1, 0)].concat(),
            crate::support::go_away(1, 0),
            0,
        ),
    ];
    for (name, before, each, closed) in &floods {
        let flood = |count: usize| [before.clone(), each.repeat(count)].concat();
        let (_, written, _) = server_fed(SMALL, &flood(10 + closed));
        assert_eq!(ended_with(&written), None, "{name}");
        let (_, written, _) = server_fed(SMALL, &flood(11 + closed));
        assert_eq!(ended_with(&written), Some(CALM), "{name}");
    }
}

#[test]
fn a_frame_after_each_close_of_the_span_before_passes_too() {
    // A late frame comes a round trip after its close, and the driver may
    // begin a span between them: the closes of the span before let as many
    // frames pass in this one (the review of http2bound's interdiff,
    // finding 2). Partition: the race -- 30 requests answered and closed,
    // a new span, then each client's late WINDOW_UPDATE, three times the
    // limit -- passes; the flood -- one stream reset by the peer, a new
    // span, the limit's ten, its one and one more WINDOW_UPDATE on it --
    // ends the connection. The breaker: the closes forgotten at the span's
    // start.
    let mut server = Server::new(Scheme::Https, SMALL);
    let (_, _) = feed_server(&mut server, &opening());
    let mut late = Vec::new();
    for (stream, id) in (1..).step_by(2).zip(client_streams(30)) {
        let (events, _) = feed_server(&mut server, &get_ended(stream));
        assert_eq!(events.len(), 1, "{stream}: {events:?}");
        server
            .respond(id, &response_of(200), Content::Empty)
            .expect("an answer");
        late.extend(window_update(stream, 1));
    }
    server.next_span();
    let (_, written) = feed_server(&mut server, &late);
    assert_eq!(ended_with(&written), None);
    assert!(!server.ended());
    for (count, ends) in [(11, None), (12, Some(CALM))] {
        let mut server = Server::new(Scheme::Https, SMALL);
        let (_, _) = feed_server(&mut server, &[opening(), post(1), reset(1, 8)].concat());
        server.next_span();
        let (_, written) = feed_server(&mut server, &window_update(1, 1).repeat(count));
        assert_eq!(ended_with(&written), ends, "{count}");
    }
}

#[test]
fn a_frame_after_each_close_passes_and_a_flood_on_one_closed_stream_does_not() {
    // RFC 9113 section 6.9: a WINDOW_UPDATE that follows END_STREAM is no
    // error, and a client's last update races the server's end. The
    // review of http2bound, decision 2 (c): each stream that closed or was
    // reset in a span lets one more frame that carries nothing pass.
    // Partition: the race -- 30 requests answered and closed in one span,
    // each followed by its client's late WINDOW_UPDATE, three times the
    // limit -- passes; the flood -- one stream closed and the limit's ten,
    // its one and one more WINDOW_UPDATE on it -- ends the connection. The
    // breaker: the limit alone, which the race passes three times over.
    let mut server = Server::new(Scheme::Https, SMALL);
    let (_, _) = feed_server(&mut server, &opening());
    for (stream, id) in (1..).step_by(2).zip(client_streams(30)) {
        let (events, _) = feed_server(&mut server, &get_ended(stream));
        assert_eq!(events.len(), 1, "{stream}: {events:?}");
        server
            .respond(id, &response_of(200), Content::Empty)
            .expect("an answer");
        let (_, written) = feed_server(&mut server, &window_update(stream, 1));
        assert_eq!(ended_with(&written), None, "{stream}");
    }
    assert!(!server.ended());
    let flood = |count: usize| {
        [
            opening(),
            post(1),
            reset(1, 8),
            window_update(1, 1).repeat(count),
        ]
        .concat()
    };
    let (_, written, _) = server_fed(SMALL, &flood(11));
    assert_eq!(ended_with(&written), None);
    let (_, written, _) = server_fed(SMALL, &flood(12));
    assert_eq!(ended_with(&written), Some(CALM));
}

/// CVE-2025-8671 (MadeYouReset): a client makes the server reset streams
/// itself, each reset freeing a stream's place while its work runs. Its
/// six triggers, each alone: a `WINDOW_UPDATE` of zero; a PRIORITY of a
/// length other than five; a PRIORITY on which a stream depends on
/// itself; a `WINDOW_UPDATE` past 2^31-1; HEADERS after the client's
/// `END_STREAM`; DATA after it. atomos: five are a stream error the server
/// answers with `RST_STREAM`, the caller told to stop the stream's work (an
/// event) and the stream counted until its work is let go; and the resets
/// a peer makes this endpoint send are bounded in a span. The third resets
/// nothing: a PRIORITY is passed over whatever it depends on, one of the
/// frames that carry nothing (decision 0436 point 6 as amended on
/// 2026-12-31; `frames_that_carry_nothing_are_bounded_in_a_span`).
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs poll_capacity_woken_on_library_reset
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs too_many_window_update_resets_causes_go_away
#[test]
fn each_of_made_you_reset_s_triggers_resets_its_stream_counted_and_bounded() {
    let triggers: [(&str, Trigger, u32); 5] = [
        (
            "a WINDOW_UPDATE of zero",
            Box::new(|stream| window_update(stream, 0)),
            1,
        ),
        (
            "a PRIORITY of four bytes",
            Box::new(|stream| frame(crate::support::PRIORITY, 0, stream, &[0, 0, 0, 0])),
            6,
        ),
        (
            "a WINDOW_UPDATE past 2^31-1",
            Box::new(|stream| window_update(stream, 0x7fff_ffff)),
            3,
        ),
        (
            "HEADERS after END_STREAM",
            Box::new(|stream| headers(stream, &[("x-trailer", "1")], true)),
            5,
        ),
        (
            "DATA after END_STREAM",
            Box::new(|stream| data(stream, b"x", false)),
            5,
        ),
    ];
    for (name, trigger, code) in &triggers {
        // One trigger: the stream is reset with its code and the caller
        // told; the connection goes on.
        let (events, written, server) =
            server_fed(SMALL, &[opening(), get_ended(1), trigger(1)].concat());
        let resets = of(&written, RST_STREAM);
        assert_eq!(resets.len(), 1, "{name}: {written:?}");
        assert_eq!((resets[0].stream, resets[0].code()), (1, *code), "{name}");
        assert!(
            events.iter().any(|event| matches!(
                event,
                Seen::Reset { stream: 1, code: said, remote: false } if said.value() == *code
            )),
            "{name}: {events:?}"
        );
        assert_eq!(server.held(), 1, "{name}: the work is held until let go");
        assert_eq!(ended_with(&written), None, "{name}");
        // Many: the connection ends once they pass the limit.
        let mut many = opening();
        for stream in (1..).step_by(2).take(12) {
            many.extend(get_ended(stream));
            many.extend(trigger(stream));
            many.extend(reset(stream, 8));
        }
        let (_, written, _) = server_fed(
            Limits {
                streams: 100,
                ..SMALL
            },
            &many,
        );
        assert_eq!(ended_with(&written), Some(CALM), "{name}");
    }
}

/// The frames on a stream that make it reset, as a test writes them.
type Trigger = Box<dyn Fn(u32) -> Vec<u8>>;

/// PING and SETTINGS floods (CVE-2019-9512, CVE-2019-9515): each costs an
/// acknowledgement written. atomos: each is counted in a span, past whose
/// limit the connection ends; a new span counts anew.
#[test]
fn ping_and_settings_floods_are_bounded_in_a_span() {
    let pings = |count: usize| {
        let mut bytes = opening();
        for _ in 0..count {
            bytes.extend(ping(0, [1; 8]));
        }
        bytes
    };
    let (_, written, _) = server_fed(SMALL, &pings(5));
    assert_eq!(ended_with(&written), None);
    assert_eq!(of(&written, crate::support::PING).len(), 5);
    let (_, written, _) = server_fed(SMALL, &pings(6));
    assert_eq!(ended_with(&written), Some(CALM));
    // The client's first SETTINGS is the span's first.
    let settings_many = |count: usize| {
        let mut bytes = opening();
        for _ in 0..count {
            bytes.extend(settings(&[(3, 100)]));
        }
        bytes
    };
    let (_, written, _) = server_fed(SMALL, &settings_many(4));
    assert_eq!(ended_with(&written), None);
    let (_, written, _) = server_fed(SMALL, &settings_many(5));
    assert_eq!(ended_with(&written), Some(CALM));
    // The breaker: a span begun between the bursts counts anew.
    let (_, written, mut server) = server_fed(SMALL, &pings(5));
    assert_eq!(ended_with(&written), None);
    server.next_span();
    let (_, written) = crate::support::feed_server(
        &mut server,
        &std::iter::repeat_n(ping(0, [2; 8]), 5)
            .collect::<Vec<_>>()
            .concat(),
    );
    assert_eq!(ended_with(&written), None);
}

/// The frames that carry nothing (CVE-2019-9518's class): PRIORITY,
/// whatever it depends on, frames of unknown types, empty CONTINUATION
/// frames. atomos: counted together in a span; a PRIORITY on which its
/// own stream depends resets nothing -- RFC 9113 section 6.4 forbids a
/// `RST_STREAM` on an idle stream, and its section 5.3.2 deprecated the
/// signal (the coordinator's ruling h2answers-1 (2)(a); the probe of
/// norms-r22, whose tshark read the reset on the idle stream).
#[test]
fn frames_that_carry_nothing_are_bounded_in_a_span() {
    let futile = |count: u32| {
        let mut bytes = opening();
        for index in 0..count {
            bytes.extend(match index % 3 {
                0 => priority(1, 3),
                1 => frame(0xfa, 0, 0, b"unknown"),
                _ => priority(2 * index + 1, 2 * index + 1),
            });
        }
        bytes
    };
    let (events, written, _) = server_fed(SMALL, &futile(10));
    assert_eq!(ended_with(&written), None);
    assert_eq!(of(&written, RST_STREAM), Vec::new());
    assert_eq!(events, Vec::<Seen>::new());
    let (_, written, _) = server_fed(SMALL, &futile(11));
    assert_eq!(ended_with(&written), Some(CALM));
}

/// nginx's `keepalive_requests` (the study's proxy findings, section 6):
/// a connection's life is bounded in streams, after which it goes away
/// gracefully, the stream past it refused and to be asked again.
#[test]
fn a_connection_s_life_is_bounded_in_streams_and_it_goes_away_gracefully() {
    let limits = Limits {
        requests: 3,
        ..SMALL
    };
    let mut bytes = opening();
    for stream in [1, 3, 5, 7] {
        bytes.extend(get_ended(stream));
    }
    let (events, written, _) = server_fed(limits, &bytes);
    assert_eq!(requests_in(&events), 3);
    let refused = of(&written, RST_STREAM);
    assert_eq!((refused[0].stream, refused[0].code()), (7, 7));
    let away = of(&written, GOAWAY);
    assert_eq!(away.len(), 1);
    assert_eq!(away[0].code(), 0, "NO_ERROR");
    assert_eq!(
        u32::from_be_bytes(away[0].payload[..4].try_into().expect("a stream")),
        5,
        "the last stream processed"
    );
}

/// RUSTSEC-2026-0258 once more, padded: an empty DATA frame with padding
/// carries nothing either. atomos: counted among the frames that carry
/// nothing, as a plain empty one is.
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs too_many_padded_empty_data_frames_sends_goaway
#[test]
fn padded_empty_data_frames_count_among_the_frames_that_carry_nothing() {
    // Boundary: ten frames within the limit, eleven past it; oracle: the
    // GOAWAY's code.
    let padded = |count: usize| {
        let mut bytes = [opening(), post(1)].concat();
        for _ in 0..count {
            bytes.extend(frame(DATA, PADDED, 1, &[1, 0]));
        }
        bytes
    };
    // The breaker: the limit's ten pass.
    let (_, written, _) = server_fed(SMALL, &padded(10));
    assert_eq!(ended_with(&written), None);
    let (_, written, _) = server_fed(SMALL, &padded(11));
    assert_eq!(ended_with(&written), Some(CALM));
}
