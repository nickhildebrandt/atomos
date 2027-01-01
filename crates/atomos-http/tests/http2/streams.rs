// SPDX-License-Identifier: Apache-2.0

//! Streams' states (RFC 9113 section 5.1): opened by a head, half closed
//! by an end, closed by both or by a reset; the numbers a side may open;
//! frames on idle, closed and reset streams; and the streams a peer may
//! have open at once (h2's `stream_states.rs`).

use atomos_http::Fields;
use atomos_http::Scheme;
use atomos_http::http2::{Client, Content, ErrorCode, Limits, Server, StreamId, Unsendable};

use crate::support::{
    ACK, DATA, Frame, GOAWAY, HEADERS, PADDED, PING, Pair, RST_STREAM, SETTINGS, Seen, assert_none,
    client, client_streams, data, ended, events_of, feed_client, feed_client_unconsumed,
    feed_server, frame, get, go_away, headers, last_stream, of, opening, ping, priority, request,
    request_fields, request_seen, reset, resets_in, response_of, response_seen, server_fed,
    settings, settings_in, windows, written_by,
};

/// A GET on `stream`.
fn get_on(stream: u32) -> Vec<u8> {
    headers(stream, &request_fields("GET", "/"), true)
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs send_recv_headers_only
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs send_recv_data
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs send_headers_recv_data_single_frame
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs closed_streams_are_released
#[test]
fn a_stream_closes_when_both_sides_ended_it_and_is_forgotten() {
    // RFC 9113 section 5.1: a stream both sides ended is closed and kept
    // no longer; 300 in turn leave nothing held.
    let mut pair = Pair::new(Limits::STANDARD);
    for _ in 0..300 {
        let stream = pair
            .client
            .request(&get("/"), Content::Empty)
            .expect("a stream");
        pair.run();
        pair.server
            .respond(stream, &response_of(204), Content::Empty)
            .expect("a response");
        pair.run();
    }
    assert_eq!(pair.server.held(), 0);
    assert_eq!(pair.served.len(), 300);
    assert!(pair.client.may_request());
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs skipped_stream_ids_are_implicitly_closed
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs rogue_server_reused_headers
#[test]
fn a_stream_number_below_one_used_is_never_opened_again() {
    // RFC 9113 section 5.1.1: numbers rise; a HEADERS that opens a number
    // below one the client opened, skipped or used, is the connection
    // error PROTOCOL_ERROR of an unexpected stream identifier (the probe
    // stream_id_backwards of norms-r22, read by tshark, where atomos said
    // STREAM_CLOSED). Partition: a number skipped, a number used and
    // closed both ways (the machine forgets such a stream, so the two look
    // alike). Oracle: the requests read and the GOAWAY's code.
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), get_on(5), get_on(3)].concat(),
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Seen::Request { .. }))
            .count(),
        1
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 1, "PROTOCOL_ERROR");
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(&mut server, &[opening(), get_on(1)].concat());
    assert_eq!(events, [request_seen(1, "GET", "/", true)]);
    server
        .respond(client_streams(1)[0], &response_of(204), Content::Empty)
        .expect("a response");
    assert_eq!(server.held(), 0);
    let (_, written) = feed_server(&mut server, &get_on(1));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1, "PROTOCOL_ERROR");
    // A client keeps STREAM_CLOSED for a server answering a stream both
    // ended and forgotten (norms-r22 item 1 (a); h2's rogue server).
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    pair.server
        .respond(stream, &response_of(204), Content::Empty)
        .expect("a response");
    pair.run();
    let (_, written) =
        crate::support::feed_client(&mut pair.client, &headers(1, &[(":status", "200")], true));
    assert_eq!(of(&written, GOAWAY)[0].code(), 5, "STREAM_CLOSED");
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs rogue_server_odd_headers
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs rogue_server_even_headers
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs recv_invalid_server_stream_id
#[test]
fn a_peer_opens_only_its_own_side_s_streams() {
    // A client opening an even stream, a server answering on a stream the
    // client never opened, a server opening one (push, which is off).
    let (_, written, _) = server_fed(Limits::STANDARD, &[opening(), get_on(2)].concat());
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    let mut pair = Pair::new(Limits::STANDARD);
    let (_, written) =
        crate::support::feed_client(&mut pair.client, &headers(1, &[(":status", "200")], true));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1, "stream 1 is idle");
    let mut pair = Pair::new(Limits::STANDARD);
    let (_, written) =
        crate::support::feed_client(&mut pair.client, &headers(2, &[(":status", "200")], true));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1, "push is off");
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs send_rst_stream_allows_recv_data
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs send_rst_stream_allows_recv_trailers
#[test]
fn frames_the_peer_sent_before_it_learned_of_a_reset_are_passed_over() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    pair.client.reset(stream, ErrorCode::CANCEL);
    let mut reset = Vec::new();
    pair.client.transmit(&mut reset);
    assert_eq!(of(&crate::support::frames(&reset), RST_STREAM).len(), 1);
    // The server's answer, written by hand as if it crossed the reset.
    let (events, written) = crate::support::feed_client(
        &mut pair.client,
        &[
            headers(1, &[(":status", "200")], false),
            data(1, b"late", false),
            headers(1, &[("x-trailer", "1")], true),
        ]
        .concat(),
    );
    assert_eq!(events, Vec::<Seen>::new());
    assert_none(&written, RST_STREAM);
    assert_none(&written, GOAWAY);
}

// Ports h2 8d9fbb8: tests/h2-tests/tests/stream_states.rs discarded_small_data_frame_does_not_use_budget
#[test]
fn small_data_frames_on_a_stream_reset_cost_no_budget() {
    // h2 pull request 1016: h2 0.4.21 charged its budget of small DATA
    // frames for the frames it discarded on a stream it had reset, though
    // it held nothing of them, and ended the connection past it. Here a
    // frame on a stream this endpoint reset is passed over before any
    // budget is asked: its window is given back at once and nothing of it
    // is held; an empty one alone counts, among the frames that carry
    // nothing. Boundary: with a connection window of 64 KiB the budget is
    // 128 frames of one byte; a thousand on the stream the client reset
    // pass and a PING after them is answered, while on a stream it holds
    // 128 pass and the 129th ends the connection (the breaker). Oracle:
    // the GOAWAY and PING frames the client writes.
    let windowed = Limits {
        connection_window: 64 << 10,
        ..Limits::STANDARD
    };
    let small = |count: usize| {
        let mut bytes = Vec::new();
        for _ in 0..count {
            bytes.extend(data(1, b"a", false));
        }
        bytes
    };
    let answered = || {
        let mut asking = client(windowed, &[]);
        let stream = asking.request(&get("/"), Content::Empty).expect("a stream");
        written_by(&mut asking);
        let (events, _) = feed_client(&mut asking, &headers(1, &[(":status", "200")], false));
        assert_eq!(events, [response_seen(1, 200, false)]);
        (asking, stream)
    };
    let (mut asking, stream) = answered();
    asking.reset(stream, ErrorCode::CANCEL);
    assert_eq!(resets_in(&written_by(&mut asking)), [(1, 8)]);
    let flood = [small(1_000), ping(0, [1; 8])].concat();
    let (events, written) = feed_client(&mut asking, &flood);
    assert_eq!(events, Vec::<Seen>::new());
    assert_none(&written, GOAWAY);
    let pongs = of(&written, PING);
    assert_eq!(pongs.len(), 1);
    assert!(pongs[0].has(ACK));
    for (count, ends) in [(128, false), (129, true)] {
        let (mut asking, _) = answered();
        let (_, written) = feed_client_unconsumed(&mut asking, &small(count));
        assert_eq!(
            of(&written, GOAWAY)
                .iter()
                .map(Frame::code)
                .collect::<Vec<_>>(),
            if ends { vec![11] } else { Vec::new() },
            "{count}"
        );
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs send_data_after_headers_eos
#[test]
fn content_after_the_end_is_refused_both_ways() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    assert_eq!(pair.client.send(stream, b"x", true), Err(Unsendable::Order));
    pair.run();
    // A peer's DATA after its END_STREAM: STREAM_CLOSED (section 5.1).
    let (_, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), get_on(1), data(1, b"x", true)].concat(),
    );
    let resets = of(&written, RST_STREAM);
    assert_eq!((resets[0].stream, resets[0].code()), (1, 5));
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs send_reset_explicitly
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs sends_reset_cancel_when_res_body_is_dropped
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs send_stream_poll_reset
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs poll_reset
#[test]
fn a_reset_ends_a_stream_at_once_for_both_sides() {
    let mut pair = Pair::new(Limits::STANDARD);
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    pair.run();
    pair.server.reset(stream, ErrorCode::CANCEL);
    assert_eq!(pair.server.held(), 0, "the caller's own reset lets go");
    pair.run();
    assert_eq!(
        pair.heard,
        [Seen::Reset {
            stream: 1,
            code: ErrorCode::CANCEL,
            remote: true
        }]
    );
    assert_eq!(
        pair.client.send(stream, b"x", false),
        Err(Unsendable::Reset)
    );
    // A reset of a stream already gone changes nothing.
    pair.server.reset(stream, ErrorCode::CANCEL);
    pair.client.reset(stream, ErrorCode::CANCEL);
    pair.run();
    assert_eq!(of(&pair.server_wrote, RST_STREAM).len(), 1);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs server_builder_set_max_concurrent_streams
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs request_over_max_concurrent_streams_errors
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs client_builder_max_concurrent_streams
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs configured_max_concurrent_send_streams_and_update_it_based_on_non_empty_settings_frame
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs notify_on_send_capacity
#[test]
fn the_streams_at_once_are_the_peer_s_setting_and_one_more_waits() {
    let limits = Limits {
        streams: 2,
        ..Limits::STANDARD
    };
    let mut pair = Pair::of(Limits::STANDARD, limits);
    let first = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    assert!(!pair.client.may_request());
    assert_eq!(
        pair.client.request(&get("/"), Content::Empty),
        Err(Unsendable::Busy)
    );
    pair.run();
    pair.server
        .respond(first, &response_of(200), Content::Empty)
        .expect("a response");
    pair.run();
    assert!(pair.client.may_request());
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs explicit_reset_with_max_concurrent_stream
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs implicit_cancel_with_max_concurrent_stream
#[test]
fn a_stream_past_the_server_s_limit_is_refused_to_be_asked_again() {
    let limits = Limits {
        streams: 1,
        ..Limits::STANDARD
    };
    let (events, written, _) = server_fed(limits, &[opening(), get_on(1), get_on(3)].concat());
    assert_eq!(events.len(), 1);
    let resets = of(&written, RST_STREAM);
    assert_eq!(
        (resets[0].stream, resets[0].code()),
        (3, 7),
        "REFUSED_STREAM"
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_goaway_finishes_processed_streams
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_goaway_with_higher_last_processed_id
// Ports h2 0.4.21: tests/h2-tests/tests/go_away.rs received_go_away_survives_io_error_after_completing_stream
// Ports h2 0.4.21: tests/h2-tests/tests/go_away.rs received_go_away_survives_io_error_after_rejecting_stream
#[test]
fn a_peer_going_away_resets_the_streams_it_did_not_process() {
    let mut pair = Pair::new(Limits::STANDARD);
    for _ in 0..3 {
        pair.client
            .request(&get("/"), Content::Empty)
            .expect("a stream");
    }
    let (events, _) = crate::support::feed_client(&mut pair.client, &crate::support::go_away(1, 0));
    assert_eq!(
        events,
        [
            Seen::GoAway {
                last: 1,
                code: ErrorCode::NO_ERROR
            },
            Seen::Reset {
                stream: 3,
                code: ErrorCode::REFUSED_STREAM,
                remote: true
            },
            Seen::Reset {
                stream: 5,
                code: ErrorCode::REFUSED_STREAM,
                remote: true
            },
        ]
    );
    assert!(!pair.client.may_request());
    assert_eq!(
        pair.client.request(&get("/"), Content::Empty),
        Err(Unsendable::Going)
    );
    // The processed stream finishes, then the connection ends.
    let (events, _) =
        crate::support::feed_client(&mut pair.client, &headers(1, &[(":status", "200")], true));
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(matches!(&events[1], Seen::Ended(ending) if ending == "Closed"));
    assert!(pair.client.ended());
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs graceful_shutdown
#[test]
fn a_server_going_away_finishes_what_it_took_and_takes_nothing_new() {
    let mut pair = Pair::new(Limits::STANDARD);
    let first = pair
        .client
        .request(&get("/"), Content::Empty)
        .expect("a stream");
    pair.run();
    pair.server.go_away(ErrorCode::NO_ERROR);
    pair.client
        .request(&get("/late"), Content::Empty)
        .expect("not yet told");
    pair.run();
    assert!(pair.heard.contains(&Seen::GoAway {
        last: 1,
        code: ErrorCode::NO_ERROR
    }));
    assert_eq!(pair.served.len(), 1, "the late request passed over");
    pair.server
        .respond(first, &response_of(200), Content::Empty)
        .expect("a response");
    pair.run();
    assert!(pair.server.ended());
    assert!(pair.client.ended());
}

/// A POST on `stream` whose content follows.
fn post_on(stream: u32) -> Vec<u8> {
    headers(stream, &request_fields("POST", "/"), false)
}

/// The requests `client` opens before it is told no, at most `most`.
fn opened_until_busy(client: &mut Client, most: usize) -> usize {
    let mut count = 0;
    while count < most && client.request(&get("/"), Content::Empty).is_ok() {
        count += 1;
    }
    count
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs configured_max_concurrent_send_streams_and_update_it_based_on_empty_settings_frame
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs receive_settings_frame_twice_with_second_one_empty
// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs receive_settings_frame_twice_with_second_one_non_empty
#[test]
fn the_streams_at_once_follow_the_peer_s_latest_setting_and_none_said_is_no_limit() {
    // RFC 9113 section 6.5.2: SETTINGS_MAX_CONCURRENT_STREAMS has no limit
    // until said, and a SETTINGS frame without it leaves it as it was.
    // State transition over two SETTINGS frames; boundary: the limit's
    // last stream opens, the next is Busy. h2's initial_max_send_streams
    // has no counterpart: nothing is queued. Oracle: requests opened.
    let mut unlimited = client(Limits::STANDARD, &[]);
    assert_eq!(opened_until_busy(&mut unlimited, 150), 150);
    let mut kept = client(Limits::STANDARD, &[(3, 2)]);
    let (_, _) = feed_client(&mut kept, &settings(&[]));
    assert_eq!(opened_until_busy(&mut kept, 150), 2);
    assert_eq!(
        kept.request(&get("/"), Content::Empty),
        Err(Unsendable::Busy)
    );
    let mut raised = client(Limits::STANDARD, &[(3, 1)]);
    let (_, _) = feed_client(&mut raised, &settings(&[(3, 3)]));
    assert_eq!(opened_until_busy(&mut raised, 150), 3);
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs frame_on_pending_open_stream_is_conn_error
#[test]
fn a_frame_on_a_stream_the_client_has_not_opened_ends_the_connection() {
    // RFC 9113 section 5.1: a frame other than HEADERS or PRIORITY on an
    // idle stream is a connection error of PROTOCOL_ERROR, and a server's
    // response on a stream not opened too. h2 queues stream 3 unopened;
    // atomos's request says Busy and opens nothing, so 3 is idle.
    // Partition over five frames; the same on the open stream passes (the
    // breaker). Oracle: GOAWAY(0, PROTOCOL_ERROR) and the ending.
    let on_three = [
        reset(3, 0),
        reset(3, 8),
        crate::support::window_update(3, 1_024),
        headers(3, &[(":status", "200")], true),
        data(3, b"hello", false),
    ];
    for (index, wrong) in on_three.iter().enumerate() {
        let mut asking = client(Limits::STANDARD, &[(3, 1)]);
        asking
            .request(&request("POST", "/"), Content::Empty)
            .expect("a stream");
        assert_eq!(
            asking.request(&get("/"), Content::Empty),
            Err(Unsendable::Busy)
        );
        written_by(&mut asking);
        let (events, written) = feed_client(&mut asking, wrong);
        let away = of(&written, GOAWAY);
        assert_eq!(away.len(), 1, "{index}");
        assert_eq!((last_stream(&away[0]), away[0].code()), (0, 1), "{index}");
        assert_eq!(
            events.first(),
            Some(&Seen::Reset {
                stream: 1,
                code: ErrorCode::CANCEL,
                remote: false
            }),
            "{index}"
        );
        assert!(
            matches!(events.last(), Some(Seen::Ended(ending)) if ending.starts_with("Violated(Idle")),
            "{index}: {events:?}"
        );
    }
    let mut asking = client(Limits::STANDARD, &[(3, 1)]);
    asking
        .request(&request("POST", "/"), Content::Empty)
        .expect("a stream");
    let (_, written) = feed_client(&mut asking, &crate::support::window_update(1, 1_024));
    assert_none(&written, GOAWAY);
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs pending_send_request_gets_reset_by_peer_properly
#[test]
fn a_request_the_server_refuses_frees_its_place_among_the_streams_at_once() {
    // RFC 9113 section 8.7: REFUSED_STREAM ends a stream unprocessed; it no
    // longer counts against SETTINGS_MAX_CONCURRENT_STREAMS. State
    // transition: open and sending, refused, gone. Oracle: events, send,
    // may_request, and the GOAWAY(0) the client then writes.
    let mut asking = client(Limits::STANDARD, &[(3, 1)]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    let body = vec![0; 131_070];
    assert_eq!(asking.send(stream, &body, true), Ok(65_535));
    assert!(!asking.may_request());
    written_by(&mut asking);
    let (events, _) = feed_client(&mut asking, &reset(1, 7));
    assert_eq!(
        events,
        [Seen::Reset {
            stream: 1,
            code: ErrorCode::REFUSED_STREAM,
            remote: true
        }]
    );
    assert_eq!(
        asking.send(stream, &body[65_535..], true),
        Err(Unsendable::Reset)
    );
    assert!(asking.may_request());
    asking.go_away(ErrorCode::NO_ERROR);
    let away = of(&written_by(&mut asking), GOAWAY);
    assert_eq!(away.len(), 1);
    assert_eq!((last_stream(&away[0]), away[0].code()), (0, 0));
    assert_eq!(events_of(&mut asking, &[], true), [ended("Closed")]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs recv_decrement_max_concurrent_streams_when_requests_queued
#[test]
fn a_limit_of_streams_lowered_later_holds_for_the_next_requests() {
    // RFC 9113 section 6.5.2: a server may lower its limit at any time;
    // the client acknowledges it and opens no more than it. Boundary: one
    // open, the next Busy, then free again. Oracle: the acknowledgement,
    // the streams opened.
    let mut asking = client(Limits::STANDARD, &[]);
    asking
        .request(&request("POST", "/"), Content::Empty)
        .expect("a stream");
    let (events, _) = feed_client(&mut asking, &headers(1, &[(":status", "200")], true));
    assert_eq!(events, [response_seen(1, 200, true)]);
    let (_, written) = feed_client(&mut asking, &settings(&[(3, 1)]));
    let acknowledged = of(&written, SETTINGS);
    assert_eq!(acknowledged.len(), 1);
    assert!(acknowledged[0].has(ACK));
    let next = asking
        .request(&request("POST", "/"), Content::Empty)
        .expect("a stream");
    assert_eq!(next.value(), 3);
    assert_eq!(
        asking.request(&get("/"), Content::Empty),
        Err(Unsendable::Busy)
    );
    let (_, _) = feed_client(&mut asking, &headers(3, &[(":status", "200")], true));
    assert!(asking.may_request());
    assert_eq!(
        asking
            .request(&get("/"), Content::Empty)
            .map(StreamId::value),
        Ok(5)
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs reset_before_headers_reaches_peer_without_headers
#[test]
fn a_stream_reset_as_soon_as_opened_sends_its_head_before_its_reset() {
    // RFC 9113 section 5.1: RST_STREAM on a stream the peer never saw
    // opened is a connection error of the peer's, so a stream reset before
    // anything was sent still sends its HEADERS first. Oracle: the frames'
    // order.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    asking.reset(stream, ErrorCode::CANCEL);
    let written = written_by(&mut asking);
    let sent: Vec<_> = written
        .iter()
        .map(|frame| (frame.kind, frame.stream))
        .collect();
    assert_eq!(sent, [(HEADERS, 1), (RST_STREAM, 1)]);
    assert_eq!(resets_in(&written), [(1, 8)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs send_request_poll_ready_when_connection_error
#[test]
fn a_head_on_a_server_s_stream_ends_the_connection_and_every_request() {
    // RFC 9113 sections 5.1.1 and 8.4: with push off a server opens no
    // stream, so HEADERS on an even stream is a connection error; every
    // open stream ends with it and no request opens after. Oracle: GOAWAY,
    // the events, request.
    let mut asking = client(Limits::STANDARD, &[(3, 1)]);
    asking
        .request(&request("POST", "/"), Content::Empty)
        .expect("a stream");
    let (_, _) = feed_client(&mut asking, &headers(1, &[(":status", "200")], true));
    asking
        .request(&request("POST", "/"), Content::Empty)
        .expect("a stream");
    assert_eq!(
        asking.request(&get("/"), Content::Empty),
        Err(Unsendable::Busy)
    );
    let (events, written) = feed_client(&mut asking, &headers(8, &[(":status", "200")], true));
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    assert_eq!(
        events[0],
        Seen::Reset {
            stream: 3,
            code: ErrorCode::CANCEL,
            remote: false
        }
    );
    assert!(
        matches!(&events[1..], [Seen::Ended(ending)] if ending.starts_with("Violated(Opened")),
        "{events:?}"
    );
    assert_eq!(
        asking.request(&get("/"), Content::Empty),
        Err(Unsendable::Ended)
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/client_request.rs send_reset_notifies_recv_stream
#[test]
fn a_stream_the_client_resets_says_nothing_more_of_what_the_server_sends() {
    // RFC 9113 section 5.4.2: frames the peer sent before it learned of
    // the reset are passed over. State transition: answered, reset, late
    // content. Oracle: no event, no frame, send refused; the client's
    // GOAWAY(0) when it goes away.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    let (events, _) = feed_client(&mut asking, &headers(1, &[(":status", "200")], false));
    assert_eq!(events, [response_seen(1, 200, false)]);
    asking.reset(stream, ErrorCode::REFUSED_STREAM);
    assert_eq!(resets_in(&written_by(&mut asking)), [(1, 7)]);
    let (events, written) = feed_client(&mut asking, &data(1, b"late", true));
    assert_eq!(events, Vec::<Seen>::new());
    assert_none(&written, RST_STREAM);
    assert_eq!(asking.send(stream, b"x", true), Err(Unsendable::Reset));
    asking.go_away(ErrorCode::NO_ERROR);
    let away = of(&written_by(&mut asking), GOAWAY);
    assert_eq!((last_stream(&away[0]), away[0].code()), (0, 0));
    assert_eq!(events_of(&mut asking, &[], true), [ended("Closed")]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs dropping_buffered_data_frames_releases_budget
#[test]
fn small_frames_of_a_stream_that_ended_cost_the_budget_nothing_more() {
    // h2's budget of small DATA frames, half the connection's window and
    // at least a hundred frames of nothing: a small frame costs it while
    // its stream holds the content, and the stream's end gives the cost
    // back, consumed or not. Boundary with a window of 65535 (a budget of
    // 32767, 255 a frame): 200 streams in turn each ending with a small
    // frame unconsumed pass; left open, the 129th ends the connection
    // with ENHANCE_YOUR_CALM (the breaker). Oracle: GOAWAY.
    let mut in_turn = client(windows(65_535, 65_535), &[]);
    for round in 0..200_u32 {
        in_turn
            .request(&get("/"), Content::Empty)
            .expect("a stream");
        let stream = 1 + 2 * round;
        let answer = [
            headers(stream, &[(":status", "409")], false),
            data(stream, b"a", false),
            data(stream, b"b", true),
        ]
        .concat();
        let (events, written) = feed_client_unconsumed(&mut in_turn, &answer);
        assert_eq!(events.len(), 3, "{round}: {events:?}");
        assert_none(&written, GOAWAY);
    }
    let mut left_open = client(windows(65_535, 65_535), &[]);
    let mut ended_at = None;
    for round in 0..200_u32 {
        left_open
            .request(&get("/"), Content::Empty)
            .expect("a stream");
        let stream = 1 + 2 * round;
        let answer = [
            headers(stream, &[(":status", "409")], false),
            data(stream, b"a", false),
        ]
        .concat();
        let (_, written) = feed_client_unconsumed(&mut left_open, &answer);
        if let Some(away) = of(&written, GOAWAY).first() {
            assert_eq!(away.code(), 11);
            ended_at = Some(round);
            break;
        }
    }
    assert_eq!(ended_at, Some(128));
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs many_small_final_data_frames_do_not_exhaust_budget
#[test]
fn small_frames_that_end_their_streams_cost_the_budget_nothing() {
    // h2's budget of small DATA frames spares a frame that ends its
    // stream. Boundary: 200 such frames unconsumed, past the 129 the
    // budget allows open streams. Oracle: every content delivered, no
    // GOAWAY.
    let mut asking = client(windows(65_535, 65_535), &[]);
    for _ in 0..200 {
        asking.request(&get("/"), Content::Empty).expect("a stream");
    }
    let mut answers = Vec::new();
    for stream in (1..400).step_by(2) {
        answers.extend(headers(stream, &[(":status", "200")], false));
        answers.extend(data(stream, b"a", true));
    }
    let (events, written) = feed_client_unconsumed(&mut asking, &answers);
    let ended_streams = events
        .iter()
        .filter(|event| matches!(event, Seen::Data { end: true, .. }))
        .count();
    assert_eq!(ended_streams, 200);
    assert_none(&written, GOAWAY);
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs go_away_with_pending_accepting
#[test]
fn a_client_going_away_leaves_the_requests_it_sent_to_be_answered() {
    // RFC 9113 section 6.8: a GOAWAY's last stream names the streams of
    // its receiver's it processed -- a server's, none here -- so the
    // client's own requests stand, and are answered. Oracle: events, no
    // reset, the clean end once both are answered.
    let ids = client_streams(2);
    let bytes = [
        opening(),
        headers(1, &request_fields("GET", "/"), true),
        headers(3, &request_fields("GET", "/"), true),
        go_away(1, 1),
    ]
    .concat();
    let (events, written, mut server) = server_fed(Limits::STANDARD, &bytes);
    assert_eq!(
        events,
        [
            request_seen(1, "GET", "/", true),
            request_seen(3, "GET", "/", true),
            Seen::GoAway {
                last: 1,
                code: ErrorCode::PROTOCOL_ERROR
            },
        ]
    );
    assert_none(&written, RST_STREAM);
    for &stream in &ids {
        server
            .respond(stream, &response_of(200), Content::Empty)
            .expect("a response");
    }
    assert_eq!(events_of(&mut server, &[], true), [ended("Closed")]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_end_stream_survives_reset
// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_end_stream_preserves_reset_reason
// Ports h2 0.4.21: src/proto/streams/state.rs recv_reset_preserves_received_end_stream
// Ports h2 0.4.21: src/proto/streams/state.rs handle_error_preserves_received_end_stream
#[test]
fn a_response_that_ended_before_the_server_reset_the_stream_is_kept() {
    // RFC 9113 section 5.1: a stream half closed (remote) may still be
    // reset; the response that ended before is the client's, and the reset
    // says its code. Partition: NO_ERROR and INTERNAL_ERROR. Oracle:
    // events, send refused, no GOAWAY.
    for code in [0, 2] {
        let mut asking = client(Limits::STANDARD, &[]);
        let stream = asking
            .request(&request("POST", "/"), Content::Streamed)
            .expect("a stream");
        let answer = [headers(1, &[(":status", "200")], true), reset(1, code)].concat();
        let (events, written) = feed_client(&mut asking, &answer);
        assert_eq!(events[0], response_seen(1, 200, true), "{code}");
        assert!(
            matches!(&events[1..], [Seen::Reset { stream: 1, code: said, remote: true }] if said.value() == code),
            "{code}: {events:?}"
        );
        assert_eq!(asking.send(stream, b"x", true), Err(Unsendable::Reset));
        assert_none(&written, GOAWAY);
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_end_stream_survives_eof
// Ports h2 0.4.21: src/proto/streams/state.rs recv_eof_preserves_received_end_stream
#[test]
fn a_response_that_ended_before_the_input_did_is_kept() {
    // The response ended whole; the input's end then ends the connection.
    // h2 ends cleanly here; atomos says the connection was cut, since the
    // request's content had not ended, and cancels its stream. Oracle:
    // the events in order.
    let mut asking = client(Limits::STANDARD, &[]);
    asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    let (events, _) = feed_client(&mut asking, &headers(1, &[(":status", "200")], true));
    assert_eq!(events, [response_seen(1, 200, true)]);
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
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_end_stream_survives_go_away
#[test]
fn a_response_that_ended_before_the_server_went_away_is_kept() {
    // RFC 9113 section 6.8: a stream above a GOAWAY's last stream was not
    // processed; the response that ended before stays the client's. h2's
    // reset of the stream says the GOAWAY's code; atomos's says
    // REFUSED_STREAM, as for every stream a GOAWAY passes over, since that
    // is what the client may retry by. Oracle: the events in order.
    let mut asking = client(Limits::STANDARD, &[]);
    asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    let answer = [headers(1, &[(":status", "200")], true), go_away(0, 2)].concat();
    let (events, _) = feed_client(&mut asking, &answer);
    assert_eq!(events[0], response_seen(1, 200, true));
    assert!(
        matches!(&events[1], Seen::GoAway { last: 0, code } if code.value() == 2),
        "{events:?}"
    );
    assert_eq!(
        events[2..],
        [
            Seen::Reset {
                stream: 1,
                code: ErrorCode::REFUSED_STREAM,
                remote: true
            },
            ended("Closed"),
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_ignores_empty_data_without_end_stream
#[test]
fn empty_content_frames_within_the_limit_pass_and_the_content_after_them_is_read() {
    // RFC 9113 section 6.1 allows empty DATA frames; atomos counts those
    // that do not end their stream among the frames that carry nothing
    // (`futile`, RUSTSEC-2026-0258) and hands each out empty, where h2
    // passes them over. Boundary: 99 (50 plain, 49 padded) within the
    // 100 allowed pass; h2's 101 end the connection (the breaker). Oracle:
    // the content read, GOAWAY.
    let empties = |plain: usize, padded: usize| {
        let mut asking = client(Limits::STANDARD, &[]);
        asking.request(&get("/"), Content::Empty).expect("a stream");
        let mut bytes = headers(1, &[(":status", "200")], false);
        for _ in 0..plain {
            bytes.extend(data(1, b"", false));
        }
        for _ in 0..padded {
            bytes.extend(frame(DATA, PADDED, 1, &[1, 0]));
        }
        bytes.extend(data(1, b"hello", true));
        feed_client(&mut asking, &bytes)
    };
    let (events, written) = empties(50, 49);
    assert_none(&written, GOAWAY);
    let content: Vec<u8> = events
        .iter()
        .filter_map(|event| match event {
            Seen::Data { data, .. } => Some(data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(content, b"hello");
    assert!(matches!(events.last(), Some(Seen::Data { end: true, .. })));
    let (_, written) = empties(51, 50);
    assert_eq!(of(&written, GOAWAY)[0].code(), 11);
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs recv_next_stream_id_updated_by_malformed_headers
#[test]
fn a_stream_of_a_malformed_request_is_never_opened_again() {
    // RFC 9113 section 5.1.1: stream numbers rise past a malformed request
    // too. Partition: the same number again while the request waits for
    // its answer -- a head after END_STREAM, the stream reset with
    // STREAM_CLOSED (section 5.1) and the next request read -- and after
    // it was answered and closed, a number used before: the connection
    // error PROTOCOL_ERROR, as h2's test answers it. Oracle: events,
    // RST_STREAM, GOAWAY.
    let mut bad = request_fields("GET", "/");
    bad[2] = (":authority", "not:a/good authority");
    let again = headers(1, &request_fields("GET", "/"), true);
    let bytes = [
        opening(),
        headers(1, &bad, true),
        again.clone(),
        headers(3, &request_fields("GET", "/"), true),
    ]
    .concat();
    let (events, written, _) = server_fed(Limits::STANDARD, &bytes);
    assert!(
        matches!(
            &events[..],
            [
                Seen::Malformed { stream: 1, .. },
                Seen::Reset {
                    stream: 1,
                    code: ErrorCode::STREAM_CLOSED,
                    remote: false
                },
                Seen::Request { stream: 3, .. }
            ]
        ),
        "{events:?}"
    );
    assert_eq!(resets_in(&written), [(1, 5)]);
    assert_none(&written, GOAWAY);
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(&mut server, &[opening(), headers(1, &bad, true)].concat());
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
        "{events:?}"
    );
    server
        .respond(client_streams(1)[0], &response_of(400), Content::Empty)
        .expect("the problem's head");
    let (events, written) = feed_server(&mut server, &again);
    assert_eq!(events, [ended("Violated(Opened(StreamId(1)))")]);
    assert_eq!(of(&written, GOAWAY)[0].code(), 1, "PROTOCOL_ERROR");
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs rst_stream_max
#[test]
fn frames_on_a_reset_stream_are_passed_over_while_it_is_remembered() {
    // RFC 9113 section 5.4.2: frames in flight on a stream this endpoint
    // reset are passed over; h2 remembers its resets by a clock and a
    // number, atomos by a number: twice the streams allowed, at least 50.
    // Boundary: of 51 resets, the newest is remembered and the oldest
    // forgotten, its late DATA answered STREAM_CLOSED. Oracle: events,
    // RST_STREAM, no GOAWAY.
    let limits = Limits {
        streams: 1,
        ..Limits::STANDARD
    };
    let mut asking = client(limits, &[]);
    for stream in (1..=101).step_by(2) {
        let id = asking.request(&get("/"), Content::Empty).expect("a stream");
        let answer = [
            headers(stream, &[(":status", "200")], false),
            data(stream, &[0; 16], false),
        ]
        .concat();
        let (_, _) = feed_client(&mut asking, &answer);
        asking.reset(id, ErrorCode::CANCEL);
    }
    written_by(&mut asking);
    let (events, written) = feed_client(&mut asking, &data(101, &[0; 16], true));
    assert_eq!(events, Vec::<Seen>::new());
    assert_none(&written, RST_STREAM);
    let (events, written) = feed_client(&mut asking, &data(1, &[0; 16], true));
    assert_eq!(events, Vec::<Seen>::new());
    assert_eq!(resets_in(&written), [(1, 5)]);
    assert_none(&written, GOAWAY);
}

// Ports h2 0.4.21: tests/h2-tests/tests/stream_states.rs rst_while_closing
#[test]
fn a_reset_of_a_stream_both_sides_ended_is_passed_over() {
    // RFC 9113 section 5.1: once both sides ended a stream it is closed,
    // and a RST_STREAM the peer sent meanwhile is passed over (h2 once
    // panicked here, h2 issue 246). State transition: answered with
    // trailers, the client's trailers, the server's reset. Oracle: no
    // event, the PING answered, no GOAWAY.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    let answer = [
        headers(1, &[(":status", "200")], false),
        headers(1, &[], true),
    ]
    .concat();
    let (events, _) = feed_client(&mut asking, &answer);
    assert_eq!(
        events,
        [
            response_seen(1, 200, false),
            Seen::Trailers {
                stream: 1,
                fields: Vec::new()
            },
        ]
    );
    let trailers = Fields::default().with("X-Done", "1").expect("a field");
    asking.finish(stream, &trailers).expect("trailers");
    let (events, written) = feed_client(&mut asking, &[reset(1, 8), ping(0, [1; 8])].concat());
    assert_eq!(events, Vec::<Seen>::new());
    let sent: Vec<_> = written
        .iter()
        .map(|frame| (frame.kind, frame.stream))
        .collect();
    assert_eq!(sent, [(HEADERS, 1), (PING, 0)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs consecutive_refusals_survive_write_backpressure
#[test]
fn every_stream_past_a_limit_of_none_is_refused_once_and_in_order() {
    // RFC 9113 sections 5.1.2 and 8.7: a stream past
    // SETTINGS_MAX_CONCURRENT_STREAMS is refused with REFUSED_STREAM. h2's
    // writer stalled on a full buffer; atomos writes into the caller's
    // buffer, so 2000 refusals before one transmit are each written once,
    // in order. Oracle: the frames written, then one PING answered once.
    let limits = Limits {
        streams: 0,
        resets: 2_000,
        ..Limits::STANDARD
    };
    let mut server = Server::new(Scheme::Https, limits);
    let mut bytes = opening();
    for stream in (1..4_000).step_by(2) {
        bytes.extend(headers(stream, &request_fields("GET", "/"), true));
    }
    assert_eq!(events_of(&mut server, &bytes, true), Vec::<Seen>::new());
    let written = written_by(&mut server);
    assert!(settings_in(&written[0]).contains(&(3, 0)));
    let refused: Vec<_> = (1..4_000).step_by(2).map(|stream| (stream, 7)).collect();
    assert_eq!(resets_in(&written), refused);
    assert_none(&written, GOAWAY);
    let (_, written) = feed_server(&mut server, &ping(0, [42; 8]));
    let kinds: Vec<_> = written.iter().map(|frame| frame.kind).collect();
    assert_eq!(kinds, [PING]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs early_response_no_error_resets_do_not_affect_local_limit
// Ports h2 0.4.21: tests/h2-tests/tests/server.rs send_reset_explicitly_does_not_affect_local_limit
#[test]
fn the_caller_s_own_resets_are_not_counted_among_those_the_peer_caused() {
    // MadeYouReset (CVE-2025-8671) counts the resets the peer makes this
    // endpoint send; the caller's own -- NO_ERROR after an early response,
    // CANCEL on a request it gives up -- are not. Boundary: a limit of 1,
    // seven of the caller's resets; two the peer causes end the connection
    // (the breaker). Oracle: RST_STREAM, GOAWAY, the next request
    // answered.
    let limits = Limits {
        resets: 1,
        ..Limits::STANDARD
    };
    let ids = client_streams(8);
    let mut server = Server::new(Scheme::Https, limits);
    let opened = [opening(), post_on(1), post_on(3), post_on(5)].concat();
    let (events, _) = feed_server(&mut server, &opened);
    assert_eq!(events.len(), 3);
    for &stream in &ids[..3] {
        server
            .respond(stream, &response_of(200), Content::Streamed)
            .expect("a response");
        assert_eq!(server.send(stream, b"ok", true), Ok(2));
        server.reset(stream, ErrorCode::NO_ERROR);
    }
    let mut asked = Vec::new();
    for stream in [7, 9, 11, 13] {
        asked.extend(headers(stream, &request_fields("GET", "/"), true));
    }
    let (events, written) = feed_server(&mut server, &asked);
    assert_eq!(events.len(), 4);
    let mut wrote = written;
    for &stream in &ids[3..7] {
        server.reset(stream, ErrorCode::CANCEL);
    }
    let (events, written) =
        feed_server(&mut server, &headers(15, &request_fields("GET", "/"), true));
    wrote.extend(written);
    assert_eq!(events, [request_seen(15, "GET", "/", true)]);
    server
        .respond(ids[7], &response_of(200), Content::Empty)
        .expect("a response");
    wrote.extend(written_by(&mut server));
    assert_eq!(
        resets_in(&wrote),
        [(1, 0), (3, 0), (5, 0), (7, 8), (9, 8), (11, 8), (13, 8)]
    );
    assert_none(&wrote, GOAWAY);
    assert!(!server.ended());
    let provoked = [
        opening(),
        headers(1, &request_fields("GET", "/"), true),
        data(1, b"x", false),
        headers(3, &request_fields("GET", "/"), true),
        data(3, b"x", false),
    ]
    .concat();
    let (_, written, _) = server_fed(limits, &provoked);
    assert_eq!(of(&written, GOAWAY)[0].code(), 11);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs refused_requests_count_toward_local_reset_limit
#[test]
fn refusals_count_among_the_resets_the_peer_caused() {
    // MadeYouReset (CVE-2025-8671): each stream refused past the limit of
    // streams is a reset the peer caused. Boundary: a limit of two resets,
    // the third refusal ends the connection with ENHANCE_YOUR_CALM. Oracle:
    // the settings, RST_STREAM, GOAWAY, the ending.
    let limits = Limits {
        streams: 0,
        resets: 2,
        ..Limits::STANDARD
    };
    let mut bytes = opening();
    for stream in [1, 3, 5] {
        bytes.extend(headers(stream, &request_fields("GET", "/"), true));
    }
    let (events, written, _) = server_fed(limits, &bytes);
    assert!(settings_in(&written[0]).contains(&(3, 0)));
    assert_eq!(resets_in(&written), [(1, 7), (3, 7)]);
    let away = of(&written, GOAWAY);
    assert_eq!((last_stream(&away[0]), away[0].code()), (0, 11));
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(
        matches!(events.last(), Some(Seen::Ended(ending)) if ending.starts_with("Violated(Flood")),
        "{events:?}"
    );
}

/// A HEADERS frame of `fields` on `stream` whose priority makes it depend
/// on `on`.
fn headers_depending(stream: u32, on: u32, fields: &[(&str, &str)], end: bool) -> Vec<u8> {
    let mut payload = on.to_be_bytes().to_vec();
    payload.push(16);
    payload.extend(crate::support::block(fields));
    let flags = crate::support::END_HEADERS
        | crate::support::PRIORITY_FLAG
        | if end { crate::support::END_STREAM } else { 0 };
    frame(HEADERS, flags, stream, &payload)
}

#[test]
fn a_priority_of_a_wrong_length_on_an_idle_stream_ends_the_connection() {
    // A PRIORITY frame of a wrong length is a stream error of
    // FRAME_SIZE_ERROR (RFC 9113 section 6.3), but no RST_STREAM may name
    // an idle stream (section 6.4): there it is the connection's error
    // (section 5.4.1; the coordinator's ruling h2pad-1 of 2026-12-31).
    // Partition: the stream idle, ending the connection with no reset; the
    // stream open, reset (MadeYouReset's second trigger, `advisories`).
    // Oracle: the frames written.
    let mut short = priority(1, 3);
    short.truncate(short.len() - 1);
    short[2] = 4;
    let (_, written, server) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            short.clone(),
            headers(1, &request_fields("GET", "/"), true),
        ]
        .concat(),
    );
    assert_eq!(resets_in(&written), Vec::<(u32, u32)>::new());
    assert_eq!(of(&written, GOAWAY)[0].code(), 6, "FRAME_SIZE_ERROR");
    assert_eq!(server.held(), 0);
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            headers(1, &request_fields("POST", "/"), false),
            short,
        ]
        .concat(),
    );
    assert_eq!(resets_in(&written), [(1, 6)]);
    assert_eq!(of(&written, GOAWAY), Vec::new());
    assert_eq!(events.len(), 2, "{events:?}");
}

#[test]
fn a_head_on_which_its_own_stream_depends_resets_that_stream() {
    // RFC 7540 section 5.3.1: a stream that depends on itself is a stream
    // error of PROTOCOL_ERROR, the priority a HEADERS frame carries
    // (decision 0436 point 6; a PRIORITY frame's is passed over since its
    // amendment of 2026-12-31). Partition: the HEADERS that opens the
    // stream, which then opens nothing; trailers on a stream open. h2
    // 0.4.21 reads neither priority. Oracle: the reset, the events, the
    // connection going on.
    let (events, written, server) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            headers_depending(1, 1, &request_fields("GET", "/"), true),
        ]
        .concat(),
    );
    assert_eq!(events, Vec::<Seen>::new());
    assert_eq!(resets_in(&written), [(1, 1)]);
    assert_eq!(server.held(), 0);
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events, [request_seen(1, "POST", "/", false)]);
    let (events, written) = feed_server(
        &mut server,
        &headers_depending(1, 1, &[("x-trailer", "1")], true),
    );
    assert_eq!(resets_in(&written), [(1, 1)]);
    assert!(
        matches!(
            &events[..],
            [Seen::Reset {
                stream: 1,
                remote: false,
                ..
            }]
        ),
        "{events:?}"
    );
    // A dependency on another stream is no error.
    let (events, written) = feed_server(
        &mut server,
        &headers_depending(3, 1, &request_fields("GET", "/"), true),
    );
    assert_eq!(events, [request_seen(3, "GET", "/", true)]);
    assert_none(&written, RST_STREAM);
}

#[test]
fn data_before_a_response_s_head_resets_its_stream() {
    // RFC 9113 section 8.1: a response begins with its head; DATA before
    // it is malformed, a stream error of PROTOCOL_ERROR. Oracle: the
    // reset and the event; the connection goes on.
    let mut asking = client(Limits::STANDARD, &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let (events, written) = feed_client(&mut asking, &data(1, b"early", false));
    assert_eq!(resets_in(&written), [(1, 1)]);
    assert_eq!(
        events,
        [Seen::Reset {
            stream: 1,
            code: ErrorCode::PROTOCOL_ERROR,
            remote: false
        }]
    );
    assert!(!asking.ended());
    assert!(asking.may_request());
}

#[test]
fn a_reset_of_a_stream_the_peer_reset_first_is_not_sent_again() {
    // RFC 9113 section 5.4.2: no RST_STREAM answers one. The caller who
    // resets a stream its peer reset, before it let the work go, sends
    // nothing and lets the stream go. Oracle: the frames, the work held.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events, [request_seen(1, "POST", "/", false)]);
    let (events, _) = feed_server(&mut server, &reset(1, 8));
    assert_eq!(
        events,
        [Seen::Reset {
            stream: 1,
            code: ErrorCode::CANCEL,
            remote: true
        }]
    );
    assert_eq!(server.held(), 1);
    server.reset(stream, ErrorCode::CANCEL);
    assert_none(&written_by(&mut server), RST_STREAM);
    assert_eq!(server.held(), 0);
}

#[test]
fn a_response_sent_before_the_request_ended_lets_the_caller_stop_its_content() {
    // RFC 9113 section 8.1: a server may answer whole before the request's
    // content ended, then ask the client to stop sending it with
    // RST_STREAM and NO_ERROR. Until then the stream stays open and its
    // content still comes. Oracle: the frames and the events.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    server
        .respond(stream, &response_of(413), Content::Empty)
        .expect("a response");
    let (events, _) = feed_server(&mut server, &data(1, b"more", false));
    assert!(
        matches!(&events[..], [Seen::Data { stream: 1, .. }]),
        "{events:?}"
    );
    server.reset(stream, ErrorCode::NO_ERROR);
    assert_eq!(resets_in(&written_by(&mut server)), [(1, 0)]);
    // What the client sent before it learned of the reset is passed over.
    let (events, written) = feed_server(&mut server, &data(1, b"late", true));
    assert_eq!(events, Vec::<Seen>::new());
    assert_none(&written, RST_STREAM);
}
