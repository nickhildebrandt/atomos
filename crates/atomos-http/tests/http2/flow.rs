// SPDX-License-Identifier: Apache-2.0

//! Flow control (RFC 9113 sections 5.2 and 6.9): a stream's and the
//! connection's windows, the content a side sends within them and no
//! further, the windows the caller's consumption opens again, and the
//! settings that move them, and content cut into frames by the peer's
//! frame size (h2's `flow_control.rs` and `prioritization.rs`).

use atomos_http::Scheme;
use atomos_http::http2::{Content, ErrorCode, Limits, Server};

use crate::support::{
    DATA, END_HEADERS, END_STREAM, Frame, GOAWAY, HEADERS, PADDED, PREFACE, Pair, RST_STREAM, Seen,
    WINDOW_UPDATE, assert_none, client, client_streams, data, ended, events_of, feed_client,
    feed_client_unconsumed, feed_server, feed_server_unconsumed, frame, get, headers, increments,
    last_stream, of, opening, request, request_fields, resets_in, response_of, response_seen,
    server_fed, settings, settings_ack, unacknowledged_client, window_update, windows, written_by,
};

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs send_data_without_requesting_capacity
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs release_capacity_sends_window_update
// Ports h2 0.4.21: tests/h2-tests/tests/prioritization.rs single_stream_send_body_greater_than_default_window
#[test]
fn content_past_the_window_waits_for_the_peer_to_consume_it() {
    // State transition: a window filled, consumed, granted again, the rest
    // sent on the window event.
    let mut pair = Pair::of(Limits::STANDARD, windows(65_535, 65_535));
    pair.consuming = false;
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Length(100_000))
        .expect("a stream");
    let body = vec![7_u8; 100_000];
    let sent = pair.client.send(stream, &body, true).expect("content");
    assert_eq!(sent, 65_535, "the initial window");
    assert_eq!(pair.client.capacity(stream), 0);
    pair.run();
    let received: usize = pair
        .served
        .iter()
        .map(|event| match event {
            Seen::Data { data, .. } => data.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(received, 65_535);
    // Nothing is granted before the caller consumed it.
    assert_none(&pair.server_wrote, WINDOW_UPDATE);
    pair.server.consume(stream, received);
    pair.run();
    let updates = of(&pair.server_wrote, WINDOW_UPDATE);
    assert_eq!(
        updates
            .iter()
            .map(|update| (update.stream, update.increment()))
            .collect::<Vec<_>>(),
        [(0, 65_535), (1, 65_535)]
    );
    assert!(pair.heard.contains(&Seen::Window { stream: Some(1) }));
    assert!(pair.heard.contains(&Seen::Window { stream: None }));
    let rest = pair
        .client
        .send(stream, &body[sent..], true)
        .expect("the rest");
    assert_eq!(rest, 100_000 - 65_535);
    pair.run();
    assert!(matches!(
        pair.served.last(),
        Some(Seen::Data { end: true, .. })
    ));
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_data_overflows_connection_window
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_data_overflows_stream_window
#[test]
fn content_past_a_window_is_a_flow_control_error() {
    // Boundary: the window's last byte, and one past it, on the stream
    // (a stream error) and on the connection (a connection error).
    let full = vec![0_u8; 16_384];
    let filling = |stream: u32, frames: usize, last: usize| {
        let mut bytes = Vec::new();
        for _ in 0..frames {
            bytes.extend(data(stream, &full, false));
        }
        bytes.extend(data(stream, &full[..last], false));
        bytes
    };
    let post = |stream| headers(stream, &request_fields("POST", "/"), false);
    // 65535 bytes is the default window: 3 frames of 16 KiB and 16383.
    let (_, written, _) = server_fed(
        windows(65_535, 65_535),
        &[opening(), post(1), filling(1, 3, 16_383)].concat(),
    );
    assert_none(&written, RST_STREAM);
    let (_, written, _) = server_fed(
        windows(65_535, 1 << 20),
        &[opening(), post(1), filling(1, 3, 16_384)].concat(),
    );
    let resets = of(&written, RST_STREAM);
    assert_eq!(
        (resets[0].stream, resets[0].code()),
        (1, 3),
        "FLOW_CONTROL_ERROR"
    );
    assert_none(&written, GOAWAY);
    // The connection's window: two streams of 40000 each pass 65535.
    let (_, written, _) = server_fed(
        windows(1 << 20, 65_535),
        &[
            opening(),
            post(1),
            post(3),
            filling(1, 2, 7_232),
            filling(3, 2, 7_232),
        ]
        .concat(),
    );
    let away = of(&written, GOAWAY);
    assert_eq!(away.len(), 1, "{written:?}");
    assert_eq!(away[0].code(), 3);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_window_update_on_stream_closed_by_data_frame
#[test]
fn a_window_update_on_a_closed_stream_is_passed_over() {
    let (_, written, _) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            headers(1, &request_fields("GET", "/"), true),
            crate::support::reset(1, 8),
            window_update(1, 10),
        ]
        .concat(),
    );
    assert_none(&written, RST_STREAM);
    assert_none(&written, GOAWAY);
}

#[test]
fn a_window_update_on_an_idle_stream_ends_the_connection() {
    // RFC 9113 section 5.1: a frame other than HEADERS or PRIORITY on an
    // idle stream is a connection error of PROTOCOL_ERROR; the oracle is
    // the GOAWAY's code.
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), window_update(5, 10)].concat(),
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 1);
    assert!(matches!(events.last(), Some(Seen::Ended(_))));
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_settings_removes_available_capacity
#[test]
fn a_setting_of_the_initial_window_moves_every_stream_s_window() {
    // RFC 9113 section 6.9.2: the difference applies to every open
    // stream, below zero where it must.
    let mut pair = Pair::of(Limits::STANDARD, windows(65_535, 1 << 20));
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    assert_eq!(pair.client.capacity(stream), 65_535);
    let (_, _) = crate::support::feed_client(&mut pair.client, &settings(&[(4, 1_000)]));
    assert_eq!(pair.client.capacity(stream), 1_000);
    pair.client
        .send(stream, &[0; 1_000], false)
        .expect("content");
    let (_, _) = crate::support::feed_client(&mut pair.client, &settings(&[(4, 0)]));
    assert_eq!(pair.client.capacity(stream), 0, "below zero, so none");
    let (events, _) = crate::support::feed_client(&mut pair.client, &settings(&[(4, 3_000)]));
    assert_eq!(events, [Seen::Window { stream: Some(1) }]);
    assert_eq!(pair.client.capacity(stream), 2_000);
    // Past 2^31-1 by a setting: a connection error of FLOW_CONTROL_ERROR.
    let (_, written) = crate::support::feed_client(
        &mut pair.client,
        &[window_update(1, 0x7fff_0000), settings(&[(4, 0x7fff_ffff)])].concat(),
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 3);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs client_increase_target_window_size
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs client_update_initial_window_size
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs server_target_window_size
#[test]
fn a_large_window_is_granted_at_once_and_held_by_the_caller_s_consumption() {
    // The connection's window of 1 MiB is granted after the settings.
    let (_, written, _) = server_fed(windows(1 << 20, 1 << 20), &opening());
    let updates = of(&written, WINDOW_UPDATE);
    assert_eq!(
        updates
            .iter()
            .map(|update| (update.stream, update.increment()))
            .collect::<Vec<_>>(),
        [(0, (1 << 20) - 65_535)]
    );
    // A stream's window of 1 MiB applies once the client acknowledged it:
    // 1 MiB of content passes without an update.
    let mut pair = Pair::new(windows(1 << 20, 4 << 20));
    pair.consuming = false;
    let stream = pair
        .client
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    let sent = pair
        .client
        .send(stream, &vec![1; 2 << 20], false)
        .expect("content");
    assert_eq!(sent, 1 << 20);
    pair.run();
    assert_eq!(
        of(&pair.client_wrote, DATA).len(),
        64,
        "frames of the peer's 16 KiB"
    );
}

/// The status line of a response with no fields, as a peer writes it.
fn status(stream: u32, code: &str, end: bool) -> Vec<u8> {
    headers(stream, &[(":status", code)], end)
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs client_decrease_initial_window_size
#[test]
fn a_lowered_stream_window_holds_only_once_the_peer_acknowledged_it() {
    // RFC 9113 sections 6.5.3 and 6.9.2: a setting holds once
    // acknowledged; content sent before it counts against the old window,
    // and the new one may go below zero by it. h2 lowers its window at run
    // time; atomos announces its window of 0 in its first SETTINGS, which
    // the server acknowledges late. State transition: before the
    // acknowledgement, at it, after it. Oracle: the client's events and
    // frames.
    let mut asking = unacknowledged_client(windows(0, 1 << 20), &[]);
    for _ in 0..3 {
        asking.request(&get("/"), Content::Empty).expect("a stream");
    }
    written_by(&mut asking);
    let mut answers = Vec::new();
    for stream in [1, 3, 5] {
        answers.extend(status(stream, "200", false));
        answers.extend(data(stream, &[b'a'; 100], false));
    }
    let (events, written) = feed_client(&mut asking, &answers);
    assert_eq!(events.len(), 6, "{events:?}");
    assert_none(&written, WINDOW_UPDATE);
    // Stream 1's last content comes before the acknowledgement: within
    // 65535. After it streams 3 and 5 stand at -100: one byte more on 3 is
    // a flow-control error, and the 100 bytes consumed on 5 are granted
    // again, bringing it back to 0.
    let late = [
        data(1, &[b'a'; 100], true),
        settings_ack(),
        data(3, b"a", false),
    ]
    .concat();
    let (events, written) = feed_client(&mut asking, &late);
    assert_eq!(
        events,
        [
            Seen::Data {
                stream: 1,
                data: vec![b'a'; 100],
                end: true
            },
            Seen::Reset {
                stream: 3,
                code: ErrorCode::FLOW_CONTROL_ERROR,
                remote: false
            },
        ]
    );
    assert_eq!(resets_in(&written), [(3, 3)]);
    assert_eq!(increments(&written), [(5, 100)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs client_decrease_initial_window_size_sends_released_capacity
#[test]
fn content_consumed_before_a_lowered_window_holds_is_granted_again_once_it_does() {
    // RFC 9113 section 6.9.2 and h2's released capacity: what the caller
    // consumed under the old window is owed to the peer under the new one,
    // and granted as the acknowledgement makes it hold. Boundary: 16384 of
    // 65535 is below half and grants nothing before; under 1024 it is past
    // half. Oracle: the WINDOW_UPDATE frames, and the content the new
    // window then takes.
    let mut asking = unacknowledged_client(windows(1_024, 1 << 20), &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    written_by(&mut asking);
    let answer = [status(1, "200", false), data(1, &vec![b'a'; 16_384], false)].concat();
    let (_, written) = feed_client(&mut asking, &answer);
    assert_none(&written, WINDOW_UPDATE);
    let (_, written) = feed_client(&mut asking, &settings_ack());
    assert_eq!(increments(&written), [(1, 16_384)]);
    let (events, written) = feed_client(&mut asking, &data(1, &[b'a'; 1_024], true));
    assert!(
        matches!(&events[..], [Seen::Data { stream: 1, end: true, data }] if data.len() == 1_024),
        "{events:?}"
    );
    assert_none(&written, RST_STREAM);
}

/// Verifies: M0.784. Technique: scenario. Oracle: specification.
#[test]
fn window_updates_granted_by_one_acknowledgement_go_out_in_ascending_stream_order() {
    // RFC 9113 section 6.9: the WINDOW_UPDATE frames an acknowledged
    // setting makes due at once, one a stream, are written in the order of
    // the streams' identifiers -- never in a hash table's, which differs
    // from run to run. Partition: five streams, so that another order
    // would rarely pass, their content coming highest stream first. Oracle:
    // the WINDOW_UPDATE frames, in the order written.
    let mut asking = unacknowledged_client(windows(1_024, 1 << 20), &[]);
    for _ in 0..5 {
        asking.request(&get("/"), Content::Empty).expect("a stream");
    }
    written_by(&mut asking);
    let mut answers = Vec::new();
    for stream in [9, 7, 5, 3, 1] {
        answers.extend(status(stream, "200", false));
        answers.extend(data(stream, &vec![b'a'; 16_384], false));
    }
    let (_, written) = feed_client(&mut asking, &answers);
    assert_none(&written, WINDOW_UPDATE);
    let (_, written) = feed_client(&mut asking, &settings_ack());
    assert_eq!(
        increments(&written),
        [
            (1, 16_384),
            (3, 16_384),
            (5, 16_384),
            (7, 16_384),
            (9, 16_384)
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs goaway_ignores_data_but_returns_connection_capacity
#[test]
fn content_on_a_stream_passed_over_after_going_away_is_discarded_and_its_window_given_back() {
    // RFC 9113 section 6.8: after GOAWAY, frames on the peer's streams
    // above the last one are discarded -- no event, no frame -- but DATA
    // still counts against the connection's window, which is granted
    // again, padding included. Partition: content padded and not. Oracle:
    // events, WINDOW_UPDATE(0, 32768), the frames on stream 5.
    let ids = client_streams(2);
    let mut discarded = Vec::new();
    for padded in [false, true] {
        let mut server = Server::new(Scheme::Https, windows(65_535, 65_535));
        let opened = [
            opening(),
            headers(1, &request_fields("GET", "/"), true),
            headers(3, &request_fields("POST", "/"), false),
        ]
        .concat();
        let (events, _) = feed_server(&mut server, &opened);
        assert_eq!(events.len(), 2, "{events:?}");
        server.go_away(ErrorCode::NO_ERROR);
        server
            .respond(ids[0], &response_of(200), Content::Empty)
            .expect("a response");
        let away = of(&written_by(&mut server), GOAWAY);
        assert_eq!(away.len(), 1);
        assert_eq!(last_stream(&away[0]), 3);
        let content = if padded {
            let mut payload = vec![0; 16_384];
            payload[0] = 5;
            frame(DATA, PADDED, 5, &payload)
        } else {
            data(5, &vec![0; 16_384], false)
        };
        let late = [
            headers(5, &request_fields("POST", "/"), false),
            content.clone(),
            content,
        ]
        .concat();
        let (events, written) = feed_server(&mut server, &late);
        assert_eq!(events, Vec::<Seen>::new(), "{padded}");
        assert_eq!(increments(&written), [(0, 32_768)], "{padded}");
        assert_none(&written, GOAWAY);
        discarded.extend(written.into_iter().filter(|frame| frame.stream == 5));
        let (events, _) = feed_server(&mut server, &data(3, b"", true));
        assert_eq!(
            events,
            [Seen::Data {
                stream: 3,
                data: Vec::new(),
                end: true
            }]
        );
        server
            .respond(ids[1], &response_of(200), Content::Empty)
            .expect("a response");
        assert_eq!(events_of(&mut server, &[], true), [ended("Closed")]);
    }
    assert_eq!(discarded, Vec::<Frame>::new(), "nothing answers stream 5");
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs padded_data_on_forgotten_stream_releases_connection_capacity
#[test]
fn padded_content_on_a_reset_stream_gives_its_whole_length_back() {
    // RFC 9113 sections 6.1 and 6.9.1: padding counts against the window,
    // so a frame passed over gives back its whole length; a stream this
    // endpoint reset is remembered for the frames in flight (section
    // 5.4.2), and once forgotten such a frame is answered STREAM_CLOSED.
    // h2 forgets by a clock, atomos by a count: twice the streams allowed,
    // at least 50. Boundary: 49 resets after it keep it, 50 forget it.
    // Oracle: WINDOW_UPDATE(0, 32768) either way, and the reset.
    let forgotten = |others: usize| {
        let limits = Limits {
            streams: 1,
            ..windows(65_535, 65_535)
        };
        let mut asking = client(limits, &[]);
        let first = asking.request(&get("/"), Content::Empty).expect("a stream");
        let answer = [status(1, "200", false), data(1, &vec![0; 16_384], false)].concat();
        let (_, _) = feed_client(&mut asking, &answer);
        asking.reset(first, ErrorCode::CANCEL);
        for _ in 0..others {
            let stream = asking.request(&get("/"), Content::Empty).expect("a stream");
            asking.reset(stream, ErrorCode::CANCEL);
        }
        written_by(&mut asking);
        let mut padded = vec![0; 16_384];
        padded[0] = 5;
        let (events, written) =
            feed_client(&mut asking, &frame(DATA, PADDED | END_STREAM, 1, &padded));
        assert_eq!(events, Vec::<Seen>::new(), "{others}");
        assert_eq!(increments(&written), [(0, 32_768)], "{others}");
        resets_in(&written)
    };
    assert_eq!(forgotten(49), Vec::<(u32, u32)>::new());
    assert_eq!(forgotten(50), [(1, 5)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs stream_error_release_connection_capacity
// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs padded_data_stream_error_releases_connection_capacity
#[test]
fn a_stream_error_gives_the_stream_s_content_back_to_the_connection_padding_included() {
    // RFC 9113 section 8.1.1: content that ends short of content-length is
    // malformed, a stream error; what the stream held unconsumed and the
    // erring frame's whole length, padding included, go back to the
    // connection's window. Partition: the last frame padded and not.
    // Oracle: RST_STREAM and WINDOW_UPDATE(0, 32778).
    let mut padded = vec![0; 10];
    padded[0] = 1;
    for last in [
        data(1, &[0; 10], true),
        frame(DATA, PADDED | END_STREAM, 1, &padded),
    ] {
        let mut asking = client(windows(65_535, 65_535), &[]);
        asking.request(&get("/"), Content::Empty).expect("a stream");
        let answer = [
            headers(1, &[(":status", "200"), ("content-length", "49152")], false),
            data(1, &vec![0; 16_384], false),
            data(1, &vec![0; 16_384], false),
            last,
        ]
        .concat();
        let (events, written) = feed_client_unconsumed(&mut asking, &answer);
        assert_eq!(
            events.last(),
            Some(&Seen::Reset {
                stream: 1,
                code: ErrorCode::PROTOCOL_ERROR,
                remote: false
            })
        );
        assert_eq!(resets_in(&written), [(1, 1)]);
        assert_eq!(increments(&written), [(0, 32_778)]);
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_no_init_window_then_receive_some_init_window
#[test]
fn a_window_of_zero_sends_nothing_until_a_setting_opens_it() {
    // RFC 9113 section 6.9.2: SETTINGS_INITIAL_WINDOW_SIZE of 0 lets no
    // content go; raising it opens every stream by the difference.
    // Boundary: 0, then 10 of 11 bytes, then the last. Oracle: capacity,
    // the window events and the DATA frames.
    let mut asking = client(Limits::STANDARD, &[(4, 0)]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    assert_eq!(asking.capacity(stream), 0);
    assert_eq!(asking.send(stream, b"hello world", true), Ok(0));
    let mut wrote = written_by(&mut asking);
    let (events, written) = feed_client(&mut asking, &settings(&[(4, 10)]));
    wrote.extend(written);
    assert_eq!(events, [Seen::Window { stream: Some(1) }]);
    assert_eq!(asking.capacity(stream), 10);
    assert_eq!(asking.send(stream, b"hello world", true), Ok(10));
    let (events, written) = feed_client(&mut asking, &settings(&[(4, 11)]));
    wrote.extend(written);
    assert_eq!(events, [Seen::Window { stream: Some(1) }]);
    assert_eq!(asking.capacity(stream), 1);
    assert_eq!(asking.send(stream, b"d", true), Ok(1));
    wrote.extend(written_by(&mut asking));
    let sent: Vec<_> = of(&wrote, DATA)
        .into_iter()
        .map(|frame| (frame.payload, frame.flags))
        .collect();
    assert_eq!(
        sent,
        [(b"hello worl".to_vec(), 0), (b"d".to_vec(), END_STREAM)]
    );
    let (events, _) = feed_client(&mut asking, &status(1, "204", true));
    assert_eq!(events, [response_seen(1, 204, true)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_settings_increase_window_size_after_using_some
#[test]
fn a_raised_stream_window_still_waits_for_the_connection_s() {
    // RFC 9113 section 6.9.2: a setting moves the streams' windows, never
    // the connection's. Boundary: 65535 of 65536 bytes sent, the setting
    // opens the stream by one, the connection's grant of one lets the last
    // byte go. Oracle: capacity and the last DATA frame.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Length(65_536))
        .expect("a stream");
    let body = vec![0; 65_536];
    assert_eq!(asking.send(stream, &body, true), Ok(65_535));
    written_by(&mut asking);
    let (events, _) = feed_client(&mut asking, &settings(&[(4, 65_536)]));
    assert_eq!(events, [Seen::Window { stream: Some(1) }]);
    assert_eq!(
        asking.capacity(stream),
        0,
        "the connection's window is spent"
    );
    let (events, _) = feed_client(&mut asking, &window_update(0, 1));
    assert_eq!(events, [Seen::Window { stream: None }]);
    assert_eq!(asking.capacity(stream), 1);
    assert_eq!(asking.send(stream, &body[65_535..], true), Ok(1));
    let last = of(&written_by(&mut asking), DATA);
    assert_eq!(last.len(), 1);
    assert!(last[0].has(END_STREAM));
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs recv_stream_drop_releases_only_buffered_connection_capacity
#[test]
fn a_stream_the_caller_resets_gives_all_it_left_unconsumed_back_to_the_connection() {
    // RFC 9113 section 6.9: content a reset stream will never consume goes
    // back to the connection's window. h2 keeps the bytes its caller read
    // and did not release as used, the caller holding them; atomos lends
    // content only until the next event, so everything unconsumed goes
    // back, and a stream reset gets no update of its own. Partition:
    // nothing consumed, one frame consumed. Oracle: RST_STREAM and the
    // updates.
    let stream = client_streams(1)[0];
    for consumed in [0, 16_384] {
        let mut server = Server::new(Scheme::Https, windows(65_535, 65_535));
        let bytes = [
            opening(),
            headers(1, &request_fields("POST", "/"), false),
            data(1, &vec![0; 16_384], false),
            data(1, &vec![0; 16_384], false),
        ]
        .concat();
        let (events, written) = feed_server_unconsumed(&mut server, &bytes);
        assert_eq!(events.len(), 3, "{events:?}");
        assert_none(&written, WINDOW_UPDATE);
        server.consume(stream, consumed);
        server.reset(stream, ErrorCode::CANCEL);
        let written = written_by(&mut server);
        assert_eq!(resets_in(&written), [(1, 8)], "{consumed}");
        assert_eq!(increments(&written), [(0, 32_768)], "{consumed}");
    }
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs release_capacity_of_small_amount_does_not_send_window_update
#[test]
fn consumption_below_half_a_window_sends_no_update() {
    // h2's ratio of one half: a window is updated once half of it was
    // consumed, so small consumption costs no frame. Boundary: 16 bytes of
    // 65535 grant nothing, also as the stream ends; 32768 more grant the
    // connection and the stream (the breaker). Oracle: WINDOW_UPDATE.
    let mut asking = client(windows(65_535, 65_535), &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let answer = [status(1, "200", false), data(1, &[0; 16], false)].concat();
    let (events, written) = feed_client(&mut asking, &answer);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_none(&written, WINDOW_UPDATE);
    let (events, written) = feed_client(&mut asking, &data(1, b"", true));
    assert_eq!(
        events,
        [Seen::Data {
            stream: 1,
            data: Vec::new(),
            end: true
        }]
    );
    assert_none(&written, WINDOW_UPDATE);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let answer = [
        status(3, "200", false),
        data(3, &vec![0; 16_384], false),
        data(3, &vec![0; 16_384], false),
    ]
    .concat();
    let (_, written) = feed_client(&mut asking, &answer);
    assert_eq!(increments(&written), [(0, 32_784), (3, 32_768)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs reserved_capacity_assigned_in_multi_window_updates
#[test]
fn small_grants_of_the_stream_s_window_add_up_to_what_may_be_sent() {
    // RFC 9113 section 6.9.1: each WINDOW_UPDATE adds to the window, and
    // what may be sent is the lesser of the stream's and the connection's.
    // State transition over grants of 10 to the connection and 4, 1 and 5
    // to the stream. Oracle: capacity, events, the DATA frames.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    assert_eq!(asking.send(stream, &vec![0; 65_535], false), Ok(65_535));
    assert_eq!(asking.capacity(stream), 0);
    let mut wrote = written_by(&mut asking);
    let grants = [window_update(0, 10), window_update(1, 4)].concat();
    let (events, _) = feed_client(&mut asking, &grants);
    assert_eq!(
        events,
        [
            Seen::Window { stream: None },
            Seen::Window { stream: Some(1) }
        ]
    );
    assert_eq!(asking.capacity(stream), 4);
    let (events, _) = feed_client(&mut asking, &window_update(1, 1));
    assert_eq!(events, [Seen::Window { stream: Some(1) }]);
    assert_eq!(asking.capacity(stream), 5);
    assert_eq!(asking.send(stream, b"hello", false), Ok(5));
    let (_, written) = feed_client(&mut asking, &window_update(1, 5));
    wrote.extend(written);
    assert_eq!(asking.capacity(stream), 5);
    assert_eq!(asking.send(stream, b"world", true), Ok(5));
    wrote.extend(written_by(&mut asking));
    let sent: Vec<_> = of(&wrote, DATA)
        .into_iter()
        .map(|frame| (frame.payload.len(), frame.has(END_STREAM)))
        .collect();
    assert_eq!(
        sent,
        [
            (16_384, false),
            (16_384, false),
            (16_384, false),
            (16_383, false),
            (5, false),
            (5, true)
        ]
    );
    let (events, _) = feed_client(&mut asking, &status(1, "204", true));
    assert_eq!(events, [response_seen(1, 204, true)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs stream_close_by_send_reset_frame_releases_capacity
#[test]
fn a_stream_s_unconsumed_content_is_given_back_to_the_connection_as_it_closes() {
    // RFC 9113 section 6.9: content of a stream that closed will not be
    // consumed, so the connection's window is granted it again. Oracle:
    // WINDOW_UPDATE(0, 32768) though the caller consumed nothing, and the
    // next stream answered.
    let mut asking = client(windows(65_535, 65_535), &[]);
    asking.request(&get("/"), Content::Empty).expect("a stream");
    let answer = [
        status(1, "200", false),
        data(1, &vec![0; 16_384], false),
        data(1, &vec![0; 16_384], true),
    ]
    .concat();
    let (events, written) = feed_client_unconsumed(&mut asking, &answer);
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(increments(&written), [(0, 32_768)]);
    let next = asking.request(&get("/"), Content::Empty).expect("a stream");
    assert_eq!(next.value(), 3);
    let (events, _) = feed_client(&mut asking, &status(3, "200", true));
    assert_eq!(events, [response_seen(3, 200, true)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/flow_control.rs window_size_does_not_underflow
#[test]
fn settings_that_swing_the_initial_window_leave_the_connection_whole() {
    // RFC 9113 section 6.9.2: each setting moves the windows by the
    // difference; swings within 2^31-1 are no error. h2 once underflowed
    // here after a malformed request. Oracle: the malformed request handed
    // out and answered, no reset and no GOAWAY, a clean end.
    let mut bytes = [opening(), frame(HEADERS, END_STREAM | END_HEADERS, 1, &[])].concat();
    for size in [1_329_018_135, 3_809_661, 1_467_177_332, 3_844_989] {
        bytes.extend(settings(&[(4, size)]));
    }
    let (events, written, mut server) = server_fed(Limits::STANDARD, &bytes);
    assert!(
        matches!(&events[..], [Seen::Malformed { stream: 1, .. }]),
        "{events:?}"
    );
    assert_none(&written, RST_STREAM);
    assert_none(&written, GOAWAY);
    server
        .respond(client_streams(1)[0], &response_of(400), Content::Empty)
        .expect("the problem's head");
    assert_eq!(resets_in(&written_by(&mut server)), []);
    server.end_of_input();
    assert_eq!(events_of(&mut server, &[], true), [ended("Closed")]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/prioritization.rs multiple_streams_with_payload_greater_than_default_window
#[test]
fn one_stream_spending_the_connection_s_window_leaves_none_to_the_others() {
    // RFC 9113 section 6.9: the connection's window bounds all streams
    // together. Boundary: 81919 bytes asked, 65535 sent in frames of the
    // peer's 16384. Oracle: capacity of the others and the DATA frames.
    let mut asking = client(Limits::STANDARD, &[]);
    let streams: Vec<_> = (0..3)
        .map(|_| {
            asking
                .request(&request("POST", "/"), Content::Streamed)
                .expect("a stream")
        })
        .collect();
    written_by(&mut asking);
    assert_eq!(asking.send(streams[0], &vec![0; 81_919], true), Ok(65_535));
    assert_eq!(asking.capacity(streams[1]), 0);
    assert_eq!(asking.capacity(streams[2]), 0);
    let sent: Vec<_> = of(&written_by(&mut asking), DATA)
        .into_iter()
        .map(|frame| (frame.stream, frame.payload.len(), frame.has(END_STREAM)))
        .collect();
    assert_eq!(
        sent,
        [
            (1, 16_384, false),
            (1, 16_384, false),
            (1, 16_384, false),
            (1, 16_383, false)
        ]
    );
}

// Ports h2 0.4.21: tests/h2-tests/tests/prioritization.rs send_data_receive_window_update
#[test]
fn grants_of_what_was_sent_open_the_whole_window_again() {
    // RFC 9113 section 6.9.1: a grant adds to the window. State
    // transition: 5 bytes sent, 5 granted on both windows, 65535 sent.
    // Oracle: events, capacity, the DATA frames' sizes.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    assert_eq!(asking.send(stream, b"hello", false), Ok(5));
    written_by(&mut asking);
    let grants = [window_update(0, 5), window_update(1, 5)].concat();
    let (events, _) = feed_client(&mut asking, &grants);
    assert_eq!(
        events,
        [
            Seen::Window { stream: None },
            Seen::Window { stream: Some(1) }
        ]
    );
    assert_eq!(asking.capacity(stream), 65_535);
    assert_eq!(asking.send(stream, &vec![0; 65_535], true), Ok(65_535));
    let sizes: Vec<_> = of(&written_by(&mut asking), DATA)
        .into_iter()
        .map(|frame| frame.payload.len())
        .collect();
    assert_eq!(sizes, [16_384, 16_384, 16_384, 16_383]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/prioritization.rs single_stream_send_extra_large_body_multi_frames_one_buffer
#[test]
fn content_past_the_frame_size_goes_in_frames_and_ends_with_the_last() {
    // RFC 9113 section 4.2: no frame passes the peer's
    // SETTINGS_MAX_FRAME_SIZE. Boundary: twice 16384. Oracle: the DATA
    // frames, END_STREAM on the last alone.
    let mut asking = client(Limits::STANDARD, &[]);
    let stream = asking
        .request(&request("POST", "/"), Content::Streamed)
        .expect("a stream");
    written_by(&mut asking);
    assert_eq!(asking.send(stream, &vec![0; 32_768], true), Ok(32_768));
    let sent: Vec<_> = of(&written_by(&mut asking), DATA)
        .into_iter()
        .map(|frame| (frame.payload.len(), frame.has(END_STREAM)))
        .collect();
    assert_eq!(sent, [(16_384, false), (16_384, true)]);
}

// Ports h2 0.4.21: tests/h2-tests/tests/server.rs init_window_size_smaller_than_default_should_use_default_before_ack
#[test]
fn content_before_the_client_acknowledged_a_small_window_is_taken_by_the_default() {
    // RFC 9113 section 6.9.2: until the client acknowledged the server's
    // SETTINGS, it may send by the default window of 65535, whatever the
    // server announced (here 1). Oracle: no reset, no GOAWAY, the content
    // handed out, the response written after the acknowledgement.
    let stream = client_streams(1)[0];
    let limits = Limits {
        streams: 1,
        ..windows(1, 1 << 20)
    };
    let mut server = Server::new(Scheme::Https, limits);
    let early = [
        PREFACE.to_vec(),
        settings(&[]),
        headers(1, &request_fields("GET", "/"), false),
        data(1, b"hello", false),
    ]
    .concat();
    let (events, written) = feed_server(&mut server, &early);
    assert!(
        matches!(
            &events[..],
            [
                Seen::Request {
                    stream: 1,
                    end: false,
                    ..
                },
                Seen::Data { stream: 1, .. }
            ]
        ),
        "{events:?}"
    );
    assert_none(&written, RST_STREAM);
    assert_none(&written, GOAWAY);
    let (events, written) = feed_server(&mut server, &settings_ack());
    assert_eq!(events, Vec::<Seen>::new());
    assert_none(&written, GOAWAY);
    server
        .respond(stream, &response_of(200), Content::Empty)
        .expect("a response");
    let answer = of(&written_by(&mut server), HEADERS);
    assert_eq!(answer.len(), 1);
    assert!(answer[0].has(END_STREAM));
}

#[test]
fn a_frame_its_stream_refuses_is_given_back_to_the_connection_once() {
    // RFC 9113 section 6.9: a frame refused by a stream error still counts
    // against the connection's window, and is given back once -- not again
    // with the stream's own unconsumed content. h2's recv.rs refuses a
    // frame before its stream's window takes it. Partition: a stream's
    // content held unconsumed beside a stream whose length refuses a
    // frame. Oracle: the connection's window updates, then those after the
    // held content is consumed: together what came, no more.
    let stream = client_streams(1)[0];
    let mut server = Server::new(Scheme::Https, windows(64 << 10, 65_535));
    feed_server_unconsumed(
        &mut server,
        &[
            opening(),
            headers(1, &request_fields("POST", "/"), false),
            data(1, &[b'x'; 16_384], false),
        ]
        .concat(),
    );
    let mut nothing = request_fields("POST", "/");
    nothing.push(("content-length", "0"));
    let (_, written) = feed_server_unconsumed(
        &mut server,
        &[headers(3, &nothing, false), data(3, &[b'y'; 16_384], false)].concat(),
    );
    assert_eq!(resets_in(&written), [(3, 1)]);
    assert_eq!(increments(&written), []);
    server.consume(stream, 16_384);
    assert_eq!(increments(&written_by(&mut server)), [(0, 32_768)]);
}

#[test]
fn what_send_takes_is_bounded_by_the_output_not_yet_transmitted() {
    // API-1118: a peer that opens its windows to 2^31-1 does not decide
    // how much of the caller's content the connection holds before
    // transmit; Limits::output does. Boundary: the limit met, then
    // nothing more taken; the breaker: once transmitted, send takes again.
    // Oracle: what send and capacity say, the footprint.
    let stream = client_streams(1)[0];
    let limits = Limits {
        output: 64 << 10,
        ..Limits::STANDARD
    };
    let mut server = Server::new(Scheme::Https, limits);
    feed_server(
        &mut server,
        &[
            opening(),
            settings(&[(4, 0x7fff_ffff)]),
            window_update(0, 0x7fff_ffff - 65_535),
            headers(1, &request_fields("GET", "/"), true),
        ]
        .concat(),
    );
    server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a response");
    let content = vec![b'c'; 4 << 20];
    let head = server.footprint().output;
    assert_eq!(server.capacity(stream), (64 << 10) - head);
    let taken = server.send(stream, &content, false).expect("content");
    assert_eq!(taken, (64 << 10) - head);
    assert_eq!(server.capacity(stream), 0);
    assert_eq!(server.send(stream, &content[taken..], false), Ok(0));
    assert!(server.footprint().output <= (64 << 10) + 9 * 5);
    written_by(&mut server);
    assert_eq!(server.footprint().output, 0);
    assert_eq!(server.send(stream, &content[taken..], false), Ok(64 << 10));
}
