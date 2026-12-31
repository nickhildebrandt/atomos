// SPDX-License-Identifier: Apache-2.0

//! What a connection holds and writes, held to what its caller stated:
//! everything it writes -- its own replies as much as the caller's content
//! -- within `Limits::output` before `transmit`, so that a peer that never
//! reads what it is sent stops being read (decision 0436 point 3 as
//! amended on 2026-12-31; archreview-r146 Q2-1); the buffers a field block
//! took given back once it is read, and every buffer and table said by
//! `footprint` (Q1-2); a field block nobody takes decoded whole and
//! counted (Q2-2; the coordinator's ruling h2pad-1); and a field block's size updates, two
//! at most (RFC 7541 section 4.2; archreview-r152 R152-6).

use atomos_http::Scheme;
use atomos_http::http2::{Content, Event, Limits, Server, Undecodable, Violation};

use crate::support::{
    CONTINUATION, END_HEADERS, END_STREAM, GOAWAY, HEADERS, PING, RST_STREAM, SETTINGS, Seen,
    block, client_streams, data, ended, feed_server, frame, frames, headers, integer, of, opening,
    ping, request_fields, request_seen, response_of, server_fed, settings, string, window_update,
    written_by,
};

/// What `server` wrote and holds, as a driver whose peer reads nothing
/// sees it: `bytes` given in pieces of `piece`, every event taken, a reset
/// stream let go and a span begun after each piece, nothing transmitted,
/// until it takes no more. The most it held written at any time, and the
/// bytes it left untaken.
fn withheld(server: &mut Server, bytes: &[u8], piece: usize) -> (usize, usize) {
    let mut rest = bytes;
    let mut most = 0;
    loop {
        let taken = server.receive(&rest[..piece.min(rest.len())]);
        rest = &rest[taken..];
        while let Some(event) = server.event() {
            if let Event::Reset { stream, .. } = event {
                server.abandon(stream);
            }
        }
        server.next_span();
        most = most.max(server.footprint().output);
        if taken == 0 || rest.is_empty() || server.ended() {
            return (most, rest.len());
        }
    }
}

#[test]
fn a_peer_that_never_reads_stops_being_read_where_the_output_holds_its_bound() {
    // archreview-r146 Q2-1, measured again by this block's probe on its
    // base (atomos-build8, release): 10^6 PINGs at 99 a span, transmit
    // withheld, held 17,000,009 bytes of acknowledgements against the 2 MiB
    // of `Limits::output`. Here: 2 * 10^5 PINGs, 3.4 MB of acknowledgements
    // asked, under `Limits::STANDARD`, a span begun after every 99 so that
    // no count of a span ends them -- over a thousand spans -- and nothing
    // transmitted, as a driver whose peer never reads. Oracle: the stated
    // limit -- the output never past `Limits::output` and the 17 bytes of
    // one acknowledgement; `receive` takes nothing once it holds that, and
    // no event comes. The breaker: transmitted, the server reads on and
    // acknowledges every PING, the frames it took before read first.
    let limits = Limits::STANDARD;
    let bound = limits.output as usize + 17;
    let count = 200_000;
    let mut bytes = opening();
    for _ in 0..count {
        bytes.extend(ping(0, [7; 8]));
    }
    let span = 99 * 17;
    let mut server = Server::new(Scheme::Https, limits);
    let mut rest = &bytes[..];
    let mut in_span = 0;
    let mut spans = 0;
    loop {
        let taken = server.receive(&rest[..span.min(rest.len())]);
        if taken == 0 {
            break;
        }
        rest = &rest[taken..];
        while server.event().is_some() {}
        in_span += taken;
        if in_span >= span {
            server.next_span();
            in_span = 0;
            spans += 1;
        }
        let footprint = server.footprint();
        assert!(footprint.output <= bound, "{footprint:?}");
    }
    let footprint = server.footprint();
    assert!(footprint.output >= limits.output as usize, "{footprint:?}");
    assert!(spans > 1_000, "{spans} spans");
    assert!(!rest.is_empty(), "it read past its output");
    assert_eq!(server.receive(rest), 0);
    assert!(server.event().is_none());
    assert!(server.wants_transmit());
    assert!(!server.ended());
    let mut out = Vec::new();
    server.transmit(&mut out);
    let mut acknowledged = of(&frames(&out), PING).len();
    while server.event().is_some() {}
    server.next_span();
    in_span = 0;
    for _ in 0..count {
        if rest.is_empty() && !server.wants_transmit() {
            break;
        }
        let taken = server.receive(&rest[..span.min(rest.len())]);
        rest = &rest[taken..];
        while server.event().is_some() {}
        in_span += taken;
        if in_span >= span {
            server.next_span();
            in_span = 0;
        }
        out.clear();
        server.transmit(&mut out);
        acknowledged += of(&frames(&out), PING).len();
        assert_eq!(server.footprint().output, 0);
    }
    assert_eq!(acknowledged, count);
    assert!(!server.ended());
}

#[test]
fn every_reply_counts_against_the_one_bound() {
    // Partition of the replies a peer asks of the machine, each flooded
    // with a span begun after every piece and nothing transmitted: PING
    // acknowledgements, SETTINGS acknowledgements, the resets of
    // MadeYouReset's first trigger, and streams refused past those at
    // once. Oracle: the stated limit -- what it holds written never past
    // `Limits::output` and the 30 bytes of one frame's replies (a stream
    // refused and the GOAWAY after it), and it stops taking input once at
    // its bound. The breaker: the same floods within the bound are all
    // taken.
    let limits = Limits {
        output: 1 << 10,
        ..Limits::STANDARD
    };
    let flood = |kind: usize, count: u32| {
        let mut bytes = opening();
        for index in 0..count {
            match kind {
                0 => bytes.extend(ping(0, [1; 8])),
                1 => bytes.extend(settings(&[(3, 100)])),
                _ => {
                    let stream = 2 * index + 1;
                    bytes.extend(headers(stream, &request_fields("GET", "/"), true));
                    if kind == 2 {
                        bytes.extend(window_update(stream, 0));
                    }
                }
            }
        }
        bytes
    };
    let kinds = [
        ("PING acknowledgements", PING, 17),
        ("SETTINGS acknowledgements", SETTINGS, 9),
        ("resets of MadeYouReset", RST_STREAM, 13),
        ("streams refused", RST_STREAM, 13),
    ];
    for (kind, (name, reply, length)) in kinds.into_iter().enumerate() {
        // Past the bound: about four times its replies asked.
        let asked = u32::try_from(4 * (1 << 10) / length).expect("small");
        let mut server = Server::new(Scheme::Https, limits);
        let mut first = Vec::new();
        server.transmit(&mut first);
        let bytes = flood(kind, asked);
        let (most, untaken) = withheld(&mut server, &bytes, 64);
        assert!(most <= limits.output as usize + 30, "{name}: {most}");
        assert!(most >= limits.output as usize, "{name}: {most}");
        assert!(untaken > 0, "{name}: it read past its output");
        assert!(!server.ended(), "{name}");
        let mut out = Vec::new();
        server.transmit(&mut out);
        assert!(of(&frames(&out), reply).len() * length >= limits.output as usize - 64);
        // The breaker: within the bound, every frame is taken.
        let mut server = Server::new(Scheme::Https, limits);
        let mut first = Vec::new();
        server.transmit(&mut first);
        // Streams are refused only past those held at once.
        let held = if kind == 3 { limits.streams } else { 0 };
        let within = u32::try_from((1 << 10) / length / 2).expect("small") + held;
        let (most, untaken) = withheld(&mut server, &flood(kind, within), 64);
        assert!(most < limits.output as usize, "{name}: {most}");
        assert_eq!(untaken, 0, "{name}");
        let mut out = Vec::new();
        server.transmit(&mut out);
        // And the opening's SETTINGS acknowledged.
        let opening = usize::from(reply == SETTINGS);
        assert_eq!(
            of(&frames(&out), reply).len(),
            usize::try_from(within - held).expect("small") + opening,
            "{name}"
        );
    }
}

#[test]
fn the_caller_s_content_and_the_machine_s_replies_share_the_bound() {
    // Decision 0436 point 3, widened: content the caller sends fills the
    // output up to `Limits::output`, and the frames that come then are
    // not read -- their replies would pass it -- until it is transmitted;
    // then they are, and answered. Oracle: the bound, the events and the
    // acknowledgements written.
    let limits = Limits {
        output: 4 << 10,
        ..Limits::STANDARD
    };
    let mut server = Server::new(Scheme::Https, limits);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("GET", "/"), true)].concat(),
    );
    assert_eq!(events, [request_seen(1, "GET", "/", true)]);
    let stream = client_streams(1)[0];
    server
        .respond(stream, &response_of(200), Content::Streamed)
        .expect("a head");
    let sent = server
        .send(stream, &[b'c'; 8 << 10], false)
        .expect("content");
    assert!(sent < 4 << 10, "{sent}");
    let output = server.footprint().output;
    assert!(output >= 4 << 10, "{output}");
    let pings = [ping(0, [3; 8]), ping(0, [4; 8])].concat();
    assert_eq!(server.receive(&pings), 0);
    assert!(server.event().is_none());
    assert_eq!(server.footprint().output, output);
    let written = written_by(&mut server);
    assert_eq!(of(&written, PING).len(), 0);
    assert_eq!(server.receive(&pings), pings.len());
    assert!(server.event().is_none());
    let acknowledgements = of(&written_by(&mut server), PING);
    assert_eq!(acknowledgements.len(), 2);
    assert!(acknowledgements.iter().all(|frame| frame.flags == 1));
}

/// A GET at `a.test` whose one more field, `x-big`, is `eights` times
/// eight `a`s, Huffman-coded (RFC 7541 Appendix B: `a` is 00011).
fn big_block(eights: usize) -> Vec<u8> {
    let mut fields = block(&request_fields("GET", "/"));
    fields.push(0);
    string(&mut fields, b"x-big");
    integer(&mut fields, 0x80, 7, eights * 5);
    for _ in 0..eights {
        fields.extend_from_slice(&[0x18, 0xc6, 0x31, 0x8c, 0x63]);
    }
    fields
}

/// `fields` on `stream` as a HEADERS frame and CONTINUATION frames of 16
/// KiB, the stream ended.
fn continued(stream: u32, fields: &[u8]) -> Vec<u8> {
    let pieces: Vec<&[u8]> = fields.chunks(16 << 10).collect();
    let mut bytes = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        let last = if index + 1 == pieces.len() {
            END_HEADERS
        } else {
            0
        };
        if index == 0 {
            bytes.extend(frame(HEADERS, END_STREAM | last, stream, piece));
        } else {
            bytes.extend(frame(CONTINUATION, last, stream, piece));
        }
    }
    bytes
}

#[test]
fn a_large_field_block_gives_its_buffers_back_and_the_footprint_says_what_is_held() {
    // archreview-r146 Q1-2, measured by this block's probe on its base
    // (atomos-build8, release): a block of 100 KB past the field list
    // left 570,098 bytes held for the connection's life, one of 35 KB
    // within it 326,200, against 42 bytes idle, and the footprint said
    // none of it. Partition: a block past the list (handed out to be
    // answered `431`), one within it (read), each over CONTINUATION frames
    // and Huffman-coded so that the buffer of strings grows too. Oracle:
    // the bound `Footprint::buffers` states -- the receive buffer's frame
    // and its head, 4 KiB for each of a field block's six buffers once it
    // is read, and the little its map of one stream and its queues take --
    // and the tables' size as RFC 7541 section 4.1 counts it.
    let limits = Limits::STANDARD;
    let kept = 6 * (4 << 10);
    for (case, eights, read) in [("past the list", 20_000, false), ("within it", 7_000, true)] {
        let mut server = Server::new(Scheme::Https, limits);
        let (events, _) = feed_server(
            &mut server,
            &[opening(), continued(1, &big_block(eights))].concat(),
        );
        if read {
            assert!(
                matches!(&events[..], [Seen::Request { fields, .. }] if fields[0].1.len() == eights * 8),
                "{case}: {events:?}"
            );
        } else {
            assert!(
                matches!(&events[..], [Seen::Malformed { stream: 1, why }] if why.contains("SETTINGS_MAX_HEADER_LIST_SIZE")),
                "{case}: {events:?}"
            );
        }
        let footprint = server.footprint();
        assert!(
            footprint.buffers <= limits.frame as usize + 9 + kept,
            "{case}: {footprint:?}"
        );
        assert_eq!(footprint.tables, 0, "{case}");
        assert_eq!(footprint.output, 0, "{case}");
    }
    // The tables: an entry the request inserts, 32 bytes and its name's and
    // value's, in the decoder's.
    let mut indexed = block(&request_fields("GET", "/"));
    indexed.push(0x40);
    string(&mut indexed, b"x-kept");
    string(&mut indexed, b"1");
    let (events, _, server) = server_fed(
        limits,
        &[
            opening(),
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &indexed),
        ]
        .concat(),
    );
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(server.footprint().tables, 32 + 6 + 1);
}

#[test]
fn a_block_on_a_stream_reset_or_passed_over_keeps_the_table_in_step() {
    // RFC 7541 section 2.3.2 asks every block decoded so that the dynamic
    // table stays the peer's, a block nobody takes as much as any
    // (archreview-r146 Q2-2; RFC 9113 section 4.3). Partition: a block on a stream
    // this endpoint reset (counted among the frames that carry nothing,
    // `advisories`), on streams the peer opened past this endpoint's
    // GOAWAY (RFC 9113 section 6.8; not counted, as a peer may have sent
    // many before it read the GOAWAY). Oracle: the entry each block
    // inserts, read by the next request that refers to it (index 62), and
    // the connection kept.
    let mut inserting = block(&[("x-late", "1")]);
    inserting.insert(0, 0x40);
    inserting.remove(1);
    let mut referring = block(&request_fields("GET", "/"));
    referring.push(0x80 + 62);
    let reset_first = [
        opening(),
        headers(1, &request_fields("POST", "/"), false),
        window_update(1, 0),
        frame(HEADERS, END_HEADERS | END_STREAM, 1, &inserting),
        frame(HEADERS, END_HEADERS | END_STREAM, 3, &referring),
    ]
    .concat();
    let (events, written, _) = server_fed(Limits::STANDARD, &reset_first);
    assert!(
        matches!(&events[..], [Seen::Request { stream: 1, .. }, Seen::Reset { stream: 1, .. }, Seen::Request { stream: 3, fields, .. }] if fields == &[("x-late".to_owned(), b"1".to_vec())]),
        "{events:?}"
    );
    assert_eq!(of(&written, GOAWAY), Vec::new());
    // Past GOAWAY: 150 blocks on new streams, more than the frames that
    // carry nothing a span allows, each inserting; the request the server
    // processed reads the newest entry.
    let mut server = Server::new(Scheme::Https, Limits::STANDARD);
    let (events, _) = feed_server(
        &mut server,
        &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
    );
    assert_eq!(events.len(), 1);
    server.go_away(atomos_http::http2::ErrorCode::NO_ERROR);
    assert_eq!(of(&written_by(&mut server), GOAWAY).len(), 1);
    let mut late = Vec::new();
    for stream in (3..).step_by(2).take(150) {
        late.extend(frame(HEADERS, END_HEADERS | END_STREAM, stream, &inserting));
    }
    let mut trailer = vec![0x80 + 62];
    trailer.extend(block(&[]));
    late.extend(frame(HEADERS, END_HEADERS | END_STREAM, 1, &trailer));
    let (events, written) = feed_server(&mut server, &late);
    assert!(
        matches!(&events[..], [Seen::Trailers { stream: 1, fields }, ..] if fields == &[("x-late".to_owned(), b"1".to_vec())]),
        "{events:?}"
    );
    assert_eq!(of(&written, GOAWAY), Vec::new());
    assert!(!server.ended());
    // Decoded whole all the same (RFC 9113 section 4.3; the coordinator's
    // ruling h2pad-1 of 2026-12-31): a Huffman string no decoder reads (an
    // EOS, RFC 7541 section 5.2) in a literal that inserts nothing ends the
    // connection with COMPRESSION_ERROR on a stream reset as in a block
    // decoded for its request. The breaker: such a literal passed over by
    // its length, unread.
    let mut undecodable = vec![0x00];
    string(&mut undecodable, b"x-skipped");
    undecodable.extend([0x84, 0xff, 0xff, 0xff, 0xff]);
    let on_reset = [
        opening(),
        headers(1, &request_fields("POST", "/"), false),
        window_update(1, 0),
        frame(HEADERS, END_HEADERS | END_STREAM, 1, &undecodable),
        headers(3, &request_fields("GET", "/"), true),
    ]
    .concat();
    let (events, written, _) = server_fed(Limits::STANDARD, &on_reset);
    assert!(
        matches!(
            &events[..],
            [
                Seen::Request { stream: 1, .. },
                Seen::Reset { stream: 1, .. },
                Seen::Ended(_)
            ]
        ),
        "{events:?}"
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 9, "COMPRESSION_ERROR");
    let decoded = [
        opening(),
        frame(
            HEADERS,
            END_HEADERS | END_STREAM,
            1,
            &[&block(&request_fields("GET", "/"))[..], &undecodable].concat(),
        ),
    ]
    .concat();
    let (_, written, _) = server_fed(Limits::STANDARD, &decoded);
    assert_eq!(of(&written, GOAWAY)[0].code(), 9, "COMPRESSION_ERROR");
}

#[test]
fn blocks_past_this_endpoint_s_goaway_count_once_more_than_its_streams_came() {
    // The review of http2bound, decision 1 (b): a peer may have sent as
    // many requests as it may have open before it read this endpoint's
    // GOAWAY, so the first `Limits::streams` blocks on streams it opened
    // past it pass; each after them is one of the frames that carry
    // nothing, so that a held stream cannot keep the decoder working for
    // good (archreview-r146 Q2-2). Boundary: a held stream and
    // `streams` + `futile` late blocks pass; one more ends the connection
    // with ENHANCE_YOUR_CALM. Oracle: the GOAWAY after this endpoint's.
    let limits = Limits {
        streams: 10,
        futile: 10,
        ..Limits::STANDARD
    };
    let mut inserting = block(&[("x-late", "1")]);
    inserting.insert(0, 0x40);
    inserting.remove(1);
    for (late, ends) in [(20, false), (21, true)] {
        let mut server = Server::new(Scheme::Https, limits);
        let (events, _) = feed_server(
            &mut server,
            &[opening(), headers(1, &request_fields("POST", "/"), false)].concat(),
        );
        assert_eq!(events.len(), 1);
        server.go_away(atomos_http::http2::ErrorCode::NO_ERROR);
        assert_eq!(of(&written_by(&mut server), GOAWAY).len(), 1);
        let mut bytes = Vec::new();
        for stream in (3..).step_by(2).take(late) {
            bytes.extend(frame(HEADERS, END_HEADERS | END_STREAM, stream, &inserting));
        }
        let (_, written) = feed_server(&mut server, &bytes);
        let away = of(&written, GOAWAY);
        assert_eq!(
            away.first().map(crate::support::Frame::code),
            ends.then_some(11),
            "{late}"
        );
        assert_eq!(server.ended(), ends, "{late}");
    }
}

#[test]
fn the_tables_storage_counts_among_the_buffers() {
    // The review of http2bound, finding 5: a dynamic table's list of
    // entries keeps its room once entries are evicted, so `buffers` counts
    // it, as it counts every buffer the machine holds. Partition: a request
    // whose 128 fields are each inserted (the table filled past its 4,096
    // bytes, the oldest evicted), against the same fields not inserted.
    // Oracle: the difference in `Footprint::buffers` is at least the
    // storage of the entries the table holds.
    let fields = |first: u8| {
        let mut fields = block(&request_fields("GET", "/"));
        for _ in 0..128 {
            fields.push(first);
            string(&mut fields, b"x");
            string(&mut fields, b"");
        }
        fields
    };
    let held = |first: u8| {
        let (events, _, server) = server_fed(
            Limits::STANDARD,
            &[
                opening(),
                frame(HEADERS, END_HEADERS | END_STREAM, 1, &fields(first)),
            ]
            .concat(),
        );
        assert_eq!(events.len(), 1, "{events:?}");
        server.footprint()
    };
    let inserted = held(0x40);
    let not = held(0x00);
    assert_eq!(not.tables, 0);
    assert!(inserted.tables > 4_000, "{inserted:?}");
    // 124 entries of 33 bytes fit 4,096; each takes at least a pointer,
    // a length and its end of name.
    assert!(
        inserted.buffers >= not.buffers + 124 * 3 * size_of::<usize>(),
        "{inserted:?} against {not:?}"
    );
    // The encoder's half: a response of 128 fields of one name, each value
    // its own, inserted (about a hundred entries held once the oldest are
    // evicted), against as many `set-cookie` fields, never indexed (RFC
    // 7541 section 7.1). Oracle: `buffers` grows by at least the index and
    // the entries' list a hundred entries take, each entry at least four
    // words (its name's hash, its field, where its name ends).
    let answered = |name: &str| {
        let mut server = Server::new(Scheme::Https, Limits::STANDARD);
        let (events, _) = feed_server(
            &mut server,
            &[opening(), headers(1, &request_fields("GET", "/"), true)].concat(),
        );
        assert_eq!(events.len(), 1, "{events:?}");
        let mut response = response_of(200);
        for number in 0..128 {
            response = response.with(name, format!("v{number}")).expect("a field");
        }
        server
            .respond(client_streams(1)[0], &response, Content::Empty)
            .expect("the head");
        let mut out = Vec::new();
        server.transmit(&mut out);
        server.footprint()
    };
    let inserted = answered("x-a");
    let not = answered("set-cookie");
    assert!(inserted.tables > 3_500, "{inserted:?}");
    assert_eq!(not.tables, 0, "{not:?}");
    assert!(
        inserted.buffers >= not.buffers + 100 * 4 * size_of::<usize>(),
        "{inserted:?} against {not:?}"
    );
}

#[test]
fn a_field_block_begins_with_two_size_updates_at_most() {
    // RFC 7541 section 4.2 (archreview-r152 R152-6): an encoder signals
    // two size updates at most at a block's start, the smallest size
    // since the last block and then the last; a third is a decoding error,
    // the connection's end with COMPRESSION_ERROR (RFC 9113 section 4.3).
    // Rows: two, the smaller then the final, read; three refused. Oracle:
    // specification; the events and the GOAWAY's code.
    let request = block(&request_fields("GET", "/"));
    let two = [&[0x20, 0x3f, 0xe1, 0x1f][..], &request].concat();
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[opening(), frame(HEADERS, END_HEADERS | END_STREAM, 1, &two)].concat(),
    );
    assert_eq!(events, [request_seen(1, "GET", "/", true)]);
    assert_eq!(of(&written, GOAWAY), Vec::new());
    let three = [&[0x20, 0x20, 0x3f, 0xe1, 0x1f][..], &request].concat();
    let (events, written, _) = server_fed(
        Limits::STANDARD,
        &[
            opening(),
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &three),
        ]
        .concat(),
    );
    assert_eq!(
        events,
        [ended(&format!(
            "{:?}",
            atomos_http::http2::Ending::Violated(Violation::Compression(Undecodable::SizeUpdates))
        ))]
    );
    assert_eq!(of(&written, GOAWAY)[0].code(), 9, "COMPRESSION_ERROR");
    // The same in a block nobody takes: the table's state is lost all the
    // same.
    let on_reset = [
        opening(),
        headers(1, &request_fields("POST", "/"), false),
        data(1, b"", true),
        data(1, b"x", false),
        frame(HEADERS, END_HEADERS, 1, &three),
    ]
    .concat();
    let (_, written, _) = server_fed(Limits::STANDARD, &on_reset);
    assert_eq!(of(&written, GOAWAY)[0].code(), 9, "COMPRESSION_ERROR");
}
