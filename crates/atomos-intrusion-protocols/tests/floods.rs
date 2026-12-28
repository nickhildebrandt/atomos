// SPDX-License-Identifier: Apache-2.0

//! Every bound of the application layer flooded (roadmap M5.258; the
//! ownids study's strand A: resource exhaustion was 23 of the 29 CVEs of
//! Suricata's Rust parsers in 2024 to 2026): a flood ends its own flow's
//! reading and says so, within its budget, and the other flows of the
//! engine's one budget read on: the engine's is twice a flow's, so a flood
//! that took more than its own would leave the next flow nothing.

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_budget::{Budget, Limits, Resource};
use atomos_http::observer::Ambiguity;
use atomos_intrusion_protocols::buffer::Buffer;
use atomos_intrusion_protocols::detect::{Protocol, Transport};
use atomos_intrusion_protocols::event::Event;
use atomos_intrusion_protocols::{Application, Bounds, Direction, Output};

/// The events of `out`, without where each was seen.
fn events(out: &Output) -> Vec<Event> {
    out.events.iter().map(|noted| noted.event).collect()
}

/// A flow's own budget: a mebibyte and a million units of work, drawn on
/// the engine's.
fn flow(engine: &Budget, transport: Transport) -> Application {
    Application::new(
        transport,
        engine.child(Limits {
            bytes: 1 << 20,
            work: 1 << 20,
        }),
        Bounds::STANDARD,
    )
}

/// An engine's budget: two flows' worth.
fn engine() -> Budget {
    Budget::new(Limits {
        bytes: 2 << 20,
        work: 2 << 20,
    })
}

/// Whether a flow of HTTP on `engine` still reads a request whole.
fn reads_on(engine: &Budget) -> bool {
    let mut other = flow(engine, Transport::Stream);
    let mut out = Output::default();
    other.read(
        Direction::ToServer,
        b"GET /fine HTTP/1.1\r\nHost: a.test\r\n\r\n",
        &mut out,
    );
    out.buffers
        .iter()
        .any(|inspected| inspected.buffer == Buffer::HttpUri && inspected.bytes == b"/fine")
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_flood_of_pipelined_requests_ends_its_flow_within_its_work() {
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    for _ in 0..40_000 {
        flood.read(Direction::ToServer, request, &mut out);
    }
    // Past the bound of requests unanswered it is said, and the client's
    // bytes are read no further: they cost nothing more.
    assert_eq!(events(&out), [Event::Http(Ambiguity::RequestsMany)]);
    // The work: the probe's reading of the first request, and the
    // observer's of every request up to the bound's.
    let pending = Bounds::STANDARD.http.pending as u64 + 1;
    assert_eq!(
        engine.drawn(Resource::Work),
        (pending + 1) * request.len() as u64
    );
    let held = engine.drawn(Resource::Bytes);
    assert!(held < 4096, "{held}");
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_segment_of_many_responses_to_no_request_makes_no_more_than_the_bound() {
    // Each response answers no request: past the bound of requests in
    // flight they are said and read no further, so a segment makes no
    // more of them than the bound, however many it carries.
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    let segment = b"HTTP/1.1 204 No Content\r\n\r\n".repeat(30_000);
    flood.read(Direction::ToClient, &segment, &mut out);
    flood.read(Direction::ToClient, &segment, &mut out);
    let pending = Bounds::STANDARD.http.pending;
    let mut said = vec![Event::Http(Ambiguity::ResponseUnasked); pending];
    said.push(Event::Http(Ambiguity::ResponsesMany));
    assert_eq!(events(&out), said);
    let statuses = out
        .buffers
        .iter()
        .filter(|inspected| inspected.buffer == Buffer::HttpStatusCode)
        .count();
    assert_eq!(statuses, pending);
    // What follows the bound is read no further and costs nothing: the
    // work is the probe's bytes, read by the probe and again by the
    // observer once the flow was found, within which the bound was passed.
    assert_eq!(
        engine.drawn(Resource::Work),
        2 * Bounds::STANDARD.probe as u64
    );
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-23, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_beginning_sent_a_byte_at_a_time_ends_within_its_work() {
    // A method's bytes, one a segment: each probe reads all the direction
    // holds again, and that is work, so the flow's budget ends it long
    // before the line's bound.
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    for _ in 0..4095 {
        flood.read(Direction::ToServer, b"A", &mut out);
    }
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(flood.unknown());
    assert!(engine.drawn(Resource::Work) <= 1 << 20);
    assert_eq!(engine.drawn(Resource::Bytes), 0);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-23, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn the_other_direction_s_first_bytes_are_probed_once_as_far_as_a_probe_reads() {
    // A client's request found the flow's protocol; its server's first
    // segment, a response's head and content three probes long, is probed
    // as far as a probe reads and then read by the observer, the next
    // segment of the content only read.
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    let request = b"GET / HTTP/1.1\r\n\r\n";
    flood.read(Direction::ToServer, request, &mut out);
    let probe = Bounds::STANDARD.probe;
    let mut segment =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", 6 * probe).into_bytes();
    segment.resize(3 * probe, b'x');
    flood.read(Direction::ToClient, &segment, &mut out);
    let read = 2 * request.len() + probe + segment.len();
    assert_eq!(engine.drawn(Resource::Work), read as u64);
    flood.read(Direction::ToClient, &vec![b'x'; 2 * probe], &mut out);
    assert_eq!(engine.drawn(Resource::Work), (read + 2 * probe) as u64);
    assert_eq!(events(&out), []);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-23, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_request_line_found_begun_is_held_on_to_its_bound_without_probing_again() {
    // A method the probe does not know, its line padded: the first piece
    // found a request line begun, so the second is held at once up to the
    // line's bound and read once, not first to the probe's.
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    let mut first = b"REPORT /".to_vec();
    first.resize(Bounds::STANDARD.probe - 88, b'a');
    flood.read(Direction::ToServer, &first, &mut out);
    flood.read(Direction::ToServer, &[b'a'; 4000], &mut out);
    assert_eq!(
        engine.drawn(Resource::Work),
        (first.len() + first.len() + 4000) as u64
    );
    assert_eq!(flood.protocol(), None);
    assert!(!flood.unknown());
    flood.read(Direction::ToServer, b" HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(flood.protocol(), Some(Protocol::Http));
    assert_eq!(events(&out), []);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_head_that_never_ends_is_cut_at_its_bound() {
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flood.read(Direction::ToServer, b"GET / HTTP/1.1\r\n", &mut out);
    for _ in 0..10_000 {
        flood.read(
            Direction::ToServer,
            b"X-Flood: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
            &mut out,
        );
    }
    assert_eq!(events(&out), [Event::Http(Ambiguity::HeadLong)]);
    let held = engine.drawn(Resource::Bytes);
    assert!(held < 4096, "{held}");
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_head_of_more_fields_than_its_bound_is_said_and_read_on() {
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    let mut request = b"GET / HTTP/1.1\r\nHost: a.test\r\n".to_vec();
    for _ in 0..1000 {
        request.extend_from_slice(b"A: b\r\n");
    }
    request.extend_from_slice(b"\r\nGET /next HTTP/1.1\r\n\r\n");
    flood.read(Direction::ToServer, &request, &mut out);
    assert_eq!(events(&out), [Event::Http(Ambiguity::FieldsMany)]);
    assert!(
        out.buffers
            .iter()
            .any(|inspected| inspected.buffer == Buffer::HttpUri && inspected.bytes == b"/next")
    );
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_body_of_chunks_of_one_byte_each_is_read_within_its_work() {
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flood.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    flood.read(
        Direction::ToClient,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        &mut out,
    );
    for _ in 0..200_000 {
        flood.read(Direction::ToClient, b"1\r\nx\r\n", &mut out);
    }
    assert_eq!(events(&out), [Event::Exhausted]);
    let work = engine.drawn(Resource::Work);
    assert!(work <= 1 << 20, "{work}");
    assert_eq!(engine.drawn(Resource::Bytes), 0);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-27, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_compressed_bomb_decodes_to_its_bound_and_no_further() {
    // A gzip stream of 64 MiB of zeros, about 64 KiB on the wire.
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
    let zeros = vec![0_u8; 1 << 20];
    for _ in 0..64 {
        encoder.write_all(&zeros).expect("written");
    }
    let bomb = encoder.finish().expect("finished");
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flood.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        bomb.len()
    )
    .into_bytes();
    response.extend_from_slice(&bomb);
    for piece in response.chunks(1460) {
        flood.read(Direction::ToClient, piece, &mut out);
    }
    let file: Vec<&Vec<u8>> = out
        .buffers
        .iter()
        .filter(|inspected| inspected.buffer == Buffer::FileData)
        .map(|inspected| &inspected.bytes)
        .collect();
    assert_eq!(file.len(), 1);
    assert_eq!(file[0].len(), Bounds::STANDARD.http.content);
    assert!(events(&out).contains(&Event::HttpBodyCut));
}

/// Verifies: REQ-IDS-29, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_handshake_in_records_of_one_byte_is_joined_within_its_bound() {
    // A client's hello of 60 KiB, every byte in a record of its own: the
    // messages joined, never more held than the bound.
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.push(0);
    body.extend_from_slice(&[0xfe, 0xfe]);
    body.extend(std::iter::repeat_n(0x13, 0xfefe));
    body.extend_from_slice(&[1, 0]);
    let length = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut message = vec![1, length[1], length[2], length[3]];
    message.extend_from_slice(&body);
    let engine = engine();
    let mut flood = Application::new(
        Transport::Stream,
        engine.child(Limits {
            bytes: 1 << 20,
            work: 1 << 24,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    for byte in &message {
        flood.read(Direction::ToServer, &[22, 3, 1, 0, 1, *byte], &mut out);
    }
    assert!(out.events.is_empty(), "{:?}", out.events);
    assert!(
        out.buffers
            .iter()
            .any(|inspected| inspected.buffer == Buffer::Ja4Hash)
    );
    // What it holds once the hello is read: the hello kept, its records
    // given back.
    let held = engine.drawn(Resource::Bytes);
    assert!(held < 3 * (64 << 10), "{held}");
    // Longer than the bound of a message: said, and read no further.
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flood.read(
        Direction::ToServer,
        &[22, 3, 1, 0, 4, 1, 0x02, 0, 0],
        &mut out,
    );
    assert_eq!(events(&out), [Event::TlsMessageLength]);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_flood_of_dns_datagrams_ends_its_flow_within_its_work() {
    let query = [
        0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
    ];
    let engine = engine();
    let mut flood = flow(&engine, Transport::Datagram);
    let mut out = Output::default();
    for _ in 0..60_000 {
        flood.read(Direction::ToServer, &query, &mut out);
    }
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(flood.unknown());
    assert!(engine.drawn(Resource::Work) <= 1 << 20);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_stream_of_dns_messages_each_split_ends_within_its_work() {
    let query = [
        0, 24, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 4, b't', b'e', b's', b't', 0, 0, 1, 0,
        1,
    ];
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    for _ in 0..50_000 {
        let (first, second) = query.split_at(7);
        flood.read(Direction::ToServer, first, &mut out);
        flood.read(Direction::ToServer, second, &mut out);
    }
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(out.dns.len() > 1000, "{}", out.dns.len());
    assert!(engine.drawn(Resource::Work) <= 1 << 20);
    assert_eq!(engine.drawn(Resource::Bytes), 0);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_head_sent_a_byte_at_a_time_is_read_once_whole() {
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    let mut request = b"GET /slow HTTP/1.1\r\n".to_vec();
    for field in 0..1000 {
        request.extend_from_slice(format!("X-Field-{field:04}: {}\r\n", "v".repeat(40)).as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    assert!(request.len() < Bounds::STANDARD.http.head);
    for byte in &request {
        flood.read(Direction::ToServer, &[*byte], &mut out);
    }
    assert_eq!(events(&out), [Event::Http(Ambiguity::FieldsMany)]);
    assert!(
        out.buffers
            .iter()
            .any(|inspected| inspected.buffer == Buffer::HttpUri && inspected.bytes == b"/slow")
    );
    // The observer's reading of each byte once, and the probe's of the
    // first one, two, three and four, which found the method: whether a
    // request line was begun is told by the same reading.
    assert_eq!(
        engine.drawn(Resource::Work),
        request.len() as u64 + 1 + 2 + 3 + 4
    );
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_chunk_size_line_that_never_ends_is_cut_at_its_bound() {
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flood.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    flood.read(
        Direction::ToClient,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        &mut out,
    );
    for _ in 0..(Bounds::STANDARD.http.line + 1000) {
        flood.read(Direction::ToClient, b"0", &mut out);
    }
    assert!(
        events(&out).starts_with(&[Event::Http(Ambiguity::ChunkSizeInvalid)]),
        "{:?}",
        out.events
    );
    let held = engine.drawn(Resource::Bytes);
    assert!(held < 4096, "{held}");
    assert!(reads_on(&engine));
}

/// A response of `content` coded by gzip.
fn gzipped(content: &[u8], codings: &str) -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
    encoder.write_all(content).expect("written");
    let coded = encoder.finish().expect("finished");
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {codings}\r\nContent-Length: {}\r\n\r\n",
        coded.len()
    )
    .into_bytes();
    response.extend_from_slice(&coded);
    response
}

/// Verifies: REQ-IDS-27, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn small_responses_that_each_decode_to_their_bound_end_within_its_work() {
    // Each response a hundred-odd bytes that decode to the bound: what
    // they decode to is work, so the flow's work ends them.
    let response = gzipped(&vec![0; Bounds::STANDARD.http.content / 2], "gzip");
    assert!(response.len() < 1024);
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    for _ in 0..1000 {
        flood.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
        flood.read(Direction::ToClient, &response, &mut out);
    }
    assert_eq!(events(&out), [Event::Exhausted]);
    let files = out
        .buffers
        .iter()
        .filter(|inspected| inspected.buffer == Buffer::FileData)
        .count();
    assert!((1..=20).contains(&files), "{files}");
    assert!(engine.drawn(Resource::Work) <= 1 << 20);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-27, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn responses_that_name_many_codings_and_no_content_hold_nothing_of_them() {
    let codings = vec!["a"; 5000].join(",");
    let response =
        format!("HTTP/1.1 200 OK\r\nContent-Encoding: {codings}\r\nContent-Length: 0\r\n\r\n");
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    for _ in 0..80 {
        flood.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
        flood.read(Direction::ToClient, response.as_bytes(), &mut out);
    }
    assert!(out.events.is_empty(), "{:?}", out.events);
    let held = engine.drawn(Resource::Bytes);
    assert!(held < Bounds::STANDARD.http.line as u64, "{held}");
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-23, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_beginning_that_never_decides_is_held_no_longer_than_the_probe() {
    // DNS over TCP's beginning, a query's header of a message as long as a
    // length says, whose bytes then keep coming.
    let engine = engine();
    let mut flood = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flood.read(
        Direction::ToServer,
        &[0xff, 0xff, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        &mut out,
    );
    for _ in 0..1000 {
        flood.read(Direction::ToServer, &[0; 10], &mut out);
    }
    assert!(flood.unknown());
    assert_eq!(out, Output::default());
    assert_eq!(engine.drawn(Resource::Bytes), 0);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_segment_larger_than_half_the_budget_is_read_within_it() {
    // What the observer keeps of a segment is reserved, not the segment:
    // one of 600 KiB fits a flow of a mebibyte.
    let engine = engine();
    let mut flow = flow(&engine, Transport::Stream);
    let mut out = Output::default();
    flow.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    flow.read(Direction::ToClient, b"HTTP/1.1 200 OK\r\n", &mut out);
    let mut segment = b"Content-Length: 614400\r\n\r\n".to_vec();
    segment.extend(std::iter::repeat_n(b'x', 600 << 10));
    flow.read(Direction::ToClient, &segment, &mut out);
    assert_eq!(events(&out), [Event::HttpBodyCut]);
    let files: Vec<usize> = out
        .buffers
        .iter()
        .filter(|inspected| inspected.buffer == Buffer::FileData)
        .map(|inspected| inspected.bytes.len())
        .collect();
    assert_eq!(files, [Bounds::STANDARD.http.content]);
    assert!(reads_on(&engine));
}

/// Verifies: REQ-IDS-23. Technique: partition. Oracle: specification.
#[test]
fn a_request_after_empty_lines_or_of_any_method_is_read() {
    for request in [
        &b"\r\n\r\nGET /after HTTP/1.1\r\n\r\n"[..],
        b"SEARCH /after HTTP/1.1\r\n\r\n",
    ] {
        let engine = engine();
        let mut flow = flow(&engine, Transport::Stream);
        let mut out = Output::default();
        flow.read(Direction::ToServer, request, &mut out);
        assert!(
            out.buffers.iter().any(
                |inspected| inspected.buffer == Buffer::HttpUri && inspected.bytes == b"/after"
            ),
            "{:?}",
            String::from_utf8_lossy(request)
        );
    }
}
