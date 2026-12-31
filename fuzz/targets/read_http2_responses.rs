// SPDX-License-Identifier: Apache-2.0

//! A client's HTTP/2 connection (§7: every parser boundary; decision 0436)
//! fed whatever a server sends, raw, after it asked three requests -- h2's
//! `fuzz_client` and `fuzz_e2e`, whose clients read a peer's bytes. The
//! input's first byte says where it is cut for the receive buffer and
//! whether a SETTINGS frame and its acknowledgement are put before it, so
//! that the frames after the server's first are reached; the rest is the
//! server's. The laws: never a panic; the buffer never takes more than a
//! frame and its head; no event for a stream the client did not open; no
//! more interim responses on a stream than `Limits::interim`, the next one
//! resetting it; no head, interim response, content, trailers or refusal
//! on a stream after its reset, whichever side reset it -- what a server
//! sends on a stream reset is passed over; nothing after the end; and what
//! the client writes is whole frames. The server is the one atomos asks
//! over HTTP/2.
//!
//! Its seeds are written by hand: a response, one with content, an interim
//! response and trailers, a reset and GOAWAY, settings and windows, and a
//! PUSH_PROMISE, refused; interim responses past the count, small DATA
//! frames on a stream after its reset, and a field block continued past the
//! field list's limit.
//!
//! Checksums: none.

use atomos_http::Scheme;
use atomos_http::http2::{Client, Content, Event, Limits};
use atomos_http::{Request, RequestLine};

/// Small limits, so that each bound is met within a short input.
const LIMITS: Limits = Limits {
    streams: 4,
    field_list: 4 << 10,
    field_table: 4 << 10,
    frame: 16 << 10,
    stream_window: 64 << 10,
    connection_window: 64 << 10,
    continuations: 4,
    resets: 16,
    pings: 16,
    settings: 16,
    futile: 16,
    requests: 64,
    interim: 2,
    output: 64 << 10,
};

/// An empty SETTINGS frame and the acknowledgement of the client's.
const OPENING: &[u8] = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x04\x01\x00\x00\x00\x00";

/// Whether `bytes` are whole frames, after the client's preface.
fn whole_frames(bytes: &[u8]) -> bool {
    let mut rest = bytes
        .strip_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice())
        .unwrap_or(bytes);
    while rest.len() >= 9 {
        let length =
            (usize::from(rest[0]) << 16) | (usize::from(rest[1]) << 8) | usize::from(rest[2]);
        if rest.len() < 9 + length {
            return false;
        }
        rest = &rest[9 + length..];
    }
    rest.is_empty()
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&first, bytes)) = data.split_first() else {
        return;
    };
    let input: Vec<u8> = if first & 1 == 1 {
        [OPENING, bytes].concat()
    } else {
        bytes.to_vec()
    };
    let piece = usize::from(first >> 1).max(1);
    let Ok(line) = RequestLine::new("GET", "/") else {
        return;
    };
    let Ok(request) = Request::new(line).with("Host", "a.test") else {
        return;
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "the fuzz target of atomos-http's HTTP/2 client machine (decision 0436)"
    )]
    let mut client = Client::new(Scheme::Https, LIMITS);
    let mut asked = Vec::new();
    let mut reset = Vec::new();
    // The interim responses each stream was handed, by its number.
    let mut interim = std::collections::BTreeMap::new();
    let mut written = Vec::new();
    client.transmit(&mut written);
    let mut ended = false;
    let mut rest = &input[..];
    while !rest.is_empty() {
        if asked.len() < 3
            && let Ok(stream) = client.request(&request, Content::Empty)
        {
            asked.push(stream.value());
        }
        let taken = client.receive(&rest[..piece.min(rest.len())]);
        assert!(taken <= LIMITS.frame as usize + 9);
        rest = &rest[taken..];
        while let Some(event) = client.event() {
            assert!(!ended, "an event after the end");
            match event {
                Event::Head { stream, .. }
                | Event::Trailers { stream, .. }
                | Event::Malformed { stream, .. } => {
                    assert!(asked.contains(&stream.value()));
                    assert!(!reset.contains(&stream.value()), "an event after a reset");
                }
                Event::Interim { stream, .. } => {
                    assert!(asked.contains(&stream.value()));
                    assert!(!reset.contains(&stream.value()), "an event after a reset");
                    let count = interim.entry(stream.value()).or_insert(0_usize);
                    *count += 1;
                    assert!(*count <= LIMITS.interim, "interim responses past the limit");
                }
                Event::Reset { stream, .. } => {
                    assert!(asked.contains(&stream.value()));
                    reset.push(stream.value());
                }
                Event::Data { stream, data, .. } => {
                    assert!(asked.contains(&stream.value()));
                    assert!(!reset.contains(&stream.value()), "content after a reset");
                    let length = data.len();
                    client.consume(stream, length);
                }
                Event::Ended(_) => ended = true,
                Event::Window { .. } | Event::GoAway { .. } => {}
            }
        }
        let mut out = Vec::new();
        client.transmit(&mut out);
        written.extend_from_slice(&out);
        if ended || taken == 0 {
            break;
        }
    }
    assert!(whole_frames(&written));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
