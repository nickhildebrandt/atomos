// SPDX-License-Identifier: Apache-2.0

//! A server's HTTP/2 connection (§7: every parser boundary; decision
//! 0436) fed whatever a client sends, raw, from its first byte: the
//! preface, the frames' heads and payloads, field blocks through HPACK,
//! the streams' states -- the outermost reader of HTTP/2, as h2's
//! `fuzz_e2e` reads a peer's bytes. The input's first byte says whether the
//! client's preface and an empty SETTINGS are put before it, so that the
//! frames behind the preface are reached, and where the input is cut for
//! the receive buffer; the rest is the client's. The laws: never a panic;
//! the buffer never takes more than a frame and its head; the requests
//! held never more than the limit; nothing after the end; and what the
//! server writes is whole frames. Every limit of `Limits` is reached, each
//! request answered as it ends and each reset stream let go. The client is
//! whoever connects to a server atomos runs and says `h2`.
//!
//! Its seeds are written by hand: a GET, a POST with its content, a block
//! continued, resets with PING, PRIORITY and SETTINGS, a field of the
//! dynamic table, a preface cut and padded frames with trailers.
//!
//! Checksums: none.

use atomos_http::Scheme;
use atomos_http::http2::{Content, Event, Limits, Server};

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

/// The client's preface and an empty SETTINGS frame.
const OPENING: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// Whether `bytes` are whole frames, after a preface where there is one.
fn whole_frames(bytes: &[u8]) -> bool {
    let mut rest = bytes;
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
    let Ok(line) = atomos_http::StatusLine::new(200) else {
        return;
    };
    let answered = atomos_http::Response::new(line);
    let mut server = Server::new(Scheme::Https, LIMITS);
    let mut ended = false;
    let mut rest = &input[..];
    let mut written = Vec::new();
    while !rest.is_empty() {
        let offered = &rest[..piece.min(rest.len())];
        let taken = server.receive(offered);
        assert!(taken <= LIMITS.frame as usize + 9);
        rest = &rest[taken..];
        let mut answer = Vec::new();
        while let Some(event) = server.event() {
            assert!(!ended, "an event after the end");
            match event {
                Event::Head {
                    stream, end: true, ..
                } => answer.push(stream),
                Event::Data { stream, data, .. } => {
                    let length = data.len();
                    server.consume(stream, length);
                }
                Event::Reset { stream, .. } => server.abandon(stream),
                Event::Ended(_) => ended = true,
                _ => {}
            }
        }
        for stream in answer {
            let _ = server.respond(stream, &answered, Content::Empty);
        }
        assert!(server.held() <= LIMITS.streams as usize);
        let mut out = Vec::new();
        server.transmit(&mut out);
        written.extend_from_slice(&out);
        if taken == 0 && !ended {
            break;
        }
        if ended {
            assert!(server.ended());
            assert_eq!(server.receive(rest), 0);
            break;
        }
    }
    assert!(whole_frames(&written));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
