// SPDX-License-Identifier: Apache-2.0

//! A server's HTTP/2 connection (§7: every parser boundary; decision
//! 0436) fed whatever a client sends, raw, from its first byte: the
//! preface, the frames' heads and payloads, field blocks through HPACK,
//! the streams' states -- the outermost reader of HTTP/2, as h2's
//! `fuzz_e2e` reads a peer's bytes. The input's first byte says whether the
//! client's preface and an empty SETTINGS are put before it, so that the
//! frames behind the preface are reached; whether the driver withholds
//! what the server writes, as one whose peer reads nothing, transmitting
//! only where the server takes no more, and begins a span after every
//! piece, so that no count of a span ends a flood; and where the input is
//! cut for the receive buffer. The rest is the client's. Every limit of
//! `Limits` is reached; each request is answered as it ends, a malformed
//! one with its problem's status, and each reset stream let go. The laws:
//! never a panic; the buffer never takes more than a frame and its head;
//! the requests held never more than the limit; nothing after the end;
//! what the server writes is whole frames; and, withheld, what it holds
//! written never more than `Limits::output` and the replies to one frame
//! -- a server that read on past its output would hold every
//! acknowledgement a peer asks. The client is whoever connects to a server
//! atomos runs and says `h2`.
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

/// The limits where the driver withholds what the server writes: an
/// output small enough that a short flood of PING or SETTINGS frames, or
/// of frames that make the server reset streams, fills it.
const WITHHELD: Limits = Limits {
    output: 256,
    ..LIMITS
};

/// What the server may hold written past its output's bound: its replies
/// to the one frame it read last, 30 bytes at most (a stream refused and
/// the GOAWAY after it), and what was written for the four streams held
/// since -- the driver's answers, a head of ten bytes each and a reset of
/// 13 after it where the request had not ended, or the reset of a
/// malformed request left unanswered.
const ONE_FRAME: usize = 30 + 4 * (10 + 13);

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
    let withheld = first & 2 == 2;
    let limits = if withheld { WITHHELD } else { LIMITS };
    let piece = usize::from(first >> 2).max(1);
    let (Ok(ok), Ok(bad)) = (
        atomos_http::StatusLine::new(200),
        atomos_http::StatusLine::new(400),
    ) else {
        return;
    };
    let answered = atomos_http::Response::new(ok);
    let refused = atomos_http::Response::new(bad);
    let mut server = Server::new(Scheme::Https, limits);
    let mut ended = false;
    let mut rest = &input[..];
    let mut written = Vec::new();
    // Whether the server took nothing the last time, its events taken and
    // what it wrote sent since.
    let mut stalled = false;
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
                } => answer.push((stream, &answered)),
                Event::Malformed { stream, .. } => answer.push((stream, &refused)),
                Event::Data { stream, data, .. } => {
                    let length = data.len();
                    server.consume(stream, length);
                }
                Event::Reset { stream, .. } => server.abandon(stream),
                Event::Ended(_) => ended = true,
                _ => {}
            }
        }
        for (stream, response) in answer {
            let _ = server.respond(stream, response, Content::Empty);
        }
        assert!(server.held() <= limits.streams as usize);
        if withheld {
            server.next_span();
            let output = server.footprint().output;
            assert!(
                output <= limits.output as usize + ONE_FRAME,
                "{output} bytes held written"
            );
        }
        if !withheld || taken == 0 {
            server.transmit(&mut written);
        }
        if taken == 0 && !ended {
            assert!(
                !stalled,
                "the server takes nothing, its events taken and its output sent"
            );
            stalled = true;
        } else {
            stalled = false;
        }
        if ended {
            assert!(server.ended());
            assert_eq!(server.receive(rest), 0);
            break;
        }
    }
    server.transmit(&mut written);
    assert!(whole_frames(&written));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
