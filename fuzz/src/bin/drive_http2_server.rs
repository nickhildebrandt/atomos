// SPDX-License-Identifier: Apache-2.0

//! A server's HTTP/2 connection (decision 0436) driven by a script the
//! input spells, structure-aware: after the client's preface, each step is
//! a frame built whole -- a request opening the next stream with one of a
//! few field lists or a field block of the input's own HPACK instructions,
//! DATA padded or not, a reset, a window, SETTINGS, PING, PRIORITY,
//! CONTINUATION, GOAWAY, a frame of any type -- or a command of the
//! server's -- an answer, content, trailers, a reset, a stream let go, a new
//! span. The frames are given in pieces of the size the first byte says.
//! The oracles, after every step, are those of the model-based test
//! (`tests/http2/model.rs`): never a panic; the requests held never past
//! the limit; no content, trailers or second head on a stream without a
//! head, ended, reset or malformed -- a malformed request is the script's
//! to answer as any; nothing after the end; every window at most
//! 2^31-1; the streams kept, the resets remembered and the input held
//! within their bounds, and nothing left once transmitted; what the server
//! writes is whole frames; and the windows it grants, the connection's and
//! each stream's, never more than the DATA it took (and the connection's
//! raise to its window), as a window granted twice would.
//!
//! The client is whoever connects to a server atomos runs and says `h2`.
//! Its seeds are written by hand: a request answered with content, a reset
//! flood, a SETTINGS change of the window, and the HPACK bomb.
//!
//! Checksums: none.

use std::collections::{BTreeMap, BTreeSet};

use atomos_http::http2::{Content, ErrorCode, Event, Limits, Server, StreamId};
use atomos_http::{Fields, Response, Scheme, StatusLine};

/// Small limits, so that each bound is met within a short script.
const LIMITS: Limits = Limits {
    streams: 4,
    field_list: 1 << 10,
    field_table: 256,
    frame: 16 << 10,
    stream_window: 1 << 10,
    connection_window: 4 << 10,
    continuations: 3,
    resets: 8,
    pings: 8,
    settings: 8,
    futile: 8,
    requests: 32,
    interim: 2,
    output: 64 << 10,
};

/// The client's preface.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The bytes of a script, read from the front: zero where they ran out.
struct Script<'input>(&'input [u8]);

impl Script<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    fn word(&mut self) -> u32 {
        u32::from_be_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }

    fn bytes(&mut self) -> &[u8] {
        let length = usize::from(self.byte()).min(self.0.len());
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        taken
    }
}

/// A frame, its head and its payload.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    let mut frame = vec![length[1], length[2], length[3], kind, flags];
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// A string literal of HPACK, not Huffman-coded, shorter than 127 bytes.
fn literal(block: &mut Vec<u8>, text: &[u8]) {
    block.push(u8::try_from(text.len()).unwrap_or(0));
    block.extend_from_slice(text);
}

/// A field block of a request, the `choice`th of a few: GET, a POST with a
/// length, `:authority` and `host` disagreeing, a connection-specific
/// field, a field list past the limit, a block the encoder indexes.
fn request(choice: u8, length: u8) -> Vec<u8> {
    // :method GET, :scheme https, :path /
    let mut block = vec![0x82, 0x87, 0x84];
    match choice % 6 {
        1 => {
            block[0] = 0x83;
            block.extend_from_slice(&[0x41]);
            literal(&mut block, b"a.test");
            block.extend_from_slice(&[0x0f, 0x0d]);
            literal(&mut block, length.to_string().as_bytes());
        }
        2 => {
            block.extend_from_slice(&[0x41]);
            literal(&mut block, b"a.test");
            block.push(0x00);
            literal(&mut block, b"host");
            literal(&mut block, b"b.test");
        }
        3 => {
            block.extend_from_slice(&[0x41]);
            literal(&mut block, b"a.test");
            block.push(0x00);
            literal(&mut block, b"connection");
            literal(&mut block, b"close");
        }
        4 => {
            block.extend_from_slice(&[0x41]);
            literal(&mut block, b"a.test");
            for _ in 0..12 {
                block.push(0x00);
                literal(&mut block, b"x-long");
                literal(&mut block, &[b'v'; 100]);
            }
        }
        5 => {
            // :authority with incremental indexing, then a field indexed
            // into the table and referred to.
            block.push(0x41);
            literal(&mut block, b"a.test");
            block.push(0x40);
            literal(&mut block, b"x-kept");
            literal(&mut block, b"1");
            block.push(0xbe);
        }
        _ => {
            block.push(0x41);
            literal(&mut block, b"a.test");
        }
    }
    block
}

/// What the oracles know of a stream from the events.
#[derive(Default)]
struct Known {
    /// Its head came.
    head: bool,
    /// Its content ended, or it was reset.
    over: bool,
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&first, script)) = data.split_first() else {
        return;
    };
    let piece = usize::from(first).max(1);
    let mut script = Script(script);
    let Ok(line) = StatusLine::new(200) else {
        return;
    };
    let answer = Response::new(line);
    let mut server = Server::new(Scheme::Https, LIMITS);
    let mut input: Vec<u8> = PREFACE.to_vec();
    input.extend_from_slice(&frame(4, 0, 0, &[]));
    let mut next = 1_u32;
    let mut streams: BTreeMap<u32, (StreamId, Known)> = BTreeMap::new();
    let mut answered = BTreeSet::new();
    let mut ended = false;
    let mut written = Vec::new();
    // Every byte the server took, after the preface.
    let mut given: Vec<u8> = Vec::new();
    let mut steps = 0;
    while !script.0.is_empty() && steps < 256 && !ended {
        steps += 1;
        let tag = script.byte();
        let flags = script.byte();
        let pick = script.byte();
        let opened: Vec<u32> = streams.keys().copied().collect();
        let stream = if opened.is_empty() || pick & 0x80 != 0 {
            u32::from(pick & 0x7f)
        } else {
            opened[usize::from(pick) % opened.len()]
        };
        match tag % 14 {
            0 => {
                let block = request(pick, flags);
                input.extend(frame(1, 0x04 | (flags & 0x01), next, &block));
                next += 2;
            }
            1 => {
                let block = script.bytes().to_vec();
                input.extend(frame(1, flags & 0x2d, next, &block));
                next += 2;
            }
            2 => {
                let content = script.bytes().to_vec();
                if flags & 0x08 != 0 {
                    let mut padded = vec![flags >> 4];
                    padded.extend_from_slice(&content);
                    padded.extend(std::iter::repeat_n(0, usize::from(flags >> 4)));
                    input.extend(frame(0, flags & 0x09, stream, &padded));
                } else {
                    input.extend(frame(0, flags & 0x01, stream, &content));
                }
            }
            3 => input.extend(frame(3, 0, stream, &script.word().to_be_bytes())),
            4 => {
                let increment = script.word();
                let on = if flags & 1 == 0 { 0 } else { stream };
                input.extend(frame(8, 0, on, &increment.to_be_bytes()));
            }
            5 => {
                let mut setting = u16::from(flags % 8).to_be_bytes().to_vec();
                setting.extend_from_slice(&script.word().to_be_bytes());
                input.extend(frame(4, 0, 0, &setting));
            }
            6 => input.extend(frame(6, flags & 1, 0, &[pick; 8])),
            7 => {
                let mut priority = script.word().to_be_bytes().to_vec();
                priority.push(flags);
                input.extend(frame(2, 0, stream, &priority));
            }
            8 => {
                let block = script.bytes().to_vec();
                input.extend(frame(9, flags & 0x04, stream, &block));
            }
            9 => {
                let mut away = script.word().to_be_bytes().to_vec();
                away.extend_from_slice(&script.word().to_be_bytes());
                input.extend(frame(7, 0, 0, &away));
            }
            10 => {
                let payload = script.bytes().to_vec();
                input.extend(frame(pick, flags, script.word(), &payload));
            }
            11 => server.next_span(),
            12 => {
                if let Some((id, _)) = streams.get(&stream) {
                    let id = *id;
                    match flags % 5 {
                        0 => {
                            let content = if flags & 0x10 == 0 {
                                Content::Empty
                            } else {
                                Content::Streamed
                            };
                            if server.respond(id, &answer, content).is_ok() {
                                answered.insert(stream);
                            }
                        }
                        1 => {
                            let content = script.bytes().to_vec();
                            let sent = server.send(id, &content, flags & 0x10 != 0);
                            if let Ok(sent) = sent {
                                assert!(sent <= content.len());
                            }
                        }
                        2 => {
                            let _ = server.finish(id, &Fields::default());
                        }
                        3 => server.reset(id, ErrorCode::CANCEL),
                        _ => server.abandon(id),
                    }
                }
            }
            _ => {
                if let Some((id, _)) = streams.get(&stream) {
                    let id = *id;
                    server.consume(id, usize::from(flags) * 16);
                }
            }
        }
        // The input, given in pieces, and the events after each.
        let mut rest = &input[..];
        while !rest.is_empty() && !ended {
            let taken = server.receive(&rest[..piece.min(rest.len())]);
            assert!(taken <= LIMITS.frame as usize + 9);
            given.extend_from_slice(&rest[..taken]);
            rest = &rest[taken..];
            while let Some(event) = server.event() {
                assert!(!ended, "an event after the end");
                match event {
                    Event::Head { stream, end, .. } => {
                        let known = &mut streams
                            .entry(stream.value())
                            .or_insert((stream, Known::default()))
                            .1;
                        assert!(!known.head, "a second head on {stream}");
                        known.head = true;
                        known.over = end;
                    }
                    Event::Data { stream, data, end } => {
                        let known = streams.get_mut(&stream.value()).map(|(_, known)| known);
                        let known = known
                            .unwrap_or_else(|| panic!("content on {stream}, which has no head"));
                        assert!(known.head && !known.over, "content on {stream}, not open");
                        known.over = end;
                        let length = data.len();
                        server.consume(stream, length);
                    }
                    Event::Trailers { stream, .. } => {
                        let known = streams.get_mut(&stream.value()).map(|(_, known)| known);
                        let known = known
                            .unwrap_or_else(|| panic!("trailers on {stream}, which has no head"));
                        assert!(known.head && !known.over, "trailers on {stream}, not open");
                        known.over = true;
                    }
                    Event::Reset { stream, .. } => {
                        if let Some((_, known)) = streams.get_mut(&stream.value()) {
                            known.over = true;
                        }
                    }
                    Event::Malformed { stream, .. } => {
                        // A request handed out to be answered, or trailers
                        // whose stream is reset: no content comes after it.
                        let known = &mut streams
                            .entry(stream.value())
                            .or_insert((stream, Known::default()))
                            .1;
                        known.head = true;
                        known.over = true;
                    }
                    Event::Interim { .. } => panic!("an interim response at a server"),
                    Event::Ended(_) => ended = true,
                    Event::Window { .. } | Event::GoAway { .. } => {}
                }
            }
            if taken == 0 {
                break;
            }
        }
        input = rest.to_vec();
        assert!(server.held() <= LIMITS.streams as usize);
        for (id, _) in streams.values() {
            assert!(server.capacity(*id) < (1 << 31));
        }
        let footprint = server.footprint();
        assert!(
            footprint.streams <= LIMITS.streams as usize,
            "{footprint:?}"
        );
        assert!(
            footprint.resets <= (LIMITS.streams as usize * 2).max(50),
            "{footprint:?}"
        );
        assert!(
            footprint.input <= LIMITS.frame as usize + 9,
            "{footprint:?}"
        );
        server.transmit(&mut written);
        assert_eq!(server.footprint().output, 0);
    }
    // Whole frames, after the server's; what its WINDOW_UPDATE frames
    // grant, stream by stream (0 the connection).
    let mut granted: BTreeMap<u32, u64> = BTreeMap::new();
    let mut rest = &written[..];
    while rest.len() >= 9 {
        let length =
            (usize::from(rest[0]) << 16) | (usize::from(rest[1]) << 8) | usize::from(rest[2]);
        assert!(rest.len() >= 9 + length, "a frame cut short");
        if rest[3] == 8 && length == 4 {
            *granted.entry(word(&rest[5..9])).or_default() += u64::from(word(&rest[9..13]));
        }
        rest = &rest[9 + length..];
    }
    assert!(rest.is_empty(), "bytes after the last frame");
    // What DATA the server took, stream by stream, padding and all.
    let mut taken: BTreeMap<u32, u64> = BTreeMap::new();
    let mut rest = given.get(PREFACE.len()..).unwrap_or_default();
    while rest.len() >= 9 {
        let length =
            (usize::from(rest[0]) << 16) | (usize::from(rest[1]) << 8) | usize::from(rest[2]);
        if rest.len() < 9 + length {
            break;
        }
        if rest[3] == 0 {
            let length = u64::try_from(length).unwrap_or(u64::MAX);
            *taken.entry(word(&rest[5..9])).or_default() += length;
            *taken.entry(0).or_default() += length;
        }
        rest = &rest[9 + length..];
    }
    let raise = u64::from(LIMITS.connection_window.saturating_sub(65_535));
    for (&stream, &increments) in &granted {
        let allowed =
            taken.get(&stream).copied().unwrap_or(0) + if stream == 0 { raise } else { 0 };
        assert!(
            increments <= allowed,
            "stream {stream} granted {increments}, past the {allowed} it took"
        );
    }
}

/// A frame's 31-bit word at the front of `bytes`, its reserved bit
/// cleared.
fn word(bytes: &[u8]) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[..4]);
    u32::from_be_bytes(word) & 0x7fff_ffff
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
