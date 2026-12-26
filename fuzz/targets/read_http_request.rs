// SPDX-License-Identifier: Apache-2.0

//! A server's side of HTTP/1.1 (§7: every parser boundary; decision 0395):
//! the bytes a client sends, read by the server's machine as requests one
//! after the other -- each head, each content, pipelined -- as every
//! server of atomos reads them. The input's first byte says where the rest
//! is cut in two, as a client's bytes come in two reads. Each reading ends
//! in a request, a refusal, or a wait for more, never a panic; a reading
//! takes no more bytes than were given, and content lies within the bytes
//! taken; the bytes read in two pieces read as the same requests, the same
//! content and the same end as read whole; and a request read writes a
//! head that reads back as itself.

use atomos_http::server::{After, Heard, Next, Receiving, Responded};
use atomos_http::{Framing, Head, Limits, MessageLimits, Request, Response, Scheme, StatusLine};

/// What the server is held to: the standard head, small contents.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// What the server made of a client's bytes: each request's head and
/// content, and how it ended -- a refusal's status, or 0 where the bytes
/// ran out.
type Reading = (Vec<(Request, Vec<u8>)>, u16);

/// The requests `pieces` hold, read as a server reads them, its answers
/// written as it would; the bytes are kept and read on as a driver keeps
/// them.
fn served(pieces: &[&[u8]]) -> Reading {
    let mut held: Vec<u8> = Vec::new();
    let mut pieces = pieces.iter();
    let mut requests = Vec::new();
    let mut receiving = Receiving::new(LIMITS, Scheme::Https);
    let mut out = Vec::new();
    let mut more = |held: &mut Vec<u8>| match pieces.next() {
        Some(piece) => {
            held.extend_from_slice(piece);
            true
        }
        None => false,
    };
    loop {
        let arrival = match receiving.read(&held) {
            Err(refused) => {
                assert!(refused.answer().starts_with(b"HTTP/1.1 "));
                return (requests, refused.status());
            }
            Ok(Heard::Waiting(waiting)) => {
                if !more(&mut held) {
                    return (requests, 0);
                }
                receiving = waiting;
                continue;
            }
            Ok(Heard::Arrived(arrival)) => arrival,
        };
        assert!(arrival.taken <= held.len());
        let head = arrival.request.head().clone();
        let written = head.written();
        let again = Request::read(
            &written,
            &Limits {
                line: written.len(),
                head: written.len(),
                ..Limits::STANDARD
            },
        );
        assert!(
            matches!(&again, Ok(Some(whole)) if whole.head == head && whole.length == written.len())
        );
        held.drain(..arrival.taken);
        let mut content = Vec::new();
        let answer = match arrival.next {
            Next::Answer(answer) => answer,
            Next::Expecting(expecting) => {
                let mut reading = expecting.go_on(&mut out);
                loop {
                    let piece = match reading.read(&held) {
                        Ok(piece) => piece,
                        Err(refused) => return (requests, refused.status()),
                    };
                    assert!(piece.content.end <= piece.taken && piece.taken <= held.len());
                    content.extend_from_slice(&held[piece.content.clone()]);
                    held.drain(..piece.taken);
                    if reading.ended() {
                        break reading.answer();
                    }
                    if piece.taken == 0 && !more(&mut held) {
                        return (requests, 0);
                    }
                }
            }
            Next::Content(mut reading) => loop {
                let piece = match reading.read(&held) {
                    Ok(piece) => piece,
                    Err(refused) => return (requests, refused.status()),
                };
                assert!(piece.content.end <= piece.taken && piece.taken <= held.len());
                content.extend_from_slice(&held[piece.content.clone()]);
                held.drain(..piece.taken);
                if reading.ended() {
                    break reading.answer();
                }
                if piece.taken == 0 && !more(&mut held) {
                    return (requests, 0);
                }
            },
        };
        requests.push((head, content));
        let Ok(line) = StatusLine::new(200) else {
            unreachable!("200 is a status from 100 to 599");
        };
        let done = match answer.respond(&Response::new(line), Framing::Empty, &mut out) {
            Ok(Responded::Done(done)) => done,
            Ok(Responded::Sending(_)) => unreachable!("an empty answer has no content to send"),
            Err(_) => unreachable!("a status of 200 with no fields is an answer"),
        };
        match done.next() {
            After::Next(next) => receiving = next,
            After::Close(_) | After::Discarding(_) => return (requests, 0),
        }
    }
}

/// One run: the bytes read whole, and cut where the first byte says.
fn exercise(data: &[u8]) {
    let Some((&cut, bytes)) = data.split_first() else {
        return;
    };
    let at = usize::from(cut).min(bytes.len());
    let whole = served(&[bytes]);
    let cut = served(&[&bytes[..at], &bytes[at..]]);
    assert_eq!(whole, cut, "cut at {at}");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_http_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
