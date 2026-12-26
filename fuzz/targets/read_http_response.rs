// SPDX-License-Identifier: Apache-2.0

//! A client's side of HTTP/1.1 (§7: every parser boundary; decision 0395):
//! the bytes a server answers with, read by the client's machine -- the
//! interim answers passed over, the final head, its content by its framing
//! or to the close -- as every client of atomos reads them. The input's
//! first byte says what was asked -- `GET`, `HEAD`, `POST` or `CONNECT`,
//! with an offer to switch or without -- and where the rest is cut in two,
//! as an answer comes in two reads. Each reading ends in an answer, a
//! refusal, or a wait for more, never a panic; a reading takes no more
//! bytes than were given, content lies within the bytes taken; and the
//! bytes read in two pieces read as the same answer, the same content and
//! the same end as read whole.

use atomos_http::client::{Downloaded, Heard, Idle, Sent};
use atomos_http::{Framing, Limits, MessageLimits, Request, RequestLine};

/// What the client is held to: the standard head, small contents.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// How a reading ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The answer was read, and its content to its end.
    Answered,
    /// A `101`: what followed is the new protocol's.
    Switched,
    /// The bytes ran out, the content read to the close where it is.
    Closed(bool),
    /// The answer was refused.
    Refused,
}

/// What the client made of a server's bytes: the final status, the
/// content, and the end.
type Reading = (Option<u16>, Vec<u8>, End);

/// The answer `pieces` hold to a request by `method`, offering to switch
/// where `upgrade` says, read as a client reads it.
fn answered(method: &str, upgrade: bool, pieces: &[&[u8]]) -> Reading {
    let Ok(request) =
        RequestLine::new(method, "/").and_then(|line| Request::new(line).with("Host", "a.test"))
    else {
        unreachable!("the request is of the grammar");
    };
    let framing = if method == "POST" {
        Framing::Length(0)
    } else {
        Framing::Empty
    };
    let Ok(requesting) = Idle::new(LIMITS).request(request, framing) else {
        unreachable!("the request holds none of the machine's own fields");
    };
    let requesting = if upgrade {
        let Ok(offering) = requesting.upgrading("websocket") else {
            unreachable!("websocket is a field value");
        };
        offering
    } else {
        requesting
    };
    let mut out = Vec::new();
    let Sent::Receiving(mut receiving) = requesting.send(&mut out) else {
        unreachable!("a request without content waits for its answer at once");
    };
    let mut held: Vec<u8> = Vec::new();
    let mut pieces = pieces.iter();
    let mut more = |held: &mut Vec<u8>| match pieces.next() {
        Some(piece) => {
            held.extend_from_slice(piece);
            true
        }
        None => false,
    };
    let (status, next) = loop {
        match receiving.read(&held) {
            Err(_) => return (None, Vec::new(), End::Refused),
            Ok(Heard::Waiting {
                receiving: waiting,
                taken,
            }) => {
                assert!(taken <= held.len());
                held.drain(..taken);
                if taken == 0 && !more(&mut held) {
                    return (None, Vec::new(), End::Closed(false));
                }
                receiving = waiting;
            }
            Ok(Heard::Switched { response, taken }) => {
                assert!(upgrade && response.status() == 101 && taken <= held.len());
                return (Some(101), Vec::new(), End::Switched);
            }
            Ok(Heard::Final {
                response,
                taken,
                next,
            }) => {
                assert!(response.status() >= 200 && taken <= held.len());
                held.drain(..taken);
                break (response.status(), next);
            }
        }
    };
    let mut downloading = match next {
        Downloaded::Done(_) => return (Some(status), Vec::new(), End::Answered),
        Downloaded::Content(downloading) => downloading,
    };
    let mut content = Vec::new();
    loop {
        let Ok(piece) = downloading.read(&held) else {
            return (Some(status), content, End::Refused);
        };
        assert!(piece.content.end <= piece.taken && piece.taken <= held.len());
        content.extend_from_slice(&held[piece.content.clone()]);
        held.drain(..piece.taken);
        if downloading.ended() {
            return (Some(status), content, End::Answered);
        }
        if piece.taken == 0 && !more(&mut held) {
            return (
                Some(status),
                content,
                End::Closed(downloading.close().is_ok()),
            );
        }
    }
}

/// One run: the first byte says what was asked and where the rest is cut.
fn exercise(data: &[u8]) {
    let Some((&asked, bytes)) = data.split_first() else {
        return;
    };
    let method = ["GET", "HEAD", "POST", "CONNECT"][usize::from(asked & 3)];
    let upgrade = asked & 4 != 0;
    let at = usize::from(asked >> 3).min(bytes.len());
    let whole = answered(method, upgrade, &[bytes]);
    let cut = answered(method, upgrade, &[&bytes[..at], &bytes[at..]]);
    assert_eq!(whole, cut, "{method}, cut at {at}");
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
        eprintln!("read_http_response: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
