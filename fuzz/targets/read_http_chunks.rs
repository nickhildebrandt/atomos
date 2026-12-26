// SPDX-License-Identifier: Apache-2.0

//! A content in chunks (§7: every parser boundary; decision 0395): each
//! chunk's size, its extensions, its data and its line's end, the last
//! chunk and the trailer section after it, read by the one reader of a
//! content as a server reads a request's and a client an answer's. The
//! input's first byte says where the rest is cut in two. Each reading ends
//! in a content, a refusal, or a wait for more, never a panic; a reading
//! takes no more bytes than were given, and content lies within them; the
//! bytes read in two pieces read as the same content, trailers and end as
//! read whole; and a content read whole, written again in chunks of its
//! own with its trailers, reads back as the same.

use atomos_http::{Decoder, Delimitation, Encoder, Fields, Framing, Limits, MessageLimits};

/// What the reader is held to: the standard head for the trailers' count,
/// small contents.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// What a reading came to: the content, the trailers, whether it ended,
/// whether it was refused, and how many bytes it took -- none said of a
/// refused one, whose last reading takes back what it took before refusing
/// (a reading that refuses says no count), so that the bytes cut after a
/// line it took and those read whole refuse alike.
type Reading = (Vec<u8>, Fields, bool, bool, usize);

/// The content `pieces` hold, in chunks, read as a driver reads it under
/// `limits`.
fn read(pieces: &[&[u8]], limits: MessageLimits) -> Reading {
    let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), limits);
    let mut held: Vec<u8> = Vec::new();
    let mut content = Vec::new();
    let mut taken = 0;
    for piece in pieces {
        held.extend_from_slice(piece);
        loop {
            match decoder.read(&held) {
                Err(_) => return (content, Fields::default(), false, true, 0),
                Ok(piece) => {
                    assert!(piece.content.end <= piece.taken && piece.taken <= held.len());
                    content.extend_from_slice(&held[piece.content.clone()]);
                    held.drain(..piece.taken);
                    taken += piece.taken;
                    if piece.taken == 0 || decoder.ended() {
                        break;
                    }
                }
            }
        }
        if decoder.ended() {
            break;
        }
    }
    let ended = decoder.ended();
    (content, decoder.trailers().clone(), ended, false, taken)
}

/// One run: the bytes read whole and cut where the first byte says, and a
/// content read whole written again.
fn exercise(data: &[u8]) {
    let Some((&cut, bytes)) = data.split_first() else {
        return;
    };
    let at = usize::from(cut).min(bytes.len());
    let whole = read(&[bytes], LIMITS);
    assert_eq!(
        whole,
        read(&[&bytes[..at], &bytes[at..]], LIMITS),
        "cut at {at}"
    );
    let (content, trailers, ended, _, _) = whole;
    if ended {
        let mut out = Vec::new();
        let mut encoder = Encoder::new(Framing::Chunked);
        for chunk in content.chunks(usize::from(cut).max(1)) {
            assert!(encoder.write(chunk, &mut out).is_ok());
        }
        assert!(encoder.finish(&trailers, &mut out).is_ok());
        // A field is written with a space after its colon, so trailers
        // read at their limit are written past it: read back within what
        // was written.
        let within = MessageLimits {
            trailers: out.len(),
            ..LIMITS
        };
        let (again, kept, ended, refused, taken) = read(&[&out], within);
        assert!(ended && !refused && taken == out.len());
        assert_eq!((again, kept), (content, trailers));
    }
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
        eprintln!("read_http_chunks: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
