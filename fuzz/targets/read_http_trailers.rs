// SPDX-License-Identifier: Apache-2.0

//! A trailer section (§7: every parser boundary; decision 0395): the
//! fields after a chunked content's last chunk, read by the one reader of
//! a content -- each line ended by a carriage return and a line feed, none
//! folded, none a field that frames, routes or rules the connection, the
//! section bounded -- as a server reads a request's and a client an
//! answer's. The input is the section, after a last chunk; its first byte
//! says where it is cut in two. Each reading ends in fields, a refusal, or
//! a wait for more, never a panic; the bytes read in two pieces read as the
//! same as read whole; and fields read, written again after a last chunk,
//! read back as the same.

use atomos_http::{Decoder, Delimitation, Encoder, Fields, Framing, Limits, MessageLimits};

/// What the reader is held to: the standard head for the trailers' count,
/// a section of a KiB.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// What a reading came to: the trailers where the section ended, whether
/// it was refused, and how many bytes were taken -- none said of a refused
/// one, whose last reading takes back what it took before refusing (a
/// reading that refuses says no count), so that the bytes cut where the
/// last chunk's line is taken and those read whole refuse alike.
type Reading = (Option<Fields>, bool, usize);

/// The section `pieces` hold after a last chunk, read as a driver reads
/// it under `limits`.
fn read(pieces: &[&[u8]], limits: MessageLimits) -> Reading {
    let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), limits);
    let mut held = b"0\r\n".to_vec();
    let mut taken = 0;
    for piece in pieces {
        held.extend_from_slice(piece);
        loop {
            match decoder.read(&held) {
                Err(_) => return (None, true, 0),
                Ok(piece) => {
                    assert!(piece.content.is_empty() && piece.taken <= held.len());
                    held.drain(..piece.taken);
                    taken += piece.taken;
                    if piece.taken == 0 || decoder.ended() {
                        break;
                    }
                }
            }
        }
    }
    (
        decoder.ended().then(|| decoder.trailers().clone()),
        false,
        taken,
    )
}

/// One run: the section read whole and cut, and fields read written again.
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
    if let (Some(trailers), _, _) = whole {
        let mut out = Vec::new();
        assert!(
            Encoder::new(Framing::Chunked)
                .finish(&trailers, &mut out)
                .is_ok()
        );
        // A field is written with a space after its colon, so trailers
        // read at their limit are written past it: read back within what
        // was written.
        let within = MessageLimits {
            trailers: out.len(),
            ..LIMITS
        };
        assert_eq!(
            read(&[&out[3..]], within),
            (Some(trailers), false, out.len())
        );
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
        eprintln!("read_http_trailers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
