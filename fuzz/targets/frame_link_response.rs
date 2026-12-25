// SPDX-License-Identifier: Apache-2.0

//! Where a response a scanner sends over IPP over USB ends (decision 0305,
//! roadmap M22.95): the bytes of an interface, as `atomos-https`'s link
//! transport follows them -- stray bytes before the status line passed
//! over, the head held until whole and read by `ureq`'s own reader, the
//! body to its length or its last chunk, what follows its end passed over.
//! The device writes every byte of them, in transfers of any length. The
//! same follower judges a response over TLS whose connection ended without
//! TLS's closure (RFC 9112 section 9.8, `atomos-https`'s `closure`).
//!
//! Checksums: none.

use atomos_https::framing::Framing;

/// One run: the first byte says whether the request was a `HEAD` (its
/// lowest bit) and how long each transfer is (the rest of it, plus one);
/// the rest is the interface's bytes. Taken in those transfers, the
/// response is what it is taken whole: the same bytes handed on, the same
/// end or the same refusal, the same judgement of a close without TLS's
/// closure; none is handed on after its end, and a response that ended is
/// complete by its framing.
fn exercise(data: &[u8]) {
    let Some((&first, bytes)) = data.split_first() else {
        return;
    };
    let head_request = first & 1 == 1;
    let transfer = usize::from(first >> 1) + 1;

    let mut whole = Framing::new(head_request);
    let mut handed_whole = Vec::new();
    let taken_whole = whole.take(bytes, &mut handed_whole);

    let mut pieces = Framing::new(head_request);
    let mut handed = Vec::new();
    let mut taken = Ok(());
    for piece in bytes.chunks(transfer) {
        let before = handed.len();
        let ended = pieces.ended();
        taken = pieces.take(piece, &mut handed);
        if ended {
            assert_eq!(handed.len(), before, "nothing after the end");
        }
        if taken.is_err() {
            break;
        }
    }
    assert_eq!(taken, taken_whole);
    if taken_whole.is_ok() {
        assert_eq!(handed, handed_whole);
        assert_eq!(pieces.ended(), whole.ended());
        assert_eq!(pieces.certain(), whole.certain());
        assert_eq!(
            pieces.complete_by_its_framing(),
            whole.complete_by_its_framing()
        );
        assert!(!whole.ended() || whole.complete_by_its_framing());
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
        eprintln!("frame_link_response: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
