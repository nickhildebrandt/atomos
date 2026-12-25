// SPDX-License-Identifier: Apache-2.0

//! The link's TLS handshake as its answering end reads a starter's CRYPTO
//! bytes (§7: every parser boundary; roadmap M4.189): what a
//! keyholder's Initial carries, down to OpenSSL's reading of a ClientHello
//! through atomos-openssl's QUIC callbacks, in pieces as long as the
//! input's first byte says. The handshake reads on or fails, and a failure
//! holds; it never completes, as no input made before the run's own key
//! exchange can carry its Finished; what it writes comes at its levels in
//! order across the run.

use std::sync::OnceLock;

use atomos_cryptography::quic::{ContactKey, Handshake, Link, Side};
use atomos_secret::SecretBox;

/// The link of a fixed contact key.
fn link() -> &'static Link {
    static LINK: OnceLock<Link> = OnceLock::new();
    LINK.get_or_init(|| {
        Link::new(&ContactKey::new(SecretBox::new(Box::new([0x5a; 32])))).expect("the link")
    })
}

/// One run: the bytes as what a starter sent, after the length of the
/// pieces it came in.
fn exercise(data: &[u8]) {
    let Some((&piece, bytes)) = data.split_first() else {
        return;
    };
    let mut server =
        Handshake::new(link(), Side::Server, b"parameters".to_vec()).expect("an answering end");
    let mut last = None;
    for chunk in bytes.chunks(usize::from(piece).max(1)) {
        let read = server.read(chunk);
        // A Finished is made from this run's own key exchange: bytes made
        // before it cannot complete the handshake.
        assert!(!server.is_complete(), "complete without a Finished");
        if let Err(failed) = read {
            let _ = failed.alert();
            let again = server.read(chunk);
            assert!(again.is_err(), "a failed handshake reads nothing more");
            break;
        }
        // Across the whole run: never a level below one written before.
        while let Some((level, _)) = server.outgoing() {
            assert!(last.is_none_or(|last| last <= level), "the levels in order");
            last = Some(level);
        }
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
        eprintln!("read_quic_handshake: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
