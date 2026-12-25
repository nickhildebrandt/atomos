// SPDX-License-Identifier: Apache-2.0

//! A log's checkpoint as a reader fetches it (decision 0307, §7: every
//! parser boundary): a C2SP signed note from whoever serves the log, its
//! text as a checkpoint, and the same text as a verifier key a reader is
//! configured with. Whatever the bytes are, each reader refuses them or
//! reads them -- never a crash -- and what it read, written again, is the
//! very text it was read from: signed-note and tlog-checkpoint have one
//! writing of each.
//!
//! Checksums: the first four bytes of the SHA-256 of a verifier key's name,
//! type and key, which `key::read` holds to the identifier written.

use atomos_ledger::{checkpoint, key, note};

/// One run: read the input as a note, a checkpoint and a verifier key.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(read) = note::read(text) {
        assert_eq!(read.write(), text);
        assert!(!read.signatures.is_empty());
        if let Ok(checkpoint) = checkpoint::read(&read.text) {
            assert_eq!(checkpoint.text(), read.text);
        }
    }
    if let Ok(checkpoint) = checkpoint::read(text) {
        assert_eq!(checkpoint.text(), text);
    }
    if let Ok(verifier) = key::read(text) {
        assert_eq!(verifier.write(), text);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_ledger_checkpoint: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
