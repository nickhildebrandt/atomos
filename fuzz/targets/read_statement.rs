// SPDX-License-Identifier: Apache-2.0

//! A statement of the one form every atomos ledger keeps (decision 0349,
//! §7: every parser boundary), as a replica receives it from whoever
//! serves the ledger: its lines, its signatures, and a digest as an entry
//! names another by. Whatever the bytes are, each reader refuses them or
//! reads them -- never a crash -- what it read is the bytes written in
//! their one way, written again reads back to the same statement, and
//! checking its signatures refuses or holds.

use atomos_statement::{Digest, read};

/// One run: read the input as a signed statement and as a digest.
fn exercise(data: &[u8]) {
    if let Ok(signed) = read(data) {
        assert_eq!(signed.bytes(), data, "read only as written in its one way");
        let again = read(&signed.bytes()).expect("what was read, written again, reads");
        assert_eq!(again.statement(), signed.statement());
        assert_eq!(again.statement().digest(), signed.statement().digest());
        assert_eq!(again.bytes(), signed.bytes());
        assert!(!signed.signatures().is_empty());
        let _ = signed.signers();
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(digest) = text.parse::<Digest>()
    {
        assert_eq!(digest.to_string(), text);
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
        eprintln!("read_statement: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
