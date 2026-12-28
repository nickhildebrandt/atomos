// SPDX-License-Identifier: Apache-2.0

//! What goes over the keyring's socket of things to keep, as
//! `atomos-keyring` reads it (§7: every parser boundary; Q-016, Q-128):
//! a unit's request -- an entry's name of at most the vault's `LONGEST_NAME` bytes, a
//! line break and the secret, at most `MOST` bytes -- and the keyring's
//! answer, `kept` or `refused: ` and why. The same bytes are read as both.
//!
//! What reads is written again and reads back as itself; a request is its
//! input byte for byte, and an answer reads as one of the two whatever the
//! text.
//!
//! Checksums: none.

use atomos_keyring::keep::{Answer, MOST, Request};
use atomos_vault::LONGEST_NAME;

/// One run: the input read as a request, and as an answer's text.
fn exercise(data: &[u8]) {
    if let Ok(request) = Request::read(data) {
        assert!(request.entry.len() <= LONGEST_NAME && request.secret.len() <= MOST);
        let mut written = Vec::new();
        request
            .write(&mut written)
            .expect("a name read holds no line break");
        assert_eq!(written, data);
        assert_eq!(Request::read(&written), Ok(request));
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let answer = Answer::of(text);
    assert_eq!(Answer::of(&answer.written()), answer);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
