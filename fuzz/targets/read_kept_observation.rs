// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-2. Technique: syntax, property. Oracle: relation.
//! The moment the health watch keeps in its runtime directory over a
//! restart of its unit (roadmap M7.16), read back as it starts: a file
//! anybody who is given the watch's uid could have written. Whatever the
//! text is, the reader refuses it or reads a moment that, kept again and
//! read back, is the moment it read, never a crash.

use atomos_node_health::kept;

/// One run: read the text as a kept moment, and hold what is read to the
/// text it is kept as.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Some(observed) = kept::read(&text) {
        assert_eq!(kept::read(&kept::text(&observed)), Some(observed));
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
        eprintln!("read_kept_observation: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
