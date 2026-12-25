// SPDX-License-Identifier: Apache-2.0

//! A person's access history (§7: every parser boundary; decision 0274),
//! which the permission service keeps beside the person's table and reads
//! at its start: the uses of the last seven days, oldest first.
//!
//! What reads is its one text: written again, it is the input byte for
//! byte, and reads back as itself.
//!
//! Checksums: none.

use atomos_permissions::history::History;

/// One run: read the input as a history.
fn exercise(data: &[u8]) {
    let Ok(history) = History::read(data) else {
        return;
    };
    let written = history.written();
    assert_eq!(written.as_bytes(), data);
    assert_eq!(History::read(written.as_bytes()), Ok(history));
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
        eprintln!("read_permissions_history: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
