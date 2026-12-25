// SPDX-License-Identifier: Apache-2.0

//! The release index and its timestamp as a reader fetches them (decision
//! 0300, roadmap M24.7; §7: every parser boundary): the text of either
//! note, from whoever serves the line. Whatever the bytes are, each reader
//! refuses them or reads them -- never a crash -- and what it read, written
//! again, is the very text it was read from: each has one writing. An
//! index read holds a recipe at least, and its date is one of its
//! recipes' moments.
//!
//! Checksums: none.

use atomos_release_index::{index, timestamp};

/// One run: read the input as an index and as a timestamp.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(read) = index::read(text) {
        assert_eq!(read.text(), text);
        assert!(
            read.recipes()
                .values()
                .any(|entry| entry.released == read.date())
        );
    }
    if let Ok(read) = timestamp::read(text) {
        assert_eq!(read.text(), text);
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
        eprintln!("read_release_index: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
