// SPDX-License-Identifier: Apache-2.0

//! The release index and its timestamp as a reader fetches them (decision
//! 0300, roadmap M24.7; §7: every parser boundary): the text of either
//! note, from whoever serves the line. Whatever the bytes are, each reader
//! refuses them or reads them -- never a crash -- and what it read, written
//! again, is the very text it was read from: each has one writing. An
//! index read holds a recipe at least, and its date is one of its
//! recipes' moments, whatever packs it names (decision 0306).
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
