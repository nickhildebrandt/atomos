// SPDX-License-Identifier: Apache-2.0

//! The reflector's table as the reflector reads it at its start (§7: every
//! parser boundary; decision 0284): JSON of the build's, held together --
//! the search port, each network's name and prefix, each pair's networks
//! and reach. The reading ends in a table or an error; a table read,
//! written again by the build's writer, reads back as itself and is written
//! as the same text again.
//!
//! Checksums: none.

use atomos_reflect::table;

/// One run: the bytes as the table's file.
fn exercise(data: &[u8]) {
    let Ok(read) = table::read(data) else {
        return;
    };
    let written = read.json();
    let again = match table::read(written.as_bytes()) {
        Ok(again) => again,
        Err(error) => panic!(
            "a table read, written again, is refused: {}",
            atomos_error::said(&error)
        ),
    };
    assert_eq!(
        again, read,
        "a table read, written again, reads back as itself"
    );
    assert_eq!(again.json(), written, "and is written as the same text");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
