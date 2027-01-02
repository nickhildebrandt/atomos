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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
