// SPDX-License-Identifier: Apache-2.0

//! A ZIP archive, as the Archive Manager and the vulnerability scan read one
//! (§7: every parser boundary): its end, ZIP64's, its central directory and
//! each local header held to it, then every entry's data -- stored or
//! inflated, held to its size and CRC-32 -- as far as it goes: the reader
//! answers or refuses, never panics, and stops.

use std::io::Cursor;

use atomos_archive::limits::Limits;
use atomos_archive::zip;

fn exercise(data: &[u8]) {
    // An entry's data bounded, so that a run stays a run: a bomb the ratio
    // lets through is a test's, not the fuzzer's.
    let limits = Limits {
        entry_bytes: 1 << 20,
        expanded_bytes: 1 << 22,
        ..Limits::default()
    };
    let mut archive = Cursor::new(data);
    if let Ok(read) = zip::read(&mut archive, &limits) {
        for entry in &read.entries {
            let _ = entry.contents(&mut archive);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
