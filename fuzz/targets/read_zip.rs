// SPDX-License-Identifier: Apache-2.0

//! A ZIP archive, as the Archive Manager and the vulnerability scan read one
//! (§7: every parser boundary): its end, ZIP64's, its central directory and
//! each local header held to it, then every entry's data -- stored or
//! inflated, held to its size and CRC-32 -- as far as it goes: the reader
//! answers or refuses, never panics, and stops.
//!
//! Checksums: the CRC32 and the size of every entry's data, and the CRC32 of
//! a Unicode Path field's name.

use std::io::Cursor;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::zip;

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
        eprintln!("read_zip: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
