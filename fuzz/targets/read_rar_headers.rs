// SPDX-License-Identifier: Apache-2.0

//! A RAR archive's headers alone, as listing reads them (§7: every parser
//! boundary), both formats': the bytes read where they begin, after an
//! executable stub -- the self-extractor's search -- and from the middle
//! of a larger stream. Listed from the middle, an archive lists what it
//! lists from its start; behind a stub it is read or refused, never a
//! panic.
//!
//! Checksums: the CRC of every RAR 4 header, the low half of its CRC32, and
//! the CRC32 of every RAR 5 header.

use std::io::{Cursor, Seek as _, SeekFrom};

use atomos_archive_read::limits::Limits;
use atomos_archive_read::rar;

fn exercise(data: &[u8]) {
    let limits = Limits {
        entries: 10_000,
        ..Limits::default()
    };
    let Ok(archive) = rar::read(Cursor::new(data), &limits) else {
        return;
    };
    for entry in archive.entries() {
        assert!(
            entry.first_volume <= entry.last_volume,
            "its volumes in order"
        );
        assert!(
            entry.raw_name.len() <= limits.name_bytes,
            "its name within its bound"
        );
    }
    // After a stub at a sixteenth byte, the self-extractor's search.
    let mut stub = b"MZ".to_vec();
    stub.resize(0x30, 0x90);
    stub.extend_from_slice(data);
    let _ = rar::read(Cursor::new(stub), &limits);
    // From the middle of a larger stream: the same entries.
    let mut larger = Cursor::new([&[0xa5; 21][..], data].concat());
    if larger.seek(SeekFrom::Start(21)).is_err() {
        return;
    }
    let Ok(middle) = rar::read(larger, &limits) else {
        panic!("an archive read at its start is read from the middle");
    };
    assert_eq!(
        middle.entries(),
        archive.entries(),
        "the same entries from the middle"
    );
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
        eprintln!("read_rar_headers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
