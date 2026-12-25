// SPDX-License-Identifier: Apache-2.0

//! A RAR archive, as the Archive Manager reads one (§7: every parser
//! boundary): every header of RAR 4 or RAR 5 read and held to its CRC, then
//! every entry's data decoded -- stored, LZSS, PPMd, their filters, a solid
//! stream -- in the archive's order and again backwards, which starts each
//! solid stream over. The reader answers or refuses, never panics, and
//! stops: an entry's data is its stated size, and decoded twice it is the
//! same bytes.
//!
//! Checksums: the CRC of every RAR 4 header, the low half of its CRC32, and
//! the CRC32 of every RAR 5 header; the CRC32 of each entry's data where
//! its header stores one; the check byte of each RAR 5 compressed block's
//! header and of each RAR 4 filter program. A RAR 5 entry's BLAKE2sp
//! digest is carried, never checked.

use std::io::Cursor;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::rar;

fn exercise(data: &[u8]) {
    // A decoder's memory and an entry's data bounded, so that a run stays
    // a run: a bomb the ratio lets through is a test's, not the fuzzer's.
    let limits = Limits {
        entry_bytes: 1 << 20,
        expanded_bytes: 1 << 22,
        ratio: u64::MAX,
        memory: 16 << 20,
        ..Limits::default()
    };
    let Ok(mut archive) = rar::read(Cursor::new(data), &limits) else {
        return;
    };
    let count = archive.entries().len();
    let mut first = Vec::with_capacity(count);
    for index in 0..count {
        let mut data = Vec::new();
        let extracted = archive.extract(index, &mut data);
        if let Ok(length) = extracted {
            let entry = &archive.entries()[index];
            assert!(entry.is_file(), "only a file has data");
            assert_eq!(length, entry.size, "the data is its stated size");
            assert_eq!(data.len() as u64, length, "every byte said is written");
        }
        first.push(extracted.ok().map(|_| data));
    }
    for index in (0..count).rev() {
        if let Some(expected) = &first[index] {
            let mut again = Vec::new();
            assert!(
                archive.extract(index, &mut again).is_ok(),
                "decoded once, decoded again"
            );
            assert_eq!(&again, expected, "the same bytes the second time");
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
        eprintln!("read_rar: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
