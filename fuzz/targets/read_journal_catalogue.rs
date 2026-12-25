// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-712. Technique: property. Oracle: invariant.
//! A catalogue file of the journal's, as the build reads every one an image
//! carries to make the journal's catalogue from it (§7: every parser
//! boundary; roadmap M15.102), as systemd's `catalog_import_file` reads it.
//! Whatever the text holds -- lines that only look like an entry's first,
//! carriage returns, NULs, a language too short or too long -- the reading
//! ends in entries or in a message, never in a panic, and what it reads
//! holds: an entry has text, each line of it ended, and a language of two
//! to 31 bytes or none. Its seeds are systemd's own catalogue's first entries,
//! a file of every form the reader's rules name, and text before an entry.

/// One run: the input read as the catalogue file `systemd.de.catalog`, whose
/// name says its entries' language where they say none.
fn exercise(data: &[u8]) {
    match atomos_engine::image_caches::catalogue::read("systemd.de.catalog", data) {
        Ok(entries) => {
            for entry in entries {
                assert!(entry.text.ends_with(b"\n"));
                assert!((2..32).contains(&entry.language.len()));
            }
        }
        Err(error) => {
            let _ = error.to_string();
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
        eprintln!("read_journal_catalogue: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
