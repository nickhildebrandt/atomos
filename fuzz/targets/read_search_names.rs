// SPDX-License-Identifier: Apache-2.0

//! The central search's names index as it is kept between sessions, in
//! the person's cache (§7: every parser boundary): any bytes read into an
//! index or refused at their first fault -- never a panic -- and an index
//! read written again as the same bytes, read back, and searched.
//!
//! Checksums: none.

/// One run: the index read, written again, read back, and searched.
fn exercise(data: &[u8]) {
    use atomos_search::store;
    if let Ok(names) = store::read(data) {
        let written = store::written(&names);
        let again = store::read(&written).expect("an index written reads back");
        assert_eq!(store::written(&again), written);
        assert_eq!(again.len(), names.len());
        if let Some(pattern) = atomos_matching::Pattern::new("a") {
            for hit in names.search(&pattern, 8) {
                assert!(!hit.path.is_empty());
            }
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
        eprintln!("read_search_names: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
