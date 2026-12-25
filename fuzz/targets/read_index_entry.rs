// SPDX-License-Identifier: Apache-2.0

//! A crate's index entry as cargo caches it beneath a registry's `.cache`,
//! as the CI reads it to judge whether the advisory snapshot keeps a
//! version adopted code follows -- for the deps stage's yanked check, the
//! snapshot's check given a checkout and its refresh (§7: every parser
//! boundary; `atomos_ci::snapshot::index::read`).
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! is the set of versions the entry holds, each a number that is no empty
//! text and holds no NUL, and only for an entry of cargo's layout: its
//! first byte the layout's. An entry written again in that layout from the
//! versions answered reads back as the same versions. The seeds are an
//! entry of three versions as cargo writes one, one of none, one of another
//! layout, and one cut short in its record.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(versions) = atomos_ci::snapshot::index::read(data) else {
        return;
    };
    assert_eq!(
        data.first(),
        Some(&atomos_ci::snapshot::index::LAYOUT),
        "an entry of another layout read"
    );
    let mut again = vec![atomos_ci::snapshot::index::LAYOUT, 2, 0, 0, 0, 0];
    for version in &versions {
        assert!(
            !version.is_empty() && !version.contains('\0'),
            "a version that is no number"
        );
        again.extend_from_slice(version.as_bytes());
        again.extend_from_slice(b"\0{}\0");
    }
    assert_eq!(
        atomos_ci::snapshot::index::read(&again).as_ref(),
        Ok(&versions),
        "the versions answered, written again, read as others"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_index_entry: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
