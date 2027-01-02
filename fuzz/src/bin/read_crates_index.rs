// SPDX-License-Identifier: Apache-2.0

//! A crate's entries in crates.io's sparse index, as the upstream watch
//! reads them for the releases after the one a crate follows or a lock
//! pins (`atomos_watch::feeds::index`; roadmap M24.9; decision 0200 as
//! amended 2026-12-30; §7: every parser boundary).
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! is an entry for each line that is not blank, no more; each a release's
//! version and checksum as the line wrote them. Seeds are entries as the
//! index serves them: with a day of publication, without one, yanked, and
//! one of another crate.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(entries) = atomos_watch::feeds::index("lib", data) else {
        return;
    };
    let lines = data
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
        .count();
    assert!(
        entries.len() <= lines,
        "more entries answered than lines read"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
