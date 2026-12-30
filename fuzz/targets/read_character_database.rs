// SPDX-License-Identifier: Apache-2.0

//! A file of the Unicode Character Database, as the width table's generator
//! reads it (`atomos-conformance`, archreview R26-9): its version from its
//! header and each line's range and value, or a refusal -- never a panic --
//! and every range read inside the code points, first before last. Then the
//! input as each of the five files, and the table generated or refused, for
//! an input of at most `LINES` lines: each line marks its range in one fill,
//! and the table is a pass over every code point.
//!
//! Checksums: the SHA-256 Unicode publishes of each file, which `cargo
//! xtask unicode` checks before a line of it is used; the reader behind it
//! called directly, `read`.

/// The most lines an input is generated from: a bound on the work of one
/// run, so that AFL takes no run for a hang.
const LINES: usize = 64;

/// One run: the input read as a file, and as every file of a database.
fn exercise(data: &[u8]) {
    use atomos_conformance::character_database::{generated_under, read};
    let text = String::from_utf8_lossy(data);
    if let Ok(database) = read(&text) {
        assert!(!database.version.is_empty());
        for entry in &database.entries {
            assert!(entry.first <= entry.last && entry.last <= 0x10_ffff);
            assert!(!entry.value.is_empty());
        }
    }
    if text.lines().count() > LINES {
        return;
    }
    // Under any licence the tree says: the header is the one line it sets.
    if let Ok(table) = generated_under([&text, &text, &text, &text, &text], "Apache-2.0") {
        assert!(table.ends_with("];\n"));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
