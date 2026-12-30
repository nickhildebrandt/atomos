// SPDX-License-Identifier: Apache-2.0

//! A file of the Unicode Character Database, as the tables' generator reads
//! it (`atomos-conformance`, archreview R26-9, roadmap M22.478): its version
//! from its header, each line's range and value and each default's
//! (`# @missing:`), or a refusal -- never a panic -- and every range read
//! inside the code points, first before last. Then the input as each of the
//! width table's five files, and split at `SEPARATOR` into the properties'
//! twenty -- the parts taken in turn, again from the first when they are
//! fewer -- and each table generated or refused, for an input of at most
//! `LINES` lines: each line marks its range in one fill, and a table is a
//! pass over every code point for each property. A seed of the corpus is a
//! whole small database, so that the properties' table is generated, not
//! only refused. The database's files are those a change of the
//! repository brings in.
//!
//! Checksums: the SHA-256 Unicode publishes of each file, which `cargo
//! xtask build unicode` checks before a line of it is used; the reader behind it
//! called directly, `read`.

/// The most lines an input is generated from: a bound on the work of one
/// run, so that AFL takes no run for a hang.
const LINES: usize = 64;

/// What parts an input into the properties' files: the information
/// separator two, which no file of the database holds.
const SEPARATOR: char = '\u{1e}';

/// One run: the input read as a file, and as every file of a database.
fn exercise(data: &[u8]) {
    use atomos_conformance::character_database::{generated_under, missing, properties, read};
    let text = String::from_utf8_lossy(data);
    if let Ok(database) = read(&text) {
        assert!(!database.version.is_empty());
        for entry in &database.entries {
            assert!(entry.first <= entry.last && entry.last <= 0x10_ffff);
            assert!(!entry.value.is_empty());
        }
    }
    if let Ok(defaults) = missing(&text) {
        for entry in &defaults {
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
    let parts: Vec<&str> = text.split(SEPARATOR).collect();
    let files = std::array::from_fn(|index| parts[index % parts.len()]);
    if let Ok(table) = properties::generated(files) {
        assert!(table.starts_with("# @generated "));
        for line in table.lines().filter(|line| !line.starts_with('#')) {
            assert_eq!(
                line.split('\t').count(),
                if line.starts_with("version\t") { 2 } else { 3 }
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
