// SPDX-License-Identifier: GPL-3.0-or-later

//! The files of other projects the emulator carries are theirs: every file
//! of `data/vte/` and `data/x11/`, which the generated tables are made
//! from, recorded in `data/sources.tsv`, and every file of
//! `tests/fixtures/parser-cat/`, which VTE's parser-cat is built from for
//! the oracle tests of `tests/parser.rs`, recorded beside them in
//! `sources.tsv`; each of the release archive whose published SHA-256 the
//! record names, and held to the SHA-256 recorded for it, which proves it
//! offline; and each table names the release its file is of. The tables
//! VTE's generator made for parser-cat, which no release holds, are held
//! to the record `make-fixtures.sh` writes beside them, `generated/made.tsv`:
//! each to its SHA-256, and the generator that made them to the one the
//! crate carries, so that a table edited by hand, or left behind by a
//! changed generator, is said.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The directory of the generated tables' files and their record.
fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data")
}

/// The name of a record of carried files, in the directory of the files it
/// records.
const RECORD: &str = "sources.tsv";

/// Each directory, beside the crate's manifest, holding a record of
/// carried files; the directories of the files it records, beneath it,
/// `""` the directory's own files, its directories aside -- parser-cat's
/// `generated/`, the tables VTE's generator made, which no release holds,
/// has a record of its own, [`MADE`]; and how many files it records.
const RECORDS: [(&str, &[&str], usize); 2] = [
    ("data", &["vte", "x11"], 3),
    ("tests/fixtures/parser-cat", &[""], 22),
];

/// The record of the tables VTE's generator made for parser-cat, in their
/// directory, which its `make-fixtures.sh` writes.
const MADE: &str = "made.tsv";

/// The directory of the tables VTE's generator made for parser-cat, beside
/// the crate's manifest.
const MADE_HERE: &str = "tests/fixtures/parser-cat/generated";

/// The script beside the tables that makes them and their record, which is
/// the crate's own and recorded by neither.
const MAKER: &str = "make-fixtures.sh";

/// Each generated table, the file it is made from, and the release its
/// first lines name.
const TABLES: [(&str, &str, &str); 3] = [
    ("src/parser/commands.rs", "vte/parser-seq.py", "VTE 0.80.1"),
    ("src/modes/table.rs", "vte/modes.py", "VTE 0.80.1"),
    ("src/colour/names.rs", "x11/rgb.txt", "rgb 1.1.1"),
];

/// The bytes the hexadecimal digest `digest` writes, two digits a byte;
/// none where a pair is no byte.
fn digest_bytes(digest: &str) -> Option<Vec<u8>> {
    digest
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

/// Verifies: REQ-TERMINAL-5. Technique: exhaustive (every carried file).
/// Oracle: reference (the SHA-256 each file had in its release archive,
/// whose own SHA-256 its project published, when it was taken).
#[test]
fn every_carried_file_is_its_project_s_by_its_digest() {
    for (place, carried, count) in RECORDS {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(place);
        assert_eq!(
            held_to_its_record(&directory, carried),
            count,
            "{place}/{RECORD} records every file it is to"
        );
    }
}

/// Every file of `carried`, directories beneath `directory`, held to the
/// record in `directory`, which records them and no other: how many it
/// records.
fn held_to_its_record(directory: &Path, carried: &[&str]) -> usize {
    let recorded = std::fs::read_to_string(directory.join(RECORD)).expect("the record");
    let mut named = BTreeSet::new();
    for line in recorded.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [file, archive, archive_digest, inside, digest] = fields[..] else {
            panic!("a line of five fields: {line:?}");
        };
        let release = archive
            .rsplit('/')
            .next()
            .and_then(|name| name.strip_suffix(".tar.xz"))
            .expect("a release archive");
        let name = file.rsplit('/').next().expect("a name");
        assert!(
            inside.starts_with(&format!("{release}/")) && inside.ends_with(&format!("/{name}")),
            "{file} is a file of the archive's {release}: {inside}"
        );
        assert_eq!(archive_digest.len(), 64, "{file}'s archive has a digest");
        let bytes = std::fs::read(directory.join(file)).expect("the file");
        assert_eq!(
            Some(atomos_cryptography::digest::content(&bytes).to_vec()),
            digest_bytes(digest),
            "{file} is the file recorded"
        );
        named.insert(file.to_owned());
    }
    let mut present = BTreeSet::new();
    for carried in carried {
        for entry in std::fs::read_dir(directory.join(carried)).expect("the directory") {
            let entry = entry.expect("an entry");
            if entry.file_type().expect("its type").is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if carried.is_empty() {
                if name != RECORD {
                    present.insert(name);
                }
            } else {
                present.insert(format!("{carried}/{name}"));
            }
        }
    }
    assert_eq!(present, named, "every carried file recorded, and no other");
    named.len()
}

/// Verifies: REQ-TERMINAL-5. Technique: exhaustive (every generated
/// table). Oracle: reference (the release archive `data/sources.tsv`
/// records for the table's file).
#[test]
fn every_table_names_the_release_its_file_is_of() {
    let recorded = std::fs::read_to_string(directory().join(RECORD)).expect("the record");
    for (table, file, release) in TABLES {
        let archive = recorded
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{file}\t")))
            .and_then(|rest| rest.split('\t').next())
            .expect("the file is recorded");
        let version = release.rsplit(' ').next().expect("a version");
        assert!(
            archive.ends_with(&format!("-{version}.tar.xz")),
            "{file} is of {release}: {archive}"
        );
        let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(table))
            .expect("the table");
        let head: String = text.lines().take(5).collect::<Vec<_>>().join(" ");
        assert!(
            head.contains(version),
            "{table} names {release} in its first lines"
        );
    }
}

/// Verifies: REQ-TERMINAL-5. Technique: exhaustive (every table parser-cat
/// is built with). Oracle: reference (the SHA-256 each table had when VTE's
/// generator wrote it, and the generator's own then, which
/// `make-fixtures.sh` recorded in [`MADE`]).
#[test]
fn every_table_parser_cat_is_built_with_is_what_vte_s_generator_made() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = manifest.join(MADE_HERE);
    let recorded = std::fs::read_to_string(directory.join(MADE)).expect("the record");
    let mut named = BTreeSet::new();
    for line in recorded.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [table, generator, generator_digest, digest] = fields[..] else {
            panic!("a line of four fields: {line:?}");
        };
        let made_by = std::fs::read(manifest.join(generator)).expect("the generator");
        assert_eq!(
            Some(atomos_cryptography::digest::content(&made_by).to_vec()),
            digest_bytes(generator_digest),
            "{table} was made by the {generator} the crate carries: run {MAKER} again"
        );
        let bytes = std::fs::read(directory.join(table)).expect("the table");
        assert_eq!(
            Some(atomos_cryptography::digest::content(&bytes).to_vec()),
            digest_bytes(digest),
            "{table} is the table {generator} made: run {MAKER} again"
        );
        named.insert(table.to_owned());
    }
    let mut present = BTreeSet::new();
    for entry in std::fs::read_dir(&directory).expect("the directory") {
        let name = entry
            .expect("an entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name != MADE && name != MAKER {
            present.insert(name);
        }
    }
    assert_eq!(present, named, "every table recorded, and no other");
    assert_eq!(named.len(), 7, "VTE's generator writes seven tables");
}
