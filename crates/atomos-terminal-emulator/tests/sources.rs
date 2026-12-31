// SPDX-License-Identifier: GPL-3.0-or-later

//! The files of other projects the emulator's generated tables are made
//! from are theirs: every file of `data/vte/` and `data/x11/` recorded in
//! `data/sources.tsv`, of the release archive whose published SHA-256 the
//! record names, and held to the SHA-256 recorded for it, which proves it
//! offline; and each table names the release its file is of.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The directory of the carried files and their record.
fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data")
}

/// The directories of the carried files, under `data/`.
const CARRIED: [&str; 2] = ["vte", "x11"];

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
    let recorded = std::fs::read_to_string(directory().join("sources.tsv")).expect("the record");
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
        let bytes = std::fs::read(directory().join(file)).expect("the file");
        assert_eq!(
            Some(atomos_cryptography::digest::content(&bytes).to_vec()),
            digest_bytes(digest),
            "{file} is the file recorded"
        );
        named.insert(file.to_owned());
    }
    let mut present = BTreeSet::new();
    for carried in CARRIED {
        for entry in std::fs::read_dir(directory().join(carried)).expect("the directory") {
            let name = entry.expect("an entry").file_name();
            present.insert(format!("{carried}/{}", name.to_string_lossy()));
        }
    }
    assert_eq!(present, named, "every carried file recorded, and no other");
    assert_eq!(named.len(), 3);
}

/// Verifies: REQ-TERMINAL-5. Technique: exhaustive (every generated
/// table). Oracle: reference (the release archive `data/sources.tsv`
/// records for the table's file).
#[test]
fn every_table_names_the_release_its_file_is_of() {
    let recorded = std::fs::read_to_string(directory().join("sources.tsv")).expect("the record");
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
