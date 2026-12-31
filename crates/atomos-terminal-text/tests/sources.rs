// SPDX-License-Identifier: MIT OR Apache-2.0

//! The Unicode Character Database's files the width table and the
//! properties' table are generated from, and the conformance tests
//! `atomos-text`'s segmentation and bidirectional algorithm are held to,
//! are Unicode's: every file of the directory recorded in
//! `data/character-database/sources.tsv`, of the version the table says it
//! is generated from, and held to the SHA-256 recorded for it as held.
//! Each but `emoji-data.txt` is held byte for byte as published -- its
//! published digest its held one, which proves it offline; `emoji-data.txt`
//! is what `cargo xtask build unicode` made of the published file after checking
//! its published digest, without the comments after its lines' data
//! (`atomos_conformance::character_database::held`), and no more than that
//! can be seen of it here: no line of data with a comment.

use std::collections::BTreeSet;
use std::path::Path;

/// The directory of the database's files.
fn directory() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/character-database"
    ))
}

/// The one file held otherwise than published, as
/// `atomos_conformance::character_database::STRIPPED` names it.
const STRIPPED: &str = "emoji-data.txt";

/// Verifies: REQ-OUT-4. Technique: exhaustive (every file of the
/// directory). Oracle: reference (the SHA-256 Unicode's file had when it
/// was fetched, for every file held as published; the SHA-256 the fetch
/// step recorded for the one it strips).
#[test]
fn every_file_of_the_database_is_unicode_s_by_its_digest() {
    let recorded = std::fs::read_to_string(directory().join("sources.tsv")).expect("the record");
    let mut named = BTreeSet::new();
    for line in recorded.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [file, published, as_published, as_held] = fields[..] else {
            panic!("a line of four fields: {line:?}");
        };
        let release = format!(
            "https://www.unicode.org/Public/{}/ucd/",
            atomos_terminal_text::UNICODE_VERSION
        );
        assert!(
            published.starts_with(&release) && published.ends_with(file),
            "{file} is of the release the table names: {published}"
        );
        let bytes = std::fs::read(directory().join(file)).expect("the file");
        assert_eq!(
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
            as_held,
            "{file} is the file recorded"
        );
        assert_eq!(as_published.len(), 64, "{file}'s published digest is one");
        if file == STRIPPED {
            let text = std::str::from_utf8(&bytes).expect("a text");
            assert!(
                text.lines().all(|line| line.starts_with('#')
                    || (!line.contains('#') && line.trim_end() == line)),
                "{file} lacks the comments after its data"
            );
        } else {
            assert_eq!(
                as_held, as_published,
                "{file} is held as Unicode published it"
            );
        }
        named.insert(file.to_owned());
    }
    let present: BTreeSet<String> = std::fs::read_dir(directory())
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name != "sources.tsv")
        .collect();
    assert_eq!(
        present, named,
        "every file of the database recorded, and no other"
    );
    assert_eq!(
        named.len(),
        30,
        "the width table's five, the properties' sixteen, the six conformance tests \
         atomos-text's segmentation and bidirectional algorithm are held to, and the case \
         folding, the character data and the special casing other crates' tables are made of"
    );
}

/// Verifies: REQ-OUT-3, REQ-OUT-4. Technique: specification-based (one
/// version of Unicode in the tree, decision 0205). Oracle: reference (the
/// version `unicode-normalization`'s tables are of, to which
/// `atomos-matching`'s case folding is held).
#[test]
fn the_table_is_of_the_tree_s_one_version_of_unicode() {
    let (major, minor, update) = unicode_normalization::UNICODE_VERSION;
    assert_eq!(
        atomos_terminal_text::UNICODE_VERSION,
        format!("{major}.{minor}.{update}")
    );
}
