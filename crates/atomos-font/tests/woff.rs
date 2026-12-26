// SPDX-License-Identifier: Apache-2.0

//! A font written as WOFF 1.0 by `woff::write`, read back as the W3C
//! Recommendation (2012-12-13) defines the file and held to the sfnt it
//! was written from: every field of the header, the directory, and every
//! table inflated to the sfnt's own.

mod common;

use std::collections::BTreeSet;

use atomos_font::woff::{self, Error};
use atomos_font::{Face, subset};
use skrifa::raw::types::Tag;
use skrifa::raw::{FontRef, TableProvider};

use common::latin;

/// A big-endian 32-bit field of `bytes` at `at`.
fn long(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// A big-endian 16-bit field of `bytes` at `at`.
fn short(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}

/// A length or an offset as an index.
fn index(value: u32) -> usize {
    usize::try_from(value).expect("an index")
}

/// One entry of a WOFF file's table directory, as the Recommendation
/// defines it.
#[derive(Debug)]
struct Entry {
    /// The table's tag.
    tag: Tag,
    /// Where its data begins in the file.
    offset: usize,
    /// Its data's length in the file.
    compressed_length: usize,
    /// Its length in the sfnt.
    original_length: usize,
    /// Its checksum in the sfnt.
    original_checksum: u32,
}

/// The sfnts the tests write: each face whole, and a subset of each for a
/// page's Latin characters and for none.
fn sfnts() -> Vec<(String, Vec<u8>)> {
    let mut sfnts = Vec::new();
    for face in Face::ALL {
        sfnts.push((format!("{face:?}"), face.program().to_vec()));
        for (name, characters) in [("Latin", latin()), ("no characters", BTreeSet::new())] {
            let cut = subset::cut(face.program(), &characters, face.renamed()).expect("a subset");
            sfnts.push((format!("{face:?} for {name}"), cut));
        }
    }
    sfnts
}

/// `woff`'s header held to the Recommendation's, `woff` written from
/// `font`: its number of tables returned.
fn holds_the_header(woff: &[u8], font: &FontRef<'_>, name: &str) -> u16 {
    let directory = font.table_directory();
    assert_eq!(&woff[..4], b"wOFF", "{name}");
    assert_eq!(long(woff, 4), directory.sfnt_version(), "{name}: flavor");
    assert_eq!(index(long(woff, 8)), woff.len(), "{name}: length");
    let count = short(woff, 12);
    assert_eq!(count, directory.num_tables(), "{name}: numTables");
    assert_eq!(short(woff, 14), 0, "{name}: reserved");
    let revision = font
        .head()
        .expect("a head")
        .font_revision()
        .to_bits()
        .to_be_bytes();
    assert_eq!(
        short(woff, 20).to_be_bytes(),
        revision[..2],
        "{name}: majorVersion"
    );
    assert_eq!(
        short(woff, 22).to_be_bytes(),
        revision[2..],
        "{name}: minorVersion"
    );
    for at in [24, 28, 32, 36, 40] {
        assert_eq!(
            long(woff, at),
            0,
            "{name}: metadata and private data at {at}"
        );
    }

    count
}

/// The entries of `woff`'s directory, held to the Recommendation's layout
/// of `woff`, which was written from `sfnt`, along the way.
fn holds_the_recommendation(woff: &[u8], sfnt: &[u8], name: &str) -> Vec<Entry> {
    let font = FontRef::new(sfnt).expect("an sfnt");
    let directory = font.table_directory();
    let count = holds_the_header(woff, &font, name);

    // The directory.
    let entries: Vec<Entry> = (0..usize::from(count))
        .map(|position| {
            let at = 44 + 20 * position;
            Entry {
                tag: Tag::new(woff[at..at + 4].try_into().expect("a tag")),
                offset: index(long(woff, at + 4)),
                compressed_length: index(long(woff, at + 8)),
                original_length: index(long(woff, at + 12)),
                original_checksum: long(woff, at + 16),
            }
        })
        .collect();
    assert!(
        entries.windows(2).all(|pair| pair[0].tag < pair[1].tag),
        "{name}: sorted by tag"
    );
    let mut end = 44 + 20 * entries.len();
    let mut total_sfnt_size = 12 + 16 * entries.len();
    for entry in &entries {
        assert_eq!(entry.offset % 4, 0, "{name}: {} at a word", entry.tag);
        assert_eq!(
            entry.offset,
            end.next_multiple_of(4),
            "{name}: {} follows",
            entry.tag
        );
        assert!(
            woff[end..entry.offset].iter().all(|byte| *byte == 0),
            "{name}: padding"
        );
        end = entry.offset + entry.compressed_length;
        total_sfnt_size += entry.original_length.next_multiple_of(4);
    }
    assert_eq!(
        woff.len(),
        end.next_multiple_of(4),
        "{name}: the file ends at the last word"
    );
    assert!(woff[end..].iter().all(|byte| *byte == 0), "{name}: padding");
    assert_eq!(
        index(long(woff, 16)),
        total_sfnt_size,
        "{name}: totalSfntSize"
    );

    // The tables: every one of the sfnt's, its checksum the sfnt's, its
    // data the sfnt's as it is.
    let records = directory.table_records();
    assert_eq!(entries.len(), records.len());
    for entry in &entries {
        let record = records
            .iter()
            .find(|record| record.tag() == entry.tag)
            .expect("a record");
        let original = font.table_data(entry.tag).expect("the table").as_bytes();
        assert_eq!(
            entry.original_checksum,
            record.checksum(),
            "{name}: {}",
            entry.tag
        );
        assert_eq!(
            entry.original_length,
            original.len(),
            "{name}: {}",
            entry.tag
        );
        let stored = &woff[entry.offset..entry.offset + entry.compressed_length];
        assert_eq!(stored, original, "{name}: {}", entry.tag);
    }
    entries
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// The Recommendation's header, directory and table data, each table held
/// to the sfnt's as the font reader reads it, for each face whole and cut.
#[test]
fn a_woff_file_holds_every_table_of_its_font_as_the_recommendation_lays_it_out() {
    for (name, sfnt) in sfnts() {
        let woff = woff::write(&sfnt).expect("a WOFF file");
        holds_the_recommendation(&woff, &sfnt, &name);
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// Partition (oracle: decision 0314 section 6, whose verification renders
/// the page again and compares its bytes): no table is compressed -- each
/// is stored as the sfnt holds it, `compLength` equal to `origLength`, the
/// `glyf` table that a compressor would shrink most among them -- so that
/// the file depends on no compressor's version or build.
#[test]
fn every_table_is_stored_as_the_sfnt_holds_it() {
    for (name, sfnt) in sfnts() {
        let woff = woff::write(&sfnt).expect("a WOFF file");
        let entries = holds_the_recommendation(&woff, &sfnt, &name);
        let original = FontRef::new(&sfnt).expect("an sfnt");
        for entry in &entries {
            assert_eq!(
                entry.compressed_length, entry.original_length,
                "{name}: {entry:?}"
            );
            assert_eq!(
                &woff[entry.offset..entry.offset + entry.compressed_length],
                original
                    .table_data(entry.tag)
                    .expect("the table")
                    .as_bytes(),
                "{name}: {}",
                entry.tag
            );
        }
        assert!(
            entries.iter().any(|entry| entry.tag == Tag::new(b"glyf")),
            "{name}"
        );
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: metamorphic. Oracle: relation.
/// The same font, the same bytes.
#[test]
fn the_same_font_is_written_as_the_same_bytes() {
    for (name, sfnt) in sfnts() {
        let first = woff::write(&sfnt).expect("a WOFF file");
        let second = woff::write(&sfnt).expect("a WOFF file");
        assert!(first == second, "{name}");
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// Bytes that are no sfnt are refused as no font, the font reader's reason the
/// source.
#[test]
fn bytes_that_are_no_font_are_refused_as_no_font() {
    for bytes in [&b""[..], b"wOFF but not one", &[0, 1, 0, 0, 0, 1]] {
        let error = woff::write(bytes).expect_err("a refusal");
        assert!(
            matches!(error, Error::Unreadable(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the sfnt is no font the font reader reads"
        );
        assert!(std::error::Error::source(&error).is_some());
    }
}

/// `sfnt` with its `head` table's record renamed, so that the font reader
/// finds no `head`.
fn without_head(sfnt: &[u8]) -> Vec<u8> {
    let position = FontRef::new(sfnt)
        .expect("an sfnt")
        .table_directory()
        .table_records()
        .iter()
        .position(|record| record.tag() == Tag::new(b"head"))
        .expect("a head");
    let mut changed = sfnt.to_vec();
    changed[12 + 16 * position..12 + 16 * position + 4].copy_from_slice(b"zzzz");
    changed
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// A font without the `head` table that gives the file its version.
#[test]
fn a_font_without_a_head_table_is_refused() {
    let error = woff::write(&without_head(Face::MonoRegular.program())).expect_err("a refusal");
    assert!(
        matches!(error, Error::UnreadableHead(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "the font's `head` table is absent or malformed"
    );
}

/// Verifies: REQ-DOCUMENT-14. Technique: fault-injection. Oracle: specification.
/// A subset cut short of its last table, `prep`, which lies beyond its bytes
/// then.
#[test]
fn a_truncated_font_is_refused_by_the_table_beyond_its_end() {
    let sfnt = subset::cut(Face::SansBold.program(), &latin(), Face::SansBold.renamed())
        .expect("a subset");
    let error = woff::write(&sfnt[..sfnt.len() - 8]).expect_err("a refusal");
    assert!(
        matches!(&error, Error::TableOutOfBounds { tag } if tag == "prep"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "the sfnt's `prep` table lies beyond its bytes"
    );
}
