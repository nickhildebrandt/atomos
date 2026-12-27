// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-METADATA-20, REQ-METADATA-13. Technique: fuzz. Oracle: invariant.
//! A photo's IPTC, read by `atomos-metadata` from a JPEG's `APP13` a
//! person opens, which anyone may have written (section 7: every parser
//! boundary): the bytes read as a section of Photoshop image resource
//! blocks and as an IIM stream, each the `APP13` of a JPEG's record --
//! the stream as the data of the section's one IPTC block. Each reading
//! ends in a value or a refusal, never in a panic. Through the one public
//! way to write a model -- a record stripped of no class, which writes
//! every model anew -- a stream read is written again and reads back as
//! itself, with a digest that matches it, beside the section's other
//! blocks as they were; and a text set in it by an edit reads back as
//! set, the stream then marked UTF-8, and is written again as itself. Its
//! seeds are a section with an IIM and its digest, a stream of Latin-1
//! text unmarked, and a stream with an extended dataset.
//!
//! Checksums: none: the reader keeps resource 1061's MD5 as data and checks
//! it against nothing; whether it matches is asked apart, and the record
//! written writes it anew.

use atomos_metadata::container::jpeg;
use atomos_metadata::iptc::{self, resources};
use atomos_metadata::semantic::{Property, Value};
use atomos_metadata::{Record, edit, strip};

/// One run: the bytes as a section of image resources, and as an IIM
/// stream in a section of its own.
fn exercise(data: &[u8]) {
    section(data);
    if let Some(wrapped) = wrapped(data) {
        stream(&wrapped);
    }
}

/// `iim` as the data of a section's one IPTC block: Photoshop's signature,
/// the id, an empty name padded to two bytes, the size and the data
/// padded to an even size.
fn wrapped(iim: &[u8]) -> Option<Vec<u8>> {
    let size = u32::try_from(iim.len()).ok()?;
    let mut section = resources::PHOTOSHOP.to_vec();
    section.extend_from_slice(&resources::IPTC.to_be_bytes());
    section.extend_from_slice(&[0, 0]);
    section.extend_from_slice(&size.to_be_bytes());
    section.extend_from_slice(iim);
    if iim.len() % 2 == 1 {
        section.push(0);
    }
    Some(section)
}

/// The record of a JPEG whose one `APP13` segment holds the section
/// `resources`, then one scan of one byte; none where the section is
/// longer than a segment holds.
fn record(resources: &[u8]) -> Option<Record> {
    let length = u16::try_from(2 + jpeg::RESOURCES.len() + resources.len()).ok()?;
    let mut file = jpeg::START.to_vec();
    file.extend_from_slice(&[0xff, jpeg::APP13]);
    file.extend_from_slice(&length.to_be_bytes());
    file.extend_from_slice(jpeg::RESOURCES);
    file.extend_from_slice(resources);
    file.extend_from_slice(&[0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9]);
    Some(Record::read(&file).expect("a JPEG of one scan reads"))
}

/// `record` stripped of no class, written and read back: every model
/// written anew.
fn rewritten(record: &Record) -> Option<Record> {
    let written = strip(record, &[])
        .and_then(|stripped| stripped.written())
        .ok()?;
    Some(Record::read(&written.bytes).expect("a file written reads"))
}

/// Whether a stream holds nothing a record writes: the envelope's record
/// and the application record's version alone, which a stream written
/// leaves out with its block.
fn is_empty(iim: &iptc::Iim) -> bool {
    iim.datasets
        .iter()
        .all(|dataset| dataset.tag.record == 1 || dataset.tag == iptc::RECORD_VERSION)
}

/// The bytes as a section: it reads as the section a record holds; written
/// again, its IIM reads back as itself with a digest that matches it, and
/// every other block stays as it was.
fn section(data: &[u8]) {
    let read = resources::read(data);
    let Some(record) = record(data) else {
        return;
    };
    assert_eq!(
        record.resources(),
        read.as_ref().ok(),
        "a record's section is the section its segment holds"
    );
    let Some(section) = record.resources() else {
        return;
    };
    let _ = section.digest_matches();
    let Some(again) = rewritten(&record) else {
        return;
    };
    let others = |section: &resources::Section| -> Vec<resources::Block> {
        section
            .blocks
            .iter()
            .filter(|block| !matches!(block.id, resources::IPTC | resources::IPTC_DIGEST))
            .cloned()
            .collect()
    };
    assert_eq!(
        again.resources().map(others).unwrap_or_default(),
        others(section),
        "a section written keeps its other blocks as they were"
    );
    match record.iim() {
        Some(iim) if !is_empty(iim) => {
            assert_eq!(
                again.iim(),
                Some(iim),
                "a stream written reads back as itself"
            );
            assert_eq!(
                again.resources().map(resources::Section::digest_matches),
                Some(Ok(Some(true))),
                "the digest written matches the IIM written"
            );
        }
        // A stream of nothing, or one that does not read, goes with its
        // block.
        _ => assert_eq!(
            again.resources().and_then(resources::Section::iim),
            None,
            "a stream written of nothing, or unread, is gone"
        ),
    }
}

/// The section of one IPTC block of the bytes: the stream reads as the
/// stream a record holds, and a text set in it by an edit reads back as
/// set, the stream marked UTF-8, and is written again as itself.
fn stream(section: &[u8]) {
    let Some(record) = record(section) else {
        return;
    };
    let Some(iim) = record.iim() else {
        return;
    };
    let _ = iim.texts(iptc::CAPTION);
    let city = "K\u{f6}ln".to_owned();
    let Ok(edited) = edit(
        &record,
        &[(Property::City, Some(Value::Text(city.clone())))],
    ) else {
        return;
    };
    let Ok(written) = edited.written() else {
        return;
    };
    let set = Record::read(&written.bytes).expect("a file written reads");
    let set_iim = set.iim().expect("a stream edited is written");
    assert_eq!(
        set_iim.texts(iptc::CITY),
        [city],
        "a text set reads back as set"
    );
    assert!(
        set_iim.is_utf8(),
        "text beyond ASCII marks the stream UTF-8"
    );
    assert_eq!(
        rewritten(&set).as_ref().and_then(Record::iim),
        Some(set_iim),
        "a stream set reads back as itself"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
