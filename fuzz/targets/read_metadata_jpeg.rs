// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-METADATA-1, REQ-METADATA-19, REQ-METADATA-20. Technique: fuzz. Oracle: invariant.
//! A JPEG's metadata, read by `atomos-metadata`'s engine from a file a
//! person opens, which anyone may have made (section 7: every parser
//! boundary): the bytes, after a JPEG's start marker, read into regions,
//! the EXIF, XMP, Extended XMP and IPTC models and the semantic view.
//! Reading ends in a record or a refusal, never in a panic; the regions
//! joined are the file; a record no operation changed is written as the
//! file it was read from; and every property and class reads.
//!
//! Checksums: none: a JPEG carries none, and the MD5s of an Extended XMP's
//! GUID and of the IPTC digest are data the reader compares, not a gate
//! before it.

use atomos_metadata::Record;
use atomos_metadata::container::jpeg;
use atomos_metadata::semantic::Class;

/// `file` read: its regions joined are it, a record no operation changed
/// is written as it was read, and every value and class reads.
fn read_whole(file: &[u8]) {
    let Ok(record) = Record::read(file) else {
        return;
    };
    let joined: Vec<u8> = record
        .layout()
        .regions
        .iter()
        .flat_map(|region| file[region.range.clone()].iter().copied())
        .collect();
    assert_eq!(joined, file, "the regions joined are the file");
    let written = record.written().expect("a record read is written");
    assert_eq!(
        written.bytes, file,
        "a record left alone is written as read"
    );
    let _ = record.values();
    let _ = record.held(&Class::ALL);
    let _ = record.orientation();
}

/// One run: the bytes after a start marker read as a JPEG's record.
fn exercise(data: &[u8]) {
    read_whole(&[jpeg::START.as_slice(), data].concat());
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
