// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-METADATA-1, REQ-METADATA-19, REQ-METADATA-20. Technique: fuzz. Oracle: invariant.
//! A PNG's metadata, read by `atomos-metadata`'s engine from a file a
//! person opens, which anyone may have made (section 7: every parser
//! boundary): the bytes, after a PNG's signature and framed again as
//! chunks, read into regions, the `eXIf`, XMP and text models and the
//! semantic view. Reading ends in a record or a refusal, never in a panic;
//! the regions joined are the file; a record no operation changed is
//! written as the file it was read from; and every property and class
//! reads.
//!
//! Checksums: the CRC-32 of each chunk, recomputed by `framed`: each
//! chunk the bytes hold -- its length, its type and as much of its data as
//! there is -- is framed again by `atomos-png`, so that the fuzzer's
//! changes reach the engine and not only the framing's check.
use atomos_metadata::Record;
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

/// The bytes as chunks, each framed again with its length and CRC-32.
fn framed(data: &[u8]) -> Vec<u8> {
    let mut file = atomos_png::SIGNATURE.to_vec();
    let mut at = 0;
    while let Some(header) = data.get(at..at + 8) {
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let kind = [header[4], header[5], header[6], header[7]];
        let start = at + 8;
        let end = usize::try_from(length)
            .map_or(data.len(), |length| start.saturating_add(length))
            .min(data.len());
        let Some(chunk) = atomos_png::framed(kind, &data[start..end]) else {
            break;
        };
        file.extend(chunk);
        at = end + 4;
    }
    file
}

/// One run: the bytes framed as a PNG's chunks and read as its record.
fn exercise(data: &[u8]) {
    read_whole(&framed(data));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
