// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-METADATA-20, REQ-METADATA-11. Technique: fuzz. Oracle: invariant.
//! An XMP packet, read by `atomos-metadata` into XMP's data model from any
//! photo a person opens, which anyone may have made (§7: every parser
//! boundary): its RDF/XML in every form XMP writes a property in, read by
//! the one XML reader with its namespaces open, as the packet of a JPEG's
//! `APP1` segment. The reading ends in a packet or a refusal, never in a
//! panic. A packet read is written in the canonical form by the one public
//! way to write a model -- a record stripped of no class, which writes
//! every model anew -- and reads back as the same data model, and that
//! file stripped again is written as the same bytes. Its seeds are a packet
//! in the canonical form, one of every shorthand form, one wrapped and
//! padded as a JPEG carries it, one of arrays nested to the reader's depth
//! bound, and the XML reader's refusals past its bounds: 1,025 distinct
//! namespaces, an element of 4,097 attributes, and one of 4,096 whose last
//! is named as its first.
//!
//! Checksums: none.

use atomos_metadata::container::jpeg;
use atomos_metadata::xmp::{self, Packet};
use atomos_metadata::{Record, strip};

/// The local name of the property that names an Extended XMP, which a
/// packet written whole leaves out and a packet split is given.
const HAS_EXTENDED: &str = "HasExtendedXMP";

/// A JPEG whose one `APP1` segment holds `packet`, then one scan of one
/// byte; none where the packet is longer than a segment holds.
fn jpeg_of(packet: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(2 + jpeg::XMP.len() + packet.len()).ok()?;
    let mut file = jpeg::START.to_vec();
    file.extend_from_slice(&[0xff, jpeg::APP1]);
    file.extend_from_slice(&length.to_be_bytes());
    file.extend_from_slice(jpeg::XMP);
    file.extend_from_slice(packet);
    file.extend_from_slice(&[0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9]);
    Some(file)
}

/// `packet`'s data model, as a packet written whole or split keeps it:
/// without the property that names an extension, its properties in the
/// order of their names.
fn model(packet: &Packet) -> Packet {
    let mut model = packet.clone();
    model
        .properties
        .retain(|property| !property.name.is(xmp::XMP_NOTE, HAS_EXTENDED));
    model
        .properties
        .sort_by(|one, other| one.name.cmp(&other.name));
    model
}

/// One run: the bytes read as a packet, and as the packet of a JPEG's
/// record; a record's packet written anew reads back as itself, and is
/// written again as the same bytes.
fn exercise(data: &[u8]) {
    let read = xmp::read(data);
    let Some(file) = jpeg_of(data) else {
        return;
    };
    let record = Record::read(&file).expect("a JPEG of one scan reads");
    assert_eq!(
        record.xmp(),
        read.as_ref().ok(),
        "a record's packet is the packet its segment holds"
    );
    let Some(packet) = record.xmp() else {
        return;
    };
    let Ok(written) = strip(&record, &[]).and_then(|stripped| stripped.written()) else {
        return;
    };
    let again = Record::read(&written.bytes).expect("a file written reads");
    assert_eq!(again.unreadable(), [], "a packet written reads");
    if packet.properties.is_empty() {
        assert_eq!(again.xmp(), None, "a packet of nothing is written as none");
        return;
    }
    assert_eq!(
        again.xmp().map(model),
        Some(model(packet)),
        "a packet written reads back as itself"
    );
    let rewritten = strip(&again, &[])
        .and_then(|stripped| stripped.written())
        .expect("a packet written once is written again");
    assert_eq!(
        rewritten.bytes, written.bytes,
        "a packet read back is written as the same bytes"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
