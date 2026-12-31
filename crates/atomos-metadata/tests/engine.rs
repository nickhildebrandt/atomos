// SPDX-License-Identifier: Apache-2.0

//! The engine as its users meet it, through its public surface alone:
//! files read into records, changed by the three operations alone, and
//! written -- a TIFF's strips and a PNG's blocks laid where they go, a
//! TIFF's structure refused a rewrite it cannot have and left behind by a
//! transform, and the inverse delta rebuilding the file read. The files
//! whose metadata needs a model's writer to build are the crate's own
//! tests (the `engine` module within `operations.rs`'s), since the writers
//! are the engine's alone.

use atomos_metadata::container::{Part, jpeg};
use atomos_metadata::exif::Ifd;
use atomos_metadata::semantic::{Property, Value};
use atomos_metadata::xmp;
use atomos_metadata::{Change, Content, Error, Record, edit, transform};

/// EXIF's tags the tests read.
const IMAGE_DESCRIPTION: u16 = 0x010e;
const ARTIST: u16 = 0x013b;

/// A JPEG of `segments`, then one scan of two bytes, then `trailer` after
/// its end.
fn jpeg(segments: &[Vec<u8>], trailer: &[u8]) -> Vec<u8> {
    let mut file = vec![0xff, 0xd8];
    for segment in segments {
        file.extend_from_slice(segment);
    }
    file.extend_from_slice(&[0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9]);
    file.extend_from_slice(trailer);
    file
}

/// Whether `haystack` holds `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// `text` as a value.
fn text_value(text: &str) -> Value {
    Value::Text(text.to_owned())
}

/// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
#[test]
fn an_edit_writes_xmp_and_exif_where_no_form_is_held() {
    let file = jpeg(&[], b"");
    let record = Record::read(&file).expect("a record");
    let edited = edit(
        &record,
        &[
            (Property::Description, Some(text_value("A lighthouse"))),
            (Property::Rating, Some(Value::Rating(4))),
        ],
    )
    .expect("edited");
    let again = Record::read(&edited.written().expect("written").bytes).expect("read again");
    assert_eq!(
        again
            .exif()
            .and_then(|exif| exif.text(Ifd::Image, IMAGE_DESCRIPTION)),
        Some("A lighthouse".to_owned())
    );
    assert_eq!(
        again
            .xmp()
            .and_then(|packet| packet.alternative(xmp::DC, "description", xmp::X_DEFAULT)),
        Some("A lighthouse")
    );
    // A rating is XMP's alone; IIM is written only where the file holds it.
    assert_eq!(
        again
            .xmp()
            .and_then(|packet| packet.text(xmp::XMP, "Rating")),
        Some("4")
    );
    assert_eq!(again.value(Property::Rating), Some(Value::Rating(4)));
    assert!(again.iim().is_none());
    assert!(
        again
            .exif()
            .is_some_and(|exif| exif.entry(Ifd::Image, 0x4746).is_none())
    );
}

/// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
#[test]
fn a_tiff_edit_moves_its_strips_and_keeps_their_bytes() {
    let mut file = b"II*\0\x08\0\0\0\x04\0".to_vec();
    for (tag, kind, value) in [
        (0x0100_u16, 3_u16, 1_u32),
        (0x0101, 3, 1),
        (0x0111, 4, 62),
        (0x0117, 4, 4),
    ] {
        file.extend_from_slice(&tag.to_le_bytes());
        file.extend_from_slice(&kind.to_le_bytes());
        file.extend_from_slice(&1_u32.to_le_bytes());
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(&[0, 0, 0, 0]);
    file.extend_from_slice(b"PIXL");
    let record = Record::read(&file).expect("a record");
    assert_eq!(record.written().expect("written").bytes, file);
    let edited = edit(&record, &[(Property::Title, Some(text_value("Plate")))]).expect("edited");
    let written = edited.written().expect("written");
    let again = Record::read(&written.bytes).expect("read again");
    assert_eq!(again.value(Property::Title), Some(text_value("Plate")));
    let content: Vec<&[u8]> = again
        .layout()
        .all(Part::Content)
        .map(|region| &written.bytes[region.range.clone()])
        .collect();
    assert_eq!(content, [b"PIXL".as_slice()]);
    assert_eq!(
        written.inverse.applied(&written.bytes).expect("applied"),
        file
    );
}

/// A PNG of one grey pixel with `before` its image data and `after` it.
fn png(before: &[Vec<u8>], after: &[Vec<u8>]) -> Vec<u8> {
    let chunk = |kind: &[u8; 4], data: &[u8]| atomos_png::framed(*kind, data).expect("a chunk");
    let mut file = atomos_png::SIGNATURE.to_vec();
    file.extend(
        atomos_png::Header::new(
            1,
            1,
            8,
            atomos_png::ColourType::Grey,
            atomos_png::Interlace::None,
        )
        .expect("a header PNG allows")
        .framed(),
    );
    for framed in before {
        file.extend_from_slice(framed);
    }
    file.extend(chunk(b"IDAT", b"pixels"));
    for framed in after {
        file.extend_from_slice(framed);
    }
    file.extend(chunk(b"IEND", b""));
    file
}

/// Verifies: REQ-METADATA-7. Technique: partition. Oracle: specification.
#[test]
fn a_png_edit_writes_its_blocks_before_the_image_data() {
    let title = atomos_metadata::container::png::text_chunk("Title", "Old").expect("a chunk");
    let file = png(&[], &[title]);
    let record = Record::read(&file).expect("a record");
    assert_eq!(record.value(Property::Title), Some(text_value("Old")));
    let edited = edit(
        &record,
        &[
            (Property::Title, Some(text_value("New"))),
            (Property::Description, Some(text_value("A lighthouse"))),
        ],
    )
    .expect("edited");
    let written = edited.written().expect("written");
    let again = Record::read(&written.bytes).expect("read again");
    let parts: Vec<Part> = again
        .layout()
        .regions
        .iter()
        .map(|region| region.part)
        .collect();
    let place = |part: Part| parts.iter().position(|own| *own == part).expect("a part");
    let data = again
        .layout()
        .regions
        .iter()
        .position(|region| {
            written.bytes[region.range.clone()].get(4..8) == Some(b"IDAT".as_slice())
        })
        .expect("image data");
    assert!(place(Part::Exif) < data && place(Part::Xmp) < data);
    // The title's text chunk stays where it was, after the image data.
    assert!(place(Part::Text) > data);
    assert_eq!(again.value(Property::Title), Some(text_value("New")));
    assert_eq!(
        again.value(Property::Description),
        Some(text_value("A lighthouse"))
    );
    assert_eq!(
        written.inverse.applied(&written.bytes).expect("applied"),
        file
    );
}

/// Verifies: REQ-METADATA-21, REQ-METADATA-8. Technique: partition. Oracle: specification.
#[test]
fn a_tiff_with_old_jpeg_tables_is_refused_a_rewrite_by_name() {
    // JPEGQTables (TIFF 6.0 section 22, 519) are offsets with no counts:
    // no writer can lay them anew.
    let mut file = b"II*\0\x08\0\0\0\x01\0".to_vec();
    file.extend_from_slice(&0x0207_u16.to_le_bytes());
    file.extend_from_slice(&4_u16.to_le_bytes());
    file.extend_from_slice(&1_u32.to_le_bytes());
    file.extend_from_slice(&26_u32.to_le_bytes());
    file.extend_from_slice(&[0, 0, 0, 0]);
    file.extend_from_slice(&[1; 64]);
    let record = Record::read(&file).expect("a record");
    assert_eq!(record.written().expect("kept whole").bytes, file);
    let edited = edit(&record, &[(Property::Title, Some(text_value("Plate")))]).expect("edited");
    assert!(matches!(
        edited.written(),
        Err(Error::Exif(atomos_metadata::exif::Error::Structure(
            atomos_metadata::tiff::Error::Unplaceable(0x0207)
        )))
    ));
}

/// Verifies: REQ-METADATA-18. Technique: partition. Oracle: specification.
#[test]
fn a_transform_carries_a_tiff_s_metadata_but_not_its_structure() {
    let mut file = b"II*\0\x08\0\0\0\x04\0".to_vec();
    for (tag, kind, value) in [
        (0x0100_u16, 3_u16, 1_u32),
        (0x0101, 3, 1),
        (0x0111, 4, 62),
        (0x0117, 4, 4),
    ] {
        file.extend_from_slice(&tag.to_le_bytes());
        file.extend_from_slice(&kind.to_le_bytes());
        file.extend_from_slice(&1_u32.to_le_bytes());
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(&[0, 0, 0, 0]);
    file.extend_from_slice(b"PIXL");
    let tiff = edit(
        &Record::read(&file).expect("a record"),
        &[(
            Property::Creator,
            Some(Value::Texts(vec!["Ada".to_owned()])),
        )],
    )
    .expect("edited");
    let tiff = Record::read(&tiff.written().expect("written").bytes).expect("a record");
    // A JPEG of the content, with JFIF's header and a vendor's segment.
    let jfif = jpeg::segment(0xe0, b"JFIF\0\x01\x02\0\0\x01\0\x01\0\0").expect("a segment");
    let vendor = jpeg::segment(0xea, b"VENDOR\0kept").expect("a segment");
    let content = jpeg(&[], b"");
    let turned = transform(
        &tiff,
        &[Change::Encoded],
        Content {
            bytes: &content,
            width: 1,
            height: 1,
        },
    )
    .expect("transformed");
    let exif = turned.exif().expect("EXIF");
    assert_eq!(exif.text(Ifd::Image, ARTIST), Some("Ada".to_owned()));
    // The strips' tags stay the TIFF's: no offset of another file.
    assert_eq!(exif.entry(Ifd::Image, 0x0111), None);
    assert_eq!(exif.entry(Ifd::Image, 0x0100), None);
    // From a JPEG: JFIF's header is the encoder's, the vendor's is kept.
    let source = Record::read(&jpeg(&[jfif.clone(), vendor.clone()], b"")).expect("a record");
    let carried = transform(
        &source,
        &[Change::Encoded],
        Content {
            bytes: &content,
            width: 1,
            height: 1,
        },
    )
    .expect("transformed");
    let written = carried.written().expect("written").bytes;
    assert!(holds(&written, &vendor));
    assert!(!holds(&written, &jfif));
}
