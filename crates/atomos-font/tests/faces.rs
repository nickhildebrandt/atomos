// SPDX-License-Identifier: Apache-2.0

//! The faces a font file holds, as a project hands one to an image: each
//! of the documents' faces read as one face of its family and style, of
//! the embedding right its `OS/2` table's `fsType` states -- read here
//! straight from the bytes, by the specification's layout, as the oracle
//! -- the right changed in the bytes read as changed, a collection's faces
//! in its order, and what is no font, or a face without what it is read
//! for, refused by name.

mod common;

use atomos_font::{Embedding, Face, Held, Malformed, Permission, faces, read};

use common::{u16_at, u32_at};

/// The place of the table record of `tag` in `font`'s table directory
/// (OpenType, "Table directory": a 12-byte header, then 16-byte records of
/// tag, checksum, offset and length), counted from `font`'s start.
fn record(font: &[u8], tag: [u8; 4]) -> usize {
    let count = usize::from(u16_at(font, 4));
    (0..count)
        .map(|index| 12 + 16 * index)
        .find(|record| font[*record..*record + 4] == tag)
        .unwrap_or_else(|| panic!("no table {tag:?}"))
}

/// Where the table `tag` of `font` begins.
fn offset(font: &[u8], tag: [u8; 4]) -> usize {
    usize::try_from(u32_at(font, record(font, tag) + 8)).unwrap_or(usize::MAX)
}

/// `font` with its `OS/2` table's `fsType` (at byte 8 of the table) set to
/// `fs_type`.
fn with_fs_type(font: &[u8], fs_type: u16) -> Vec<u8> {
    let mut changed = font.to_vec();
    let at = offset(font, *b"OS/2") + 8;
    changed[at..at + 2].copy_from_slice(&fs_type.to_be_bytes());
    changed
}

/// `font` with the record of its table `tag` renamed `to`: the table gone,
/// as a reader looks for it.
fn without(font: &[u8], tag: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    let mut changed = font.to_vec();
    let at = record(font, tag);
    changed[at..at + 4].copy_from_slice(&to);
    changed
}

/// A collection of `fonts` (OpenType, "Font Collections": `ttcf`, version
/// 1.0, the count and each font's offset), each font copied whole after
/// the header, four-byte aligned, its table records' offsets moved by where
/// it was put -- they count from the file's start.
fn collection(fonts: &[&[u8]]) -> Vec<u8> {
    let count = u32::try_from(fonts.len()).unwrap_or(u32::MAX);
    let mut file = b"ttcf\x00\x01\x00\x00".to_vec();
    file.extend_from_slice(&count.to_be_bytes());
    let header = file.len() + 4 * fonts.len();
    let mut at = header;
    let mut bodies = Vec::new();
    for font in fonts {
        file.extend_from_slice(&u32::try_from(at).unwrap_or(u32::MAX).to_be_bytes());
        let mut moved = font.to_vec();
        let tables = usize::from(u16_at(font, 4));
        for index in 0..tables {
            let offset_at = 12 + 16 * index + 8;
            let moved_to = u32_at(font, offset_at) + u32::try_from(at).unwrap_or(u32::MAX);
            moved[offset_at..offset_at + 4].copy_from_slice(&moved_to.to_be_bytes());
        }
        at += moved.len().next_multiple_of(4);
        moved.resize(moved.len().next_multiple_of(4), 0);
        bodies.push(moved);
    }
    for body in bodies {
        file.extend_from_slice(&body);
    }
    file
}

/// The one face `program` holds.
fn one(program: &[u8]) -> Held {
    let mut held = faces(program).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert_eq!(held.len(), 1, "{held:?}");
    held.remove(0)
}

/// Verifies: REQ-IMAGE-359. Technique: partition. Oracle: reference (the
/// bytes of each face's `OS/2` table).
#[test]
fn each_face_is_one_face_of_its_family_and_style_with_the_right_its_os2_states() {
    for (face, family, style) in [
        (Face::SansRegular, "Liberation Sans", "Regular"),
        (Face::SansBold, "Liberation Sans", "Bold"),
        (Face::MonoRegular, "Liberation Mono", "Regular"),
    ] {
        let program = face.program();
        let held = one(program);
        assert_eq!(held.family, family, "{face:?}");
        assert_eq!(held.style, style, "{face:?}");
        let fs_type = u16_at(program, offset(program, *b"OS/2") + 8);
        assert_eq!(held.embedding, Embedding::of(fs_type), "{face:?}");
        // The release states installable embedding, every bit clear.
        assert_eq!(fs_type, 0, "{face:?}");
        assert_eq!(held.embedding.permission, Permission::Installable);
    }
}

/// Verifies: REQ-IMAGE-359. Technique: partition, boundary. Oracle:
/// specification (OpenType 1.9.1, OS/2 fsType).
#[test]
fn the_right_the_bytes_state_is_the_right_read() {
    let program = Face::SansRegular.program();
    for (fs_type, permission, whole_only, bitmaps_only) in [
        (0x0000, Permission::Installable, false, false),
        (0x0002, Permission::Restricted, false, false),
        (0x0004, Permission::PreviewAndPrint, false, false),
        (0x0008, Permission::Editable, false, false),
        // Several permissions, as older fonts set them: the least
        // restrictive stands.
        (0x0006, Permission::PreviewAndPrint, false, false),
        (0x000E, Permission::Editable, false, false),
        (0x0102, Permission::Restricted, true, false),
        (0x0304, Permission::PreviewAndPrint, true, true),
        (0x0200, Permission::Installable, false, true),
    ] {
        let held = one(&with_fs_type(program, fs_type));
        assert_eq!(
            held.embedding,
            Embedding {
                permission,
                whole_only,
                bitmaps_only
            },
            "{fs_type:#06x}"
        );
        assert_eq!(held.family, "Liberation Sans");
    }
}

/// Verifies: REQ-IMAGE-359. Technique: scenario. Oracle: specification
/// (OpenType, "Font Collections").
#[test]
fn a_collection_s_faces_are_read_in_its_order() {
    let restricted = with_fs_type(Face::SansBold.program(), 0x0002);
    let file = collection(&[
        Face::MonoRegular.program(),
        &restricted,
        Face::SansRegular.program(),
    ]);
    let held = faces(&file).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert_eq!(
        held.iter()
            .map(|face| (
                face.family.as_str(),
                face.style.as_str(),
                face.embedding.permission
            ))
            .collect::<Vec<_>>(),
        [
            ("Liberation Mono", "Regular", Permission::Installable),
            ("Liberation Sans", "Bold", Permission::Restricted),
            ("Liberation Sans", "Regular", Permission::Installable),
        ]
    );
    // A collection of one face is that face.
    assert_eq!(
        faces(&collection(&[Face::SansBold.program()])),
        Ok(vec![one(Face::SansBold.program())])
    );
}

/// Verifies: REQ-IMAGE-359. Technique: partition. Oracle: specification.
#[test]
fn a_collection_s_face_that_does_not_read_is_refused_by_its_place() {
    let unmeasured = without(Face::SansRegular.program(), *b"hmtx", *b"hmtz");
    let file = collection(&[Face::MonoRegular.program(), &unmeasured]);
    let refused = faces(&file);
    assert_eq!(
        refused,
        Err(Malformed::Face {
            index: 1,
            why: Box::new(Malformed::Table { table: "hmtx" }),
        })
    );
    let said = refused.map_or_else(|why| atomos_error::said(&why), |_| String::new());
    assert_eq!(
        said,
        "the collection's face 1, counted from nought, does not read: the font's `hmtx` table is \
         missing or unreadable"
    );
    // A face whose offset leads past the file's end is no font at all.
    let mut astray = collection(&[Face::MonoRegular.program(), Face::MonoRegular.program()]);
    let past = u32::try_from(astray.len() + 64).unwrap_or(u32::MAX);
    astray[16..20].copy_from_slice(&past.to_be_bytes());
    let refused = faces(&astray);
    assert!(
        matches!(
            &refused,
            Err(Malformed::Face { index: 1, why }) if matches!(**why, Malformed::NoFont { .. })
        ),
        "{refused:?}"
    );
}

/// Verifies: REQ-IMAGE-359. Technique: boundary. Oracle: specification.
#[test]
fn a_collection_of_no_face_or_of_more_than_the_most_is_refused() {
    let empty = b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    assert_eq!(faces(&empty), Err(Malformed::Faces { count: 0 }));
    // As many offsets as the most allows and one more, each to one face.
    for count in [atomos_font::MOST_FACES, atomos_font::MOST_FACES + 1] {
        let font = Face::MonoRegular.program();
        let header = 12 + 4 * usize::try_from(count).unwrap_or(usize::MAX);
        let mut file = b"ttcf\x00\x01\x00\x00".to_vec();
        file.extend_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            file.extend_from_slice(&u32::try_from(header).unwrap_or(u32::MAX).to_be_bytes());
        }
        let alone = collection(&[font]);
        // The one face's directory and tables, moved to where the offsets
        // say it is.
        let shift = u32::try_from(header - 16).unwrap_or(u32::MAX);
        let mut body = alone[16..].to_vec();
        let tables = usize::from(u16_at(&body, 4));
        for index in 0..tables {
            let at = 12 + 16 * index + 8;
            let moved = u32_at(&body, at) + shift;
            body[at..at + 4].copy_from_slice(&moved.to_be_bytes());
        }
        file.extend_from_slice(&body);
        let read = faces(&file);
        if count > atomos_font::MOST_FACES {
            assert_eq!(read, Err(Malformed::Faces { count }));
        } else {
            assert_eq!(read.map(|held| held.len()), Ok(256));
        }
    }
    assert_eq!(
        Malformed::Faces { count: 0 }.to_string(),
        "the collection says it holds 0 faces, where a collection holds at least one and at most \
         256"
    );
}

/// Verifies: REQ-IMAGE-359. Technique: partition. Oracle: specification.
#[test]
fn what_is_no_font_or_lacks_its_names_or_its_right_is_refused_by_name() {
    assert!(matches!(faces(b""), Err(Malformed::NoFont { .. })));
    assert!(matches!(
        faces(b"wOFF\x00\x01\x00\x00 a web font's wrapping"),
        Err(Malformed::NoFont { .. })
    ));
    let program = Face::SansRegular.program();
    assert_eq!(
        faces(&without(program, *b"OS/2", *b"OS/3")),
        Err(Malformed::Table { table: "OS/2" })
    );
    assert_eq!(
        faces(&without(program, *b"name", *b"namx")),
        Err(Malformed::Table { table: "name" })
    );
    // What the metrics are read from is read for every face.
    assert_eq!(
        faces(&without(program, *b"cmap", *b"cmaq")),
        Err(Malformed::Table { table: "cmap" })
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IMAGE-359. Technique: property. Oracle: invariant.
    #[test]
    fn any_bytes_are_read_into_faces_or_refused_without_a_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
        let _ = faces(&bytes);
    }

    /// Verifies: REQ-IMAGE-359. Technique: metamorphic. Oracle: relation:
    /// a font read into its one face is read for its metrics too, and its
    /// right is the one its bytes were given.
    #[test]
    fn a_face_with_any_fs_type_reads_with_that_right_and_its_metrics(fs_type in proptest::num::u16::ANY) {
        let program = with_fs_type(Face::MonoRegular.program(), fs_type);
        let held = one(&program);
        proptest::prop_assert_eq!(held.embedding, Embedding::of(fs_type));
        proptest::prop_assert!(read(&program).is_ok());
    }
}
