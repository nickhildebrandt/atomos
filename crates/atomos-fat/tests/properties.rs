// SPDX-License-Identifier: Apache-2.0

//! Properties of the one FAT implementation over trees it is given: every
//! tree within FAT12's, FAT16's and FAT32's limits is written, read back as
//! it was given -- each name as it was spelled, each file's bytes -- and
//! found clean by the check, whose rules hold every short name and alias
//! unique in its directory (fatgen103).

use atomos_fat::boot::{Kind, Sector};
use atomos_fat::check::{self, Volume};
use atomos_fat::read::Reader;
use atomos_fat::write::{self, File, Format, Layout, Room};
use proptest::prelude::{Strategy, any, prop_oneof};

/// A name of the set atomos writes: an eight-and-three name in upper case,
/// or a long one of letters, digits and `. _ + -` -- many alike, so that
/// aliases collide and take their numbers.
fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        "[A-Z0-9_]{1,8}(\\.[A-Z0-9]{1,3})?",
        "[a-z]{1,3}[A-Za-z0-9_+-]{0,30}(\\.[a-z]{1,4})?",
        "atomos_2026121[0-9]T0[0-9]00Z(\\+[0-3]-[0-3])?\\.efi",
    ]
}

/// Whether `one` and `two` name one directory, the same in any case, in
/// two spellings: the writer refuses that as a name asked for twice.
fn spelled_otherwise(one: &str, two: &str) -> bool {
    one.match_indices('/').any(|(at, _)| {
        let directory = one.get(..at);
        two.match_indices('/').any(|(other_at, _)| {
            directory
                .zip(two.get(..other_at))
                .is_some_and(|(a, b)| a != b && a.eq_ignore_ascii_case(b))
        })
    })
}

/// A tree of up to forty files, up to three directories deep, of up to
/// three clusters of 512 bytes each.
fn tree() -> impl Strategy<Value = Vec<(String, Vec<u8>)>> {
    proptest::collection::vec(
        (
            proptest::collection::vec(name(), 1..=4),
            proptest::collection::vec(any::<u8>(), 0..1_600),
        ),
        0..40,
    )
    .prop_map(|files| {
        let mut kept: Vec<(String, Vec<u8>)> = Vec::new();
        for (parts, contents) in files {
            let path = parts.join("/");
            // FAT finds a name in any case: a path that is, in any case, a
            // file or a directory already kept is a tree no volume holds,
            // and so is one that spells a directory already kept in another
            // case (`Y/A` and `y/B`), since a directory has one name.
            let clashes = kept.iter().any(|(other, _)| {
                let (one, two) = (path.to_ascii_uppercase(), other.to_ascii_uppercase());
                one == two
                    || one.starts_with(&format!("{two}/"))
                    || two.starts_with(&format!("{one}/"))
                    || spelled_otherwise(&path, other)
            });
            if !clashes {
                kept.push((path, contents));
            }
        }
        kept
    })
}

/// The sectors a volume of `kind` has at clusters of 512 bytes, room for
/// any tree here.
fn room_for_any_tree(kind: Kind) -> u32 {
    match kind {
        Kind::Fat12 => 4_000,
        Kind::Fat16 => 40_000,
        Kind::Fat32 => 70_000,
    }
}

proptest::proptest! {
    // Fewer than the tier's count: each case writes, reads and checks
    // three volumes of its own.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-BOOT-88, REQ-BOOT-241, REQ-BOOT-242, REQ-BOOT-243. Technique: property.
    /// Oracle: relation.
    #[test]
    fn every_tree_is_written_read_back_as_given_and_found_clean(
        tree in tree(),
        kind in proptest::sample::select(&[Kind::Fat12, Kind::Fat16, Kind::Fat32][..]),
    ) {
        let files: Vec<File<'_>> = tree
            .iter()
            .map(|(path, contents)| File { path, contents })
            .collect();
        let format = Format {
            kind: Some(kind),
            cluster: Some(512),
            label: *b"NO NAME    ",
            serial: 7,
            room: Room::Whole,
        };
        let layout = Layout {
            hidden: 0,
            sectors: room_for_any_tree(kind),
            sector: Sector::Bytes512,
        };
        let volume = match write::write(&files, layout, &format) {
            Ok(volume) => volume,
            // A FAT12 or FAT16 root of more names than its 512 entries.
            Err(write::Error::RootFull { .. }) => return Ok(()),
            Err(other) => panic!("{}", atomos_error::said(&other)),
        };
        let reader = Reader::open(&volume, 0, volume.bytes).expect("readable");
        proptest::prop_assert_eq!(reader.geometry().kind, kind);
        let mut read = reader.files().expect("every file");
        read.sort();
        let mut given = tree.clone();
        given.sort();
        proptest::prop_assert_eq!(read, given);
        let report = check::check(
            &volume,
            Volume { at: 0, bytes: volume.bytes, first: Some(0) },
        )
        .expect("read");
        proptest::prop_assert!(report.clean(), "{:#?}", report.findings);
    }
}

/// Verifies: REQ-BOOT-241. Technique: example (the case proptest found on
/// a gate, its two paths cut short). Oracle: specification -- a directory
/// has one name in any case (fatgen103), so the writer refuses a second
/// spelling and the trees above never ask for one.
#[test]
fn a_directory_spelled_in_two_cases_is_one_name_asked_for_twice() {
    let files = [
        File {
            path: "Y/A",
            contents: b"a",
        },
        File {
            path: "y/atomos_20261215T0500Z.efi",
            contents: b"b",
        },
    ];
    let format = Format {
        kind: Some(Kind::Fat12),
        cluster: Some(512),
        label: *b"NO NAME    ",
        serial: 7,
        room: Room::Whole,
    };
    let layout = Layout {
        hidden: 0,
        sectors: room_for_any_tree(Kind::Fat12),
        sector: Sector::Bytes512,
    };
    assert!(matches!(
        write::write(&files, layout, &format),
        Err(write::Error::Twice { .. })
    ));
    assert!(spelled_otherwise("y/atomos_20261215T0500Z.efi", "Y/A"));
    assert!(!spelled_otherwise("Y/B", "Y/A"));
    assert!(!spelled_otherwise("YB", "Y/A"));
}
