// SPDX-License-Identifier: Apache-2.0

//! The 7z reader against 7-Zip 25.01 and bsdtar 3.7.4, Debian's, pinned
//! (decision 0077): the fixtures made by 7-Zip of the sources, and made
//! again under `ATOMOS_BLESS=1`; each fixture listed and extracted by both
//! as the reader lists and extracts it; archives 7-Zip makes of any files,
//! with any coder, solid or not, read back to them; and an entry of 4 GiB
//! and a byte, past every 32-bit size.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::Path;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::sevenz::{self, Kind};
use atomos_error::said;
use atomos_testkit::golden::{self, Judged};
use proptest::prelude::*;

use super::common;
use super::sources::{self, Source};
use super::{ENCRYPTED, FIXTURES, limits};

/// The switches of `7z a` every fixture is made with: symbolic links stored
/// as links, one thread, and no times but the last write's.
const COMMON: [&str; 7] = [
    "a", "-snl", "-mmt=1", "-mtc=off", "-mta=off", "-bso0", "-bsp0",
];

/// The sources' names, as 7-Zip is given them.
fn source_names() -> Vec<&'static str> {
    sources::sources()
        .into_iter()
        .map(|source| match source {
            Source::File(name, _) => name.split('/').next().unwrap_or(name),
            Source::Folder(name) | Source::Link(name, _) => name,
        })
        .collect()
}

/// The archive `name` made by 7-Zip of the sources under `place`, with
/// `switches`.
fn made(place: &Path, name: &str, switches: &[&str]) -> Vec<u8> {
    let sources = place.join("sources");
    if !sources.exists() {
        std::fs::create_dir(&sources).unwrap_or_else(|error| panic!("{}", said(&error)));
        sources::lay_out(&sources);
    }
    let archive = format!("../{name}");
    let mut arguments: Vec<&str> = COMMON.to_vec();
    arguments.extend_from_slice(switches);
    arguments.push(&archive);
    let names = source_names();
    arguments.extend(names.iter().copied());
    let _ = common::oracle::asked(&common::oracle::SEVENZIP, &arguments, &sources);
    std::fs::read(place.join(name)).unwrap_or_else(|error| panic!("{name}: {}", said(&error)))
}

/// What 7-Zip says of the archive of `bytes`, laid under `place` as
/// `file`: it tests it whole, and lists each item's path, size,
/// attributes, CRC-32, encryption and methods -- what an archive made again
/// of the same sources keeps, where its bytes, its packed sizes among
/// them, may move.
fn tested_and_listed(place: &Path, file: &str, bytes: &[u8]) -> Vec<Vec<String>> {
    std::fs::write(place.join(file), bytes)
        .unwrap_or_else(|error| panic!("{file}: {}", said(&error)));
    let _ = common::oracle::asked(
        &common::oracle::SEVENZIP,
        &["t", "-psecret", "-bso0", "-bsp0", file],
        place,
    );
    let listing = common::oracle::asked(
        &common::oracle::SEVENZIP,
        &["l", "-slt", "-psecret", file],
        place,
    );
    common::oracle::seven_zip_items(&listing)
        .iter()
        .map(|item| {
            ["Path", "Size", "Attributes", "CRC", "Encrypted", "Method"]
                .iter()
                .map(|key| item.get(*key).cloned().unwrap_or_default())
                .collect()
        })
        .collect()
}

/// Verifies: M12.29. Technique: differential -- the fixtures are what
/// 7-Zip 25.01 makes of the sources with each coder, made again each run
/// and held to the fixture as 7-Zip tests and lists both (blessed, made
/// anew). Oracle: reference (7-Zip's own test and listing of an archive).
#[test]
#[ignore = "an oracle: needs 7z, and the mechanism stage runs it"]
fn the_fixtures_are_7_zip_s_archives_of_the_sources() {
    let place = common::place("7z-fixtures");
    for (name, switches) in FIXTURES.iter().chain(&ENCRYPTED) {
        let bytes = made(place.path(), name, switches);
        let made_again = tested_and_listed(place.path(), &format!("again-{name}"), &bytes);
        let _ = golden::held_by(common::made_by_7_zip().join(name), &bytes, |fixture| {
            let kept = tested_and_listed(place.path(), &format!("kept-{name}"), fixture);
            Some(if kept == made_again {
                Judged::Alike("7-Zip tests both whole and lists their items alike".to_owned())
            } else {
                Judged::Differs(format!(
                    "7-Zip lists {kept:?}, and {made_again:?} made again"
                ))
            })
        });
    }
}

/// Verifies: M12.29. Technique: differential -- every fixture listed by
/// 7-Zip and by the reader alike: each item's path, whether it is a
/// folder, its size, its CRC-32, whether it is encrypted, and the order.
/// Oracle: reference (7-Zip 25.01's listing).
#[test]
#[ignore = "an oracle: needs 7z, and the mechanism stage runs it"]
fn seven_zip_lists_every_fixture_as_the_reader_does() {
    let place = common::place("7z-list");
    for (name, _) in FIXTURES.iter().chain(&ENCRYPTED[..1]) {
        std::fs::write(place.path().join(name), common::seven_zip_archive(name))
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let listing = common::oracle::asked(
            &common::oracle::SEVENZIP,
            &["l", "-slt", "-psecret", name],
            place.path(),
        );
        let items = common::oracle::seven_zip_items(&listing);
        let bytes = common::seven_zip_archive(name);
        let archive = sevenz::read(&mut Cursor::new(&bytes), &limits())
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        assert_eq!(items.len(), archive.entries().len(), "{name}: {listing}");
        for (entry, item) in archive.entries().iter().zip(&items) {
            let field = |key: &str| item.get(key).map_or("", String::as_str);
            let what = format!("{name}: {}", entry.name);
            assert_eq!(field("Path"), entry.name, "{what}");
            // 7-Zip's listing of a 7z archive says a folder by its
            // attributes, Windows' `D` first.
            assert_eq!(
                field("Attributes").starts_with('D'),
                entry.kind == Kind::Directory,
                "{what}"
            );
            assert_eq!(field("Size"), entry.size.to_string(), "{what}");
            let crc = entry
                .crc
                .map_or_else(String::new, |crc| format!("{crc:08X}"));
            assert_eq!(field("CRC"), crc, "{what}");
            assert_eq!(field("Encrypted") == "+", entry.encrypted, "{what}");
        }
    }
}

/// The fixtures bsdtar 3.7.4 neither lists whole nor extracts: its
/// libarchive does not know RISC-V's branch converter ("Unexpected codec
/// ID: b"), and takes a filter over PPMd or bzip2 for damage ("Damaged
/// 7-Zip archive: Unknown error -1"), where 7-Zip extracts them.
const BEYOND_BSDTAR: [&str; 3] = ["riscv.7z", "bcj-ppmd.7z", "delta-bzip2.7z"];

/// Verifies: M12.29. Technique: differential -- every fixture extracted by
/// 7-Zip and by bsdtar, each file's bytes the reader's; bsdtar lists the
/// same names. Oracle: reference (7-Zip 25.01's and bsdtar 3.7.4's
/// extraction).
#[test]
#[ignore = "an oracle: needs 7z and bsdtar, and the mechanism stage runs it"]
fn seven_zip_and_bsdtar_extract_every_fixture_to_the_reader_s_bytes() {
    let place = common::place("7z-extract");
    for (name, _) in FIXTURES {
        let bytes = common::seven_zip_archive(name);
        std::fs::write(place.path().join(name), &bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let archive = sevenz::read(&mut Cursor::new(&bytes), &limits())
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let data = super::extracted(&bytes, &archive)
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let by_7z = format!("{name}.7z-out");
        let into = format!("-o{by_7z}");
        let _ = common::oracle::asked(
            &common::oracle::SEVENZIP,
            &["x", "-snl", "-bso0", "-bsp0", into.as_str(), name],
            place.path(),
        );
        let by_bsdtar = place.path().join(format!("{name}.bsdtar-out"));
        std::fs::create_dir(&by_bsdtar).unwrap_or_else(|error| panic!("{}", said(&error)));
        let archive_path = place.path().join(name);
        let archive_path = archive_path.to_string_lossy();
        let extractors = if BEYOND_BSDTAR.contains(&name) {
            vec![("7-Zip", place.path().join(&by_7z))]
        } else {
            let _ = common::oracle::asked(
                &common::oracle::BSDTAR,
                &["-xf", archive_path.as_ref()],
                &by_bsdtar,
            );
            let listing =
                common::oracle::asked(&common::oracle::BSDTAR, &["-tf", name], place.path());
            let mut listed: Vec<&str> = listing
                .lines()
                .map(|line| line.trim_end_matches('/'))
                .collect();
            listed.sort_unstable();
            let mut names: Vec<&str> = archive
                .entries()
                .iter()
                .map(|entry| entry.name.as_str())
                .collect();
            names.sort_unstable();
            assert_eq!(listed, names, "{name}");
            vec![
                ("7-Zip", place.path().join(&by_7z)),
                ("bsdtar", by_bsdtar.clone()),
            ]
        };

        for entry in archive.entries() {
            if entry.kind != Kind::File {
                continue;
            }
            for (by, root) in &extractors {
                let theirs = std::fs::read(root.join(&entry.name)).unwrap_or_else(|error| {
                    panic!("{name}: {by}: {}: {}", entry.name, said(&error))
                });
                assert!(
                    data.get(&entry.name) == Some(&theirs),
                    "{name}: {by} extracts {} otherwise",
                    entry.name
                );
            }
        }
    }
}

/// The coders an archive of any files is made with: 7-Zip's methods.
const METHODS: [&str; 6] = ["LZMA2", "LZMA", "PPMd", "BZip2", "Deflate", "Copy"];

proptest! {
    // 7-Zip is started twice for each case.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Verifies: M12.29. Technique: property, differential (any files
    /// 7-Zip packs, with any method, solid or not, the reader lists with
    /// their sizes and extracts to their bytes). Oracle: reference (the
    /// files 7-Zip was given).
    #[test]
    #[ignore = "an oracle: needs 7z, and the mechanism stage runs it"]
    fn any_files_7_zip_packs_are_read_back_to_their_bytes(
        files in proptest::collection::btree_map(
            "[a-z]{1,8}(/[a-z]{1,8})?",
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..3000),
                (any::<u8>(), 0_usize..50_000).prop_map(|(byte, length)| vec![byte; length]),
            ],
            1..8,
        ),
        method in 0..METHODS.len(),
        solid in any::<bool>(),
    ) {
        let place = common::place("7z-any");
        let sources = place.path().join("sources");
        let mut given = BTreeMap::new();
        for (name, bytes) in &files {
            let path = sources.join(name);
            // A name that is another's folder is laid out as that folder's.
            if std::fs::create_dir_all(path.parent().unwrap_or(&sources)).is_err()
                || std::fs::write(&path, bytes).is_err()
            {
                continue;
            }
            given.insert(name.clone(), bytes.clone());
        }
        let method = format!("-m0={}", METHODS[method]);
        let solid = if solid { "-ms=on" } else { "-ms=off" };
        let _ = common::oracle::asked(
            &common::oracle::SEVENZIP,
            &["a", "-mmt=1", "-bso0", "-bsp0", &method, solid, "../any.7z", "."],
            &sources,
        );
        let bytes = std::fs::read(place.path().join("any.7z")).unwrap_or_else(|error| panic!("{}", said(&error)));
        let archive = sevenz::read(&mut Cursor::new(&bytes), &limits()).unwrap_or_else(|error| panic!("{}", said(&error)));
        let data = super::extracted(&bytes, &archive).unwrap_or_else(|error| panic!("{}", said(&error)));
        for (name, bytes) in &given {
            let listed = archive.entries().iter().find(|entry| entry.name == *name);
            prop_assert_eq!(listed.map(|entry| entry.size), Some(bytes.len() as u64));
            prop_assert!(data.get(name) == Some(bytes), "{} is not what 7-Zip was given", name);
        }
    }
}

/// Verifies: M12.29 (the brief: a 4 GiB + 1 entry). Technique: boundary
/// (a size past 32 bits by a byte). Oracle: specification -- a sparse file
/// of zeros 7-Zip packed, its size and its CRC-32 the reader's.
#[test]
#[ignore = "an oracle: needs 7z, and the mechanism stage runs it"]
fn an_entry_of_four_gibibytes_and_a_byte_is_listed_and_extracted_whole() {
    const SIZE: u64 = (4 << 30) + 1;
    let place = common::place("7z-large");
    let sources = place.path().join("sources");
    std::fs::create_dir(&sources).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::File::create(sources.join("large"))
        .and_then(|file| file.set_len(SIZE))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = common::oracle::asked(
        &common::oracle::SEVENZIP,
        &["a", "-mx=1", "-bso0", "-bsp0", "../large.7z", "large"],
        &sources,
    );
    let bytes = std::fs::read(place.path().join("large.7z"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let read_limits = Limits {
        ratio: u64::MAX,
        ..Limits::default()
    };
    let archive = sevenz::read(&mut Cursor::new(&bytes), &read_limits)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(archive.entries()[0].size, SIZE);
    // The CRC-32 of 4 GiB and a byte of zeros.
    let mut sum = !0_u32;
    let zeros = vec![0_u8; 1 << 20];
    let mut left = SIZE;
    while left != 0 {
        let piece = usize::try_from(left.min(1 << 20)).unwrap_or(1 << 20);
        sum = atomos_checksum::IEEE.update(sum, &zeros[..piece]);
        left -= piece as u64;
    }
    assert_eq!(archive.entries()[0].crc, Some(!sum));
    let mut handed = 0_u64;
    archive
        .extract(&mut Cursor::new(&bytes), &[0], |_, data| {
            let mut piece = vec![0_u8; 1 << 20];
            loop {
                let read = data.read(&mut piece)?;
                if read == 0 {
                    return Ok::<(), sevenz::Error>(());
                }
                assert!(piece[..read].iter().all(|byte| *byte == 0));
                handed += read as u64;
            }
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(handed, SIZE);
}
