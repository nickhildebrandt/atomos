// SPDX-License-Identifier: Apache-2.0

//! The 7z reader (roadmap M12.29) held to what is not it (§7): archives
//! 7-Zip 25.01 made of the same sources with each coder it writes
//! (`data/7z`, which the reader program's tests read too, made again by
//! `oracles.rs` under `ATOMOS_BLESS=1`)
//! -- LZMA, LZMA2, PPMd, bzip2, Deflate, Copy, every branch converter,
//! BCJ2 and Delta, solid and not, the header packed and plain, encrypted
//! data and encrypted names -- each read and extracted to the sources'
//! bytes, or refused as encrypted; and bytes no archive holds, and
//! archives cut or changed anywhere, read or refused, never a panic.

mod common;
#[path = "sevenz/oracles.rs"]
mod oracles;
#[path = "sevenz/sources.rs"]
mod sources;

use std::collections::BTreeMap;
use std::io::Cursor;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::sevenz::{self, Archive, Error, Kind};
use atomos_error::said;
use proptest::prelude::*;

use sources::{MODIFIED, Source, sources};

/// Each fixture, the switches of `7z a` that made it after the ones every
/// fixture has (`oracles::COMMON`), and whether its data is encrypted.
pub(crate) const FIXTURES: [(&str, &[&str]); 18] = [
    ("lzma2.7z", &["-m0=LZMA2"]),
    ("lzma.7z", &["-m0=LZMA", "-ms=off", "-mhc=off"]),
    ("ppmd.7z", &["-m0=PPMd:mem=16m:o=6"]),
    ("bzip2.7z", &["-m0=BZip2"]),
    ("deflate.7z", &["-m0=Deflate"]),
    ("copy.7z", &["-m0=Copy"]),
    ("bcj.7z", &["-m0=BCJ", "-m1=LZMA2"]),
    (
        "bcj2.7z",
        &[
            "-m0=BCJ2",
            "-m1=LZMA2",
            "-m2=LZMA",
            "-m3=LZMA",
            "-mb0s0:1",
            "-mb0s1:2",
            "-mb0s2:3",
        ],
    ),
    ("delta.7z", &["-m0=Delta:4", "-m1=LZMA2"]),
    ("arm64.7z", &["-m0=ARM64", "-m1=LZMA2"]),
    ("arm.7z", &["-m0=ARM", "-m1=LZMA2"]),
    ("armt.7z", &["-m0=ARMT", "-m1=LZMA2"]),
    ("ppc.7z", &["-m0=PPC", "-m1=LZMA2"]),
    ("sparc.7z", &["-m0=SPARC", "-m1=LZMA2"]),
    ("ia64.7z", &["-m0=IA64", "-m1=LZMA2"]),
    ("riscv.7z", &["-m0=RISCV", "-m1=LZMA2"]),
    // A filter over a coder other than LZMA's, as 7-Zip lays BCJ over any
    // method for a program.
    ("bcj-ppmd.7z", &["-m0=BCJ", "-m1=PPMd"]),
    ("delta-bzip2.7z", &["-m0=Delta:4", "-m1=BZip2"]),
];

/// The fixtures whose data 7z's AES encrypts: names shown, and hidden.
pub(crate) const ENCRYPTED: [(&str, &[&str]); 2] = [
    ("encrypted.7z", &["-m0=LZMA2", "-psecret"]),
    ("hidden.7z", &["-m0=LZMA2", "-psecret", "-mhe=on"]),
];

/// The bounds the fixtures are read within: a folder's coders may take
/// 64 MiB, as the reader's 1 GiB holds too, and LZMA's ratio is no bound.
fn limits() -> Limits {
    Limits {
        ratio: u64::MAX,
        memory: 64 << 20,
        ..Limits::default()
    }
}

/// The fixture `name`, read.
fn fixture(name: &str) -> (Vec<u8>, Result<Archive, Error>) {
    let bytes = common::seven_zip_archive(name);
    let read = sevenz::read(&mut Cursor::new(&bytes), &limits());
    (bytes, read)
}

/// Every entry's data of `archive`, extracted at once, by name.
fn extracted(bytes: &[u8], archive: &Archive) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let all: Vec<usize> = (0..archive.entries().len()).collect();
    let mut out = BTreeMap::new();
    archive.extract(&mut Cursor::new(bytes), &all, |number, data| {
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes)?;
        out.insert(archive.entries()[number].name.clone(), bytes);
        Ok::<(), Error>(())
    })?;
    Ok(out)
}

/// What each source is in an archive: its kind and its data, by name; the
/// folders 7-Zip adds for the sources' paths among them.
fn expected() -> BTreeMap<String, (Kind, Vec<u8>)> {
    let mut out = BTreeMap::new();
    for source in sources() {
        match source {
            Source::File(name, bytes) => {
                if let Some((parent, _)) = name.rsplit_once('/') {
                    out.insert(parent.to_owned(), (Kind::Directory, Vec::new()));
                }
                out.insert(name.to_owned(), (Kind::File, bytes));
            }
            Source::Folder(name) => {
                out.insert(name.to_owned(), (Kind::Directory, Vec::new()));
            }
            Source::Link(name, target) => {
                out.insert(
                    name.to_owned(),
                    (Kind::SymbolicLink, target.as_bytes().to_vec()),
                );
            }
        }
    }
    out
}

/// Verifies: M12.29 (7z read with every coder 7-Zip writes; a solid folder
/// decoded once). Technique: partition (each coder, solid and not, the
/// header packed and plain). Oracle: specification -- the sources 7-Zip
/// was given, byte for byte.
#[test]
fn every_coder_7_zip_writes_reads_back_to_the_sources_it_was_given() {
    let expected = expected();
    for (name, _) in FIXTURES {
        let (bytes, read) = fixture(name);
        let archive = read.unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let kinds: BTreeMap<String, Kind> = archive
            .entries()
            .iter()
            .map(|entry| (entry.name.clone(), entry.kind))
            .collect();
        let wanted: BTreeMap<String, Kind> = expected
            .iter()
            .map(|(name, (kind, _))| (name.clone(), *kind))
            .collect();
        assert_eq!(kinds, wanted, "{name}");
        for entry in archive.entries() {
            assert!(!entry.encrypted, "{name}: {}", entry.name);
            if entry.kind == Kind::File {
                assert_eq!(
                    entry.modified_unix(),
                    i64::try_from(MODIFIED).ok(),
                    "{name}: {}",
                    entry.name
                );
                assert_eq!(entry.unix_mode().map(|mode| mode & 0o400), Some(0o400));
            }
        }
        let data =
            extracted(&bytes, &archive).unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        for (entry, (_, bytes)) in &expected {
            assert!(
                data.get(entry) == Some(bytes),
                "{name}: {entry} is not its source"
            );
        }
    }
}

/// Verifies: M12.29 (encrypted 7z said as encrypted; its reading is the
/// second part's). Technique: partition. Oracle: specification.
#[test]
fn an_encrypted_archive_is_listed_with_its_encryption_or_refused_where_its_names_are_hidden() {
    let (bytes, read) = fixture(ENCRYPTED[0].0);
    let archive = read.unwrap_or_else(|error| panic!("{}", said(&error)));
    let files: Vec<_> = archive
        .entries()
        .iter()
        .filter(|entry| entry.size != 0)
        .collect();
    assert!(!files.is_empty() && files.iter().all(|entry| entry.encrypted));
    assert!(matches!(extracted(&bytes, &archive), Err(Error::Encrypted)));
    let (_, hidden) = fixture(ENCRYPTED[1].0);
    assert!(matches!(hidden, Err(Error::EncryptedHeader)));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-12, M12.29. Technique: property (any archive the
    /// reader lists, it extracts to the listed sizes and CRC-32s; any
    /// archive cut or changed is read so or refused, never a panic).
    /// Oracle: invariant.
    #[test]
    fn any_archive_cut_or_changed_is_extracted_to_what_it_lists_or_refused(
        fixture_index in 0..FIXTURES.len(),
        changes in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 0..4),
        cut in proptest::option::of(any::<proptest::sample::Index>()),
    ) {
        let mut bytes = common::seven_zip_archive(FIXTURES[fixture_index].0);
        for (at, byte) in changes {
            let at = at.index(bytes.len());
            bytes[at] = byte;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut.index(bytes.len()));
        }
        if let Ok(archive) = sevenz::read(&mut Cursor::new(&bytes), &limits()) {
            let all: Vec<usize> = (0..archive.entries().len()).collect();
            let mut whole = Vec::new();
            let _: Result<(), Error> = archive.extract(&mut Cursor::new(&bytes), &all, |number, data| {
                let mut out = Vec::new();
                data.read_to_end(&mut out)?;
                whole.push((number, out));
                Ok(())
            });
            for (number, out) in whole {
                let entry = &archive.entries()[number];
                prop_assert_eq!(out.len() as u64, entry.size);
                if let Some(crc) = entry.crc {
                    prop_assert_eq!(atomos_checksum::IEEE.checksum(&out), crc);
                }
            }
        }
    }
}
