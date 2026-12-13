// SPDX-License-Identifier: Apache-2.0

//! The fuzz targets' seeds for the two readers held to a checksum, read
//! here as the targets read them: as they are, and changed byte by byte
//! with their checksum made again. Unsealed, every change stops at the
//! checksum; sealed again, none does -- so a mutation the fuzzer makes
//! reaches the entries, the paths, the extensions, the names and the
//! offsets behind it.

use atomos_revision::{index, pack};

/// The seeds of the fuzz target `target`, by name.
fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let directory = format!("{}/../../fuzz/corpus/{target}", env!("CARGO_MANIFEST_DIR"));
    let mut seeds: Vec<(String, Vec<u8>)> = std::fs::read_dir(&directory)
        .expect("the corpus")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("a seed"),
            )
        })
        .collect();
    seeds.sort();
    assert!(!seeds.is_empty(), "{directory} holds no seed");
    seeds
}

/// `bytes` with one bit of the byte at `at` turned over, and its last
/// twenty bytes the SHA-1 of the rest again where `sealed`.
fn changed(bytes: &[u8], at: usize, sealed: bool) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at] ^= 0x01;
    if sealed {
        let end = changed.len() - 20;
        let checksum = openssl::sha::sha1(&changed[..end]);
        changed[end..].copy_from_slice(&checksum);
    }
    changed
}

#[test]
fn every_change_to_an_index_seed_reaches_the_entries_once_sealed_again() {
    for (name, seed) in seeds("read_git_index") {
        let read = index::Index::read(&seed).expect("a seed reads");
        assert!(!read.entries().is_empty(), "{name}");
        let body = seed.len() - 20;
        let mut parsed = 0;
        for at in 12..body {
            assert_eq!(
                index::Index::read(&changed(&seed, at, false)),
                Err(index::Error::Checksum),
                "{name}, byte {at}, unsealed"
            );
            let sealed = index::Index::read(&changed(&seed, at, true));
            assert_ne!(sealed, Err(index::Error::Checksum), "{name}, byte {at}");
            parsed += usize::from(matches!(
                sealed,
                Ok(_) | Err(index::Error::Malformed(_) | index::Error::Extension(_))
            ));
        }
        assert_eq!(
            parsed,
            body - 12,
            "{name}: every change read past the checksum"
        );
    }
}

#[test]
fn every_change_to_a_pack_index_seed_reaches_the_names_once_sealed_again() {
    let mut indexes = 0;
    for (name, seed) in seeds("read_pack_index") {
        let Ok(read) = pack::Index::read(&seed) else {
            // The seed of an object's header, which the same target reads.
            assert!(pack::Header::read(&seed).is_ok(), "{name}");
            continue;
        };
        indexes += 1;
        let first = &seed[8 + 1024..8 + 1024 + 20];
        assert!(
            read.offset(first.try_into().expect("a name")).is_some(),
            "{name}"
        );
        let body = seed.len() - 20;
        for at in 8..body {
            // Unsealed, refused: by the checksum, or by the fan-out table's
            // shape, which is read before it.
            assert!(
                pack::Index::read(&changed(&seed, at, false)).is_err(),
                "{name}, byte {at}, unsealed"
            );
            let sealed = pack::Index::read(&changed(&seed, at, true));
            assert_ne!(sealed, Err(pack::Error::Checksum), "{name}, byte {at}");
            // Behind the fan-out table, every change is read by what reads
            // the names, their checksums, the offsets and the pack's sum.
            if at >= 8 + 1024 {
                assert!(
                    matches!(
                        sealed,
                        Ok(_)
                            | Err(pack::Error::Malformed(
                                "its names are out of order"
                                    | "the fan-out table miscounts its names"
                                    | "an offset points past its table of large ones"
                            ))
                    ),
                    "{name}, byte {at}: {sealed:?}"
                );
            }
        }
    }
    assert_eq!(indexes, 1, "one seed is a pack's index");
}
