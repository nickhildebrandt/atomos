// SPDX-License-Identifier: Apache-2.0

//! A manifest's one form, held to any tree and any damage: every manifest
//! is read back as it was written, and a reading succeeds only where the
//! bytes are the very ones the manifest is written as -- so that a
//! manifest's name names one manifest (roadmap M15.123).

use std::collections::BTreeMap;

use atomos_cache::content::Digest;
use atomos_cache::content::manifest::{Manifest, Part};
use atomos_cache::content::tree::{Entry, Kind, Malformed, Moment, RelativePath, Times, Tree};
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

/// A path of up to three names from a small alphabet, so that paths share
/// directories and come close to each other in order (`a`, `a-b`, `a/x`).
fn paths() -> impl Strategy<Value = Vec<Vec<u8>>> {
    vec(
        vec(
            prop::sample::select(vec![&b"a"[..], b"a-b", b"b", b"\xff", b"lib"]),
            1..4,
        )
        .prop_map(|names| names.join(&b'/')),
        0..12,
    )
}

/// What a leaf of a tree is, before its paths are known.
#[derive(Debug, Clone)]
enum Leaf {
    File(u32, [u8; 32], u64, Option<Vec<u8>>),
    SymbolicLink(Vec<u8>),
    /// A second name of the first file in the tree, where there is one.
    Hardlink,
}

fn leaves() -> impl Strategy<Value = Leaf> {
    prop_oneof![
        (
            0..=0o7777_u32,
            any::<[u8; 32]>(),
            any::<u64>(),
            prop::option::of(vec(any::<u8>(), 0..24))
        )
            .prop_map(|(mode, content, length, capability)| Leaf::File(
                mode, content, length, capability
            )),
        vec(1..=255_u8, 1..24).prop_map(Leaf::SymbolicLink),
        Just(Leaf::Hardlink),
    ]
}

/// A tree that holds together: every directory of every path an entry,
/// every leaf what `leaves` made of it, times one for all or each its own.
fn trees() -> impl Strategy<Value = Tree> {
    (
        paths(),
        vec(leaves(), 12),
        prop::option::of((any::<i64>(), 0..1_000_000_000_u32)),
        vec((any::<i64>(), 0..1_000_000_000_u32), 24),
        vec(0..=0o7777_u32, 24),
    )
        .prop_map(|(paths, leaves, one, times, modes)| {
            let times_of = match one {
                Some((seconds, nanoseconds)) => Times::Epoch(Moment {
                    seconds,
                    nanoseconds,
                }),
                None => Times::Own,
            };
            let moment = |index: usize| match times_of {
                Times::Epoch(moment) => moment,
                Times::Own => {
                    let (seconds, nanoseconds) = times[index % times.len()];
                    Moment {
                        seconds,
                        nanoseconds,
                    }
                }
            };
            let mut entries = BTreeMap::new();
            // Every directory first, so that no leaf is laid over one.
            for path in &paths {
                let names: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
                for depth in 1..names.len() {
                    let directory = RelativePath::new(names[..depth].join(&b'/')).expect("a path");
                    let index = entries.len();
                    entries.insert(
                        directory,
                        Entry {
                            kind: Kind::Directory {
                                mode: modes[index % modes.len()],
                            },
                            time: moment(index),
                        },
                    );
                }
            }
            for (index, path) in paths.iter().enumerate() {
                let path = RelativePath::new(path.clone()).expect("a path");
                if entries.contains_key(&path) {
                    continue;
                }
                let first_file = entries
                    .iter()
                    .find(|(_, entry)| matches!(entry.kind, Kind::File { .. }))
                    .map(|(path, _)| path.clone())
                    .filter(|first| *first < path);
                let kind = match (&leaves[index % leaves.len()], first_file) {
                    (Leaf::Hardlink, Some(file)) => Kind::Hardlink { file },
                    (Leaf::SymbolicLink(target), _) => Kind::SymbolicLink {
                        target: target.clone(),
                    },
                    (Leaf::File(mode, content, length, capability), _) => Kind::File {
                        mode: *mode,
                        content: Digest(*content),
                        length: *length,
                        capability: capability.clone(),
                    },
                    (Leaf::Hardlink, None) => Kind::Directory { mode: 0o755 },
                };
                entries.insert(
                    path,
                    Entry {
                        kind,
                        time: moment(index),
                    },
                );
            }
            Tree::new(times_of, entries).expect("a tree that holds together")
        })
}

fn manifests() -> impl Strategy<Value = Manifest> {
    btree_map(prop::sample::select(Part::ALL.to_vec()), trees(), 0..4)
        .prop_map(|parts| Manifest { parts })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-8. Technique: property. Oracle: invariant.
    #[test]
    fn a_manifest_is_read_back_as_it_was_written(manifest in manifests()) {
        // A manifest written is read back as it was, and named as it was.
        let encoded = manifest.encode();
        let decoded = Manifest::read(&encoded).expect("read back");
        prop_assert_eq!(decoded.digest(), manifest.digest());
        prop_assert_eq!(decoded, manifest);
    }

    /// Verifies: REQ-BUILD-8. Technique: property. Oracle: invariant.
    #[test]
    fn a_reading_succeeds_only_on_the_one_form(
        manifest in manifests(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
        damage in 0..3_u8,
    ) {
        // Bytes cut short, grown or with one byte changed are either
        // refused or the one form of the manifest they are read as: never
        // a second spelling of one.
        let mut bytes = manifest.encode();
        let at = at.index(bytes.len());
        match damage {
            0 => bytes[at] = byte,
            1 => bytes.truncate(at),
            _ => bytes.push(byte),
        }
        if let Ok(read) = Manifest::read(&bytes) {
            prop_assert_eq!(read.encode(), bytes);
        }
    }
}

/// Verifies: REQ-BUILD-8. Technique: syntax. Oracle: specification.
#[test]
fn a_manifest_out_of_its_one_form_is_refused_saying_why() {
    // One case for each rule of the form, as `content::manifest` writes it.
    let refused = |bytes: &[u8]| Manifest::read(bytes).expect_err("refused").0;
    assert_eq!(
        refused(b"atomos-cache-manifest\r"),
        "no manifest of this form"
    );
    assert_eq!(refused(b"atomos-cache-manifest\n"), "a manifest cut short");
    assert_eq!(refused(b"atomos-cache-manifest\n\x01\x07"), "no such part");
    assert_eq!(
        refused(b"atomos-cache-manifest\n\x02\x01\x01\0\0\0\0\0\0\0\0\x01\x01"),
        "parts out of order, or one twice"
    );
    assert_eq!(
        refused(b"atomos-cache-manifest\n\x01\x00\x02"),
        "no such kind of times"
    );
    assert_eq!(
        refused(b"atomos-cache-manifest\n\x01\x00\x00\0\0\0\0\0\0\0\0\xff\xff\xff\xff"),
        "a time with a second's worth of nanoseconds or more"
    );
    let entry = |path: &[u8], kind: &[u8]| {
        [
            &u32::try_from(path.len()).expect("short").to_le_bytes()[..],
            path,
            kind,
        ]
        .concat()
    };
    let one_tree = |entries: &[Vec<u8>]| {
        let mut bytes = b"atomos-cache-manifest\n\x01\x00\x00".to_vec();
        bytes.extend([0; 12]);
        bytes.extend((entries.len() as u64).to_le_bytes());
        for entry in entries {
            bytes.extend(entry);
        }
        bytes
    };
    let directory = b"\x00\xed\x01\0\0";
    assert_eq!(
        refused(&one_tree(&[entry(b"b", directory), entry(b"a", directory)])),
        "entries out of order, or one twice"
    );
    assert!(refused(&one_tree(&[entry(b"/a", directory)])).contains("absolute"));
    assert_eq!(
        refused(&one_tree(&[entry(b"a", b"\x09")])),
        "no such kind of entry"
    );
    assert_eq!(
        refused(&one_tree(&[entry(b"a", b"\x00\x00\x10\0\0")])),
        "a mode with bits beyond the permission bits"
    );
    assert_eq!(
        refused(&one_tree(&[entry(b"a/b", directory)])),
        "an entry whose directory is no entry of the tree"
    );
    let file = |capability: &[u8]| {
        let mut kind = vec![1];
        kind.extend(0o644_u32.to_le_bytes());
        kind.extend([0; 32]);
        kind.extend(8_u64.to_le_bytes());
        kind.extend(capability);
        kind
    };
    assert_eq!(
        refused(&one_tree(&[entry(b"a", &file(b"\x02"))])),
        "no such kind of capability"
    );
    let mut claiming = file(b"\x01");
    claiming.extend(u32::MAX.to_le_bytes());
    assert_eq!(
        refused(&one_tree(&[entry(b"a", &claiming)])),
        "a manifest cut short"
    );
    assert_eq!(
        refused(&one_tree(&[entry(b"a", b"\x02\0\0\0\0")])),
        "a link to nothing, longer than PATH_MAX, or with a NUL in its target"
    );
    assert_eq!(
        refused(&one_tree(&[entry(b"a", b"\x03\x01\0\0\0b")])),
        "a hard link to no file kept under an earlier path"
    );
    let mut trailing = one_tree(&[]);
    trailing.push(0);
    assert_eq!(refused(&trailing), "bytes after the manifest's end");
    assert_eq!(
        Manifest::read(&one_tree(&[])).map(|read| read.encode()),
        Ok(one_tree(&[]))
    );
    assert!(matches!(Manifest::read(b""), Err(Malformed(_))));
}

/// Verifies: REQ-BUILD-8. Technique: boundary. Oracle: specification.
#[test]
fn a_tree_holds_only_what_its_form_can_say() {
    // The boundaries a tree is held to whether it was read or made: a
    // moment's nanoseconds, a link's target and a capability's length.
    let entry = |kind: Kind, time: Moment| Entry { kind, time };
    let one = |times: Times, entry: Entry| {
        Tree::new(
            times,
            BTreeMap::from([(RelativePath::new(b"a".to_vec()).expect("a path"), entry)]),
        )
        .map(|_| ())
    };
    let late = Moment {
        seconds: 0,
        nanoseconds: 1_000_000_000,
    };
    let last = Moment {
        seconds: 0,
        nanoseconds: 999_999_999,
    };
    let directory = Kind::Directory { mode: 0o755 };
    let nanoseconds = Err(Malformed(
        "a time with a second's worth of nanoseconds or more",
    ));
    assert_eq!(
        one(Times::Epoch(late), entry(directory.clone(), late)),
        nanoseconds
    );
    assert_eq!(one(Times::Own, entry(directory.clone(), late)), nanoseconds);
    assert_eq!(one(Times::Own, entry(directory.clone(), last)), Ok(()));
    assert_eq!(
        one(Times::Epoch(last), entry(directory, Moment::at(0))),
        Err(Malformed(
            "an entry whose time is not the one the tree has for all"
        ))
    );
    let link = |length: usize| {
        entry(
            Kind::SymbolicLink {
                target: vec![b'x'; length],
            },
            last,
        )
    };
    assert_eq!(one(Times::Epoch(last), link(4095)), Ok(()));
    assert!(one(Times::Epoch(last), link(4096)).is_err());
    let file = |length: usize| {
        entry(
            Kind::File {
                mode: 0o644,
                content: Digest([0; 32]),
                length: 0,
                capability: Some(vec![0; length]),
            },
            last,
        )
    };
    assert_eq!(one(Times::Epoch(last), file(65_536)), Ok(()));
    assert_eq!(
        one(Times::Epoch(last), file(65_537)),
        Err(Malformed("a capability longer than an attribute can be"))
    );
}
