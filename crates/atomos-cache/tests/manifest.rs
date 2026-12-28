// SPDX-License-Identifier: Apache-2.0

//! A manifest's one form, held to any tree and any damage: every manifest
//! is read back as it was written, and a reading succeeds only where the
//! bytes are the very ones the manifest is written as -- so that a
//! manifest's name names one manifest (roadmap M15.123).

use std::collections::BTreeMap;

use atomos_cache::content::manifest::{Manifest, Part};
use atomos_cache::content::tree::{CAPABILITY, Malformed, Times, normal, top};
use atomos_tree_digest::{Body, Entry, LINK_MODE, Time, Tree};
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
    /// A further name of the first file in the tree, where there is one.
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

/// A tree in the normal form: every directory of every path an entry,
/// every leaf what `leaves` made of it, times one for all or each its own,
/// and the first file's further names numbered alike with it.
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
                Some((seconds, nanoseconds)) => Times::Epoch(Time {
                    seconds,
                    nanoseconds,
                }),
                None => Times::Own,
            };
            let time = |index: usize| match times_of {
                Times::Epoch(moment) => moment,
                Times::Own => {
                    let (seconds, nanoseconds) = times[index % times.len()];
                    Time {
                        seconds,
                        nanoseconds,
                    }
                }
            };
            let mut entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
            // Every directory first, so that no leaf is laid over one.
            for path in &paths {
                let names: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
                for depth in 1..names.len() {
                    let index = entries.len();
                    entries.insert(
                        names[..depth].join(&b'/'),
                        Entry::new(Body::Directory, modes[index % modes.len()]).at(time(index)),
                    );
                }
            }
            let mut further = Vec::new();
            for (index, path) in paths.iter().enumerate() {
                if entries.contains_key(path) {
                    continue;
                }
                let first_file = entries
                    .iter()
                    .find(|(_, entry)| matches!(entry.body, Body::File { .. }))
                    .map(|(path, entry)| (path.clone(), entry.clone()))
                    .filter(|(first, _)| first < path);
                let entry = match (&leaves[index % leaves.len()], first_file) {
                    (Leaf::Hardlink, Some((first, file))) => {
                        further.push(first);
                        file
                    }
                    (Leaf::SymbolicLink(target), _) => Entry::link(target.clone()).at(time(index)),
                    (Leaf::File(mode, content, length, capability), _) => {
                        let file = Entry::new(
                            Body::File {
                                content: *content,
                                length: *length,
                                node: None,
                            },
                            *mode,
                        )
                        .at(time(index));
                        match capability {
                            Some(capability) => file.attribute(CAPABILITY, capability.clone()),
                            None => file,
                        }
                    }
                    (Leaf::Hardlink, None) => Entry::new(Body::Directory, 0o755).at(time(index)),
                };
                entries.insert(path.clone(), entry);
            }
            // The first file and its further names, one file of several.
            if let Some(first) = further.first().cloned() {
                let held = entries[&first].clone();
                for entry in entries.values_mut() {
                    if *entry == held
                        && let Body::File { node, .. } = &mut entry.body
                    {
                        *node = Some(0);
                    }
                }
            }
            let mut tree = Tree::new(top(times_of));
            for (path, entry) in entries {
                tree.insert(path, entry);
            }
            normal(&tree).expect("a tree in the normal form");
            tree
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
        "a link to nothing, longer than PATH_MAX, with a NUL in its target, or with a mode or an \
         attribute of its own"
    );
    assert_eq!(
        refused(&one_tree(&[entry(b"a", b"\x03\x01\0\0\0b")])),
        "a hard link to no file kept under an earlier path"
    );
    // Each entry's own time written where all are one: the one form
    // writes the one moment.
    let mut own = b"atomos-cache-manifest\n\x01\x00\x01".to_vec();
    own.extend(1_u64.to_le_bytes());
    own.extend(entry(b"a", &[&[0; 12][..], directory].concat()));
    assert_eq!(refused(&own), "a manifest out of its one form");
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
    let one = |times: Times, entry: Entry| {
        let mut tree = Tree::new(top(times));
        tree.insert("a", entry);
        normal(&tree)
    };
    let late = Time {
        seconds: 0,
        nanoseconds: 1_000_000_000,
    };
    let last = Time {
        seconds: 0,
        nanoseconds: 999_999_999,
    };
    let directory = || Entry::new(Body::Directory, 0o755);
    let nanoseconds = Err(Malformed(
        "a time with a second's worth of nanoseconds or more",
    ));
    assert_eq!(one(Times::Epoch(late), directory().at(late)), nanoseconds);
    assert_eq!(one(Times::Own, directory().at(late)), nanoseconds);
    assert_eq!(one(Times::Own, directory().at(last)), Ok(()));
    assert_eq!(
        one(Times::Epoch(last), directory().at(Time::at(0))),
        Err(Malformed(
            "an entry whose time is not the one the tree has for all"
        ))
    );
    let link = |length: usize| Entry::link(vec![b'x'; length]).at(last);
    assert_eq!(one(Times::Epoch(last), link(4095)), Ok(()));
    assert!(one(Times::Epoch(last), link(4096)).is_err());
    let file = || Entry::new(Body::bytes(b""), 0o644).at(last);
    let capability = |length: usize| file().attribute(CAPABILITY, vec![0; length]);
    assert_eq!(one(Times::Epoch(last), capability(65_536)), Ok(()));
    assert_eq!(
        one(Times::Epoch(last), capability(65_537)),
        Err(Malformed(
            "an attribute but a capability, or a capability longer than an attribute can be"
        ))
    );
}

/// Verifies: REQ-BUILD-8. Technique: partition, one of each thing the
/// normal form leaves out. Oracle: specification (`content::tree`, the
/// owner and the extended attributes said by the one description's fields
/// and held there).
#[test]
fn what_the_normal_form_leaves_out_is_refused_in_the_one_description() {
    let at = |entry: Entry| {
        let mut tree = Tree::new(top(Times::Own));
        tree.insert("a", entry);
        normal(&tree).map_err(|refused| refused.0)
    };
    let file = || Entry::new(Body::bytes(b"x"), 0o644);
    assert_eq!(
        at(file().owned(1000, 0)),
        Err("an entry that is not root's")
    );
    assert_eq!(
        at(file().owned(0, 1000)),
        Err("an entry that is not root's")
    );
    assert_eq!(
        at(file().attribute("user.note", "x")),
        Err("an attribute but a capability, or a capability longer than an attribute can be")
    );
    assert_eq!(
        at(Entry::new(Body::Directory, 0o755).attribute(CAPABILITY, "x")),
        Err("an attribute on a directory, which no kept tree holds")
    );
    assert!(
        at(Entry::new(
            Body::Link {
                target: b"x".to_vec()
            },
            0o755
        ))
        .is_err()
    );
    assert_eq!(at(Entry::link("x")).map(|()| LINK_MODE), Ok(0o777));
    for kind in [
        Body::Fifo,
        Body::Socket,
        Body::CharacterDevice { device: 1 },
        Body::BlockDevice { device: 1 },
        Body::Summarised {
            of: "library interface",
            digest: [0; 32],
        },
    ] {
        assert_eq!(
            at(Entry::new(kind, 0o644)),
            Err("a summarised file, a device, a FIFO or a socket, which no kept tree holds")
        );
    }
    // The top: a directory of 0755, root's, with no attribute.
    for wrong in [
        Entry::new(Body::Directory, 0o700),
        Entry::new(Body::Directory, 0o755).owned(1, 1),
        Entry::new(Body::Directory, 0o755).attribute(CAPABILITY, "x"),
        Entry::new(Body::bytes(b"x"), 0o755),
    ] {
        assert!(normal(&Tree::new(wrong)).is_err());
    }
    // A file of several names: numbered from 0 in its first name's order,
    // alike under each, never of one name.
    let named = |numbers: &[(&str, Option<u64>, &[u8])]| {
        let mut tree = Tree::new(top(Times::Own));
        for (path, node, bytes) in numbers {
            let body = match Body::bytes(bytes) {
                Body::File {
                    content, length, ..
                } => Body::File {
                    content,
                    length,
                    node: *node,
                },
                other => other,
            };
            tree.insert(*path, Entry::new(body, 0o644));
        }
        normal(&tree).map_err(|refused| refused.0)
    };
    assert_eq!(named(&[("a", Some(0), b"x"), ("b", Some(0), b"x")]), Ok(()));
    assert_eq!(
        named(&[("a", Some(1), b"x"), ("b", Some(1), b"x")]),
        Err("a file of several names numbered out of the order of their paths")
    );
    assert_eq!(
        named(&[("a", Some(0), b"x"), ("b", Some(0), b"y")]),
        Err("a further name of a file that is not alike under it")
    );
    assert_eq!(
        named(&[("a", Some(0), b"x")]),
        Err("a file of one name numbered as of several")
    );
}
