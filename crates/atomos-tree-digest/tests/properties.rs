// SPDX-License-Identifier: Apache-2.0

//! Any tree against its one name: read in any order it is the same, and
//! any one part of any one entry changed is another.

use std::collections::BTreeMap;

use atomos_tree_digest::{Body, Entry, Time, Tree};
use proptest::prelude::*;

/// Any entry a reader can find.
fn entry() -> impl Strategy<Value = Entry> {
    let body = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..8).prop_map(|bytes| Body::bytes(&bytes)),
        any::<[u8; 32]>().prop_map(|digest| Body::Summarised {
            of: "library interface",
            digest
        }),
        Just(Body::Directory),
        proptest::collection::vec(1_u8..=255, 1..8).prop_map(|target| Body::Link { target }),
        Just(Body::Fifo),
        any::<u64>().prop_map(|device| Body::CharacterDevice { device }),
    ];
    (
        body,
        0_u32..=0o7777,
        any::<u32>(),
        any::<u32>(),
        any::<i64>(),
        0_u32..1_000_000_000,
        proptest::collection::btree_map(
            proptest::collection::vec(any::<u8>(), 1..4),
            proptest::collection::vec(any::<u8>(), 0..4),
            0..3,
        ),
    )
        .prop_map(
            |(body, mode, uid, gid, seconds, nanoseconds, attributes)| Entry {
                body,
                mode,
                uid,
                gid,
                time: Time {
                    seconds,
                    nanoseconds,
                },
                attributes,
            },
        )
}

/// Any listing of a directory's entries, by distinct paths.
fn listing() -> impl Strategy<Value = BTreeMap<Vec<u8>, Entry>> {
    proptest::collection::btree_map(
        proptest::collection::vec(
            proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'b')], 1..3),
            1..4,
        )
        .prop_map(|names| names.join(&b'/')),
        entry(),
        1..12,
    )
}

/// The tree of `listing`, its entries inserted in `order`.
fn read(listing: &BTreeMap<Vec<u8>, Entry>, order: &[usize]) -> Tree {
    let entries: Vec<(&Vec<u8>, &Entry)> = listing.iter().collect();
    let mut tree = Tree::new(Entry::new(Body::Directory, 0o755));
    for index in order {
        let (path, entry) = entries[*index];
        tree.insert(path.clone(), entry.clone());
    }
    tree
}

/// One part of `entry` changed, chosen by `part`.
fn changed(entry: &Entry, part: u8) -> Entry {
    let mut other = entry.clone();
    match part % 7 {
        0 => other.mode ^= 0o001,
        1 => other.uid = other.uid.wrapping_add(1),
        2 => other.gid = other.gid.wrapping_add(1),
        3 => other.time.seconds = other.time.seconds.wrapping_add(1),
        4 => other.time.nanoseconds = (other.time.nanoseconds + 1) % 1_000_000_000,
        5 => {
            let count = other.attributes.len();
            other
                .attributes
                .insert(vec![0xff; 5], vec![u8::try_from(count).unwrap_or(0)]);
        }
        _ => {
            other.body = match &other.body {
                Body::File {
                    content,
                    length,
                    node,
                } => {
                    let mut content = *content;
                    content[0] ^= 1;
                    Body::File {
                        content,
                        length: *length,
                        node: *node,
                    }
                }
                Body::Summarised { of, digest } => {
                    let mut digest = *digest;
                    digest[0] ^= 1;
                    Body::Summarised { of, digest }
                }
                Body::Link { target } => Body::Link {
                    target: [target.as_slice(), b"x"].concat(),
                },
                Body::CharacterDevice { device } => Body::BlockDevice { device: *device },
                Body::Directory => Body::Fifo,
                _ => Body::Directory,
            };
        }
    }
    other
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-726. Technique: property, metamorphic -- one
    /// listing read in two orders. Oracle: invariant (the order a
    /// directory is listed in never reaches the name; equal trees, equal
    /// digests).
    #[test]
    fn the_order_a_tree_is_read_in_never_reaches_its_digest(
        listing in listing(),
        seed in any::<u64>(),
    ) {
        let forwards: Vec<usize> = (0..listing.len()).collect();
        let mut shuffled = forwards.clone();
        // A Fisher-Yates shuffle by the seed's bits: any permutation.
        let mut state = seed;
        for index in (1..shuffled.len()).rev() {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let other = usize::try_from(state >> 33).unwrap_or(0) % (index + 1);
            shuffled.swap(index, other);
        }
        prop_assert_eq!(read(&listing, &forwards).digest(), read(&listing, &shuffled).digest());
    }

    /// Verifies: REQ-BUILD-726. Technique: property, metamorphic -- one part
    /// of one entry changed, every part in turn. Oracle: specification
    /// (every part of every entry is a field of the name: the kind and
    /// what it holds, the mode, the owner, the time and the attributes).
    #[test]
    fn any_part_of_any_entry_changed_names_another_tree(
        listing in listing(),
        which in any::<prop::sample::Index>(),
        part in any::<u8>(),
    ) {
        let order: Vec<usize> = (0..listing.len()).collect();
        let before = read(&listing, &order).digest();
        let mut other = listing.clone();
        let key = listing.keys().nth(which.index(listing.len())).cloned().expect("a path");
        let entry = other.get(&key).cloned().expect("an entry");
        other.insert(key, changed(&entry, part));
        prop_assert_ne!(before, read(&other, &order).digest());
    }

    /// Verifies: REQ-BUILD-726. Technique: property, metamorphic -- one
    /// entry renamed, and one taken away. Oracle: specification (the path
    /// is a field of the name, and so is every entry).
    #[test]
    fn a_renamed_or_missing_entry_names_another_tree(listing in listing()) {
        let order: Vec<usize> = (0..listing.len()).collect();
        let before = read(&listing, &order).digest();
        let (first, entry) = listing.iter().next().map(|(path, entry)| (path.clone(), entry.clone())).expect("an entry");
        let mut renamed = listing.clone();
        renamed.remove(&first);
        let fewer = renamed.clone();
        renamed.insert([b"z".as_slice(), &first].concat(), entry);
        prop_assert_ne!(before, read(&renamed, &order).digest());
        if !fewer.is_empty() {
            let order: Vec<usize> = (0..fewer.len()).collect();
            prop_assert_ne!(before, read(&fewer, &order).digest());
        }
    }
}
