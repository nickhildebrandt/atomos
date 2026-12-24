// SPDX-License-Identifier: GPL-3.0-or-later

//! What holds for every input: a name read is safe and reads back the same,
//! the order of names is a total order, a listing reaches every entry from
//! its root, a folder holds the sizes of the files under it, and a
//! selection takes what its definition takes. That every tree written as an archive reads back whole
//! is the reader's (`crates/atomos-archive-reader/tests/properties.rs`):
//! reading needs it.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::collections::BTreeSet;

use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::entry::{Entry, EntryKind};
use atomos_archive_manager_model::listing::Listing;
use atomos_archive_manager_model::naming;
use atomos_archive_manager_model::path::EntryPath;
use proptest::prelude::*;

use common::said;

/// A name of an archive's: components of letters, dots and slashes.
fn name() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[a-c./]{0,12}")
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The kind of an entry: a file, a folder or a link.
fn kind() -> impl Strategy<Value = EntryKind> {
    prop_oneof![
        Just(EntryKind::File),
        Just(EntryKind::Folder),
        Just(EntryKind::SymbolicLink(b"t".to_vec())),
    ]
}

/// A size an archive claims: small, or near the largest, where sums
/// saturate.
fn size() -> impl Strategy<Value = u64> {
    prop_oneof![0..1000_u64, (u64::MAX - 1000)..=u64::MAX]
}

/// The entries `names` make, each of the kind and size beside it, in the
/// archive's order: the names that are none left out.
fn entries(names: &[(String, EntryKind, u64)]) -> Vec<Entry> {
    names
        .iter()
        .filter_map(|(name, kind, size)| {
            EntryPath::read(name.as_bytes(), &Limits::default())
                .ok()
                .map(|path| (path, kind.clone(), *size))
        })
        .enumerate()
        .map(|(position, (path, kind, size))| Entry {
            path,
            size: (kind != EntryKind::Folder).then_some(size),
            kind,
            packed: None,
            modified: None,
            mode: None,
            encrypted: false,
            position,
        })
        .collect()
}

/// The listing of `entries`, nothing cancelled.
fn listing_of(entries: Vec<Entry>) -> Listing {
    Listing::new(entries, Vec::new(), &Limits::default(), &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The folders `path` lies in, from the root down.
fn ancestors(path: &EntryPath) -> Vec<EntryPath> {
    let mut found = Vec::new();
    let mut parent = path.parent();
    while !parent.is_root() {
        found.push(parent.clone());
        parent = parent.parent();
    }
    found
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_name_read_is_safe_and_reads_back_the_same(raw in proptest::collection::vec(any::<u8>(), 0..40)) {
        if let Ok(path) = EntryPath::read(&raw, &Limits::default()) {
            for component in path.components() {
                prop_assert!(!component.is_empty());
                prop_assert!(component != b"." && component != b"..");
                prop_assert!(!component.contains(&0) && !component.contains(&b'/'));
            }
            let again = EntryPath::read(path.as_bytes(), &Limits::default());
            prop_assert_eq!(again, Ok(path.clone()));
            let child = path.parent().child(path.last());
            prop_assert_eq!(child, Ok(path));
        }
    }

    #[test]
    fn the_order_of_names_is_total(one in name(), two in name(), three in name()) {
        use std::cmp::Ordering;
        let order = naming::compare(&one, &two);
        prop_assert_eq!(order.reverse(), naming::compare(&two, &one));
        prop_assert_eq!(order == Ordering::Equal, one == two);
        if order != Ordering::Greater && naming::compare(&two, &three) != Ordering::Greater {
            prop_assert_ne!(naming::compare(&one, &three), Ordering::Greater);
        }
    }

    #[test]
    fn a_listing_reaches_every_entry_from_its_root(names in proptest::collection::vec(name(), 0..12)) {
        let entries = entries(
            &names
                .into_iter()
                .map(|name| (name, EntryKind::File, 1))
                .collect::<Vec<_>>(),
        );
        let listing = listing_of(entries.clone());
        let mut reached = BTreeSet::new();
        let mut folders = vec![EntryPath::root()];
        while let Some(folder) = folders.pop() {
            for item in listing.children(&folder) {
                prop_assert_eq!(item.path.parent(), folder.clone());
                if item.folder {
                    folders.push(item.path.clone());
                }
                reached.insert(item.path);
            }
        }
        for entry in &entries {
            prop_assert!(reached.contains(&entry.path));
            for folder in ancestors(&entry.path) {
                prop_assert!(listing.is_folder(&folder));
            }
        }
    }

    /// Requirement: a folder's size is what the files under it hold, each
    /// path's last entry counted, saturating at the type's end (technique:
    /// property; oracle: the definition, summed here entry by entry).
    #[test]
    fn a_folder_holds_the_sum_of_the_files_under_it(
        names in proptest::collection::vec((name(), kind(), size()), 0..16),
    ) {
        let entries = entries(&names);
        let listing = listing_of(entries.clone());
        // A path named twice is what its last entry says, as extraction
        // leaves it.
        let last = |entry: &&Entry| {
            entries.iter().rev().find(|other| other.path == entry.path) == Some(*entry)
        };
        let mut folders: BTreeSet<EntryPath> = BTreeSet::from([EntryPath::root()]);
        for entry in entries.iter().filter(last) {
            folders.extend(ancestors(&entry.path));
            if entry.is_folder() {
                folders.insert(entry.path.clone());
            }
        }
        for folder in folders {
            let expected = entries
                .iter()
                .filter(last)
                .filter(|entry| entry.kind == EntryKind::File)
                .filter(|entry| entry.path != folder && entry.path.starts_with(&folder))
                .fold(0_u64, |held, entry| held.saturating_add(entry.size.unwrap_or(0)));
            let item = listing.item(&folder);
            let found = if folder.is_root() {
                Some(listing.total_size())
            } else {
                item.as_ref().and_then(|item| listing.size(item))
            };
            prop_assert!(folder.is_root() || item.is_some_and(|item| item.folder), "{}", folder);
            prop_assert_eq!(found, Some(expected), "{}", folder);
        }
    }

    /// Requirement: a selection takes every entry that is one of its paths
    /// or lies under one, earlier copies too, in the archive's order
    /// (technique: differential, over generated archives and selections;
    /// oracle: the definition in `Listing::contents`' documentation, each
    /// entry tested against each path).
    #[test]
    fn a_selection_takes_what_its_definition_takes(
        names in proptest::collection::vec((name(), kind(), size()), 0..16),
        chosen in proptest::collection::vec(name(), 0..5),
        root in any::<bool>(),
    ) {
        let entries = entries(&names);
        let listing = listing_of(entries.clone());
        let mut paths: Vec<EntryPath> = chosen
            .iter()
            .filter_map(|name| EntryPath::read(name.as_bytes(), &Limits::default()).ok())
            .collect();
        if root {
            paths.push(EntryPath::root());
        }
        let defined: Vec<usize> = entries
            .iter()
            .filter(|entry| paths.iter().any(|path| entry.path.starts_with(path)))
            .map(|entry| entry.position)
            .collect();
        let found = listing
            .contents(&paths, &Control::new())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        prop_assert_eq!(found, defined);
    }
}
