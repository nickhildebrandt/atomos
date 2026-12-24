// SPDX-License-Identifier: GPL-3.0-or-later

//! What holds for every input: a name read is safe and reads back the same,
//! the order of names is a total order, a listing reaches every entry from
//! its root, and every tree written as an archive reads back whole.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::collections::BTreeSet;
use std::fs;

use atomos_archive_manager_model::control::Limits;
use atomos_archive_manager_model::entry::{Entry, EntryKind};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::listing::Listing;
use atomos_archive_manager_model::naming;
use atomos_archive_manager_model::path::EntryPath;
use proptest::prelude::*;

use common::{created, opened, said, scratch};

/// A name of an archive's: components of letters, dots and slashes.
fn name() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[a-c./]{0,12}")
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
        let entries: Vec<Entry> = names
            .iter()
            .filter_map(|name| EntryPath::read(name.as_bytes(), &Limits::default()).ok())
            .enumerate()
            .map(|(position, path)| Entry {
                path,
                kind: EntryKind::File,
                size: Some(1),
                packed: None,
                modified: None,
                mode: None,
                encrypted: false,
                position,
            })
            .collect();
        let listing = Listing::new(entries.clone(), Vec::new());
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
        prop_assert_eq!(listing.contents(&[EntryPath::root()]), listing.all());
    }

    #[test]
    fn every_tree_written_as_an_archive_reads_back_whole(
        names in proptest::collection::btree_set("[a-d]{1,3}(/[a-d]{1,3}){0,2}", 1..6),
        zip in any::<bool>(),
    ) {
        let root = scratch();
        let source = root.path().join("in");
        let mut written = BTreeSet::new();
        for name in &names {
            let path = source.join(name);
            // A name that is a folder of another is left a folder.
            if path.is_dir() || written.iter().any(|other: &String| name.starts_with(&format!("{other}/"))) {
                continue;
            }
            if let Some(parent) = path.parent()
                && fs::create_dir_all(parent).is_err() {
                    continue;
                }
            if fs::write(&path, name.as_bytes()).is_ok() {
                written.insert(name.clone());
            }
        }
        let format = if zip {
            Format { container: Container::Zip, compression: Compression::None }
        } else {
            Format { container: Container::Tar, compression: Compression::Zstd }
        };
        let path = root.path().join("archive");
        let tops: Vec<_> = fs::read_dir(&source)
            .unwrap_or_else(|error| panic!("{}", common::said(&error)))
            .filter_map(Result::ok)
            .map(|child| child.path())
            .collect();
        created(&path, format, &tops);
        let archive = opened(&path);
        let files: BTreeSet<String> = archive
            .listing
            .files()
            .iter()
            .map(|item| item.path.to_string())
            .collect();
        prop_assert_eq!(files, written);
    }
}
