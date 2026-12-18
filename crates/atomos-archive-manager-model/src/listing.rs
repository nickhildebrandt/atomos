// SPDX-License-Identifier: GPL-3.0-or-later

//! What an archive holds, as a window shows it: its entries, and the folders
//! they make (upstream's `fr-window.c`: `fr_window_populate_file_list`, the
//! folder view's `get_dir_list_from_path` and the flat view).
//!
//! An archive need not name its folders: `docs/a.txt` makes the folder
//! `docs` whether or not an entry of that name is there. And it may name an
//! entry twice, as tar's `--append` does, the later one being what
//! extraction leaves: the listing shows that one. Every folder's size is
//! counted once, when the listing is made, so that a folder of a million
//! files costs nothing to show.

use std::collections::{HashMap, HashSet};

use crate::entry::{Entry, EntryKind, Refused};
use crate::naming;
use crate::path::EntryPath;

/// One row of a view: an entry, or a folder no entry names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Item {
    /// Its path.
    pub path: EntryPath,
    /// Whether it is a folder.
    pub folder: bool,
    /// The index of the entry of its path, the last where it is named
    /// twice; nothing for a folder only its contents make.
    pub entry: Option<usize>,
}

/// An archive's entries and the folders they make.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// The entries, in the archive's order.
    entries: Vec<Entry>,
    /// The entries whose names were refused.
    refused: Vec<Refused>,
    /// The last entry of each path.
    latest: HashMap<EntryPath, usize>,
    /// Each folder, the root included, with the paths directly in it.
    folders: HashMap<EntryPath, Vec<EntryPath>>,
    /// The size of what each folder holds.
    sizes: HashMap<EntryPath, u64>,
}

impl Listing {
    /// The listing of `entries`, in the archive's order, and of the
    /// entries whose names were refused.
    #[must_use]
    pub fn new(entries: Vec<Entry>, refused: Vec<Refused>) -> Self {
        let mut latest = HashMap::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            latest.insert(entry.path.clone(), index);
        }
        let mut folders: HashMap<EntryPath, Vec<EntryPath>> = HashMap::new();
        let mut placed: HashSet<EntryPath> = HashSet::new();
        let mut sizes: HashMap<EntryPath, u64> = HashMap::new();
        folders.insert(EntryPath::root(), Vec::new());
        // In the archive's order, so that two listings of one archive are
        // the same listing.
        for (index, entry) in entries.iter().enumerate() {
            if latest.get(&entry.path) != Some(&index) {
                continue;
            }
            let path = &entry.path;
            if entry.is_folder() {
                folders.entry(path.clone()).or_default();
            }
            // A folder holds what its files hold: a link's own size is its
            // target's name.
            let size = if entry.kind == EntryKind::File {
                entry.size.unwrap_or(0)
            } else {
                0
            };
            let mut child = path.clone();
            loop {
                let parent = child.parent();
                // An archive's sizes are what it claims: two near 2^64 add up
                // to the most a folder can be said to hold, not to a crash.
                let held = sizes.entry(parent.clone()).or_default();
                *held = held.saturating_add(size);
                if placed.insert(child.clone()) {
                    folders.entry(parent.clone()).or_default().push(child);
                }
                if parent.is_root() {
                    break;
                }
                child = parent;
            }
        }
        Self {
            entries,
            refused,
            latest,
            folders,
            sizes,
        }
    }

    /// The entries, in the archive's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entries whose names were refused.
    #[must_use]
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }

    /// Whether `path` is a folder: named as one, or holding entries.
    #[must_use]
    pub fn is_folder(&self, path: &EntryPath) -> bool {
        self.folders.contains_key(path)
    }

    /// The row of `path`; nothing where the archive holds no such path.
    #[must_use]
    pub fn item(&self, path: &EntryPath) -> Option<Item> {
        let entry = self.latest.get(path).copied();
        let folder = self.is_folder(path);
        (entry.is_some() || folder).then(|| Item {
            path: path.clone(),
            folder,
            entry,
        })
    }

    /// The rows directly in `folder`, in no order: the view sorts them.
    #[must_use]
    pub fn children(&self, folder: &EntryPath) -> Vec<Item> {
        self.folders.get(folder).map_or_default(|children| {
            children
                .iter()
                .filter_map(|child| self.item(child))
                .collect()
        })
    }

    /// The folders directly in `folder`, by name.
    #[must_use]
    pub fn subfolders(&self, folder: &EntryPath) -> Vec<EntryPath> {
        let mut found: Vec<EntryPath> = self.folders.get(folder).map_or_default(|children| {
            children
                .iter()
                .filter(|child| self.is_folder(child))
                .cloned()
                .collect()
        });
        found.sort_by(|one, other| naming::compare(&one.file_name(), &other.file_name()));
        found
    }

    /// Every row that is no folder, in no order: the flat view.
    #[must_use]
    pub fn files(&self) -> Vec<Item> {
        self.latest
            .keys()
            .filter(|path| !self.is_folder(path))
            .filter_map(|path| self.item(path))
            .collect()
    }

    /// The size of a row: an entry's own, or what a folder holds.
    #[must_use]
    pub fn size(&self, item: &Item) -> Option<u64> {
        if item.folder {
            return Some(self.sizes.get(&item.path).copied().unwrap_or(0));
        }
        item.entry.and_then(|index| self.entries[index].size)
    }

    /// The places in the archive of every entry that is one of `paths` or
    /// lies under one, its earlier copies included, in the archive's order.
    #[must_use]
    pub fn contents(&self, paths: &[EntryPath]) -> Vec<usize> {
        self.entries
            .iter()
            .filter(|entry| paths.iter().any(|path| entry.path.starts_with(path)))
            .map(|entry| entry.position)
            .collect()
    }

    /// The place of every entry, in the archive's order.
    #[must_use]
    pub fn all(&self) -> Vec<usize> {
        self.entries.iter().map(|entry| entry.position).collect()
    }

    /// The entry at `position` in the archive.
    #[must_use]
    pub fn at(&self, position: usize) -> Option<&Entry> {
        self.entries
            .binary_search_by_key(&position, |entry| entry.position)
            .ok()
            .map(|index| &self.entries[index])
    }

    /// How many entries are no folder.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.latest
            .values()
            .filter(|index| self.entries[**index].kind != EntryKind::Folder)
            .count()
    }

    /// The size of every file the archive holds.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.sizes.get(&EntryPath::root()).copied().unwrap_or(0)
    }
}
