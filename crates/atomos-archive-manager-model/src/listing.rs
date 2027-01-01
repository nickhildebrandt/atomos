// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-window.c`, `src/fr-archive.c`,
//! `src/fr-archive-libarchive.c`; ported to Rust, every folder's size counted once and a name
//! met twice listed as its latest, cancellable at every entry.
//!
//! What an archive holds, as a window shows it: its entries, and the folders
//! they make (upstream's `fr-window.c`: `fr_window_populate_file_list`, the
//! folder view's `get_dir_list_from_path` and the flat view).
//!
//! An archive need not name its folders: `docs/a.txt` makes the folder
//! `docs` whether or not an entry of that name is there. And it may name an
//! entry twice, as tar's `--append` does, the later one being what
//! extraction leaves: the listing shows that one. Every folder's size is
//! counted once, when the listing is made, so that a folder of a million
//! files costs nothing to show; the listing is made, and a selection's
//! entries found, in time that grows with the entries, cancellable at every
//! one.

use std::collections::{BTreeMap, BTreeSet};

use atomos_archive::name::Name;

use crate::control::{Control, Limits};
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::naming;

/// One row of a view: an entry, or a folder no entry names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Item {
    /// Its path.
    pub path: Name,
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
    latest: BTreeMap<Name, usize>,
    /// Each folder, the root included, with the paths directly in it.
    folders: BTreeMap<Name, Vec<Name>>,
    /// The size of what each folder holds.
    sizes: BTreeMap<Name, u64>,
}

impl Listing {
    /// The listing of `entries`, in the archive's order, and of the
    /// entries whose names were refused.
    ///
    /// Each path is placed in its folder once, the first time it is met,
    /// and each folder's size is summed once, from the deepest folders up:
    /// the work grows with the entries and the folders they make, never with
    /// an entry's depth times the entries.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyFolders`] where the names make more folders than
    /// `limits` allows entries -- a million names of two thousand folders
    /// each would make two thousand million --, and [`Error::Cancelled`]
    /// where `control` was cancelled.
    pub fn new(
        entries: Vec<Entry>,
        refused: Vec<Refused>,
        limits: &Limits,
        control: &Control,
    ) -> Result<Self, Error> {
        let latest = latest_of(&entries, control)?;
        let (folders, mut sizes) = placed(&entries, &latest, limits, control)?;
        summed(&folders, &mut sizes, control)?;
        Ok(Self {
            entries,
            refused,
            latest,
            folders,
            sizes,
        })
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
    pub fn is_folder(&self, path: &Name) -> bool {
        self.folders.contains_key(path)
    }

    /// The row of `path`; nothing where the archive holds no such path.
    #[must_use]
    pub fn item(&self, path: &Name) -> Option<Item> {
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
    pub fn children(&self, folder: &Name) -> Vec<Item> {
        self.folders.get(folder).map_or_default(|children| {
            children
                .iter()
                .filter_map(|child| self.item(child))
                .collect()
        })
    }

    /// How many rows are directly in `folder`: nought where it is none.
    #[must_use]
    pub fn held(&self, folder: &Name) -> usize {
        self.folders.get(folder).map_or(0, Vec::len)
    }

    /// The folders directly in `folder`, by name.
    #[must_use]
    pub fn subfolders(&self, folder: &Name) -> Vec<Name> {
        let mut found: Vec<Name> = self.folders.get(folder).map_or_default(|children| {
            children
                .iter()
                .filter(|child| self.is_folder(child))
                .cloned()
                .collect()
        });
        found.sort_by(|one, other| naming::compare(&one.file_name(), &other.file_name()));
        found
    }

    /// Every row that is no folder, in the order of their paths: the flat
    /// view, which sorts them its own way.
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
    /// lies under one, its earlier copies included, in the archive's order:
    /// every entry whose path [`Name::starts_with`] one of `paths`.
    ///
    /// The paths are walked down through the folders they make, each path
    /// met once, and the entries then read once: the work grows with the
    /// entries, never with the entries times the paths.
    ///
    /// # Errors
    ///
    /// [`Error::Cancelled`] where `control` was cancelled.
    pub fn contents(&self, paths: &[Name], control: &Control) -> Result<Vec<usize>, Error> {
        let mut chosen: BTreeSet<&Name> = BTreeSet::new();
        let mut pending: Vec<&Name> = paths.iter().collect();
        while let Some(path) = pending.pop() {
            control.checked()?;
            // A path met before had what lies under it taken then.
            if chosen.insert(path)
                && let Some(children) = self.folders.get(path)
            {
                pending.extend(children);
            }
        }
        let mut positions = Vec::new();
        for entry in &self.entries {
            control.checked()?;
            if chosen.contains(&entry.path) {
                positions.push(entry.position);
            }
        }
        Ok(positions)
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
        self.sizes.get(&Name::root()).copied().unwrap_or(0)
    }
}

/// The place in `entries` of each path's last entry, which a listing shows:
/// the later of two entries of one name is what extraction leaves.
///
/// # Errors
///
/// [`Error::Cancelled`] where `control` was cancelled.
fn latest_of(entries: &[Entry], control: &Control) -> Result<BTreeMap<Name, usize>, Error> {
    let mut latest = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        control.checked()?;
        latest.insert(entry.path.clone(), index);
    }
    Ok(latest)
}

/// Each folder `entries` make, the root's included, with the paths directly
/// in it in the archive's order -- so that two listings of one archive are
/// the same listing --, and the size of what each folder holds itself: its
/// files', a link's own size being its target's name. Each path is placed
/// once: the walk up from an entry ends at the first path placed before,
/// whose folders are placed above it, and at the root, which is placed
/// from the start.
///
/// # Errors
///
/// [`Error::TooManyFolders`] where the folders exceed the limit of
/// entries, and [`Error::Cancelled`] where `control` was cancelled.
fn placed(
    entries: &[Entry],
    latest: &BTreeMap<Name, usize>,
    limits: &Limits,
    control: &Control,
) -> Result<Folders, Error> {
    let mut folders: BTreeMap<Name, Vec<Name>> = BTreeMap::from([(Name::root(), Vec::new())]);
    let mut placed: BTreeSet<Name> = BTreeSet::from([Name::root()]);
    let mut sizes: BTreeMap<Name, u64> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        control.checked()?;
        if latest.get(&entry.path) != Some(&index) {
            continue;
        }
        if entry.is_folder() {
            folders.entry(entry.path.clone()).or_default();
        }
        if entry.kind == EntryKind::File {
            let held = sizes.entry(entry.path.parent()).or_default();
            *held = held.saturating_add(entry.size.unwrap_or(0));
        }
        let mut child = entry.path.clone();
        while !placed.contains(&child) {
            placed.insert(child.clone());
            let parent = child.parent();
            folders.entry(parent.clone()).or_default().push(child);
            child = parent;
        }
        // The root is no folder an archive makes.
        if folders.len() - 1 > limits.entries {
            return Err(Error::TooManyFolders {
                limit: limits.entries,
            });
        }
    }
    Ok((folders, sizes))
}

/// The folders a listing holds, each with the paths directly in it, and
/// the size of what each holds.
type Folders = (BTreeMap<Name, Vec<Name>>, BTreeMap<Name, u64>);

/// Adds to each folder's size in `sizes`, which holds what its own files
/// hold, what its folders hold: in one walk of `folders` from the root, each
/// folder summed after the folders in it. Sizes add up to the most a folder
/// can be said to hold, not to a crash: an archive's sizes are what it
/// claims, and two near 2^64 are claimed as easily as two small ones.
///
/// # Errors
///
/// [`Error::Cancelled`] where `control` was cancelled.
fn summed(
    folders: &BTreeMap<Name, Vec<Name>>,
    sizes: &mut BTreeMap<Name, u64>,
    control: &Control,
) -> Result<(), Error> {
    let root = Name::root();
    // Each folder twice: on the way down, its folders put above it; on the
    // way up, once they are summed, summed itself.
    let mut pending = vec![(&root, false)];
    while let Some((folder, up)) = pending.pop() {
        control.checked()?;
        let inner = folders
            .get(folder)
            .into_iter()
            .flatten()
            .filter(|child| folders.contains_key(*child));
        if up {
            let held = inner.fold(sizes.get(folder).copied().unwrap_or(0), |held, child| {
                held.saturating_add(sizes.get(child).copied().unwrap_or(0))
            });
            sizes.insert(folder.clone(), held);
        } else {
            pending.push((folder, true));
            pending.extend(inner.map(|child| (child, false)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_archive::name::{Bounds, Form, Name};

    use super::{Listing, latest_of, placed, summed};
    use crate::control::{Control, Limits};
    use crate::entry::{Entry, EntryKind};
    use crate::error::Error;

    /// A file of one byte at `name`, at `position`.
    fn file(name: &str, position: usize) -> Entry {
        Entry {
            path: Name::read(name.as_bytes(), Form::Normalised, Bounds::default())
                .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}")),
            kind: EntryKind::File,
            size: Some(1),
            packed: None,
            modified: None,
            mode: None,
            encrypted: false,
            position,
        }
    }

    /// A control its holder cancelled.
    fn cancelled() -> Control {
        let control = Control::new();
        control.cancel();
        control
    }

    /// Requirement: a listing is cancellable in each of its passes -- the
    /// last entries found, the folders placed, the sizes summed -- each
    /// ending at its first check with nothing handed back but the error
    /// (technique: state transition, each pass entered with its control
    /// cancelled; oracle: [`Control::checked`]'s documentation).
    #[test]
    fn each_pass_of_a_listing_ends_at_a_cancel() {
        let entries = vec![file("docs/a.txt", 0), file("b.txt", 1)];
        assert!(matches!(
            latest_of(&entries, &cancelled()),
            Err(Error::Cancelled)
        ));
        let latest = latest_of(&entries, &Control::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            placed(&entries, &latest, &Limits::default(), &cancelled()),
            Err(Error::Cancelled)
        ));
        let (folders, mut sizes) = placed(&entries, &latest, &Limits::default(), &Control::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let before = sizes.clone();
        assert!(matches!(
            summed(&folders, &mut sizes, &cancelled()),
            Err(Error::Cancelled)
        ));
        assert_eq!(sizes, before, "nothing summed before the first check");
        summed(&folders, &mut sizes, &Control::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(sizes.get(&Name::root()), Some(&2));
    }

    /// Requirement: an entry the root's own path names -- which no name
    /// read makes, but an entry may still be given -- is placed in no
    /// folder, so that the root holds itself nowhere and a listing of it
    /// ends (technique: boundary value; oracle: the folders' definition).
    #[test]
    fn an_entry_of_the_root_s_own_path_is_no_child_of_the_root() {
        let root = Entry {
            path: Name::root(),
            kind: EntryKind::Folder,
            size: None,
            ..file("x", 0)
        };
        let listing = Listing::new(
            vec![root, file("a.txt", 1)],
            Vec::new(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            listing
                .children(&Name::root())
                .into_iter()
                .map(|item| item.path.to_string())
                .collect::<Vec<_>>(),
            ["a.txt"]
        );
        assert_eq!(listing.total_size(), 1);
    }

    /// Requirement: a folder holds as many members as it has rows directly
    /// in it, a file none, so that the size column writes a folder's count
    /// of items (CONTRIBUTING §5d rule 55) (technique: equivalence classes
    /// -- the root, a folder only its contents make, a file; oracle: the
    /// rows [`Listing::children`] hands back, counted).
    #[test]
    fn a_folder_holds_as_many_members_as_it_has_rows_directly_in_it() {
        let listing = Listing::new(
            vec![
                file("docs/a.txt", 0),
                file("docs/b.txt", 1),
                file("c.txt", 2),
            ],
            Vec::new(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = |name: &str| {
            Name::read(name.as_bytes(), Form::Normalised, Bounds::default())
                .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"))
        };
        for folder in [Name::root(), path("docs"), path("c.txt")] {
            assert_eq!(
                listing.held(&folder),
                listing.children(&folder).len(),
                "{folder}"
            );
        }
        assert_eq!(listing.held(&Name::root()), 2);
        assert_eq!(listing.held(&path("docs")), 2);
        assert_eq!(listing.held(&path("c.txt")), 0);
    }
}
