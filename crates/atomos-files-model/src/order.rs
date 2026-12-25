// SPDX-License-Identifier: GPL-3.0-or-later

//! How a view sorts its entries: `nautilus_file_compare_for_sort` of
//! `src/nautilus-file.c` in GNOME Files 52, its names in the desktop's one
//! order of names.
//!
//! A sort is by one [`SortKey`]; equal entries are ordered by name, and two
//! names that read alike by their bytes, so that the order is total and
//! the same in every order a listing comes in (CONTRIBUTING §5d rule 41).
//! Folders come first where the view asks it, whichever way the rest is
//! turned; a sort by size or type puts folders first of itself, and that
//! turns with the rest, as upstream's does.
//!
//! A name sorts by the desktop's one order of names
//! ([`atomos_matching::compare_names`], decision 0205): numbers by their
//! value -- `file2` before `file10` --, a dot before any other character,
//! so that `event.c` and `event.h` stand together before
//! `eventgenerator.c`, and the letters by the one folding, accents, case
//! and leading zeros weighed only where the letters are alike, lower case
//! first -- the order GLib's `g_utf8_collate_key_for_filename` gives,
//! save that GLib weighs the letters by the C library's collation of the
//! person's language, where the one order is the same in every language.
//! A name that starts with `.` or `#` sorts after every other (upstream's
//! `SORT_LAST_CHAR1` and `2`). Upstream sorts folders by size by the
//! number of items each holds, which the model does not count: folders
//! sort among themselves by name there.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use atomos_matching::{NameKey, compare_names};

/// What a view is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SortKey {
    /// The name, as a person reads it.
    #[default]
    Name,
    /// The size: folders, then files from the smallest.
    Size,
    /// The type: folders, then files by the type the view shows.
    Type,
    /// The time of the last change: unknown first, then the oldest.
    Modified,
}

impl SortKey {
    /// Every key, in the order the view offers them.
    pub const ALL: [Self; 4] = [Self::Name, Self::Size, Self::Type, Self::Modified];

    /// The word the setting `default-sort-order` writes for the key
    /// (upstream's `org.gnome.nautilus.SortOrder` nicks).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Size => "size",
            Self::Type => "type",
            Self::Modified => "date_modified",
        }
    }
}

impl fmt::Display for SortKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A word no [`SortKey`] is written with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{word:?} names no sort order (name, size, type or date_modified)")]
pub struct Unknown {
    /// The word read.
    pub word: String,
}

impl FromStr for SortKey {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|key| key.word() == word)
            .ok_or_else(|| Unknown {
                word: word.to_owned(),
            })
    }
}

/// What a sort reads of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sorted<'a> {
    /// The name as it is shown.
    pub name: &'a str,
    /// Whether the entry is a folder, or a link to one.
    pub folder: bool,
    /// The size in bytes; 0 for a folder.
    pub size: u64,
    /// The time of the last change, in seconds since the epoch, where it
    /// is known.
    pub modified: Option<i64>,
    /// The type the view shows for the entry (its description); empty
    /// where it is not known.
    pub kind: &'a str,
}

/// How `a` and `b` stand by `key`: [`Ordering::Less`] where `a` comes
/// first. Folders come before everything else where `folders_first`;
/// `reversed` turns the rest around. The order is total: two entries are
/// equal only where every field is.
#[must_use]
pub fn compare(
    a: &Sorted<'_>,
    b: &Sorted<'_>,
    key: SortKey,
    reversed: bool,
    folders_first: bool,
) -> Ordering {
    if folders_first && a.folder != b.folder {
        return b.folder.cmp(&a.folder);
    }
    let ordering = match key {
        SortKey::Name => Ordering::Equal,
        SortKey::Size => by_size(a, b),
        SortKey::Type => by_type(a, b),
        SortKey::Modified => a.modified.cmp(&b.modified),
    }
    .then_with(|| by_name(a.name, b.name))
    .then_with(|| b.folder.cmp(&a.folder))
    .then_with(|| a.size.cmp(&b.size))
    .then_with(|| a.modified.cmp(&b.modified))
    .then_with(|| a.kind.cmp(b.kind));
    if reversed {
        ordering.reverse()
    } else {
        ordering
    }
}

/// Folders before files, then files from the smallest
/// (`compare_by_size`).
fn by_size(a: &Sorted<'_>, b: &Sorted<'_>) -> Ordering {
    b.folder.cmp(&a.folder).then_with(|| {
        if a.folder {
            Ordering::Equal
        } else {
            a.size.cmp(&b.size)
        }
    })
}

/// Folders before files, then a known type before an unknown one, then
/// the types as names are read (`compare_by_type`).
fn by_type(a: &Sorted<'_>, b: &Sorted<'_>) -> Ordering {
    if a.folder || b.folder {
        return b.folder.cmp(&a.folder);
    }
    a.kind
        .is_empty()
        .cmp(&b.kind.is_empty())
        .then_with(|| NameKey::of(a.kind).cmp(&NameKey::of(b.kind)))
}

/// How two names stand in a view: a name that starts with `.` or `#`
/// after every other, then in the one order of names. Equal only for
/// equal names.
fn by_name(a: &str, b: &str) -> Ordering {
    let last = |name: &str| name.starts_with(['.', '#']);
    last(a).cmp(&last(b)).then_with(|| compare_names(a, b))
}
