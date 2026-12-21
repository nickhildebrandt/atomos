// SPDX-License-Identifier: GPL-3.0-or-later

//! How a view sorts its entries: `nautilus_file_compare_for_sort` of
//! `src/nautilus-file.c` in GNOME Files 52, and the key GLib's
//! `g_utf8_collate_key_for_filename` makes of a name.
//!
//! A sort is by one [`SortKey`]; equal entries are ordered by name, and two
//! names that read alike by their bytes, so that the order is total and
//! the same in every order a listing comes in (CONTRIBUTING §5d rule 41).
//! Folders come first where the view asks it, whichever way the rest is
//! turned; a sort by size or type puts folders first of itself, and that
//! turns with the rest, as upstream's does.
//!
//! A name sorts as a person reads it ([`NameKey`]): numbers by their value
//! -- `file2` before `file10` --, a dot before any other character, so that
//! `event.c` and `event.h` stand together before `eventgenerator.c`, and
//! the text between by its letters with case and accents weighed only where
//! the letters are alike, lower case first. A name that starts with `.` or
//! `#` sorts after every other (upstream's `SORT_LAST_CHAR1` and `2`).
//!
//! GLib collates the text between with the C library's collation of the
//! person's language (`strxfrm`); here it is collated by its letters --
//! compatibility-decomposed (NFKD), combining marks set aside for the
//! second level, lowered -- in the order of their code points, the same in
//! every language. Upstream sorts folders by size by the number of items
//! each holds, which the model does not count: folders sort among
//! themselves by name there.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::is_combining_mark;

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
    .then_with(|| compare_names(a.name, b.name))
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

/// How two names stand as a person reads them: a name that starts with
/// `.` or `#` after every other, then by their [`NameKey`]s, then by their
/// bytes. Equal only for equal names.
#[must_use]
pub fn compare_names(a: &str, b: &str) -> Ordering {
    let last = |name: &str| name.starts_with(['.', '#']);
    last(a)
        .cmp(&last(b))
        .then_with(|| NameKey::of(a).cmp(&NameKey::of(b)))
        .then_with(|| a.cmp(b))
}

/// What a name sorts by, made once where a view compares a name often:
/// its parts -- text, numbers and dots -- and then the leading zeros of
/// its numbers (GLib's `g_utf8_collate_key_for_filename`). Two names may
/// have equal keys; [`compare_names`] then orders them by their bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameKey {
    /// The name's parts, in order.
    parts: Vec<Part>,
    /// How many leading zeros each number of the name had, in order.
    zeros: Vec<usize>,
}

/// A part of a name. The order of the variants is the order of the parts
/// at one place in two names: a name that ends there first, then a dot,
/// then a number, then text (GLib's sentinels `\1\1\1\1` and `\1\1\1\2`,
/// which sort before every byte of text).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Part {
    /// A full stop.
    Dot,
    /// A run of ASCII digits, by its value: its count of digits without
    /// leading zeros, then those digits; zero is one digit.
    Number {
        /// How many digits the value has.
        length: usize,
        /// The digits, without leading zeros.
        digits: String,
    },
    /// A run of anything else.
    Text {
        /// The letters, decomposed, without combining marks, lowered.
        letters: String,
        /// The same with their combining marks.
        accented: String,
        /// For each letter, whether it was upper case.
        upper: Vec<bool>,
    },
}

impl NameKey {
    /// The key of `name`.
    #[must_use]
    pub fn of(name: &str) -> Self {
        let mut parts = Vec::new();
        let mut zeros = Vec::new();
        let mut rest = name;
        while let Some(first) = rest.chars().next() {
            if first == '.' {
                parts.push(Part::Dot);
                rest = &rest[1..];
            } else if first.is_ascii_digit() {
                let end = rest
                    .find(|character: char| !character.is_ascii_digit())
                    .unwrap_or(rest.len());
                let run = &rest[..end];
                let digits = match run.trim_start_matches('0') {
                    "" => "0",
                    digits => digits,
                };
                zeros.push(run.len() - digits.len());
                parts.push(Part::Number {
                    length: digits.len(),
                    digits: digits.to_owned(),
                });
                rest = &rest[end..];
            } else {
                let end = rest
                    .find(|character: char| character == '.' || character.is_ascii_digit())
                    .unwrap_or(rest.len());
                parts.push(text(&rest[..end]));
                rest = &rest[end..];
            }
        }
        Self { parts, zeros }
    }
}

/// The part a run of text is.
fn text(run: &str) -> Part {
    let mut letters = String::new();
    let mut accented = String::new();
    let mut upper = Vec::new();
    for character in run.nfkd() {
        accented.extend(character.to_lowercase());
        if !is_combining_mark(character) {
            letters.extend(character.to_lowercase());
            upper.push(character.is_uppercase());
        }
    }
    Part::Text {
        letters,
        accented,
        upper,
    }
}
