// SPDX-License-Identifier: GPL-3.0-or-later

//! What a window shows of an archive: the folders its names make, the rows
//! of a folder and of the flat view, the sizes a folder holds, what a
//! selection takes along, and the names upstream's own test held to.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::path::Path;

use atomos_archive_manager_model::control::Limits;
use atomos_archive_manager_model::entry::{Entry, EntryKind};
use atomos_archive_manager_model::listing::{Item, Listing};
use atomos_archive_manager_model::path::{EntryPath, Refusal};

use common::entry_path;

/// An entry of `kind` named `name`, at `position`, of `size` bytes.
fn entry(name: &str, kind: EntryKind, size: u64, position: usize) -> Entry {
    Entry {
        path: entry_path(name),
        size: (kind != EntryKind::Folder).then_some(size),
        kind,
        packed: None,
        modified: None,
        mode: None,
        encrypted: false,
        position,
    }
}

/// A listing of files, folders named and implied, and a name twice.
fn listing() -> Listing {
    Listing::new(
        vec![
            entry("docs/a.txt", EntryKind::File, 10, 0),
            entry("docs/deep/b.txt", EntryKind::File, 20, 1),
            entry("empty", EntryKind::Folder, 0, 2),
            entry("top.txt", EntryKind::File, 5, 3),
            entry("docs/a.txt", EntryKind::File, 11, 4),
            entry("link", EntryKind::SymbolicLink(b"top.txt".to_vec()), 7, 5),
        ],
        Vec::new(),
    )
}

/// The names of `items`, sorted.
fn item_names(items: &[Item]) -> Vec<String> {
    let mut found: Vec<String> = items.iter().map(|item| item.path.to_string()).collect();
    found.sort();
    found
}

#[test]
fn folders_are_made_by_the_names_under_them() {
    let listing = listing();
    assert_eq!(
        item_names(&listing.children(&EntryPath::root())),
        ["docs", "empty", "link", "top.txt"]
    );
    assert_eq!(
        item_names(&listing.children(&entry_path("docs"))),
        ["docs/a.txt", "docs/deep"]
    );
    assert!(listing.is_folder(&entry_path("docs/deep")));
    assert!(listing.is_folder(&entry_path("empty")));
    assert!(!listing.is_folder(&entry_path("top.txt")));
    assert_eq!(listing.children(&entry_path("top.txt")), Vec::new());
    assert_eq!(listing.children(&entry_path("nowhere")), Vec::new());
    assert_eq!(listing.item(&entry_path("nowhere")), None);
    let implied = listing
        .item(&entry_path("docs"))
        .unwrap_or_else(|| panic!("no docs"));
    assert_eq!((implied.folder, implied.entry), (true, None));
    assert_eq!(
        listing
            .subfolders(&EntryPath::root())
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["docs", "empty"]
    );
}

#[test]
fn a_name_twice_shows_its_last_entry_and_a_selection_takes_both() {
    let listing = listing();
    let item = listing
        .item(&entry_path("docs/a.txt"))
        .unwrap_or_else(|| panic!("no a.txt"));
    assert_eq!(item.entry, Some(4));
    assert_eq!(listing.size(&item), Some(11));
    assert_eq!(listing.contents(&[entry_path("docs")]), [0, 1, 4]);
    assert_eq!(listing.contents(&[EntryPath::root()]), listing.all());
    assert_eq!(
        listing.at(3).map(|entry| entry.path.to_string()),
        Some("top.txt".to_owned())
    );
    assert_eq!(listing.at(9), None);
}

#[test]
fn a_folder_holds_the_size_of_its_files_and_the_flat_view_lists_files() {
    let listing = listing();
    let docs = listing
        .item(&entry_path("docs"))
        .unwrap_or_else(|| panic!("no docs"));
    assert_eq!(listing.size(&docs), Some(31));
    assert_eq!(listing.total_size(), 36);
    assert_eq!(listing.file_count(), 4);
    assert_eq!(
        item_names(&listing.files()),
        ["docs/a.txt", "docs/deep/b.txt", "link", "top.txt"]
    );
    let link = listing
        .item(&entry_path("link"))
        .unwrap_or_else(|| panic!("no link"));
    assert_eq!(listing.size(&link), Some(7));
    assert_eq!(Listing::default().total_size(), 0);
}

/// Sizes an archive claims near 2^64, as a crafted ZIP64 directory may,
/// add up to the most a folder can hold rather than overflow (F26).
#[test]
fn claimed_sizes_past_the_largest_add_up_to_the_largest() {
    let listing = Listing::new(
        vec![
            entry("docs/a.bin", EntryKind::File, u64::MAX - 1, 0),
            entry("docs/b.bin", EntryKind::File, u64::MAX - 1, 1),
        ],
        Vec::new(),
    );
    assert_eq!(listing.total_size(), u64::MAX);
    let docs = listing
        .item(&entry_path("docs"))
        .unwrap_or_else(|| panic!("no docs"));
    assert_eq!(listing.size(&docs), Some(u64::MAX));
}

#[test]
fn upstream_s_safe_path_rows_hold() {
    let rows = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/paths/rows.tsv"),
    )
    .unwrap_or_else(|error| panic!("{}", common::said(&error)));
    let mut count = 0;
    for row in rows.lines().filter(|row| !row.starts_with('#')) {
        let [line, name, base, expected] = row.split('\t').collect::<Vec<_>>()[..] else {
            panic!("a row of other than four fields: {row}");
        };
        let read = EntryPath::read(name.as_bytes(), &Limits::default());
        let found = match read {
            Ok(path) => path
                .below(&entry_path(base))
                .map_or_else(|| "outside".to_owned(), |below| below.to_string()),
            Err(Refusal::Parent) => "refused".to_owned(),
            Err(other) => format!("{other:?}"),
        };
        assert_eq!(found, expected, "line {line}: {name}");
        count += 1;
    }
    assert_eq!(count, 10);
}
