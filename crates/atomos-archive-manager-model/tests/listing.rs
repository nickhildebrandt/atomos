// SPDX-License-Identifier: GPL-3.0-or-later

//! What a window shows of an archive: the folders its names make, the rows
//! of a folder and of the flat view, the sizes a folder holds, what a
//! selection takes along, and the names upstream's own test held to.

mod common;

use std::path::Path;

use atomos_archive::name::{Bounds, Form, Name, Refusal};
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::entry::{Entry, EntryKind, Refused};
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::listing::{Item, Listing};

use common::member_name;

/// An entry of `kind` named `name`, at `position`, of `size` bytes.
fn entry(name: &str, kind: EntryKind, size: u64, position: usize) -> Entry {
    Entry {
        path: member_name(name),
        size: (kind != EntryKind::Folder).then_some(size),
        kind,
        packed: None,
        modified: None,
        mode: None,
        encrypted: false,
        position,
    }
}

/// The listing of `entries` under `limits`, nothing cancelled.
fn listed(entries: Vec<Entry>, limits: &Limits) -> Result<Listing, Error> {
    Listing::new(entries, Vec::new(), limits, &Control::new())
}

/// What `result` holds; the test fails with the error said whole.
fn held<T>(result: Result<T, Error>) -> T {
    result.unwrap_or_else(|error| panic!("{}", common::said(&error)))
}

/// The places of the entries `paths` take along in `listing`.
fn contents(listing: &Listing, paths: &[Name]) -> Vec<usize> {
    held(listing.contents(paths, &Control::new()))
}

/// A listing of files, folders named and implied, and a name twice.
fn listing() -> Listing {
    held(listed(
        vec![
            entry("docs/a.txt", EntryKind::File, 10, 0),
            entry("docs/deep/b.txt", EntryKind::File, 20, 1),
            entry("empty", EntryKind::Folder, 0, 2),
            entry("top.txt", EntryKind::File, 5, 3),
            entry("docs/a.txt", EntryKind::File, 11, 4),
            entry("link", EntryKind::SymbolicLink(b"top.txt".to_vec()), 7, 5),
        ],
        &Limits::default(),
    ))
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
        item_names(&listing.children(&Name::root())),
        ["docs", "empty", "link", "top.txt"]
    );
    assert_eq!(
        item_names(&listing.children(&member_name("docs"))),
        ["docs/a.txt", "docs/deep"]
    );
    assert!(listing.is_folder(&member_name("docs/deep")));
    assert!(listing.is_folder(&member_name("empty")));
    assert!(!listing.is_folder(&member_name("top.txt")));
    assert_eq!(listing.children(&member_name("top.txt")), Vec::new());
    assert_eq!(listing.children(&member_name("nowhere")), Vec::new());
    assert_eq!(listing.item(&member_name("nowhere")), None);
    let implied = listing
        .item(&member_name("docs"))
        .unwrap_or_else(|| panic!("no docs"));
    assert_eq!((implied.folder, implied.entry), (true, None));
    assert_eq!(
        listing
            .subfolders(&Name::root())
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
        .item(&member_name("docs/a.txt"))
        .unwrap_or_else(|| panic!("no a.txt"));
    assert_eq!(item.entry, Some(4));
    assert_eq!(listing.size(&item), Some(11));
    assert_eq!(contents(&listing, &[member_name("docs")]), [0, 1, 4]);
    assert_eq!(contents(&listing, &[Name::root()]), listing.all());
    assert_eq!(
        contents(&listing, &[member_name("docs/a.txt"), member_name("docs")]),
        [0, 1, 4],
        "a path under another chosen is taken once"
    );
    assert_eq!(
        contents(&listing, &[member_name("nowhere")]),
        Vec::<usize>::new()
    );
    assert_eq!(contents(&listing, &[]), Vec::<usize>::new());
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
        .item(&member_name("docs"))
        .unwrap_or_else(|| panic!("no docs"));
    assert_eq!(listing.size(&docs), Some(31));
    assert_eq!(listing.total_size(), 36);
    assert_eq!(listing.file_count(), 4);
    assert_eq!(
        item_names(&listing.files()),
        ["docs/a.txt", "docs/deep/b.txt", "link", "top.txt"]
    );
    let link = listing
        .item(&member_name("link"))
        .unwrap_or_else(|| panic!("no link"));
    assert_eq!(listing.size(&link), Some(7));
    assert_eq!(Listing::default().total_size(), 0);
}

/// Sizes an archive claims near 2^64, as a crafted ZIP64 directory may,
/// add up to the most a folder can hold rather than overflow (F26).
#[test]
fn claimed_sizes_past_the_largest_add_up_to_the_largest() {
    let listing = held(listed(
        vec![
            entry("docs/a.bin", EntryKind::File, u64::MAX - 1, 0),
            entry("docs/b.bin", EntryKind::File, u64::MAX - 1, 1),
        ],
        &Limits::default(),
    ));
    assert_eq!(listing.total_size(), u64::MAX);
    let docs = listing
        .item(&member_name("docs"))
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
        let read = Name::read(name.as_bytes(), Form::Normalised, Bounds::default());
        let found = match read {
            Ok(path) => path
                .below(&member_name(base))
                .map_or_else(|| "outside".to_owned(), |below| below.to_string()),
            Err(Refusal::Parent) => "refused".to_owned(),
            Err(other) => format!("{other:?}"),
        };
        assert_eq!(found, expected, "line {line}: {name}");
        count += 1;
    }
    assert_eq!(count, 10);
}

/// Requirement: the folders an archive's names make are bounded as its
/// entries are -- at the limit listed, one past it refused with its own
/// cause (technique: boundary values; oracle: [`Limits::entries`]).
#[test]
fn the_folders_names_make_are_bounded_by_the_limit_of_entries() {
    // One entry, three folders it makes: `a`, `a/b`, `a/b/c`; and a folder
    // named, `d`, which is one more.
    let entries = vec![
        entry("a/b/c/file", EntryKind::File, 1, 0),
        entry("d", EntryKind::Folder, 0, 1),
    ];
    let at = Limits {
        entries: 4,
        ..Limits::default()
    };
    let listing = held(listed(entries.clone(), &at));
    assert!(listing.is_folder(&member_name("a/b/c")) && listing.is_folder(&member_name("d")));
    match listed(entries, &Limits { entries: 3, ..at }) {
        Err(Error::TooManyFolders { limit }) => assert_eq!(limit, 3),
        other => panic!("not refused: {other:?}"),
    }
}

/// Requirement: an entry at the deepest a name may lie is listed, each of
/// its folders placed once and holding its size (technique: boundary
/// values; oracle: [`Bounds::depth`] and the folders' definition).
#[test]
fn an_entry_at_the_deepest_depth_is_placed_and_summed() {
    let limits = Limits::default();
    // Names of one byte, so that the deepest path is also within the
    // longest: 2048 of them and their slashes are 4095 bytes.
    let deepest = vec!["f"; limits.names.depth].join("/");
    let path = held(
        Name::read(deepest.as_bytes(), Form::Normalised, limits.names).map_err(|refusal| {
            Error::InvalidName {
                name: deepest.clone(),
                refusal,
            }
        }),
    );
    assert_eq!(path.depth(), limits.names.depth);
    let listing = held(listed(
        vec![Entry {
            path: path.clone(),
            ..entry("x", EntryKind::File, 9, 0)
        }],
        &limits,
    ));
    let mut folder = path.parent();
    while !folder.is_root() {
        let item = listing
            .item(&folder)
            .unwrap_or_else(|| panic!("{folder} not placed"));
        assert_eq!(listing.size(&item), Some(9), "{folder}");
        assert_eq!(listing.children(&folder).len(), 1, "{folder}");
        folder = folder.parent();
    }
    assert_eq!(listing.total_size(), 9);
}

/// Requirement: a cancelled control ends the listing and the finding of a
/// selection at their first check, and nothing half-built is handed back:
/// the error is all there is (technique: state transition; oracle:
/// [`Control::cancel`]'s documentation).
#[test]
fn a_cancelled_control_ends_the_listing_with_nothing_built() {
    let listing = listing();
    let control = Control::new();
    control.cancel();
    let refused = Refused {
        name: "../out".to_owned(),
        refusal: Refusal::Parent,
        position: 6,
    };
    let stopped = Listing::new(
        listing.entries().to_vec(),
        vec![refused],
        &Limits::default(),
        &control,
    );
    assert!(matches!(stopped, Err(Error::Cancelled)), "{stopped:?}");
    let chosen = listing.contents(&[Name::root()], &control);
    assert!(matches!(chosen, Err(Error::Cancelled)), "{chosen:?}");
}
