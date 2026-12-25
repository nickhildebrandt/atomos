// SPDX-License-Identifier: GPL-3.0-or-later

//! The pictures of a folder in the view mode (roadmap M22.27's view mode,
//! Loupe 48.1's `src/file_model.rs` and the navigation of
//! `src/widgets/image_view.rs`): which files are pictures, their order --
//! the desktop's one order of names, the same whatever order a folder
//! lists in (CONTRIBUTING §5d rule 41) --, the steps between them without
//! wrapping round, and the picture shown after one is moved to the trash.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use atomos_image_viewer_model::view::folder::{Folder, MOST_ENTRIES, Step, is_picture_name};
use atomos_matching::compare_file_names;
use proptest::prelude::*;
use tempfile::TempDir;

/// A directory for one test, under Cargo's temporary directory.
fn folder_directory() -> TempDir {
    tempfile::Builder::new()
        .prefix("folder-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// An empty file at `path`.
fn touched(path: &Path) {
    fs::write(path, b"").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// `names` as the names a folder lists.
fn names(names: &[&str]) -> Vec<OsString> {
    names.iter().map(OsString::from).collect()
}

/// The folder of `listed` in `/p`, `current` shown.
fn of(listed: &[&str], current: &str) -> Folder {
    Folder::of_names(PathBuf::from("/p"), names(listed), OsStr::new(current))
}

/// The picture at `name` in `/p`.
fn at(name: &str) -> PathBuf {
    Path::new("/p").join(name)
}

/// Verifies: M22.27. Technique: partition, boundary. Oracle: specification
/// (the extensions of the JPEG and PNG media types).
///
/// The viewer steps to the files the decode helper reads, JPEG and PNG,
/// and not to hidden ones (Loupe's `file_model.rs`); the extension's case
/// is the boundary.
#[test]
fn pictures_are_told_by_the_helper_s_formats() {
    for name in ["a.jpg", "b.JPEG", "c.jpe", "d.Jfif", "e.png", "f.tar.PNG"] {
        assert!(is_picture_name(OsStr::new(name)), "{name}");
    }
    for name in [
        ".hidden.jpg",
        "a.gif",
        "a.webp",
        "jpg",
        "a.jpg.txt",
        "a.",
        "",
    ] {
        assert!(!is_picture_name(OsStr::new(name)), "{name}");
    }
    assert!(!is_picture_name(&OsString::from_vec(b"a.\xff".to_vec())));
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// natural order written out by hand).
///
/// Pictures follow in the order Files lists them, numbers by their value
/// (Loupe's sort by GLib's filename collation key).
#[test]
fn a_folder_is_in_the_order_a_person_reads_it() {
    let folder = of(
        &["img10.jpg", "img2.jpg", "notes.txt", "img1.png", "img2.jpg"],
        "img2.jpg",
    );
    assert_eq!(folder.position(), (1, 3));
    assert_eq!(folder.current(), at("img2.jpg"));
    assert_eq!(folder.neighbour(Step::Previous), Some(at("img1.png")));
    assert_eq!(folder.neighbour(Step::Next), Some(at("img10.jpg")));
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// opened file in the list, ordered among the rest).
///
/// The file a person opened is shown even where its name is no picture's
/// (Loupe keeps the file it was given).
#[test]
fn the_file_opened_is_kept_whatever_its_name() {
    let folder = of(&["b.png", "scan"], "scan");
    assert_eq!(folder.position(), (1, 2));
    assert_eq!(folder.current(), at("scan"));
    let alone = of(&[], "only.jpg");
    assert_eq!(alone.position(), (0, 1));
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (Loupe's navigation; the order by hand).
///
/// Left and Right, Home and End move between the pictures and do not wrap
/// round: every step from every end.
#[test]
fn the_steps_stop_at_the_ends() {
    let mut folder = of(&["a.jpg", "b.jpg", "c.jpg"], "a.jpg");
    assert_eq!(folder.neighbour(Step::Previous), None);
    assert_eq!(folder.neighbour(Step::First), None);
    assert_eq!(folder.step(Step::Previous), None);
    assert_eq!(folder.position(), (0, 3));
    assert_eq!(folder.step(Step::Next), Some(at("b.jpg")));
    assert_eq!(folder.step(Step::Last), Some(at("c.jpg")));
    assert_eq!(folder.neighbour(Step::Next), None);
    assert_eq!(folder.neighbour(Step::Last), None);
    assert_eq!(folder.step(Step::Next), None);
    assert_eq!(folder.step(Step::First), Some(at("a.jpg")));
    assert_eq!(folder.position(), (0, 3));
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// files the test made).
///
/// The pictures beside the one opened are listed, folders and other files
/// left out, read from a real folder.
#[test]
fn a_folder_is_read_from_the_disk() {
    let directory = folder_directory();
    for name in ["b.jpg", "a.png", "notes.txt", ".c.jpg"] {
        touched(&directory.path().join(name));
    }
    fs::create_dir(directory.path().join("d.jpg"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let folder = Folder::read(&directory.path().join("b.jpg"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(folder.position(), (1, 2));
    assert_eq!(folder.current(), directory.path().join("b.jpg"));
    assert_eq!(
        folder.neighbour(Step::Previous),
        Some(directory.path().join("a.png"))
    );
}

/// Verifies: M22.27, R4.6. Technique: boundary. Oracle: specification (the
/// picture alone).
///
/// A folder's reading is bounded, the same whatever order it lists in:
/// one entry past `MOST_ENTRIES`.
#[test]
fn a_folder_past_its_bound_shows_its_picture_alone() {
    let directory = folder_directory();
    for index in 0..=MOST_ENTRIES {
        touched(&directory.path().join(format!("{index}.jpg")));
    }
    let folder = Folder::read(&directory.path().join("7.jpg"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(folder.position(), (0, 1));
    assert_eq!(folder.current(), directory.path().join("7.jpg"));
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// error kinds).
///
/// A path that names no file in a folder, or a folder that cannot be
/// listed, is said, never shown as an empty folder.
#[test]
fn a_path_without_a_folder_or_a_listing_is_refused() {
    let refused = Folder::read(Path::new("/")).map(|_| ());
    assert_eq!(
        refused.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::InvalidInput)
    );
    let directory = folder_directory();
    let missing = Folder::read(&directory.path().join("gone/a.jpg")).map(|_| ());
    assert_eq!(
        missing.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotFound)
    );
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// path given, as the one picture).
///
/// A picture opened from a folder that cannot be listed is still shown,
/// with no neighbours: a path in a folder, a bare name, a path that names
/// no file.
#[test]
fn a_picture_whose_folder_cannot_be_read_is_shown_alone() {
    for path in ["/p/a.jpg", "a.jpg", "/"] {
        let mut folder = Folder::alone(Path::new(path));
        assert_eq!(folder.current(), Path::new(path), "{path}");
        assert_eq!(folder.position(), (0, 1));
        assert_eq!(folder.neighbour(Step::Next), None);
        assert_eq!(folder.neighbour(Step::Previous), None);
        assert!(folder.moved_to(Path::new(path)));
    }
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// order by hand).
///
/// The program shows a picture of the folder it was asked for -- a file
/// opened again, a picture restored from the trash -- and leaves the
/// folder as it is for any other path: held, other folder, other name.
#[test]
fn a_picture_of_the_folder_is_moved_to_and_another_is_not() {
    let mut folder = of(&["a.jpg", "b.jpg", "c.jpg"], "a.jpg");
    assert!(folder.moved_to(&at("c.jpg")));
    assert_eq!(folder.position(), (2, 3));
    assert!(!folder.moved_to(Path::new("/q/b.jpg")));
    assert!(!folder.moved_to(&at("d.jpg")));
    assert_eq!(folder.current(), at("c.jpg"));
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// folder ".").
///
/// A file named on the command line without a folder is in the working
/// folder.
#[test]
fn a_bare_name_is_read_in_the_working_folder() {
    let folder = Folder::read(Path::new("Cargo.toml"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(folder.current(), Path::new(".").join("Cargo.toml"));
}

/// Names of pictures and others, with numbers, cases and accents.
fn listed() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(
        (
            proptest::sample::select(vec!["a", "A", "b", "\u{e9}", "e", "img", "IMG", "."]),
            0_u32..30,
            proptest::sample::select(vec![".jpg", ".PNG", ".txt", ""]),
        )
            .prop_map(|(stem, number, extension)| format!("{stem}{number}{extension}")),
        1..12,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M22.27. Technique: property, metamorphic. Oracle: relation
    /// (the folder of the unshuffled listing).
    ///
    /// What a listing decides is the same in every order it comes in
    /// (CONTRIBUTING §5d rule 41), the listing shuffled by `prop_shuffle`.
    #[test]
    fn the_order_is_the_same_whatever_the_listing_s(
        (listing, shuffled) in listed().prop_flat_map(|listing| {
            let shuffled = Just(listing.clone()).prop_shuffle();
            (Just(listing), shuffled)
        }),
        pick in any::<prop::sample::Index>(),
    ) {
        let current = pick.get(&listing).clone();
        let first = of(&listing.iter().map(String::as_str).collect::<Vec<_>>(), &current);
        let second = of(&shuffled.iter().map(String::as_str).collect::<Vec<_>>(), &current);
        prop_assert_eq!(&first, &second);
        prop_assert_eq!(first.current(), at(&current));
    }

    /// Verifies: M22.27, M22.23. Technique: property. Oracle: relation
    /// (Files' order of a list of files,
    /// `atomos_matching::compare_file_names`).
    ///
    /// The viewer walks a folder's pictures, and the file opened among
    /// them, in the order Files shows them: a hidden file opened last.
    #[test]
    fn the_pictures_are_walked_in_the_order_files_lists_them(
        listing in listed(),
        pick in any::<prop::sample::Index>(),
    ) {
        let current = pick.get(&listing).clone();
        let mut folder = of(&listing.iter().map(String::as_str).collect::<Vec<_>>(), &current);
        folder.step(Step::First);
        let mut walked = vec![folder.current()];
        while let Some(next) = folder.step(Step::Next) {
            walked.push(next);
        }
        let mut shown: Vec<&str> = listing
            .iter()
            .map(String::as_str)
            .filter(|&name| name == current || is_picture_name(OsStr::new(name)))
            .collect();
        shown.sort_by(|one, other| compare_file_names(one, other));
        shown.dedup();
        prop_assert_eq!(walked, shown.into_iter().map(at).collect::<Vec<_>>());
    }

    /// Verifies: M22.27. Technique: property. Oracle: invariant
    /// (`neighbour()` before each step, and the position's arithmetic).
    ///
    /// The steps and the neighbours they show agree, and the order is
    /// total: each picture once, Next undoing Previous, over random walks.
    #[test]
    fn every_step_lands_where_its_neighbour_said(
        listing in listed(),
        pick in any::<prop::sample::Index>(),
        steps in proptest::collection::vec(
            proptest::sample::select(vec![Step::Previous, Step::Next, Step::First, Step::Last]),
            0..10,
        ),
    ) {
        let current = pick.get(&listing).clone();
        let mut folder = of(&listing.iter().map(String::as_str).collect::<Vec<_>>(), &current);
        for step in steps {
            let said = folder.neighbour(step);
            let (index, count) = folder.position();
            prop_assert_eq!(folder.step(step), said.clone());
            let (moved, same) = folder.position();
            prop_assert_eq!(same, count);
            match (step, said) {
                (_, None) => prop_assert_eq!(moved, index),
                (Step::Previous, Some(_)) => prop_assert_eq!(moved + 1, index),
                (Step::Next, Some(_)) => prop_assert_eq!(moved, index + 1),
                (Step::First, Some(_)) => prop_assert_eq!(moved, 0),
                (Step::Last, Some(_)) => prop_assert_eq!(moved, count - 1),
            }
        }
        let mut seen = Vec::new();
        folder.step(Step::First);
        seen.push(folder.current());
        while let Some(next) = folder.step(Step::Next) {
            prop_assert!(!seen.contains(&next));
            seen.push(next);
        }
        prop_assert_eq!(seen.len(), folder.position().1);
    }

    /// Verifies: M22.27. Technique: property. Oracle: invariant (every
    /// picture reached by the steps is moved to and current after it; a
    /// name the folder does not hold, or another folder's picture, leaves
    /// it as it was).
    ///
    /// `moved_to` shows exactly a picture the folder holds.
    #[test]
    fn moving_to_a_picture_shows_it_and_another_path_changes_nothing(
        listing in listed(),
        pick in any::<prop::sample::Index>(),
        target in any::<prop::sample::Index>(),
        stranger in "[a-z]{1,8}\\.(jpg|png)",
    ) {
        let current = pick.get(&listing).clone();
        let mut folder = of(&listing.iter().map(String::as_str).collect::<Vec<_>>(), &current);
        let mut pictures = vec![folder.current()];
        let mut walker = folder.clone();
        walker.step(Step::First);
        pictures.push(walker.current());
        while let Some(next) = walker.step(Step::Next) {
            pictures.push(next);
        }
        let wanted = target.get(&pictures).clone();
        prop_assert!(folder.moved_to(&wanted));
        prop_assert_eq!(folder.current(), wanted);
        let before = folder.clone();
        prop_assert!(!folder.moved_to(&Path::new("/elsewhere").join(&current)));
        if !pictures.contains(&at(&stranger)) {
            prop_assert!(!folder.moved_to(&at(&stranger)));
        }
        prop_assert_eq!(folder, before);
    }
}
