// SPDX-License-Identifier: GPL-3.0-or-later

//! What a folder holds, read from folders made for each test: every kind
//! of entry, links followed as GIO follows them, hidden entries by
//! upstream's three rules, the bounds, the cancel flag, every error and
//! what it says, and the same listing whatever order the entries were made
//! in.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use atomos_files_model::hidden::{Said, Saying};
use atomos_files_model::listing::{Bounds, Entry, Error, Kind, entries, entry, read, trashed};
use atomos_files_model::messages;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;
use tempfile::TempDir;

/// A directory for one test, under Cargo's temporary directory.
fn listing_directory() -> TempDir {
    tempfile::Builder::new()
        .prefix("listing-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Writes `text` to `path`.
fn listing_write(path: &Path, text: &[u8]) {
    fs::write(path, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Makes the folder `path`.
fn listing_folder(path: &Path) {
    fs::create_dir(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Makes a link at `link` to `target`.
fn listing_link(target: &str, link: &Path) {
    std::os::unix::fs::symlink(target, link)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Gives `path` the permission bits `mode`.
fn listing_mode(path: &Path, mode: u32) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a file or folder of the test's own temporary tree"
    )]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The home folder the listings are read with: one no test's folder lies
/// in.
fn listing_home() -> &'static Path {
    Path::new("/nonexistent-home")
}

/// The listing of `folder`, which must read.
fn listed(folder: &Path, bounds: Bounds) -> Vec<Entry> {
    read(
        folder,
        Saying::new(listing_home(), &Said::new()),
        &bounds,
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    .entries
}

/// The entry named `name` of `entries`.
fn named<'a>(entries: &'a [Entry], name: &str) -> &'a Entry {
    entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("{name} is listed"))
}

#[test]
fn every_kind_of_entry_is_read() {
    // It binds a socket: in a directory whose path does not depend on the
    // checkout's (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("listing")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let root = directory.path();
    listing_write(&root.join("notes.txt"), b"twelve bytes");
    listing_folder(&root.join("Music"));
    listing_link("Music", &root.join("to-music"));
    listing_link("notes.txt", &root.join("to-notes"));
    listing_link("nowhere", &root.join("broken"));
    let _socket = UnixListener::bind(root.join("socket"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let entries = listed(root, Bounds::DEFAULT);
    let names: Vec<&OsStr> = entries.iter().map(|entry| entry.name.as_os_str()).collect();
    assert_eq!(
        names,
        [
            "Music",
            "broken",
            "notes.txt",
            "socket",
            "to-music",
            "to-notes"
        ]
    );
    let notes = named(&entries, "notes.txt");
    assert_eq!((notes.kind, notes.size), (Kind::File, 12));
    assert!(notes.modified.is_some_and(|time| time > 0));
    assert_eq!(notes.display_name, "notes.txt");
    let music = named(&entries, "Music");
    assert_eq!((music.kind, music.size), (Kind::Folder, 0));
    assert_eq!(
        named(&entries, "to-music").kind,
        Kind::Link { to_folder: true }
    );
    let to_notes = named(&entries, "to-notes");
    assert_eq!(
        (to_notes.kind, to_notes.size),
        (Kind::Link { to_folder: false }, 12)
    );
    let broken = named(&entries, "broken");
    assert_eq!(broken.kind, Kind::Link { to_folder: false });
    assert_eq!(
        broken.size,
        "nowhere".len() as u64,
        "a broken link is itself"
    );
    assert_eq!(named(&entries, "socket").kind, Kind::Special);
    assert!(entries.iter().all(|entry| !entry.hidden));
}

#[test]
fn hidden_entries_follow_upstreams_three_rules() {
    let directory = listing_directory();
    let root = directory.path();
    for name in [
        ".profile", "draft~", "listed", "listed\r", "shown", "~shown",
    ] {
        listing_write(&root.join(name), b"");
    }
    listing_write(&root.join(".hidden"), b"listed\nnot-there\n\nlisted\r");
    let entries = listed(root, Bounds::DEFAULT);
    let hidden: Vec<&str> = entries
        .iter()
        .filter(|entry| entry.hidden)
        .map(|entry| entry.display_name.as_str())
        .collect();
    assert_eq!(
        hidden,
        [".hidden", ".profile", "draft~", "listed", "listed\r"]
    );
}

#[test]
fn a_hidden_file_that_cannot_be_read_hides_nothing_more() {
    let directory = listing_directory();
    let root = directory.path();
    listing_folder(&root.join(".hidden"));
    listing_write(&root.join("a"), b"");
    let entries = listed(root, Bounds::DEFAULT);
    assert!(!named(&entries, "a").hidden);
}

/// The listing of `folder` and the entry `name` in it, each read on a
/// thread of its own and waited for as long as an answer is
/// (`Timeout::Answer`).
fn listed_promptly(folder: &Path, name: &str) -> (Vec<Entry>, Entry) {
    let (sender, receiver) = mpsc::channel();
    let (folder, path) = (folder.to_path_buf(), folder.join(name));
    std::thread::spawn(move || {
        let read = read(
            &folder,
            Saying::new(listing_home(), &Said::new()),
            &Bounds::DEFAULT,
            &AtomicBool::new(false),
        );
        let _ = sender.send((
            read.map(|listing| listing.entries),
            entry(&path, Saying::new(listing_home(), &Said::new())),
        ));
    });
    let (entries, one) = receiver
        .recv_timeout(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("the listing waits: {}", atomos_error::said(&error)));
    (
        entries.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        one.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

#[test]
fn a_hidden_file_that_is_a_named_pipe_is_never_waited_on() {
    let directory = listing_directory();
    let root = directory.path();
    let made = atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        root.join(".hidden"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o644),
        0,
    );
    made.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    listing_write(&root.join("a"), b"");
    let (entries, a) = listed_promptly(root, "a");
    assert_eq!(named(&entries, ".hidden").kind, Kind::Special);
    assert!(!named(&entries, "a").hidden, "a pipe names nothing");
    assert!(!a.hidden);
}

#[test]
fn a_hidden_file_that_is_a_link_is_not_followed() {
    let directory = listing_directory();
    let root = directory.path();
    listing_write(&root.join("names"), b"a\n");
    listing_link("names", &root.join(".hidden"));
    listing_write(&root.join("a"), b"");
    let (entries, a) = listed_promptly(root, "a");
    assert_eq!(
        named(&entries, ".hidden").kind,
        Kind::Link { to_folder: false }
    );
    assert!(!named(&entries, "a").hidden, "a link names nothing");
    assert!(!a.hidden);
    // The same names in a regular file hide the entry.
    sure_removed(&root.join(".hidden"));
    listing_write(&root.join(".hidden"), b"a\n");
    let (entries, a) = listed_promptly(root, "a");
    assert!(named(&entries, "a").hidden && a.hidden);
}

/// Removes the file `path`.
fn sure_removed(path: &Path) {
    fs::remove_file(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-SEC-288. Technique: partition. Oracle: specification.
///
/// A trashed file is hidden by the name it came with alone, never by a
/// `.hidden` among the trashed files: a trashed `.hidden` leaves the
/// Trash's view as it was (codequality-r20-1). Inputs: equivalence
/// partitioning of original names -- a plain one the trashed `.hidden`
/// names, one with a dot, one with a `~`, and the trashed `.hidden`
/// itself. Judged by: each entry's name shown and its being hidden.
#[test]
fn a_trashed_file_is_hidden_by_its_original_name_alone() {
    let directory = listing_directory();
    let files = directory.path();
    for name in ["report", "notes.2", "draft", ".hidden"] {
        listing_write(&files.join(name), b"report\nnotes.2\ndraft\n");
    }
    let shown = |name: &str, original: &str| {
        let entry = trashed(&files.join(name), OsStr::new(original))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (entry.display_name, entry.hidden)
    };
    assert_eq!(shown("report", "report"), ("report".to_owned(), false));
    assert_eq!(shown("notes.2", ".notes"), (".notes".to_owned(), true));
    assert_eq!(shown("draft", "draft~"), ("draft~".to_owned(), true));
    assert_eq!(shown(".hidden", ".hidden"), (".hidden".to_owned(), true));
    let gone = trashed(&files.join("gone"), OsStr::new("gone"));
    assert!(matches!(gone, Err(Error::NotFound { .. })), "{gone:?}");
}

/// Verifies: REQ-SEC-288. Technique: scenario. Oracle: specification.
///
/// The entries of Recent or Starred are read as one entry is, each hidden
/// by its own name or its folder's `.hidden` list, a path gone left out,
/// and none read once the caller cancelled. Inputs: a scenario of a list
/// naming one of two files, a file with a dot, a path gone. Judged by: the
/// paths and whether each is hidden, against [`entry`]'s answer for each.
#[test]
fn the_entries_of_paths_are_read_as_one_entry_is() {
    let directory = listing_directory();
    let root = directory.path();
    for name in ["kept", "listed", ".dotted"] {
        listing_write(&root.join(name), b"");
    }
    listing_write(&root.join(".hidden"), b"listed\n");
    let paths: Vec<_> = ["kept", "listed", ".dotted", "gone", "listed"]
        .iter()
        .map(|name| root.join(name))
        .collect();
    let read: Vec<(String, bool)> = entries(
        &paths,
        Saying::new(listing_home(), &Said::new()),
        &AtomicBool::new(false),
    )
    .into_iter()
    .map(|(path, entry)| {
        let alone = listing_entry(path);
        assert_eq!(alone, entry, "as one entry is read");
        (entry.display_name, entry.hidden)
    })
    .collect();
    assert_eq!(
        read,
        [
            ("kept".to_owned(), false),
            ("listed".to_owned(), true),
            (".dotted".to_owned(), true),
            ("listed".to_owned(), true),
        ]
    );
    assert_eq!(
        entries(
            &paths,
            Saying::new(listing_home(), &Said::new()),
            &AtomicBool::new(true)
        ),
        Vec::<(&Path, Entry)>::new(),
        "none read once cancelled"
    );
}

/// The entry at `path`, which must read.
fn listing_entry(path: &Path) -> Entry {
    entry(path, Saying::new(listing_home(), &Said::new()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_folder_past_its_bound_keeps_its_first_names() {
    let directory = listing_directory();
    let root = directory.path();
    for name in ["d", "b", "e", "a", "c"] {
        listing_write(&root.join(name), b"");
    }
    let listing = read(
        root,
        Saying::new(listing_home(), &Said::new()),
        &Bounds { entries: 3 },
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(listing.truncated);
    let names: Vec<&str> = listing
        .entries
        .iter()
        .map(|entry| entry.display_name.as_str())
        .collect();
    assert_eq!(names, ["a", "b", "c"]);
    let whole = read(
        root,
        Saying::new(listing_home(), &Said::new()),
        &Bounds { entries: 5 },
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!whole.truncated);
    assert_eq!(whole.entries.len(), 5);
}

#[test]
fn a_cancelled_listing_says_so() {
    let directory = listing_directory();
    listing_write(&directory.path().join("a"), b"");
    let result = read(
        directory.path(),
        Saying::new(listing_home(), &Said::new()),
        &Bounds::DEFAULT,
        &AtomicBool::new(true),
    );
    assert!(matches!(result, Err(Error::Cancelled)));
    let empty = listing_directory();
    let listing = read(
        empty.path(),
        Saying::new(listing_home(), &Said::new()),
        &Bounds::DEFAULT,
        &AtomicBool::new(true),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        listing.entries.is_empty(),
        "an empty folder has nothing to cancel"
    );
}

#[test]
fn a_name_that_is_not_utf8_is_shown_with_its_bytes_replaced() {
    let directory = listing_directory();
    let name = OsStr::from_bytes(b"caf\xe9");
    listing_write(&directory.path().join(name), b"");
    let entries = listed(directory.path(), Bounds::DEFAULT);
    assert_eq!(entries[0].name, name);
    assert_eq!(entries[0].display_name, "caf\u{fffd}");
}

#[test]
fn every_failure_is_its_own_error_and_says_upstreams_words() {
    let directory = listing_directory();
    let root = directory.path();
    let cancel = AtomicBool::new(false);
    let missing = read(
        &root.join("missing"),
        Saying::new(listing_home(), &Said::new()),
        &Bounds::DEFAULT,
        &cancel,
    );
    let Err(error @ Error::NotFound { .. }) = missing else {
        panic!("a missing folder is not found");
    };
    let text = error.text().unwrap_or_else(|| panic!("it is said"));
    assert_eq!(text.message, messages::NOT_FOUND_NAMED);
    assert!(text.to_string().contains("missing"));
    listing_write(&root.join("file"), b"");
    let Err(error @ Error::NotAFolder { .. }) = read(
        &root.join("file"),
        Saying::new(listing_home(), &Said::new()),
        &Bounds::DEFAULT,
        &cancel,
    ) else {
        panic!("a file is no folder");
    };
    assert_eq!(
        error.text().map(|text| text.message),
        Some(messages::NOT_A_FOLDER)
    );
    listing_link("loop", &root.join("loop"));
    let Err(error @ Error::Io { .. }) = read(
        &root.join("loop"),
        Saying::new(listing_home(), &Said::new()),
        &Bounds::DEFAULT,
        &cancel,
    ) else {
        panic!("a link to itself is an error of the system");
    };
    let said = error.text().unwrap_or_else(|| panic!("it is said"));
    assert_eq!(said.message, messages::UNHANDLED_ERROR);
    assert!(std::error::Error::source(&error).is_some());
    assert_eq!(Error::Cancelled.text(), None);
    assert_ne!(atomos_error::said(&Error::Cancelled), "");
    let denied = Error::PermissionDenied {
        path: root.to_path_buf(),
    };
    assert_eq!(
        denied.text().map(|text| text.message),
        Some(messages::NO_PERMISSION)
    );
}

#[test]
fn a_folder_that_may_not_be_read_is_refused() {
    let directory = listing_directory();
    let closed = directory.path().join("closed");
    listing_folder(&closed);
    listing_mode(&closed, 0o000);
    let result = read(
        &closed,
        Saying::new(listing_home(), &Said::new()),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
    );
    let readable = fs::read_dir(&closed).is_ok();
    listing_mode(&closed, 0o755);
    if readable {
        // A superuser reads any folder; the refusal cannot be shown here.
        assert!(result.is_ok());
    } else {
        assert!(matches!(result, Err(Error::PermissionDenied { .. })));
    }
}

#[test]
fn entries_whose_information_may_not_be_read_are_what_the_folder_says() {
    let directory = listing_directory();
    let shut = directory.path().join("shut");
    listing_folder(&shut);
    listing_write(&shut.join("file"), b"abc");
    listing_folder(&shut.join("folder"));
    listing_link("file", &shut.join("link"));
    listing_write(&shut.join(".hidden"), b"file\n");
    listing_mode(&shut, 0o444);
    let entries = listed(&shut, Bounds::DEFAULT);
    let closed = fs::symlink_metadata(shut.join("file")).is_err();
    listing_mode(&shut, 0o755);
    let kinds: Vec<(&str, Kind)> = entries
        .iter()
        .map(|entry| (entry.display_name.as_str(), entry.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            (".hidden", Kind::File),
            ("file", Kind::File),
            ("folder", Kind::Folder),
            ("link", Kind::Link { to_folder: false }),
        ]
    );
    if closed {
        assert!(entries.iter().all(|entry| entry.modified.is_none()));
        assert!(!named(&entries, "file").hidden, "the list cannot be read");
    }
}

#[test]
fn one_entry_is_read_with_its_folders_list() {
    let directory = listing_directory();
    let root = directory.path();
    listing_write(&root.join("secret"), b"1");
    listing_write(&root.join(".hidden"), b"secret\n");
    let secret = entry(
        &root.join("secret"),
        Saying::new(listing_home(), &Said::new()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (secret.kind, secret.size, secret.hidden),
        (Kind::File, 1, true)
    );
    let top = entry(Path::new("/"), Saying::new(listing_home(), &Said::new()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (top.name.as_os_str(), top.kind),
        (OsStr::new("/"), Kind::Folder)
    );
    assert!(matches!(
        entry(
            &root.join("missing"),
            Saying::new(listing_home(), &Said::new())
        ),
        Err(Error::NotFound { .. })
    ));
}

proptest! {
    // Each case makes a folder on disk; a few dozen show the law.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    #[test]
    fn a_listing_is_the_same_whatever_order_its_entries_were_made_in(
        names in Just(vec!["b", "a", "c~", ".d", "e1", "E", "f"]).prop_shuffle(),
        bound in 1usize..8,
    ) {
        let directory = listing_directory();
        for name in &names {
            listing_write(&directory.path().join(name), name.as_bytes());
        }
        let listing = read(directory.path(), Saying::new(listing_home(), &Said::new()), &Bounds { entries: bound }, &AtomicBool::new(false))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut expected: Vec<&str> = names.clone();
        expected.sort_unstable();
        expected.truncate(bound);
        let got: Vec<&str> = listing.entries.iter().map(|entry| entry.display_name.as_str()).collect();
        prop_assert_eq!(got, expected);
        prop_assert_eq!(listing.truncated, bound < names.len());
    }
}
