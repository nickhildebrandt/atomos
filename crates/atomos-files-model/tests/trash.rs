// SPDX-License-Identifier: GPL-3.0-or-later

//! The trash, on real folders: a file put in is where the specification
//! says with its information beside it, given back to its place and never
//! over what is there, listed by name, deleted and emptied through no
//! link; and an information file read back as it was written.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_desktop_entry::keyfile;
use atomos_files_model::messages::{self, Text};
use atomos_files_model::operation;
use atomos_files_model::trash::{
    CANNOT_BE_RESTORED, COULD_NOT_DETERMINE_ORIGINAL, ERROR_WHILE_TRASHING, Error, Info, Malformed,
    Step, Trash, TrashEntry,
};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use jiff::civil::DateTime;
use proptest::prelude::*;

use common::tree::{Node, Scratch, lay_out, said, scratch, shot, snapshot, sure, writable};

/// The time every test puts its files in the trash.
fn when() -> DateTime {
    DateTime::new(2026, 12, 21, 6, 30, 5, 0).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A data folder of the test's own with `nodes` under `home/`, and its
/// trash.
fn home(nodes: &[(&str, Node)]) -> (Scratch, Trash) {
    let root = scratch();
    let laid: Vec<(String, Node)> = nodes
        .iter()
        .map(|(name, node)| (format!("home/{name}"), node.clone()))
        .collect();
    let borrowed: Vec<(&str, Node)> = laid
        .iter()
        .map(|(name, node)| (name.as_str(), node.clone()))
        .collect();
    lay_out(root.path(), &borrowed);
    let trash = Trash::home(&root.path().join("data"));
    (root, trash)
}

#[test]
fn a_file_put_in_the_trash_has_its_information_beside_it() {
    let (root, trash) = home(&[("a.txt", Node::File(b"a".to_vec(), 0o644))]);
    let path = root.path().join("home/a.txt");
    let before = shot(&path);
    let trashed = sure(trash.put(&path, &when()));
    assert_eq!(trashed.original, path);
    assert_eq!(trashed.file, root.path().join("data/Trash/files/a.txt"));
    assert_eq!(
        trashed.info,
        root.path().join("data/Trash/info/a.txt.trashinfo")
    );
    assert!(!path.exists());
    assert_eq!(shot(&trashed.file), before);
    let text = sure(fs::read_to_string(&trashed.info));
    let escaped: String = path
        .as_os_str()
        .as_bytes()
        .iter()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~/".contains(byte) {
                char::from(*byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    assert_eq!(
        text,
        format!("[Trash Info]\nPath={escaped}\nDeletionDate=2026-12-21T06:30:05\n")
    );
    // The trash's folders are its owner's alone.
    for folder in ["data/Trash", "data/Trash/files", "data/Trash/info"] {
        let mode = fs::metadata(root.path().join(folder))
            .map(|metadata| metadata.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o700), "{folder}");
    }
    assert_eq!(trash.files(), root.path().join("data/Trash/files"));
    assert_eq!(trash.info(), root.path().join("data/Trash/info"));
}

#[test]
fn a_name_taken_in_the_trash_is_numbered_as_gio_numbers_it() {
    let (root, trash) = home(&[
        ("one/a.tar.gz", Node::File(b"1".to_vec(), 0o644)),
        ("two/a.tar.gz", Node::File(b"2".to_vec(), 0o644)),
        ("three/a.tar.gz", Node::File(b"3".to_vec(), 0o644)),
        ("one/.bashrc", Node::File(b"1".to_vec(), 0o644)),
        ("two/.bashrc", Node::File(b"2".to_vec(), 0o644)),
        ("one/plain", Node::File(b"1".to_vec(), 0o644)),
        ("two/plain", Node::File(b"2".to_vec(), 0o644)),
    ]);
    let name = |folder: &str, file: &str| {
        let trashed = sure(trash.put(&root.path().join("home").join(folder).join(file), &when()));
        trashed
            .file
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned())
    };
    assert_eq!(name("one", "a.tar.gz"), "a.tar.gz");
    assert_eq!(name("two", "a.tar.gz"), "a.2.tar.gz");
    assert_eq!(name("three", "a.tar.gz"), "a.3.tar.gz");
    assert_eq!(name("one", ".bashrc"), ".bashrc");
    assert_eq!(name("two", ".bashrc"), ".2.bashrc");
    assert_eq!(name("one", "plain"), "plain");
    assert_eq!(name("two", "plain"), "plain.2");
}

#[test]
fn a_file_in_the_trash_without_its_information_is_never_replaced() {
    let (root, trash) = home(&[("a", Node::File(b"new".to_vec(), 0o644))]);
    // A file another program left without its information file.
    lay_out(
        root.path(),
        &[("data/Trash/files/a", Node::File(b"orphan".to_vec(), 0o644))],
    );
    let trashed = sure(trash.put(&root.path().join("home/a"), &when()));
    assert_eq!(trashed.file, root.path().join("data/Trash/files/a.2"));
    assert_eq!(
        fs::read(root.path().join("data/Trash/files/a")).ok(),
        Some(b"orphan".to_vec())
    );
    assert!(!root.path().join("data/Trash/info/a.trashinfo").exists());
}

#[test]
fn a_name_too_long_for_its_information_file_is_cut() {
    let long = "\u{e9}".repeat(124);
    let (root, trash) = home(&[(long.as_str(), Node::File(b"x".to_vec(), 0o644))]);
    let trashed = sure(trash.put(&root.path().join("home").join(&long), &when()));
    let info = trashed
        .info
        .file_name()
        .map_or_default(std::ffi::OsStr::len);
    assert!(info <= 255, "{info}");
    let name = trashed
        .file
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    assert!(long.starts_with(&name) && name.len() >= 244, "{name}");
    assert_eq!(
        sure(trash.restore(&trashed)),
        root.path().join("home").join(&long)
    );
}

#[test]
fn a_name_that_is_no_utf8_is_cut_at_a_byte() {
    let long = OsString::from_vec(vec![0xff; 250]);
    let root = scratch();
    let path = root.path().join(&long);
    sure(fs::write(&path, b"x"));
    let trash = Trash::home(&root.path().join("data"));
    let trashed = sure(trash.put(&path, &when()));
    assert_eq!(
        trashed.file.file_name().map(std::ffi::OsStr::len),
        Some(245)
    );
    assert_eq!(sure(trash.restore(&trashed)), path);
}

#[test]
fn what_cannot_be_put_in_the_trash_is_refused() {
    let (root, trash) = home(&[
        ("ro/a", Node::File(b"a".to_vec(), 0o644)),
        ("ro", Node::Folder(0o555)),
    ]);
    assert!(matches!(
        trash.put(Path::new("relative"), &when()),
        Err(Error::Relative { .. })
    ));
    assert!(matches!(
        trash.put(Path::new("/"), &when()),
        Err(Error::Unnamed { .. })
    ));
    let gone = trash.put(&root.path().join("home/gone"), &when());
    assert!(
        matches!(
            gone,
            Err(Error::Io {
                step: Step::Put,
                ..
            })
        ),
        "{gone:?}"
    );
    // A file its folder will not give up: its information goes again.
    let refused = trash.put(&root.path().join("home/ro/a"), &when());
    let Err(Error::Io {
        step: Step::Put,
        source,
        ..
    }) = &refused
    else {
        panic!("refused: {refused:?}");
    };
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        fs::read_dir(trash.info()).map(Iterator::count).ok(),
        Some(0)
    );
}

#[test]
fn a_file_on_another_file_system_is_refused_with_its_own_error() {
    // Under /dev/shm, tmpfs on every Linux system, not the system's
    // temporary folder, which may share the test directory's disk: the
    // case is a file on another file system than the trash, which the
    // check below holds.
    let other = tempfile::Builder::new()
        .prefix("files-trash-")
        .tempdir_in("/dev/shm")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = other.path().join("a");
    sure(fs::write(&path, b"a"));
    let root = scratch();
    assert_ne!(
        sure(fs::metadata(&path)).dev(),
        sure(fs::metadata(root.path())).dev(),
        "the two directories are on two file systems"
    );
    let trash = Trash::home(&root.path().join("data"));
    assert!(!trash.takes(&path));
    let refused = trash.put(&path, &when());
    let Err(error) = refused else {
        panic!("refused")
    };
    assert!(matches!(&error, Error::OtherFileSystem { path: refused } if *refused == path));
    assert_eq!(error.text(), Text::of(ERROR_WHILE_TRASHING));
    assert!(path.exists());
}

/// Partitions of `takes`, by `put` as the oracle: a file of the trash's
/// file system is taken before the trash or its data folder is made and
/// after, and is then put; a link is asked of itself, not of what it
/// names; a path that cannot be read is not taken.
#[test]
fn the_trash_takes_what_it_would_put() {
    let other = tempfile::Builder::new()
        .prefix("files-trash-")
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let elsewhere = other.path().join("elsewhere");
    sure(fs::write(&elsewhere, b"e"));
    let root = scratch();
    let trash = Trash::home(&root.path().join("data"));
    let path = root.path().join("a");
    sure(fs::write(&path, b"a"));
    let link = root.path().join("link");
    sure(std::os::unix::fs::symlink(&elsewhere, &link));
    assert!(trash.takes(&path), "before the trash is made");
    assert!(trash.takes(&link), "a link is asked of itself");
    assert!(!trash.takes(&root.path().join("missing")));
    assert!(trash.put(&path, &when()).is_ok());
    sure(fs::write(&path, b"a again"));
    assert!(trash.files().is_dir());
    assert!(trash.takes(&path), "once the trash is made");
    assert!(trash.put(&link, &when()).is_ok());
}

#[test]
fn no_free_name_is_found_past_every_try() {
    let (root, trash) = home(&[("x", Node::File(b"x".to_vec(), 0o644))]);
    let info = root.path().join("data/Trash/info");
    sure(fs::create_dir_all(&info));
    sure(fs::write(info.join("x.trashinfo"), b""));
    for id in 2..=atomos_files_model::conflict::TRIES {
        sure(fs::write(info.join(format!("x.{id}.trashinfo")), b""));
    }
    let refused = trash.put(&root.path().join("home/x"), &when());
    assert!(
        matches!(refused, Err(Error::NoFreeName { .. })),
        "{refused:?}"
    );
    assert!(root.path().join("home/x").exists());
}

#[test]
fn a_file_is_restored_to_its_place_and_never_over_what_is_there() {
    let (root, trash) = home(&[("d/a", Node::File(b"a".to_vec(), 0o640))]);
    let path = root.path().join("home/d/a");
    let before = shot(&path);
    let trashed = sure(trash.put(&path, &when()));
    sure(fs::write(&path, b"new"));
    let occupied = trash.restore(&trashed);
    let Err(error) = occupied else {
        panic!("occupied")
    };
    assert!(matches!(&error, Error::Occupied { path: at } if *at == path));
    assert_eq!(error.text(), Text::of(CANNOT_BE_RESTORED));
    assert_eq!(fs::read(&path).ok(), Some(b"new".to_vec()));
    sure(fs::remove_file(&path));
    assert_eq!(sure(trash.restore(&trashed)), path);
    assert_eq!(shot(&path), before);
    assert!(!trashed.info.exists() && !trashed.file.exists());
    // Its folder gone, it is not restored by an undo.
    let again = sure(trash.put(&path, &when()));
    sure(fs::remove_dir(root.path().join("home/d")));
    let gone = trash.restore(&again);
    assert!(
        matches!(
            gone,
            Err(Error::Io {
                step: Step::Restore,
                ..
            })
        ),
        "{gone:?}"
    );
}

#[test]
fn an_undo_never_restores_what_took_its_name_in_the_trash() {
    let (root, trash) = home(&[
        ("a/x", Node::File(b"a".to_vec(), 0o644)),
        ("b/x", Node::File(b"b".to_vec(), 0o644)),
    ]);
    let from_a = root.path().join("home/a/x");
    let from_b = root.path().join("home/b/x");
    let a = sure(trash.put(&from_a, &when()));
    assert_eq!(a.deleted, when());
    // Another program empties the trash, and then b's x takes the name.
    sure(fs::remove_file(&a.file));
    sure(fs::remove_file(&a.info));
    let b = sure(trash.put(&from_b, &when()));
    assert_eq!((&b.file, &b.info), (&a.file, &a.info));
    let refused = trash.restore(&a);
    let Err(error) = refused else {
        panic!("restored b's x to a's place")
    };
    assert!(
        matches!(&error, Error::Replaced { path } if *path == a.file),
        "{}",
        said(&error)
    );
    assert_eq!(error.text(), Text::of(CANNOT_BE_RESTORED));
    assert!(!from_a.exists());
    assert_eq!(fs::read(&b.file).ok(), Some(b"b".to_vec()));
    assert!(b.info.exists());
    // Its own record restores it.
    assert_eq!(sure(trash.restore(&b)), from_b);
}

#[test]
fn an_undo_never_restores_the_same_place_put_in_the_trash_again() {
    let (root, trash) = home(&[("x", Node::File(b"first".to_vec(), 0o644))]);
    let path = root.path().join("home/x");
    let first = sure(trash.put(&path, &when()));
    sure(fs::remove_file(&first.file));
    sure(fs::remove_file(&first.info));
    sure(fs::write(&path, b"second"));
    let later = sure(DateTime::new(2026, 12, 21, 6, 30, 6, 0));
    let second = sure(trash.put(&path, &later));
    assert_eq!(second.file, first.file);
    let refused = trash.restore(&first);
    assert!(
        matches!(&refused, Err(Error::Replaced { path }) if *path == first.file),
        "{refused:?}"
    );
    assert!(!path.exists());
    // Information that is gone, or does not read, is no record's either.
    let kept = sure(fs::read(&second.info));
    sure(fs::write(&second.info, b"[Other]\n"));
    assert!(matches!(
        trash.restore(&second),
        Err(Error::Replaced { .. })
    ));
    sure(fs::remove_file(&second.info));
    assert!(matches!(
        trash.restore(&second),
        Err(Error::Replaced { .. })
    ));
    assert!(second.file.exists() && !path.exists());
    sure(fs::write(&second.info, kept));
    assert_eq!(sure(trash.restore(&second)), path);
    assert_eq!(fs::read(&path).ok(), Some(b"second".to_vec()));
}

#[test]
fn a_record_keeps_its_deletion_date_to_the_second() {
    let (root, trash) = home(&[("x", Node::File(b"x".to_vec(), 0o644))]);
    let path = root.path().join("home/x");
    let precise = sure(DateTime::new(2026, 12, 21, 6, 30, 5, 999_999_999));
    let trashed = sure(trash.put(&path, &precise));
    assert_eq!(trashed.deleted, when());
    let listed = sure(trash.list(10)).entries.remove(0);
    assert_eq!(listed.info.map(|info| info.deleted), Some(when()));
    assert_eq!(sure(trash.restore(&trashed)), path);
}

#[test]
fn what_is_not_in_the_trash_is_not_restored() {
    let (root, trash) = home(&[("a", Node::File(b"a".to_vec(), 0o644))]);
    let mut trashed = sure(trash.put(&root.path().join("home/a"), &when()));
    let elsewhere = trashed.clone();
    trashed.file = root.path().join("home/b");
    assert!(matches!(
        trash.restore(&trashed),
        Err(Error::NotInTrash { .. })
    ));
    let mut info = elsewhere.clone();
    info.info = root.path().join("data/Trash/files/a");
    assert!(matches!(
        trash.restore(&info),
        Err(Error::NotInTrash { .. })
    ));
    let mut root_file = elsewhere;
    root_file.file = PathBuf::from("/");
    assert!(matches!(
        trash.restore(&root_file),
        Err(Error::NotInTrash { .. })
    ));
    // A trash that is not there restores nothing.
    let none = Trash::home(&root.path().join("nowhere"));
    let missing = none.restore(&trashed);
    assert!(
        matches!(missing, Err(Error::NotInTrash { .. })),
        "{missing:?}"
    );
}

#[test]
fn the_trash_is_listed_by_name_with_each_entry_s_information() {
    let (root, trash) = home(&[
        ("b", Node::File(b"b".to_vec(), 0o644)),
        ("a", Node::File(b"a".to_vec(), 0o644)),
        ("c", Node::File(b"c".to_vec(), 0o644)),
    ]);
    assert_eq!(sure(trash.list(10)).entries, Vec::new());
    for name in ["b", "a", "c"] {
        sure(trash.put(&root.path().join("home").join(name), &when()));
    }
    // One with no information, and one whose information does not read.
    lay_out(
        root.path(),
        &[
            ("data/Trash/files/d", Node::File(Vec::new(), 0o644)),
            ("data/Trash/files/e", Node::File(Vec::new(), 0o644)),
            (
                "data/Trash/info/e.trashinfo",
                Node::File(b"[Other]\n".to_vec(), 0o644),
            ),
            ("data/Trash/files/f", Node::File(Vec::new(), 0o644)),
            (
                "data/Trash/info/f.trashinfo",
                Node::File(
                    b"[Trash Info]\nPath=f\nDeletionDate=2026-01-02T03:04:05\n".to_vec(),
                    0o644,
                ),
            ),
        ],
    );
    let contents = sure(trash.list(10));
    assert!(!contents.truncated);
    let names: Vec<String> = contents
        .entries
        .iter()
        .map(|entry| entry.name.to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["a", "b", "c", "d", "e", "f"]);
    let first = &contents.entries[0];
    assert_eq!(first.original, Some(root.path().join("home/a")));
    assert_eq!(first.info.as_ref().map(|info| info.deleted), Some(when()));
    assert_eq!(first.file, root.path().join("data/Trash/files/a"));
    assert_eq!(
        first.info_file,
        root.path().join("data/Trash/info/a.trashinfo")
    );
    assert_eq!(contents.entries[3].info, None);
    assert_eq!(contents.entries[4].original, None);
    // A relative path is from the folder the trash is in.
    assert_eq!(
        contents.entries[5].original,
        Some(root.path().join("data/f"))
    );
    let first_two = sure(trash.list(2));
    assert!(first_two.truncated);
    assert_eq!(first_two.entries.len(), 2);
}

#[test]
fn an_entry_is_restored_where_its_information_says_its_folders_made() {
    let (root, trash) = home(&[("deep/er/a", Node::File(b"a".to_vec(), 0o644))]);
    sure(trash.put(&root.path().join("home/deep/er/a"), &when()));
    sure(fs::remove_dir_all(root.path().join("home/deep")));
    let entry = sure(trash.list(10)).entries.remove(0);
    assert_eq!(
        sure(trash.restore_entry(&entry)),
        root.path().join("home/deep/er/a")
    );
    assert_eq!(
        fs::read(root.path().join("home/deep/er/a")).ok(),
        Some(b"a".to_vec())
    );
    let unknown = TrashEntry {
        info: None,
        original: None,
        ..entry
    };
    let refused = trash.restore_entry(&unknown);
    let Err(error) = refused else {
        panic!("refused")
    };
    assert!(matches!(&error, Error::NoInfo { .. }));
    assert_eq!(
        error.text(),
        Text::with(COULD_NOT_DETERMINE_ORIGINAL, &["a"])
    );
    // A folder on the way that cannot be made.
    lay_out(
        root.path(),
        &[
            ("home/blocked", Node::File(Vec::new(), 0o644)),
            ("home/b", Node::File(Vec::new(), 0o644)),
        ],
    );
    sure(trash.put(&root.path().join("home/b"), &when()));
    let mut entry = sure(trash.list(10)).entries.remove(0);
    entry.original = Some(root.path().join("home/blocked/b"));
    let blocked = trash.restore_entry(&entry);
    assert!(
        matches!(
            blocked,
            Err(Error::Io {
                step: Step::Restore,
                ..
            })
        ),
        "{blocked:?}"
    );
    // A place that names no file in a folder makes nothing.
    entry.original = Some(PathBuf::from("/"));
    let unnamed = trash.restore_entry(&entry);
    assert!(matches!(unnamed, Err(Error::Unnamed { .. })), "{unnamed:?}");
    assert!(entry.file.exists());
}

#[test]
fn deleting_from_the_trash_never_follows_a_link() {
    let (root, trash) = home(&[
        ("precious/keep", Node::File(b"keep".to_vec(), 0o644)),
        ("d/inner/x", Node::File(b"x".to_vec(), 0o644)),
        ("d/out", Node::Link(b"../precious".to_vec())),
        ("d/inner", Node::Folder(0o555)),
    ]);
    sure(trash.put(&root.path().join("home/d"), &when()));
    // A link in the trash itself, to a folder outside it (CVE-2026-111802).
    let outside = root.path().join("home/precious");
    std::os::unix::fs::symlink(&outside, trash.files().join("crafted"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let before = snapshot(&outside);
    let contents = sure(trash.list(10));
    let crafted = contents
        .entries
        .iter()
        .find(|entry| entry.name == "crafted")
        .cloned()
        .unwrap_or_else(|| panic!("listed"));
    sure(trash.delete(&crafted));
    assert!(fs::symlink_metadata(trash.files().join("crafted")).is_err());
    let d = contents
        .entries
        .iter()
        .find(|entry| entry.name == "d")
        .cloned()
        .unwrap_or_else(|| panic!("listed"));
    sure(trash.delete(&d));
    assert!(!trash.files().join("d").exists());
    assert!(!trash.info().join("d.trashinfo").exists());
    assert_eq!(snapshot(&outside), before);
    // A name that is no name in the trash is refused.
    for name in ["../../home/precious", ".", ""] {
        let entry = TrashEntry {
            name: name.into(),
            ..d.clone()
        };
        assert!(
            matches!(trash.delete(&entry), Err(Error::NotInTrash { .. })),
            "{name}"
        );
    }
}

#[test]
fn emptying_the_trash_deletes_everything_and_says_how_much() {
    let (root, trash) = home(&[
        ("a", Node::File(b"a".to_vec(), 0o644)),
        ("d/x", Node::File(b"x".to_vec(), 0o644)),
    ]);
    assert_eq!(sure(trash.empty(&AtomicBool::new(false))), 0);
    sure(trash.put(&root.path().join("home/a"), &when()));
    sure(trash.put(&root.path().join("home/d"), &when()));
    lay_out(
        root.path(),
        &[(
            "data/Trash/info/orphan.trashinfo",
            Node::File(Vec::new(), 0o644),
        )],
    );
    let cancelled = trash.empty(&AtomicBool::new(true));
    let Err(error) = cancelled else {
        panic!("cancelled")
    };
    assert!(matches!(error, Error::Cancelled));
    assert_eq!(error.text(), Text::of(operation::ERROR_WHILE_DELETING));
    assert_eq!(sure(trash.empty(&AtomicBool::new(false))), 2);
    assert_eq!(
        fs::read_dir(trash.files()).map(Iterator::count).ok(),
        Some(0)
    );
    // Information without its file is no file's in the trash, and stays.
    let left: Vec<OsString> = sure(fs::read_dir(trash.info()))
        .map(|entry| sure(entry).file_name())
        .collect();
    assert_eq!(left, [OsString::from("orphan.trashinfo")]);
}

#[test]
fn a_trash_that_cannot_be_read_says_so() {
    let (root, trash) = home(&[("a", Node::File(b"a".to_vec(), 0o644))]);
    sure(trash.put(&root.path().join("home/a"), &when()));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, closed to provoke"
    )]
    sure(fs::set_permissions(
        trash.files(),
        fs::Permissions::from_mode(0o300),
    ));
    let listed = trash.list(10);
    let Err(error) = listed else {
        panic!("unreadable")
    };
    assert!(
        matches!(
            error,
            Error::Io {
                step: Step::List,
                ..
            }
        ),
        "{}",
        said(&error)
    );
    assert_eq!(error.text(), Text::of(messages::TROUBLE));
    let emptied = trash.empty(&AtomicBool::new(false));
    assert!(
        matches!(
            emptied,
            Err(Error::Io {
                step: Step::Delete,
                ..
            })
        ),
        "{emptied:?}"
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, opened again"
    )]
    sure(fs::set_permissions(
        trash.files(),
        fs::Permissions::from_mode(0o700),
    ));
    // An information folder that keeps its files: the information of what
    // goes cannot go.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, closed to provoke"
    )]
    sure(fs::set_permissions(
        trash.info(),
        fs::Permissions::from_mode(0o500),
    ));
    let emptied = trash.empty(&AtomicBool::new(false));
    assert!(
        matches!(
            emptied,
            Err(Error::Io {
                step: Step::Delete,
                ..
            } | Error::Contents {
                step: Step::Delete,
                ..
            })
        ),
        "{emptied:?}"
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, opened again"
    )]
    sure(fs::set_permissions(
        trash.info(),
        fs::Permissions::from_mode(0o700),
    ));
}

#[test]
fn a_trash_whose_folders_cannot_be_made_says_so() {
    // A trash folder that is a file is no trash.
    let broken = scratch();
    lay_out(
        broken.path(),
        &[
            ("data/Trash", Node::File(Vec::new(), 0o644)),
            ("a", Node::File(Vec::new(), 0o644)),
        ],
    );
    let trash = Trash::home(&broken.path().join("data"));
    assert!(matches!(
        trash.list(1),
        Err(Error::Io {
            step: Step::List,
            ..
        })
    ));
    let put = trash.put(&broken.path().join("a"), &when());
    assert!(
        matches!(
            put,
            Err(Error::Io {
                step: Step::Put,
                ..
            })
        ),
        "{put:?}"
    );
    // A data folder the trash cannot be made in.
    let closed = scratch();
    lay_out(
        closed.path(),
        &[
            ("data", Node::Folder(0o500)),
            ("a", Node::File(Vec::new(), 0o644)),
        ],
    );
    let trash = Trash::home(&closed.path().join("data"));
    assert!(matches!(
        trash.put(&closed.path().join("a"), &when()),
        Err(Error::Io {
            step: Step::Put,
            ..
        })
    ));
    writable(closed.path());
    // A data folder that cannot be made.
    let blocked = Trash::home(&broken.path().join("a/data"));
    assert!(matches!(
        blocked.put(&broken.path().join("a"), &when()),
        Err(Error::Io {
            step: Step::Put,
            ..
        })
    ));
}

#[test]
fn a_trash_that_cannot_be_written_says_so() {
    let (root, trash) = home(&[
        ("a", Node::File(b"a".to_vec(), 0o644)),
        ("b", Node::File(b"b".to_vec(), 0o644)),
        ("closed/b", Node::File(b"b".to_vec(), 0o644)),
    ]);
    let a = sure(trash.put(&root.path().join("home/a"), &when()));
    // No information file can be made: nothing is put.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, closed to provoke"
    )]
    sure(fs::set_permissions(
        trash.info(),
        fs::Permissions::from_mode(0o500),
    ));
    let put = trash.put(&root.path().join("home/b"), &when());
    assert!(
        matches!(&put, Err(Error::Io { step: Step::Put, path, .. }) if path.starts_with(trash.info())),
        "{put:?}"
    );
    assert!(root.path().join("home/b").exists());
    // Its information file cannot go: the file is back, and the error
    // names what is left.
    let kept = trash.restore(&a);
    assert!(
        matches!(&kept, Err(Error::Io { step: Step::Restore, path, .. }) if *path == a.info),
        "{kept:?}"
    );
    assert_eq!(sure(fs::read(root.path().join("home/a"))), b"a");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, opened again"
    )]
    sure(fs::set_permissions(
        trash.info(),
        fs::Permissions::from_mode(0o700),
    ));
    // Its folder closed, it stays in the trash.
    let b = sure(trash.put(&root.path().join("home/closed/b"), &when()));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test laid out, closed to provoke"
    )]
    sure(fs::set_permissions(
        root.path().join("home/closed"),
        fs::Permissions::from_mode(0o555),
    ));
    let refused = trash.restore(&b);
    assert!(
        matches!(&refused, Err(Error::Io { step: Step::Restore, path, .. }) if *path == b.original),
        "{refused:?}"
    );
    assert!(b.file.exists() && b.info.exists());
}

#[test]
fn a_file_the_trash_cannot_let_go_is_said_when_emptying() {
    let (root, trash) = home(&[("a", Node::File(b"a".to_vec(), 0o644))]);
    let a = sure(trash.put(&root.path().join("home/a"), &when()));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, closed to provoke"
    )]
    sure(fs::set_permissions(
        trash.files(),
        fs::Permissions::from_mode(0o500),
    ));
    let emptied = trash.empty(&AtomicBool::new(false));
    let kept = a.file.exists() && a.info.exists();
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash in this test's scratch home, opened again"
    )]
    sure(fs::set_permissions(
        trash.files(),
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(
            &emptied,
            Err(Error::Contents { step: Step::Delete, path, source: operation::Error::Remove { .. } })
                if *path == a.file
        ),
        "{emptied:?}"
    );
    assert!(kept, "neither the file nor its information went");
    assert_eq!(sure(trash.empty(&AtomicBool::new(false))), 1);
}

#[test]
fn emptying_leaves_the_information_of_a_put_under_way() {
    let (root, trash) = home(&[("late", Node::File(b"late".to_vec(), 0o644))]);
    let path = root.path().join("home/late");
    // Another program putting a file in: its information written, its file
    // not renamed in yet.
    sure(fs::create_dir_all(trash.files()));
    sure(fs::create_dir_all(trash.info()));
    let info = trash.info().join("late.trashinfo");
    let text = sure(
        Info {
            path: path.clone(),
            deleted: when(),
        }
        .text(),
    );
    sure(fs::write(&info, &text));
    assert_eq!(sure(trash.empty(&AtomicBool::new(false))), 0);
    assert_eq!(fs::read_to_string(&info).ok(), Some(text));
    // Its file renamed in, the trash lists it with where it was.
    sure(moved(
        Name::path(&path),
        Name::path(&trash.files().join("late")),
        Existing::Refused,
    ));
    let contents = sure(trash.list(10));
    assert_eq!(contents.entries.len(), 1);
    assert_eq!(contents.entries[0].original, Some(path));
    assert_eq!(sure(trash.empty(&AtomicBool::new(false))), 1);
    assert!(!info.exists() && !trash.files().join("late").exists());
}

#[test]
fn every_error_says_itself_and_its_sentence() {
    let path = PathBuf::from("/x");
    let io = || std::io::Error::from_raw_os_error(5);
    let cases = [
        (Error::Cancelled, operation::ERROR_WHILE_DELETING),
        (Error::Relative { path: path.clone() }, ERROR_WHILE_TRASHING),
        (Error::Unnamed { path: path.clone() }, ERROR_WHILE_TRASHING),
        (
            Error::OtherFileSystem { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (
            Error::NoFreeName { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (Error::Occupied { path: path.clone() }, CANNOT_BE_RESTORED),
        (Error::NotInTrash { path: path.clone() }, CANNOT_BE_RESTORED),
        (Error::Replaced { path: path.clone() }, CANNOT_BE_RESTORED),
        (
            Error::Io {
                step: Step::Put,
                path: path.clone(),
                source: io(),
            },
            ERROR_WHILE_TRASHING,
        ),
        (
            Error::Io {
                step: Step::Restore,
                path: path.clone(),
                source: io(),
            },
            CANNOT_BE_RESTORED,
        ),
        (
            Error::Io {
                step: Step::List,
                path: path.clone(),
                source: io(),
            },
            messages::TROUBLE,
        ),
        (
            Error::Contents {
                step: Step::Delete,
                path: path.clone(),
                source: operation::Error::Cancelled,
            },
            operation::ERROR_WHILE_DELETING,
        ),
    ];
    for (error, sentence) in cases {
        assert_ne!(said(&error), "");
        assert_eq!(error.text(), Text::of(sentence));
    }
    let words: Vec<String> = [Step::Put, Step::Restore, Step::List, Step::Delete]
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        words,
        [
            "put in the trash",
            "restore from the trash",
            "list the trash's",
            "delete from the trash"
        ]
    );
    assert_eq!(
        COULD_NOT_DETERMINE_ORIGINAL.identifier,
        "Could not determine original location of \u{201c}%s\u{201d} "
    );
}

#[test]
fn the_specification_s_example_and_gio_s_file_read() {
    let example = sure(Info::read(include_str!(
        "fixtures/trash/specification.trashinfo"
    )));
    assert_eq!(example.path, PathBuf::from("foo/bar/meow.bow-wow"));
    assert_eq!(
        example.deleted,
        sure(DateTime::new(2004, 8, 31, 22, 32, 8, 0))
    );
    let gio = sure(Info::read(include_str!("fixtures/trash/gio.trashinfo")));
    assert_eq!(
        gio.path,
        PathBuf::from("/home/someone/My Documents/r\u{e9}sum\u{e9}.txt")
    );
    assert_eq!(
        sure(gio.text()),
        "[Trash Info]\nPath=/home/someone/My%20Documents/r%C3%A9sum%C3%A9.txt\nDeletionDate=2026-12-21T06:30:00\n"
    );
}

#[test]
fn an_information_file_is_read_as_glib_reads_a_key_file() {
    let read = |text: &str| Info::read(text);
    let good = "  # a comment\n\n[Trash Info]\n Path = /a\\sb\n\
                DeletionDate=  2026-02-28T23:59:59\nOther=x\nPath[de]=/c\n[Other]\nPath=/b\n";
    let info = sure(read(good));
    assert_eq!(info.path, PathBuf::from("/a b"));
    assert_eq!(
        info.deleted,
        sure(DateTime::new(2026, 2, 28, 23, 59, 59, 0))
    );
    let cases: [(&str, Malformed); 18] = [
        ("", Malformed::Header),
        (
            "Path=/a\n",
            Malformed::KeyFile(keyfile::Error::Ungrouped { line: 1 }),
        ),
        ("[Other]\n[Trash Info]\n", Malformed::Header),
        (
            "[Trash Info\nPath=/a\n",
            Malformed::KeyFile(keyfile::Error::Unreadable { line: 1 }),
        ),
        (
            "[Trash Info]\nno key here\n",
            Malformed::KeyFile(keyfile::Error::Unreadable { line: 2 }),
        ),
        (
            "[Trash Info]\nPath=/a\\q\nDeletionDate=2026-01-01T00:00:00\n",
            Malformed::Path,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-01-01\\T00:00:00\n",
            Malformed::Date,
        ),
        (
            "[Trash Info]\nDeletionDate=2026-01-01T00:00:00\n",
            Malformed::Missing { key: "Path" },
        ),
        (
            "[Trash Info]\nPath=/a\n",
            Malformed::Missing {
                key: "DeletionDate",
            },
        ),
        (
            "[Trash Info]\nPath=/a\nPath=/b\n",
            Malformed::Repeated { key: "Path" },
        ),
        (
            "[Trash Info]\nDeletionDate=x\nDeletionDate=y\n",
            Malformed::Repeated {
                key: "DeletionDate",
            },
        ),
        (
            "[Trash Info]\nPath=\nDeletionDate=2026-01-01T00:00:00\n",
            Malformed::Path,
        ),
        (
            "[Trash Info]\nPath=/a%2\nDeletionDate=2026-01-01T00:00:00\n",
            Malformed::Path,
        ),
        (
            "[Trash Info]\nPath=/a%+1\nDeletionDate=2026-01-01T00:00:00\n",
            Malformed::Path,
        ),
        (
            "[Trash Info]\nPath=/a%00\nDeletionDate=2026-01-01T00:00:00\n",
            Malformed::Path,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-02-30T00:00:00\n",
            Malformed::Date,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-01-01 00:00:00\n",
            Malformed::Date,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-01-01T00:00:00Z\n",
            Malformed::Date,
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(read(text), Err(expected.clone()), "{text:?}");
        assert_ne!(expected.to_string(), "");
    }
    let long = "#".repeat(Info::LONGEST + 1);
    assert_eq!(
        read(&long),
        Err(Malformed::TooLong {
            length: Info::LONGEST + 1
        })
    );
    assert_ne!(Malformed::TooLong { length: 1 }.to_string(), "");
}

/// A deletion date to the second within the years the specification
/// writes.
fn deleted() -> impl Strategy<Value = DateTime> {
    (
        0_i16..=9999,
        1_i8..=12,
        1_i8..=28,
        0_i8..=23,
        0_i8..=59,
        0_i8..=59,
    )
        .prop_map(|(year, month, day, hour, minute, second)| {
            DateTime::new(year, month, day, hour, minute, second, 0)
                .unwrap_or_else(|error| panic!("{}", said(&error)))
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn an_information_file_reads_back_as_it_was_written(
        path in proptest::collection::vec(1_u8..=255, 1..64),
        deleted in deleted(),
    ) {
        let info = Info { path: PathBuf::from(OsString::from_vec(path)), deleted };
        prop_assert_eq!(Info::read(&info.text().expect("written")), Ok(info));
    }

    #[test]
    fn no_text_panics_the_reader(text in ".{0,200}") {
        let _ = Info::read(&text);
    }

    #[test]
    fn a_file_put_in_the_trash_and_restored_is_back_at_its_place(
        content in proptest::collection::vec(any::<u8>(), 0..32),
        name in "[a-z.]{1,8}",
    ) {
        prop_assume!(name != "." && name != "..");
        let (root, trash) = home(&[(name.as_str(), Node::File(content, 0o640))]);
        let path = root.path().join("home").join(&name);
        let before = shot(&path);
        let trashed = sure(trash.put(&path, &when()));
        prop_assert!(!path.exists());
        prop_assert_eq!(sure(trash.restore(&trashed)), path.clone());
        prop_assert_eq!(shot(&path), before);
        prop_assert_eq!(sure(trash.list(10)).entries, Vec::new());
    }
}
