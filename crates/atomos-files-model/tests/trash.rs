// SPDX-License-Identifier: GPL-3.0-or-later

//! Files' part of the trash, on real folders: what a trash holds deleted
//! and emptied for good through no link, in every trash of the person's,
//! and every failure said in upstream's sentence. The trash itself -- a
//! put, a listing, a restore -- is tested in `atomos-trash`.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_files_model::messages::{self, Text};
use atomos_files_model::operation;
use atomos_files_model::trash::{
    self, CANNOT_BE_RESTORED, COULD_NOT_DETERMINE_ORIGINAL, ERROR_WHILE_TRASHING, Error,
};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_trash::directory::{Directory, Entry, Making};
use atomos_trash::info::Info;
use atomos_trash::{Step, Trash};
use jiff::civil::DateTime;

use common::tree::{Node, Scratch, lay_out, said, scratch, snapshot, sure};

/// The time every test puts its files in the trash.
fn when() -> DateTime {
    DateTime::new(2026, 12, 21, 6, 30, 5, 0).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The person the tests run as.
fn uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// A data folder of the test's own with `nodes` under `home/`, and the
/// person's trash, the file systems mounted `mounts` below the test's
/// folder.
fn home(nodes: &[(&str, Node)], mounts: &[&str]) -> (Scratch, Trash) {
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
    let mut table = String::from("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n");
    for (index, mount) in mounts.iter().enumerate() {
        let place = root.path().join(mount);
        sure(fs::create_dir_all(&place));
        let _ = writeln!(
            table,
            "{} 1 8:{} / {} rw - ext4 /dev/sdb{} rw",
            index + 2,
            index + 2,
            place.display(),
            index + 1
        );
    }
    let mountinfo = root.path().join("mountinfo");
    sure(fs::write(&mountinfo, table));
    let trash = Trash::new(&root.path().join("data"), uid(), &mountinfo);
    (root, trash)
}

/// The entry of the trash named `name`, as a listing finds it.
fn entry_named(trash: &Trash, name: &str) -> Entry {
    sure(trash.list(10))
        .entries
        .into_iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("{name} listed"))
}

/// Verifies: deleting from the trash removes what is there and never
/// follows a link, in the trash or in a folder in it (`CVE-2026-111802`).
/// Technique: error guessing -- a link to a folder outside the trash, a
/// folder holding a link out and a read-only folder; names that are no
/// name in the trash. Oracle: the folder outside unchanged, the entries
/// and their information gone.
#[test]
fn deleting_from_the_trash_never_follows_a_link() {
    let (root, trash) = home(
        &[
            ("precious/keep", Node::File(b"keep".to_vec(), 0o644)),
            ("d/inner/x", Node::File(b"x".to_vec(), 0o644)),
            ("d/out", Node::Link(b"../precious".to_vec())),
            ("d/inner", Node::Folder(0o555)),
        ],
        &[],
    );
    sure(trash.put(&root.path().join("home/d"), &when()));
    let outside = root.path().join("home/precious");
    std::os::unix::fs::symlink(&outside, trash.home().files().join("crafted"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let before = snapshot(&outside);
    sure(trash::delete(&entry_named(&trash, "crafted")));
    assert!(fs::symlink_metadata(trash.home().files().join("crafted")).is_err());
    let d = entry_named(&trash, "d");
    sure(trash::delete(&d));
    assert!(!d.file().exists());
    assert!(!d.info_file().exists());
    assert_eq!(snapshot(&outside), before);
    for name in ["../../home/precious", ".", ""] {
        let entry = Entry {
            name: name.into(),
            ..d.clone()
        };
        assert!(
            matches!(
                trash::delete(&entry),
                Err(Error::Trash(atomos_trash::Error::NotInTrash { .. }))
            ),
            "{name}"
        );
    }
    let gone = Entry {
        directory: Directory::home(&root.path().join("nowhere"), uid()),
        ..d
    };
    assert!(matches!(
        trash::delete(&gone),
        Err(Error::Trash(atomos_trash::Error::NotInTrash { .. }))
    ));
}

/// Verifies: emptying deletes everything in every trash of the person's
/// -- the home trash and a top directory's -- each with its own
/// information, and says how much; a cancel stops it.
/// Technique: state transition -- empty, cancelled, emptied, and an
/// information file without its file. Oracle: the count, empty `files`,
/// the information without its file left.
#[test]
fn emptying_the_trash_deletes_everything_in_every_trash_and_says_how_much() {
    let (root, trash) = home(
        &[
            ("a", Node::File(b"a".to_vec(), 0o644)),
            ("d/x", Node::File(b"x".to_vec(), 0o644)),
        ],
        &["stick"],
    );
    assert_eq!(sure(trash::empty(&trash, &AtomicBool::new(false))), 0);
    sure(trash.put(&root.path().join("home/a"), &when()));
    sure(trash.put(&root.path().join("home/d"), &when()));
    let stick = root.path().join("stick");
    let on_stick =
        Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("the stick's trash"));
    sure(fs::write(stick.join("photo"), b"photo"));
    sure(on_stick.put(&stick.join("photo"), &when()));
    lay_out(
        root.path(),
        &[(
            "data/Trash/info/orphan.trashinfo",
            Node::File(Vec::new(), 0o644),
        )],
    );
    let cancelled = trash::empty(&trash, &AtomicBool::new(true));
    let Err(error) = cancelled else {
        panic!("cancelled")
    };
    assert!(matches!(error, Error::Cancelled));
    assert_eq!(error.text(), Text::of(operation::ERROR_WHILE_DELETING));
    assert_eq!(sure(trash::empty(&trash, &AtomicBool::new(false))), 3);
    for directory in [trash.home(), &on_stick] {
        assert_eq!(
            fs::read_dir(directory.files()).map(Iterator::count).ok(),
            Some(0)
        );
    }
    assert_eq!(
        fs::read_dir(on_stick.info()).map(Iterator::count).ok(),
        Some(0)
    );
    let left: Vec<OsString> = sure(fs::read_dir(trash.home().info()))
        .map(|entry| sure(entry).file_name())
        .collect();
    assert_eq!(left, [OsString::from("orphan.trashinfo")]);
}

/// Verifies: emptying leaves the information of another program's put
/// under way, whose file is renamed in after it.
/// Technique: state transition -- the information written, then its file
/// renamed in. Oracle: the specification's order of a put.
#[test]
fn emptying_leaves_the_information_of_a_put_under_way() {
    let (root, trash) = home(&[("late", Node::File(b"late".to_vec(), 0o644))], &[]);
    let path = root.path().join("home/late");
    let (files, info_folder) = (trash.home().files(), trash.home().info());
    sure(fs::create_dir_all(&files));
    sure(fs::create_dir_all(&info_folder));
    let info = info_folder.join("late.trashinfo");
    let text = sure(
        Info {
            path: path.clone(),
            deleted: when(),
        }
        .text(),
    );
    sure(fs::write(&info, &text));
    assert_eq!(sure(trash::empty(&trash, &AtomicBool::new(false))), 0);
    assert_eq!(fs::read_to_string(&info).ok(), Some(text));
    sure(moved(
        Name::path(&path),
        Name::path(&files.join("late")),
        Existing::Refused,
    ));
    assert_eq!(entry_named(&trash, "late").original, Some(path));
    assert_eq!(sure(trash::empty(&trash, &AtomicBool::new(false))), 1);
    assert!(!info.exists() && !files.join("late").exists());
}

/// Verifies: R23.6. Technique: boundary. Oracle: specification.
///
/// The trash listed to a bound it holds more than says so, with the bound's
/// figure and which are listed: those first by their names' bytes (assurance
/// round 16, finding 4). Inputs: four files put in, listed to three and to
/// four. Judged by: the names put in, in their bytes' order.
#[test]
fn a_trash_past_its_bound_keeps_its_first_names_and_says_so() {
    let names = ["d", "b", "a", "c"];
    let nodes: Vec<(&str, Node)> = names
        .iter()
        .map(|name| (*name, Node::File(name.as_bytes().to_vec(), 0o644)))
        .collect();
    let (root, trash) = home(&nodes, &[]);
    for name in names {
        sure(trash.put(&root.path().join("home").join(name), &when()));
    }
    let part = sure(trash.list(3));
    assert!(part.truncated);
    let listed: Vec<String> = part
        .entries
        .iter()
        .map(|entry| entry.name.to_string_lossy().into_owned())
        .collect();
    assert_eq!(listed, ["a", "b", "c"]);
    assert_eq!(
        trash::more_trashed(3).to_string(),
        "The trash holds more than the 3 items listed: your home's trash first, then each disk's, each by the bytes of their names."
    );
    let whole = sure(trash.list(4));
    assert!(!whole.truncated);
    assert_eq!(whole.entries.len(), 4);
}

/// Verifies: a trash that cannot be read, or whose information cannot go,
/// or whose file cannot be let go, says so as a deletion's failure.
/// Technique: error guessing -- `files` unreadable, `info` and `files`
/// read-only. Oracle: the error's kind and step; nothing gone that was
/// not deleted whole.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_trash_that_cannot_be_emptied_says_so() {
    let (root, trash) = home(&[("a", Node::File(b"a".to_vec(), 0o644))], &[]);
    let a = sure(trash.put(&root.path().join("home/a"), &when()));
    let (files, info) = (trash.home().files(), trash.home().info());
    sure(fs::set_permissions(
        &files,
        fs::Permissions::from_mode(0o300),
    ));
    let unread = trash::empty(&trash, &AtomicBool::new(false));
    sure(fs::set_permissions(
        &files,
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(
            &unread,
            Err(Error::Trash(atomos_trash::Error::Io {
                step: Step::Delete,
                ..
            }))
        ),
        "{unread:?}"
    );
    sure(fs::set_permissions(
        &files,
        fs::Permissions::from_mode(0o500),
    ));
    let kept = trash::empty(&trash, &AtomicBool::new(false));
    let both = a.file().exists() && a.info_file().exists();
    sure(fs::set_permissions(
        &files,
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(
            &kept,
            Err(Error::Remove { path, source: operation::Error::Remove { .. } }) if *path == a.file()
        ),
        "{kept:?}"
    );
    assert!(both, "neither the file nor its information went");
    sure(fs::set_permissions(
        &info,
        fs::Permissions::from_mode(0o500),
    ));
    let left = trash::empty(&trash, &AtomicBool::new(false));
    sure(fs::set_permissions(
        &info,
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(
            &left,
            Err(Error::Trash(atomos_trash::Error::Io { step: Step::Delete, path, .. })) if *path == a.info_file()
        ),
        "{left:?}"
    );
    // The file gone, its information is one without its file: left.
    assert_eq!(sure(trash::empty(&trash, &AtomicBool::new(false))), 0);
    assert!(!a.file().exists() && a.info_file().exists());
}

/// Verifies: every failure of the trash is said in upstream's sentence of
/// what failed, and says itself.
/// Technique: equivalence partitioning -- every error of the trash and of
/// Files' deletion. Oracle: upstream's sentences (the rulebook, R9.5).
#[test]
fn every_error_says_itself_and_its_sentence() {
    use atomos_trash::Error as Refused;
    let path = PathBuf::from("/x");
    let io = || std::io::Error::from_raw_os_error(5);
    let refusals = [
        (
            Refused::Relative { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (
            Refused::Unnamed { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (
            Refused::NoTrash { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (
            Refused::OtherFileSystem { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (
            Refused::NoFreeName { path: path.clone() },
            ERROR_WHILE_TRASHING,
        ),
        (Refused::Occupied { path: path.clone() }, CANNOT_BE_RESTORED),
        (
            Refused::NotInTrash { path: path.clone() },
            CANNOT_BE_RESTORED,
        ),
        (Refused::Replaced { path: path.clone() }, CANNOT_BE_RESTORED),
        (
            Refused::Unusable {
                step: Step::Put,
                path: path.clone(),
            },
            ERROR_WHILE_TRASHING,
        ),
        (
            Refused::TooMany {
                step: Step::List,
                path: path.clone(),
            },
            messages::TROUBLE,
        ),
        (
            Refused::Io {
                step: Step::Restore,
                path: path.clone(),
                source: io(),
            },
            CANNOT_BE_RESTORED,
        ),
        (
            Refused::Io {
                step: Step::Delete,
                path: path.clone(),
                source: io(),
            },
            operation::ERROR_WHILE_DELETING,
        ),
    ];
    for (error, sentence) in refusals {
        assert_ne!(said(&error), "");
        assert_eq!(trash::text(&error), Text::of(sentence));
    }
    let entry = Path::new("/data/Trash/files/a");
    assert_eq!(
        trash::text(&Refused::NoInfo {
            path: entry.to_owned()
        }),
        Text::with(COULD_NOT_DETERMINE_ORIGINAL, &["a"])
    );
    let errors = [
        Error::Cancelled,
        Error::Remove {
            path: path.clone(),
            source: operation::Error::Cancelled,
        },
    ];
    for error in errors {
        assert_ne!(said(&error), "");
        assert_eq!(error.text(), Text::of(operation::ERROR_WHILE_DELETING));
    }
    let refused = Error::from(Refused::Occupied { path });
    assert_eq!(refused.text(), Text::of(CANNOT_BE_RESTORED));
    assert_eq!(
        COULD_NOT_DETERMINE_ORIGINAL.identifier,
        "Could not determine original location of \u{201c}%s\u{201d} "
    );
}
