// SPDX-License-Identifier: GPL-3.0-or-later

//! A folder copied, moved and renamed by Files' own operations on a
//! removable medium, as atomos-cli's QEMU claim runs this program in a
//! person's session on a machine with a FAT stick plugged in (its
//! `acceptance::removable`): the folder [`FROM`] names copied or moved, as
//! [`OPERATION`] says, into the folder [`INTO`] names -- the stick's mount
//! or a folder on it -- or renamed to the name [`INTO`] says, by the
//! model's `copy`, `move_to` and `rename`, which Files' window calls, and
//! its new place said on a line that starts with [`DONE`] the moment the
//! operation says it is done, so that the claim pulls the stick out then
//! and finds the folder whole once it is plugged in again: what makes the
//! name durable is the claim's to prove (REQ-FILE-10). Where nothing is
//! handed, the same operations on a tree of the test's own, held whole at
//! their new places.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_files_model::conflict::Appendix;
use atomos_files_model::operation::{self, Bounds, Outcome};

use common::tree::{Node, lay_out, scratch, snapshot, sure};

/// What is done to the folder handed: `copy`, `move` or `rename`.
const OPERATION: &str = "ATOMOS_FILES_OPERATION";

/// The folder copied or moved.
const FROM: &str = "ATOMOS_FILES_FROM";

/// The folder it goes into, or its new name.
const INTO: &str = "ATOMOS_FILES_INTO";

/// What starts the line the operation's end is said on, the operation and
/// the folder's new place after it.
const DONE: &str = "DONE";

/// `from` copied into `into` where `operation` is `copy`, moved where it is
/// `move`, by Files' own operations with their default bounds, never
/// cancelled; renamed to the name `into` where it is `rename`: its new
/// place.
fn operated(operation: &str, from: &Path, into: &Path) -> PathBuf {
    let sources = [from.to_owned()];
    let cancel = AtomicBool::new(false);
    let outcome = match operation {
        "copy" => operation::copy(
            &sources,
            into,
            &Appendix::ENGLISH,
            &Bounds::DEFAULT,
            &cancel,
            &mut |_| {},
        ),
        "move" => operation::move_to(&sources, into, &Bounds::DEFAULT, &cancel, &mut |_| {}),
        "rename" => {
            // Given whole, no sync after the name failed.
            return sure(
                operation::rename(from, &into.to_string_lossy())
                    .and_then(|given| given.unsynced.map_or(Ok(given.path), Err)),
            );
        }
        other => panic!("{OPERATION} is copy, move or rename, not {other:?}"),
    };
    the_one_placed(&sure(outcome), from)
}

/// Where the one folder `outcome` placed went: the folder `from` was,
/// nothing skipped.
fn the_one_placed(outcome: &Outcome, from: &Path) -> PathBuf {
    assert_eq!(outcome.skipped, Vec::<PathBuf>::new(), "skipped");
    match outcome.placed.as_slice() {
        [one] if one.from == from => one.to.clone(),
        other => panic!("placed {other:?}, not {} alone", from.display()),
    }
}

/// The driver of the claim of a FAT stick pulled after done
/// (`fat_stick::a_folder_files_copies_moves_or_renames_on_a_fat_stick_is_whole_once_the_stick_is_pulled_after_done`,
/// which verifies REQ-FILE-10), and alone a copy, a move and a rename on a
/// scratch folder: what was copied, moved or renamed is at its new place,
/// every file and folder as it was, and a moved one's source gone.
#[test]
fn a_folder_copied_moved_or_renamed_is_whole_at_its_new_place_once_the_operation_is_done() {
    if let (Some(operation), Some(from), Some(into)) = (
        std::env::var_os(OPERATION),
        std::env::var_os(FROM),
        std::env::var_os(INTO),
    ) {
        // The claim's: said at once, the claim holding it whole once the
        // stick is plugged in again.
        let operation = operation.to_string_lossy();
        let from = PathBuf::from(from);
        let to = operated(&operation, &from, Path::new(&into));
        println!("{DONE} {operation} {}", to.display());
        return;
    }
    let place = scratch();
    let home = place.path().join("home");
    let tree = [
        (
            "Photos/one.jpg",
            Node::File(b"the first picture".repeat(4096), 0o644),
        ),
        (
            "Photos/Album/two.jpg",
            Node::File(b"the second".repeat(9), 0o600),
        ),
        ("Photos/Album", Node::Folder(0o755)),
        ("Photos/empty", Node::Folder(0o700)),
        ("Photos", Node::Folder(0o755)),
    ];
    lay_out(&home, &tree);
    let was = snapshot(&home.join("Photos"));
    for operation in ["copy", "move"] {
        let into = place.path().join(format!("{operation} into"));
        sure(std::fs::create_dir(&into));
        let from = home.join("Photos");
        let to = operated(operation, &from, &into);
        assert_eq!(to, into.join("Photos"), "{operation}");
        assert_eq!(snapshot(&to), was, "{operation}");
        assert_eq!(from.exists(), operation == "copy", "{operation}");
    }
    // The moved folder renamed where it is.
    let from = place.path().join("move into").join("Photos");
    let to = operated("rename", &from, Path::new("Pictures"));
    assert_eq!(to, from.with_file_name("Pictures"));
    assert_eq!(snapshot(&to), was);
    assert!(!from.exists());
}
