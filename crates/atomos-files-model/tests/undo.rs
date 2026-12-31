// SPDX-License-Identifier: GPL-3.0-or-later

//! The undo and redo of what Files did, on real trees: each record is
//! undone by its inverse and redone again, a tree undone then redone is
//! as it was, the history keeps its bound and its order, and every label
//! is upstream's.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_files_model::conflict::Appendix;
use atomos_files_model::messages::Text;
use atomos_files_model::operation::{self, Bounds, Placed, Progress};
use atomos_files_model::trash;
use atomos_files_model::undo::{
    self, Cause, DEPTH, Error, History, Kept, REDO_COPY, REDO_COPY_ITEMS, REDO_CREATE_FOLDER,
    REDO_DUPLICATE, REDO_DUPLICATE_ITEMS, REDO_MOVE, REDO_MOVE_ITEMS, REDO_RENAME, REDO_RESTORE,
    REDO_TRASH, Record, Stopped, UNDO_COPY, UNDO_COPY_ITEMS, UNDO_CREATE_FOLDER, UNDO_DUPLICATE,
    UNDO_DUPLICATE_ITEMS, UNDO_MOVE, UNDO_MOVE_ITEMS, UNDO_RENAME, UNDO_RESTORE, UNDO_TRASH,
};
use atomos_trash::Trash;
use atomos_trash::directory::{Directory, Trashed};
use jiff::civil::DateTime;
use proptest::prelude::*;

use common::tree::{
    Node, Shot, laid, lay_out, said, scratch, small_tree, snapshot, sure, tops, writable,
};

/// The time of every redone trash.
fn now() -> DateTime {
    DateTime::new(2026, 12, 21, 7, 0, 0, 0).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The person's trash with its data folder under `root`, and no other
/// file system's: the mount table it reads is not there.
fn person_trash(root: &Path) -> Trash {
    Trash::of_this_process(&root.join("data"), &root.join("no-mountinfo"))
}

/// Undoes `record` unasked, never cancelled.
fn undone(record: &Record, trash: &Trash) -> Result<Record, Stopped> {
    undo::undo(
        record,
        trash,
        &now(),
        false,
        &AtomicBool::new(false),
        &mut |_| {},
    )
}

/// Undoes `record`, the person having agreed to delete for good what it
/// deletes, never cancelled.
fn agreed(record: &Record, trash: &Trash) -> Result<Record, Stopped> {
    undo::undo(
        record,
        trash,
        &now(),
        true,
        &AtomicBool::new(false),
        &mut |_| {},
    )
}

/// Redoes `record`, never cancelled.
fn redone(record: &Record, trash: &Trash) -> Result<Record, Stopped> {
    undo::redo(
        record,
        trash,
        &now(),
        &Appendix::ENGLISH,
        &AtomicBool::new(false),
        &mut |_| {},
    )
}

/// Everything under `root` but the times of its folders, which every
/// name made or taken in them changes.
fn contents(root: &Path) -> std::collections::BTreeMap<PathBuf, Shot> {
    snapshot(root)
        .into_iter()
        .map(|(path, mut shot)| {
            if shot.kind == "folder" {
                shot.modified = (0, 0);
            }
            (path, shot)
        })
        .collect()
}

/// A placement.
fn placed(from: &Path, to: &Path) -> Placed {
    Placed {
        from: from.to_owned(),
        to: to.to_owned(),
    }
}

/// Why `stopped` failed, where the system refused it.
#[track_caller]
fn failure(stopped: &Stopped) -> &Error {
    match &stopped.cause {
        Cause::Failed(error) => error,
        Cause::Cancelled { .. } | Cause::NotEmpty { .. } => {
            panic!("cancelled or not empty, not failed: {stopped:?}")
        }
    }
}

/// What `stopped` did not reach, where the person cancelled it.
#[track_caller]
fn remaining(stopped: &Stopped) -> Option<&Record> {
    match &stopped.cause {
        Cause::Cancelled { remaining } => remaining.as_ref(),
        Cause::Failed(_) | Cause::NotEmpty { .. } => {
            panic!("failed or not empty, not cancelled: {stopped:?}")
        }
    }
}

/// Closes the folder `path` to new names and removals.
fn closed(path: &Path) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a folder of the test's own scratch tree, closed to provoke"
    )]
    sure(fs::set_permissions(path, fs::Permissions::from_mode(0o555)));
}

#[test]
fn a_copy_is_undone_by_deleting_its_copies_and_redone_by_copying_again() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a", Node::File(b"a".to_vec(), 0o644)),
            ("from/d/x", Node::File(b"x".to_vec(), 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let trash = person_trash(root.path());
    let sources = [root.path().join("from/a"), root.path().join("from/d")];
    let before = contents(root.path());
    let outcome = sure(operation::copy(
        &sources,
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    ));
    let record = Record::Copied(outcome.placed);
    let mut seen = Vec::new();
    let redo = sure(undo::undo(
        &record,
        &trash,
        &now(),
        false,
        &AtomicBool::new(false),
        &mut |progress| seen.push(*progress),
    ));
    assert_eq!(redo, record);
    assert_eq!(contents(root.path()), before);
    assert_eq!(
        seen.last()
            .map(|progress| (progress.items, progress.total_items)),
        Some((2, 2))
    );
    let again = sure(redone(&redo, &trash));
    assert_eq!(again, record);
    assert_eq!(
        fs::read(root.path().join("to/d/x")).ok(),
        Some(b"x".to_vec())
    );
}

#[test]
fn a_move_undone_where_something_is_left_at_its_place_keeps_both() {
    // A move across file systems leaves what changed while it ran at the
    // source: the folder's name there is taken when the move is undone.
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("one/d/late", Node::File(b"late".to_vec(), 0o644)),
            ("to/d/x", Node::File(b"x".to_vec(), 0o644)),
        ],
    );
    let trash = person_trash(root.path());
    let record = Record::Moved(vec![placed(
        &root.path().join("one/d"),
        &root.path().join("to/d"),
    )]);
    let redo = sure(undone(&record, &trash));
    // Moved back beside it under a free name: nothing merged into the
    // leftover, nothing replaced.
    let beside = root.path().join("one/d (2)");
    assert_eq!(
        redo,
        Record::Moved(vec![placed(&beside, &root.path().join("to/d"))])
    );
    assert_eq!(fs::read(beside.join("x")).ok(), Some(b"x".to_vec()));
    assert!(!beside.join("late").exists());
    assert_eq!(
        fs::read(root.path().join("one/d/late")).ok(),
        Some(b"late".to_vec())
    );
    assert!(!root.path().join("one/d/x").exists());
    assert!(!root.path().join("to/d").exists());
    // Redone, it goes back where it was moved to.
    assert_eq!(sure(redone(&redo, &trash)), redo);
    assert_eq!(
        fs::read(root.path().join("to/d/x")).ok(),
        Some(b"x".to_vec())
    );
}

#[test]
fn a_move_is_undone_back_to_each_file_s_own_folder_under_its_own_name() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("one/a.txt", Node::File(b"one".to_vec(), 0o644)),
            ("two/b", Node::File(b"two".to_vec(), 0o644)),
            ("to/a.txt", Node::File(b"there".to_vec(), 0o644)),
        ],
    );
    let trash = person_trash(root.path());
    let sources = [root.path().join("one/a.txt"), root.path().join("two/b")];
    let outcome = sure(operation::move_to(
        &sources,
        &root.path().join("to"),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    ));
    assert_eq!(outcome.placed[0].to, root.path().join("to/a (2).txt"));
    let record = Record::Moved(outcome.placed);
    let redo = sure(undone(&record, &trash));
    // Each is back in its own folder (upstream: all in the first's), under
    // its own name (upstream: the one it was given).
    assert_eq!(
        fs::read(root.path().join("one/a.txt")).ok(),
        Some(b"one".to_vec())
    );
    assert_eq!(
        fs::read(root.path().join("two/b")).ok(),
        Some(b"two".to_vec())
    );
    assert_eq!(
        redo,
        Record::Moved(vec![
            placed(
                &root.path().join("one/a.txt"),
                &root.path().join("to/a (2).txt")
            ),
            placed(&root.path().join("two/b"), &root.path().join("to/b")),
        ])
    );
    let undo_again = sure(redone(&redo, &trash));
    assert_eq!(undo_again, record);
    assert!(!root.path().join("one/a.txt").exists());
    assert_eq!(
        fs::read(root.path().join("to/a (2).txt")).ok(),
        Some(b"one".to_vec())
    );
}

#[test]
fn a_move_undone_halfway_can_be_redone_as_far_as_it_went_and_drops_the_rest() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("one/a", Node::File(b"one".to_vec(), 0o644)),
            ("two/b", Node::File(b"two".to_vec(), 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let trash = person_trash(root.path());
    let sources = [root.path().join("one/a"), root.path().join("two/b")];
    let outcome = sure(operation::move_to(
        &sources,
        &root.path().join("to"),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    ));
    let record = Record::Moved(outcome.placed.clone());
    // The second's folder closed: the first goes back, the second stays.
    closed(&root.path().join("two"));
    let ended = undone(&record, &trash);
    writable(root.path());
    let Err(stopped) = ended else {
        panic!("closed")
    };
    assert_eq!(
        failure(&stopped).text(),
        Text::of(operation::ERROR_WHILE_MOVING)
    );
    // The first, moved back, is redone by moving it there again.
    let first = Record::Moved(outcome.placed[..1].to_vec());
    assert_eq!(stopped.done, Some(first.clone()));
    assert_eq!(
        first.moves(true),
        vec![placed(
            &root.path().join("to/a"),
            &root.path().join("one/a")
        )]
    );
    assert_eq!(
        stopped.kept().0,
        Kept {
            done: Some(first.clone()),
            remaining: None
        }
    );
    assert_eq!(
        fs::read(root.path().join("one/a")).ok(),
        Some(b"one".to_vec())
    );
    assert_eq!(
        fs::read(root.path().join("to/b")).ok(),
        Some(b"two".to_vec())
    );
    assert_eq!(sure(redone(&first, &trash)), first);
    assert!(root.path().join("to/a").exists() && !root.path().join("one/a").exists());
}

#[test]
fn a_copy_undone_halfway_can_be_redone_as_far_as_it_went_and_drops_the_rest() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a", Node::File(b"a".to_vec(), 0o644)),
            ("from/b", Node::File(b"b".to_vec(), 0o644)),
            ("one/a", Node::File(b"a".to_vec(), 0o644)),
            ("two/b", Node::File(b"b".to_vec(), 0o644)),
        ],
    );
    let trash = person_trash(root.path());
    let copies = vec![
        placed(&root.path().join("from/a"), &root.path().join("one/a")),
        placed(&root.path().join("from/b"), &root.path().join("two/b")),
    ];
    let record = Record::Copied(copies.clone());
    // The last copy is deleted first; the first's folder is closed.
    closed(&root.path().join("one"));
    let ended = undone(&record, &trash);
    writable(root.path());
    let Err(stopped) = ended else {
        panic!("closed")
    };
    assert_eq!(
        failure(&stopped).text(),
        Text::of(operation::ERROR_WHILE_DELETING)
    );
    let last = Record::Copied(copies[1..].to_vec());
    assert_eq!(stopped.done, Some(last.clone()));
    assert_eq!(last.moves(true), Vec::new());
    let (kept, error) = stopped.kept();
    assert_eq!(kept.remaining, None);
    assert!(matches!(error, Some(Error::Operation { .. })));
    assert!(root.path().join("one/a").exists() && !root.path().join("two/b").exists());
    assert_eq!(sure(redone(&last, &trash)), last);
    assert_eq!(
        fs::read(root.path().join("two/b")).ok(),
        Some(b"b".to_vec())
    );
}

#[test]
fn a_copy_or_move_redone_halfway_can_be_undone_as_far_as_it_went_and_drops_the_rest() {
    for moving in [false, true] {
        let root = scratch();
        // A copy gives its copies their names a batch of 256 at a time: the
        // first batch is placed before the last fails; a move places each
        // as it goes.
        let ahead = if moving { 1 } else { 256 };
        let names: Vec<String> = (0..ahead).map(|index| format!("{index:03}")).collect();
        let mut layout: Vec<(&str, Node)> = vec![
            ("from/last", Node::File(b"last".to_vec(), 0o644)),
            ("one", Node::Folder(0o755)),
            ("two", Node::Folder(0o755)),
        ];
        let sources: Vec<String> = names.iter().map(|name| format!("from/{name}")).collect();
        layout.extend(
            sources
                .iter()
                .map(|source| (source.as_str(), Node::File(b"x".to_vec(), 0o644))),
        );
        lay_out(root.path(), &layout);
        let trash = person_trash(root.path());
        let mut all: Vec<Placed> = names
            .iter()
            .map(|name| {
                placed(
                    &root.path().join("from").join(name),
                    &root.path().join("one").join(name),
                )
            })
            .collect();
        all.push(placed(
            &root.path().join("from/last"),
            &root.path().join("two/last"),
        ));
        let (record, first, heading) = if moving {
            (
                Record::Moved(all.clone()),
                Record::Moved(all[..ahead].to_vec()),
                operation::ERROR_WHILE_MOVING,
            )
        } else {
            (
                Record::Copied(all.clone()),
                Record::Copied(all[..ahead].to_vec()),
                operation::ERROR_WHILE_COPYING,
            )
        };
        // The last's destination closed: those before it are placed, it
        // is not.
        closed(&root.path().join("two"));
        let ended = redone(&record, &trash);
        writable(root.path());
        let Err(stopped) = ended else {
            panic!("closed")
        };
        assert_eq!(failure(&stopped).text(), Text::of(heading));
        assert_eq!(stopped.done, Some(first.clone()), "moving: {moving}");
        assert_eq!(stopped.kept().0.remaining, None);
        assert!(root.path().join("one/000").exists() && !root.path().join("two/last").exists());
        assert_eq!(root.path().join("from/000").exists(), !moving);
        assert_eq!(
            first.moves(false),
            if moving {
                all[..ahead].to_vec()
            } else {
                Vec::new()
            }
        );
        // The part done is undone.
        let _ = sure(undone(&first, &trash));
        assert_eq!(
            fs::read_dir(root.path().join("one")).map_or(1, Iterator::count),
            0
        );
        assert!(root.path().join("from/000").exists());
    }
}

#[test]
fn a_rename_is_undone_and_redone() {
    let root = scratch();
    lay_out(root.path(), &[("a", Node::File(b"a".to_vec(), 0o644))]);
    let trash = person_trash(root.path());
    let to = sure(
        operation::rename(&root.path().join("a"), "b")
            .and_then(|given| given.unsynced.map_or(Ok(given.path), Err)),
    );
    let record = Record::Renamed(placed(&root.path().join("a"), &to));
    let redo = sure(undone(&record, &trash));
    assert_eq!(redo, record);
    assert!(root.path().join("a").exists() && !to.exists());
    assert_eq!(sure(redone(&redo, &trash)), record);
    assert!(to.exists());
    // The files went the other way by the undo, this way by the redo.
    assert_eq!(redo.moves(true), vec![placed(&to, &root.path().join("a"))]);
    assert_eq!(
        record.moves(false),
        vec![placed(&root.path().join("a"), &to)]
    );
    // Its old name taken meanwhile: nothing replaced, nothing done, and
    // the record dropped.
    lay_out(root.path(), &[("a", Node::File(b"other".to_vec(), 0o644))]);
    let Err(stopped) = undone(&record, &trash) else {
        panic!("taken")
    };
    assert_eq!(stopped.done, None);
    assert_eq!(
        failure(&stopped).text(),
        Text::of(operation::ITEM_COULD_NOT_BE_RENAMED)
    );
    assert_eq!(
        fs::read(root.path().join("a")).ok(),
        Some(b"other".to_vec())
    );
    assert_eq!(stopped.kept().0, Kept::default());
    let Err(stopped) = redone(&record, &trash) else {
        panic!("gone")
    };
    assert_eq!(stopped.done, None);
    assert_eq!(
        failure(&stopped).text(),
        Text::of(operation::ITEM_COULD_NOT_BE_RENAMED)
    );
}

#[test]
fn a_trash_is_undone_by_restoring_its_very_entries_and_redone_by_trashing_again() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("home/a", Node::File(b"a".to_vec(), 0o644)),
            ("home/b", Node::File(b"b".to_vec(), 0o644)),
        ],
    );
    let trash = person_trash(root.path());
    let when = now();
    let record = Record::Trashed(vec![
        sure(trash.put(&root.path().join("home/a"), &when)),
        sure(trash.put(&root.path().join("home/b"), &when)),
    ]);
    let redo = sure(undone(&record, &trash));
    assert_eq!(redo, record);
    assert!(root.path().join("home/a").exists() && root.path().join("home/b").exists());
    let again = sure(redone(&redo, &trash));
    let Record::Trashed(entries) = &again else {
        panic!("trashed: {again:?}")
    };
    assert_eq!(entries.len(), 2);
    assert!(!root.path().join("home/a").exists());
    // Something at its place meanwhile: the rest restored, and redone by
    // putting it in the trash again; it dropped.
    lay_out(
        root.path(),
        &[("home/a", Node::File(b"new".to_vec(), 0o644))],
    );
    let Err(stopped) = undone(&again, &trash) else {
        panic!("occupied")
    };
    let restored = Record::Trashed(entries[1..].to_vec());
    assert_eq!(stopped.done, Some(restored.clone()));
    assert!(matches!(
        failure(&stopped),
        Error::Trash { source } if matches!(**source, atomos_trash::Error::Occupied { .. })
    ));
    assert_eq!(
        failure(&stopped).text(),
        Text::of(trash::CANNOT_BE_RESTORED)
    );
    assert_eq!(stopped.kept().0.remaining, None);
    assert!(root.path().join("home/b").exists());
    // Put in the trash again with one gone before the redo: the first is
    // in the trash, to be restored by an undo; the trash refuses the
    // second, which is dropped.
    lay_out(root.path(), &[("home/c", Node::File(b"c".to_vec(), 0o644))]);
    let both = Record::Trashed(vec![
        sure(trash.put(&root.path().join("home/b"), &when)),
        sure(trash.put(&root.path().join("home/c"), &when)),
    ]);
    let _ = sure(undone(&both, &trash));
    sure(fs::remove_file(root.path().join("home/c")));
    let Err(stopped) = redone(&both, &trash) else {
        panic!("gone")
    };
    assert!(matches!(failure(&stopped), Error::Trash { .. }));
    let Some(Record::Trashed(put)) = &stopped.done else {
        panic!("put: {stopped:?}")
    };
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].original, root.path().join("home/b"));
    assert!(!root.path().join("home/b").exists());
    let _ = sure(undone(&Record::Trashed(put.clone()), &trash));
    assert_eq!(
        fs::read(root.path().join("home/b")).ok(),
        Some(b"b".to_vec())
    );
    // Gone before the redo of it alone: nothing done.
    sure(fs::remove_file(root.path().join("home/b")));
    let Err(stopped) = redone(&restored, &trash) else {
        panic!("gone")
    };
    assert_eq!(stopped.done, None);
}

#[test]
fn a_new_folder_is_undone_by_deleting_it_and_redone_by_making_it_again() {
    let root = scratch();
    let trash = person_trash(root.path());
    let made = sure(operation::create_folder(root.path(), "New Folder"));
    let record = Record::CreatedFolder(made.clone());
    assert_eq!(sure(undone(&record, &trash)), record);
    assert!(!made.exists());
    assert_eq!(sure(redone(&record, &trash)), record);
    assert!(made.is_dir());
    let Err(stopped) = redone(&record, &trash) else {
        panic!("there already")
    };
    assert_eq!(stopped.done, None);
    assert_eq!(
        failure(&stopped).text(),
        Text::with(operation::ERROR_WHILE_CREATING_DIRECTORY, &["New Folder"])
    );
    sure(fs::remove_dir(&made));
    let Err(stopped) = undone(&record, &trash) else {
        panic!("gone")
    };
    assert_eq!(stopped.done, None);
    assert_eq!(
        failure(&stopped).text(),
        Text::of(operation::ERROR_WHILE_DELETING)
    );
    assert_eq!(record.moves(false), Vec::new());
}

#[test]
fn a_new_folder_holding_a_file_saved_since_is_deleted_only_once_agreed() {
    let root = scratch();
    let trash = person_trash(root.path());
    let made = sure(operation::create_folder(root.path(), "New Folder"));
    let record = Record::CreatedFolder(made.clone());
    // A file saved into it after the folder was made: undone unasked, the
    // folder stays with the file, to be undone again.
    sure(fs::write(made.join("saved.txt"), b"saved"));
    let Err(stopped) = undone(&record, &trash) else {
        panic!("not empty")
    };
    assert!(matches!(&stopped.cause, Cause::NotEmpty { folder } if *folder == made));
    assert_eq!(stopped.done, None);
    assert_eq!(said(&stopped.cause), "the folder made holds something now");
    assert_eq!(sure(fs::read(made.join("saved.txt"))), b"saved");
    let (kept, error) = stopped.kept();
    assert!(error.is_none());
    assert_eq!(
        kept,
        Kept {
            done: None,
            remaining: Some(record.clone()),
        }
    );
    // Agreed, it goes with everything in it.
    assert_eq!(sure(agreed(&record, &trash)), record);
    assert!(!made.exists());
    // Gone, both fail, as does one whose folder is gone too.
    let Err(stopped) = agreed(&record, &trash) else {
        panic!("gone")
    };
    assert_eq!(
        failure(&stopped).text(),
        Text::of(operation::ERROR_WHILE_DELETING)
    );
    let lost = Record::CreatedFolder(root.path().join("gone/New Folder"));
    let Err(stopped) = undone(&lost, &trash) else {
        panic!("its folder gone")
    };
    assert_eq!(stopped.done, None);
    assert!(matches!(stopped.cause, Cause::Failed(_)));
}

#[test]
fn a_cancelled_undo_or_redo_hands_back_what_it_did_not_reach() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("a", Node::File(b"a".to_vec(), 0o644)),
            ("b", Node::File(b"b".to_vec(), 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let trash = person_trash(root.path());
    let cancel = AtomicBool::new(true);
    let sources = [root.path().join("a"), root.path().join("b")];
    let copies = Record::Copied(vec![
        placed(&sources[0], &root.path().join("to/a")),
        placed(&sources[1], &root.path().join("to/b")),
    ]);
    let Err(stopped) = undo::redo(
        &copies,
        &trash,
        &now(),
        &Appendix::ENGLISH,
        &cancel,
        &mut |_| {},
    ) else {
        panic!("cancelled")
    };
    assert_eq!(remaining(&stopped), Some(&copies));
    assert_eq!(stopped.done, None);
    let moves = Record::Moved(vec![placed(&sources[0], &root.path().join("to/a"))]);
    let Err(stopped) = undo::redo(
        &moves,
        &trash,
        &now(),
        &Appendix::ENGLISH,
        &cancel,
        &mut |_| {},
    ) else {
        panic!("cancelled")
    };
    assert_eq!(remaining(&stopped), Some(&moves));
    let trashed = Record::Trashed(vec![sure(trash.put(&sources[0], &now()))]);
    let Err(stopped) = undo::undo(&trashed, &trash, &now(), false, &cancel, &mut |_| {}) else {
        panic!("cancelled")
    };
    assert_eq!(remaining(&stopped), Some(&trashed));
    let Err(stopped) = undo::redo(
        &trashed,
        &trash,
        &now(),
        &Appendix::ENGLISH,
        &cancel,
        &mut |_| {},
    ) else {
        panic!("cancelled")
    };
    assert_eq!(remaining(&stopped), Some(&trashed));
    // A copy undone part way: the copies after the cancel stay to undo,
    // the one deleted to redo.
    sure(fs::copy(&sources[1], root.path().join("to/b")));
    sure(fs::copy(&sources[1], root.path().join("to/a")));
    let later = AtomicBool::new(false);
    let Err(stopped) = undo::undo(
        &copies,
        &trash,
        &now(),
        false,
        &later,
        &mut |progress: &Progress| {
            // Ordering: Relaxed -- a cancel flag that publishes no data: the undo that polls it
            // only stops, reading nothing written before it.
            later.store(progress.items >= 1, Ordering::Relaxed);
        },
    ) else {
        panic!("cancelled")
    };
    let Record::Copied(all) = &copies else {
        panic!("copies")
    };
    assert_eq!(
        remaining(&stopped),
        Some(&Record::Copied(all[..1].to_vec()))
    );
    assert_eq!(stopped.done, Some(Record::Copied(all[1..].to_vec())));
    assert!(root.path().join("to/a").exists() && !root.path().join("to/b").exists());
    assert_ne!(said(&stopped), "");
    let (kept, error) = stopped.kept();
    assert!(error.is_none());
    assert_eq!(
        kept,
        Kept {
            done: Some(Record::Copied(all[1..].to_vec())),
            remaining: Some(Record::Copied(all[..1].to_vec())),
        }
    );
}

#[test]
fn a_trash_cancelled_part_way_keeps_both_what_it_did_and_what_it_did_not_reach() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("a", Node::File(b"a".to_vec(), 0o644)),
            ("b", Node::File(b"b".to_vec(), 0o644)),
        ],
    );
    let trash = person_trash(root.path());
    let entries = vec![
        sure(trash.put(&root.path().join("a"), &now())),
        sure(trash.put(&root.path().join("b"), &now())),
    ];
    let record = Record::Trashed(entries.clone());
    // Undone, cancelled after the first restored: the last first.
    let cancel = AtomicBool::new(false);
    let Err(stopped) = undo::undo(
        &record,
        &trash,
        &now(),
        false,
        &cancel,
        &mut |progress: &Progress| {
            // Ordering: Relaxed -- a cancel flag that publishes no data: the undo that polls it
            // only stops, reading nothing written before it.
            cancel.store(progress.items >= 1, Ordering::Relaxed);
        },
    ) else {
        panic!("cancelled")
    };
    assert_eq!(
        remaining(&stopped),
        Some(&Record::Trashed(entries[..1].to_vec()))
    );
    let restored = Record::Trashed(entries[1..].to_vec());
    assert_eq!(stopped.done, Some(restored.clone()));
    assert!(root.path().join("b").exists() && !root.path().join("a").exists());
    assert_eq!(said(&stopped.cause), "the person cancelled it");
    // Restore the first too, then redo both, cancelled after the first.
    let _ = sure(undone(&Record::Trashed(entries[..1].to_vec()), &trash));
    let cancel = AtomicBool::new(false);
    // Ordering: Relaxed -- a cancel flag that publishes no data: the redo that polls it only stops,
    // reading nothing written before it.
    let Err(stopped) = undo::redo(
        &record,
        &trash,
        &now(),
        &Appendix::ENGLISH,
        &cancel,
        &mut |progress: &Progress| cancel.store(progress.items >= 1, Ordering::Relaxed),
    ) else {
        panic!("cancelled")
    };
    assert_eq!(remaining(&stopped), Some(&restored));
    let Some(Record::Trashed(put)) = &stopped.done else {
        panic!("put: {stopped:?}")
    };
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].original, root.path().join("a"));
    assert!(!root.path().join("a").exists() && root.path().join("b").exists());
}

#[test]
fn the_history_undoes_the_last_first_and_forgets_redo_on_a_new_record() {
    let mut history = History::new();
    assert_eq!(history.undoable(), None);
    let record = |name: &str| Record::CreatedFolder(PathBuf::from(name));
    history.record(record("a"));
    history.record(record("b"));
    // A record that names nothing changes nothing.
    history.record(Record::Copied(Vec::new()));
    assert_eq!(history.undoable(), Some(&record("b")));
    let taken = history.take_undo();
    assert_eq!(taken, Some(record("b")));
    history.undone(record("b2"));
    assert_eq!(history.redoable(), Some(&record("b2")));
    assert_eq!(history.undoable(), Some(&record("a")));
    let taken = history.take_redo();
    assert_eq!(taken, Some(record("b2")));
    history.redone(record("b3"));
    assert_eq!(history.undoable(), Some(&record("b3")));
    assert_eq!(history.redoable(), None);
    assert_eq!(history.take_redo(), None);
    // A new record clears what could be redone.
    let _ = history.take_undo();
    history.undone(record("b4"));
    history.record(record("c"));
    assert_eq!(history.redoable(), None);
}

#[test]
fn a_record_made_while_another_is_undone_wins() {
    let mut history = History::new();
    let record = |name: &str| Record::CreatedFolder(PathBuf::from(name));
    history.record(record("a"));
    let _ = history.take_undo();
    history.record(record("b"));
    history.undone(record("a-redo"));
    assert_eq!(history.redoable(), None);
    assert_eq!(history.undoable(), Some(&record("b")));
    let _ = history.take_undo();
    history.record(record("c"));
    history.stopped(Kept {
        done: Some(record("b-done")),
        remaining: Some(record("b")),
    });
    history.redone(record("never"));
    assert_eq!(history.undoable(), Some(&record("c")));
    assert_eq!(history.redoable(), None);
    assert_eq!(history.take_undo(), Some(record("c")));
    assert_eq!(history.take_undo(), None);
}

#[test]
fn a_cancelled_undo_or_redo_keeps_what_remains_where_it_was_and_what_it_did_opposite() {
    let mut history = History::new();
    let record = |name: &str| Record::CreatedFolder(PathBuf::from(name));
    history.record(record("a"));
    // An undo cancelled: the rest to undo, the part done to redo.
    let _ = history.take_undo();
    history.stopped(Kept {
        done: Some(record("a-done")),
        remaining: Some(record("a-rest")),
    });
    assert_eq!(history.undoable(), Some(&record("a-rest")));
    assert_eq!(history.redoable(), Some(&record("a-done")));
    // A redo cancelled: the rest to redo, the part done to undo.
    let _ = history.take_redo();
    history.stopped(Kept {
        done: Some(record("a-again")),
        remaining: Some(record("a-done-rest")),
    });
    assert_eq!(history.redoable(), Some(&record("a-done-rest")));
    assert_eq!(history.take_undo(), Some(record("a-again")));
    history.stopped(Kept::default());
    assert_eq!(history.undoable(), Some(&record("a-rest")));
    let _ = history.take_redo();
    history.stopped(Kept::default());
    assert_eq!(history.redoable(), None);
}

#[test]
fn a_failed_undo_drops_what_it_did_not_reach_and_leaves_the_older_reachable() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("a.txt", Node::File(b"a".to_vec(), 0o644)),
            ("made", Node::Folder(0o755)),
        ],
    );
    let trash = person_trash(root.path());
    let mut history = History::new();
    history.record(Record::CreatedFolder(root.path().join("made")));
    let copy = sure(operation::copy(
        &[root.path().join("a.txt")],
        root.path(),
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    ));
    history.record(Record::Copied(copy.placed.clone()));
    // The copy deleted elsewhere: its undo fails, and is dropped.
    sure(fs::remove_file(&copy.placed[0].to));
    let taken = history
        .take_undo()
        .unwrap_or_else(|| panic!("nothing to undo"));
    let Err(stopped) = undone(&taken, &trash) else {
        panic!("gone")
    };
    assert!(
        said(&stopped.cause).starts_with("the system refused it"),
        "{}",
        said(&stopped.cause)
    );
    let (kept, error) = stopped.kept();
    assert_eq!(kept, Kept::default());
    assert_eq!(
        error.map(|error| error.text()),
        Some(Text::of(operation::ERROR_WHILE_DELETING))
    );
    history.stopped(kept);
    assert_eq!(history.redoable(), None);
    // The older record is next, and is undone.
    let older = history
        .take_undo()
        .unwrap_or_else(|| panic!("the older record is out of reach"));
    assert_eq!(older, Record::CreatedFolder(root.path().join("made")));
    let redo = sure(undone(&older, &trash));
    history.undone(redo);
    assert!(!root.path().join("made").exists());
    assert_eq!(history.redoable(), Some(&older));
    // A redo failing in turn is dropped as well: the folder's name taken.
    lay_out(root.path(), &[("made", Node::File(b"x".to_vec(), 0o644))]);
    let taken = history
        .take_redo()
        .unwrap_or_else(|| panic!("nothing to redo"));
    let Err(stopped) = redone(&taken, &trash) else {
        panic!("taken")
    };
    history.stopped(stopped.kept().0);
    assert_eq!(history.redoable(), None);
    assert_eq!(history.undoable(), None);
}

#[test]
fn the_ends_of_an_undo_or_redo_name_what_it_did() {
    let record = Record::CreatedFolder(PathBuf::from("/a"));
    assert_eq!(undo::done(&Ok(record.clone())), Some(&record));
    let cancelled = Err(Stopped {
        done: Some(record.clone()),
        cause: Cause::Cancelled { remaining: None },
    });
    assert_eq!(undo::done(&cancelled), Some(&record));
}

#[test]
fn the_history_keeps_its_depth_and_forgets_a_trash_s_undo_once_it_is_emptied() {
    let mut history = History::new();
    for index in 0..=DEPTH {
        history.record(Record::CreatedFolder(PathBuf::from(index.to_string())));
    }
    let mut count = 0;
    while history.take_undo().is_some() {
        count += 1;
    }
    assert_eq!(count, DEPTH);
    let trashed = Record::Trashed(vec![Trashed {
        directory: Directory::home(Path::new("/t"), 1000),
        name: "a".into(),
        original: "/a".into(),
        deleted: now(),
    }]);
    let restored = |place: &str| Record::Restored {
        place: place.into(),
        back: Box::new(Trashed {
            directory: Directory::home(Path::new("/t"), 1000),
            name: "b".into(),
            original: place.into(),
            deleted: now(),
        }),
    };
    // A restore done waits to be undone, one undone to be redone: both
    // give back a file of the trash, gone once it is emptied.
    history.record(Record::CreatedFolder("/x".into()));
    history.record(trashed);
    history.record(restored("/b"));
    assert!(history.redoable().is_none());
    history.record(Record::CreatedFolder("/y".into()));
    let made = history.take_undo();
    history.undone(restored("/c"));
    history.trash_emptied();
    assert_eq!(history.redoable(), None);
    assert_eq!(
        history.undoable(),
        Some(&Record::CreatedFolder("/x".into()))
    );
    assert_eq!(made, Some(Record::CreatedFolder("/y".into())));
    assert_eq!(History::default(), History::new());
}

#[test]
fn every_label_is_upstream_s_counted_as_upstream_counts() {
    let one = |from: &str, to: &str| placed(Path::new(from), Path::new(to));
    let copy = Record::Copied(vec![one("/a/x", "/b/x")]);
    let copies = Record::Copied(vec![one("/a/x", "/b/x"), one("/a/y", "/b/y")]);
    let duplicate = Record::Copied(vec![one("/a/x", "/a/x (Copy)")]);
    let duplicates = Record::Copied(vec![one("/a/x", "/a/x (Copy)"), one("/a/y", "/a/y (Copy)")]);
    let moved = Record::Moved(vec![one("/a/x", "/b/x")]);
    let both_moved = Record::Moved(vec![one("/a/x", "/b/x"), one("/a/y", "/b/y")]);
    let renamed = Record::Renamed(one("/a/x", "/a/y"));
    let entry = Trashed {
        directory: Directory::home(Path::new("/t"), 1000),
        name: "a".into(),
        original: "/a".into(),
        deleted: now(),
    };
    let trashed = Record::Trashed(vec![entry.clone(), entry]);
    let made = Record::CreatedFolder("/n".into());
    let restored = Record::Restored {
        place: "/a".into(),
        back: Box::new(Trashed {
            directory: Directory::home(Path::new("/t"), 1000),
            name: "a".into(),
            original: "/a".into(),
            deleted: now(),
        }),
    };
    assert_eq!(restored.count(), 1);
    assert_eq!(restored.moves(false), Vec::new());
    for (record, undo_label, redo_label) in [
        (&copy, UNDO_COPY, REDO_COPY),
        (&copies, UNDO_COPY_ITEMS, REDO_COPY_ITEMS),
        (&duplicate, UNDO_DUPLICATE, REDO_DUPLICATE),
        (&duplicates, UNDO_DUPLICATE_ITEMS, REDO_DUPLICATE_ITEMS),
        (&moved, UNDO_MOVE, REDO_MOVE),
        (&both_moved, UNDO_MOVE_ITEMS, REDO_MOVE_ITEMS),
        (&renamed, UNDO_RENAME, REDO_RENAME),
        (&trashed, UNDO_TRASH, REDO_TRASH),
        (&made, UNDO_CREATE_FOLDER, REDO_CREATE_FOLDER),
        (&restored, UNDO_RESTORE, REDO_RESTORE),
    ] {
        assert_eq!(undo::label(record, false), undo_label, "{record:?}");
        assert_eq!(undo::label(record, true), redo_label, "{record:?}");
    }
    assert_eq!(UNDO_COPY_ITEMS.plural, Some("_Undo Copy %d items"));
    assert_eq!(UNDO_MOVE.identifier, "_Undo Move");
    assert_eq!(
        (
            renamed.count(),
            trashed.count(),
            made.count(),
            copies.count()
        ),
        (1, 2, 1, 2)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_copy_or_move_undone_then_redone_is_as_it_was(tree in small_tree(false), moving in any::<bool>()) {
        let root = scratch();
        laid(root.path(), &tree, &[]);
        let trash = person_trash(root.path());
        let tops = tops(root.path(), &tree);
        let cancel = AtomicBool::new(false);
        let before = contents(root.path());
        let outcome = if moving {
            sure(operation::move_to(&tops, &root.path().join("to"), &Bounds::DEFAULT, &cancel, &mut |_| {}))
        } else {
            sure(operation::copy(&tops, &root.path().join("to"), &Appendix::ENGLISH, &Bounds::DEFAULT, &cancel, &mut |_| {}))
        };
        let record = if moving { Record::Moved(outcome.placed) } else { Record::Copied(outcome.placed) };
        let after = contents(root.path());
        let redo = sure(undone(&record, &trash));
        prop_assert_eq!(contents(root.path()), before);
        let undo_again = sure(redone(&redo, &trash));
        prop_assert_eq!(contents(root.path()), after);
        prop_assert_eq!(undo_again, record);
    }
}

/// A file at `home/report.txt` of `root`, restored from an earlier version:
/// the file it replaced, "now", in `trash`, and the version's copy, "then",
/// at its place -- the record of the restore.
fn restored_version(root: &Path, trash: &Trash) -> Record {
    lay_out(
        root,
        &[("home/report.txt", Node::File(b"now".to_vec(), 0o644))],
    );
    let place = root.join("home/report.txt");
    let back = Box::new(sure(trash.put(&place, &now())));
    lay_out(
        root,
        &[("home/report.txt", Node::File(b"then".to_vec(), 0o644))],
    );
    Record::Restored { place, back }
}

/// What the trash holds, each entry's place and bytes.
fn trashed_bytes(trash: &Trash) -> Vec<(Option<PathBuf>, Vec<u8>)> {
    let mut held: Vec<(Option<PathBuf>, Vec<u8>)> = sure(trash.list(usize::MAX))
        .entries
        .into_iter()
        .map(|entry| (entry.original.clone(), sure(fs::read(entry.file()))))
        .collect();
    held.sort();
    held
}

#[test]
fn a_restore_is_undone_in_one_step_and_redone_by_the_same_swap() {
    // The coordinator's ruling of 2026-12-28 (review finding 4): one undo
    // brings the file that was there back from the trash and takes the
    // version's copy away -- to the trash, never deleted for good; the
    // redo swaps them again.
    let root = scratch();
    let trash = person_trash(root.path());
    let record = restored_version(root.path(), &trash);
    let place = root.path().join("home/report.txt");
    let redo = sure(undone(&record, &trash));
    assert_eq!(fs::read(&place).ok(), Some(b"now".to_vec()));
    assert_eq!(
        trashed_bytes(&trash),
        [(Some(place.clone()), b"then".to_vec())]
    );
    assert!(matches!(&redo, Record::Restored { place: at, .. } if *at == place));
    let undo_again = sure(redone(&redo, &trash));
    assert_eq!(fs::read(&place).ok(), Some(b"then".to_vec()));
    assert_eq!(
        trashed_bytes(&trash),
        [(Some(place.clone()), b"now".to_vec())]
    );
    let _ = sure(undone(&undo_again, &trash));
    assert_eq!(fs::read(&place).ok(), Some(b"now".to_vec()));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_restore_s_undo_stopped_between_its_halves_leaves_both_files() {
    // The step's two halves in their order: the copy goes to the trash
    // first, then the file comes back. Cancelled before it begins, nothing
    // is done and it stays to be undone; stopped between the halves -- the
    // file's entry no longer the trash's to give back --, both files are
    // in the trash, never neither; stopped at the first, both as they were.
    let root = scratch();
    let trash = person_trash(root.path());
    let record = restored_version(root.path(), &trash);
    let place = root.path().join("home/report.txt");
    let cancel = AtomicBool::new(true);
    let Err(stopped) = undo::undo(&record, &trash, &now(), false, &cancel, &mut |_| {}) else {
        panic!("cancelled")
    };
    assert_eq!(remaining(&stopped), Some(&record));
    assert_eq!(fs::read(&place).ok(), Some(b"then".to_vec()));
    let Record::Restored { back, .. } = &record else {
        panic!("restored: {record:?}")
    };
    sure(fs::remove_file(back.info_file()));
    let Err(stopped) = undone(&record, &trash) else {
        panic!("its entry gone")
    };
    assert!(matches!(failure(&stopped), Error::Trash { .. }));
    assert_eq!(stopped.done, None);
    assert!(!place.exists());
    assert_eq!(
        trashed_bytes(&trash),
        [
            (None, b"now".to_vec()),
            (Some(place.clone()), b"then".to_vec())
        ]
    );
    // The place no longer the trash's to take: nothing moves.
    let root = scratch();
    let trash = person_trash(root.path());
    let record = restored_version(root.path(), &trash);
    closed(&root.path().join("home"));
    let Err(stopped) = undone(&record, &trash) else {
        panic!("its folder closed")
    };
    assert!(matches!(failure(&stopped), Error::Trash { .. }));
    sure(fs::set_permissions(
        root.path().join("home"),
        fs::Permissions::from_mode(0o755),
    ));
    let place = root.path().join("home/report.txt");
    assert_eq!(fs::read(&place).ok(), Some(b"then".to_vec()));
    assert_eq!(trashed_bytes(&trash), [(Some(place), b"now".to_vec())]);
}
