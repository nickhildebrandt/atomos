// SPDX-License-Identifier: GPL-3.0-or-later

//! What Files does to files, on real trees in a directory of the test's
//! own: a copy is identical and leaves its source as it was, a move leaves
//! nothing behind and an identical tree in its place, nothing in the
//! destination is ever changed, a folder never goes into itself, a cancel
//! leaves no hidden copy, and every bound holds.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::cell::Cell;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_files_model::conflict::Appendix;
use atomos_files_model::messages::Text;
use atomos_files_model::operation::{
    self, Bounds, CANNOT_COPY_INTO_ITSELF, CANNOT_MOVE_INTO_ITSELF, CHUNK, COULD_NOT_RENAME,
    DESTINATION_INSIDE_SOURCE, ERROR_COPYING_INTO, ERROR_CREATING_DIRECTORY, ERROR_MOVING_INTO,
    ERROR_WHILE_COPYING, ERROR_WHILE_CREATING_DIRECTORY, ERROR_WHILE_DELETING, ERROR_WHILE_MOVING,
    Error, ITEM_COULD_NOT_BE_RENAMED, NAME_ALREADY_USED, NAME_NOT_VALID, NAME_TOO_LONG,
    NO_PERMISSION_TO_RENAME, NO_SUCH_ITEM, Operation, Outcome, Placed, Progress, RENAME_BUSY,
    SYSTEM_WORDS, Stopped, Subject,
};
use atomos_syscall_process::replacement::{self, Existing, Name};
use proptest::prelude::*;

use common::tree::{
    Node, Scratch, Shot, laid, lay_out, said, scratch, shot, small_tree, snapshot, temporaries,
    tops,
};

/// Never cancelled.
fn running() -> AtomicBool {
    AtomicBool::new(false)
}

/// Copies `sources` into `destination` with the default bounds, every
/// progress kept.
fn copied(sources: &[PathBuf], destination: &Path) -> (Result<Outcome, Stopped>, Vec<Progress>) {
    let mut seen = Vec::new();
    let result = operation::copy(
        sources,
        destination,
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &running(),
        &mut |progress| seen.push(*progress),
    );
    (result, seen)
}

/// Moves `sources` into `destination` with the default bounds.
fn moved(sources: &[PathBuf], destination: &Path) -> Result<Outcome, Stopped> {
    operation::move_to(
        sources,
        destination,
        &Bounds::DEFAULT,
        &running(),
        &mut |_| {},
    )
}

/// The outcome, or the test fails saying why not.
fn done(result: Result<Outcome, Stopped>) -> Outcome {
    result.unwrap_or_else(|stopped| panic!("{}", said(&stopped)))
}

/// Makes the special file `kind` -- a pipe or a socket, which no copy
/// takes -- at `path`.
fn special(path: &Path, kind: atomos_syscall::fs::FileType) {
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        path,
        kind,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&std::io::Error::from(error))));
}

/// A folder the test makes under `/dev/shm`, the shared-memory tmpfs Linux
/// systems mount: a file system other than the test's directory, never
/// assumed of the system's temporary folder, which on a host may lie on the
/// build directory's own (§5d rule 31). A move into it is a move across
/// file systems; that the two devices differ is the tests' precondition,
/// asserted before any of them moves a file. Its trees are a few bytes.
fn elsewhere() -> Scratch {
    let other = Scratch(
        tempfile::Builder::new()
            .prefix("files-across-")
            .tempdir_in("/dev/shm")
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    let here = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let device = |path: &Path| {
        atomos_syscall::fs::stat(path).map_or_else(
            |error| panic!("{}", said(&std::io::Error::from(error))),
            |status| status.st_dev,
        )
    };
    assert_ne!(
        device(other.path()),
        device(here),
        "the precondition: {} lies on a file system other than {}",
        other.path().display(),
        here.display()
    );
    other
}

/// A tree of every kind: files of several modes, a read-only folder, a
/// link, an empty folder.
fn every_kind() -> Vec<(&'static str, Node)> {
    vec![
        ("tree/a.txt", Node::File(b"alpha".to_vec(), 0o644)),
        ("tree/run.sh", Node::File(b"#!/bin/sh\n".to_vec(), 0o750)),
        ("tree/inner/b", Node::File(Vec::new(), 0o600)),
        ("tree/inner/deeper/c", Node::File(b"gamma".to_vec(), 0o400)),
        ("tree/link", Node::Link(b"a.txt".to_vec())),
        ("tree/dangling", Node::Link(b"/nowhere/at/all".to_vec())),
        ("tree/empty", Node::Folder(0o700)),
        ("tree/inner/deeper", Node::Folder(0o555)),
        ("tree", Node::Folder(0o755)),
    ]
}

#[test]
fn a_copy_is_identical_and_leaves_its_source_as_it_was() {
    let root = scratch();
    lay_out(root.path(), &every_kind());
    fs::create_dir(root.path().join("to")).unwrap_or_else(|error| panic!("{}", said(&error)));
    let source = root.path().join("tree");
    let before = snapshot(&source);
    let (result, seen) = copied(std::slice::from_ref(&source), &root.path().join("to"));
    let outcome = done(result);
    let copy = root.path().join("to/tree");
    assert_eq!(
        outcome,
        Outcome {
            placed: vec![Placed {
                from: source.clone(),
                to: copy.clone()
            }],
            skipped: Vec::new()
        }
    );
    assert_eq!(snapshot(&copy), before);
    assert_eq!(snapshot(&source), before);
    assert_eq!(shot(&copy), shot(&source));
    // Everything was counted first and done by the end.
    let last = seen.last().copied().unwrap_or_default();
    assert_eq!(last.items, last.total_items);
    assert_eq!(last.items, 10);
    assert_eq!((last.bytes, last.total_bytes), (20, 20));
    assert_eq!(temporaries(root.path()), [] as [std::path::PathBuf; 0]);
}

#[test]
fn a_copy_into_its_own_folder_is_a_duplicate() {
    let root = scratch();
    lay_out(
        root.path(),
        &[("a.txt", Node::File(b"one".to_vec(), 0o644))],
    );
    let source = root.path().join("a.txt");
    let first = done(copied(std::slice::from_ref(&source), root.path()).0);
    assert_eq!(first.placed[0].to, root.path().join("a (Copy).txt"));
    let second = done(copied(std::slice::from_ref(&source), root.path()).0);
    assert_eq!(second.placed[0].to, root.path().join("a (Copy 2).txt"));
    let of_copy = done(copied(&[root.path().join("a (Copy).txt")], root.path()).0);
    assert_eq!(of_copy.placed[0].to, root.path().join("a (Copy 3).txt"));
    assert_eq!(
        fs::read(root.path().join("a (Copy 3).txt")).ok(),
        Some(b"one".to_vec())
    );
}

#[test]
fn a_name_taken_in_the_destination_keeps_both() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a.txt", Node::File(b"new".to_vec(), 0o644)),
            ("from/d/x", Node::File(b"x".to_vec(), 0o644)),
            ("to/a.txt", Node::File(b"old".to_vec(), 0o600)),
            ("to/d/y", Node::File(b"y".to_vec(), 0o644)),
        ],
    );
    let to = root.path().join("to");
    let before = snapshot(&to);
    let sources = [root.path().join("from/a.txt"), root.path().join("from/d")];
    let outcome = done(copied(&sources, &to).0);
    let placed: Vec<&Path> = outcome
        .placed
        .iter()
        .map(|placed| placed.to.as_path())
        .collect();
    assert_eq!(
        placed,
        [to.join("a (2).txt").as_path(), to.join("d (2)").as_path()]
    );
    let after = snapshot(&to);
    for (path, shot) in &before {
        assert_eq!(
            after.get(path),
            Some(shot),
            "{} is as it was",
            path.display()
        );
    }
    assert_eq!(fs::read(to.join("a (2).txt")).ok(), Some(b"new".to_vec()));
    assert_eq!(fs::read(to.join("d (2)/x")).ok(), Some(b"x".to_vec()));
}

#[test]
fn a_device_a_pipe_or_a_socket_is_skipped_and_said() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a", Node::File(b"a".to_vec(), 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let pipe = root.path().join("from/pipe");
    special(&pipe, atomos_syscall::fs::FileType::Fifo);
    let outcome = done(copied(&[root.path().join("from")], &root.path().join("to")).0);
    assert_eq!(outcome.skipped, vec![pipe.clone()]);
    assert!(root.path().join("to/from/a").is_file());
    assert!(!root.path().join("to/from/pipe").exists());
    // Named itself, it is skipped too, and nothing is placed.
    let alone = done(copied(std::slice::from_ref(&pipe), &root.path().join("to")).0);
    assert_eq!(alone.skipped, vec![pipe]);
    assert_eq!(
        alone.placed,
        [] as [atomos_files_model::operation::Placed; 0]
    );
    assert_eq!(temporaries(root.path()), [] as [std::path::PathBuf; 0]);
}

#[test]
fn a_folder_never_goes_into_itself() {
    let root = scratch();
    lay_out(
        root.path(),
        &[("d/inner/x", Node::File(b"x".to_vec(), 0o644))],
    );
    let folder = root.path().join("d");
    let before = snapshot(root.path());
    for destination in [folder.clone(), folder.join("inner")] {
        let copied = copied(std::slice::from_ref(&folder), &destination).0;
        let Err(Stopped {
            outcome,
            error: Error::IntoItself { path },
        }) = copied
        else {
            panic!("a copy into itself is refused: {copied:?}");
        };
        assert_eq!(path, folder);
        assert_eq!(
            outcome.placed,
            [] as [atomos_files_model::operation::Placed; 0]
        );
        let moved = moved(std::slice::from_ref(&folder), &destination);
        assert!(matches!(
            moved,
            Err(Stopped {
                error: Error::IntoItself { .. },
                ..
            })
        ));
    }
    assert_eq!(snapshot(root.path()), before);
    // A file in its own folder is no folder in itself: a duplicate.
    let file = done(copied(&[folder.join("inner/x")], &folder.join("inner")).0);
    assert_eq!(file.placed[0].to, folder.join("inner/x (Copy)"));
}

#[test]
fn a_cancel_before_anything_writes_nothing() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("a", Node::File(b"a".to_vec(), 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let cancel = AtomicBool::new(true);
    let result = operation::copy(
        &[root.path().join("a")],
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &cancel,
        &mut |_| {},
    );
    let Err(Stopped {
        outcome,
        error: Error::Cancelled,
    }) = result
    else {
        panic!("cancelled: {result:?}");
    };
    assert_eq!(outcome, Outcome::default());
    assert!(fs::read_dir(root.path().join("to")).is_ok_and(|mut entries| entries.next().is_none()));
}

#[test]
fn a_cancel_between_files_leaves_what_was_placed_and_no_hidden_copy() {
    let root = scratch();
    let mut nodes = Vec::new();
    let names: Vec<String> = (0..6).map(|index| format!("from/f{index}")).collect();
    for name in &names {
        nodes.push((name.as_str(), Node::File(b"data".to_vec(), 0o644)));
    }
    nodes.push(("to", Node::Folder(0o755)));
    lay_out(root.path(), &nodes);
    let sources: Vec<PathBuf> = names.iter().map(|name| root.path().join(name)).collect();
    let cancel = AtomicBool::new(false);
    // Ordering: Relaxed -- a cancel flag that publishes no data: the copy that polls it only
    // stops, reading nothing written before it.
    let result = operation::copy(
        &sources,
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &cancel,
        &mut |progress| cancel.store(progress.items >= 3, Ordering::Relaxed),
    );
    let Err(Stopped {
        outcome,
        error: Error::Cancelled,
    }) = result
    else {
        panic!("cancelled: {result:?}");
    };
    // Copies wait in a batch for their names: those cancelled before it
    // gave them are removed with it.
    assert_eq!(
        outcome.placed,
        [] as [atomos_files_model::operation::Placed; 0]
    );
    assert_eq!(temporaries(root.path()), [] as [std::path::PathBuf; 0]);
    assert!(fs::read_dir(root.path().join("to")).is_ok_and(|mut entries| entries.next().is_none()));
    assert_eq!(snapshot(&root.path().join("from")).len(), 6);
}

#[test]
fn a_cancel_between_chunks_of_a_large_file_removes_its_hidden_copy() {
    let root = scratch();
    let large = vec![7_u8; CHUNK + 4096];
    lay_out(
        root.path(),
        &[
            ("big", Node::File(large, 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let cancel = AtomicBool::new(false);
    let mut chunks = Vec::new();
    let result = operation::copy(
        &[root.path().join("big")],
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &cancel,
        &mut |progress| {
            chunks.push(progress.bytes);
            // Ordering: Relaxed -- a cancel flag that publishes no data: the copy that polls
            // it only stops, reading nothing written before it.
            cancel.store(progress.bytes > 0, Ordering::Relaxed);
        },
    );
    assert!(
        matches!(
            result,
            Err(Stopped {
                error: Error::Cancelled,
                ..
            })
        ),
        "{result:?}"
    );
    assert!(
        chunks.contains(&u64::try_from(CHUNK).unwrap_or_default()),
        "{chunks:?}"
    );
    assert_eq!(temporaries(root.path()), [] as [std::path::PathBuf; 0]);
}

#[test]
fn more_than_a_batch_is_named_in_batches() {
    let root = scratch();
    let names: Vec<String> = (0..300).map(|index| format!("from/{index:03}")).collect();
    let mut nodes: Vec<(&str, Node)> = names
        .iter()
        .map(|name| (name.as_str(), Node::File(vec![1], 0o644)))
        .collect();
    nodes.push(("to", Node::Folder(0o755)));
    lay_out(root.path(), &nodes);
    let sources: Vec<PathBuf> = names.iter().map(|name| root.path().join(name)).collect();
    let outcome = done(copied(&sources, &root.path().join("to")).0);
    assert_eq!(outcome.placed.len(), 300);
    assert_eq!(outcome.placed[299].to, root.path().join("to/299"));
    assert_eq!(snapshot(&root.path().join("to")).len(), 300);
}

#[test]
fn a_tree_deeper_or_larger_than_the_bounds_is_refused_before_anything_is_written() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("d/1/2/3/x", Node::File(b"x".to_vec(), 0o644)),
            ("to", Node::Folder(0o755)),
        ],
    );
    let source = root.path().join("d");
    let shallow = Bounds {
        depth: 2,
        items: 100,
    };
    let result = operation::copy(
        std::slice::from_ref(&source),
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &shallow,
        &running(),
        &mut |_| {},
    );
    let Err(Stopped {
        error: Error::TooDeep { path, limit: 2 },
        ..
    }) = result
    else {
        panic!("too deep: {result:?}");
    };
    assert_eq!(path, root.path().join("d/1/2/3"));
    let small = Bounds {
        depth: 10,
        items: 3,
    };
    let result = operation::copy(
        std::slice::from_ref(&source),
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &small,
        &running(),
        &mut |_| {},
    );
    assert!(
        matches!(
            result,
            Err(Stopped {
                error: Error::TooMany { limit: 3, .. },
                ..
            })
        ),
        "{result:?}"
    );
    // More sources than the bound, or more names in one folder.
    let one = Bounds {
        depth: 10,
        items: 1,
    };
    let two = [source.clone(), root.path().join("to")];
    let result = operation::move_to(&two, root.path(), &one, &running(), &mut |_| {});
    assert!(
        matches!(
            result,
            Err(Stopped {
                error: Error::TooMany { limit: 1, .. },
                ..
            })
        ),
        "{result:?}"
    );
    let result = operation::delete(
        &[root.path().join("d")],
        &Bounds {
            depth: 1,
            items: 100,
        },
        &running(),
    );
    assert!(
        matches!(result, Err(Error::TooDeep { limit: 1, .. })),
        "{result:?}"
    );
    assert!(fs::read_dir(root.path().join("to")).is_ok_and(|mut entries| entries.next().is_none()));
    assert!(root.path().join("d/1/2/3/x").is_file());
}

#[test]
fn a_move_renames_and_leaves_nothing_behind() {
    let root = scratch();
    lay_out(root.path(), &every_kind());
    fs::create_dir(root.path().join("to")).unwrap_or_else(|error| panic!("{}", said(&error)));
    let source = root.path().join("tree");
    let before = snapshot(&source);
    let outcome = done(moved(
        std::slice::from_ref(&source),
        &root.path().join("to"),
    ));
    assert_eq!(
        outcome.placed,
        vec![Placed {
            from: source.clone(),
            to: root.path().join("to/tree")
        }]
    );
    assert!(!source.exists());
    assert_eq!(snapshot(&root.path().join("to/tree")), before);
}

#[test]
fn a_move_keeps_both_and_leaves_a_file_in_its_own_folder_where_it_is() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a.txt", Node::File(b"new".to_vec(), 0o644)),
            ("to/a.txt", Node::File(b"old".to_vec(), 0o644)),
        ],
    );
    let to = root.path().join("to");
    let outcome = done(moved(&[root.path().join("from/a.txt")], &to));
    assert_eq!(outcome.placed[0].to, to.join("a (2).txt"));
    assert_eq!(fs::read(to.join("a.txt")).ok(), Some(b"old".to_vec()));
    assert_eq!(fs::read(to.join("a (2).txt")).ok(), Some(b"new".to_vec()));
    let still = done(moved(&[to.join("a.txt")], &to));
    assert_eq!(still.skipped, vec![to.join("a.txt")]);
    assert_eq!(
        still.placed,
        [] as [atomos_files_model::operation::Placed; 0]
    );
    assert_eq!(fs::read(to.join("a.txt")).ok(), Some(b"old".to_vec()));
}

#[test]
fn a_move_to_another_file_system_copies_then_removes_its_source() {
    let other = elsewhere();
    let root = scratch();
    // Its read-only folder made writable: a source is removed name by
    // name, which a read-only folder refuses, as upstream's deletion does.
    let writable_kinds: Vec<(&str, Node)> = every_kind()
        .into_iter()
        .map(|(name, node)| match node {
            Node::Folder(_) => (name, Node::Folder(0o755)),
            node => (name, node),
        })
        .collect();
    lay_out(root.path(), &writable_kinds);
    lay_out(
        root.path(),
        &[("plain", Node::File(b"plain".to_vec(), 0o640))],
    );
    let sources = [root.path().join("tree"), root.path().join("plain")];
    let before = snapshot(&sources[0]);
    let plain = shot(&sources[1]);
    let mut seen = Vec::new();
    let outcome = operation::move_to(
        &sources,
        other.path(),
        &Bounds::DEFAULT,
        &running(),
        &mut |progress| {
            seen.push(*progress);
        },
    )
    .unwrap_or_else(|stopped| panic!("{}", said(&stopped)));
    assert_eq!(outcome.placed.len(), 2);
    assert!(!sources[0].exists() && !sources[1].exists());
    assert_eq!(snapshot(&other.path().join("tree")), before);
    assert_eq!(shot(&other.path().join("plain")), plain);
    let last = seen.last().copied().unwrap_or_default();
    assert_eq!((last.items, last.total_items), (11, 11));
    assert_eq!(temporaries(other.path()), [] as [std::path::PathBuf; 0]);
}

#[test]
fn a_move_to_another_file_system_whose_source_cannot_be_removed_stops_after_the_copy() {
    let other = elsewhere();
    let root = scratch();
    lay_out(root.path(), &every_kind());
    let source = root.path().join("tree");
    let before = snapshot(&source);
    let result = operation::move_to(
        std::slice::from_ref(&source),
        other.path(),
        &Bounds::DEFAULT,
        &running(),
        &mut |_| {},
    );
    let Err(Stopped {
        outcome,
        error: Error::Remove { path, .. },
    }) = result
    else {
        panic!("its read-only folder stays: {result:?}");
    };
    assert_eq!(path, source.join("inner/deeper/c"));
    // The copy is whole, and said to be placed, so that it can be undone.
    assert_eq!(
        outcome.placed,
        vec![Placed {
            from: source.clone(),
            to: other.path().join("tree")
        }]
    );
    assert_eq!(snapshot(&other.path().join("tree")), before);
}

#[test]
fn a_move_to_another_file_system_whose_empty_source_folder_cannot_be_removed_stops_after_the_copy()
{
    let other = elsewhere();
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("tree/ro/empty", Node::Folder(0o755)),
            ("tree/ro", Node::Folder(0o555)),
        ],
    );
    let source = root.path().join("tree");
    let result = operation::move_to(
        std::slice::from_ref(&source),
        other.path(),
        &Bounds::DEFAULT,
        &running(),
        &mut |_| {},
    );
    let Err(Stopped {
        outcome,
        error: Error::Remove { path, .. },
    }) = result
    else {
        panic!("its read-only folder keeps the empty one: {result:?}");
    };
    assert_eq!(path, source.join("ro/empty"));
    assert_eq!(outcome.placed[0].to, other.path().join("tree"));
    assert!(other.path().join("tree/ro/empty").is_dir());
}

#[test]
fn a_move_to_another_file_system_leaves_a_pipe_or_a_socket_and_the_folders_holding_it() {
    let other = elsewhere();
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a", Node::File(b"a".to_vec(), 0o644)),
            ("from/sub/b", Node::File(b"b".to_vec(), 0o644)),
        ],
    );
    let (pipe, socket) = (
        root.path().join("from/pipe"),
        root.path().join("from/sub/socket"),
    );
    special(&pipe, atomos_syscall::fs::FileType::Fifo);
    special(&socket, atomos_syscall::fs::FileType::Socket);
    let source = root.path().join("from");
    let outcome = done(operation::move_to(
        std::slice::from_ref(&source),
        other.path(),
        &Bounds::DEFAULT,
        &running(),
        &mut |_| {},
    ));
    assert_eq!(
        outcome,
        Outcome {
            placed: vec![Placed {
                from: source.clone(),
                to: other.path().join("from")
            }],
            skipped: vec![pipe, socket]
        }
    );
    // What was copied is gone from the source; what no copy takes stays,
    // and so do the folders that hold it, as upstream leaves a folder
    // whose move skipped a file.
    let left: Vec<PathBuf> = snapshot(&source).into_keys().collect();
    assert_eq!(
        left,
        ["pipe", "sub", "sub/socket"].map(PathBuf::from).to_vec()
    );
    let copy: Vec<PathBuf> = snapshot(&other.path().join("from")).into_keys().collect();
    assert_eq!(copy, ["a", "sub", "sub/b"].map(PathBuf::from).to_vec());
    assert_eq!(temporaries(other.path()), [] as [PathBuf; 0]);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn a_move_to_another_file_system_leaves_what_changed_or_came_after_its_copy() {
    let other = elsewhere();
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("from/a", Node::File(b"a".to_vec(), 0o644)),
            ("from/sub/b", Node::File(b"b".to_vec(), 0o644)),
            ("from/z", Node::File(b"z".to_vec(), 0o644)),
        ],
    );
    let source = root.path().join("from");
    // The folder is copied a, sub/b, sub, z; each step is said, and
    // between them others write into the source, as a browser saves into
    // it while the batch fills.
    let mut steps = 0;
    let outcome = done(operation::move_to(
        std::slice::from_ref(&source),
        other.path(),
        &Bounds::DEFAULT,
        &running(),
        &mut |progress| {
            if progress.items == 1 && steps == 0 {
                // `a` copied: it grows, and a file comes into its folder.
                steps = 1;
                fs::OpenOptions::new()
                    .append(true)
                    .open(source.join("a"))
                    .and_then(|mut file| file.write_all(b" more"))
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                fs::write(source.join("late"), b"late")
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
            }
            if progress.items == 3 && steps == 1 {
                // `sub` copied: it goes elsewhere, another folder in its
                // place.
                steps = 2;
                replacement::moved(
                    Name::path(&source.join("sub")),
                    Name::path(&root.path().join("away")),
                    Existing::Refused,
                )
                .and_then(|()| fs::create_dir(source.join("sub")))
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            }
        },
    ));
    assert_eq!(steps, 2);
    assert_eq!(
        outcome.skipped,
        [source.join("a"), source.join("sub"), source.join("late")]
    );
    // Only `z`, as it was copied, is gone from the source.
    let left: Vec<PathBuf> = snapshot(&source).into_keys().collect();
    assert_eq!(left, ["a", "late", "sub"].map(PathBuf::from).to_vec());
    assert_eq!(fs::read(source.join("a")).ok(), Some(b"a more".to_vec()));
    assert!(root.path().join("away/b").is_file());
    let copy: Vec<PathBuf> = snapshot(&other.path().join("from")).into_keys().collect();
    assert_eq!(copy, ["a", "sub", "sub/b", "z"].map(PathBuf::from).to_vec());
    assert_eq!(
        fs::read(other.path().join("from/a")).ok(),
        Some(b"a".to_vec())
    );
}

#[test]
fn a_move_whose_source_cannot_go_stops_with_what_it_placed() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("ro/a", Node::File(b"a".to_vec(), 0o644)),
            ("ro", Node::Folder(0o555)),
        ],
    );
    let outcome = moved(&[root.path().join("ro/a")], root.path());
    let Err(Stopped {
        error: Error::Write { path, source },
        ..
    }) = &outcome
    else {
        panic!("refused: {outcome:?}");
    };
    assert_eq!(path, &root.path().join("a"));
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn a_source_that_is_gone_stops_the_operation() {
    let root = scratch();
    let gone = root.path().join("gone");
    let copied = copied(std::slice::from_ref(&gone), root.path()).0;
    assert!(
        matches!(copied, Err(Stopped { error: Error::Read { ref path, .. }, .. }) if *path == gone),
        "{copied:?}"
    );
    let nowhere = copied_into_nowhere(root.path());
    assert!(
        matches!(
            nowhere,
            Err(Stopped {
                error: Error::Read { .. },
                ..
            })
        ),
        "{nowhere:?}"
    );
    let unnamed = copied_unnamed();
    assert!(
        matches!(
            unnamed,
            Err(Stopped {
                error: Error::Unnamed { .. },
                ..
            })
        ),
        "{unnamed:?}"
    );
}

/// A copy into a folder that is not there.
fn copied_into_nowhere(root: &Path) -> Result<Outcome, Stopped> {
    lay_out(root, &[("a", Node::File(Vec::new(), 0o644))]);
    copied(&[root.join("a")], &root.join("nowhere")).0
}

/// A copy of the root, which is in no folder.
fn copied_unnamed() -> Result<Outcome, Stopped> {
    copied(&[PathBuf::from("/")], Path::new("/")).0
}

#[test]
fn a_relative_source_is_found_in_the_working_folder() {
    let root = scratch();
    lay_out(root.path(), &[("to", Node::Folder(0o755))]);
    // A name in the working folder, which every test shares: the crate's
    // own manifest, read and never written.
    let outcome = done(copied(&[PathBuf::from("Cargo.toml")], &root.path().join("to")).0);
    assert_eq!(outcome.placed[0].to, root.path().join("to/Cargo.toml"));
}

#[test]
fn a_rename_never_replaces_and_says_why_it_failed() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("a", Node::File(b"a".to_vec(), 0o644)),
            ("b", Node::File(b"b".to_vec(), 0o644)),
        ],
    );
    // Each name given whole: no sync after it failed.
    let whole = |given: operation::Given| given.unsynced.map_or(Ok(given.path), Err);
    let renamed = operation::rename(&root.path().join("a"), "c")
        .and_then(whole)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(renamed, root.path().join("c"));
    assert_eq!(fs::read(&renamed).ok(), Some(b"a".to_vec()));
    let same = operation::rename(&renamed, "c")
        .and_then(whole)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(same, renamed);
    let taken = operation::rename(&renamed, "b");
    let Err(error) = taken else {
        panic!("taken: {taken:?}")
    };
    assert!(
        matches!(&error, Error::Write { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(error.detail(Operation::Rename), Some(NAME_ALREADY_USED));
    assert_eq!(fs::read(root.path().join("b")).ok(), Some(b"b".to_vec()));
    for name in ["", ".", "..", "a/b", "a\0b", &"x".repeat(256)] {
        let refused = operation::rename(&renamed, name);
        assert!(
            matches!(&refused, Err(Error::Name { name: refused }) if refused == name),
            "{name:?}: {refused:?}"
        );
    }
    assert!(matches!(
        operation::rename(Path::new("/"), "x"),
        Err(Error::Unnamed { .. })
    ));
    let gone = operation::rename(&root.path().join("gone"), "x");
    let Err(error) = gone else {
        panic!("gone: {gone:?}")
    };
    assert_eq!(error.detail(Operation::Rename), Some(NO_SUCH_ITEM));
}

#[test]
fn a_new_folder_is_made_never_over_what_is_there() {
    let root = scratch();
    let made = operation::create_folder(root.path(), "New Folder")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(made.is_dir());
    let again = operation::create_folder(root.path(), "New Folder");
    let Err(error) = again else {
        panic!("taken: {again:?}")
    };
    assert_eq!(
        error.heading(Operation::CreateFolder),
        ERROR_WHILE_CREATING_DIRECTORY
    );
    assert_eq!(
        error.detail(Operation::CreateFolder),
        Some(ERROR_CREATING_DIRECTORY)
    );
    assert!(matches!(
        operation::create_folder(root.path(), "a/b"),
        Err(Error::Name { .. })
    ));
    assert!(matches!(
        operation::create_folder(&root.path().join("gone"), "x"),
        Err(Error::Read { .. })
    ));
}

#[test]
fn a_deletion_removes_a_tree_through_no_link_and_stops_when_cancelled() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("keep/precious", Node::File(b"keep".to_vec(), 0o644)),
            ("d/x", Node::File(b"x".to_vec(), 0o644)),
            ("d/link", Node::Link(b"../keep".to_vec())),
            ("e", Node::File(b"e".to_vec(), 0o644)),
        ],
    );
    operation::delete(&[root.path().join("d")], &Bounds::DEFAULT, &running())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!root.path().join("d").exists());
    assert!(root.path().join("keep/precious").is_file());
    let cancelled = operation::delete(
        &[root.path().join("e")],
        &Bounds::DEFAULT,
        &AtomicBool::new(true),
    );
    assert!(matches!(cancelled, Err(Error::Cancelled)));
    assert!(root.path().join("e").exists());
    let gone = operation::delete(&[root.path().join("gone")], &Bounds::DEFAULT, &running());
    assert!(matches!(gone, Err(Error::Remove { .. })), "{gone:?}");
}

#[test]
fn nothing_to_copy_or_move_places_nothing() {
    let root = scratch();
    lay_out(root.path(), &[("to", Node::Folder(0o755))]);
    let (copy, seen) = copied(&[], &root.path().join("to"));
    assert_eq!(done(copy), Outcome::default());
    assert!(seen.iter().all(|progress| progress.total_items == 0));
    assert_eq!(
        done(moved(&[], &root.path().join("to"))),
        Outcome::default()
    );
    assert!(snapshot(&root.path().join("to")).is_empty());
}

#[test]
fn a_deletion_of_a_folder_larger_than_the_bounds_is_refused() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("d/x", Node::File(b"x".to_vec(), 0o644)),
            ("d/y", Node::File(b"y".to_vec(), 0o644)),
        ],
    );
    let bounds = Bounds { depth: 8, items: 1 };
    let refused = operation::delete(&[root.path().join("d")], &bounds, &running());
    assert!(
        matches!(&refused, Err(Error::TooMany { path, limit: 1 }) if *path == root.path().join("d")),
        "{refused:?}"
    );
    assert!(root.path().join("d/x").exists() && root.path().join("d/y").exists());
}

#[test]
fn every_error_has_upstream_s_heading_and_detail() {
    let into = Error::IntoItself {
        path: PathBuf::from("/d"),
    };
    assert_eq!(into.heading(Operation::Copy), CANNOT_COPY_INTO_ITSELF);
    assert_eq!(into.heading(Operation::Move), CANNOT_MOVE_INTO_ITSELF);
    assert_eq!(
        into.detail(Operation::Copy),
        Some(DESTINATION_INSIDE_SOURCE)
    );
    assert_eq!(
        into.detail(Operation::Move),
        Some(DESTINATION_INSIDE_SOURCE)
    );
    let io = |errno: i32| std::io::Error::from_raw_os_error(errno);
    let write = |errno| Error::Write {
        path: PathBuf::from("/x"),
        source: io(errno),
    };
    assert_eq!(write(5).heading(Operation::Copy), ERROR_WHILE_COPYING);
    assert_eq!(write(5).heading(Operation::Move), ERROR_WHILE_MOVING);
    assert_eq!(
        write(5).heading(Operation::Rename),
        ITEM_COULD_NOT_BE_RENAMED
    );
    assert_eq!(write(5).detail(Operation::Copy), Some(ERROR_COPYING_INTO));
    assert_eq!(write(5).detail(Operation::Move), Some(ERROR_MOVING_INTO));
    let remove = Error::Remove {
        path: PathBuf::from("/x"),
        source: io(5),
    };
    assert_eq!(remove.detail(Operation::Move), Some(ERROR_MOVING_INTO));
    let read = Error::Read {
        path: PathBuf::from("/x"),
        source: io(13),
    };
    assert_eq!(read.detail(Operation::Copy), Some(ERROR_COPYING_INTO));
    assert_eq!(
        read.detail(Operation::Rename),
        Some(NO_PERMISSION_TO_RENAME)
    );
    for (errno, detail) in [
        (17, NAME_ALREADY_USED),
        (39, NAME_ALREADY_USED),
        (2, NO_SUCH_ITEM),
        (1, NO_PERMISSION_TO_RENAME),
        (22, NAME_NOT_VALID),
        (36, NAME_TOO_LONG),
        (16, RENAME_BUSY),
        (5, COULD_NOT_RENAME),
    ] {
        assert_eq!(
            write(errno).detail(Operation::Rename),
            Some(detail),
            "{errno}"
        );
    }
    let unnumbered = Error::Write {
        path: PathBuf::from("/x"),
        source: std::io::Error::other("no number"),
    };
    assert_eq!(unnumbered.detail(Operation::Rename), Some(COULD_NOT_RENAME));
    let name = Error::Name {
        name: "a/b".to_owned(),
    };
    assert_eq!(name.detail(Operation::Rename), Some(NAME_NOT_VALID));
    assert_eq!(Error::Cancelled.detail(Operation::Copy), None);
    assert_eq!(
        write(5).detail(Operation::CreateFolder),
        Some(ERROR_CREATING_DIRECTORY)
    );
    assert_eq!(name.detail(Operation::CreateFolder), None);
}

#[test]
fn every_error_says_itself_and_a_stop_what_it_placed() {
    let io = |errno: i32| std::io::Error::from_raw_os_error(errno);
    let path = || PathBuf::from("/d");
    // Each says itself, and a stop says what it stopped after.
    for error in [
        Error::Cancelled,
        Error::IntoItself { path: path() },
        Error::TooDeep {
            path: path(),
            limit: 1,
        },
        Error::TooMany {
            path: path(),
            limit: 1,
        },
        Error::NoFreeName {
            folder: path(),
            name: "a".into(),
        },
        Error::Name {
            name: "a/b".to_owned(),
        },
        Error::Unnamed {
            path: PathBuf::from("/"),
        },
        Error::Read {
            path: path(),
            source: io(13),
        },
        Error::Write {
            path: path(),
            source: io(5),
        },
        Error::Remove {
            path: path(),
            source: io(5),
        },
    ] {
        assert_ne!(error.to_string(), "");
        let stopped = Stopped {
            outcome: Outcome::default(),
            error,
        };
        assert!(said(&stopped).starts_with("the operation stopped after it placed 0"));
    }
    assert_eq!(SYSTEM_WORDS.identifier, "%s");
    assert_eq!(
        Bounds::DEFAULT,
        Bounds {
            depth: 256,
            items: 1_000_000
        }
    );
}

#[test]
fn a_copy_with_no_free_name_stops_and_removes_its_hidden_copy() {
    let root = scratch();
    // Its extension leaves no room for " (Copy)" within NAME_MAX.
    let name = format!("a.{}", "x".repeat(253));
    lay_out(
        root.path(),
        &[(name.as_str(), Node::File(b"a".to_vec(), 0o644))],
    );
    let result = copied(&[root.path().join(&name)], root.path()).0;
    assert!(
        matches!(
            result,
            Err(Stopped {
                error: Error::NoFreeName { .. },
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(temporaries(root.path()), [] as [std::path::PathBuf; 0]);
    // A move keeps the name it has where it is free, and finds none
    // where it is not.
    lay_out(
        root.path(),
        &[(format!("to/{name}").as_str(), Node::File(Vec::new(), 0o644))],
    );
    let result = moved(&[root.path().join(&name)], &root.path().join("to"));
    assert!(
        matches!(
            result,
            Err(Stopped {
                error: Error::NoFreeName { .. },
                ..
            })
        ),
        "{result:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_copy_of_any_small_tree_is_identical_and_changes_nothing_else(
        tree in small_tree(true),
        existing in small_tree(true),
    ) {
        let root = scratch();
        laid(root.path(), &tree, &existing);
        let source_before = snapshot(&root.path().join("source"));
        let to_before = snapshot(&root.path().join("to"));
        let sources = tops(root.path(), &tree);
        let outcome = done(copied(&sources, &root.path().join("to")).0);
        prop_assert_eq!(outcome.placed.len(), sources.len());
        for placed in &outcome.placed {
            prop_assert_eq!(shot(&placed.to), shot(&placed.from));
            if shot(&placed.from).kind == "folder" {
                prop_assert_eq!(snapshot(&placed.to), snapshot(&placed.from));
            }
            prop_assert!(!to_before.contains_key(placed.to.strip_prefix(root.path().join("to")).unwrap_or(&placed.to)));
        }
        prop_assert_eq!(snapshot(&root.path().join("source")), source_before);
        let to_after = snapshot(&root.path().join("to"));
        for (path, shot) in &to_before {
            prop_assert_eq!(to_after.get(path), Some(shot));
        }
        prop_assert!(temporaries(root.path()).is_empty());
    }

    #[test]
    fn a_move_of_any_small_tree_leaves_its_source_gone_and_its_target_identical(
        tree in small_tree(false),
        existing in small_tree(true),
    ) {
        let root = scratch();
        laid(root.path(), &tree, &existing);
        let sources = tops(root.path(), &tree);
        let before: Vec<(Shot, std::collections::BTreeMap<PathBuf, Shot>)> = sources
            .iter()
            .map(|source| (shot(source), if shot(source).kind == "folder" { snapshot(source) } else { std::collections::BTreeMap::default() }))
            .collect();
        let to_before = snapshot(&root.path().join("to"));
        let outcome = done(moved(&sources, &root.path().join("to")));
        prop_assert_eq!(outcome.placed.len(), sources.len());
        for (placed, (shot_before, tree_before)) in outcome.placed.iter().zip(&before) {
            prop_assert!(fs::symlink_metadata(&placed.from).is_err());
            prop_assert_eq!(&shot(&placed.to), shot_before);
            if shot_before.kind == "folder" {
                prop_assert_eq!(&snapshot(&placed.to), tree_before);
            }
        }
        let to_after = snapshot(&root.path().join("to"));
        for (path, shot) in &to_before {
            prop_assert_eq!(to_after.get(path), Some(shot));
        }
    }
}

#[test]
fn progress_counts_up_to_its_totals() {
    let root = scratch();
    lay_out(root.path(), &every_kind());
    fs::create_dir(root.path().join("to")).unwrap_or_else(|error| panic!("{}", said(&error)));
    let calls = Cell::new(0);
    let mut last = Progress::default();
    let outcome = operation::copy(
        &[root.path().join("tree")],
        &root.path().join("to"),
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &running(),
        &mut |progress| {
            calls.set(calls.get() + 1);
            assert!(progress.items <= progress.total_items);
            assert!(progress.bytes <= progress.total_bytes);
            last = *progress;
        },
    );
    assert!(outcome.is_ok());
    assert!(calls.get() > 10);
    assert_eq!(last.items, last.total_items);
    // A read-only folder's copy is read-only too, and removable by its
    // owner only once made writable again.
    let copy = root.path().join("to/tree/inner/deeper");
    assert_eq!(
        fs::metadata(&copy)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .ok(),
        Some(0o555)
    );
}

#[test]
fn an_error_s_words_are_filled_with_their_subject() {
    let subject = Subject {
        item: "old.txt",
        name: "new.txt",
        folder: "Documents",
    };
    let io = |errno: i32| std::io::Error::from_raw_os_error(errno);
    let x = || PathBuf::from("/x");
    let write = |errno| Error::Write {
        path: x(),
        source: io(errno),
    };
    let unnamed = || Error::Name {
        name: "a/b".to_owned(),
    };
    let system = io(5).to_string();
    let cases = [
        (
            Error::IntoItself { path: x() },
            Operation::Copy,
            Text::of(CANNOT_COPY_INTO_ITSELF),
            Some(Text::of(DESTINATION_INSIDE_SOURCE)),
        ),
        (
            write(5),
            Operation::Copy,
            Text::of(ERROR_WHILE_COPYING),
            Some(Text::with(ERROR_COPYING_INTO, &["Documents"])),
        ),
        (
            write(17),
            Operation::Rename,
            Text::of(ITEM_COULD_NOT_BE_RENAMED),
            Some(Text::with(NAME_ALREADY_USED, &["new.txt"])),
        ),
        (
            write(2),
            Operation::Rename,
            Text::of(ITEM_COULD_NOT_BE_RENAMED),
            Some(Text::with(NO_SUCH_ITEM, &["old.txt"])),
        ),
        (
            write(5),
            Operation::Rename,
            Text::of(ITEM_COULD_NOT_BE_RENAMED),
            Some(Text::with(
                COULD_NOT_RENAME,
                &["old.txt", "new.txt", &system],
            )),
        ),
        (
            unnamed(),
            Operation::Rename,
            Text::of(ITEM_COULD_NOT_BE_RENAMED),
            Some(Text::with(NAME_NOT_VALID, &["new.txt"])),
        ),
        (
            write(17),
            Operation::CreateFolder,
            Text::with(ERROR_WHILE_CREATING_DIRECTORY, &["new.txt"]),
            Some(Text::with(ERROR_CREATING_DIRECTORY, &["Documents"])),
        ),
        (
            Error::Remove {
                path: x(),
                source: io(5),
            },
            Operation::Delete,
            Text::of(ERROR_WHILE_DELETING),
            Some(Text::with(SYSTEM_WORDS, &[&system])),
        ),
        (
            Error::Read {
                path: x(),
                source: io(5),
            },
            Operation::Delete,
            Text::of(ERROR_WHILE_DELETING),
            Some(Text::with(SYSTEM_WORDS, &[&system])),
        ),
        (
            Error::Cancelled,
            Operation::Delete,
            Text::of(ERROR_WHILE_DELETING),
            None,
        ),
        (
            unnamed(),
            Operation::CreateFolder,
            Text::with(ERROR_WHILE_CREATING_DIRECTORY, &["new.txt"]),
            None,
        ),
    ];
    for (error, operation, heading, detail) in cases {
        assert_eq!(
            error.texts(operation, &subject),
            (heading, detail),
            "{} {operation:?}",
            said(&error)
        );
    }
}
