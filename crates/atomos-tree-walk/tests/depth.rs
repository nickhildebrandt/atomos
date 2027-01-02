// SPDX-License-Identifier: Apache-2.0

//! A tree deeper than the descriptors a process may hold, walked whole:
//! each reading thread's descent keeps [`KEPT`] directories at most on its
//! way down and opens the deeper ones name by name from the deepest kept,
//! two descriptors more at most, whatever the depth. A program of its own,
//! as it lowers its process's limit of descriptors, which every test beside
//! it would share.

use std::fs;
use std::ops::ControlFlow;
use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_syscall::fs::KEPT;
use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_tree_walk::{Root, entries, walk};

/// The directories of the tree, one in each: far more than the descriptors
/// the walk may hold.
const DEPTH: usize = 400;

/// The threads of the walk that reads by threads.
const THREADS: usize = 4;

/// The descriptors the walk may open beside those the process holds: each
/// reading thread's kept directories, the two beyond them and the one it
/// reads, and the caller's own -- far fewer than the tree's depth.
const DESCRIPTORS: usize = (KEPT + 3) * (THREADS + 1);

const _: () = assert!(DEPTH > DESCRIPTORS, "the tree deeper than the bound");

/// Verifies: R18.2. Technique: boundary. Oracle: invariant.
///
/// A walk's descriptors are bounded whatever the depth: a tree deeper than
/// the descriptors its process may open is walked whole, by the caller's
/// thread alone and by four. Inputs: boundary -- a chain of 400 directories
/// with a file at its end, walked with the limit of descriptors
/// (`RLIMIT_NOFILE`) 175 above the lowest free one, `(KEPT + 3)` for each
/// reading thread and the caller. Judged by: every directory and the file
/// seen once, and the walk ended of itself.
#[test]
fn a_tree_deeper_than_the_descriptors_a_process_may_hold_is_walked_whole() {
    let tree = tempfile::tempdir().expect("a tree");
    let deepest = vec!["d"; DEPTH].join("/");
    fs::create_dir_all(tree.path().join(&deepest)).expect("a deep tree");
    fs::write(tree.path().join(&deepest).join("file"), b"").expect("a file");
    let root =
        Root::new(OwnedFd::from(fs::File::open(tree.path()).expect("opened"))).expect("a root");
    let before = getrlimit(Resource::Nofile).expect("the limit");
    let lowest = fs::File::open(tree.path()).expect("a probe").as_raw_fd();
    let lowered = Rlimit {
        current: Some(
            u64::try_from(lowest).expect("a descriptor's number")
                + u64::try_from(DESCRIPTORS).expect("a count"),
        ),
        ..before
    };
    setrlimit(Resource::Nofile, lowered).expect("lowered");
    let walked: Vec<(usize, bool)> = [0, THREADS]
        .into_iter()
        .map(|threads| {
            let mut seen = 0_usize;
            let ended = walk(
                threads,
                Vec::new(),
                || root.descent(),
                |descent, path: &Vec<u8>| {
                    descent
                        .opened(path)
                        .map_err(Unreadable::from)
                        .and_then(|directory| entries(&directory))
                },
                |path, read| {
                    let mut next = Vec::new();
                    for entry in read.unwrap_or_default() {
                        seen += 1;
                        if entry.is_directory() {
                            let mut inner = path.clone();
                            if !inner.is_empty() {
                                inner.push(b'/');
                            }
                            inner.extend_from_slice(&entry.name);
                            next.push(inner);
                        }
                    }
                    ControlFlow::Continue(next)
                },
            );
            (seen, ended.is_continue())
        })
        .collect();
    // The limit is restored before anything is asserted, so that the end of
    // the program -- a coverage run writes its counts then -- opens what it
    // needs.
    setrlimit(Resource::Nofile, before).expect("restored");
    assert_eq!(walked, [(DEPTH + 1, true), (DEPTH + 1, true)]);
}
