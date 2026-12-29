// SPDX-License-Identifier: GPL-3.0-or-later

//! A copy and a move of many files within the descriptors a session gives
//! a process: systemd's default soft limit, 1024. A target of its own: the
//! limit is the process's, and no other test runs under it.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use atomos_files_model::conflict::Appendix;
use atomos_files_model::operation::{self, Bounds};
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

use common::tree::sure;

/// How many files: three times the limit, each item once opened.
const FILES: usize = 3000;

/// The soft limit systemd gives a session's processes.
const SESSION_LIMIT: u64 = 1024;

#[test]
fn many_files_are_copied_and_moved_within_a_session_s_descriptors() {
    let limit = sure(getrlimit(Resource::Nofile));
    let soft = limit
        .maximum
        .map_or(SESSION_LIMIT, |maximum| maximum.min(SESSION_LIMIT));
    sure(setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(soft),
            maximum: limit.maximum,
        },
    ));
    let root = atomos_testkit::directory!();
    let from = root.path().join("from");
    sure(std::fs::create_dir(&from));
    let sources: Vec<PathBuf> = (0..FILES)
        .map(|index| {
            let path = from.join(format!("{index:04}.txt"));
            sure(std::fs::write(&path, "x"));
            path
        })
        .collect();
    let copies = root.path().join("copies");
    sure(std::fs::create_dir(&copies));
    let duplicated = operation::copy(
        &sources,
        &copies,
        &Appendix::ENGLISH,
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    )
    .unwrap_or_else(|stopped| panic!("{}", common::tree::said(&stopped.error)));
    assert_eq!(duplicated.placed.len(), FILES);
    let moved_to = root.path().join("moved");
    sure(std::fs::create_dir(&moved_to));
    let moved = operation::move_to(
        &sources,
        &moved_to,
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    )
    .unwrap_or_else(|stopped| panic!("{}", common::tree::said(&stopped.error)));
    assert_eq!(moved.placed.len(), FILES);
    assert_eq!(
        std::fs::read_dir(&from).map_or(usize::MAX, Iterator::count),
        0
    );
}
