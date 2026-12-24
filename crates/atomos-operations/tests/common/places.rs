// SPDX-License-Identifier: Apache-2.0

//! Where a test works: a directory of its own, and the folders it hands
//! over as an app does.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_syscall::fs::{Mode, OFlags};
use tempfile::TempDir;

/// A directory of the test's own (§5d rule 31).
pub(crate) fn directory() -> TempDir {
    tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory")
}

/// `path` opened as an app hands a folder over: for reading.
pub(crate) fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(File::open(path).expect("opened"))
}

/// The proof an app hands that it may write beneath `folder`: an unnamed
/// file made there, open for writing (`O_TMPFILE`).
pub(crate) fn proof(folder: &OwnedFd) -> OwnedFd {
    atomos_syscall::fs::openat(
        folder,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .expect("an unnamed file")
}

/// The destination at `path` as an app hands it over: the folder, for
/// reading, and the proof that it may write there.
pub(crate) fn proven(path: &Path) -> Vec<OwnedFd> {
    let folder = opened(path);
    let proof = proof(&folder);
    vec![folder, proof]
}
