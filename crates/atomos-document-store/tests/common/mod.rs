// SPDX-License-Identifier: Apache-2.0

//! What the store's integration tests share (§5d rule 30): the namespaces
//! each test binary enters before its first thread, as the store's
//! program does, and a person's places.
//!
//! Every test binary here runs its tests on its main thread, in a user
//! namespace where it is the person and a mount namespace of its own,
//! entered by [`atomos_document_store::mount::enter`] itself: there it may
//! mount the store's views, and attaches them as an app's sandbox helper
//! attaches one in the app's view. Nothing it mounts reaches the machine.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod served;

use std::path::{Path, PathBuf};

/// The person: this process's user and group.
pub(crate) fn person() -> (u32, u32) {
    (
        atomos_syscall::process::getuid().as_raw(),
        atomos_syscall::process::getgid().as_raw(),
    )
}

/// The test binary's namespaces entered, before any thread: why not,
/// where they could not be.
pub(crate) fn entered() -> Result<(), String> {
    let (uid, gid) = person();
    atomos_document_store::mount::enter(uid, gid).map_err(|error| atomos_error::said(&error))
}

/// A directory of the test's own, under `CARGO_TARGET_TMPDIR` (§5d rule
/// 31).
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// A directory of processes, under `home`, that says this test's own
/// process -- every client the test connects -- runs in its person's
/// manager in `group`, below `user@<uid>.service`: the caller told as the
/// test says. Written again, it tells the next call so.
pub(crate) fn running_in(home: &Path, group: &str) -> PathBuf {
    let (uid, _) = person();
    let processes = home.join("processes");
    let process = processes.join(std::process::id().to_string());
    std::fs::create_dir_all(&process).expect("made");
    std::fs::write(
        process.join("cgroup"),
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/{group}\n"),
    )
    .expect("written");
    processes
}

/// Where the test's callers run as the host: a unit of the person's
/// session.
pub(crate) const HOST: &str = "session.slice/atomos-test.service";

/// Where the test's callers run as the app `org.example.Editor`.
pub(crate) const EDITOR: &str = "app.slice/app-org.example.Editor.service";

/// The app [`EDITOR`] runs as.
pub(crate) const EDITOR_ID: &str = "org.example.Editor";
