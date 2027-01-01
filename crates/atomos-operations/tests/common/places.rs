// SPDX-License-Identifier: Apache-2.0

//! Where a test works: a directory of its own, and the folders it hands
//! over as an app does.

use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;

use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::landlock::{self, AccessFs, AccessNet, Handled, Scope};
use atomos_syscall_process::Errno;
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

/// The file proof an app hands that it may do with files beneath
/// `folder` what a copy does ([`atomos_operations::proof::made`]).
pub(crate) fn proof(folder: &OwnedFd) -> OwnedFd {
    atomos_operations::proof::made(folder.as_fd())
        .expect("the proofs")
        .remove(0)
}

/// The destination at `path` as an app hands it over: the folder, for
/// reading, and the proofs of what it may do there, one of each kind.
pub(crate) fn proven(path: &Path) -> Vec<OwnedFd> {
    let folder = opened(path);
    let proofs = atomos_operations::proof::made(folder.as_fd()).expect("the proofs");
    std::iter::once(folder).chain(proofs).collect()
}

/// The destination at `path` as an app hands it over whose own Landlock
/// domain grants it `allowed` beneath that folder and nothing else: the
/// folder and the proofs it can make, each opened by a thread that
/// confined itself so, as such an app's process opens them; what the
/// kernel answered where it could not open the folder to read or make a
/// file proof there.
pub(crate) fn proven_by(path: &Path, allowed: AccessFs) -> Result<Vec<OwnedFd>, Errno> {
    let folder = atomos_syscall::fs::open(path, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?;
    let path = path.to_owned();
    std::thread::spawn(move || {
        // A thread's own no_new_privs and domain: the test's other threads
        // are as they were.
        atomos_syscall::thread::set_no_new_privs(true)?;
        let ruleset = landlock::landlock_create_ruleset(Handled {
            fs: AccessFs::all(),
            net: AccessNet::empty(),
            scoped: Scope::empty(),
        })?;
        if !allowed.is_empty() {
            landlock::landlock_add_path_beneath(&ruleset, allowed, &folder)?;
        }
        landlock::landlock_restrict_self(&ruleset)?;
        let opened = atomos_syscall::fs::open(
            path.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        let proofs = atomos_operations::proof::made(opened.as_fd())?;
        Ok(std::iter::once(opened).chain(proofs).collect())
    })
    .join()
    .expect("the confined thread ended")
}
