// SPDX-License-Identifier: Apache-2.0

//! What the feed's integration tests share: a file opened as the home a
//! session passes, the user the tests run as, and the service on a socket
//! of the test's own.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use atomos_mounts::Mount;
use atomos_search_feed::Error;
use atomos_search_feed::service::{Scope, serve};

/// The file or directory at `path`, opened for reading.
pub(crate) fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the file"))
}

/// The user the tests run as.
pub(crate) fn me() -> u32 {
    atomos_syscall::process::geteuid().as_raw()
}

/// The feed's service on the socket `feed` in `directory`, serving one
/// connection with the table `mounts` on a thread of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
pub(crate) fn service(
    directory: &Path,
    mounts: Result<Vec<Mount>, atomos_mounts::Error>,
) -> (PathBuf, JoinHandle<Result<(), Error>>) {
    let path = directory.join("feed");
    let listener = UnixListener::bind(&path).expect("listening");
    let served = std::thread::spawn(move || {
        let (connection, _) = UnixListener::accept(&listener).expect("a connection");
        serve(connection, move || mounts, Scope::Directory)
    });
    (path, served)
}
