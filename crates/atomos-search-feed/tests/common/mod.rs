// SPDX-License-Identifier: Apache-2.0

//! What the feed's integration tests share: a file opened as the home a
//! session passes, the user the tests run as, the service on a socket of
//! the test's own, and a service of the test's own that answers as it is
//! told.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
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
pub(crate) fn service(
    directory: &Path,
    mounts: Result<Vec<Mount>, atomos_mounts::Error>,
) -> (PathBuf, JoinHandle<Result<(), Error>>) {
    let path = directory.join("feed");
    let listener = UnixListener::bind(&path).expect("listening");
    let served = std::thread::spawn(move || {
        let (connection, _) = listener.accept().expect("a connection");
        serve(connection, move || mounts, Scope::Directory)
    });
    (path, served)
}

/// A service of the test's own on the socket `feed` in `directory`: it
/// reads the call up to its NUL -- the descriptors beside it closed
/// unread -- answers `answer`, and then does what `then` does with the
/// connection.
pub(crate) fn answering(
    directory: &Path,
    answer: Vec<u8>,
    then: impl FnOnce(UnixStream) + Send + 'static,
) -> (PathBuf, JoinHandle<()>) {
    let path = directory.join("feed");
    let listener = UnixListener::bind(&path).expect("listening");
    let answering = std::thread::spawn(move || {
        let (mut connection, _) = listener.accept().expect("a connection");
        let mut byte = [1_u8; 1];
        while byte != [0] {
            connection.read_exact(&mut byte).expect("the call");
        }
        connection.write_all(&answer).expect("answered");
        then(connection);
    });
    (path, answering)
}
