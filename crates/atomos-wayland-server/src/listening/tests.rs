// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The listening socket: held by its lock, a stale one replaced, both files
//! gone with it.

#![cfg(test)]

use std::os::unix::net::{UnixListener, UnixStream};

use super::{ListeningSocket, Unheld};

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_name_is_held_by_one_server_and_free_again_once_it_ends() {
    let directory = atomos_testkit::shallow::directory("wayland-listening")
        .expect("a directory of the test's own");
    let path = directory.path().join("wayland-1");
    let socket = ListeningSocket::bind(&path).expect("bound");
    assert!(path.exists());
    assert!(directory.path().join("wayland-1.lock").exists());
    assert!(matches!(
        ListeningSocket::bind(&path),
        Err(Unheld::Taken(_))
    ));
    assert_eq!(
        socket
            .listener()
            .accept()
            .map(|_| ())
            .map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock)
    );
    let _client = UnixStream::connect(&path).expect("connected");
    assert!(socket.listener().accept().is_ok());
    drop(socket);
    assert!(!path.exists());
    assert!(!directory.path().join("wayland-1.lock").exists());
    let again = ListeningSocket::bind(&path).expect("bound again");
    drop(again);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_socket_left_by_a_server_that_ended_is_replaced() {
    let directory = atomos_testkit::shallow::directory("wayland-listening")
        .expect("a directory of the test's own");
    let path = directory.path().join("wayland-2");
    // Bound and forgotten: its file stays, no lock holds it.
    drop(UnixListener::bind(&path).expect("bound"));
    assert!(path.exists());
    let socket = ListeningSocket::bind(&path).expect("bound over it");
    let _client = UnixStream::connect(&path).expect("connected");
    assert!(socket.listener().accept().is_ok());
}

/// Verifies: R22.32. Technique: equivalence. Oracle: reference (libwayland's
/// `wl_socket_lock` appends `.lock` to the whole name).
#[test]
fn two_names_that_differ_in_their_extension_are_held_by_two_locks() {
    let directory = atomos_testkit::shallow::directory("wayland-listening")
        .expect("a directory of the test's own");
    let first = ListeningSocket::bind(&directory.path().join("wayland.a")).expect("bound");
    let second = ListeningSocket::bind(&directory.path().join("wayland.b")).expect("bound too");
    assert!(directory.path().join("wayland.a.lock").exists());
    assert!(directory.path().join("wayland.b.lock").exists());
    drop((first, second));
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_directory_not_there_is_said_unwritable() {
    let directory = atomos_testkit::shallow::directory("wayland-listening")
        .expect("a directory of the test's own");
    let path = directory.path().join("gone").join("wayland-3");
    assert!(matches!(
        ListeningSocket::bind(&path),
        Err(Unheld::Unwritable(_))
    ));
    // A directory where the socket would be is no socket to remove.
    let taken = directory.path().join("wayland-4");
    std::fs::create_dir(&taken).expect("a directory");
    assert!(matches!(
        ListeningSocket::bind(&taken),
        Err(Unheld::Taken(_))
    ));
}
