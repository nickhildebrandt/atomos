// SPDX-License-Identifier: Apache-2.0

//! The socket systemd hands the program: the one of what
//! `atomos_syscall::io::take_inherited` took, and none of another count;
//! and a hand-over that cannot be taken said, and the program ended as one
//! started without its socket.
//!
//! The taking itself -- `LISTEN_PID`, `LISTEN_FDS`, the process's one
//! thread -- is atomos-syscall's, held by its tests of a process of its
//! own.

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixListener;

use atomos_forecasts::program::handed;
use atomos_testkit::run::Run;

/// A listening socket of the test's own, as systemd hands one: named.
fn listening(directory: &std::path::Path, name: &str) -> (String, OwnedFd) {
    let listener = UnixListener::bind(directory.join(name)).expect("bound");
    (name.to_owned(), OwnedFd::from(listener))
}

/// Technique: boundary (none, one and two descriptors handed); oracle: the
/// unit file's one socket -- the program serves on exactly one, and a
/// hand-over of another count is none.
#[test]
fn the_one_socket_handed_is_taken_and_no_other_count() {
    let directory = tempfile::tempdir().expect("a directory");
    assert!(handed(Vec::new()).is_none());
    let one = listening(directory.path(), "one");
    let number = one.1.as_raw_fd();
    let taken = handed(vec![one]).expect("taken");
    assert_eq!(taken.as_raw_fd(), number);
    let two = vec![
        listening(directory.path(), "first"),
        listening(directory.path(), "second"),
    ];
    assert!(handed(two).is_none());
}

/// Technique: partition (a count systemd's protocol cannot have handed: one
/// descriptor named, none open at 3); oracle: `sd_listen_fds(3)` and
/// CONTRIBUTING §6a -- what cannot be taken is said, never passed over.
#[test]
fn a_hand_over_that_cannot_be_taken_is_said_and_ends_the_program() {
    // The shell sets `LISTEN_PID` to its own ID and is the program then,
    // as systemd sets it in the process it starts.
    let out = Run::new("sh")
        .args([
            "-c",
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"",
            env!("CARGO_BIN_EXE_atomos-forecasts"),
        ])
        .env("LISTEN_FDS", "1")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-forecasts: what systemd handed it could not be taken: descriptor 3 is not open\n\
         <3>atomos-forecasts: it is started by its socket alone, and systemd handed it none\n"
    );
}
