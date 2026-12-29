// SPDX-License-Identifier: Apache-2.0

//! The socket systemd hands the program: a hand-over that cannot be taken
//! said, and the program ended as one started without its socket.
//!
//! The taking itself -- `LISTEN_PID`, `LISTEN_FDS`, the process's one
//! thread, and the one socket of what was taken
//! (`atomos_syscall::io::Inherited::one_listening`) -- is atomos-syscall's,
//! held by its own tests.

use atomos_testkit::run::Run;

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
        "<3>[forecasts-service-not-started] what systemd handed it could not be taken: descriptor 3 is not \
         open\n<3>[forecasts-service-not-started] it is started by its socket alone, and systemd handed it none\n"
    );
}
