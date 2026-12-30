// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it: an argument refused with status 2,
//! a start without the socket systemd hands it as its standard input, and
//! one with its socket but no state directory, each ended with status 1 --
//! each said on its standard error, which is the journal's, as an error of
//! the message a refused start is.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::process::Output;

use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;
use atomos_testkit::run::Run;

/// The program run with `arguments` and no socket handed: its status and
/// the text of the one entry it said, an error of
/// [`FORECASTS_SERVICE_NOT_STARTED`].
fn started(arguments: &[&str]) -> (Option<i32>, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-forecasts"))
        .args(arguments)
        .env_remove("STATE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (out.status.code(), the_one_error(&out))
}

/// The text of the one entry the program said as it ended, an error of
/// [`FORECASTS_SERVICE_NOT_STARTED`], and nothing on its standard output.
fn the_one_error(out: &Output) -> String {
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let said = String::from_utf8_lossy(&out.stderr);
    let text = said
        .strip_prefix(&format!("<3>[{}] ", FORECASTS_SERVICE_NOT_STARTED.name))
        .and_then(|text| text.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("one error of the start: {said}"));
    assert!(!text.contains('\n'), "{said}");
    text.to_owned()
}

#[test]
fn an_argument_is_refused() {
    let (status, text) = started(&["--base", "https://example.net"]);
    assert_eq!(status, Some(2));
    // The entry names what it was given.
    assert!(text.ends_with(" --base https://example.net"), "{text}");
}

/// Requirement: a start that was not its socket's says so and serves
/// nothing (CONTRIBUTING §6a). Technique: the one case outside systemd, a
/// standard input of no socket. Oracle: socket(7), `ENOTSOCK` for a
/// descriptor of no socket.
#[test]
fn a_start_without_its_socket_says_so_and_ends_at_once() {
    let (status, text) = started(&[]);
    assert_eq!(status, Some(1));
    assert_eq!(
        text,
        "it is started by its socket alone, handed as its standard input, and that is no \
         socket of its: Socket operation on non-socket (os error 88)"
    );
}

/// Requirement: decision 0206 point 2 as amended -- what the service keeps
/// is in the state directory systemd names it, and a start that was handed
/// its socket but named no directory says so and serves nothing
/// (CONTRIBUTING section 6a). Technique: the socket handed as systemd hands
/// it, a listening Unix socket as the standard input, with no directory
/// named. Oracle: systemd.exec(5) -- `StateDirectory=` names the directory
/// in `$STATE_DIRECTORY`.
#[test]
fn a_start_with_its_socket_and_no_state_directory_says_so_and_ends_at_once() {
    let at = atomos_testkit::shallow::directory("forecasts").expect("a directory");
    let listener = UnixListener::bind(at.path().join("s")).expect("bound");
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-forecasts"))
        .env_remove("STATE_DIRECTORY")
        .stdin_handed(OwnedFd::from(listener))
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        the_one_error(&out),
        "it keeps its forecasts in the state directory systemd names, and systemd named none \
         (STATE_DIRECTORY)"
    );
}
