// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it: an argument refused with status 2,
//! and a start without the socket systemd hands it ended with status 1 --
//! each said on its standard error, which is the journal's, as an error of
//! the message a refused start is.

use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;
use atomos_testkit::run::Run;

/// The program run with `arguments` and no socket handed: its status and
/// the text of the one entry it said, an error of
/// [`FORECASTS_SERVICE_NOT_STARTED`].
fn started(arguments: &[&str]) -> (Option<i32>, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-forecasts"))
        .args(arguments)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("CACHE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let said = String::from_utf8_lossy(&out.stderr);
    let text = said
        .strip_prefix(&format!("<3>[{}] ", FORECASTS_SERVICE_NOT_STARTED.name))
        .and_then(|text| text.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("one error of the start: {said}"));
    assert!(!text.contains('\n'), "{said}");
    (out.status.code(), text.to_owned())
}

#[test]
fn an_argument_is_refused() {
    let (status, text) = started(&["--base", "https://example.net"]);
    assert_eq!(status, Some(2));
    // The entry names what it was given.
    assert!(text.ends_with(" --base https://example.net"), "{text}");
}

#[test]
fn a_start_without_its_socket_ends_at_once() {
    assert_eq!(started(&[]).0, Some(1));
}
