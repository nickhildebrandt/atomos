// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it: a start without the socket systemd
//! hands it ended with status 1, said on its standard error, which is the
//! journal's, as an error of the message a refused start is. Its words are
//! its tree's (`tests/version.rs`).

use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;
use atomos_testkit::run::Run;

/// Verifies: REQ-ARG-15. Technique: partition (no word, so the start goes
/// to its work, and no socket handed). Oracle: specification (decision
/// 0206: the service is started by its socket alone; without it, it says
/// so at the journal's error level, one entry of
/// [`FORECASTS_SERVICE_NOT_STARTED`], and ends with 1).
#[test]
fn a_start_without_its_socket_ends_at_once() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-forecasts"))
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
    assert_eq!(out.status.code(), Some(1));
}
