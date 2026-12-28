// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it: a start without the socket systemd
//! hands it ended with status 1, said on its standard error, which is the
//! journal's. Its words are its tree's (`tests/version.rs`).

use atomos_testkit::run::Run;

/// Verifies: REQ-ARG-15. Technique: partition (no word, so the start goes
/// to its work, and no socket handed). Oracle: specification (decision
/// 0206: the service is started by its socket alone; without it, it says
/// so at the journal's error level and ends with 1).
#[test]
fn a_start_without_its_socket_ends_at_once() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-forecasts"))
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("CACHE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned()
        ),
        (
            Some(1),
            "<3>atomos-forecasts: it is started by its socket alone, and systemd handed it none\n"
                .to_owned()
        )
    );
}
