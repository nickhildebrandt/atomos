// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it: an argument refused with status 2,
//! and a start without the socket systemd hands it ended with status 1 --
//! each said on its standard error, which is the journal's.

use atomos_testkit::run::Run;

/// The program run with `arguments` and no socket handed: its status and
/// what it said.
fn started(arguments: &[&str]) -> (Option<i32>, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-forecasts"))
        .args(arguments)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("CACHE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn an_argument_is_refused() {
    assert_eq!(
        started(&["--base", "https://example.net"]),
        (
            Some(2),
            "<3>atomos-forecasts: it takes no argument but --version, and was given --base \
             https://example.net\n"
                .to_owned()
        )
    );
}

#[test]
fn a_start_without_its_socket_ends_at_once() {
    assert_eq!(
        started(&[]),
        (
            Some(1),
            "<3>atomos-forecasts: it is started by its socket alone, and systemd handed it none\n"
                .to_owned()
        )
    );
}
