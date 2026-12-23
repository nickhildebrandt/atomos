// SPDX-License-Identifier: Apache-2.0

//! The launcher's program as its unit starts it: its arguments and the
//! socket systemd hands it, whatever the host has installed. Its work with
//! a broker -- the socket taken by systemd's protocol
//! (`systemd-socket-activate`), a broker started, one that is not there --
//! is held by `atomos-bus`'s `tests/program.rs`, which runs the same work
//! with the broker the tests built.

use atomos_testkit::run::Run;

/// The launcher's program.
const LAUNCHER: &str = env!("CARGO_BIN_EXE_atomos-bus-launch");

#[test]
fn a_launcher_started_wrongly_ends_at_once_and_says_why() {
    // Requirement: the launcher is started by its unit for its socket, with
    // its bus's scope (roadmap M22.37). Technique: partition over the ways
    // it is started. Oracle: sysexits(3)'s EX_USAGE; sd_listen_fds(3).
    for (arguments, said) in [
        (
            &["user"][..],
            "usage: atomos-bus-launch system|session [--monitored]",
        ),
        (
            &[][..],
            "usage: atomos-bus-launch system|session [--monitored]",
        ),
        (&["system"][..], "LISTEN_PID or LISTEN_FDS is not set"),
    ] {
        let output = Run::new(LAUNCHER)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .args(arguments)
            .output()
            .expect("the launcher ran");
        let text = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(64), "{arguments:?}: {text}");
        assert!(text.contains(said), "{arguments:?}: {text}");
    }
}
