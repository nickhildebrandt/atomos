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
    // its bus's scope, a person's bus with the person's user ID (roadmap
    // M22.37; decision 0228, amended 2026-12-26). Technique: partition over the ways
    // it is started. Oracle: sysexits(3)'s EX_USAGE; sd_listen_fds(3).
    let usage = "usage: atomos-bus-launch system [--monitored] | session <user ID> [--monitored]";
    for (arguments, said) in [
        (&["user"][..], usage),
        (&[][..], usage),
        (&["session"][..], usage),
        (
            &["system"][..],
            "systemd handed no socket or more than one; a bus listens on exactly one",
        ),
        (
            &["session", "1000"][..],
            "systemd handed no socket or more than one; a bus listens on exactly one",
        ),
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

#[test]
fn the_launcher_says_its_version_and_the_commit_it_was_built_from() {
    // Requirement: every program names its exact version and commit
    // (decision 0068). Technique: one run of the built program. Oracle: the
    // decision's line, as `atomos_version::Identity` writes it for the name.
    let output = Run::new(LAUNCHER)
        .args(["--version"])
        .output()
        .expect("the launcher ran");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-bus-launch"))
    );
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}
