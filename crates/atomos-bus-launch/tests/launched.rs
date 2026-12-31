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

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_bus::launcher::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal said in the journal at
/// error with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered_at(
            std::path::Path::new(LAUNCHER),
            &atomos_bus::launcher::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-ARG-15. Technique: partition over the ways it is started
/// wrongly -- a bus it does not know, none, a session of no person or
/// of a user ID that is none, no socket. Oracle:
/// specification (GNU's refusal with the usage status; `sd_listen_fds(3)`,
/// sysexits(3)'s `EX_USAGE` for a launcher systemd handed no socket).
#[test]
fn a_launcher_started_wrongly_ends_at_once_and_says_why() {
    for (arguments, status, said) in [
        (&["user"][..], 2, "unknown command 'user'"),
        (&[][..], 2, "missing command"),
        (&["session"][..], 2, "missing"),
        (&["session", "+1000"][..], 2, "'+1000'"),
        (
            &["system"][..],
            atomos_bus::launcher::UNHANDED,
            "systemd handed no socket or more than one; a bus listens on exactly one",
        ),
        (
            &["session", "1000"][..],
            atomos_bus::launcher::UNHANDED,
            "systemd handed no socket or more than one; a bus listens on exactly one",
        ),
    ] {
        let output = Run::new(LAUNCHER)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            // Said on standard error, not in the journal the test runs under.
            .env_remove("JOURNAL_STREAM")
            .args(arguments)
            .output()
            .expect("the launcher ran");
        let text = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(i32::from(status)),
            "{arguments:?}: {text}"
        );
        assert!(text.contains(said), "{arguments:?}: {text}");
    }
}
