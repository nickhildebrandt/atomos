// SPDX-License-Identifier: Apache-2.0

//! What `atomos-secret-service` says to its arguments: to `--version`,
//! `--help` and a word it does not know what its tree says; and to none,
//! in a session that names no runtime directory or no bus, why it ends.

use atomos_journal::message::Message;
use atomos_journal::message::secret_service::SECRET_SERVICE_NOT_STARTED;
use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-secret-service");

/// Whether `stderr`, what the program wrote where no journal listens, is
/// one entry of `message` at error: the message's name on the stream, as
/// a person or a test reads it (decision 0256).
fn said_once_at_error(stderr: &[u8], message: &Message) -> bool {
    let said = String::from_utf8_lossy(stderr);
    said.lines().count() == 1 && said.starts_with(&format!("<3>[{}] ", message.name))
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_secret_service::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal said in the journal at
/// error with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            std::path::Path::new(PROGRAM),
            &atomos_secret_service::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_session_that_names_no_runtime_directory_or_no_bus_is_said_and_left() {
    let out = Run::new(PROGRAM)
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        said_once_at_error(&out.stderr, &SECRET_SERVICE_NOT_STARTED)
            && String::from_utf8_lossy(&out.stderr).contains("XDG_RUNTIME_DIR"),
        "{out:?}"
    );

    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the runtime directory is where the program's sockets would be.
    let directory = atomos_testkit::shallow::directory("secret-service")
        .expect("a directory of the test's own");
    let out = Run::new(PROGRAM)
        .env("XDG_RUNTIME_DIR", directory.path().join("run"))
        .env("XDG_DATA_HOME", directory.path().join("data"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        said_once_at_error(&out.stderr, &SECRET_SERVICE_NOT_STARTED)
            && String::from_utf8_lossy(&out.stderr).contains("unix:path=/nonexistent"),
        "{out:?}"
    );
}
