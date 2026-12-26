// SPDX-License-Identifier: Apache-2.0

//! What `atomos-secret-service --version` says: the one line every atomos
//! program says, through `atomos_version::Identity` (decision 0068) -- and
//! what it says of an argument it does not take.

use atomos_journal::message::Message;
use atomos_journal::message::secret_service::{
    SECRET_SERVICE_ARGUMENTS_REFUSED, SECRET_SERVICE_NOT_STARTED,
};
use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-secret-service");

/// Whether `stderr`, what the program wrote where no journal listens, is
/// one entry of `message` at error: the message's name on the stream, as
/// a person or a test reads it (decision 0256).
fn said_once_at_error(stderr: &[u8], message: &Message) -> bool {
    let said = String::from_utf8_lossy(stderr);
    said.lines().count() == 1 && said.starts_with(&format!("<3>[{}] ", message.name))
}

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-secret-service")
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn an_argument_the_program_does_not_take_is_refused() {
    let out = Run::new(PROGRAM)
        .args(["--serve"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        said_once_at_error(&out.stderr, &SECRET_SERVICE_ARGUMENTS_REFUSED)
            && String::from_utf8_lossy(&out.stderr).contains("--serve"),
        "{out:?}"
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

    let directory = tempfile::tempdir().expect("a directory");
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
