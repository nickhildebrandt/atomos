// SPDX-License-Identifier: Apache-2.0

//! What `atomos-secret-service --version` says: the one line every atomos
//! program says, through `atomos_version::Identity` (decision 0068) -- and
//! what it says of an argument it does not take.

use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-secret-service");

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
        String::from_utf8_lossy(&out.stderr).contains("it takes no argument but --version"),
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
        String::from_utf8_lossy(&out.stderr).contains("the session names no runtime directory"),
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
        String::from_utf8_lossy(&out.stderr).contains("could not be reached"),
        "{out:?}"
    );
}
