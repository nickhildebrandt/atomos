// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd load-profiles`, as a test image's unit runs it at boot
//! (roadmap M4.9): what it says on the console, with a stand-in for the
//! parser that takes every profile, and with none where the image's
//! parser is missing.

use atomos_testkit::run::Run;

/// A directory of the test's own holding one profile, `thing`.
fn with_a_profile() -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("atomos-testd-load-profiles-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    std::fs::write(directory.path().join("thing"), "profile thing {}\n").expect("written");
    directory
}

/// What the daemon said and how it ended, asked to load the profiles of
/// `directory` by `parser`.
fn loaded(directory: &std::path::Path, parser: &str) -> (Option<i32>, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args([std::ffi::OsStr::new("load-profiles"), directory.as_os_str()])
        .args([parser])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle: specification.
///
/// A parser that takes every profile -- `true(1)` stands in for it --: both
/// runs timed and said, the profile named, and the daemon ends 0.
#[test]
fn a_parser_that_takes_the_profiles_is_timed_and_the_profiles_named() {
    let directory = with_a_profile();
    let (code, said) = loaded(directory.path(), "/usr/bin/true");
    assert_eq!(code, Some(0), "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 2, "{said}");
    assert!(
        lines[0].starts_with("APPARMOR compiled 1 profiles in ") && lines[0].ends_with(" ms"),
        "{said}"
    );
    assert!(
        lines[1].starts_with("APPARMOR loaded 1 profiles in complain mode in ")
            && lines[1].ends_with(" ms: thing"),
        "{said}"
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: fault-injection. Oracle:
/// specification.
///
/// A parser that is not there, or one that refuses, fails the load, said
/// by the program asked; and so does a command without its two words.
#[test]
fn a_parser_missing_or_refusing_fails_the_load_saying_so() {
    let directory = with_a_profile();
    let (code, said) = loaded(directory.path(), "/usr/sbin/atomos-no-such-parser");
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.starts_with("APPARMOR failed: /usr/sbin/atomos-no-such-parser"),
        "{said}"
    );
    let (code, said) = loaded(directory.path(), "/usr/bin/false");
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.starts_with("APPARMOR failed: /usr/bin/false --skip-kernel-load: exit status: 1"),
        "{said}"
    );
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["load-profiles"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "APPARMOR failed: asked as `load-profiles <directory> <parser>`\n"
    );
}
