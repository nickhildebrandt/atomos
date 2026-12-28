// SPDX-License-Identifier: Apache-2.0

//! The daemon's own run, `atomos-testd verify [CLAIMS]`, off a machine: a
//! claims file it cannot read is said and fails, and one with no claims is
//! answered by a summary of nothing -- with no prober's world handed to
//! it, no breaking run asked for and no line to whoever runs the machine,
//! it ends there.

use atomos_testkit::run::Run;

#[test]
fn claims_it_cannot_read_are_said_and_the_run_fails() {
    // Those it is told, and with none told the build's, which a machine
    // that is no test image's -- this one -- does not have.
    for (arguments, path) in [
        (
            &["verify", "/nonexistent/expectations"][..],
            "/nonexistent/expectations",
        ),
        (&["verify"], "/usr/lib/atomos/expectations"),
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("TESTD nothing {path} could not be read\n")
        );
    }
}

#[test]
fn no_claims_are_answered_by_a_summary_of_nothing_and_the_run_holds() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-daemon-")
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let claims = temporary.path().join("expectations");
    std::fs::write(&claims, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args([std::ffi::OsStr::new("verify"), claims.as_os_str()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.lines()
            .any(|line| line == "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt"),
        "{said}"
    );
    assert!(
        said.lines().all(|line| !line.starts_with("TESTD failed")),
        "{said}"
    );
}
