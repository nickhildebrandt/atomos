// SPDX-License-Identifier: Apache-2.0

//! The generator as systemd runs it: three directories, the first of which
//! it writes into on a boot on trial alone; a command line its tree
//! refuses lays nothing, is said in GNU's words at the journal's error
//! level where it says what it did, and ends it with the usage status.

use atomos_testkit::run::Run;

/// The generator run with `arguments`.
fn run(arguments: &[&std::ffi::OsStr]) -> std::process::Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-trial-generator"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-ARG-15. Technique: partition, boundary -- no directory,
/// one, two, four, and a word it does not know. Oracle: specification
/// (systemd.generator(7): the three directories systemd hands; GNU's two
/// lines of refusal, each said at error where the generator says what it
/// did, and the usage status, before anything is laid).
#[test]
fn a_command_line_of_other_than_three_directories_lays_nothing_and_is_refused() {
    let program = env!("CARGO_BIN_EXE_atomos-trial-generator");
    for (arguments, refusal) in [
        (&[][..], "missing normal-dir operand"),
        (&["a"][..], "missing early-dir operand"),
        (&["a", "b"][..], "missing late-dir operand"),
        (&["a", "b", "c", "d"][..], "extra operand 'd'"),
        (
            &["--atomos-no-such-option"][..],
            "unrecognized option '--atomos-no-such-option'",
        ),
    ] {
        let arguments: Vec<&std::ffi::OsStr> = arguments.iter().map(std::ffi::OsStr::new).collect();
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        // Into the kernel's log where the test's process may write it --
        // root's, so nothing on standard error -- and on standard error
        // where it may not, as a user's: which of the two the test is
        // started as is not the test's to choose.
        let said = String::from_utf8_lossy(&output.stderr);
        let refused = format!(
            "<3>atomos-trial-generator: {program}: {refusal}\n<3>atomos-trial-generator: Try \
             '{program} --help' for more information.\n"
        );
        assert!(said.is_empty() || said == refused, "{said}");
    }
}

#[test]
fn three_directories_are_taken_and_only_the_first_is_ever_written() {
    // The machine the test runs on is no atomos image: whatever its boot,
    // the early and the late directory stay empty, and the run ends 0
    // where its boot lays nothing, or names the file it lacks.
    let at = tempfile::tempdir().expect("a directory");
    let [normal, early, late] = ["normal", "early", "late"].map(|name| at.path().join(name));
    for directory in [&normal, &early, &late] {
        std::fs::create_dir(directory).expect("made");
    }
    let output = run(&[normal.as_os_str(), early.as_os_str(), late.as_os_str()]);
    for directory in [&early, &late] {
        assert_eq!(
            std::fs::read_dir(directory).expect("read").count(),
            0,
            "{output:?}"
        );
    }
    let said = String::from_utf8_lossy(&output.stderr);
    match output.status.code() {
        Some(0) => assert_eq!(std::fs::read_dir(&normal).expect("read").count(), 0),
        Some(1) => assert!(said.contains("on-trial.conf"), "{said}"),
        other => panic!("{other:?}: {said}"),
    }
}
