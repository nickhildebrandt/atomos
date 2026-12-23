// SPDX-License-Identifier: Apache-2.0

//! The generator as systemd runs it: three directories, the first of which
//! it writes into on a boot on trial alone; anything else lays nothing,
//! says why at the journal's error level and exits 1.

use atomos_testkit::run::Run;

/// The generator run with `arguments`.
fn run(arguments: &[&std::ffi::OsStr]) -> std::process::Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-trial-generator"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn arguments_that_are_not_three_directories_lay_nothing_and_are_said() {
    for arguments in [&[][..], &["a", "b"][..], &["a", "b", "c", "d"][..]] {
        let arguments: Vec<&std::ffi::OsStr> = arguments.iter().map(std::ffi::OsStr::new).collect();
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        // Into the kernel's log where it may write it, which a test's
        // process may not: on its standard error then.
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.is_empty()
                || said.starts_with("<3>atomos-trial-generator: it is systemd's generator"),
            "{said}"
        );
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
