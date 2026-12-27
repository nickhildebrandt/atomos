// SPDX-License-Identifier: Apache-2.0

//! The program `atomos-sysroot` as `cargo xtask sysroot check` and the CI's
//! driver run it: its exit status and the one line it says.

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-sysroot");

#[test]
fn the_sysroot_is_said_as_its_pins_or_refused_by_one_sentence_naming_what_lays_it() {
    // Requirement: a missing or stale sysroot is said in one sentence that
    // names the command laying it, before anything compiles (zfssysroot,
    // item 3). Technique: the program run with the sysroot cargo names
    // (laid by the CI's driver), an empty one, none, and an argument.
    // Oracle: the exit status and what is said.
    let said = |ran: &std::process::Output| String::from_utf8_lossy(&ran.stderr).into_owned();
    let run = |program: Run| {
        program
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };

    let ran = run(Run::new(PROGRAM));
    assert!(ran.status.success(), "{}", said(&ran));
    assert!(
        said(&ran).contains("is every component's pin"),
        "{}",
        said(&ran)
    );

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let ran = run(Run::new(PROGRAM).env(atomos_sysroot::VARIABLE, directory.path()));
    assert_eq!(ran.status.code(), Some(1), "{}", said(&ran));
    assert!(
        said(&ran).contains("openzfs's ")
            && said(&ran).contains("`cargo xtask sysroot lay` lays it"),
        "{}",
        said(&ran)
    );

    let ran = run(Run::new(PROGRAM).env_remove(atomos_sysroot::VARIABLE));
    assert_eq!(ran.status.code(), Some(1), "{}", said(&ran));
    assert!(
        said(&ran).contains("ATOMOS_SYSROOT is not set"),
        "{}",
        said(&ran)
    );

    let ran = run(Run::new(PROGRAM).args(["lay"]));
    assert_eq!(ran.status.code(), Some(2), "{}", said(&ran));
    assert!(said(&ran).contains("takes no arguments"), "{}", said(&ran));
}
