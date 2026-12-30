// SPDX-License-Identifier: Apache-2.0

//! The program `atomos-sysroot-check` as `cargo xtask validate sysroot` and
//! the CI's driver run it, and as `atomos-sysroot-check components` answers
//! the generator of the bindings: its exit status, the one line it says and
//! what it answers.

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-sysroot-check");

#[test]
fn the_sysroot_is_said_as_its_pins_or_refused_by_one_sentence_naming_what_lays_it() {
    // Requirement: a missing or stale sysroot is said in one sentence that
    // names the command laying it, before anything compiles (zfssysroot,
    // item 3); asked `components`, the sysroot and each component's
    // release and pin are answered (decision 0261, the generator's sysroot
    // source). Technique: the program run with the sysroot cargo names
    // (laid by the CI's driver), an empty one, none, the word and another
    // argument. Oracle: the exit status, what is said and what is
    // answered.
    let said = |ran: &std::process::Output| String::from_utf8_lossy(&ran.stderr).into_owned();
    let answered = |ran: &std::process::Output| String::from_utf8_lossy(&ran.stdout).into_owned();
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
    assert_eq!(answered(&ran), "", "the check alone answers nothing");

    let ran = run(Run::new(PROGRAM).args([atomos_sysroot::ANSWER]));
    assert!(ran.status.success(), "{}", said(&ran));
    let sysroot = std::env::var(atomos_sysroot::VARIABLE).expect("cargo names the sysroot");
    assert_eq!(
        answered(&ran),
        atomos_sysroot::identified(
            std::path::Path::new(&sysroot),
            &atomos_sysroot::components().expect("every pin reads")
        ),
        "the sysroot and each component's release and pin answered"
    );

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let ran = run(Run::new(PROGRAM)
        .args([atomos_sysroot::ANSWER])
        .env(atomos_sysroot::VARIABLE, directory.path()));
    assert_eq!(ran.status.code(), Some(1), "{}", said(&ran));
    assert_eq!(
        answered(&ran),
        "",
        "nothing answered of a sysroot not its pins"
    );
    assert!(
        said(&ran).contains("openzfs's ")
            && said(&ran).contains("`cargo xtask build sysroot` lays it"),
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

    for arguments in [&["lay"][..], &[atomos_sysroot::ANSWER, "again"]] {
        let ran = run(Run::new(PROGRAM).args(arguments));
        assert_eq!(ran.status.code(), Some(2), "{arguments:?}: {}", said(&ran));
        assert!(
            said(&ran).contains("takes no argument but `components`"),
            "{}",
            said(&ran)
        );
    }
}
