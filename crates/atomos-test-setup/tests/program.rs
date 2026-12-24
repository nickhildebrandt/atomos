// SPDX-License-Identifier: Apache-2.0

//! What `atomos-test-setup` does run as a program: says its version, as
//! every atomos program does (decision 0068), and refuses words that name
//! no secret, key and place, saying how it is run.

/// Verifies: REQ-TPM-19. Technique: scenario. Oracle: specification.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-test-setup"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-test-setup"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// Verifies: REQ-TPM-19. Technique: partition. Oracle: specification.
#[test]
fn the_program_without_its_words_says_how_it_is_run_and_ends() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-test-setup"))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-test-setup: it is run as `atomos-test-setup <secret> <policy key> \
         <place>...`, not with 0 words\n"
    );
}
