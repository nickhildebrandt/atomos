// SPDX-License-Identifier: Apache-2.0

//! What `atomos-test-setup` does run as a program: says its version, as
//! every atomos program does (decision 0068), and refuses words that name
//! no image key, vault, recovery key, policy key and place, saying how it
//! is run.

use atomos_journal::message::test_setup::TEST_SETUP_FAILED;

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
        format!(
            "<3>[{}] it is run as `atomos-test-setup tpm <image key> <vault> <recovery key> \
             <policy key> <place>...`, `atomos-test-setup passphrase <image key> <vault> \
             <recovery key> <place>...`, `atomos-test-setup nv <count>`, \
             `atomos-test-setup nv lower|restore|foreign|own <kept>` or \
             `atomos-test-setup nv read <handle>`, not with 0 words\n",
            TEST_SETUP_FAILED.name
        )
    );
}

/// Verifies: REQ-TPM-22. Technique: partition -- `nv` with a word that is
/// no count. Oracle: specification: refused before any TPM is asked, the
/// word said back.
#[test]
fn the_program_refuses_an_nv_count_that_is_no_number_before_it_asks_the_tpm() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-test-setup"))
        .args(["nv", "tomorrow"])
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "<3>[{}] \"tomorrow\" is no count of a day: `atomos-test-setup nv <count>`\n",
            TEST_SETUP_FAILED.name
        )
    );
}

/// Verifies: REQ-TPM-19. Technique: partition -- a seal that holds, and one
/// that does not. Oracle: specification: success where it sealed, failure
/// where it did not, with the failure said at the error level.
#[test]
fn the_program_ends_in_success_where_it_sealed_and_says_why_where_it_did_not() {
    let mut said = atomos_journal::Recording::default();
    assert_eq!(
        atomos_test_setup::ended(Ok(()), &mut said),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        atomos_test_setup::ended(Err(atomos_test_setup::Failure::Pcr7), &mut said),
        std::process::ExitCode::FAILURE
    );
    assert_eq!(said.said(), [TEST_SETUP_FAILED.name]);
    let failed = said.of(&TEST_SETUP_FAILED);
    assert_eq!(failed[0].priority, atomos_journal::Priority::Error);
    assert_eq!(failed[0].text, "the TPM answered no value for PCR 7");
}
