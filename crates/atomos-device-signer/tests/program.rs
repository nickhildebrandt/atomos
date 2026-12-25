// SPDX-License-Identifier: Apache-2.0

//! What `atomos-device-signer` does run as a program: says its version, as
//! every atomos program does (decision 0068), and refuses to start where
//! the image keeps no admissions -- an image without them carries no
//! signer, so one started there was not written by atomos.

/// Verifies: REQ-TPM-12. Technique: scenario. Oracle: specification.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-device-signer"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-device-signer"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// Verifies: REQ-TPM-12, REQ-TPM-9. Technique: fault-injection. Oracle: specification.
#[test]
fn the_program_without_the_image_s_admissions_says_so_and_ends() {
    // The build machine keeps no admissions at the image's path.
    assert!(!std::path::Path::new(atomos_signer::admission::ADMISSIONS).exists());
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-device-signer"))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "<3>[device-signer-not-serving] its admissions could not be read: {} could not be \
             read: No such file or directory (os error 2)\n",
            atomos_signer::admission::ADMISSIONS
        )
    );
}
