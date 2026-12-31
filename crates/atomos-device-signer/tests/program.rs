// SPDX-License-Identifier: Apache-2.0

//! What `atomos-device-signer` does run as a program: answers its command
//! line as its tree says -- `--version`, `--help` and a word it does not
//! know --, as every atomos program does, and refuses to start where the
//! image keeps no admissions -- an image without them carries no signer,
//! so one started there was not written by atomos.

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_device_signer::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-device-signer")),
            &atomos_device_signer::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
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
