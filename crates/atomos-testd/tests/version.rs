// SPDX-License-Identifier: Apache-2.0

//! What `atomos-testd` says of itself, asked nothing of a machine: to
//! `--version`, the one line every atomos program says, through
//! `atomos_version::Identity` (decision 0068); and to a word it is given
//! without what the word needs, how the word is used.

use atomos_testkit::run::Run;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-testd"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: error guessing -- the
/// breaker of the USB admission service's unit asked without the disk it tries. Oracle: the
/// daemon's word: it fails, names the word and says how it is used, before it tries anything.
#[test]
fn the_admission_breaker_asked_without_a_disk_says_how_it_is_asked() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["admission"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "admission: admission <a disk's device node>\n"
    );
}
