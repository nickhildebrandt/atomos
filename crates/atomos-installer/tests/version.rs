// SPDX-License-Identifier: Apache-2.0

//! What `atomos-installer --version` says: the one line every atomos program says,
//! through `atomos_version::Identity` (decision 0068).

use std::process::Command;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-installer"))
        .arg("--version")
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-installer"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_says_it_is_not_built_yet_for_anything_else() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-installer"))
        .output()
        .expect("the program runs");
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("atomos-installer is not built yet"),
        "{out:?}"
    );
}
