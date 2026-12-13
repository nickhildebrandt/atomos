// SPDX-License-Identifier: Apache-2.0

//! What `atomos --version` says: the one line every atomos program says,
//! through `atomos_version::Identity` (decision 0068).

use std::process::Command;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .arg("--version")
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_short_flag_says_the_same_line() {
    let short = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .arg("-V")
        .output()
        .expect("the program runs");
    assert!(short.status.success(), "{short:?}");
    assert_eq!(
        String::from_utf8_lossy(&short.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos"))
    );
}
