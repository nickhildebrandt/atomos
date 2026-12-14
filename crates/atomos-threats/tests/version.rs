// SPDX-License-Identifier: Apache-2.0

//! What `atomos-threats` says run as a program: to `--version`, the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068); to anything but `fetch`, that its units start it so.

use std::process::Command;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-threats"))
        .arg("--version")
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-threats"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_asked_anything_but_fetch_says_so_and_does_nothing() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-threats"))
        .arg("prepare")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("atomos-threats is started as `fetch` by its units"),
        "{said}"
    );
}
