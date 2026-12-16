// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds` says run as a program: to `--version`, the one line
//! every atomos program says, through `atomos_version::Identity` (decision
//! 0068); to anything but `fetch`, `load`, `settle` or `take` of a request,
//! that its units start it so.

use std::process::Command;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-feeds"))
        .arg("--version")
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-feeds"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_asked_anything_but_what_its_units_ask_says_so_and_does_nothing() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-feeds"))
        .arg("prepare")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "atomos-feeds is started as `fetch`, `load`, `settle`, `take changed` or `take \
             listed` by its units"
        ),
        "{said}"
    );
}
