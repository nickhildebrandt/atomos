// SPDX-License-Identifier: Apache-2.0

//! The installer is not built yet (V4). Until it is, it says so and fails:
//! a script that runs it, or an image that starts it, learns that it did
//! nothing, and never takes a stub's silence for a machine bound.

use std::process::Command;

#[test]
fn it_says_it_is_not_built_and_fails() {
    let out = Command::new(env!("CARGO_BIN_EXE_atomos-installer"))
        .output()
        .expect("it runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "nothing on stdout: {out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("atomos-installer is not built yet"), "{said}");
}
