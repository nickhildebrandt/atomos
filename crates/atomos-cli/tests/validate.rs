// SPDX-License-Identifier: Apache-2.0

//! The `validate` command, end to end.
//!
//! These run the built binary rather than calling the library, because the
//! thing being tested is what a person sees: the exit code and the text.

use std::process::Command;

fn atomos() -> Command {
    Command::new(env!("CARGO_BIN_EXE_atomos"))
}

#[test]
fn the_worked_example_validates() {
    let out = atomos()
        .args(["validate", "../../examples/office-gateway.atomos.yaml"])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("valid"), "{stdout}");
    assert!(stdout.contains("expectations:"), "{stdout}");
}

#[test]
fn a_missing_file_says_which_file() {
    let out = atomos()
        .args(["validate", "nowhere/absent.yaml"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nowhere/absent.yaml"), "{stderr}");
    assert!(stderr.contains("cannot read"), "{stderr}");
}

#[test]
fn expectations_can_be_listed() {
    let out = atomos()
        .args([
            "validate",
            "../../examples/office-gateway.atomos.yaml",
            "--expectations",
        ])
        .output()
        .expect("run");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("system:hostname/live"), "{stdout}");
    assert!(stdout.contains("users:no_password/nick"), "{stdout}");
    assert!(
        stdout.contains("(default)"),
        "a defaulted claim must say so rather than point at a line: {stdout}"
    );
}
