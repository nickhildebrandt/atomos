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

#[test]
fn validate_checks_the_inputs_too() {
    // The third level: `validate` answers "would this build run through here
    // and now", not "is this text well formed". There is no switch to skip it.
    let dir = std::env::temp_dir().join(format!("atomos-cli-inputs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let config = dir.join("gw.yaml");
    std::fs::write(
        &config,
        "schema: 2\nname: gw\nfiles:\n  - from: ./absent\n    to: /etc/motd\n",
    )
    .expect("write config");

    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    assert!(!out.status.success(), "a missing source must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("the source is not there"), "{stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}
