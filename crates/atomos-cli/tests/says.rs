// SPDX-License-Identifier: Apache-2.0

//! How much the command line says, and what it hands a shell to complete it
//! (decision 0023). Run through the built binary, because what is tested is
//! what a person sees.

use std::process::{Command, Output};

const EXAMPLE: &str = "../../examples/office-gateway.atomos.yaml";

fn atomos(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(arguments)
        .env_remove("ATOMOS_LOG")
        .output()
        .expect("run")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn every_common_shell_gets_a_script_with_every_command_for_people() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell", "nushell"] {
        let out = atomos(&["completions", shell]);
        assert!(out.status.success(), "{shell}: {}", stderr(&out));
        let script = String::from_utf8_lossy(&out.stdout);
        for command in [
            "validate",
            "render",
            "build",
            "vault",
            "settings",
            "completions",
        ] {
            assert!(script.contains(command), "{shell} has no {command}");
        }
        assert!(script.contains("verbose"), "{shell} has no --verbose");
        assert!(
            !script.contains("__sandbox"),
            "{shell} offers the command that is not for people"
        );
    }
    let out = atomos(&["completions", "tcsh"]);
    assert!(
        !out.status.success(),
        "a shell it has no script for is refused"
    );
}

#[test]
fn without_a_flag_a_valid_configuration_logs_nothing() {
    // Standard error is not a terminal here, so nothing is drawn either: the
    // report on standard output is the whole answer.
    let out = atomos(&["validate", EXAMPLE]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
}

#[test]
fn each_v_says_more() {
    let once = atomos(&["-v", "validate", EXAMPLE]);
    assert!(once.status.success(), "{}", stderr(&once));
    let once = stderr(&once);
    assert!(once.contains("INFO"), "{once}");
    assert!(!once.contains("DEBUG"), "{once}");

    let twice = atomos(&["-vv", "validate", EXAMPLE]);
    let twice = stderr(&twice);
    assert!(twice.contains("DEBUG"), "{twice}");
    assert!(
        twice.contains("planned 1: firewall"),
        "every step, in order, with its key: {twice}"
    );
    // And what a command prints for its answer is the same at every level.
    assert_eq!(
        atomos(&["-vv", "validate", EXAMPLE]).stdout,
        atomos(&["validate", EXAMPLE]).stdout
    );
}

#[test]
fn quiet_and_verbose_are_one_or_the_other() {
    let out = atomos(&["-q", "-v", "validate", EXAMPLE]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("cannot be used with"),
        "{}",
        stderr(&out)
    );
    let quiet = atomos(&["-q", "validate", EXAMPLE]);
    assert!(quiet.status.success(), "{}", stderr(&quiet));
    assert_eq!(stderr(&quiet), "");
}

#[test]
fn a_log_filter_that_is_not_one_is_an_error_and_one_that_is_is_obeyed() {
    let refused = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(["validate", EXAMPLE])
        .env("ATOMOS_LOG", "atomos_engine=[")
        .output()
        .expect("run");
    assert!(!refused.status.success());
    let said = stderr(&refused);
    assert!(said.contains("ATOMOS_LOG"), "{said}");
    assert!(said.contains("is not a filter"), "{said}");

    let logged = |filter: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_atomos"))
            .args(["validate", EXAMPLE])
            .env("ATOMOS_LOG", filter)
            .output()
            .expect("run");
        assert!(out.status.success(), "{}", stderr(&out));
        stderr(&out)
    };
    let plan = logged("atomos_engine::plan=debug");
    assert!(plan.contains("planned 1:"), "{plan}");
    let registry = logged("atomos_oci=trace");
    assert!(
        !registry.contains("planned"),
        "only what the filter names: {registry}"
    );
}

#[test]
fn a_log_filter_set_to_nothing_is_no_filter_and_one_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;

    let with = |filter: &std::ffi::OsStr| {
        Command::new(env!("CARGO_BIN_EXE_atomos"))
            .args(["validate", EXAMPLE])
            .env("ATOMOS_LOG", filter)
            .output()
            .expect("run")
    };
    for nothing in ["", "  "] {
        let out = with(nothing.as_ref());
        assert!(out.status.success(), "{nothing:?}: {}", stderr(&out));
        assert_eq!(stderr(&out), "", "as if it were not set: {nothing:?}");
    }
    let refused = with(std::ffi::OsStr::from_bytes(b"debug\xff"));
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("not UTF-8"),
        "{}",
        stderr(&refused)
    );
}
