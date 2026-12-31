// SPDX-License-Identifier: Apache-2.0

//! The shell scripts the hook, the gates and the driver start --
//! `ci/run-all.sh`, and `ci/legacy.sh`'s entry -- read whole before what
//! they start runs. Bash reads a script as it goes: a build script or a test
//! that the started program runs, the run's own code, could write `exit 0`
//! over what follows the call and end a red run 0 (verdictaccount,
//! 2026-12-30; attack-r14-1). Each script is run as a copy, with the call
//! standing for the run's code writing over the rest of its copy and ending
//! 1: the script ends 1. The same copy as plain lines, not one compound
//! command, ends 0 -- the test's own breaker, so that it is seen to catch
//! what it guards against.

use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The run's code: `$1` the script that started it, `$2` the line after
/// which bash reads on. It writes `exit 0` there, over what follows, and
/// ends 1.
const WRITER: &str = r#"#!/bin/bash
line=$(grep -m1 -F -- "$2" "$1")
at=$(grep -b -m1 -F -- "$2" "$1" | cut -d: -f1)
printf 'exit 0\n' | dd of="$1" bs=1 seek="$((at + ${#line} + 1))" conv=notrunc status=none
exit 1
"#;

/// The checkout's file at `path`, named from the crate's directory
/// (`../../ci/run-all.sh`), as the affected stage reads where a test goes.
fn checkout_file(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// The writer laid as `<directory>/bin/<name>`, executable, written by a
/// process of its own (§5d rule 36).
fn writer(directory: &Path, name: &str) {
    let bin = directory.join("bin");
    std::fs::create_dir_all(&bin).expect("bin made");
    atomos_testkit_programs::executable::write(bin.join(name), WRITER, 0o755);
}

/// `text` as plain lines: its last line `}` and the last line `{` before
/// `call` taken out, the lines between them as they were.
fn unbraced(text: &str, call: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.contains(call))
        .expect("the call in the script");
    let open = lines[..at]
        .iter()
        .rposition(|line| *line == "{")
        .expect("a line `{` before the call");
    let close = lines
        .iter()
        .rposition(|line| *line == "}")
        .expect("a line `}` at the end");
    let mut kept = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index != open && index != close {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// The copy `text` run as `<directory>/ci/<name>` with `arguments` and
/// `environment`, the writer first on the path as `program`: its exit code.
fn copy_ended(
    directory: &Path,
    name: &str,
    text: &str,
    arguments: &[&str],
    environment: &[(&str, String)],
) -> Option<i32> {
    let script = directory.join("ci").join(name);
    std::fs::create_dir_all(directory.join("ci")).expect("ci made");
    std::fs::write(&script, text).expect("the copy written");
    let path = format!(
        "{}:{}",
        directory.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut run = Run::new("bash")
        .args([script.as_os_str()])
        .args(arguments)
        .current_dir(directory)
        .env("PATH", path)
        .stderr_to_stdout()
        .timeout(Timeout::Start);
    for (key, value) in environment {
        run = run.env(key, value);
    }
    run.output().expect("the script ran").status.code()
}

#[test]
fn run_all_ends_with_the_driver_s_status_whatever_the_run_wrote_over_its_rest() {
    let directory =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    // The driver, `cargo xtask ci`: the writer, given the script by $0.
    let text =
        std::fs::read_to_string(checkout_file("../../ci/run-all.sh")).expect("ci/run-all.sh read");
    let call = "cargo xtask ci \"$@\"";
    let called = text.replacen(call, "cargo \"$0\" 'cargo \"$0\"'", 1);
    assert_ne!(called, text, "ci/run-all.sh calls `{call}`");
    writer(directory.path(), "cargo");
    assert_eq!(
        copy_ended(directory.path(), "run-all.sh", &called, &[], &[]),
        Some(1)
    );
    // The breaker: the same as plain lines runs the `exit 0` written over it.
    let plain = unbraced(&called, "cargo \"$0\"");
    assert_eq!(
        copy_ended(directory.path(), "run-all.sh", &plain, &[], &[]),
        Some(0)
    );
}

#[test]
fn legacy_ends_with_the_stage_s_status_whatever_the_stage_wrote_over_its_rest() {
    let directory =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    // The stage, `run_stage`: the writer, given the script by $0.
    let text =
        std::fs::read_to_string(checkout_file("../../ci/legacy.sh")).expect("ci/legacy.sh read");
    let call = "run_stage \"$stage\" \"$@\" || status=1";
    let called = text.replacen(call, "stage-run \"$0\" 'stage-run \"$0\"' || status=1", 1);
    assert_ne!(called, text, "ci/legacy.sh calls `{call}`");
    writer(directory.path(), "stage-run");
    // The driver's environment, which the script asks before a stage.
    let place = |name: &str| directory.path().join(name).display().to_string();
    let environment = [
        ("ATOMOS_CI_HISTORY", place("history")),
        ("ATOMOS_CI_KEPT", place("kept")),
        ("ATOMOS_CI_TIER", "commit".to_owned()),
        ("ATOMOS_CI_SKIPS", place("skips")),
        ("ATOMOS_CI_DRIVER", "true".to_owned()),
    ];
    assert_eq!(
        copy_ended(
            directory.path(),
            "legacy.sh",
            &called,
            &["deps"],
            &environment
        ),
        Some(1)
    );
    let plain = unbraced(&called, "stage-run \"$0\"");
    assert_eq!(
        copy_ended(
            directory.path(),
            "legacy.sh",
            &plain,
            &["deps"],
            &environment
        ),
        Some(0)
    );
}
