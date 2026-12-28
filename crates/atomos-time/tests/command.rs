// SPDX-License-Identifier: Apache-2.0

//! `atomos-time` as its units call it: its role named by its first word,
//! a call that names none refused with its usage and exit code 2, and each
//! role reaching the work [`atomos_time::program`] does -- whose own tests
//! hold what that work comes to.

use std::process::Output;

use atomos_testkit::run::{Error, Run};
use atomos_time::configuration::{Configuration, Server};

fn called(words: &[&str]) -> Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-time"))
        .args(words)
        .output()
        .expect("it ran")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("text")
}

/// Verifies: REQ-TIME-23. Technique: partition, syntax. Oracle: specification.
#[test]
fn a_call_that_names_no_role_is_refused_with_its_usage() {
    for words in [
        &[][..],
        &["serve", "a", "b"],
        &["trusted", "now"],
        &["wait", "soon"],
        &["wait", "10", "more"],
        &["check", "a", "b"],
        &["retain-journal"],
        &["retain-journal", "90", "steered"],
        &["retain-journal", "ninety", "steered", "/var/log/journal"],
        &["retain-journal", "90", "settable", "/var/log/journal"],
        &["retain-journal", "-1", "unsettable", "/var/log/journal"],
        &["retain-journal", "0", "unsettable", "/var/log/journal"],
        &["retain-journal", "90", "sometimes", "/var/log/journal"],
    ] {
        let output = called(words);
        assert_eq!(output.status.code(), Some(2), "{words:?}");
        assert!(
            stderr(&output).starts_with("usage: atomos-time synchronise | steer"),
            "{words:?}"
        );
    }
}

/// Verifies: REQ-TIME-254. Technique: scenario. Oracle: specification.
#[test]
fn the_trusted_time_is_asked_of_the_machine_s_time_service() {
    // As the host's time service says, at the machine's socket: a time
    // where one is trusted or the clock jumped, and nothing where none is
    // trusted or no service answers -- each said by its own exit status.
    let output = called(&[atomos_time::program::TRUSTED]);
    let told = String::from_utf8(output.stdout.clone()).expect("text");
    match output
        .status
        .code()
        .and_then(|code| u8::try_from(code).ok())
    {
        Some(0 | atomos_time::program::JUMPED) => {
            assert!(told.trim_end().parse::<i64>().is_ok(), "{told}");
        }
        Some(atomos_time::program::UNTRUSTED) => {
            assert_eq!(told, "");
            assert!(stderr(&output).starts_with("<4>atomos-time: no time is trusted, as "));
        }
        other => panic!("{other:?}: {}", stderr(&output)),
    }
}

#[test]
fn the_version_is_said_by_the_program_s_name() {
    let output = called(&["--version"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .expect("text")
            .starts_with("atomos-time ")
    );
}

/// Verifies: REQ-TIME-23, REQ-TIME-176. Technique: scenario. Oracle: specification.
#[test]
fn a_configuration_file_named_is_checked() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let file = directory.path().join("time.yaml");
    let configuration = Configuration {
        servers: vec![Server {
            name: "sth1.nts.netnod.se".to_owned(),
            nearby: false,
        }],
        hypervisor: None,
        epoch: 0,
    };
    std::fs::write(&file, configuration.written()).expect("written");
    let output = called(&["check", file.to_str().expect("a path of text")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).starts_with("<6>atomos-time: "));
}

/// Verifies: REQ-TIME-23, REQ-TIME-88. Technique: scenario. Oracle: specification.
#[test]
fn the_machine_s_roles_read_the_machine_s_places() {
    // What the machine's files say differs from host to host; each role
    // ends with a journal line and a verdict, never with the usage.
    for words in [&["check"][..], &["status"], &["wait", "0"]] {
        let output = called(words);
        assert!(
            matches!(output.status.code(), Some(0 | 1 | 3)),
            "{words:?}: {}",
            stderr(&output)
        );
    }
    // The retention finds no journal of the machine's in a directory of
    // the test's own, and removes nothing: silent where the directory may
    // be missing (`-`), said where it may not -- steered or not, as the
    // steerer's number is the image's and asked of nobody (decision 0295).
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let path = directory.path().to_str().expect("a path of text");
    let kept = directory.path().join("kept");
    std::fs::write(&kept, b"").expect("a file of the directory's");
    for keeper in ["unsettable", "steered"] {
        let output = called(&["retain-journal", "90", keeper, &format!("-{path}")]);
        let said = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{keeper}: {said}");
        assert!(!said.contains(path), "{keeper}: {said}");
        assert!(kept.exists(), "{keeper}: the directory's file removed");
    }
    let output = called(&["retain-journal", "90", "unsettable", path]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).starts_with(&format!("<4>atomos-time: {path}/"))
            && stderr(&output).contains(" is not there, where this machine's journal is kept"),
        "{}",
        stderr(&output)
    );
    // The steerer outside systemd was handed no socket, and ends.
    let output = called(&["steer"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).starts_with("<3>atomos-time: "),
        "{}",
        stderr(&output)
    );
    // The synchronising process ends where the machine has no
    // configuration, and keeps the clock for ever where it has one.
    match Run::new(env!("CARGO_BIN_EXE_atomos-time"))
        .args(["synchronise"])
        .output()
    {
        Ok(output) => {
            assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
            assert!(stderr(&output).contains("/etc/atomos/time.yaml could not be read"));
        }
        Err(error) => assert!(
            matches!(error, Error::TimedOut { .. }),
            "{}",
            atomos_error::said(&error)
        ),
    }
}
