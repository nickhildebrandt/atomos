// SPDX-License-Identifier: Apache-2.0

//! `atomos-time` as its units call it: its role named by its command, its
//! command line answered as its tree says, and each role reaching the work
//! [`atomos_time::program`] does -- whose own tests hold what that work
//! comes to.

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

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_time::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-time")),
            &atomos_time::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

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
    // The retention finds no journal of the machine's in directories of
    // the test's own, and removes nothing: silent of the one that may be
    // missing (`--optional`), said of the one that may not.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let path = directory.path().to_str().expect("a path of text");
    let memory = format!("{path}/memory");
    for keeper in ["unsettable", "steered"] {
        let output = called(&[
            "retain-journal",
            "90",
            keeper,
            path,
            &format!("--optional={memory}"),
        ]);
        assert!(output.status.success(), "{keeper}: {}", stderr(&output));
        assert!(
            stderr(&output).starts_with(&format!("<4>atomos-time: {path}/"))
                && stderr(&output).contains(" is not there, where this machine's journal is kept")
                && !stderr(&output).contains(&memory),
            "{keeper}: {}",
            stderr(&output)
        );
    }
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
