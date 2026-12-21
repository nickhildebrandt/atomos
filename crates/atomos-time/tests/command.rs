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

#[test]
fn a_call_that_names_no_role_is_refused_with_its_usage() {
    for words in [
        &[][..],
        &["serve"],
        &["wait"],
        &["wait", "soon"],
        &["check", "a", "b"],
    ] {
        let output = called(words);
        assert_eq!(output.status.code(), Some(2), "{words:?}");
        assert!(
            stderr(&output).starts_with("usage: atomos-time synchronise | steer"),
            "{words:?}"
        );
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
        trust: None,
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
            matches!(output.status.code(), Some(0 | 1)),
            "{words:?}: {}",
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
            atomos_journal::said(&error)
        ),
    }
}
