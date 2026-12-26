// SPDX-License-Identifier: Apache-2.0

//! `atomos-time` as its units call it: its role named by its first word,
//! a call that names none refused with its usage and exit code 2, and each
//! role reaching the work [`atomos_time::program`] does -- whose own tests
//! hold what that work comes to.

use std::process::Output;

use atomos_testkit::run::{Error, Run};
use atomos_time::configuration::{Configuration, Server};
use atomos_time::retention::{Steerer, Unnumbered};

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
        &["serve", "a", "b"],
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
    // The retention finds no journal of the machine's in a directory of
    // the test's own, and removes nothing: silent where the directory may
    // be missing (`-`), said where it may not. Steered, it first asks the
    // host's user database for the steerer (decisions 0295 and 0317): one
    // outcome, as it answers -- the account at its number, and the run is
    // the unsettable one's; none, or another number, and it ends having
    // judged nothing, saying which; no answer, and it is held, judging
    // nothing in this run.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let path = directory.path().to_str().expect("a path of text");
    let kept = directory.path().join("kept");
    std::fs::write(&kept, b"").expect("a file of the directory's");
    let socket = atomos_user_database::MULTIPLEXER;
    let steered = Steerer::asked(&atomos_user_database::Database::machine());
    let judged_nothing = |why: &str| {
        format!(
            "<3>atomos-time: the steerer, whose records date the journal: the user database at \
             {socket} {why}; nothing is judged\n"
        )
    };
    for keeper in ["unsettable", "steered"] {
        let output = called(&["retain-journal", "90", keeper, &format!("-{path}")]);
        let said = stderr(&output);
        match (keeper, &steered) {
            ("unsettable", _) | (_, Ok(_)) => {
                assert_eq!(output.status.code(), Some(0), "{keeper}: {said}");
                assert!(!said.contains(path), "{keeper}: {said}");
            }
            (_, Err(Unnumbered::Absent)) => {
                assert_eq!(output.status.code(), Some(1), "{said}");
                assert_eq!(
                    said,
                    judged_nothing(
                        "has no account atomos-time-steer, whose number the time service's \
                         records are taken by"
                    )
                );
            }
            (_, Err(Unnumbered::Renumbered(id))) => {
                assert_eq!(output.status.code(), Some(1), "{said}");
                assert_eq!(
                    said,
                    judged_nothing(&format!(
                        "gives the account atomos-time-steer the number {id}, not 469, the \
                         number its name leads to and older boots' records were taken by"
                    ))
                );
            }
            (_, Err(Unnumbered::Unanswered(why))) => {
                assert_eq!(
                    output.status.code(),
                    Some(i32::from(atomos_time::program::HELD)),
                    "{}: {said}",
                    atomos_error::said(why)
                );
                assert!(
                    said.starts_with(&format!(
                        "<4>atomos-time: the steerer, whose records date the journal, is not \
                         known in this run: the user database at {socket} "
                    )) && said.ends_with(
                        "; nothing is judged and nothing removed, and the next run asks again\n"
                    ),
                    "{said}"
                );
            }
        }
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
