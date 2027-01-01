// SPDX-License-Identifier: Apache-2.0

//! `atomos-time` as its units call it: its role named by its command, its
//! command line answered as its tree says, and each role reaching the work
//! [`atomos_time::program`] does -- whose own tests hold what that work
//! comes to.

use std::process::Output;

use atomos_journal::message::time::STEERER_ACCOUNT_UNREAD;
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

/// The entries the program said on its standard error, as text says them
/// where no journal listens: each first line's priority and the name of
/// the catalogue's message it is an instance of, `<N>[name]`.
fn said(output: &Output) -> Vec<String> {
    stderr(output)
        .lines()
        .filter_map(|line| {
            let end = line.find("] ")?;
            let head = &line[..=end];
            (head.starts_with('<') && head[3..].starts_with('[')).then(|| head.to_owned())
        })
        .collect()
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

/// Verifies: REQ-TIME-254. Technique: scenario. Oracle: specification.
#[test]
fn the_trusted_time_is_read_from_the_machine_s_record() {
    // As the host's record says: a time where one is trusted or the clock
    // jumped, and nothing where none is trusted -- each said by its own exit
    // status.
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
            assert!(stderr(&output).starts_with("<4>[time-not-trusted] no time is trusted, as "));
        }
        other => panic!("{other:?}: {}", stderr(&output)),
    }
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
        names_over_tls: None,
    };
    std::fs::write(&file, configuration.written()).expect("written");
    let output = called(&["check", file.to_str().expect("a path of text")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(said(&output), ["<6>[time-configuration-checked]"]);
}

/// Verifies: REQ-TIME-23, REQ-TIME-88. Technique: scenario. Oracle: specification.
#[test]
fn the_machine_s_roles_read_the_machine_s_places() {
    // What the machine's files say differs from host to host; each role
    // ends with a journal line and a verdict, never with the usage -- the
    // wait with 255 where no time service answers on the host
    // (`atomos_time::program::UNWAITED`).
    // `vouched` reads the host's TPM, where it has one and the test may
    // open it, and otherwise says why not; `vouched forget` is never
    // called here, as it would write into a TPM that answers.
    for words in [&["check"][..], &["status"], &["wait", "0"], &["vouched"]] {
        let output = called(words);
        assert!(
            matches!(output.status.code(), Some(0 | 1 | 3 | 255)),
            "{words:?}: {}",
            stderr(&output)
        );
    }
    // The retention finds no journal of the machine's in directories of
    // the test's own, and removes nothing: silent of the one that may be
    // missing (`--optional`), said of one that may not. Steered, it first
    // names the steerer by the host's user database (decisions 0295 and
    // 0317): one outcome, as it answers -- the account at its number, and
    // the run is the unsettable one's; none, another number or no answer,
    // and it ends having judged nothing, saying which.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let path = directory.path().to_str().expect("a path of text");
    let elsewhere = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let required = elsewhere.path().to_str().expect("a path of text");
    let kept = directory.path().join("kept");
    std::fs::write(&kept, b"").expect("a file of the directory's");
    let database = atomos_user_database::Database::machine();
    let accounts = database.socket().display();
    let steered = database
        .user_by_name(atomos_time::retention::STEERER_ACCOUNT)
        .map_err(|error| atomos_error::said(&error))
        .map(|user| atomos_time::retention::Steerer::numbered_as(user.map(|user| user.uid)));
    let judged_nothing = |why: &str| {
        format!(
            "<3>[{}] the steerer, whose records date the journal: the user database at \
             {accounts} {why}; nothing is judged\n",
            STEERER_ACCOUNT_UNREAD.id
        )
    };
    for keeper in ["unsettable", "steered"] {
        let output = called(&[
            "retain-journal",
            "90",
            keeper,
            required,
            &format!("--optional={path}"),
        ]);
        let said = stderr(&output);
        match (keeper, &steered) {
            ("unsettable", _) | (_, Ok(Ok(_))) => {
                assert_eq!(output.status.code(), Some(0), "{keeper}: {said}");
                assert!(!said.contains(path), "{keeper}: {said}");
            }
            (_, Ok(Err(atomos_time::retention::Unnumbered::Absent))) => {
                assert_eq!(output.status.code(), Some(1), "{said}");
                assert_eq!(
                    said,
                    judged_nothing(
                        "has no account atomos-time-steer, whose number the time service's \
                         records are taken by"
                    )
                );
            }
            (_, Ok(Err(atomos_time::retention::Unnumbered::Renumbered(id)))) => {
                assert_eq!(output.status.code(), Some(1), "{said}");
                assert_eq!(
                    said,
                    judged_nothing(&format!(
                        "gives the account atomos-time-steer the number {id}, not 469, the \
                         number its name leads to and older boots' records were taken by"
                    ))
                );
            }
            (_, Err(why)) => {
                assert_eq!(output.status.code(), Some(1), "{why}: {said}");
                assert!(said.contains(why.as_str()), "{why}: {said}");
            }
        }
        assert!(kept.exists(), "{keeper}: the directory's file removed");
    }
    let output = called(&["retain-journal", "90", "unsettable", path]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        said(&output),
        ["<4>[journal-unread]"],
        "{}",
        stderr(&output)
    );
    assert!(stderr(&output).contains(path), "{}", stderr(&output));
}

/// Verifies: REQ-TIME-23, REQ-TIME-88. Technique: scenario. Oracle:
/// specification.
#[test]
fn the_machine_s_long_running_roles_end_without_what_systemd_hands() {
    // The steerer outside systemd was handed no socket, and ends.
    let output = called(&["steer"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        said(&output)
            .first()
            .is_some_and(|first| first.starts_with("<3>[")),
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
            assert_eq!(
                said(&output),
                ["<3>[time-configuration-unreadable]"],
                "{}",
                stderr(&output)
            );
            assert!(stderr(&output).contains("/etc/atomos/time.yaml"));
        }
        Err(error) => assert!(
            matches!(error, Error::TimedOut { .. }),
            "{}",
            atomos_error::said(&error)
        ),
    }
}
