// SPDX-License-Identifier: Apache-2.0

//! `atomos-time` as its units call it: its role named by its first word,
//! a call that names none refused with its usage and exit code 2, and each
//! role reaching the work [`atomos_time::program`] does -- whose own tests
//! hold what that work comes to.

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

/// Verifies: REQ-TIME-23. Technique: partition, syntax. Oracle: specification.
#[test]
fn a_call_that_names_no_role_is_refused_with_its_usage() {
    for words in [
        &[][..],
        &["serve", "a", "b"],
        &["wait"],
        &["trusted", "now"],
        &["wait", "soon"],
        &["check", "a", "b"],
        &["retain-journal"],
        &["retain-journal", "90", "steered"],
        &["retain-journal", "ninety", "steered", "/var/log/journal"],
        &["retain-journal", "90", "settable", "/var/log/journal"],
        &["retain-journal", "-1", "unsettable", "/var/log/journal"],
        &["retain-journal", "0", "unsettable", "/var/log/journal"],
        &["retain-journal", "90", "sometimes", "/var/log/journal"],
        &["vouched", "now"],
        &["vouched", "forget", "now"],
        // A namespace beside the journal named without its days, or with
        // none (decision 0352).
        &[
            "retain-journal",
            "90",
            "unsettable",
            "/var/log/journal",
            "atomos-record=ninety",
        ],
        &[
            "retain-journal",
            "90",
            "unsettable",
            "/var/log/journal",
            "=90",
        ],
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
    assert_eq!(said(&output), ["<6>[time-configuration-checked]"]);
}

/// Verifies: REQ-TIME-23, REQ-TIME-88. Technique: scenario. Oracle: specification.
#[test]
fn the_machine_s_roles_read_the_machine_s_places() {
    // What the machine's files say differs from host to host; each role
    // ends with a journal line and a verdict, never with the usage.
    // `vouched` reads the host's TPM, where it has one and the test may
    // open it, and otherwise says why not; `vouched forget` is never
    // called here, as it would write into a TPM that answers.
    for words in [&["check"][..], &["status"], &["wait", "0"], &["vouched"]] {
        let output = called(words);
        assert!(
            matches!(output.status.code(), Some(0 | 1 | 3)),
            "{words:?}: {}",
            stderr(&output)
        );
    }
    // The retention finds no journal of the machine's in a directory of
    // the test's own, and removes nothing: silent where the directory may
    // be missing (`-`), said where it may not. Steered, it first names the
    // steerer by the host's accounts (decision 0295): one outcome, as they
    // say -- the account at its number, and the run is the unsettable
    // one's; none, or another number, and it ends having judged nothing,
    // saying which.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let path = directory.path().to_str().expect("a path of text");
    let kept = directory.path().join("kept");
    std::fs::write(&kept, b"").expect("a file of the directory's");
    let accounts = atomos_accounts::Database::Passwd.path();
    let steered = std::fs::read_to_string(accounts)
        .map_err(|error| atomos_error::said(&error))
        .map(|passwd| atomos_time::retention::Steerer::in_passwd(&passwd));
    let judged_nothing = |why: &str| {
        format!(
            "<3>[{}] the steerer, whose records date the journal: {accounts} {why}; nothing \
             is judged\n",
            STEERER_ACCOUNT_UNREAD.name
        )
    };
    for keeper in ["unsettable", "steered"] {
        let output = called(&["retain-journal", "90", keeper, &format!("-{path}")]);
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
                assert!(said.contains(" could not be read: "), "{said}");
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
