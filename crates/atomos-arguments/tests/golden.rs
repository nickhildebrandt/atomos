// SPDX-License-Identifier: Apache-2.0

//! The artefacts written from the tree, each its approved golden under
//! `tests/golden/`: the help of every command, the surface, the answers of
//! the completion for a set of command lines, and the five shells'
//! scripts. `ATOMOS_BLESS=1` writes them anew; the diff is then read as the
//! change it is.

mod common;

use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_arguments::{Environment, Shell, answer, faults, help, script, surface};

use common::{ADD, ADMIN, INSTALL, LIST, PROGRAM, ROOT, RUN, words};

/// The golden of `name`, held to `now`, written anew where the run blesses.
fn golden(topic: &str, name: &str, now: &str) {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "golden", topic, name]
        .iter()
        .collect();
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(path.parent().unwrap_or(&path)).expect("the golden's directory");
        std::fs::write(&path, now).expect("the golden written");
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {}; write it with ATOMOS_BLESS=1",
            path.display(),
            atomos_error::said(&error)
        )
    });
    assert!(
        kept == now,
        "{} is not what the tree writes now -- write it anew with ATOMOS_BLESS=1 and read the \
         diff as the change it is:\n{now}",
        path.display()
    );
}

/// Verifies: REQ-ARG-8. Technique: partition. Oracle: specification (the
/// tree every golden is written from has no fault).
#[test]
fn the_tree_of_every_kind_has_no_fault() {
    assert_eq!(faults(&PROGRAM), Vec::<String>::new());
}

/// Verifies: REQ-ARG-9. Technique: syntax (every command of the tree).
/// Oracle: approved (the GNU Coding Standards' layout, read in review).
#[test]
fn the_help_of_every_command_is_its_golden() {
    let paths: &[(&str, &[&atomos_arguments::Command])] = &[
        ("atomos.txt", &[&ROOT]),
        ("install.txt", &[&ROOT, &INSTALL]),
        ("admin.txt", &[&ROOT, &ADMIN]),
        ("admin-add.txt", &[&ROOT, &ADMIN, &ADD]),
        ("admin-list.txt", &[&ROOT, &ADMIN, &LIST]),
        ("run.txt", &[&ROOT, &RUN]),
    ];
    for (name, path) in paths {
        golden("help", name, &help(&PROGRAM, path));
    }
}

/// Verifies: REQ-ARG-12. Technique: syntax. Oracle: approved (CLI-095's
/// surface, read in review).
#[test]
fn the_surface_of_the_tree_is_its_golden() {
    golden("surface", "surface.txt", &surface(&PROGRAM));
}

/// Verifies: REQ-ARG-10. Technique: partition (each place a cursor can
/// stand). Oracle: approved (the protocol's answers, read in review).
#[test]
fn the_completion_s_answers_are_their_golden() {
    let lines: &[&[&str]] = &[
        &[""],
        &["-"],
        &["--"],
        &["--y"],
        &["in"],
        &["install", "-"],
        &["install", "--format="],
        &["install", "--format", "j"],
        &["install", "--settings", ""],
        &["install", "-s", "r"],
        &["install", ""],
        &["install", "c", ""],
        &["admin", ""],
        &["--", "admin", ""],
        &["admin", "add", "--right="],
        &["-v", "admin", "add", "--right", "p"],
        &["run", "x", "-"],
        &["--bogus", ""],
    ];
    let mut text = String::new();
    for line in lines {
        text.push_str("$ atomos __complete --");
        for word in *line {
            text.push(' ');
            let _infallible = write!(text, "{word:?}");
        }
        text.push('\n');
        text.push_str(&answer(&PROGRAM, &words(line), &Environment::default()).written());
    }
    golden("completion", "answers.txt", &text);
}

/// Verifies: REQ-ARG-11. Technique: partition (decision 0023's five
/// shells). Oracle: approved (each script read in review; bash's, zsh's and
/// fish's run in their shells by `tests/shells.rs`).
#[test]
fn every_shell_s_script_is_its_golden() {
    for shell in Shell::ALL {
        golden(
            "completion",
            &format!("{}.txt", shell.word()),
            &script(shell, "atomos", "atomos __complete"),
        );
    }
}
