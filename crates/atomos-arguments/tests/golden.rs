// SPDX-License-Identifier: MIT OR Apache-2.0

//! The artefacts written from the tree, each its approved golden under
//! `tests/golden/`: the help of every command for the terminal and for the
//! manual, the surface, the answers of the completion for a set of command
//! lines, and the three shells' scripts. `ATOMOS_BLESS=1` writes them anew;
//! the diff is then read as the change it is.

mod common;

use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_arguments::{
    Command, Environment, Part, Shell, answer, document, faults, help, manual, script, surface,
    terminal,
};

use common::{ADD, ADMIN, INSTALL, LIST, PROGRAM, ROOT, RUN, words};

/// The golden of `name`, held to `now`, written anew where the run blesses.
fn golden(topic: &str, name: &str, now: &str) {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "golden", topic, name]
        .iter()
        .collect();
    atomos_testkit::golden::held(&path, now);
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
        golden(
            "manual",
            &name.replace(".txt", ".md"),
            &manual(&document(&PROGRAM, path)),
        );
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

/// Verifies: REQ-ARG-11. Technique: partition (decision 0023's three
/// shells). Oracle: approved (each script read in review, and run in its
/// shell by `tests/shells.rs`).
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

/// Verifies: REQ-ARG-9. Technique: property over every command of the tree
/// of every kind, a hidden one included. Oracle: differential (the
/// terminal's rendering and the manual's carry the same sections, in the
/// same order, with the same text: one document, two thin renderers;
/// clarity round 17, A17-7).
#[test]
fn both_renderings_carry_the_same_sections_in_the_same_order_with_the_same_text() {
    let mut paths: Vec<Vec<&Command>> = vec![vec![&ROOT]];
    let mut at = 0;
    while at < paths.len() {
        let path = paths[at].clone();
        for beneath in path[path.len() - 1].commands {
            let mut deeper = path.clone();
            deeper.push(beneath);
            paths.push(deeper);
        }
        at += 1;
    }
    assert_eq!(paths.len(), 7, "the root and the six commands beneath it");
    for path in &paths {
        let written = document(&PROGRAM, path);
        let mut expected: Vec<String> = vec![written.usage.clone(), written.summary.to_owned()];
        expected.extend(written.description.iter().cloned());
        for section in &written.sections {
            if !matches!(section.part, Part::Options { .. }) {
                expected.push(section.part.heading().to_owned());
            }
            for row in &section.rows {
                expected.push(row.term.trim().to_owned());
                expected.extend(row.text.iter().cloned());
            }
        }
        expected.extend(written.address.map(str::to_owned));
        for rendering in [
            flat(&terminal(&written).replace(" \\\n", " ")),
            flat(&unmarked(&manual(&written))),
        ] {
            let mut from = 0;
            for text in &expected {
                let text = flat(text);
                let found = rendering[from..]
                    .find(&text)
                    .unwrap_or_else(|| panic!("{text:?} not after {from} in {rendering:?}"));
                from += found + text.len();
            }
        }
    }
}

/// `text` with every run of white space one space.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `text` with Markdown's escapes read back: a backslash before a
/// punctuation mark, outside a code span, and the three entities.
fn unmarked(text: &str) -> String {
    let mut out = String::new();
    let mut characters = text.chars().peekable();
    let mut in_code = false;
    while let Some(character) = characters.next() {
        if character == '`' {
            in_code = !in_code;
        }
        match characters.peek() {
            Some(&next) if character == '\\' && !in_code && next.is_ascii_punctuation() => {
                out.push(next);
                characters.next();
            }
            _ => out.push(character),
        }
    }
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}
