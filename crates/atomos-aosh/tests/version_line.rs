// SPDX-License-Identifier: GPL-2.0-only

//! What the built Shell says when it is asked `--version`: `atomos-version`'s
//! line for `aosh`, `aosh <version> (<commit> <day>)` -- `unknown` in the
//! brackets where the build stated no revision, `-dirty` after an unclean
//! tree's commit -- and the Shell's descent on the line after it (decision
//! 0068; the coordinator's ruling 4 of 2026-12-29). The first line is held
//! to `ci/release-identity.ere`, decision 0068's pattern, read as data and
//! matched by the Shell's own regular expressions.

use std::process::{Command, Stdio};

use atomos_aosh_pcre2::utf32::Regex;

/// The form every program's version line is held to.
const RELEASE_IDENTITY: &str = include_str!("../../../ci/release-identity.ere");

/// Whether `line` has the release's form.
fn has_the_release_form(line: &str) -> bool {
    let pattern: Vec<char> = RELEASE_IDENTITY.trim_end().chars().collect();
    let line: Vec<char> = line.chars().collect();
    Regex::new(pattern.as_slice())
        .expect("the form is a pattern")
        .is_match(line.as_slice())
        .expect("a line is matched")
}

/// Verifies: REQ-SHELL-191.
/// Technique: scenario, over the one program built. Oracle: the
/// specification -- `atomos-version`'s line for `aosh`, the form of
/// `ci/release-identity.ere` for a stated clean revision, and the two lines
/// the requirement names.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the Shell links no atomos_testkit, so not its starter; the program started is \
              the one built, asked --version alone, which reaches no bus and ends at once (a \
              row of ci/bounded-programs.tsv)"
)]
fn the_built_shell_says_its_version_line_and_its_descent() {
    let output = Command::new(env!("CARGO_BIN_EXE_aosh"))
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .expect("aosh runs");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let said = String::from_utf8(output.stdout).expect("aosh says text");
    let lines: Vec<&str> = said.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "{said:?}");
    assert_eq!(lines[1], "the atomos Shell, from fish 4.10.0\n", "{said:?}");
    let first = lines[0].strip_suffix('\n').expect("the first line ends");
    assert_eq!(
        first,
        atomos_version::Identity::of("aosh").to_string(),
        "{said:?}"
    );
    let version = env!("CARGO_PKG_VERSION");
    let unknown = first == format!("aosh {version} (unknown)");
    let clean = first.replacen("-dirty ", " ", 1);
    let stated = has_the_release_form(&clean) && clean.starts_with(&format!("aosh {version} ("));
    assert!(unknown || stated, "{said:?}");
}
