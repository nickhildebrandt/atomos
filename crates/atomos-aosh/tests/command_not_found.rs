// SPDX-License-Identifier: GPL-2.0-only

//! What the built Shell answers for a command it cannot run: the familiar
//! file's message for a command of another system that atomos does not
//! ship (D-20261223-0338), read by `fish_command_not_found`
//! (`share/functions/fish_command_not_found.fish`, which states the file's
//! form), and the interpreter's message for a script whose `#!` names a
//! `fish` that is not there (the corecommands study's strand shell2, B.4):
//! in both the status is 127.

use std::path::Path;
use std::process::{Command, Output, Stdio};

/// A familiar file of every kind of line its form has: a comment, one
/// with a tab in it, a command's form before its line of the empty form, a
/// form of a word in its place, and a line without a message. `\x1f` is
/// the regular expression's spelling of U+001F, the character after each
/// argument.
const FAMILIAR: &str = "# a comment line says nothing\n\
    #lsblk\t\ta line made a comment answers nothing\n\
    lsblk\t(?:^|\\x1f)-[a-z]*f[a-z]*\\x1f\tlsblk -f: the specific form\n\
    lsblk\t\tlsblk: any other form\n\
    ip\t^(?:a|addr|address)\\x1f\tip address: the form of a word\n\
    broken\t-x\n";

/// A command no system has, so that no `PATH` finds it.
const UNKNOWN: &str = "command-of-no-system";

/// What the Shell said, and the status its script ended with.
struct Said {
    /// Its standard output.
    output: String,
    /// Its standard error.
    complaint: String,
    /// The status it ended with.
    status: Option<i32>,
}

/// `script` run by the built Shell without configuration, in a scratch
/// home `home`, with `FAMILIAR` naming `familiar` and `DIRECTORY` naming
/// `home`, and the test's `PATH`.
#[expect(
    clippy::disallowed_methods,
    reason = "the Shell links no atomos_testkit until a block offers it as a shared part \
              (D-20261230-0011-4), so not its starter; the program started is the one built, \
              given one script without configuration, which reaches no bus and ends when the \
              script does (a row of ci/bounded-programs.tsv)"
)]
fn aosh(script: &str, home: &Path, familiar: &Path) -> Said {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_aosh"))
        .args(["--no-config", "-c", script])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("FAMILIAR", familiar)
        .env("DIRECTORY", home)
        .stdin(Stdio::null())
        .output()
        .expect("aosh runs");
    Said {
        output: String::from_utf8(stdout).expect("aosh says text"),
        complaint: String::from_utf8(stderr).expect("aosh says text"),
        status: status.code(),
    }
}

/// A scratch home holding the familiar file [`FAMILIAR`]: the Shell's own
/// temporary directory, as its other tests make theirs, until the block
/// that retires `atomos-aosh-tempfile` (decision 0441) gives the Shell's
/// tests `tempfile`'s under `CARGO_TARGET_TMPDIR`.
fn home() -> atomos_aosh_tempfile::TempDir {
    let home = atomos_aosh_tempfile::new_dir().expect("a scratch directory");
    std::fs::write(home.path().join("familiar"), FAMILIAR).expect("the familiar file is written");
    home
}

/// The familiar file's answer to `line`, a command line of words: what the
/// reader printed, and its status.
fn answer(home: &Path, familiar: &Path, line: &str) -> (String, String) {
    let said = aosh(
        &format!(
            "functions -q fish_command_not_found; __fish_familiar $FAMILIAR {line}; echo $status"
        ),
        home,
        familiar,
    );
    assert_eq!(said.status, Some(0), "{line}: {}", said.complaint);
    (said.complaint, said.output)
}

/// Verifies: REQ-SHELL-482.
/// Technique: decision table -- the command named or not, a form that
/// matches or not, a line of the empty form, an argument that holds U+001F,
/// a command spelled with a regular expression's characters, a line made a
/// comment, a line without a message, no file. Oracle: the familiar file's
/// lines ([`FAMILIAR`]) and the form the reader's file states for them.
#[test]
fn the_familiar_file_answers_by_its_first_line_whose_form_matches() {
    let home = home();
    let familiar = home.path().join("familiar");
    let answered = |line: &str| answer(home.path(), &familiar, line);
    for (line, said) in [
        ("lsblk -f", "lsblk -f: the specific form\n"),
        ("lsblk -o name -bf", "lsblk -f: the specific form\n"),
        ("lsblk -a", "lsblk: any other form\n"),
        ("lsblk", "lsblk: any other form\n"),
        ("lsblk -f\\x1f", "lsblk: any other form\n"),
        ("ip addr show", "ip address: the form of a word\n"),
    ] {
        assert_eq!(
            answered(line),
            (said.to_owned(), "0\n".to_owned()),
            "{line}"
        );
    }
    for unanswered in ["ip route", "rsync a b", "l.blk -f", "Lsblk", "'#lsblk'"] {
        assert_eq!(
            answered(unanswered),
            (String::new(), "1\n".to_owned()),
            "{unanswered}"
        );
    }
    let (complaint, output) = answered("broken -x");
    assert_eq!(output, "1\n");
    assert_eq!(
        complaint,
        format!(
            "aosh: {}: the line of broken gives no message\n",
            familiar.display()
        )
    );
    let absent = home.path().join("absent");
    assert_eq!(
        answer(home.path(), &absent, "lsblk -f"),
        (String::new(), "1\n".to_owned())
    );
}

/// Verifies: REQ-SHELL-482.
/// Technique: scenario, both answers of the familiar file's reader, which
/// is put in place of the one under the first test so that a command not
/// found reaches it. Oracle: the familiar file's place, the language's data
/// directory's `familiar` (`/usr/share/aosh/familiar` on an image), and
/// POSIX.1-2024, XCU 2.9.1.1 (a command no search finds ends with 127); the
/// default handler's message as fish's own check
/// `tests/checks/command-not-found.fish` holds it.
#[test]
fn a_command_not_found_is_answered_from_the_language_s_familiar_file_with_127() {
    let home = home();
    let familiar = home.path().join("familiar");
    for (returned, answered) in [("0", true), ("1", false)] {
        let said = aosh(
            &format!(
                "functions -q fish_command_not_found
                function __fish_familiar; echo asked $argv >&2; return {returned}; end
                echo $__fish_data_dir
                {UNKNOWN} a b
                echo $status"
            ),
            home.path(),
            &familiar,
        );
        let (data, status) = said
            .output
            .split_once('\n')
            .expect("the data directory, then the status");
        assert_eq!(status, "127\n", "{}", said.complaint);
        let mut complaint = said.complaint.lines();
        assert_eq!(
            complaint.next(),
            Some(format!("asked {data}/familiar {UNKNOWN} a b").as_str()),
            "{}",
            said.complaint
        );
        let unknown = complaint
            .next()
            .is_some_and(|line| line.ends_with(&format!("Unknown command: {UNKNOWN}")));
        assert_eq!(unknown, !answered, "{}", said.complaint);
    }
}

/// Verifies: REQ-SHELL-482.
/// Technique: scenario, over the one program built, whose language's data
/// hold no familiar file: the table of familiar commands fills it on an
/// image. Oracle: POSIX.1-2024, XCU 2.9.1.1 (a command no search finds ends
/// with 127), and the default handler's message as fish's own check
/// `tests/checks/command-not-found.fish` holds it.
#[test]
fn a_command_no_familiar_line_answers_is_unknown_and_ends_with_127() {
    let home = home();
    let said = aosh(
        &format!("{UNKNOWN} a b"),
        home.path(),
        &home.path().join("familiar"),
    );
    assert_eq!(said.status, Some(127), "{}", said.complaint);
    assert!(said.output.is_empty(), "{}", said.output);
    assert!(
        said.complaint
            .lines()
            .next()
            .is_some_and(|line| line.ends_with(&format!("Unknown command: {UNKNOWN}"))),
        "{}",
        said.complaint
    );
}

/// Verifies: REQ-SHELL-483.
/// Technique: scenario, both ways a script names fish -- its path, and
/// `env` finding it by `PATH` -- with no fish on either. Oracle: the
/// kernel's `execve(2)` (ENOENT for an interpreter that is not there),
/// POSIX.1-2024, XCU 2.9.1.1 (a command not found ends with 127) and XCU
/// `env` (127 where the utility is not found), and the corecommands study's
/// strand shell2, B.4 (the interpreter's message names the file it wanted).
#[test]
fn a_script_whose_interpreter_is_a_fish_that_is_not_there_ends_with_127() {
    let home = home();
    let familiar = home.path().join("familiar");
    let directory = home.path().display().to_string();
    let said = aosh(
        "printf '#!%s/fish\\necho ran\\n' $DIRECTORY >$DIRECTORY/script
        chmod +x $DIRECTORY/script
        $DIRECTORY/script
        echo $status",
        home.path(),
        &familiar,
    );
    assert_eq!(said.output, "127\n", "{}", said.complaint);
    assert!(
        said.complaint
            .lines()
            .any(|line| line.contains("interpreter") && line.contains(&format!("{directory}/fish"))),
        "the message names the interpreter it did not find: {}",
        said.complaint
    );

    let said = aosh(
        "printf '#!/usr/bin/env fish\\necho ran\\n' >$DIRECTORY/script
        chmod +x $DIRECTORY/script
        set -x PATH $DIRECTORY
        $DIRECTORY/script
        echo $status",
        home.path(),
        &familiar,
    );
    assert_eq!(said.output, "127\n", "{}", said.complaint);
    assert!(
        said.complaint
            .lines()
            .any(|line| line.contains("fish") && !line.contains(&directory)),
        "env names the fish it did not find: {}",
        said.complaint
    );
}
