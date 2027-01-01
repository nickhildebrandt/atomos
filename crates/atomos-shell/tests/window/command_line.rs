// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line, through the built binary: one role, read by the
//! tree (`atomos_shell::command_line`); anything else refused in GNU's
//! words with the usage status, 2, before anything opens; a compositor's
//! socket `WAYLAND_DISPLAY` does not name or that is not there refused
//! with 1.

use std::ffi::OsString;
use std::path::PathBuf;

use atomos_desktop_testkit::harness::Test;
use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_COMPONENT_NOT_STARTED;
use atomos_testkit::run::Run;

use crate::common::component::Unread;
use crate::test;

pub(crate) fn command_line_tests() -> Vec<Test> {
    vec![
        test(
            "command_line::an_unknown_role_is_refused",
            an_unknown_role_is_refused,
        ),
        test(
            "command_line::a_wrong_command_line_is_refused_before_anything_opens",
            a_wrong_command_line_is_refused_before_anything_opens,
        ),
        test(
            "command_line::a_socket_not_named_is_refused",
            a_socket_not_named_is_refused,
        ),
        test(
            "command_line::a_socket_not_there_is_refused",
            a_socket_not_there_is_refused,
        ),
        test(
            "command_line::the_command_line_is_answered_as_its_tree_says",
            answered,
        ),
        test(
            "command_line::a_launcher_s_words_and_variables_are_read",
            a_launcher_s_words_and_variables_are_read,
        ),
        test(
            "command_line::a_launcher_with_a_directory_of_its_own_is_refused",
            a_launcher_with_a_directory_of_its_own_is_refused,
        ),
    ]
}

/// Verifies: M0.308. Technique: partition. Oracle: specification.
///
/// A launcher's program, its arguments and each variable it sets or
/// removes are what a unit's start takes of it.
fn a_launcher_s_words_and_variables_are_read() {
    let mut launcher = atomos_testkit::run::command("valgrind");
    launcher
        .arg(crate::common::component::PROGRAM)
        .env("WAYLAND_DISPLAY", "/run/world/wayland-0")
        .env_remove("DEBUGINFOD_URLS");
    let (words, changed) = crate::common::component::described(&launcher)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        words,
        [
            OsString::from("valgrind"),
            OsString::from(crate::common::component::PROGRAM)
        ]
    );
    assert!(changed.contains(&(
        OsString::from("WAYLAND_DISPLAY"),
        Some(OsString::from("/run/world/wayland-0"))
    )));
    assert!(changed.contains(&(OsString::from("DEBUGINFOD_URLS"), None)));
}

/// Verifies: M0.308. Technique: partition. Oracle: specification.
///
/// A launcher that names a working directory of its own is refused, never
/// started elsewhere than it asked: a unit's start takes none.
fn a_launcher_with_a_directory_of_its_own_is_refused() {
    let mut launcher = atomos_testkit::run::command(crate::common::component::PROGRAM);
    launcher.current_dir("/srv");
    assert_eq!(
        crate::common::component::described(&launcher),
        Err(Unread::Directory(PathBuf::from("/srv")))
    );
}

/// The binary run with `arguments` and `environment`: its exit code and
/// what it said on standard error.
fn run(arguments: &[&str], environment: &[(&str, &str)]) -> (Option<i32>, String) {
    let mut run = Run::new(env!("CARGO_BIN_EXE_atomos-shell")).args(arguments);
    for (key, value) in environment {
        run = run.env(key, value);
    }
    let output = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The entry a component that could not start says, as its standard error
/// shows it -- its priority and its message's name, `<3>[name] ` -- then
/// `why`: an entry read by its identity, never by its prose (decision
/// 0256).
fn not_started(why: &str) -> String {
    atomos_journal::entry::Entry::new(Priority::Error, &SHELL_COMPONENT_NOT_STARTED, why)
        .text()
        .trim_end_matches('\n')
        .to_owned()
}

/// What the program says to a word that names no role:
/// GNU's refusal of an operand, the roles listed, and its pointer to the
/// help.
const UNKNOWN: &str = "invalid argument 'dock' for 'ROLE'\nValid arguments are:\n  - 'panel'\n  \
                       - 'overview'\n  - 'switcher'\n  - 'close-dialog'\n";

/// Verifies: REQ-ARG-16. Technique: partition -- a word of no role, no
/// word. Oracle: specification (GNU's refusal of an argument and of a
/// missing operand, with the usage status 2).
fn an_unknown_role_is_refused() {
    let program = env!("CARGO_BIN_EXE_atomos-shell");
    let pointer = format!("Try '{program} --help' for more information.\n");
    let (code, said) = run(&["dock"], &[]);
    assert_eq!(code, Some(2));
    assert_eq!(said, format!("{program}: {UNKNOWN}{pointer}"));
    let (code, said) = run(&[], &[]);
    assert_eq!(code, Some(2));
    assert_eq!(said, format!("{program}: missing role operand\n{pointer}"));
}

/// Verifies: REQ-ARG-16. Technique: partition -- a refused command line
/// with no compositor's socket named. Oracle: specification (the command
/// line is read before anything starts): a command line that names no
/// role is refused before anything starts -- it is the role the program
/// says is wrong, in GNU's lines and nothing else, no display, font or
/// bus opened, whose messages a unit failing at every start would put in
/// the journal at each start.
fn a_wrong_command_line_is_refused_before_anything_opens() {
    let program = env!("CARGO_BIN_EXE_atomos-shell");
    let (code, said) = run(&["dock"], &[("WAYLAND_DISPLAY", "")]);
    assert_eq!(code, Some(2));
    assert_eq!(
        said,
        format!("{program}: {UNKNOWN}Try '{program} --help' for more information.\n")
    );
}

fn a_socket_not_named_is_refused() {
    let (code, said) = run(&["panel"], &[("WAYLAND_DISPLAY", "")]);
    assert_eq!(code, Some(1));
    assert!(
        said.contains(&not_started(
            "WAYLAND_DISPLAY names no socket of the compositor's"
        )),
        "{said}"
    );
    // A name without the directory it is in.
    let (code, said) = run(
        &["panel"],
        &[
            ("WAYLAND_DISPLAY", "wayland-9"),
            ("XDG_RUNTIME_DIR", "run/user"),
        ],
    );
    assert_eq!(code, Some(1));
    assert!(
        said.contains(&not_started(
            "WAYLAND_DISPLAY=\"wayland-9\" is a name in XDG_RUNTIME_DIR, which is unset or no \
             absolute path"
        )),
        "{said}"
    );
}

fn a_socket_not_there_is_refused() {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the program connects to the socket by its path.
    let directory =
        atomos_testkit::shallow::directory("shell-wayland").expect("a directory of the test's own");
    let socket = directory.path().join("wayland-9");
    let (code, said) = run(
        &["panel"],
        &[("WAYLAND_DISPLAY", socket.to_str().expect("a path"))],
    );
    assert_eq!(code, Some(1));
    assert!(
        said.contains(&not_started(&format!(
            "the compositor's socket {} could not be connected to: No such file or directory",
            socket.display()
        ))),
        "{said}"
    );
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word the program does not know. Oracle: specification (the tree,
/// `atomos_shell::command_line::COMMAND_LINE`: its help, the version line
/// of decision 0068, GNU's refusal), each answered before the program
/// opens a display.
fn answered() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-shell")),
            &atomos_shell::command_line::COMMAND_LINE,
        ),
        Vec::<String>::new()
    );
}
