// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line, through the built binary: one role, read by the
//! tree (`atomos_shell::command_line`); anything else refused in GNU's
//! words with the usage status, 2, before anything opens; a compositor's
//! socket `WAYLAND_DISPLAY` does not name or that is not there refused
//! with 1.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;

use atomos_desktop_testkit::harness::Test;
use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_COMPONENT_NOT_STARTED;
use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
use atomos_syscall_process::process::{Signal, WaitIdOptions};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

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
    ]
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
    format!(
        "<{}>[{}] {why}",
        Priority::Error.level(),
        SHELL_COMPONENT_NOT_STARTED.name
    )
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

/// The binary started as a component's unit starts it, by `pidfd_spawn`
/// with `arguments`: standard input `/dev/null`, standard output the
/// test's, standard error `said`, and nothing else; the test's environment,
/// which names the headless display's socket. Its pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "starts the shell as a component's unit starts it (ci/owners.tsv); the component inherits the test's standard output, as a unit's process inherits the one its unit gives it (CONTRIBUTING.md \u{a7}6b)"
)]
pub(crate) fn started_as_a_component(arguments: &[&str], said: BorrowedFd<'_>) -> OwnedFd {
    let program = CString::new(env!("CARGO_BIN_EXE_atomos-shell")).expect("a path");
    let arguments: Vec<CString> = arguments
        .iter()
        .map(|argument| CString::new(*argument).expect("an argument"))
        .collect();
    let mut argv: Vec<&CStr> = vec![&program];
    argv.extend(arguments.iter().map(CString::as_c_str));
    let environment: Vec<CString> = std::env::vars_os()
        .map(|(name, value)| {
            CString::new([name.as_bytes(), b"=", value.as_bytes()].concat()).expect("a variable")
        })
        .collect();
    let environment: Vec<&CStr> = environment.iter().map(CString::as_c_str).collect();
    let null = std::fs::File::open("/dev/null").expect("/dev/null");
    let output = std::io::stdout();
    let descriptors = [
        Descriptor {
            source: null.as_fd(),
            number: 0,
        },
        Descriptor {
            source: output.as_fd(),
            number: 1,
        },
        Descriptor {
            source: said,
            number: 2,
        },
    ];
    pidfd_spawn(&program, &argv, &environment, &descriptors)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// How the process of `pidfd` ended, waited for `within` at most: killed
/// and the test failed where it still runs then.
pub(crate) fn ended_within(pidfd: &OwnedFd, within: Timeout) -> ChildStatus {
    // A process's pidfd is readable once it ended (pidfd_open(2)).
    if !atomos_testkit::peers::readable(pidfd, within) {
        let _ = pidfd_send_signal(pidfd, Signal::KILL);
        panic!("the component did not end within {:?}", within.duration());
    }
    waitid_pidfd(pidfd, WaitIdOptions::EXITED | WaitIdOptions::NOHANG)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .unwrap_or_else(|| panic!("the component's pidfd was readable before it ended"))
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
    let directory = tempfile::tempdir().expect("a directory");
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
        atomos_desktop_testkit::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-shell")),
            &atomos_shell::command_line::COMMAND_LINE,
        ),
        Vec::<String>::new()
    );
}
