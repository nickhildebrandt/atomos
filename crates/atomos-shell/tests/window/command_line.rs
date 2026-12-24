// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line, through the built binary: one role, named exactly;
//! anything else refused with a clear message and exit code 1, as is a
//! socket the compositor's variable does not name or that is not there.

use std::ffi::{CStr, CString};
use std::io::Read as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;

use atomos_desktop_testkit::harness::Test;
use atomos_shell::connection;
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
            "command_line::a_socket_not_named_is_refused",
            a_socket_not_named_is_refused,
        ),
        test(
            "command_line::a_socket_not_handed_on_is_refused",
            a_socket_not_handed_on_is_refused,
        ),
        test(
            "command_line::the_program_says_its_version",
            the_program_says_its_version,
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

fn an_unknown_role_is_refused() {
    let (code, said) = run(&["dock"], &[]);
    assert_eq!(code, Some(1));
    assert!(
        said.contains(
            "atomos-shell: \"dock\" is no role of the shell: it is one of panel, overview or switcher"
        ),
        "{said}"
    );
    let (code, said) = run(&[], &[]);
    assert_eq!(code, Some(1));
    assert!(
        said.contains("usage: atomos-shell panel|overview|switcher"),
        "{said}"
    );
}

/// The binary started as the compositor starts a component, by
/// `pidfd_spawn` with `arguments`: standard input `/dev/null`, standard
/// output the test's, standard error `said`, `socket` at descriptor 3
/// where there is one and nothing else; the test's environment with
/// `ATOMOS_SHELL_SOCKET=3`. Its pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "starts the shell as the compositor's supervisor starts a component (ci/owners.tsv); the component inherits the test's standard output, as the compositor hands on its own; nothing is written to it here (CONTRIBUTING.md \u{a7}6b)"
)]
pub(crate) fn started_as_a_component(
    arguments: &[&str],
    socket: Option<BorrowedFd<'_>>,
    said: BorrowedFd<'_>,
) -> OwnedFd {
    let program = CString::new(env!("CARGO_BIN_EXE_atomos-shell")).expect("a path");
    let arguments: Vec<CString> = arguments
        .iter()
        .map(|argument| CString::new(*argument).expect("an argument"))
        .collect();
    let mut argv: Vec<&CStr> = vec![&program];
    argv.extend(arguments.iter().map(CString::as_c_str));
    let mut environment: Vec<CString> = std::env::vars_os()
        .filter(|(name, _)| name.as_bytes() != connection::VARIABLE.as_bytes())
        .map(|(name, value)| {
            CString::new([name.as_bytes(), b"=", value.as_bytes()].concat()).expect("a variable")
        })
        .collect();
    environment.push(CString::new(format!("{}=3", connection::VARIABLE)).expect("the variable"));
    let environment: Vec<&CStr> = environment.iter().map(CString::as_c_str).collect();
    let null = std::fs::File::open("/dev/null").expect("/dev/null");
    let output = std::io::stdout();
    let mut descriptors = vec![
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
    descriptors.extend(socket.map(|source| Descriptor { source, number: 3 }));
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

/// The binary started as a component with `socket` at descriptor 3: how it
/// ended, and what it said on standard error.
fn run_as_a_component(socket: Option<BorrowedFd<'_>>) -> (ChildStatus, String) {
    let (mut reader, writer) =
        std::io::pipe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let process = started_as_a_component(&["panel"], socket, writer.as_fd());
    drop(writer);
    let status = ended_within(&process, Timeout::Start);
    let mut said = String::new();
    reader
        .read_to_string(&mut said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (status, said)
}

fn a_socket_not_named_is_refused() {
    let (code, said) = run(&["panel"], &[("ATOMOS_SHELL_SOCKET", "none")]);
    assert_eq!(code, Some(1));
    assert!(
        said.contains(
            "the compositor's socket could not be taken: ATOMOS_SHELL_SOCKET=\"none\" names no descriptor a process is handed"
        ),
        "{said}"
    );
    // A standard stream's number is no descriptor a process is handed,
    // whatever the process holds there.
    let (code, said) = run(&["panel"], &[("ATOMOS_SHELL_SOCKET", "0")]);
    assert_eq!(code, Some(1));
    assert!(
        said.contains("ATOMOS_SHELL_SOCKET=\"0\" names no descriptor a process is handed"),
        "{said}"
    );
}

fn a_socket_not_handed_on_is_refused() {
    // Named, but nothing at 3.
    let (status, said) = run_as_a_component(None);
    assert_eq!(status, ChildStatus::Exited(1), "{said}");
    assert!(
        said.contains(
            "atomos-shell: the compositor's socket could not be taken: descriptor 3 is not open"
        ),
        "{said}"
    );
    // A file at 3 that is no socket.
    let file = std::fs::File::open("/dev/null").expect("/dev/null");
    let (status, said) = run_as_a_component(Some(file.as_fd()));
    assert_eq!(status, ChildStatus::Exited(1), "{said}");
    assert!(
        said.contains(
            "atomos-shell: the compositor's socket could not be taken: ATOMOS_SHELL_SOCKET names descriptor 3, which is no socket"
        ),
        "{said}"
    );
}

/// `--version` says the program and its version, as every atomos program
/// does (decision 0068), and opens nothing.
fn the_program_says_its_version() {
    let output = Run::new(env!("CARGO_BIN_EXE_atomos-shell"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-shell"))
    );
}
