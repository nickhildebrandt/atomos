// SPDX-License-Identifier: GPL-3.0-or-later

//! A component of the shell started as its unit starts it -- by
//! `pidfd_spawn`, standard input `/dev/null`, standard output the test's,
//! standard error a file of the test's, and nothing else; the test's
//! environment, which names the display it reaches in `WAYLAND_DISPLAY`
//! -- and waited for by its pidfd: the one start of the program the
//! window tests and the retained tests share, bare or under a launcher
//! such as memcheck's (`atomos_testkit::retained`).

use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::process::Command;

use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::signal::SignalSet;
use atomos_syscall::spawn::{Descriptor, ProcessGroup, pidfd_spawn};
use atomos_syscall_process::process::{Signal, WaitIdOptions};
use atomos_testkit::timeout::Timeout;

/// The shell's binary, as cargo built it for the tests.
pub(crate) const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-shell");

/// The binary started as a component's unit starts it, with `arguments`
/// (the module's words), standard error `said`: its pidfd.
pub(crate) fn started_as_a_component(arguments: &[&str], said: BorrowedFd<'_>) -> OwnedFd {
    let mut words = vec![OsString::from(PROGRAM)];
    words.extend(arguments.iter().map(OsString::from));
    spawned(&words, &[], said)
}

/// What `command` describes -- a launcher of the binary, its words and
/// the variables it sets or removes -- started as a component's unit
/// starts the binary (the module's words), standard error `said`: its
/// pidfd. `command` is read, never run ([`described`]): the one start
/// stays `spawned`, which [`started_as_a_component`] starts by too.
pub(crate) fn started_by(command: &Command, said: BorrowedFd<'_>) -> OwnedFd {
    let (words, changed) =
        described(command).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    spawned(&words, &changed, said)
}

/// The words and the changed variables of a launcher a unit's start can
/// take: its program, its arguments, and each variable it sets or removes
/// -- all a `Command` says of what it starts that a unit says too.
type Described = (Vec<OsString>, Vec<(OsString, Option<OsString>)>);

atomos_error::error! {
    /// A part of a `Command` a unit's start does not take.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Unread {
        /// A working directory: a component's unit starts it where systemd
        /// starts every service, at the root, and the test where it runs.
        #[error(
            "the launcher names a working directory of its own, {0:?}, which a unit's start does not take"
        )]
        Directory(std::path::PathBuf),
    }
}

/// What `command` says of what it starts, read as a unit's start takes it
/// ([`Described`]); a working directory is refused ([`Unread`]). A
/// `Command`'s standard streams are the start's own (the module's words),
/// and an environment cleared by `env_clear` cannot be asked of it, so a
/// launcher that clears one is not supported: its variables are read as
/// changes of the test's environment.
///
/// # Errors
///
/// [`Unread`] where `command` names a working directory.
pub(crate) fn described(command: &Command) -> Result<Described, Unread> {
    if let Some(directory) = command.get_current_dir() {
        return Err(Unread::Directory(directory.to_owned()));
    }
    let words = std::iter::once(command.get_program().to_owned())
        .chain(command.get_args().map(OsStr::to_owned))
        .collect();
    let changed = command
        .get_envs()
        .map(|(name, value)| (name.to_owned(), value.map(OsStr::to_owned)))
        .collect();
    Ok((words, changed))
}

/// `words` started by `pidfd_spawn`, the first the program, in the test's
/// environment with `changed` set -- or removed, where it names no value
/// -- standard error `said`: its pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "starts the shell as a component's unit starts it (ci/owners.tsv); the component inherits the test's standard output, as a unit's process inherits the one its unit gives it (CONTRIBUTING.md \u{a7}6b)"
)]
fn spawned(
    words: &[OsString],
    changed: &[(OsString, Option<OsString>)],
    said: BorrowedFd<'_>,
) -> OwnedFd {
    let words: Vec<CString> = words
        .iter()
        .map(|word| CString::new(word.as_bytes()).expect("a word without NUL"))
        .collect();
    let argv: Vec<&CStr> = words.iter().map(CString::as_c_str).collect();
    let environment: Vec<CString> = std::env::vars_os()
        .filter(|(name, _)| changed.iter().all(|(changed, _)| changed != name))
        .chain(
            changed
                .iter()
                .filter_map(|(name, value)| Some((name.clone(), value.clone()?))),
        )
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
    pidfd_spawn(
        argv[0],
        &argv,
        &environment,
        &descriptors,
        ProcessGroup::Inherited,
        SignalSet::empty(),
    )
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

/// The number of the process a pidfd names, as the kernel says it in the
/// descriptor's `fdinfo(5)`, read the one way (`atomos_peer::fdinfo`).
pub(crate) fn pid_of(pidfd: &OwnedFd) -> u32 {
    let said = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_peer::fdinfo::read(&said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}
