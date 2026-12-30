// SPDX-License-Identifier: MIT OR Apache-2.0

//! A shell's job control in a process of its own, the session's leader: a
//! program become with an explicit environment; a terminal's hang-up
//! heard with `SIGHUP` ignored or at its default; and a program ended by
//! `SIGPIPE` (roadmap M24.63). The job's starts -- a job in a process group
//! of its own, stopped and continued, and the signals a starter keeps
//! ignored -- stand in `main.rs`'s `job_started`, the one file of these
//! tests that `pidfd_spawn`'s row of `ci/owners.tsv` names.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};

use atomos_error::said;
use atomos_syscall::process::{ChildStatus, execve, setsid};
use atomos_syscall::pseudo_terminal;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Signal, SignalAction, raise, set_signal_action};
use atomos_syscall_process::termios::tcgetsid;
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, check, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_program_become_with_an_environment_sees_that_environment_alone",
        body: a_program_become_with_an_environment_sees_that_environment_alone,
    },
    Test {
        name: "a_hang_up_ends_a_program_at_its_default_and_not_one_that_ignores_it",
        body: a_hang_up_ends_a_program_at_its_default_and_not_one_that_ignores_it,
    },
    Test {
        name: "a_program_ended_by_sigpipe_says_its_number_and_a_shell_141",
        body: a_program_ended_by_sigpipe_says_its_number_and_a_shell_141,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "environment_become",
        run: environment_become,
    },
    Part {
        name: "hang_up_ignored",
        run: hang_up_ignored,
    },
    Part {
        name: "hang_up_at_its_default",
        run: hang_up_at_its_default,
    },
    Part {
        name: "pipe_broken",
        run: pipe_broken,
    },
    Part {
        name: "pipe_raised",
        run: pipe_raised,
    },
    Part {
        name: "pipe_raised_in_a_shell",
        run: pipe_raised_in_a_shell,
    },
];

/// A failed call's words: what was done, and what the kernel said.
pub(crate) fn failed(what: &'static str) -> impl Fn(Errno) -> String {
    move |error| format!("{what}: {}", said(&error))
}

/// Bytes typed on the terminal's controlling side.
pub(crate) fn typed(controller: &OwnedFd, bytes: &[u8]) -> Result<(), String> {
    std::fs::File::from(
        controller
            .try_clone()
            .map_err(|error| format!("a copy: {}", said(&error)))?,
    )
    .write_all(bytes)
    .map_err(|error| format!("typed: {}", said(&error)))
}

/// Verifies: SC-9, REQ-SYSCALL-124, M24.63 (`execve` with an explicit environment). Technique:
/// equivalence partition -- a program there, given two variables, and one
/// that is not there. Oracle: the program's own `/proc/self/environ`
/// (proc(5)), read by `cat` as a black box, and execve(2)'s `ENOENT`.
#[expect(
    clippy::disallowed_methods,
    reason = "execve, asked here of a program that is not there, which leaves this process as it is (ci/owners.tsv)"
)]
fn a_program_become_with_an_environment_sees_that_environment_alone() -> Result<(), Failed> {
    // Refused before anything of this process changes: it goes on.
    assert_eq!(
        execve(c"/nonexistent/atomos", &[c"atomos"], &[c"ATOMOS_A=1"]),
        Errno::NOENT
    );
    let (mut reader, writer) =
        std::io::pipe().map_err(|error| format!("a pipe: {}", said(&error)))?;
    let ended = ran("environment_become", Start::bare().with(writer.as_fd(), 1))?;
    drop(writer);
    ended.passed()?;
    let mut environment = Vec::new();
    reader
        .read_to_end(&mut environment)
        .map_err(|error| format!("its environment: {}", said(&error)))?;
    assert_eq!(environment, b"ATOMOS_A=1\0ATOMOS_B=two words\0");
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "execve, which this child runs to become a program with an environment of its own (ci/owners.tsv)"
)]
fn environment_become() -> Result<(), String> {
    let missing = execve(c"/nonexistent/atomos", &[c"atomos"], &[]);
    check(missing == Errno::NOENT, || format!("missing: {missing:?}"))?;
    let error = execve(
        c"/bin/cat",
        &[c"cat", c"/proc/self/environ"],
        &[c"ATOMOS_A=1", c"ATOMOS_B=two words"],
    );
    Err(format!("/bin/cat: {}", said(&error)))
}

/// Verifies: REQ-SYSCALL-123, M24.63 (a hang-up heard at the disposition set). Technique:
/// equivalence partition -- `SIGHUP` ignored, and at its default -- in a
/// session's leader whose terminal hangs up as its controlling side
/// closes. Oracle: signal(7) and the hang-up of pty(7): the session's
/// leader is sent `SIGHUP`, whose default ends it, and the terminal reads
/// as ended after; `SigIgn` of `/proc/self/status` (proc(5)) and the wait
/// status.
fn a_hang_up_ends_a_program_at_its_default_and_not_one_that_ignores_it() -> Result<(), Failed> {
    ran("hang_up_ignored", Start::bare())?.passed()?;
    let default = ran("hang_up_at_its_default", Start::bare())?;
    assert_eq!(
        default.status,
        ChildStatus::Killed(Signal::HUP),
        "{}",
        default.said
    );
    Ok(())
}

/// This process, a session's leader with a pseudo-terminal of its own,
/// `SIGHUP` set to `action`, its terminal hung up by its controlling side
/// closed; what the terminal reads after, its end.
fn hung_up(action: SignalAction) -> Result<(), String> {
    let leader = setsid().map_err(failed("a session"))?;
    let terminal = pseudo_terminal::open().map_err(failed("a pseudo-terminal"))?;
    let mut side = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(terminal.path())
        .map_err(|error| format!("the terminal: {}", said(&error)))?;
    check(tcgetsid(&side) == Ok(leader), || {
        "the terminal controls the session".to_owned()
    })?;
    set_signal_action(Signal::HUP, action).map_err(failed("SIGHUP's disposition"))?;
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("its status: {}", said(&error)))?;
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .ok_or_else(|| format!("no mask in {status}"))?;
    let ignored = action == SignalAction::Ignore;
    check(mask & 1 == u64::from(ignored), || {
        format!("SIGHUP, bit 0, ignored {ignored}: {mask:#x}")
    })?;
    // The controlling side closed: the kernel hangs the terminal up.
    drop(terminal);
    let mut rest = Vec::new();
    let read = side
        .read_to_end(&mut rest)
        .map_err(|error| format!("the terminal hung up: {}", said(&error)))?;
    check(read == 0, || format!("read {rest:?} once hung up"))
}

fn hang_up_ignored() -> Result<(), String> {
    hung_up(SignalAction::Ignore)
}

fn hang_up_at_its_default() -> Result<(), String> {
    hung_up(SignalAction::Default)
}

/// Verifies: M24.63 (a command ends by `SIGPIPE` as GNU's do). Technique:
/// equivalence partition -- a write to a pipe nobody reads, the signal
/// raised, and the status a shell says of it. Oracle: pipe(7) and
/// signal(7): a write to a pipe without a reader sends `SIGPIPE`, whose
/// default ends the process; POSIX's shell: the status of a command a
/// signal ended is 128 and its number, 141.
fn a_program_ended_by_sigpipe_says_its_number_and_a_shell_141() -> Result<(), Failed> {
    for part in ["pipe_broken", "pipe_raised"] {
        let ended = ran(part, Start::bare())?;
        assert_eq!(
            ended.status,
            ChildStatus::Killed(Signal::PIPE),
            "{part}: {}",
            ended.said
        );
    }
    let shell = ran("pipe_raised_in_a_shell", Start::bare())?;
    shell.passed()?;
    assert_eq!(shell.said.trim(), "141");
    Ok(())
}

fn pipe_broken() -> Result<(), String> {
    set_signal_action(Signal::PIPE, SignalAction::Default).map_err(failed("SIGPIPE's default"))?;
    let (reader, mut writer) =
        std::io::pipe().map_err(|error| format!("a pipe: {}", said(&error)))?;
    drop(reader);
    let written = writer.write_all(b"nobody reads this");
    Err(format!("the write returned: {written:?}"))
}

fn pipe_raised() -> Result<(), String> {
    set_signal_action(Signal::PIPE, SignalAction::Default).map_err(failed("SIGPIPE's default"))?;
    raise(Signal::PIPE).map_err(failed("raised"))?;
    Err("SIGPIPE did not end the process".to_owned())
}

#[expect(
    clippy::disallowed_methods,
    reason = "execve, which this child runs to become a shell that starts the part again (ci/owners.tsv)"
)]
fn pipe_raised_in_a_shell() -> Result<(), String> {
    let program =
        std::env::current_exe().map_err(|error| format!("the test's program: {}", said(&error)))?;
    let program = std::ffi::CString::new(std::os::unix::ffi::OsStringExt::into_vec(
        program.into_os_string(),
    ))
    .map_err(|error| said(&error))?;
    let child = std::ffi::CString::new(crate::CHILD).map_err(|error| said(&error))?;
    let environment: Vec<std::ffi::CString> = std::env::vars_os()
        .filter_map(|(name, value)| {
            let mut entry = std::os::unix::ffi::OsStringExt::into_vec(name);
            entry.push(b'=');
            entry.extend(std::os::unix::ffi::OsStringExt::into_vec(value));
            std::ffi::CString::new(entry).ok()
        })
        .collect();
    let environment: Vec<&std::ffi::CStr> = environment
        .iter()
        .map(std::ffi::CString::as_c_str)
        .collect();
    let error = execve(
        c"/bin/sh",
        &[
            c"sh",
            c"-c",
            c"\"$0\" \"$1\" pipe_raised; echo $? >&2",
            &program,
            &child,
        ],
        &environment,
    );
    Err(format!("/bin/sh: {}", said(&error)))
}
