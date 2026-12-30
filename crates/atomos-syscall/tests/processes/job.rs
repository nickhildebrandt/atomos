// SPDX-License-Identifier: Apache-2.0

//! A shell's job control in a process of its own, the session's leader: a
//! job started in a process group of its own, in the foreground of its
//! terminal or in the background, stopped from the terminal and continued,
//! its next process joined to its group; a program become with an
//! explicit environment; a terminal's hang-up heard with `SIGHUP` ignored
//! or at its default; and a program ended by `SIGPIPE` (roadmap M24.63).

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};

use atomos_error::said;
use atomos_syscall::process::{ChildStatus, execve, pidfd_getpid, setsid};
use atomos_syscall::pseudo_terminal;
use atomos_syscall::signal::SignalSet;
use atomos_syscall::spawn::{Descriptor, ProcessGroup, pidfd_spawn};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    Pid, Signal, SignalAction, WaitId, WaitIdOptions, WaitStatus, getpgrp, kill_process_group,
    note_signals, noted_signal, raise, set_signal_action,
};
use atomos_syscall_process::termios::{tcgetpgrp, tcgetsid, tcsetpgrp};
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, check, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_job_is_started_in_a_group_of_its_own_given_the_terminal_stopped_and_continued",
        body: a_job_is_started_in_a_group_of_its_own_given_the_terminal_stopped_and_continued,
    },
    Test {
        name: "a_program_become_with_an_environment_sees_that_environment_alone",
        body: a_program_become_with_an_environment_sees_that_environment_alone,
    },
    Test {
        name: "a_hang_up_ends_a_program_at_its_default_and_not_one_that_ignores_it",
        body: a_hang_up_ends_a_program_at_its_default_and_not_one_that_ignores_it,
    },
    Test {
        name: "a_signal_ignored_and_named_stays_ignored_in_the_child_and_no_other",
        body: a_signal_ignored_and_named_stays_ignored_in_the_child_and_no_other,
    },
    Test {
        name: "a_program_ended_by_sigpipe_says_its_number_and_a_shell_141",
        body: a_program_ended_by_sigpipe_says_its_number_and_a_shell_141,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "job_controlled",
        run: job_controlled,
    },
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
        name: "kept_ignored",
        run: kept_ignored,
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
fn failed(what: &'static str) -> impl Fn(Errno) -> String {
    move |error| format!("{what}: {}", said(&error))
}

/// The process group and the terminal's foreground group of the process
/// `pid`, fields 5 and 8 of its `/proc/<pid>/stat` (proc(5)).
fn groups_of(pid: Pid) -> Result<(String, String), String> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero()))
        .map_err(|error| format!("its stat: {}", said(&error)))?;
    // The fields after the command's name, which is in parentheses, from
    // the third, the state, on.
    let fields: Vec<&str> = stat
        .rsplit_once(") ")
        .map_or_else(Vec::new, |(_, rest)| rest.split(' ').collect());
    match (fields.get(2), fields.get(5)) {
        (Some(group), Some(foreground)) => Ok(((*group).to_owned(), (*foreground).to_owned())),
        _ => Err(format!("no groups in {stat}")),
    }
}

/// What became of the child `process` names, once it is in a state
/// `options` asks.
fn changed(process: &OwnedFd, options: WaitIdOptions) -> Result<WaitStatus, String> {
    atomos_syscall_process::process::waitid(WaitId::Pidfd(process.as_fd()), options)
        .map_err(failed("a wait"))?
        .map(|waited| waited.status)
        .ok_or_else(|| "no child in the state asked".to_owned())
}

/// Bytes typed on the terminal's controlling side.
fn typed(controller: &OwnedFd, bytes: &[u8]) -> Result<(), String> {
    std::fs::File::from(
        controller
            .try_clone()
            .map_err(|error| format!("a copy: {}", said(&error)))?,
    )
    .write_all(bytes)
    .map_err(|error| format!("typed: {}", said(&error)))
}

/// `/bin/cat` started with `terminal` as its input and `output` as its
/// output, in the process group `group` says.
#[expect(
    clippy::disallowed_methods,
    reason = "the job a shell starts, the starter's process group and foreground under test (ci/owners.tsv)"
)]
fn cat(
    terminal: &std::fs::File,
    output: &std::io::PipeWriter,
    group: ProcessGroup<'_>,
) -> Result<OwnedFd, String> {
    pidfd_spawn(
        c"/bin/cat",
        &[c"cat"],
        &[],
        &[
            Descriptor {
                source: terminal.as_fd(),
                number: 0,
            },
            Descriptor {
                source: output.as_fd(),
                number: 1,
            },
        ],
        group,
        SignalSet::empty(),
    )
    .map_err(failed("cat started"))
}

/// Verifies: REQ-SYSCALL-125, M24.63 (a job's process group and the terminal's foreground,
/// set in the child by the starter; the stop/continue wait; `tcsetpgrp`
/// and `SIGTTOU` ignored as a shell takes its terminal back). Technique:
/// state transition -- a background job's read, a foreground job's read,
/// its suspension from the terminal, the terminal taken back, the job
/// continued in the background and in the foreground, a next process
/// joined, the job ended. Oracle: `/proc/<pid>/stat`'s group and
/// foreground group (proc(5)); wait(2)'s stopped and continued children;
/// termios(3): a background group's read is sent `SIGTTIN`, the suspend
/// character `SIGTSTP` to the foreground group.
fn a_job_is_started_in_a_group_of_its_own_given_the_terminal_stopped_and_continued()
-> Result<(), Failed> {
    ran("job_controlled", Start::bare())?.passed()
}

/// A job started in the background of `side`, the terminal of `shell`'s
/// session: its read stops it, by `SIGTTIN`, and it is ended.
fn a_background_read_stops_its_job(
    side: &std::fs::File,
    writer: &std::io::PipeWriter,
    shell: Pid,
) -> Result<(), String> {
    // In the background: its read of the terminal stops it.
    let background = cat(side, writer, ProcessGroup::Own { foreground: None })?;
    let pid = pidfd_getpid(&background).map_err(failed("its ID"))?;
    let (group, foreground) = groups_of(pid)?;
    check(group == pid.as_raw_nonzero().to_string(), || {
        format!("a group of its own: {group}")
    })?;
    check(foreground == shell.as_raw_nonzero().to_string(), || {
        format!("the shell keeps the foreground: {foreground}")
    })?;
    let stopped = changed(&background, WaitIdOptions::STOPPED)?;
    check(stopped == WaitStatus::Stopped(Signal::TTIN), || {
        format!("a background read: {stopped:?}")
    })?;
    kill_process_group(pid, Signal::KILL).map_err(failed("killed"))?;
    let ended = changed(&background, WaitIdOptions::EXITED)?;
    check(ended == WaitStatus::Killed(Signal::KILL), || {
        format!("killed: {ended:?}")
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "the next process of a job, joined to its group (ci/owners.tsv)"
)]
fn job_controlled() -> Result<(), String> {
    let leader = setsid().map_err(failed("a session"))?;
    let terminal = pseudo_terminal::open().map_err(failed("a pseudo-terminal"))?;
    // Opened by a session's leader that has none: its controlling terminal.
    let side = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(terminal.path())
        .map_err(|error| format!("the terminal: {}", said(&error)))?;
    check(tcgetsid(&side) == Ok(leader), || {
        "the terminal controls the session".to_owned()
    })?;
    let own = getpgrp().map_err(failed("this group"))?;
    check(tcgetpgrp(&side) == Ok(Some(own)), || {
        "the session's leader is in the foreground".to_owned()
    })?;
    // The shell takes its terminal back from a background group.
    set_signal_action(Signal::TTOU, SignalAction::Ignore).map_err(failed("SIGTTOU ignored"))?;
    let (reader, writer) = std::io::pipe().map_err(|error| format!("a pipe: {}", said(&error)))?;
    let mut reader = BufReader::new(reader);

    a_background_read_stops_its_job(&side, &writer, own)?;

    // In the foreground: it reads what is typed.
    let job = cat(
        &side,
        &writer,
        ProcessGroup::Own {
            foreground: Some(side.as_fd()),
        },
    )?;
    let pid = pidfd_getpid(&job).map_err(failed("its ID"))?;
    let leads = pid.as_raw_nonzero().to_string();
    check(groups_of(pid)? == (leads.clone(), leads.clone()), || {
        "its own group in the foreground".to_owned()
    })?;
    check(tcgetpgrp(&side) == Ok(Some(pid)), || {
        "the terminal's foreground is the job's".to_owned()
    })?;
    let mut line = String::new();
    typed(&terminal.controller, b"typed\n")?;
    reader
        .read_line(&mut line)
        .map_err(|error| format!("its output: {}", said(&error)))?;
    check(line == "typed\n", || format!("it read: {line:?}"))?;

    // The suspend character stops it; the shell takes the terminal back.
    typed(&terminal.controller, b"\x1a")?;
    let stopped = changed(&job, WaitIdOptions::STOPPED | WaitIdOptions::CONTINUED)?;
    check(stopped == WaitStatus::Stopped(Signal::TSTP), || {
        format!("suspended: {stopped:?}")
    })?;
    tcsetpgrp(&side, own).map_err(failed("the terminal taken back"))?;
    check(tcgetpgrp(&side) == Ok(Some(own)), || {
        "the shell in the foreground again".to_owned()
    })?;

    // Continued in the background, it reads and is stopped again: told
    // continued first, unless the stop came before the wait, which then
    // tells the stop alone (wait(2)).
    kill_process_group(pid, Signal::CONT).map_err(failed("continued"))?;
    loop {
        match changed(&job, WaitIdOptions::STOPPED | WaitIdOptions::CONTINUED)? {
            WaitStatus::Continued => {}
            WaitStatus::Stopped(Signal::TTIN) => break,
            other => return Err(format!("a background read: {other:?}")),
        }
    }

    // Given the terminal and continued, it is told continued and reads.
    tcsetpgrp(&side, pid).map_err(failed("the terminal given"))?;
    kill_process_group(pid, Signal::CONT).map_err(failed("continued"))?;
    let continued = changed(&job, WaitIdOptions::CONTINUED)?;
    check(continued == WaitStatus::Continued, || {
        format!("continued: {continued:?}")
    })?;
    typed(&terminal.controller, b"again\n")?;
    line.clear();
    reader
        .read_line(&mut line)
        .map_err(|error| format!("its output: {}", said(&error)))?;
    check(line == "again\n", || format!("it read: {line:?}"))?;

    // A next process joins its group.
    let next = pidfd_spawn(
        c"/bin/sleep",
        &[c"sleep", c"60"],
        &[],
        &[],
        ProcessGroup::Joined {
            group: pid,
            foreground: None,
        },
        SignalSet::empty(),
    )
    .map_err(failed("sleep started"))?;
    let next_pid = pidfd_getpid(&next).map_err(failed("its ID"))?;
    let (group, _) = groups_of(next_pid)?;
    check(group == leads, || format!("the job's group: {group}"))?;

    // The job ended whole; the shell takes its terminal back.
    kill_process_group(pid, Signal::TERM).map_err(failed("ended"))?;
    for process in [&job, &next] {
        let ended = changed(process, WaitIdOptions::EXITED)?;
        check(ended == WaitStatus::Killed(Signal::TERM), || {
            format!("ended: {ended:?}")
        })?;
    }
    tcsetpgrp(&side, own).map_err(failed("the terminal taken back"))?;

    // The terminal's controlling side closed hangs it up: its session's
    // leader, the shell, is sent `SIGHUP` (credentials(7)), here noted.
    note_signals(&[Signal::HUP]).map_err(failed("SIGHUP noted"))?;
    drop(side);
    drop(terminal);
    check(noted_signal() == Some(Signal::HUP), || {
        format!("the hang-up: {:?}", noted_signal())
    })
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

/// Verifies: REQ-SYSCALL-125, M24.63 (the starter's signals kept ignored). Technique:
/// equivalence partition -- `SIGHUP` ignored in the parent and named,
/// ignored and not named, and `SIGTERM` named but at its default in the
/// parent; `SIGPIPE`, which the standard library ignores, never named.
/// Oracle: POSIX XCU 2.12 and `posix_spawn(3)`'s `POSIX_SPAWN_SETSIGDEF`;
/// `SigIgn` of the child's `/proc/self/status` (proc(5)), read by `cat` as
/// a black box.
fn a_signal_ignored_and_named_stays_ignored_in_the_child_and_no_other() -> Result<(), Failed> {
    ran("kept_ignored", Start::bare())?.passed()
}

/// The signals `/bin/cat` ignores, started with `kept` kept ignored: the
/// `SigIgn` mask of its `/proc/self/status`.
#[expect(
    clippy::disallowed_methods,
    reason = "pidfd_spawn, the starter whose signals kept ignored are under test (ci/owners.tsv)"
)]
fn ignored_by_a_child(kept: SignalSet) -> Result<u64, String> {
    let (mut reader, writer) =
        std::io::pipe().map_err(|error| format!("a pipe: {}", said(&error)))?;
    let child = pidfd_spawn(
        c"/bin/cat",
        &[c"cat", c"/proc/self/status"],
        &[],
        &[Descriptor {
            source: writer.as_fd(),
            number: 1,
        }],
        ProcessGroup::Inherited,
        kept,
    )
    .map_err(failed("cat started"))?;
    drop(writer);
    let mut status = String::new();
    reader
        .read_to_string(&mut status)
        .map_err(|error| format!("its status: {}", said(&error)))?;
    let ended = changed(&child, WaitIdOptions::EXITED)?;
    check(ended == WaitStatus::Exited(0), || {
        format!("cat ended {ended:?}")
    })?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .ok_or_else(|| format!("no mask in {status}"))
}

/// This process with `SIGHUP` ignored, `SIGPIPE` too (the standard
/// library's): a child keeps ignored exactly the ignored ones it is told
/// to keep.
fn kept_ignored() -> Result<(), String> {
    set_signal_action(Signal::HUP, SignalAction::Ignore).map_err(failed("SIGHUP ignored"))?;
    let hang_up = SignalSet::empty()
        .with(Signal::HUP)
        .map_err(failed("a set"))?;
    let both = hang_up.with(Signal::TERM).map_err(failed("a set"))?;
    // Bit 0 is `SIGHUP`, bit 12 `SIGPIPE`, bit 14 `SIGTERM`.
    let named = ignored_by_a_child(hang_up)?;
    check(named == 1, || format!("SIGHUP named: {named:#x}"))?;
    let none = ignored_by_a_child(SignalSet::empty())?;
    check(none == 0, || format!("none named: {none:#x}"))?;
    let at_its_default = ignored_by_a_child(both)?;
    check(at_its_default == 1, || {
        format!("SIGTERM named, at its default here: {at_its_default:#x}")
    })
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
