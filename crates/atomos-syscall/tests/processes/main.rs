// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a process does to itself -- its descriptor table and environment,
//! its signals, namespaces and capabilities, its end -- each test with a
//! process of its own: this program, started again by `pidfd_spawn` as the
//! test's child, which runs the test's child part on its one thread and
//! ends.
//!
//! **Why a program of its own.** A child forked from a test binary runs
//! Rust in a copy of a process with threads: a lock another thread held at
//! the fork -- the allocator's, standard error's -- stays held in the child
//! for ever. And a child started again by the test binary runs its test on
//! a thread of libtest's, beside the main thread: the kernel refuses such a
//! process a user namespace (`unshare(2)`), and a signal sent to it reaches
//! whichever thread does not block it. So the child is this program, whose
//! `main` is the harness's (decision 0104: atomos-test-harness, with
//! libtest's options and output): started with [`CHILD`] and a part's
//! name, it runs that part on the thread `main` runs on, before any other
//! exists, and exits with its verdict. Nothing runs between the fork and the
//! `execve`, which the C library's `posix_spawn` makes.
//!
//! A test is a function of the parent, which starts its child with the
//! descriptors and the environment it names ([`Start`]), waits for its end
//! within [`WITHIN`], and judges how it ended and what it left; a child
//! part is a function that says what failed, or nothing. Each is listed by
//! its topic's module, as the crate's modules are.

mod adversarial;
mod alone;
mod io;
mod job;
mod mount;
mod net;
mod packet;
mod process;
mod seccomp;
mod signal;
mod system;
mod thread;
mod time;
mod wire;

/// Each topic's tests and child parts, as its module lists them.
const TOPICS: [(&[Test], &[Part]); 14] = [
    (adversarial::TESTS, adversarial::PARTS),
    (alone::TESTS, alone::PARTS),
    (io::TESTS, io::PARTS),
    (job::TESTS, job::PARTS),
    (job_started::TESTS, job_started::PARTS),
    (mount::TESTS, mount::PARTS),
    (net::TESTS, net::PARTS),
    (packet::TESTS, packet::PARTS),
    (process::TESTS, process::PARTS),
    (seccomp::TESTS, seccomp::PARTS),
    (signal::TESTS, signal::PARTS),
    (system::TESTS, system::PARTS),
    (thread::TESTS, thread::PARTS),
    (time::TESTS, time::PARTS),
];

use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::Read as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::process::ExitCode;

use atomos_error::said;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, waitid_pidfd};
use atomos_syscall::signal::SignalSet;
use atomos_syscall::spawn::{Descriptor, ProcessGroup, pidfd_spawn};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::WaitIdOptions;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// The first argument that makes this program a test's child; the second
/// names the part it runs.
pub(crate) const CHILD: &str = "child";

/// How long a test waits for its child: a program the test starts runs
/// through ([`Timeout::Start`]). The slowest part -- a namespace made and a
/// file system mounted -- takes milliseconds; a child that has not ended by
/// then hangs, and is killed with its test failed.
const WITHIN: Timeout = Timeout::Start;

/// A test: its name, and its body in the parent, which fails with why.
#[derive(Debug)]
pub(crate) struct Test {
    /// The name libtest's arguments filter by.
    pub(crate) name: &'static str,
    /// The body.
    pub(crate) body: fn() -> Result<(), Failed>,
}

/// A child part: the name a test starts it by, and what it does on the
/// child's one thread -- nothing where it passed, why where it failed.
#[derive(Debug)]
pub(crate) struct Part {
    /// The name.
    pub(crate) name: &'static str,
    /// What it does.
    pub(crate) run: fn() -> Result<(), String>,
}

/// How a test starts its child: the descriptors it is given and the
/// variables set in its environment beside the test's own.
#[derive(Debug)]
pub(crate) struct Start<'a> {
    /// The descriptors, each at its number; none else is open in the child
    /// but the standard streams: input and output `/dev/null`, and error a
    /// pipe of the test's, which it reads once the child ended -- each
    /// unless the test gives a descriptor at its number itself.
    pub(crate) descriptors: Vec<Descriptor<'a>>,
    /// Variables set, or replaced, in the child's environment.
    pub(crate) environment: Vec<(&'a str, String)>,
    /// Variables of the test's environment the child is not given.
    pub(crate) removed: Vec<&'a str>,
    /// Whether the child is started through `/bin/sh`, which sets
    /// `LISTEN_PID` to its own ID and executes the child, as systemd sets
    /// it in the process it starts: an ID the test cannot know before.
    pub(crate) as_systemd_starts: bool,
}

impl<'a> Start<'a> {
    /// Nothing open but standard error, which the test reads.
    #[must_use]
    pub(crate) const fn bare() -> Self {
        Self {
            descriptors: Vec::new(),
            environment: Vec::new(),
            removed: Vec::new(),
            as_systemd_starts: false,
        }
    }

    /// `source` given at `number` besides.
    #[must_use]
    pub(crate) fn with(mut self, source: BorrowedFd<'a>, number: i32) -> Self {
        self.descriptors.push(Descriptor { source, number });
        self
    }

    /// `variable` set to `value` besides.
    #[must_use]
    pub(crate) fn set(mut self, variable: &'a str, value: impl Into<String>) -> Self {
        self.environment.push((variable, value.into()));
        self
    }
}

/// How a child ended, and what it said on standard error.
#[derive(Debug)]
pub(crate) struct Ended {
    /// How it ended.
    pub(crate) status: ChildStatus,
    /// What it wrote to standard error.
    pub(crate) said: String,
}

impl Ended {
    /// `Ok` where the child part said it passed: it exited with 0.
    ///
    /// # Errors
    ///
    /// How it ended otherwise, with what it said.
    pub(crate) fn passed(&self) -> Result<(), Failed> {
        match self.status {
            ChildStatus::Exited(0) => Ok(()),
            status => Err(format!("the child ended {status:?}: {}", self.said).into()),
        }
    }
}

/// `Ok` where `holds`, else `why`: a child part's check.
///
/// # Errors
///
/// `why`, where it does not hold.
pub(crate) fn check(holds: bool, why: impl FnOnce() -> String) -> Result<(), String> {
    if holds { Ok(()) } else { Err(why()) }
}

/// What a test's failure says, for a child part that started a child of
/// its own and fails with it.
pub(crate) fn why(failed: &Failed) -> String {
    failed.message().to_owned()
}

/// The variable a test names a directory of its own to its child by.
pub(crate) const DIRECTORY: &str = "ATOMOS_SYSCALL_TEST_DIRECTORY";

/// The directory the test named by [`DIRECTORY`].
///
/// # Errors
///
/// Where it named none.
pub(crate) fn the_test_s_directory() -> Result<std::path::PathBuf, String> {
    std::env::var_os(DIRECTORY)
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "no directory named".to_owned())
}

/// The child part `part` run in a child started as `start` says: how it
/// ended, once it did.
///
/// # Errors
///
/// Where it could not be started, did not end within [`WITHIN`] -- it is
/// killed then -- or could not be waited for.
pub(crate) fn ran(part: &str, start: Start<'_>) -> Result<Ended, Failed> {
    let (mut error_reader, error_writer) =
        std::io::pipe().map_err(|error| format!("a pipe for standard error: {}", said(&error)))?;
    let error_writer = OwnedFd::from(error_writer);
    let mut descriptors = start.descriptors;
    let null =
        std::fs::File::open("/dev/null").map_err(|error| format!("/dev/null: {}", said(&error)))?;
    for (source, number) in [
        (null.as_fd(), 0),
        (null.as_fd(), 1),
        (error_writer.as_fd(), 2),
    ] {
        if !descriptors
            .iter()
            .any(|descriptor| descriptor.number == number)
        {
            descriptors.push(Descriptor { source, number });
        }
    }
    // The program by its path: `/bin/sh`'s `/proc/self/exe` is its own.
    let program = std::env::current_exe()
        .map_err(|error| format!("the test's program: {}", said(&error)))
        .and_then(|path| {
            CString::new(path.into_os_string().into_vec()).map_err(|error| said(&error))
        })?;
    let part_name = CString::new(part).map_err(|error| said(&error))?;
    let child = CString::new(CHILD).map_err(|error| said(&error))?;
    let shell = c"/bin/sh";
    let script = c"LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" \"$@\"";
    let arguments: Vec<&CStr> = if start.as_systemd_starts {
        vec![shell, c"-c", script, &program, &child, &part_name]
    } else {
        vec![&program, &child, &part_name]
    };
    let environment = environment(&start.environment, &start.removed)?;
    let environment: Vec<&CStr> = environment.iter().map(CString::as_c_str).collect();
    let path = if start.as_systemd_starts {
        shell
    } else {
        program.as_c_str()
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "the test's child, this program started anew with the descriptors it maps and nothing else (ci/owners.tsv)"
    )]
    let process = pidfd_spawn(
        path,
        &arguments,
        &environment,
        &descriptors,
        ProcessGroup::Inherited,
        SignalSet::empty(),
    )
    .map_err(|error| format!("the child could not be started: {}", said(&error)))?;
    drop(descriptors);
    drop((null, error_writer));
    let status = waited(&process)?;
    let mut written = String::new();
    error_reader
        .read_to_string(&mut written)
        .map_err(|error| format!("the child's standard error: {}", said(&error)))?;
    Ok(Ended {
        status,
        said: written,
    })
}

/// The test's environment as the testkit gives a program it starts --
/// both D-Bus buses closed unless the testkit gave the test its own
/// (CONTRIBUTING §7) --, without `removed`, with `set` set: each
/// `NAME=value`.
fn environment(set: &[(&str, String)], removed: &[&str]) -> Result<Vec<CString>, Failed> {
    let given = atomos_testkit::run::command("child");
    let given: Vec<(OsString, OsString)> = given
        .get_envs()
        .filter_map(|(name, value)| Some((name.to_owned(), value?.to_owned())))
        .collect();
    let mut variables: Vec<(Vec<u8>, Vec<u8>)> = std::env::vars_os()
        .filter(|(name, _)| !given.iter().any(|(given, _)| given == name))
        .chain(given.iter().cloned())
        .filter(|(name, _)| {
            !removed
                .iter()
                .any(|removed| name.as_os_str() == OsStr::new(removed))
                && !set
                    .iter()
                    .any(|(set, _)| name.as_os_str() == OsStr::new(set))
        })
        .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect();
    variables.extend(
        set.iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec())),
    );
    variables
        .into_iter()
        .map(|(mut name, value)| {
            name.push(b'=');
            name.extend(value);
            CString::new(name).map_err(|error| Failed::from(said(&error)))
        })
        .collect()
}

/// How `process` ended, waited for within [`WITHIN`] on its pidfd, which
/// becomes readable as it ends; killed and failed where it did not.
#[expect(
    clippy::disallowed_methods,
    reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
fn waited(process: &OwnedFd) -> Result<ChildStatus, Failed> {
    let mut asked = [PollFd::new(process, PollFlags::IN)];
    match poll(&mut asked, Some(&Timespec::from(WITHIN.duration()))) {
        Ok(0) => {
            let _ = atomos_syscall::process::pidfd_send_signal(
                process,
                atomos_syscall_process::process::Signal::KILL,
            );
            let _ = waitid_pidfd(process, WaitIdOptions::EXITED);
            return Err(format!("the child did not end within {:?}", WITHIN.duration()).into());
        }
        Ok(_) => {}
        Err(error) => {
            return Err(format!("the child could not be waited for: {}", said(&error)).into());
        }
    }
    waitid_pidfd(process, WaitIdOptions::EXITED)
        .map_err(|error| format!("the child's end could not be read: {}", said(&error)))?
        .ok_or_else(|| Failed::from("the child's end was not there to read"))
}

/// The child part `name`: run, and its verdict as the exit code -- 0 where
/// it passed, 1 with why on standard error where it failed, 2 for a part
/// no topic lists.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a child part's verdict goes to standard error, which its parent test reads and says (CONTRIBUTING.md §6b)"
)]
fn child(name: Option<&OsStr>) -> ExitCode {
    let Some(part) = TOPICS
        .iter()
        .flat_map(|(_, parts)| parts.iter())
        .find(|part| name.is_some_and(|name| name == OsStr::new(part.name)))
    else {
        eprintln!("no child part is named {name:?}");
        return ExitCode::from(2);
    };
    match (part.run)() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{}: {why}", part.name);
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next().as_deref() == Some(OsStr::new(CHILD)) {
        return child(arguments.next().as_deref());
    }
    let trials: Vec<Trial> = TOPICS
        .iter()
        .flat_map(|(tests, _)| tests.iter())
        .map(|test| Trial::test(test.name, test.body))
        .collect();
    atomos_test_harness::main(Threads::Asked, |_| trials)
}

/// A shell's job started by `pidfd_spawn` (roadmap M24.63): a job in a
/// process group of its own, in the foreground of its terminal or in the
/// background, stopped from the terminal and continued, its next process
/// joined to its group; and the signals a starter keeps ignored. These
/// tests stand in this file rather than with the job's others in `job.rs`,
/// as `ci/owners.tsv`'s row of `atomos_syscall::spawn::pidfd_spawn` names
/// this file of the crate's tests and no other: a further file in the row
/// would be a further grant.
mod job_started {
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::os::fd::{AsFd as _, OwnedFd};

    use atomos_error::said;
    use atomos_syscall::process::{pidfd_getpid, setsid};
    use atomos_syscall::pseudo_terminal;
    use atomos_syscall::signal::SignalSet;
    use atomos_syscall::spawn::{Descriptor, ProcessGroup, pidfd_spawn};
    use atomos_syscall_process::process::{
        Pid, Signal, SignalAction, WaitId, WaitIdOptions, WaitStatus, getpgrp, kill_process_group,
        note_signals, noted_signal, set_signal_action,
    };
    use atomos_syscall_process::termios::{tcgetpgrp, tcgetsid, tcsetpgrp};
    use atomos_test_harness::Failed;

    use crate::job::{failed, typed};
    use crate::{Part, Start, Test, check, ran};

    /// The topic's tests.
    pub(crate) const TESTS: &[Test] = &[
        Test {
            name: "a_job_is_started_in_a_group_of_its_own_given_the_terminal_stopped_and_continued",
            body: a_job_is_started_in_a_group_of_its_own_given_the_terminal_stopped_and_continued,
        },
        Test {
            name: "a_signal_ignored_and_named_stays_ignored_in_the_child_and_no_other",
            body: a_signal_ignored_and_named_stays_ignored_in_the_child_and_no_other,
        },
    ];

    /// The topic's child parts.
    pub(crate) const PARTS: &[Part] = &[
        Part {
            name: "job_controlled",
            run: job_controlled,
        },
        Part {
            name: "kept_ignored",
            run: kept_ignored,
        },
    ];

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
        let (reader, writer) =
            std::io::pipe().map_err(|error| format!("a pipe: {}", said(&error)))?;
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
}
