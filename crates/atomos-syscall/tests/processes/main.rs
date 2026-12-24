// SPDX-License-Identifier: Apache-2.0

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
//! `main` is the harness's (decision 0104: libtest-mimic, with libtest's
//! arguments and output): started with [`CHILD`] and a part's name, it
//! runs that part on the thread `main` runs on, before any other exists,
//! and exits with its verdict. Nothing runs between the fork and the
//! `execve`, which the C library's `posix_spawn` makes.
//!
//! A test is a function of the parent, which starts its child with the
//! descriptors and the environment it names ([`Start`]), waits for its end
//! within [`WITHIN`], and judges how it ended and what it left; a child
//! part is a function that says what failed, or nothing. Each is listed by
//! its topic's module, as the crate's modules are.

mod adversarial;
mod io;
mod mount;
mod net;
mod process;
mod seccomp;
mod signal;
mod system;
mod thread;
mod time;
mod wire;

/// Each topic's tests and child parts, as its module lists them.
const TOPICS: [(&[Test], &[Part]); 10] = [
    (adversarial::TESTS, adversarial::PARTS),
    (io::TESTS, io::PARTS),
    (mount::TESTS, mount::PARTS),
    (net::TESTS, net::PARTS),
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
use std::time::Instant;

use atomos_error::said;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, waitid_pidfd};
use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::WaitIdOptions;
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Failed, Trial};

/// The first argument that makes this program a test's child; the second
/// names the part it runs.
const CHILD: &str = "child";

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
    /// Whether the child is given no standard streams either: started with
    /// nothing open at all but what `descriptors` names.
    pub(crate) nothing_else: bool,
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
            nothing_else: false,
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
    failed.message().unwrap_or("failed").to_owned()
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
    if !start.nothing_else {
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
    let process = pidfd_spawn(path, &arguments, &environment, &descriptors)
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
fn waited(process: &OwnedFd) -> Result<ChildStatus, Failed> {
    let deadline = Instant::now() + WITHIN.duration();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut asked = [PollFd::new(process, PollFlags::IN)];
        match poll(&mut asked, Some(&timeout)) {
            Ok(0) => {
                let _ = atomos_syscall::process::pidfd_send_signal(
                    process,
                    atomos_syscall_process::process::Signal::KILL,
                );
                let _ = waitid_pidfd(process, WaitIdOptions::EXITED);
                return Err(format!("the child did not end within {:?}", WITHIN.duration()).into());
            }
            Ok(_) => break,
            Err(atomos_syscall_process::Errno::INTR) => {}
            Err(error) => {
                return Err(format!("the child could not be waited for: {}", said(&error)).into());
            }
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
    let trials = TOPICS
        .iter()
        .flat_map(|(tests, _)| tests.iter())
        .map(|test| Trial::test(test.name, test.body))
        .collect();
    libtest_mimic::run(&Arguments::from_args(), trials).exit_code()
}
