// SPDX-License-Identifier: Apache-2.0

//! A program a test runs to its end: its arguments, environment and
//! directory, what it is typed on standard input, and what it says --
//! standard output and standard error apart, or together as a terminal
//! shows them -- all within a deadline, a [`Timeout`] category.
//!
//! A [`Run`] is a builder over `std::process::Command` with the words of
//! that type, and its [`Run::output`] is the standard library's
//! `std::process::Output`. What it adds is what `Command::output` lacks:
//!
//! - **Standard input, typed.** It is always a pipe, written by a thread of
//!   its own and then closed, so that a program that reads to the end of
//!   its input finds the end. A program that ends without reading all of it
//!   is no failure of the run's: a pipe's write fails only where every
//!   process that could read it has closed it (`EPIPE`), and what the
//!   program did instead its status and its output say.
//! - **Both streams as one** ([`Run::stderr_to_stdout`]): one pipe given as
//!   both, so that what the program writes to either comes out in the order
//!   it was written, as on a terminal, all of it in `stdout`.
//! - **A deadline over the whole run, of the program's own time.** The
//!   program is started in a process group of its own, and the run ends
//!   when the program has ended *and* every process holding its output has
//!   closed it -- a program that leaves a child behind holding the pipe has
//!   not finished saying what it says. Where that is not so within the
//!   [`Timeout`] -- [`Timeout::Answer`] where none is given, the strictest
//!   (CONTRIBUTING.md §5d rule 35) -- counted on the program's own time
//!   (below), the whole group is sent `SIGKILL`, and the run is an
//!   [`Error::TimedOut`] that says what ran, the deadline, how the time
//!   went ([`Overrun`]) and what it had said until then: never an exit
//!   status that the program did not give.
//!   Its end is learnt without reaping it (`waitid` with `WNOWAIT`), and it
//!   is reaped only once the run is over, so that its process id -- its
//!   group's -- is no other process's when the group is signalled.
//!
//! **Why its own time.** A timeout turns a program that never ends into a
//! failure that says so; it is not a measure of the machine. A program
//! that hangs waits for something that never comes, or runs in a circle:
//! either way its own time grows as the clock does, and the bound ends it.
//! A program that works -- `atomos admin init`, an Argon2id derivation of
//! 128 MiB, a second and a half of a processor -- needs its work's worth of
//! a processor, and on a processor forty programs ask for it waits for one
//! forty times as long as it works: reproduced so, it took the 60 s of
//! [`Timeout::Start`] by the clock and its test failed for the machine's
//! load (measurement 0123). The kernel counts that wait apart, per thread,
//! as the time a runnable task spent on a run queue (`/proc/<pid>/schedstat`,
//! its second field), so the bound is held to the clock less that wait: as
//! strict as the clock on an idle machine, and as strict on a busy one. It
//! is the program's main thread's wait, from when the run began: a program
//! whose main thread waits on a worker, or on a program of its own, while
//! those wait for a processor, is counted as waiting on them -- as strict as
//! the clock, never less. A kernel that keeps no such account counts no
//! wait: the clock alone. A wait for memory -- reclaimed, or read back from
//! swap -- or for a disk is the program's own: its thread sleeps, it is not
//! queued. A run that overran says all of these ([`Accounting`]), so that
//! which it was is read, not guessed.
//!
//! **And the clock's ceiling** ([`ceiling`]). A program that runs in a
//! circle on a processor forty programs ask for grows its own time a
//! fortieth as fast as the clock; however busy the machine, the wait ends
//! by the clock at [`CEILING`] times the bound, and never later than
//! [`CEILING`] times [`Timeout::Start`] past it -- ten minutes for
//! [`Timeout::Start`], twenty-five for [`Timeout::Scenario`] -- so that
//! every wait has an end a person can tell, within a gate's own.
//!
//! Every program a test starts is a [`Command`] ([`command`]): built with
//! the standard library's words, so that a test reads as it would with
//! `std::process::Command`, but its [`Command::output`] and
//! [`Command::status`] are a run of this kind, within its [`Timeout`] --
//! the standard library's own, which wait without an end, are refused by
//! the owner table's rows (CONTRIBUTING.md §5d rule 35), so that a program
//! that hangs is a failure that says so, never a test that hangs until its
//! stage's deadline.
//!
//! A program a test starts itself, to drive it while it runs, is waited
//! for to its end the same way by [`ended`], or read to its end by
//! [`finished`]. One such program is the test's
//! own binary, run for one test of it ([`test_started`]) and handed back
//! unwaited: its end is the test's to see before it is reaped, as a zombie
//! whose pidfd is readable and whose number nobody else has yet.
//!
//! A wait on such a child's state that has no bound of its own -- for its
//! stop, which no descriptor makes readable -- is bounded by [`watched`]: a
//! watchdog thread kills the child once the bound has passed, which ends
//! the wait, and the test fails by its own assertion.
//!
//! What it does not cover: a process that leaves the group -- a `setsid`, a
//! daemon's double fork -- is not ended with it; the run still ends at its
//! deadline, and the thread that reads what that process holds ends when it
//! closes it. A run that ends in time ends with its program: a process of
//! its group that holds none of its streams -- a `sleep 60 >/dev/null &` --
//! is not killed, and one that holds standard input unread leaves the
//! typing thread waiting until it closes it, which the run does not wait
//! for. A test process that is itself killed leaves its programs
//! running in their groups, but their input is closed, and a write of
//! theirs to an output nobody reads ends them with `SIGPIPE`.

use std::ffi::{OsStr, OsString};
use std::io::{PipeReader, PipeWriter, Write};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal, WaitId, WaitIdOptions};

use crate::bus;
use crate::timeout::Timeout;

/// A program to run: what it is given, how what it says is kept, and how
/// long it may take.
#[derive(Debug)]
pub struct Run {
    /// The program, its arguments, environment and directory.
    command: Command,
    /// What it is typed on standard input.
    input: Vec<u8>,
    /// How long the whole run may take.
    within: Timeout,
    /// Whether standard error is the same pipe as standard output.
    merged: bool,
    /// The group of the test's builds its program moves itself into before
    /// it runs, where the test's run of acceptance tests names one
    /// ([`crate::contention`]): the program is then started through
    /// [`PLACING_SHELL`].
    builds: Option<PathBuf>,
}

/// The shell a program is started through in its run's control groups:
/// running [`PLACING`], its own process moves itself into the group and
/// then becomes the program, so that nothing the program starts is born
/// outside the group -- a move after the program started would leave
/// behind whatever it had forked by then.
const PLACING_SHELL: &str = "/bin/sh";

/// What [`PLACING_SHELL`] runs: its own ID, the program's to be, written to
/// the processes of the group, `$0`; then the program and its arguments,
/// `$@`, in its place. Where the group cannot take it, the shell says so on
/// standard error and ends, and the program never runs.
const PLACING: &str = "echo $$ >\"$0/cgroup.procs\" && exec \"$@\"";

/// The arguments [`PLACING_SHELL`] is given before the program: `-c`,
/// [`PLACING`] and the group.
const PLACING_ARGUMENTS: usize = 3;

/// A run that did not come to its end.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The program, or a pipe it was to be given, could not be made.
    #[error("`{ran}` could not be started")]
    NotStarted {
        /// The program and its arguments.
        ran: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// What the program said, or its end, could not be read.
    #[error("`{ran}` could not be followed to its end")]
    NotFollowed {
        /// The program and its arguments.
        ran: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The program, or a process of its group that held its output, had not
    /// ended at the deadline: the whole group was sent `SIGKILL`.
    #[error(
        "`{ran}` did not end within {:?} of its own time (Timeout::{within:?}), or {:?} by \
       the clock: {overrun}; and its process group was killed; what it had said until \
       then:\n{said}",
        within.duration(),
        ceiling(within.duration())
    )]
    TimedOut {
        /// The program and its arguments.
        ran: String,
        /// The deadline it was given.
        within: Timeout,
        /// How the time went that it took.
        overrun: Overrun,
        /// What it had said: standard output, then standard error where the
        /// two were apart.
        said: String,
    },
}

/// One of the streams a program says something on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    /// Standard output, and standard error too where they are merged.
    StandardOutput,
    /// Standard error, where it is apart.
    StandardError,
}

/// What a run's threads tell the one that waits for its end.
#[derive(Debug)]
enum Heard {
    /// Bytes a stream carried, in the order they were read.
    Said(Stream, Vec<u8>),
    /// A stream at its end: every process that held it closed it.
    Closed(std::io::Result<()>),
    /// The program ended, and is not reaped yet.
    Ended(std::io::Result<()>),
}

impl Run {
    /// The program at `program`, given nothing yet: no arguments, the test
    /// process's environment but for the buses and the state directory
    /// ([`command`]) and its
    /// directory, an empty standard input,
    /// [`Timeout::Answer`], and its two streams apart.
    #[must_use]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self::placed(program, crate::contention::group())
    }

    /// [`Run::new`], started in `builds` where it names a group: through
    /// [`PLACING_SHELL`], which moves itself there before it becomes the
    /// program.
    fn placed(program: impl AsRef<OsStr>, builds: Option<PathBuf>) -> Self {
        let command = match &builds {
            Some(group) => {
                let mut command = command(PLACING_SHELL);
                command.args([
                    OsStr::new("-c"),
                    OsStr::new(PLACING),
                    group.as_os_str(),
                    program.as_ref(),
                ]);
                command
            }
            None => command(program),
        };
        Self {
            command,
            input: Vec::new(),
            within: Timeout::default(),
            merged: false,
            builds,
        }
    }

    /// Run in `directory`.
    #[must_use]
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.command.current_dir(directory);
        self
    }

    /// With the variable `key` set to `value`.
    #[must_use]
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.command.env(key, value);
        self
    }

    /// Without the variable `key`, whether the test process has it or an
    /// earlier [`Run::env`] set it.
    #[must_use]
    pub fn env_remove(mut self, key: impl AsRef<OsStr>) -> Self {
        self.command.env_remove(key);
        self
    }

    /// With `arguments` after those given before.
    #[must_use]
    pub fn args(mut self, arguments: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Self {
        self.command.args(arguments);
        self
    }

    /// With `input` typed on standard input, which is closed after it.
    #[must_use]
    pub fn stdin(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.input = input.into();
        self
    }

    /// Ended, and an [`Error::TimedOut`], where it has not finished within
    /// `within`.
    #[must_use]
    pub fn timeout(mut self, within: Timeout) -> Self {
        self.within = within;
        self
    }

    /// With standard error the same pipe as standard output: what it says
    /// on either is in `stdout`, in the order it said it, and `stderr` is
    /// empty.
    #[must_use]
    pub fn stderr_to_stdout(mut self) -> Self {
        self.merged = true;
        self
    }

    /// The program run to its end -- its own and that of every process
    /// holding its output -- with its status and what it said.
    ///
    /// # Errors
    ///
    /// [`Error::NotStarted`] where it cannot be started,
    /// [`Error::NotFollowed`] where what it says or its end cannot be read,
    /// and [`Error::TimedOut`] where it has not come to its end within its
    /// [`Timeout`]; its process group is killed for either of the last two.
    ///
    /// Where its thread records a test ([`crate::evidence`]), the run is a
    /// phase of the test's, and the program is told where its timeline
    /// goes ([`crate::evidence::TIMINGS`]) and where it keeps its machines'
    /// consoles ([`crate::evidence::CONSOLES`]), each unless the test told
    /// it.
    pub fn output(mut self) -> Result<Output, Error> {
        let following = self.following();
        let (mut marked, told) = {
            let mut words = std::iter::once(self.command.inner.get_program())
                .chain(self.command.inner.get_args())
                .skip(self.placing());
            let program = words.next().unwrap_or_default();
            let arguments: Vec<&OsStr> = words.collect();
            crate::evidence::program(program, &arguments)
        };
        for (variable, place) in told {
            if !self
                .command
                .inner
                .get_envs()
                .any(|(name, _)| name == variable)
            {
                self.command.env(variable, place);
            }
        }
        // Held until the run is followed to its end, so that the channel is
        // never empty and disconnected: what comes back empty is the
        // deadline.
        let (to, heard) = mpsc::channel();
        let output = match self.started(&to) {
            Ok((child, open)) => following.followed(child, open, &heard),
            Err(source) => Err(Error::NotStarted {
                ran: following.ran,
                source,
            }),
        };
        if !output.as_ref().is_ok_and(|output| output.status.success()) {
            marked.failed();
        }
        output
    }

    /// How many of the command's words are the shell that places the
    /// program, before the program itself.
    fn placing(&self) -> usize {
        if self.builds.is_some() {
            1 + PLACING_ARGUMENTS
        } else {
            0
        }
    }

    /// What is followed of this run: the program and its arguments -- not
    /// the shell that places it -- and its deadline from now.
    fn following(&self) -> Following {
        Following {
            ran: said(&self.command.inner, self.placing()),
            within: self.within,
        }
    }

    /// The program started as [`started`] starts it: its input typed, both
    /// its streams read.
    fn started(self, to: &Sender<Heard>) -> Result<(Child, usize), std::io::Error> {
        let Self {
            mut command,
            input,
            merged,
            ..
        } = self;
        started(
            &mut command.inner,
            Some(input),
            merged,
            Given::default(),
            false,
            to,
        )
    }
}

/// `command` started in a process group of its own -- unless its test named
/// one -- with a thread typing `input` where there is one, one reading each
/// stream its test did not give it, standard error on standard output's
/// pipe where `merged`, and one waiting for its end, each telling `to`: the
/// program, and how many streams are read. A stream its test gave is the
/// program's as given, but for a pipe it asked for on standard output or
/// error, which is read as the standard library's `output` reads it; a pipe
/// its test asked for on standard input is closed at once, as `output`
/// closes it.
///
/// The command holds this process's copies of the program's ends of the
/// pipes until it is given other streams: given back those a start has where
/// none is named -- whether the start came about or not -- the program and
/// its children hold the only copies, so that its output ends when they
/// close it, a write to its input fails once none can read it, and a thread
/// made for a program that never started finds its pipe's end.
fn started(
    command: &mut std::process::Command,
    input: Option<Vec<u8>>,
    merged: bool,
    given: Given,
    grouped: bool,
    to: &Sender<Heard>,
) -> Result<(Child, usize), std::io::Error> {
    let typed_input = input.is_some();
    let spawned = spawned(command, input, merged, given, grouped, to);
    if !given.output {
        command.stdout(Stdio::inherit());
    }
    if !given.errors {
        command.stderr(Stdio::inherit());
    }
    if typed_input {
        command.stdin(Stdio::inherit());
    }
    let (mut child, mut open, started) = spawned?;
    drop(child.stdin.take());
    let asked = [
        child
            .stdout
            .take()
            .map(|output| (Stream::StandardOutput, OwnedFd::from(output))),
        child
            .stderr
            .take()
            .map(|errors| (Stream::StandardError, OwnedFd::from(errors))),
    ];
    // A thread that cannot be made leaves the program killed, not followed.
    for (stream, pipe) in asked.into_iter().flatten() {
        forwarded(stream, PipeReader::from(pipe), to.clone()).inspect_err(|_| killed(&child))?;
        open += 1;
    }
    // The waiting thread lives until it is told: the send cannot fail.
    let _ = started.send(Pid::from_child(child.id()));
    Ok((child, open))
}

/// [`started`]'s pipes made and given to `command`, its threads made, and
/// the program started: the program, how many of its streams are read so
/// far, and the waiting thread's word to wait for it.
fn spawned(
    command: &mut std::process::Command,
    input: Option<Vec<u8>>,
    merged: bool,
    given: Given,
    grouped: bool,
    to: &Sender<Heard>,
) -> Result<(Child, usize, Sender<Option<Pid>>), std::io::Error> {
    let output = if given.output {
        None
    } else {
        let (output, writing) = std::io::pipe()?;
        if merged {
            command.stderr(writing.try_clone()?);
        }
        command.stdout(writing);
        Some(output)
    };
    let errors = if merged || given.errors {
        None
    } else {
        let (errors, writing) = std::io::pipe()?;
        command.stderr(writing);
        Some(errors)
    };
    let typing = match input {
        Some(input) => {
            let (reading, typing) = std::io::pipe()?;
            command.stdin(reading);
            Some((typing, input))
        }
        None => None,
    };
    if !grouped {
        command.process_group(0);
    }
    // Every thread is made before the program, so that one that cannot be
    // made leaves no program running unfollowed.
    let open = usize::from(output.is_some()) + usize::from(errors.is_some());
    if let Some(output) = output {
        forwarded(Stream::StandardOutput, output, to.clone())?;
    }
    if let Some(errors) = errors {
        forwarded(Stream::StandardError, errors, to.clone())?;
    }
    if let Some((typing, input)) = typing {
        typed(typing, input)?;
    }
    let (started, pid) = mpsc::channel();
    waited(pid, to.clone())?;
    Ok((command.spawn()?, open, started))
}

/// Which of a [`Command`]'s standard streams its test gave it, and a run
/// to its end leaves as given.
#[derive(Debug, Clone, Copy, Default)]
struct Given {
    /// Standard input.
    input: bool,
    /// Standard output.
    output: bool,
    /// Standard error.
    errors: bool,
}

/// A run being followed to its end.
#[derive(Debug)]
struct Following {
    /// The program and its arguments.
    ran: String,
    /// Its deadline's category.
    within: Timeout,
}

/// Why a run was not followed to its end.
#[derive(Debug)]
enum Cut {
    /// What it said, or its end, could not be read.
    Unread(std::io::Error),
    /// Its deadline came first, so.
    Deadline(Overrun),
}

impl Following {
    /// What `heard` tells of `child` until it has ended and its `open`
    /// streams are at their end, and then `child` reaped: its status and
    /// what it said. Cut short -- by the deadline, or by what cannot be
    /// read -- its group is killed.
    fn followed(
        self,
        mut child: Child,
        mut open: usize,
        heard: &Receiver<Heard>,
    ) -> Result<Output, Error> {
        let bound = Bound::new(child.id(), self.within);
        let (mut stdout, mut stderr, mut ended) = (Vec::new(), Vec::new(), false);
        #[expect(
            clippy::disallowed_methods,
            reason = "each wait is the rest of the program's Bound, a Timeout category counted on its own time, which the clock alone cannot say: the kit's own machinery (CONTRIBUTING.md §5d rule 35)"
        )]
        let reaped = loop {
            if open == 0 && ended {
                // It has ended, so this reaps it at once.
                break child.wait().map_err(Cut::Unread);
            }
            let rest = match bound.rest() {
                Ok(rest) => rest,
                Err(overrun) => break Err(Cut::Deadline(overrun)),
            };
            match heard.recv_timeout(rest) {
                // The rest has passed by the clock: whether by the program's
                // own time too, the next look says.
                Err(_) => {}
                Ok(Heard::Said(Stream::StandardOutput, bytes)) => stdout.extend(bytes),
                Ok(Heard::Said(Stream::StandardError, bytes)) => stderr.extend(bytes),
                Ok(Heard::Closed(Ok(()))) => open -= 1,
                Ok(Heard::Ended(Ok(()))) => ended = true,
                Ok(Heard::Closed(Err(source)) | Heard::Ended(Err(source))) => {
                    break Err(Cut::Unread(source));
                }
            }
        };
        let cut = match reaped {
            Ok(status) => {
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Err(cut) => cut,
        };
        ended_whole(child);
        Err(match cut {
            Cut::Unread(source) => Error::NotFollowed {
                ran: self.ran,
                source,
            },
            Cut::Deadline(overrun) => {
                stdout.extend(stderr);
                Error::TimedOut {
                    ran: self.ran,
                    within: self.within,
                    overrun,
                    said: String::from_utf8_lossy(&stdout).into_owned(),
                }
            }
        })
    }
}

/// `input` written to the pipe `typing` by a thread of its own, which closes
/// it then. A write that fails is the program's not reading -- a pipe's
/// write fails only where nobody can read it any more -- and what the
/// program did instead its status and its output say, so it is no failure
/// here.
fn typed(mut typing: PipeWriter, input: Vec<u8>) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let _ = typing.write_all(&input);
        })
        .map(drop)
}

/// Every byte of `pipe`, told to `to` as `stream` by a thread of its own as
/// it is read, and then that the pipe is at its end.
fn forwarded(
    stream: Stream,
    mut pipe: PipeReader,
    to: Sender<Heard>,
) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let mut forwarding = Forwarding { stream, to };
            let copied = std::io::copy(&mut pipe, &mut forwarding).and_then(|_| forwarding.flush());
            let _ = forwarding.to.send(Heard::Closed(copied));
        })
        .map(drop)
}

/// The end of the program whose process id `pid` tells once it is started,
/// waited for by a thread of its own and told to `to` -- and the program
/// left unreaped, a zombie: its process id, which is its group's, is no
/// other process's until [`Following::followed`] reaps it, so that a
/// `SIGKILL` to the group reaches the group and nothing else. A program that
/// never started is no end to tell.
fn waited(pid: Receiver<Option<Pid>>, to: Sender<Heard>) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            if let Ok(Some(pid)) = pid.recv() {
                let waited = atomos_syscall_process::process::waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                );
                let _ = to.send(Heard::Ended(waited.map(drop).map_err(std::io::Error::from)));
            }
        })
        .map(drop)
}

/// `child` sent `SIGKILL` ([`killed`]) -- with what it started and every
/// process of the group it leads, where it leads one, as a run to its end
/// makes it -- and reaped by a thread of its own once it has ended. Until
/// then its process id is the group's alone, whether it ended before or by
/// the signal. A group with nothing but `child` left in it -- what held its
/// output left the group -- is still the group, and a `SIGKILL` that
/// reaches nobody alive is no failure: the deadline, or what could not be
/// read, is what the run reports. Where no thread can be made for the
/// reaping, `child` is left a zombie until the test process ends.
#[expect(
    clippy::disallowed_methods,
    reason = "the kit's own reaping of a program it ended or saw end, so that its wait answers at once (CONTRIBUTING.md §5d rule 35)"
)]
fn ended_whole(mut child: Child) {
    killed(&child);
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = child.wait();
    });
}

/// How many times its bound a program is waited for by the clock at the
/// most, however long it waited for a processor, and how many times
/// [`Timeout::Start`] past its bound at the most (the module's words).
pub const CEILING: u32 = 10;

/// util-linux's `setpriv`, which every long-lived program a test starts is
/// started under ([`orphanless`]).
pub const SETPRIV: &str = "/usr/bin/setpriv";

/// `program`, to be started so that it dies with the thread that starts it:
/// under [`SETPRIV`], which asks the kernel to kill it when that thread ends
/// (`PR_SET_PDEATHSIG`) and then becomes it. A test killed -- its binary's
/// timeout, `SIGKILL` -- runs no `Drop`, and a daemon it started lived on:
/// 125 test buses on a build machine held an inotify instance each until
/// none was left (2026-12-21, measurement 0170). For a server a test keeps
/// while it runs: a bus, a compositor, a TPM, an SSH daemon, a sound server.
#[must_use]
pub fn orphanless(program: impl AsRef<OsStr>) -> Command {
    let mut orphanless = command(SETPRIV);
    orphanless.args(["--pdeathsig", "KILL", "--"]).arg(program);
    orphanless
}

/// The variable a program finds the directory it keeps its state in by,
/// as the XDG Base Directory Specification names it: `atomos` keeps its
/// journal key there (decision 0101).
pub const STATE_HOME: &str = "XDG_STATE_HOME";

/// The state directory a program the testkit starts is given where its
/// test names none: a path under `/dev/null`, a character device, under
/// which no directory can ever be made -- by root neither -- so that a
/// program that keeps state is refused at once (`ENOTDIR`) and says so,
/// never reading or writing the state of the person or the gate running
/// the tests, nor one that an earlier program left in their home (roadmap
/// M0.125, M0.144). Absolute, as the specification asks, so that no
/// program falls back to `$HOME/.local/state` past it.
///
/// Its rule, as decision 0279's draft of classes has it until the registry
/// of rules lands: roadmap M0.144 and CONTRIBUTING §7, class C,
/// construction -- [`command`] and [`cleared`], the one way a test starts a
/// program, give it.
pub const NO_STATE: &str = "/dev/null/atomos-tests-are-given-no-state";

/// The command of `program`, as the testkit starts every program: with
/// the test process's environment, but both D-Bus buses at [`bus::CLOSED`]
/// and its state directory at [`NO_STATE`] -- whatever the test's own
/// environment says, unless the testkit gave the test these
/// ([`bus::GIVEN`]), which are passed on (CONTRIBUTING §7). A test that
/// gives the program a bus or a state directory of its own names it over
/// that ([`Command::env`], [`Run::env`]); one that clears the environment
/// names them again, and the mark, since a client given no address goes to
/// the machine's system bus, and a program given neither a state directory
/// nor a home to the one its user's account names.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test starts a program: given its buses and its state here"
)]
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut inner = std::process::Command::new(program);
    given_its_surroundings(&mut inner);
    Command {
        inner,
        within: Timeout::default(),
        given: Given::default(),
        grouped: false,
    }
}

/// The command of `program` with an environment its test writes whole:
/// nothing of the test's own, both D-Bus buses at [`bus::CLOSED`] -- a
/// client given no address goes to the machine's system bus -- and its
/// state directory at [`NO_STATE`]: a program given no state directory and
/// no home keeps its state in the home its user's account names. The test
/// names over that what the program is to have.
#[must_use]
pub fn cleared(program: impl AsRef<OsStr>) -> Command {
    let mut cleared = command(program);
    cleared.env_clear().envs(cleared_environment());
    cleared
}

/// The environment [`cleared`] gives a program, whole: no bus and no state
/// directory -- for the one program the testkit starts otherwise than by a
/// `Command`, QEMU, which `atomos_qemu::machine::Machine::started` starts
/// with exactly the descriptors it is handed and this environment, as its
/// TPM's emulator is started: nothing of the test's own reaches the
/// machine.
#[must_use]
pub fn cleared_environment() -> [(OsString, OsString); 3] {
    [
        (bus::SYSTEM_BUS, bus::CLOSED),
        (bus::SESSION_BUS, bus::CLOSED),
        (STATE_HOME, NO_STATE),
    ]
    .map(|(name, value)| (OsString::from(name), OsString::from(value)))
}

/// `command` given its buses and its state directory, before what its test
/// names: those of this process where the testkit gave them
/// ([`bus::GIVEN`]), and [`bus::CLOSED`] and [`NO_STATE`] in their place
/// where it did not, whatever this process's environment says.
fn given_its_surroundings(command: &mut std::process::Command) {
    let given = std::env::var_os(bus::GIVEN).is_some();
    for (variable, closed) in [
        (bus::SYSTEM_BUS, bus::CLOSED),
        (bus::SESSION_BUS, bus::CLOSED),
        (STATE_HOME, NO_STATE),
    ] {
        match std::env::var_os(variable) {
            Some(passed) if given => command.env(variable, passed),
            _ => command.env(variable, closed),
        };
    }
    command.env(bus::GIVEN, "1");
}

/// The program and its arguments of `command`, the first `skipped` of them
/// left out, as a person reads them.
fn said(command: &std::process::Command, skipped: usize) -> String {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .skip(skipped)
        .map(OsStr::to_string_lossy)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A program a test starts ([`command`]), built with the words of the
/// standard library's `std::process::Command`, whose run to its end has an
/// end of its own: [`Command::output`] and [`Command::status`] wait for it
/// within a [`Timeout`] category of its own time ([`Command::timeout`];
/// [`Timeout::Answer`], the strictest, where it names none) and its
/// [`ceiling`] by the clock, as [`Run`] does, and end its process group
/// there. The standard library's `output`, `status` and
/// `Child::wait_with_output` wait without an end, and its rows of the owner
/// table refuse them everywhere but in a product's one way to start a
/// program (CONTRIBUTING.md §5d rule 35, §7a rule 17); a program a test
/// started itself is waited for by [`ended`] or [`finished`].
///
/// A program run to its end by either leads a process group of its own,
/// unless its test named one ([`Command::process_group`]): the group is
/// what is ended at the bound.
#[derive(Debug)]
pub struct Command {
    /// The standard library's command it is built as.
    inner: std::process::Command,
    /// How long a run to its end may take.
    within: Timeout,
    /// The standard streams its test gave it.
    given: Given,
    /// Whether its test named its process group.
    grouped: bool,
}

impl Command {
    /// With `argument` after those given before.
    pub fn arg(&mut self, argument: impl AsRef<OsStr>) -> &mut Self {
        self.inner.arg(argument);
        self
    }

    /// With `arguments` after those given before.
    pub fn args(&mut self, arguments: impl IntoIterator<Item = impl AsRef<OsStr>>) -> &mut Self {
        self.inner.args(arguments);
        self
    }

    /// With the variable `key` set to `value`.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.inner.env(key, value);
        self
    }

    /// With each of `variables` set.
    pub fn envs(
        &mut self,
        variables: impl IntoIterator<Item = (impl AsRef<OsStr>, impl AsRef<OsStr>)>,
    ) -> &mut Self {
        self.inner.envs(variables);
        self
    }

    /// Without the variable `key`.
    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.inner.env_remove(key);
        self
    }

    /// With no variable but those named after: neither the test process's
    /// nor the buses [`command`] gave it -- a client given no address goes
    /// to the machine's system bus, so a test that clears names them again
    /// ([`cleared`]).
    pub fn env_clear(&mut self) -> &mut Self {
        self.inner.env_clear();
        self
    }

    /// Run in `directory`.
    pub fn current_dir(&mut self, directory: impl AsRef<Path>) -> &mut Self {
        self.inner.current_dir(directory);
        self
    }

    /// With `input` as its standard input, which a run to its end leaves as
    /// given; where none is given, [`Command::output`] gives it an empty
    /// one, and [`Command::spawn`] and [`Command::status`] this process's.
    pub fn stdin(&mut self, input: impl Into<Stdio>) -> &mut Self {
        self.inner.stdin(input);
        self.given.input = true;
        self
    }

    /// With `output` as its standard output, which [`Command::output`] then
    /// does not read -- but for a pipe, which it reads as the standard
    /// library's `output` does.
    pub fn stdout(&mut self, output: impl Into<Stdio>) -> &mut Self {
        self.inner.stdout(output);
        self.given.output = true;
        self
    }

    /// With `errors` as its standard error, which [`Command::output`] then
    /// does not read -- but for a pipe, which it reads as the standard
    /// library's `output` does.
    pub fn stderr(&mut self, errors: impl Into<Stdio>) -> &mut Self {
        self.inner.stderr(errors);
        self.given.errors = true;
        self
    }

    /// In the process group `group`: `0` a group of its own, which a run to
    /// its end makes it anyway.
    pub fn process_group(&mut self, group: i32) -> &mut Self {
        self.inner.process_group(group);
        self.grouped = true;
        self
    }

    /// A run to its end ended, and an error of the kind `TimedOut`, where it
    /// has not finished within `within`.
    pub fn timeout(&mut self, within: Timeout) -> &mut Self {
        self.within = within;
        self
    }

    /// The program started, to be driven while it runs: its end is its
    /// test's to wait for, by [`ended`], [`finished`] or a [`Bound`]. A
    /// command run to its end before leads a process group of its own here
    /// too: the standard library's command keeps a group once named, and
    /// names none back.
    ///
    /// # Errors
    ///
    /// Where it cannot be started.
    pub fn spawn(&mut self) -> Result<Child, std::io::Error> {
        self.inner.spawn()
    }

    /// This process become the program, as the standard library's `exec`
    /// makes it: only what it could not do comes back.
    pub fn exec(&mut self) -> std::io::Error {
        self.inner.exec()
    }

    /// The program run to its end -- its own and that of every process
    /// holding the streams it reads -- with its status and what it said on
    /// the streams its test did not give it: standard input empty unless
    /// given, a pipe asked for closed at once.
    ///
    /// # Errors
    ///
    /// Where it cannot be started, where what it says or its end cannot be
    /// read, and, of the kind `TimedOut`, where it has not come to its end
    /// within its [`Timeout`], said with how its time went and what it had
    /// said: its process group is killed for either of the last two.
    pub fn output(&mut self) -> Result<Output, std::io::Error> {
        let following = Following {
            ran: said(&self.inner, 0),
            within: self.within,
        };
        let (to, heard) = mpsc::channel();
        let input = (!self.given.input).then(Vec::new);
        let (child, open) = started(&mut self.inner, input, false, self.given, self.grouped, &to)?;
        following
            .followed(child, open, &heard)
            .map_err(std::io::Error::from)
    }

    /// The program run to its end on the streams it was given -- this
    /// process's where none were -- and its status.
    ///
    /// # Errors
    ///
    /// Where it cannot be started, where its end cannot be waited for, and,
    /// of the kind `TimedOut`, where it has not ended within its
    /// [`Timeout`], said with how its time went: it is killed then, with
    /// its process group.
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's own reaping of a program it ended or saw end, so that its wait answers at once (CONTRIBUTING.md §5d rule 35)"
    )]
    pub fn status(&mut self) -> Result<ExitStatus, std::io::Error> {
        if !self.grouped {
            self.inner.process_group(0);
        }
        let mut child = self.inner.spawn()?;
        drop(child.stdin.take());
        // Where its end cannot be waited for, it was killed already.
        match ended_within(&child, self.within.duration())? {
            Ok(()) => child.wait(),
            Err(overrun) => {
                ended_whole(child);
                Err(std::io::Error::from(Error::TimedOut {
                    ran: said(&self.inner, 0),
                    within: self.within,
                    overrun,
                    said: UNREAD.to_owned(),
                }))
            }
        }
    }
}

/// What a program run to its end on its test's own streams said, as far as
/// a run that timed out can tell.
const UNREAD: &str = "nothing read: its streams were its test's";

/// What `child` -- a program a test started itself ([`Command::spawn`]),
/// with its standard output and error pipes where it is to say something --
/// says on them until it ends, and its status: within `within` of its own
/// time and its [`ceiling`] by the clock, as [`Command::output`] waits. Its
/// standard input, where it has one, is closed first. Where it does not end
/// in time it is killed, with what it started and its process group where
/// it leads one.
///
/// # Errors
///
/// Where a thread to read it cannot be made, where what it says or its end
/// cannot be read, and, of the kind `TimedOut`, where it has not come to its
/// end within `within`.
pub fn finished(mut child: Child, within: Timeout) -> Result<Output, std::io::Error> {
    drop(child.stdin.take());
    let (to, heard) = mpsc::channel();
    let mut open = 0;
    if let Some(output) = child.stdout.take() {
        forwarded(
            Stream::StandardOutput,
            PipeReader::from(OwnedFd::from(output)),
            to.clone(),
        )?;
        open += 1;
    }
    if let Some(errors) = child.stderr.take() {
        forwarded(
            Stream::StandardError,
            PipeReader::from(OwnedFd::from(errors)),
            to.clone(),
        )?;
        open += 1;
    }
    let (started, pid) = mpsc::channel();
    waited(pid, to.clone())?;
    // The waiting thread lives until it is told: the send cannot fail.
    let _ = started.send(Pid::from_child(child.id()));
    Following {
        ran: format!("the process {}", child.id()),
        within,
    }
    .followed(child, open, &heard)
    .map_err(std::io::Error::from)
}

impl From<Error> for std::io::Error {
    /// A run that did not come to its end as the standard library says one
    /// that failed: of its cause's kind, or `TimedOut`, the run's error
    /// kept whole as its message and its cause.
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::NotStarted { source, .. } | Error::NotFollowed { source, .. } => source.kind(),
            Error::TimedOut { .. } => std::io::ErrorKind::TimedOut,
        };
        Self::new(kind, error)
    }
}

/// A program a test keeps running beside it while it runs -- a server it
/// talks to, which ends only when it is told: started [`orphanless`], so
/// that it dies with the thread that started it however the test ends;
/// standard output a pipe, for what it says it is ready on; standard input
/// and standard error `/dev/null`. It is killed and reaped when it is
/// [stopped](Kept::stop) or dropped. The one place a server of a test is
/// started, so that a module of the harness that keeps one names its
/// program and its arguments and builds no command (§3).
#[derive(Debug)]
pub struct Kept {
    /// The program, under [`SETPRIV`] until it became it.
    child: Child,
}

impl Kept {
    /// `program` started with `arguments`.
    ///
    /// # Errors
    ///
    /// Where [`SETPRIV`] cannot be started. A `program` that cannot be is
    /// one that ends at once, saying nothing: `setpriv` says why on its
    /// standard error, which is `/dev/null`.
    pub fn started(
        program: impl AsRef<OsStr>,
        arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Result<Self, std::io::Error> {
        orphanless(program)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map(|child| Self { child })
    }

    /// Its process ID.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Its standard output, to read what it says: the first time it is
    /// asked for, and none after.
    pub fn said(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Killed and reaped, if it has not been already.
    pub fn stop(&mut self) {
        stopped(&mut self.child);
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The longest a program bounded by `bound` of its own time is waited for
/// by the clock: [`CEILING`] times the bound, and no more than [`CEILING`]
/// times [`Timeout::Start`] past it.
#[must_use]
pub fn ceiling(bound: Duration) -> Duration {
    bound
        .saturating_mul(CEILING)
        .min(bound.saturating_add(Timeout::Start.duration().saturating_mul(CEILING)))
}

/// How `child` -- a program a test started itself, to drive it while it
/// runs, its streams the test's -- ended: its status, once it ended within
/// `within` of its own time and its [`ceiling`] by the clock, as [`ended`]
/// waits, and reaped. One that does not end in time is killed, with every
/// program it started that is still its descendant and its process group
/// where it leads one, and reaped too: no wait of a test's own on a program
/// is without its end (CONTRIBUTING.md §5d rule 35). One reaped already --
/// by [`stopped`], say -- gives the status its reaping took, at once: its
/// process is gone, and its ID may be another's.
///
/// # Errors
///
/// What the kernel said where the wait or the reaping failed, and, of the
/// kind `TimedOut`, where it had not ended within `within`.
pub fn reaped(child: &mut Child, within: Timeout) -> Result<ExitStatus, std::io::Error> {
    reaped_by(child, within, within.duration())
}

/// [`reaped`] with a bound of any length, said as `within`'s: its tests
/// show a bound of none, which no category is.
#[expect(
    clippy::disallowed_methods,
    reason = "the kit's one reaping of a program a test started, once it ended or was killed at its bound, so that its wait answers at once (CONTRIBUTING.md §5d rule 35)"
)]
pub(crate) fn reaped_by(
    child: &mut Child,
    within: Timeout,
    bound: Duration,
) -> Result<ExitStatus, std::io::Error> {
    // Reaped already, or ended: its status, and no process to wait on.
    if let Some(status) = child.try_wait()? {
        return Ok(status);
    }
    let ended = ended_within(child, bound);
    if !matches!(ended, Ok(Ok(()))) {
        // Killed by now, so its end comes at once.
        let _ = child.wait();
    }
    match ended? {
        Ok(()) => child.wait(),
        Err(overrun) => Err(std::io::Error::from(Error::TimedOut {
            ran: format!("the process {}", child.id()),
            within,
            overrun,
            said: UNREAD.to_owned(),
        })),
    }
}

/// Whether `child` -- a program a test started itself -- has ended by now:
/// looked at once on a descriptor of its process, never waited for, and
/// not reaped, so that [`reaped`] then takes its status at once. A look,
/// not a wait: a test that waits for the end asks [`ended`] or [`reaped`].
///
/// # Errors
///
/// What the kernel said where the descriptor could not be had or asked --
/// among them a program already reaped, which has no process to ask.
pub fn has_ended(child: &Child) -> Result<bool, std::io::Error> {
    let pid = Pid::from_child(child.id()).ok_or_else(|| std::io::Error::other("no process"))?;
    let process = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty())?;
    let now = Timespec::from(Duration::ZERO);
    Ok(atomos_syscall::event::poll(&mut [PollFd::new(&process, PollFlags::IN)], Some(&now))? > 0)
}

/// `child` -- a program a test let run beside it -- ended now: sent
/// `SIGKILL`, with every program it started that is still its descendant
/// and its process group where it leads one, and reaped. One that ended
/// already is reaped alone, and one reaped already is left as it is: its
/// ID may be another process's by now.
#[expect(
    clippy::disallowed_methods,
    reason = "the kit's one reaping of a program a test ended, once killed, so that its wait answers at once (CONTRIBUTING.md §5d rule 35)"
)]
pub fn stopped(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    killed(child);
    let _ = child.kill();
    let _ = child.wait();
}

/// Whether `child` -- a program a test started itself, to drive it while it
/// runs -- ended within `within` of its own time from now, or its
/// [`ceiling`] by the clock (the module's words): `false` where it did not,
/// and it is killed then, with every program it started that is still its
/// descendant and its process group where it leads one. It is not reaped:
/// its status is its caller's to take. Its end is waited for on a
/// descriptor of its process (`pidfd_open(2)`), never by looking again
/// after a pause.
///
/// # Errors
///
/// What the kernel said where the wait itself failed; the program is killed
/// then too.
pub fn ended(child: &Child, within: Timeout) -> Result<bool, std::io::Error> {
    ended_within(child, within.duration()).map(|ended| ended.is_ok())
}

/// What `wait` answers, the wait bounded: `process` -- a pidfd of a child
/// the test started -- is killed by `SIGKILL` once `within` has passed by
/// the clock while `wait` still waits, which ends every wait on the child's
/// state: a wait for its stop then answers that it ended, and the test
/// names what it waited for instead of hanging until its stage's deadline.
/// A wait that answers in time leaves the child as it is.
///
/// # Errors
///
/// Where the pidfd cannot be copied for the watching thread, or that
/// thread cannot be made; `wait` has not run then.
pub fn watched<T>(
    process: BorrowedFd<'_>,
    within: Timeout,
    wait: impl FnOnce() -> T,
) -> Result<T, std::io::Error> {
    watched_for(process, within.duration(), wait)
}

/// [`watched`] with a bound of any length.
pub(crate) fn watched_for<T>(
    process: BorrowedFd<'_>,
    bound: Duration,
    wait: impl FnOnce() -> T,
) -> Result<T, std::io::Error> {
    let watched: OwnedFd = process.try_clone_to_owned()?;
    let (answered, heard) = mpsc::channel::<()>();
    #[expect(
        clippy::disallowed_methods,
        reason = "the watchdog waits out the bound of its caller, a Timeout category or the ceiling the clock keeps on a program's own time: the kit's own machinery (CONTRIBUTING.md §5d rule 35)"
    )]
    let watchdog = std::thread::Builder::new()
        .name("watchdog".to_owned())
        .spawn(move || {
            // Nothing is ever sent: the channel closes when the wait
            // answered, and only a bound that passed first kills.
            if heard.recv_timeout(bound) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = atomos_syscall::process::pidfd_send_signal(&watched, Signal::KILL);
            }
        })?;
    let answer = wait();
    drop(answered);
    let _ = watchdog.join();
    Ok(answer)
}

/// This test binary started for the test `test` alone, with `variable` set
/// to `value`, saying nothing -- its standard output and error discarded --
/// and handed back unwaited: the test, finding the variable set, does its
/// part and ends. Its end is its caller's to wait for, by [`ended`], and
/// its status to take.
///
/// # Errors
///
/// Where the binary cannot be named or started.
pub fn test_started(
    test: &str,
    variable: &str,
    value: impl AsRef<OsStr>,
) -> Result<Child, std::io::Error> {
    command(std::env::current_exe()?)
        .args(["--exact", test, "--test-threads=1"])
        .env(variable, value)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// [`ended`] within `bound` of its own time, saying how a program that did
/// not end overran.
pub(crate) fn ended_within(
    child: &Child,
    bound: Duration,
) -> Result<Result<(), Overrun>, std::io::Error> {
    let ended = waited_for(child, bound);
    if !matches!(ended, Ok(Ok(()))) {
        killed(child);
    }
    ended
}

/// Whether `child` ended within `bound` of its own time from now: waited
/// for on a descriptor of its process, readable once it ended, for as long
/// as the bound may still be met.
fn waited_for(child: &Child, bound: Duration) -> Result<Result<(), Overrun>, std::io::Error> {
    let pid = Pid::from_child(child.id()).ok_or_else(|| std::io::Error::other("no process"))?;
    let process = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty())?;
    let bound = Bound::of(child.id(), bound);
    loop {
        let rest = match bound.rest() {
            Ok(rest) => Timespec::from(rest),
            Err(overrun) => return Ok(Err(overrun)),
        };
        // Readable once it ended; nothing yet where the rest has passed. A
        // test's process installs no signal handler, so no signal ends the
        // wait early: a stop and a continue restart it (`ERESTARTNOHAND`).
        if atomos_syscall::event::poll(&mut [PollFd::new(&process, PollFlags::IN)], Some(&rest))?
            > 0
        {
            return Ok(Ok(()));
        }
    }
}

/// `child` killed, with every program it started that is still its
/// descendant, and its process group where it leads one -- a group another
/// process leads is none of its, and none is signalled. Its descendants
/// first, while they are its: a program whose parent is killed is
/// another's child, and one that left its group too would be found by
/// neither. Unreaped, `child` keeps its process and its group.
fn killed(child: &Child) {
    crate::listening::stop(child.id());
    let leads = std::fs::read_to_string(format!("/proc/{}/stat", child.id()))
        .ok()
        .and_then(|stat| stat_field(&stat, GROUP))
        == Some(u64::from(child.id()));
    if leads && let Some(group) = Pid::from_child(child.id()) {
        let _ = atomos_syscall_process::process::kill_process_group(group, Signal::KILL);
    }
}

/// A program's bound of its own time, from when it was set: the clock less
/// what its main thread waited on a run queue since, and the clock's
/// [`ceiling`] over it (the module's words).
///
/// [`Run`] and [`ended`] wait by it; so does a test that waits for a
/// process of its own by other means -- an answer on a socket, or the
/// process's end on its pidfd, whichever comes first -- each poll given
/// [`Bound::rest`] and the bound asked again when it passed:
///
/// ```
/// use atomos_syscall::event::{PollFd, PollFlags, poll};
/// use atomos_syscall::process::{PidfdFlags, pidfd_open};
/// use atomos_syscall::time::Timespec;
/// use atomos_syscall_process::process::Pid;
/// use atomos_testkit::run::{Bound, command};
/// use atomos_testkit::timeout::Timeout;
///
/// let mut child = command("/bin/true").spawn().expect("started");
/// let pid = Pid::from_child(child.id()).expect("its process");
/// let process = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
/// let bound = Bound::new(child.id(), Timeout::Answer);
/// // Its end -- in a test, an answer beside it -- each poll given the rest,
/// // and the bound asked again where the rest passed with nothing come.
/// loop {
///     let rest = bound
///         .rest()
///         .unwrap_or_else(|overrun| panic!("it hangs: {overrun}"));
///     let mut waited = [PollFd::new(&process, PollFlags::IN)];
///     if poll(&mut waited, Some(&Timespec::from(rest))).expect("polled") > 0 {
///         break;
///     }
/// }
/// atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("reaped");
/// ```
#[derive(Debug)]
pub struct Bound {
    /// The program's process.
    pid: u32,
    /// How much of its own time it is given.
    own: Duration,
    /// When it was set.
    began: Instant,
    /// What the program had waited on a run queue then.
    before: Duration,
}

impl Bound {
    /// The duration of `within` of the own time of the program `pid`, from
    /// now.
    #[must_use]
    pub fn new(pid: u32, within: Timeout) -> Self {
        Self::of(pid, within.duration())
    }

    /// `bound` of the own time of the program `pid`, from now.
    fn of(pid: u32, bound: Duration) -> Self {
        Self {
            pid,
            own: bound,
            began: Instant::now(),
            before: run_queue_wait(pid),
        }
    }

    /// The rest of the wait by the clock, as long as the bound may still be
    /// met; how the program overran, where it may not. A wait given the rest
    /// that passes asks again: the program's own time may have grown less
    /// than the clock meanwhile, and the bound gives more.
    ///
    /// # Errors
    ///
    /// The [`Overrun`], once the program's own time since the bound was set
    /// has reached it, or the clock its [`ceiling`].
    pub fn rest(&self) -> Result<Duration, Overrun> {
        let wall = self.began.elapsed();
        let queued = run_queue_wait(self.pid).saturating_sub(self.before);
        // Its own time grows no faster than the clock: nothing is decided
        // before the rest of the bound has passed by the clock.
        self.own
            .checked_sub(wall.saturating_sub(queued))
            .map(|rest| rest.min(ceiling(self.own).saturating_sub(wall)))
            .filter(|rest| !rest.is_zero())
            .ok_or_else(|| Overrun {
                wall,
                queued,
                accounting: Accounting::of(self.pid),
            })
    }
}

/// How the time went of a program that overran its bound: what it took by
/// the clock, how much of that it waited for a processor, and what else it
/// waited for as the kernel accounts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overrun {
    /// How long it was waited for by the clock.
    pub wall: Duration,
    /// How much of that its main thread waited on a run queue.
    pub queued: Duration,
    /// What else it waited for.
    pub accounting: Accounting,
}

impl std::fmt::Display for Overrun {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:?} by the clock, {:?} of it waiting for a processor, {}",
            self.wall, self.queued, self.accounting
        )
    }
}

/// What a program waited for besides a processor, as the kernel accounts it
/// for its main process when it overran: its waits for memory and for the
/// disk, which count against its bound (the module's words).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Accounting {
    /// The page faults it waited on a disk for (`/proc/<pid>/stat`, field
    /// 12): memory read back from swap or from a file.
    pub major_faults: u64,
    /// Its waits for block I/O, swap-ins among them, where the kernel's
    /// delay accounting is on (`delayacct_blkio_ticks`, field 42, in
    /// hundredths of a second): none where it is off.
    pub block_io: Duration,
    /// How much of its memory was in swap then (`VmSwap` of
    /// `/proc/<pid>/status`), in KiB.
    pub swapped_kib: u64,
}

impl Accounting {
    /// The program `pid`'s, as the kernel says now; nought for what it
    /// does not say.
    fn of(pid: u32) -> Self {
        let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
        Self::said(
            &read("stat").unwrap_or_default(),
            &read("status").unwrap_or_default(),
        )
    }

    /// What `stat` and `status` say; nought for what they do not.
    fn said(stat: &str, status: &str) -> Self {
        Self {
            major_faults: stat_field(stat, MAJOR_FAULTS).unwrap_or(0),
            // USER_HZ, which /proc counts in, is 100 on every Linux ABI.
            block_io: Duration::from_millis(
                stat_field(stat, BLOCK_IO).unwrap_or(0).saturating_mul(10),
            ),
            swapped_kib: status
                .lines()
                .find_map(|line| line.strip_prefix("VmSwap:"))
                .and_then(|kib| kib.trim().trim_end_matches("kB").trim().parse().ok())
                .unwrap_or(0),
        }
    }
}

impl std::fmt::Display for Accounting {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} major page faults, {:?} waiting for block I/O (none counted where delay \
           accounting is off), {} KiB in swap",
            self.major_faults, self.block_io, self.swapped_kib
        )
    }
}

/// The field of `/proc/<pid>/stat` that names the process group.
const GROUP: usize = 5;
/// The field that counts the major page faults.
const MAJOR_FAULTS: usize = 12;
/// The field that counts the waits for block I/O.
const BLOCK_IO: usize = 42;

/// Field `field` of a `/proc/<pid>/stat` line, counted from one as
/// `proc_pid_stat(5)` counts them, as a number; none where there is none.
/// The command's name, the second, may hold spaces and `)`: the fields are
/// counted from its last `) `.
fn stat_field(stat: &str, field: usize) -> Option<u64> {
    stat.rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(field.checked_sub(3)?)?
        .parse()
        .ok()
}

/// How long the main thread of process `pid` waited on a run queue, as its
/// `schedstat` says; none where it cannot be read.
fn run_queue_wait(pid: u32) -> Duration {
    std::fs::read_to_string(format!("/proc/{pid}/schedstat"))
        .ok()
        .and_then(|schedstat| waited_for_a_processor(&schedstat))
        .unwrap_or_default()
}

/// The run queue's wait a `schedstat` line says -- its second field, in
/// nanoseconds, after the time on a processor and before the time slices:
/// none where it says none readable.
pub(crate) fn waited_for_a_processor(schedstat: &str) -> Option<Duration> {
    schedstat
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
        .map(Duration::from_nanos)
}

/// A writer that tells what is written to it as a stream's bytes.
struct Forwarding {
    /// The stream it is.
    stream: Stream,
    /// Who is told.
    to: Sender<Heard>,
}

impl Write for Forwarding {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // Nobody told any more is a run cut short: what is said after it is
        // nobody's, and the pipe is read on to its end.
        let _ = self.to.send(Heard::Said(self.stream, bytes.to_vec()));
        Ok(bytes.len())
    }

    /// Nothing is held back: each write is told at once.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use super::{
        Accounting, Error, Heard, Kept, NO_STATE, Overrun, Run, STATE_HOME, ceiling, cleared,
        command, ended, ended_within, finished, orphanless, reaped, reaped_by, stat_field, stopped,
        test_started, waited_for_a_processor,
    };
    use crate::bus;
    use crate::timeout::Timeout;

    /// The variable that makes this test binary's child end with the status
    /// it says.
    const CHILD: &str = "ATOMOS_TESTKIT_RUN_CHILD";

    /// A shell running `script`, which names no program but the shell's
    /// own commands unless it says so.
    fn shell(script: &str) -> Run {
        Run::new("/bin/sh").args(["-c", script])
    }

    /// What `run` said and how it ended; its error, said whole, fails the
    /// test.
    fn ran(run: Run) -> std::process::Output {
        run.output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Whether the process `pid` has ended: no longer there, or a zombie
    /// nobody has reaped yet.
    fn has_ended(pid: &str) -> bool {
        let Ok(stat) = std::fs::read_to_string(Path::new("/proc").join(pid).join("stat")) else {
            return true;
        };
        // The state follows the command's name, which may hold a `)`.
        stat.rsplit_once(") ")
            .is_some_and(|(_, after)| after.starts_with('Z'))
    }

    /// The process `pid` ended within [`Timeout::Answer`]: a process the
    /// group's `SIGKILL` reached is reaped by whoever its parent is by then.
    fn assert_ended(pid: &str) {
        let pid: u32 = pid.parse().expect("a process's ID");
        assert_eq!(
            crate::processes::ended_within(pid, Timeout::Answer),
            Ok(true),
            "process {pid} still runs"
        );
    }

    #[test]
    fn a_cleared_program_has_nothing_of_the_test_s_environment_but_closed_buses() {
        let out = cleared("/usr/bin/env")
            .env("NAMED", "by the test")
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(out.status.success(), "{out:?}");
        let mut seen: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                format!("{}={}", bus::SESSION_BUS, bus::CLOSED),
                format!("{}={}", bus::SYSTEM_BUS, bus::CLOSED),
                "NAMED=by the test".to_owned(),
                format!("{STATE_HOME}={NO_STATE}"),
            ]
        );
    }

    /// Equivalence partitioning of a program's environment by how it is
    /// started, oracle `env(1)` under `cleared`: the environment handed to a
    /// program started otherwise is the one `cleared` gives, variable for
    /// variable -- no bus and no state directory.
    #[test]
    fn the_environment_handed_whole_is_the_one_a_cleared_command_gives() {
        let out = cleared("/usr/bin/env")
            .arg("-0")
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(out.status.success(), "{out:?}");
        let mut given: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_terminator('\0')
            .map(str::to_owned)
            .collect();
        given.sort();
        let mut handed: Vec<String> = super::cleared_environment()
            .into_iter()
            .map(|(name, value)| format!("{}={}", name.to_string_lossy(), value.to_string_lossy()))
            .collect();
        handed.sort();
        assert_eq!(handed, given);
        assert!(
            handed.contains(&format!("{STATE_HOME}={NO_STATE}")),
            "{handed:?}"
        );
    }

    #[test]
    fn no_state_is_a_directory_nothing_can_be_made_in() {
        // Requirement: a program the testkit starts without a state
        // directory of its test's is refused every write of state, by root
        // too (roadmap M0.144). Technique: the boundary of the path's
        // first component, a character device. Oracle: the kernel's
        // `ENOTDIR`, as POSIX specifies for a path through a non-directory.
        assert!(Path::new(NO_STATE).is_absolute());
        let refused = std::fs::create_dir_all(Path::new(NO_STATE).join("atomos"))
            .expect_err("nothing is made under a device");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::NotADirectory,
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// The variable that makes the test below the test whose program is
    /// started: its value, the state directory the test names its program,
    /// or none.
    const STATED: &str = "ATOMOS_TESTKIT_RUN_STATED";

    /// The test below, by its name.
    const STATE_TEST: &str =
        "run::tests::a_program_the_testkit_starts_keeps_no_state_of_its_test_s_environment";

    /// This test binary run for [`STATE_TEST`] alone as the test whose
    /// program is started, its environment as `run` leaves it: the state
    /// directory that program was given.
    fn stated(run: impl FnOnce(Run) -> Run) -> String {
        let said = ran(run(Run::new(std::env::current_exe().expect("this test"))
            .args(["--exact", STATE_TEST, "--test-threads=1", "--nocapture"])
            .env(STATED, "")));
        assert!(said.status.success(), "{said:?}");
        // The test harness says the test's name on the line the test's
        // own output begins on.
        let stdout = String::from_utf8_lossy(&said.stdout);
        let (given, _) = stdout
            .split_once("given: ")
            .and_then(|(_, given)| given.split_once('\n'))
            .unwrap_or_else(|| panic!("{said:?}"));
        given.to_owned()
    }

    #[test]
    fn a_program_the_testkit_starts_keeps_no_state_of_its_test_s_environment() {
        // Requirement: no program a test starts reads or writes the state
        // of the person or the gate running the tests; a test names the
        // state directory its program keeps state in, and a test the
        // testkit started passes the one it was given on (CONTRIBUTING §7,
        // roadmap M0.144). Technique: partition of the test's environment
        // -- started by a shell and naming a state directory, started by
        // the testkit with one, a test naming its own. Oracle: what the
        // started program finds in its environment.
        if let Some(named) = std::env::var_os(STATED) {
            let mut started = command("/usr/bin/printenv");
            started.arg(STATE_HOME);
            if !named.is_empty() {
                started.env(STATE_HOME, named);
            }
            let out = started.output().expect("printenv runs");
            print!("given: {}", String::from_utf8_lossy(&out.stdout));
            return;
        }
        // The home's state of the person running the tests, as a shell
        // names it: never made, only named.
        let person_s = "/home/a-person/.local/state";
        // A test a shell started, as cargo is, unmarked: its program is
        // given no state directory but the closed one.
        assert_eq!(
            stated(|run| run.env_remove(bus::GIVEN).env(STATE_HOME, person_s)),
            NO_STATE
        );
        // A test the testkit started with a state directory of its test's
        // own, as the headless display starts its tests: passed on.
        assert_eq!(
            stated(|run| run.env(STATE_HOME, "/tmp/display/state")),
            "/tmp/display/state"
        );
        // A test that names one: the one it names.
        assert_eq!(
            stated(|run| run
                .env_remove(bus::GIVEN)
                .env(STATE_HOME, person_s)
                .env(STATED, "/tmp/the-test-s-own")),
            "/tmp/the-test-s-own"
        );
    }

    #[test]
    fn a_program_started_orphanless_ends_with_the_thread_that_started_it() {
        // The thread ends and leaves its program unwaited, as a test killed
        // before its `Drop` does: the kernel kills the program. It ends
        // once setpriv has become the program, and so has asked for the
        // signal: a thread gone before that is the window M0.116 closes.
        // That it has is the program's own word, a line on its standard
        // output, which only the program setpriv became can say.
        let child = std::thread::spawn(|| {
            let mut child = orphanless("/bin/sh")
                .args(["-c", "echo running; exec sleep 600"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let said = child.stdout.take().expect("its standard output");
            let deadline = Instant::now() + Timeout::Answer.duration();
            let readable = crate::polled::within(deadline, |left| {
                atomos_syscall::event::poll(
                    &mut [atomos_syscall::event::PollFd::new(
                        &said,
                        atomos_syscall::event::PollFlags::IN,
                    )],
                    Some(left),
                )
            })
            .expect("its word waited for");
            assert_eq!(
                readable,
                1,
                "the program said nothing within {:?}",
                Timeout::Answer
            );
            let mut word = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(said), &mut word)
                .expect("its word");
            assert_eq!(word, "running\n", "setpriv became the program");
            child
        })
        .join()
        .expect("the thread that started it");
        assert_ended(&child.id().to_string());
        let mut child = child;
        assert!(
            !reaped(&mut child, Timeout::Answer)
                .expect("reaped")
                .success(),
            "killed, not ended"
        );
    }

    #[test]
    fn a_kept_program_is_what_it_says_it_is_and_ends_when_stopped_or_dropped() {
        // Its input at its end at once, it says so, and then its process ID: setpriv's,
        // which became the shell.
        let mut kept = Kept::started(
            "/bin/sh",
            ["-c", "read -r line || echo closed; echo $$; exec sleep 600"],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Two lines, read as they come: the program goes on holding its
        // output.
        let mut output = std::io::BufReader::new(kept.said().expect("its output"));
        let mut said = String::new();
        for _ in 0..2 {
            std::io::BufRead::read_line(&mut output, &mut said).expect("said");
        }
        assert!(kept.said().is_none(), "its output is handed over once");
        let pid = kept.id().to_string();
        assert_eq!(said, format!("closed\n{pid}\n"));
        kept.stop();
        assert!(has_ended(&pid), "stopped and reaped");
        let dropped = Kept::started("/usr/bin/sleep", ["600"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let pid = dropped.id().to_string();
        drop(dropped);
        assert!(has_ended(&pid), "dropped, killed and reaped");
    }

    #[test]
    fn what_is_typed_reaches_standard_input() {
        let said =
            ran(shell("read first; read second; echo \"$second $first\"").stdin("one\ntwo\n"));
        assert!(said.status.success(), "{}", said.status);
        assert_eq!(String::from_utf8_lossy(&said.stdout), "two one\n");
        assert_eq!(String::from_utf8_lossy(&said.stderr), "");
    }

    #[test]
    fn arguments_environment_and_directory_are_the_programs() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let said = ran(Run::new("/bin/sh")
            .args([
                "-c",
                "pwd -P; echo \"$KEPT\"; echo \"${GONE-unset}\"; echo \"$0 $1\"",
            ])
            .args(["zero", "one"])
            .current_dir(directory.path())
            .env("KEPT", "kept")
            .env("GONE", "set")
            .env_remove("GONE"));
        let real = directory.path().canonicalize().expect("the directory");
        assert_eq!(
            String::from_utf8_lossy(&said.stdout),
            format!("{}\nkept\nunset\nzero one\n", real.display())
        );
    }

    #[test]
    fn both_streams_merged_interleave_as_a_terminal_shows_them() {
        let said = ran(shell("echo one; echo two >&2; echo three").stderr_to_stdout());
        assert_eq!(String::from_utf8_lossy(&said.stdout), "one\ntwo\nthree\n");
        assert_eq!(
            String::from_utf8_lossy(&said.stderr),
            "",
            "merged into standard output"
        );
    }

    #[test]
    fn both_streams_apart_are_kept_apart() {
        let said = ran(shell("echo one; echo two >&2; echo three"));
        assert_eq!(String::from_utf8_lossy(&said.stdout), "one\nthree\n");
        assert_eq!(String::from_utf8_lossy(&said.stderr), "two\n");
    }

    #[test]
    fn a_program_that_ignores_its_input_ends_as_it_ends() {
        // More than a pipe holds, so that the writer is still writing when
        // the program ends: its write fails, and the run does not.
        let said = ran(shell("echo done; exit 3").stdin(vec![b'x'; 1 << 20]));
        assert_eq!(said.status.code(), Some(3));
        assert_eq!(String::from_utf8_lossy(&said.stdout), "done\n");
    }

    #[test]
    fn a_program_that_is_not_there_is_not_started() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let absent = directory.path().join("absent");
        let error = Run::new(&absent)
            .args(["an argument"])
            .output()
            .expect_err("nothing to start");
        let said = atomos_error::said(&error);
        assert!(matches!(error, Error::NotStarted { .. }), "{said}");
        assert!(
            said.starts_with(&format!(
                "`{} an argument` could not be started",
                absent.display()
            )) && said.contains("No such file or directory"),
            "{said}"
        );
    }

    #[test]
    fn in_a_run_s_control_groups_a_program_runs_only_once_it_is_in_its_test_s_builds_group() {
        // A stand-in of the group the run names. The program reads the
        // group's processes as its first deed and finds its own ID there:
        // it was placed before it ran, so that whatever it starts is born
        // in the group.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let builds = directory.path().to_path_buf();
        std::fs::write(builds.join("cgroup.procs"), "").expect("its processes");
        let run = Run::placed("/bin/sh", Some(builds.clone()))
            .args(["-c", "cat \"$0\"; echo $$"])
            .args([builds.join("cgroup.procs")]);
        assert_eq!(
            run.following().ran,
            format!(
                "/bin/sh -c cat \"$0\"; echo $$ {}",
                builds.join("cgroup.procs").display()
            )
        );
        let said = ran(run);
        let lines: Vec<&str> = std::str::from_utf8(&said.stdout)
            .expect("its IDs")
            .lines()
            .collect();
        assert!(said.status.success(), "{said:?}");
        assert_eq!(lines.len(), 2, "{said:?}");
        assert_eq!(lines[0], lines[1], "{said:?}");
        // A group that cannot take it: the shell says which, and the
        // program never runs.
        let gone = builds.join("gone");
        let said = ran(Run::placed("/bin/sh", Some(gone.clone())).args(["-c", "echo ran"]));
        assert!(!said.status.success(), "{said:?}");
        assert!(said.stdout.is_empty(), "{said:?}");
        assert!(
            String::from_utf8_lossy(&said.stderr).contains(&gone.display().to_string()),
            "{said:?}"
        );
        // Outside a run, as every unit test is, a program is placed nowhere.
        assert_eq!(Run::new("/bin/true").builds, None);
    }

    #[test]
    fn a_program_that_never_ends_is_killed_at_the_strictest_deadline() {
        // No timeout given: the strictest, which ends the program and says
        // what it had said.
        let run = shell("echo $$; echo waiting >&2; exec sleep 3600");
        assert_eq!(run.within, Timeout::Answer);
        let began = Instant::now();
        let error = run.output().expect_err("never ends");
        assert!(began.elapsed() >= Timeout::Answer.duration());
        let Error::TimedOut {
            ran,
            within,
            overrun,
            said,
        } = &error
        else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(*within, Timeout::Answer);
        assert!(overrun.wall >= Timeout::Answer.duration(), "{overrun}");
        assert!(ran.starts_with("/bin/sh -c echo $$;"), "{ran}");
        let (pid, rest) = said.split_once('\n').expect("its process id, and more");
        assert_eq!(rest, "waiting\n", "standard output, then standard error");
        let told = error.to_string();
        assert!(
            told.contains(&format!(
                "did not end within {:?} of its own time (Timeout::Answer), or {:?} by the \
               clock: ",
                Timeout::Answer.duration(),
                super::ceiling(Timeout::Answer.duration())
            )) && told.contains(" of it waiting for a processor, ")
                && told.contains(" major page faults, ")
                && told.ends_with(&format!(
                    " KiB in swap; and its process group was killed; what it had said until \
                   then:\n{said}"
                )),
            "{}",
            atomos_error::said(&error)
        );
        assert_ended(pid);
    }

    #[test]
    fn a_child_left_holding_the_output_is_killed_at_the_deadline() {
        // The shell ends at once; what it started in the background holds
        // standard output open, so the run has not come to its end.
        let error = shell("sleep 3600 & echo $!")
            .stderr_to_stdout()
            .timeout(Timeout::Answer)
            .output()
            .expect_err("its output never ends");
        let Error::TimedOut { said, .. } = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_ended(said.trim_end());
    }

    #[test]
    fn a_run_whose_output_or_end_cannot_be_read_is_not_followed() {
        // What a pipe's reader or the waiter would tell where the kernel
        // refused it, told first: the run is given up, its group killed.
        for told in [
            Heard::Closed(Err(std::io::Error::other("the pipe is unreadable"))),
            Heard::Ended(Err(std::io::Error::other("the program is unwaitable"))),
        ] {
            let run = shell("exit 0");
            let following = run.following();
            let (to, heard) = std::sync::mpsc::channel();
            to.send(told).expect("told");
            let (child, open) = run.started(&to).expect("started");
            let error = following
                .followed(child, open, &heard)
                .expect_err("not followed");
            let said = atomos_error::said(&error);
            assert!(matches!(error, Error::NotFollowed { .. }), "{said}");
            assert!(
                said.starts_with("`/bin/sh -c exit 0` could not be followed to its end")
                    && said.contains("is un"),
                "{said}"
            );
        }
    }

    #[test]
    fn the_clock_s_ceiling_is_ten_times_a_bound_and_ten_minutes_past_it_at_most() {
        assert_eq!(
            ceiling(Timeout::Answer.duration()),
            Timeout::Answer.duration() * 10
        );
        assert_eq!(
            ceiling(Timeout::Start.duration()),
            Timeout::Start.duration() * 10
        );
        assert_eq!(
            ceiling(Timeout::Scenario.duration()),
            Timeout::Scenario.duration() + Timeout::Start.duration() * 10
        );
    }

    #[test]
    fn the_wait_for_a_processor_is_the_second_field_of_schedstat() {
        assert_eq!(
            waited_for_a_processor("1250000000 6080000000 812\n"),
            Some(Duration::from_millis(6080))
        );
        // A kernel that keeps no account says nought; one that says nothing
        // readable counts no wait.
        assert_eq!(waited_for_a_processor("0 0 0\n"), Some(Duration::ZERO));
        for unreadable in ["", "1250000000", "1250000000 many 812"] {
            assert_eq!(waited_for_a_processor(unreadable), None, "{unreadable:?}");
        }
        // A process that is not there: no wait.
        assert_eq!(super::run_queue_wait(u32::MAX), Duration::ZERO);
    }

    #[test]
    fn what_else_a_program_waited_for_is_read_from_its_stat_and_status() {
        // A command whose name holds `) ` and spaces: fields are counted
        // from its last `) `. Field 5 its group, 12 its major faults, 42
        // its block I/O delay in hundredths of a second.
        let mut fields: Vec<String> = (3..=52).map(|field| field.to_string()).collect();
        fields[12 - 3] = "77".to_owned();
        fields[42 - 3] = "250".to_owned();
        let stat = format!("4711 (a (b) c) {}\n", fields.join(" "));
        assert_eq!(stat_field(&stat, 5), Some(5));
        assert_eq!(stat_field(&stat, 2), None, "the name is no number");
        assert_eq!(stat_field(&stat, 99), None);
        assert_eq!(stat_field("no name", 5), None);
        let status = "Name:\tatomos\nVmSwap:\t  123456 kB\nThreads:\t4\n";
        assert_eq!(
            Accounting::said(&stat, status),
            Accounting {
                major_faults: 77,
                block_io: Duration::from_millis(2500),
                swapped_kib: 123_456,
            }
        );
        assert_eq!(Accounting::said("", ""), Accounting::default());
        assert_eq!(
            Accounting::default().to_string(),
            "0 major page faults, 0ns waiting for block I/O (none counted where delay \
           accounting is off), 0 KiB in swap"
        );
        // Of a process that is not there: nought.
        assert_eq!(Accounting::of(u32::MAX), Accounting::default());
    }

    #[test]
    fn a_program_that_ends_within_its_bound_is_said_to_have_ended_and_left_to_be_reaped() {
        let mut child = crate::run::command("/bin/true").spawn().expect("true runs");
        assert!(ended(&child, Timeout::Answer).expect("waited for"));
        assert!(
            reaped(&mut child, Timeout::Answer)
                .expect("its status")
                .success()
        );
    }

    /// Verifies: REQ-CI-645. Technique: state-transition. Oracle: observation.
    ///
    /// A program that runs past its bound -- a bound of none, which no
    /// category is -- against the kernel's account of its process: its wait
    /// is said as a timeout naming the category, and it is killed and
    /// reaped, no zombie left; a program that ended is reaped with its own
    /// status.
    #[test]
    fn a_program_reaped_past_its_bound_is_killed_reaped_and_said_to_have_timed_out() {
        let mut child = crate::run::command("/usr/bin/sleep")
            .arg("600")
            .spawn()
            .expect("sleep runs");
        let pid = child.id().to_string();
        let late = reaped_by(&mut child, Timeout::Start, Duration::ZERO).expect_err("past it");
        assert_eq!(late.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            atomos_error::said(&late).contains("(Timeout::Start)"),
            "{late:?}"
        );
        assert!(!Path::new("/proc").join(&pid).exists(), "{pid} not reaped");
        let mut ended = crate::run::command("/bin/sh")
            .args(["-c", "exit 4"])
            .spawn()
            .expect("sh runs");
        assert_eq!(
            reaped(&mut ended, Timeout::Answer)
                .expect("its status")
                .code(),
            Some(4)
        );
        // Reaped already: the status its reaping took, at once.
        assert_eq!(
            reaped(&mut ended, Timeout::Answer)
                .expect("its status again")
                .code(),
            Some(4)
        );
    }

    /// Verifies: REQ-CI-645. Technique: state-transition. Oracle: observation.
    ///
    /// A program looked at, against the kernel's account of its process: a
    /// program that runs has not ended, and is not touched by the look; one
    /// that ended has, and is still there, a zombie, until it is reaped,
    /// whose status the look left whole; a program reaped has no process to
    /// look at.
    #[test]
    fn a_look_at_a_program_says_whether_it_ended_and_leaves_it_unreaped() {
        let mut running = crate::run::command("/usr/bin/sleep")
            .arg("600")
            .spawn()
            .expect("sleep runs");
        assert!(!super::has_ended(&running).expect("looked at"));
        stopped(&mut running);
        let mut ended = crate::run::command("/bin/sh")
            .args(["-c", "exit 5"])
            .spawn()
            .expect("sh runs");
        assert!(crate::run::ended(&ended, Timeout::Answer).expect("waited for"));
        assert!(super::has_ended(&ended).expect("looked at"));
        assert!(super::has_ended(&ended).expect("looked at again"));
        assert_eq!(
            reaped(&mut ended, Timeout::Answer)
                .expect("its status")
                .code(),
            Some(5)
        );
        assert!(
            super::has_ended(&ended).is_err(),
            "a reaped program has no process"
        );
    }

    /// Verifies: REQ-CI-645. Technique: state-transition. Oracle: observation.
    ///
    /// A program a test let run, stopped, against the kernel's account of
    /// its process: it is gone, reaped, at once; one that ended before it
    /// was stopped is reaped alone; and one stopped again is left as it is,
    /// its status kept.
    #[test]
    fn a_program_stopped_is_killed_and_reaped_at_once() {
        let mut running = crate::run::command("/usr/bin/sleep")
            .arg("600")
            .spawn()
            .expect("sleep runs");
        let pid = running.id().to_string();
        stopped(&mut running);
        assert!(!Path::new("/proc").join(&pid).exists(), "{pid} not reaped");
        let mut ended = crate::run::command("/bin/true").spawn().expect("true runs");
        let pid = ended.id().to_string();
        assert!(crate::run::ended(&ended, Timeout::Answer).expect("waited for"));
        stopped(&mut ended);
        assert!(!Path::new("/proc").join(&pid).exists(), "{pid} not reaped");
        // Reaped already: left as it is, its status kept.
        stopped(&mut ended);
        assert!(
            reaped(&mut ended, Timeout::Answer)
                .expect("its status")
                .success()
        );
    }

    /// Started by itself as its own child, the test ends with the status
    /// its variable says; as itself, it starts that child and holds it --
    /// one test, which asserts every time it runs alone.
    #[test]
    fn a_test_started_alone_is_handed_back_unwaited_with_its_variable() {
        if let Some(status) = std::env::var_os(CHILD) {
            let status = status.to_str().and_then(|status| status.parse().ok());
            std::process::exit(status.expect("a status"));
        }
        let mut child = test_started(
            "run::tests::a_test_started_alone_is_handed_back_unwaited_with_its_variable",
            CHILD,
            "7",
        )
        .expect("started");
        assert!(ended(&child, Timeout::Start).expect("waited for"));
        // Ended and not yet reaped: a zombie, its status still to take.
        let pid = child.id().to_string();
        assert!(has_ended(&pid));
        assert!(Path::new("/proc").join(&pid).exists(), "reaped already");
        assert_eq!(
            reaped(&mut child, Timeout::Answer)
                .expect("its status")
                .code(),
            Some(7)
        );
    }

    /// Verifies: REQ-CI-647. Technique: state-transition. Oracle: specification.
    ///
    /// The specification is the module's words: a
    /// program that never ends passes its bound of its own time, is said to
    /// have overrun no sooner than the bound by the clock -- a lower bound,
    /// which load only lengthens -- and is killed with its group and what it
    /// started. Its word of what it started is waited for before the bound
    /// is set, so that no load has it killed before it said it; and the
    /// wait is counted in the waiting thread's own time, which the
    /// program's bound and its ceiling hold, never on the clock alone (§5d
    /// rule 45).
    #[test]
    fn a_program_past_its_bound_is_killed_with_its_group_and_what_it_started() {
        // Led into a process group of its own by `setsid`, which then runs
        // the shell in its own place; the shell tells what it started
        // through a named pipe and waits for what never comes.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let written = directory.path().join("pid");
        crate::told::pipe(&written);
        let mut child = crate::run::command("/usr/bin/setsid")
            .args(["/bin/sh", "-c", "sleep 3600 & echo $! > \"$0\"; wait"])
            .arg(&written)
            .spawn()
            .expect("setsid runs");
        let started = crate::told::told(
            "the shell's word of what it started",
            &written,
            Timeout::Start,
        );
        let (waited, took) =
            crate::own_time::own_time(|| ended_within(&child, Duration::from_secs(2)));
        let Err(Overrun { wall, .. }) = waited.expect("waited for") else {
            panic!("ended within its bound");
        };
        assert!(wall >= Duration::from_secs(2), "{wall:?}");
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        let status = reaped(&mut child, Timeout::Answer).expect("its status");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(9)
        );
        assert_ended(started.trim_end());
    }

    #[test]
    #[ignore = "a measurement: run it with --ignored when whether a program's own time leaves out its wait for a processor is in question on a host, pinned to one processor (taskset -c 0)"]
    fn a_program_beside_forty_others_on_its_processor_takes_its_own_time_not_the_clock_s() {
        // Forty busy programs and the one measured, all on the processor
        // the test is pinned to, which each inherits: by the clock it takes
        // some forty times its work, past the bound, and by its own time
        // about its work. Measurement 0123 has the numbers.
        let mut busy = Busy(Vec::new());
        for _ in 0..40 {
            busy.0.push(
                crate::run::command("/bin/sh")
                    .args(["-c", "while :; do :; done"])
                    .spawn()
                    .expect("sh runs"),
            );
        }
        let began = Instant::now();
        let ran = shell("i=0; while [ $i -lt 1200000 ]; do i=$((i+1)); done").output();
        let wall = began.elapsed();
        drop(busy);
        let ran = ran.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(ran.status.success());
        assert!(
            wall > Timeout::Answer.duration(),
            "{wall:?} by the clock: not slowed past the bound -- is the test pinned to one processor?"
        );
    }

    /// Busy programs, killed and reaped however the measurement ends.
    struct Busy(Vec<std::process::Child>);

    impl Drop for Busy {
        fn drop(&mut self) {
            for program in &mut self.0 {
                crate::run::stopped(program);
            }
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "pidfd_spawn, whose children this test watches (ci/owners.tsv)"
    )]
    fn a_watched_wait_that_answers_in_time_leaves_its_child_as_it_is() {
        use std::os::fd::AsFd as _;

        use atomos_syscall::process::{ChildStatus, waitid_pidfd, waitid_pidfd_stopped};
        use atomos_syscall_process::process::{Signal, WaitIdOptions};

        let child = atomos_syscall::spawn::pidfd_spawn(
            c"/bin/sh",
            &[c"sh", c"-c", c"kill -STOP $$"],
            &[],
            &[],
            None,
        )
        .expect("started");
        let stopped = super::watched(child.as_fd(), Timeout::Start, || {
            waitid_pidfd_stopped(&child)
        });
        // Still there, stopped and unkilled, once the watchdog is gone.
        let running = waitid_pidfd(&child, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
        atomos_syscall::process::pidfd_send_signal(&child, Signal::KILL).expect("killed");
        assert_eq!(stopped.expect("watched"), Ok(Some(Signal::STOP)));
        assert_eq!(running, Ok(None));
        assert_eq!(
            waitid_pidfd(&child, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "pidfd_spawn, whose children this test watches (ci/owners.tsv)"
    )]
    fn a_watched_wait_past_its_bound_ends_with_its_child_killed() {
        use std::os::fd::AsFd as _;

        use atomos_syscall::process::{ChildStatus, waitid_pidfd, waitid_pidfd_stopped};
        use atomos_syscall_process::process::{Signal, WaitIdOptions};

        // Never stops: without the watchdog the wait for its stop would
        // last its ten minutes.
        let child =
            atomos_syscall::spawn::pidfd_spawn(c"/bin/sleep", &[c"sleep", c"600"], &[], &[], None)
                .expect("started");
        let started = Instant::now();
        let stopped = super::watched_for(child.as_fd(), Duration::from_millis(100), || {
            waitid_pidfd_stopped(&child)
        });
        assert_eq!(stopped.expect("watched"), Ok(None));
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert_eq!(
            waitid_pidfd(&child, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
    }

    /// The program's own error of a run of a [`super::Command`] that timed
    /// out: what the run said of it, as the standard library's error keeps it.
    fn timed_out(error: &std::io::Error) -> (&str, &Overrun) {
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::TimedOut,
            "{}",
            atomos_error::said(error)
        );
        let Some(Error::TimedOut { said, overrun, .. }) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>())
        else {
            panic!("no run's error: {}", atomos_error::said(error));
        };
        (said, overrun)
    }

    /// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
    ///
    /// A program's streams and status: what it says on standard output and
    /// on standard error each kept apart, its status its own -- the contract
    /// of the standard library's `Command::output`, which the kit's speaks --
    /// and nothing typed where the test gave no input.
    #[test]
    fn a_command_s_output_is_what_the_program_said_on_each_stream_and_its_status() {
        let ran = command("/bin/sh")
            .args(["-c", "cat; printf out; printf err >&2; exit 3"])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(ran.status.code(), Some(3));
        assert_eq!(ran.stdout, b"out");
        assert_eq!(ran.stderr, b"err");
    }

    /// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
    ///
    /// The streams a test names: one given is the program's as given and not
    /// read; a pipe asked for on standard input is closed at once, as the
    /// standard library's `output` closes it, so that a program reading to
    /// its end finds the end rather than waiting out its bound.
    #[test]
    fn a_command_s_streams_its_test_gave_are_the_program_s_as_given_and_unread() {
        let ran = command("/bin/sh")
            .args(["-c", "cat; printf out; printf err >&2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(ran.status.success());
        assert_eq!(ran.stdout, b"", "standard output was the test's /dev/null");
        assert_eq!(ran.stderr, b"err");
    }

    /// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
    ///
    /// A pipe a test asks for on standard output and on standard error is
    /// read as the standard library's `output` reads it: what the program
    /// said comes back -- more than a pipe holds, which a pipe left unread
    /// would hold up until the bound -- and the program ends.
    #[test]
    fn a_command_s_pipes_its_test_asked_for_are_read_to_their_end() {
        let ran = command("/bin/sh")
            .args(["-c", "head -c 200000 /dev/zero; printf err >&2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(ran.status.success());
        assert_eq!(ran.stdout.len(), 200_000, "standard output read whole");
        assert_eq!(ran.stderr, b"err");
    }

    /// Verifies: REQ-CI-645. Technique: partition. Oracle: observation.
    ///
    /// A command whose test named its process group runs in that group, to
    /// its end and as its output or its status: the group the kernel says
    /// the program is in is the one it leads, as named, and the run is the
    /// same as one in a group of its own.
    #[test]
    fn a_command_whose_test_named_its_group_runs_to_its_end_in_it() {
        let mut grouped = command("/bin/sh");
        grouped
            .args([
                "-c",
                "[ \"$(cut -d ' ' -f 5 /proc/$$/stat)\" -eq $$ ] && printf led",
            ])
            .process_group(0);
        let ran = grouped
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(ran.status.success(), "{ran:?}");
        assert_eq!(ran.stdout, b"led");
        let status = grouped
            .stdout(Stdio::null())
            .status()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(status.success());
    }

    /// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
    ///
    /// A run that did not come to its end, as the standard library's error
    /// says it: of its cause's kind where it could not be started or
    /// followed, its whole error kept as the message.
    #[test]
    fn a_run_not_started_or_not_followed_is_of_its_cause_s_kind() {
        for (error, kind, told) in [
            (
                Error::NotStarted {
                    ran: "absent".to_owned(),
                    source: std::io::Error::from(std::io::ErrorKind::NotFound),
                },
                std::io::ErrorKind::NotFound,
                "`absent` could not be started",
            ),
            (
                Error::NotFollowed {
                    ran: "unread".to_owned(),
                    source: std::io::Error::from(std::io::ErrorKind::BrokenPipe),
                },
                std::io::ErrorKind::BrokenPipe,
                "`unread` could not be followed to its end",
            ),
        ] {
            let converted = std::io::Error::from(error);
            assert_eq!(converted.kind(), kind);
            let said = atomos_error::said(&converted);
            assert!(said.starts_with(told), "{said}");
        }
    }

    /// Verifies: REQ-CI-645. Technique: state-transition. Oracle: relation.
    ///
    /// A command run more than once: each run to its end leaves it as its
    /// test built it, so that a second gives what the first did -- the
    /// standard library's command, too, may be run again.
    #[test]
    fn a_command_run_again_runs_as_it_was_built() {
        let mut again = command("/bin/sh");
        again.args(["-c", "printf again; exit 5"]);
        let first = again.output().expect("run once");
        let second = again.output().expect("run again");
        assert_eq!(
            (first.status.code(), &first.stdout[..]),
            (Some(5), &b"again"[..])
        );
        assert_eq!(first, second);
        assert_eq!(again.status().expect("its status").code(), Some(5));
    }

    /// Verifies: REQ-CI-645. Technique: boundary. Oracle: specification.
    ///
    /// The bound: a program that never ends is ended at its strictest
    /// category, its process group killed, and the run said as a timeout with
    /// what the program had said -- never an exit status it did not give.
    /// The specification is rule 35's category; the process's end is
    /// observed besides.
    #[test]
    fn a_command_whose_program_never_ends_is_ended_at_its_bound_and_said_to_have_timed_out() {
        let began = Instant::now();
        let error = command("/bin/sh")
            .args(["-c", "echo $$; exec sleep 3600"])
            .output()
            .expect_err("never ends");
        assert!(began.elapsed() >= Timeout::Answer.duration());
        let (said, overrun) = timed_out(&error);
        assert!(overrun.wall >= Timeout::Answer.duration(), "{overrun}");
        let told = atomos_error::said(&error);
        assert!(
            told.starts_with("`/bin/sh -c echo $$; exec sleep 3600` did not end within "),
            "{told}"
        );
        assert_ended(said.trim_end());
    }

    /// Verifies: REQ-CI-645. Technique: partition. Oracle: specification.
    ///
    /// A status: a program that ends gives its own; one that never ends is
    /// killed at its bound with its group, and its status is a timeout said
    /// as such. The specification is rule 35's category; the program's
    /// process having ended is observed besides.
    #[test]
    fn a_command_s_status_is_its_end_or_a_timeout_at_its_bound() {
        let ended = command("/bin/sh")
            .args(["-c", "exit 4"])
            .status()
            .expect("ends");
        assert_eq!(ended.code(), Some(4));
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let written = directory.path().join("pid");
        let began = Instant::now();
        let error = command("/bin/sh")
            .args(["-c", "echo $$ > \"$0\"; exec sleep 3600"])
            .arg(&written)
            .status()
            .expect_err("never ends");
        assert!(began.elapsed() >= Timeout::Answer.duration());
        let (said, _) = timed_out(&error);
        assert_eq!(said, super::UNREAD);
        let pid = std::fs::read_to_string(&written).expect("written before it waited");
        assert_ended(pid.trim_end());
    }

    /// Verifies: REQ-CI-645. Technique: state-transition. Oracle: specification.
    ///
    /// A program a test drives: what it was typed while it ran, then its end,
    /// read whole by `finished` -- each stream apart, its status its own; and
    /// one that never ends ended at the bound.
    #[test]
    fn a_driven_program_is_read_to_its_end_within_its_bound() {
        use std::io::Write as _;

        let mut driven = command("/bin/sh")
            .args(["-c", "cat; printf done >&2; exit 6"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("started");
        driven
            .stdin
            .take()
            .expect("its input, piped")
            .write_all(b"typed")
            .expect("typed");
        let ran = finished(driven, Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(ran.status.code(), Some(6));
        assert_eq!(
            (&ran.stdout[..], &ran.stderr[..]),
            (&b"typed"[..], &b"done"[..])
        );
        let hanging = command("/bin/sh")
            .args(["-c", "echo $$; exec sleep 3600"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("started");
        let error = finished(hanging, Timeout::Answer).expect_err("never ends");
        let (said, _) = timed_out(&error);
        assert_ended(said.trim_end());
    }
}
