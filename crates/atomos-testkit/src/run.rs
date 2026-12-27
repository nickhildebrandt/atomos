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
//! - **And answered** ([`Run::answering`]): what is typed after that may
//!   depend on what the program said -- words it showed, to be typed back
//!   -- so a test may answer it as it reads it, and close its input when it
//!   has answered last.
//! - **Both streams as one** ([`Run::stderr_to_stdout`]): one pipe given as
//!   both, so that what the program writes to either comes out in the order
//!   it was written, as on a terminal, all of it in `stdout`.
//! - **Or a terminal** ([`Run::on_a_terminal`]): a pseudo-terminal of the
//!   run's own as its standard input, output and error, as a person's shell
//!   gives a program -- what it writes, and what the terminal echoes of what
//!   is typed, all in `stdout`, its lines ended as a terminal ends them
//!   (`\r\n`); its input typed there and answered as it reads it, and ended
//!   by the terminal's end-of-file, `Ctrl-D`. A secret is typed only where
//!   standard input is a terminal (CLI-026), so a test of a prompt runs so.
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
//! A program a test starts itself, to drive it while it runs, is waited
//! for to its end the same way by [`ended`]. One such program is the test's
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
use std::io::{PipeReader, Write};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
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
    /// What answers what it says, where something does.
    answerer: Option<Answerer>,
    /// Whether its three streams are a pseudo-terminal's.
    terminal: bool,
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

/// What a run types next, once it has read what its program said so far
/// ([`Run::answering`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Nothing yet: the program is to say more first.
    Waiting,
    /// This typed, and more once the program says more.
    Typed(String),
    /// This typed, and standard input closed after it.
    Last(String),
}

/// What answers a program: called with all it said on standard output so
/// far.
struct Answerer(Box<dyn FnMut(&str) -> Answer + Send>);

impl std::fmt::Debug for Answerer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Answerer")
    }
}

/// A run's answerer, and the way to the thread that types its answers.
#[derive(Debug)]
struct Answering {
    /// The answerer.
    answerer: Answerer,
    /// Where its answers go to be typed; dropped, standard input closes.
    answers: Sender<Vec<u8>>,
}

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
            answerer: None,
            terminal: false,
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

    /// With standard input kept open after what [`Run::stdin`] typed, and
    /// `answerer` asked -- before the program says anything, and each time
    /// it said more on standard output -- with all it said there so far:
    /// what it answers typed, and standard input closed after the
    /// [`Answer::Last`], or once the program ended.
    ///
    /// A program that waits for more than is answered waits until its
    /// deadline: the answerer is to answer its last, as a program's own
    /// output tells when that is.
    #[must_use]
    pub fn answering(mut self, answerer: impl FnMut(&str) -> Answer + Send + 'static) -> Self {
        self.answerer = Some(Answerer(Box::new(answerer)));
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

    /// With a pseudo-terminal of the run's own as standard input, output
    /// and error, as a person's shell gives a program: everything it says,
    /// and the terminal's echo of what is typed, in `stdout`. What
    /// [`Run::stdin`] gives is typed at once -- before the program asks,
    /// where a prompt that turns the echo off throws it away -- so a test
    /// types on a terminal by [`Run::answering`], once the program asked;
    /// after the [`Answer::Last`] the terminal's end-of-file is typed.
    #[must_use]
    pub fn on_a_terminal(mut self) -> Self {
        self.terminal = true;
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
            let mut words = std::iter::once(self.command.get_program())
                .chain(self.command.get_args())
                .skip(self.placing());
            let program = words.next().unwrap_or_default();
            let arguments: Vec<&OsStr> = words.collect();
            crate::evidence::program(program, &arguments)
        };
        for (variable, place) in told {
            if !self.command.get_envs().any(|(name, _)| name == variable) {
                self.command.env(variable, place);
            }
        }
        // Held until the run is followed to its end, so that the channel is
        // never empty and disconnected: what comes back empty is the
        // deadline.
        let (to, heard) = mpsc::channel();
        let output = match self.started(&to) {
            Ok((child, open, answering)) => following.followed(child, (open, answering), &heard),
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
            ran: std::iter::once(self.command.get_program())
                .chain(self.command.get_args())
                .skip(self.placing())
                .map(OsStr::to_string_lossy)
                .collect::<Vec<_>>()
                .join(" "),
            within: self.within,
        }
    }

    /// The program started in a process group of its own, a thread typing
    /// its input, one reading each of its streams and one waiting for its
    /// end, each telling `to`: the program, how many streams are read, and
    /// its answerer with the way to the typing thread, where it has one.
    fn started(
        self,
        to: &Sender<Heard>,
    ) -> Result<(Child, usize, Option<Answering>), std::io::Error> {
        let Self {
            mut command,
            input,
            merged,
            answerer,
            terminal,
            ..
        } = self;
        if terminal {
            return started_on_a_terminal(command, input, answerer, to);
        }
        let (reading, typing) = std::io::pipe()?;
        let (output, writing) = std::io::pipe()?;
        let errors = if merged {
            command.stderr(writing.try_clone()?);
            None
        } else {
            let (errors, writing_errors) = std::io::pipe()?;
            command.stderr(writing_errors);
            Some(errors)
        };
        command.stdin(reading).stdout(writing).process_group(0);
        // Every thread is made before the program, so that one that cannot
        // be made leaves no program running unfollowed. Should the program
        // not start, the command's ends of the pipes close with it, and the
        // threads find their pipes' ends.
        let open = 1 + usize::from(errors.is_some());
        forwarded(Stream::StandardOutput, output, to.clone())?;
        if let Some(errors) = errors {
            forwarded(Stream::StandardError, errors, to.clone())?;
        }
        let (answers, more) = mpsc::channel();
        typed(typing, (input, more), &[])?;
        // Without an answerer, nothing follows the input: its sender
        // dropped, the typing thread closes standard input after it.
        let answering = answerer.map(|answerer| Answering { answerer, answers });
        let (started, pid) = mpsc::channel();
        waited(pid, to.clone())?;
        let child = command.spawn()?;
        // The command holds this process's copies of the program's ends of
        // the pipes as long as it lives: dropped, the program and its
        // children hold the only ones, so that its output ends when they
        // close it, and a write to its input fails once none can read it.
        drop(command);
        // The waiting thread lives until it is told: the send cannot fail.
        let _ = started.send(Pid::from_child(child.id()));
        Ok((child, open, answering))
    }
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
    /// streams are at their end -- what it says on standard output
    /// answered, where `answering` -- and then `child` reaped: its status
    /// and what it said. Cut short -- by the deadline, or by what cannot be
    /// read -- its group is killed.
    fn followed(
        self,
        mut child: Child,
        (mut open, mut answering): (usize, Option<Answering>),
        heard: &Receiver<Heard>,
    ) -> Result<Output, Error> {
        let bound = Bound::new(child.id(), self.within);
        let (mut stdout, mut stderr, mut ended) = (Vec::new(), Vec::new(), false);
        answered(&mut answering, &stdout);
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
                Ok(Heard::Said(Stream::StandardOutput, bytes)) => {
                    stdout.extend(bytes);
                    answered(&mut answering, &stdout);
                }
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

/// `input` written to the pipe `typing` by a thread of its own, and then
/// what comes from `more` until its sender is dropped; the pipe closed
/// then. A write that fails is the program's not reading -- a pipe's write
/// fails only where nobody can read it any more -- and what the program did
/// instead its status and its output say, so it is no failure here, and
/// nothing is written after it.
fn typed(
    mut typing: impl Write + Send + 'static,
    (input, more): (Vec<u8>, Receiver<Vec<u8>>),
    end: &'static [u8],
) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let _ = std::iter::once(input)
                .chain(more)
                .chain(std::iter::once(end.to_vec()))
                .try_for_each(|bytes| typing.write_all(&bytes));
        })
        .map(drop)
}

/// The end of input a terminal's line discipline takes, typed at the start
/// of a line: `Ctrl-D`, the `VEOF` character every terminal has unless it is
/// set otherwise.
const END_OF_FILE: &[u8] = b"\x04";

/// [`Run::started`], on a pseudo-terminal of the run's own: its terminal side
/// the program's three streams, its controlling side read by one thread --
/// to its end, when no process holds the terminal side any more -- and
/// typed on by another.
fn started_on_a_terminal(
    mut command: Command,
    input: Vec<u8>,
    answerer: Option<Answerer>,
    to: &Sender<Heard>,
) -> Result<(Child, usize, Option<Answering>), std::io::Error> {
    let opened = atomos_syscall::pseudo_terminal::open()?;
    let side = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(opened.path())?;
    command
        .stdin(side.try_clone()?)
        .stdout(side.try_clone()?)
        .stderr(side)
        .process_group(0);
    let controller = std::fs::File::from(opened.controller);
    let reading = controller.try_clone()?;
    std::thread::spawn({
        let to = to.clone();
        move || {
            let mut forwarding = Forwarding {
                stream: Stream::StandardOutput,
                to,
            };
            let copied = std::io::copy(&mut Controlling(reading), &mut forwarding).map(drop);
            let _ = forwarding.to.send(Heard::Closed(copied));
        }
    });
    let (answers, more) = mpsc::channel();
    typed(controller, (input, more), END_OF_FILE)?;
    let answering = answerer.map(|answerer| Answering { answerer, answers });
    let (started, pid) = mpsc::channel();
    waited(pid, to.clone())?;
    let child = command.spawn()?;
    // The terminal side is the program's alone from here: once it and its
    // children close it, the controlling side reads its end.
    drop(command);
    let _ = started.send(Pid::from_child(child.id()));
    Ok((child, 1, answering))
}

/// A pseudo-terminal's controlling side, read to its end: `EIO`, as Linux
/// answers a read there once no process holds the terminal side.
struct Controlling(std::fs::File);

impl std::io::Read for Controlling {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        match std::io::Read::read(&mut self.0, buffer) {
            Err(error) if error.raw_os_error() == Some(Errno::IO.raw_os_error()) => Ok(0),
            read => read,
        }
    }
}

/// `answering`'s answerer asked what to type, now that the program said
/// `said`: its answer sent to be typed, and -- after the last -- the
/// answerer dropped, and standard input closed with it.
fn answered(answering: &mut Option<Answering>, said: &[u8]) {
    let Some(asked) = answering else {
        return;
    };
    let (typed, last) = match (asked.answerer.0)(&String::from_utf8_lossy(said)) {
        Answer::Waiting => return,
        Answer::Typed(text) => (text, false),
        Answer::Last(text) => (text, true),
    };
    // The typing thread takes what is sent until the sender is dropped,
    // and a send fails only where it has ended: after a write failed, and
    // nothing is typed any more.
    let _ = asked.answers.send(typed.into_bytes());
    if last {
        *answering = None;
    }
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

/// Every process of the group `child` leads sent `SIGKILL`, and `child`
/// reaped by a thread of its own once it has ended. Until then its process
/// id is the group's alone, whether it ended before or by the signal. A
/// group with nothing but `child` left in it -- what held its output left
/// the group -- is still the group, and a `SIGKILL` that reaches nobody
/// alive is no failure: the deadline, or what could not be read, is what
/// the run reports. Where no thread can be made for the reaping, `child`
/// is left a zombie until the test process ends.
fn ended_whole(mut child: Child) {
    let _ = Pid::from_child(child.id())
        .map(|group| atomos_syscall_process::process::kill_process_group(group, Signal::KILL));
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
    let mut command = Command::new(program);
    given_its_surroundings(&mut command);
    command
}

/// `program` of the pinned environment an oracle asks, Debian's as an
/// image installs it ([decision 0077]), as a command a test gives its
/// arguments, its environment and its streams and starts: the command line
/// [`crate::oracle::words`] says, started as [`command`] starts every
/// program.
///
/// [decision 0077]: ../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md
///
/// # Panics
///
/// As [`crate::oracle::words`].
#[must_use]
pub fn pinned(program: &str) -> Command {
    started(crate::oracle::words(program))
}

/// [`pinned`], to be started so that it dies with the thread that starts
/// it, as [`orphanless`] starts the machine's: the command line
/// [`crate::oracle::kept_words`] says.
///
/// # Panics
///
/// As [`crate::oracle::words`].
#[must_use]
pub fn pinned_orphanless(program: &str) -> Command {
    started(crate::oracle::kept_words(program))
}

/// The command of `words`' first, given the others, as [`command`] starts
/// every program.
fn started(words: Vec<OsString>) -> Command {
    let mut words = words.into_iter();
    let mut started = command(words.next().unwrap_or_default());
    started.args(words);
    started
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
    cleared
        .env_clear()
        .env(bus::SYSTEM_BUS, bus::CLOSED)
        .env(bus::SESSION_BUS, bus::CLOSED)
        .env(STATE_HOME, NO_STATE);
    cleared
}

/// `command` given its buses and its state directory, before what its test
/// names: those of this process where the testkit gave them
/// ([`bus::GIVEN`]), and [`bus::CLOSED`] and [`NO_STATE`] in their place
/// where it did not, whatever this process's environment says.
fn given_its_surroundings(command: &mut Command) {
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
        Self::of(orphanless(program), arguments)
    }

    /// `program` of the pinned environment an oracle asks, Debian's as an
    /// image installs it, started with `arguments` as
    /// [`pinned_orphanless`] starts it.
    ///
    /// # Errors
    ///
    /// As [`Kept::started`], with `unshare` in the place of [`SETPRIV`].
    ///
    /// # Panics
    ///
    /// As [`crate::oracle::words`].
    pub fn pinned(
        program: &str,
        arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Result<Self, std::io::Error> {
        Self::of(pinned_orphanless(program), arguments)
    }

    /// `command`, given `arguments` and the streams a kept program has.
    fn of(
        mut command: Command,
        arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Result<Self, std::io::Error> {
        command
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
        let _ = self.child.kill();
        let _ = self.child.wait();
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
/// child.wait().expect("reaped");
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
    use std::time::{Duration, Instant};

    use super::{
        Accounting, Answer, Error, Heard, Kept, NO_STATE, Overrun, Run, STATE_HOME, ceiling,
        cleared, command, ended, ended_within, orphanless, pinned, pinned_orphanless, started,
        stat_field, test_started, waited_for_a_processor,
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
            crate::processes::ended_within(pid, Timeout::Answer.duration()),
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
        let child = std::thread::spawn(|| {
            let child = orphanless("/usr/bin/sleep")
                .arg("600")
                .spawn()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let named = Path::new("/proc").join(child.id().to_string()).join("comm");
            let deadline = Instant::now() + Timeout::Answer.duration();
            while std::fs::read_to_string(&named).ok().as_deref() != Some("sleep\n") {
                assert!(Instant::now() < deadline, "setpriv never became sleep");
                #[expect(clippy::disallowed_methods, reason = "debt (ci/pauses.tsv): a poll of the child's name until setpriv has executed sleep; the event is the program's own word on a pipe once it runs")]
                std::thread::sleep(Duration::from_millis(1));
            }
            child
        })
        .join()
        .expect("the thread that started it");
        assert_ended(&child.id().to_string());
        let mut child = child;
        assert!(
            !child.wait().expect("reaped").success(),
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
    #[ignore = "an oracle: needs the pinned sh and sleep, and unshare, and the mechanism stage runs it"]
    fn a_program_of_the_pinned_environment_is_given_its_buses_and_a_kept_one_ends_with_its_keeper()
    {
        // Verifies: decision 0077 -- the environment's program started as
        // every program a test starts, and a daemon a test keeps ended when
        // its keeper drops it, through the two user namespaces it runs in.
        // Technique: equivalence with the machine's own start (the buses),
        // and the kept process's state read from /proc after the drop.
        let said = pinned("sh")
            .args(["-c", "printf %s \"$DBUS_SYSTEM_BUS_ADDRESS\""])
            .output()
            .expect("unshare runs");
        assert!(said.status.success(), "{said:?}");
        let given = command("sh")
            .get_envs()
            .find(|(name, _)| *name == bus::SYSTEM_BUS)
            .and_then(|(_, value)| value)
            .map(|value| value.to_string_lossy().into_owned());
        assert_eq!(
            Some(String::from_utf8_lossy(&said.stdout).into_owned()),
            given,
            "the system bus a pinned program is given"
        );
        let mut kept = Kept::pinned("sh", ["-c", "echo kept; exec sleep 600"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(kept.said().expect("its output")),
            &mut line,
        )
        .expect("said");
        assert_eq!(line, "kept\n");
        let pid = kept.id().to_string();
        assert!(!has_ended(&pid), "kept while it is held");
        drop(kept);
        assert!(has_ended(&pid), "ended with its keeper");
    }

    #[test]
    fn a_program_the_environment_cannot_hold_is_refused_never_started_from_the_machine() {
        // Verifies: decision 0077 -- what the environment does not hold is
        // never asked of the machine in its place, by any of the ways a
        // test starts one; laid out or not where the tests run, the start
        // is refused, saying how the environment is had. Technique: error
        // guessing over the three starts.
        const ABSENT: &str = "atomos-no-program-of-debian-s";
        let refused = |start: &(dyn Fn() + std::panic::RefUnwindSafe)| {
            let payload = std::panic::catch_unwind(start).expect_err("refused");
            let said = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|said| (*said).to_owned())
                })
                .unwrap_or_default();
            assert!(
                said.contains("names no environment laid out")
                    || said.contains("is not in the environment"),
                "{said}"
            );
        };
        refused(&|| drop(pinned(ABSENT)));
        refused(&|| drop(pinned_orphanless(ABSENT)));
        refused(&|| drop(Kept::pinned(ABSENT, ["now"])));
    }

    #[test]
    fn a_pinned_command_starts_its_first_word_given_the_others_as_every_program_is() {
        // What `pinned` and `pinned_orphanless` start, whether or not the
        // environment is laid out where the tests run: the command line's
        // first word with the others its arguments, and the buses every
        // program a test starts is given.
        let words = ["unshare", "--user", "sh"].map(std::ffi::OsString::from);
        let started = started(words.to_vec());
        assert_eq!(started.get_program(), "unshare");
        assert_eq!(started.get_args().collect::<Vec<_>>(), ["--user", "sh"]);
        assert_eq!(
            started.get_envs().collect::<Vec<_>>(),
            command("unshare").get_envs().collect::<Vec<_>>()
        );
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
    fn what_a_program_says_is_answered_and_its_input_closed_after_the_last() {
        let mut asked = Vec::new();
        let said = ran(shell(
            "read first; echo \"which? ($first)\"; read second; echo again?; read third; \
             echo \"$second $third\"; read fourth || echo closed",
        )
        .stdin("zero\n")
        .answering(move |said| {
            asked.push(said.to_owned());
            match asked.len() {
                1 => Answer::Waiting,
                2 => Answer::Typed("one\n".to_owned()),
                _ => Answer::Last("two\n".to_owned()),
            }
        }));
        assert!(said.status.success(), "{}", said.status);
        assert_eq!(
            String::from_utf8_lossy(&said.stdout),
            "which? (zero)\nagain?\none two\nclosed\n"
        );
        // A run with an answerer says it has one, and nothing of it.
        let answering = Run::new("/bin/true").answering(|_| Answer::Waiting);
        assert!(
            format!("{answering:?}").contains("answerer: Some(Answerer)"),
            "{answering:?}"
        );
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
    fn a_program_on_a_terminal_is_answered_once_it_asks_and_ends_at_the_end_of_input() {
        // Requirement: `Run::on_a_terminal` -- the three streams a
        // terminal's, what is typed typed once the program asked, and the
        // terminal's end of input after the last. Technique: a shell that
        // asks with the echo off, and reads to its end. Oracle: what it
        // said and read, on the terminal.
        let mut asked = false;
        let said = ran(shell(
            "test -t 0 && test -t 1 && test -t 2 || exit 9; stty -echo; printf 'word: '; \
             read -r word; stty echo; echo; echo \"read $word\"; cat; echo ended",
        )
        .on_a_terminal()
        .answering(move |said| {
            if said.ends_with("word: ") && !asked {
                asked = true;
                return Answer::Typed("hidden\n".to_owned());
            }
            if said.contains("read hidden") {
                return Answer::Last(String::new());
            }
            Answer::Waiting
        }));
        let text = String::from_utf8_lossy(&said.stdout).replace("\r\n", "\n");
        assert_eq!(said.status.code(), Some(0), "{text}");
        assert_eq!(text, "word: \nread hidden\nended\n");
        assert_eq!(
            String::from_utf8_lossy(&said.stderr),
            "",
            "all on the terminal"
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
            let (child, open, answering) = run.started(&to).expect("started");
            let error = following
                .followed(child, (open, answering), &heard)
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
        assert!(child.wait().expect("its status").success());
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
        assert_eq!(child.wait().expect("its status").code(), Some(7));
    }

    #[test]
    fn a_program_past_its_bound_is_killed_with_its_group_and_what_it_started() {
        // Led into a process group of its own by `setsid`, which then runs
        // the shell in its own place; the shell writes down what it started
        // and waits for what never comes.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let written = directory.path().join("pid");
        let mut child = crate::run::command("/usr/bin/setsid")
            .args(["/bin/sh", "-c", "sleep 3600 & echo $! > \"$0\"; wait"])
            .arg(&written)
            .spawn()
            .expect("setsid runs");
        let began = Instant::now();
        let Err(Overrun { wall, .. }) =
            ended_within(&child, Duration::from_secs(2)).expect("waited for")
        else {
            panic!("ended within its bound");
        };
        assert!(wall >= Duration::from_secs(2), "{wall:?}");
        assert!(began.elapsed() < Timeout::Answer.duration());
        let status = child.wait().expect("its status");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(9)
        );
        let started = std::fs::read_to_string(&written).expect("written before it waited");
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
                let _ = program.kill();
                let _ = program.wait();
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
            atomos_syscall::spawn::pidfd_spawn(c"/bin/sleep", &[c"sleep", c"600"], &[], &[])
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
}
