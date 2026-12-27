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
//! as the time a runnable thread spent on a run queue
//! (`/proc/<pid>/task/<tid>/schedstat`, its second field), so the bound is
//! held to the clock less that wait: as strict as the clock on an idle
//! machine, and as strict on a busy one.
//!
//! **Every thread's wait.** A program of several threads is kept from going on
//! by the machine wherever one of its threads waits for a processor: which of
//! them its work waits on at that moment -- a thread asleep on another, as a
//! picture helper's first thread on the bands of its resize -- nobody outside
//! the program can tell, so every thread's wait is the machine's, never the
//! program's: its own time is the clock less what each of its threads waited
//! for a processor, added. Where two waited at once, the wait is taken away
//! twice: no overlap makes the own time more than the truth -- a thread kept
//! from a processor does not make its program overrun -- and it falls behind
//! the truth by the overlap, and by a wait begun before the bound was set,
//! which is taken away whole when it ends; both only make the wait for a
//! program that hangs longer, never longer than the clock's ceiling (below).
//! **The limit, plainly:** while a program's threads are runnable and wait for
//! processors, its own time may not grow at all -- 32 threads each waiting
//! three quarters of the clock take away 24 times the clock -- so a program
//! with many runnable threads on a loaded machine, one whose threads spin on
//! one another among them, is bounded by the clock's ceiling alone, not by its
//! category; on a machine with processors to spare the category holds as
//! strictly as the clock. It is not taken away span by span, so that the
//! overlap would cost less: the kernel adds a wait to a thread's count when it
//! ends, as the thread is given a processor, so a wait of a second shows in one
//! look whole, and a span shorter than it would keep only its own length of it
//! (M0.380: eight programs, each asleep on a band kept from one processor,
//! overran 200 times in 200 so). A thread's count goes with the thread: a
//! [`Bound`] reads every thread's (`/proc/<pid>/task/<tid>/schedstat`) at each
//! look, and a look is due every [`SAMPLING_PERIOD`], so that a thread that
//! ended takes with it no more than what it waited since the last look. Where
//! the bound is met, a wait still under way is counted before the verdict: a
//! thread that is runnable, and that no look has seen given a processor, or
//! longer on one, since an earlier look, may have waited since that look, and
//! the longest such span is taken away: deliberately the stricter side, not the
//! spans added, since each is inferred, not counted, and may have been sleep
//! before the thread woke. The kernel says nothing when a count grows or a
//! thread ends, so the look is a timed wait where the kernel says nothing
//! (CONTRIBUTING.md §5d rule 44), and the wait for the program's end, or its
//! output, still ends on its event. The processes a program starts are not its
//! threads: a wait on one of them that waits for a processor is as strict as
//! the clock. A kernel that keeps no such account counts no wait: the clock
//! alone. A wait for memory -- reclaimed, or read back from swap -- or for a
//! disk is the program's own: its thread sleeps, it is not queued. A run that
//! overran says all of these ([`Overrun`], [`Accounting`]), so that which it
//! was is read, not guessed.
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

use std::collections::BTreeMap;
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

    /// With `input` typed on standard input, which is closed after it: in a
    /// QEMU test, each of its lines that may be a passphrase withheld from
    /// the test's record ([`crate::evidence::TYPED_SECRET`]).
    #[must_use]
    pub fn stdin(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.input = input.into();
        crate::evidence::typed(&self.input);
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
        let mut bound = Bound::new(child.id(), self.within);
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
    killed_with_its_group(&child);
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

/// `server` ended at once with the group it leads, where it leads one --
/// `SIGKILL` to each process in the group, and to `server` itself -- and
/// with each child it has then, in its group or not, and reaped: a server
/// a test started in a group of its own ([`orphanless`] with
/// `process_group(0)`) ends with what it started, which would outlive the
/// test otherwise (CONTRIBUTING §5d rule 50) -- a compositor's helper
/// clients among it, which Weston starts each in a session of its own
/// (`setsid(2)`), outside its group; one that leads none and started
/// nothing ends alone. What it started the kernel hands to the reaper of
/// the test's orphans as `server` ends.
pub fn ended_with_its_group(server: &mut Child) {
    let started = children(server.id());
    killed_with_its_group(server);
    for child in started {
        let _ = atomos_syscall_process::process::kill_process(child, Signal::KILL);
    }
    let _ = server.wait();
}

/// The children of the process `id` as the kernel lists them, those of
/// each of its threads (`/proc/<pid>/task/<tid>/children`, which Debian's
/// kernels list); none where it lists none.
fn children(id: u32) -> Vec<Pid> {
    let tasks = std::fs::read_dir(format!("/proc/{id}/task"))
        .into_iter()
        .flatten();
    tasks
        .flatten()
        .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|listed| {
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .filter_map(Pid::from_raw)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `SIGKILL` to the group `child` leads, where it leads one, and to
/// `child`: unreaped, its ID and its group's are its own. A signal that
/// reaches nobody alive is no failure.
fn killed_with_its_group(child: &Child) {
    let _ = Pid::from_child(child.id()).map(|pid| {
        let _ = atomos_syscall_process::process::kill_process_group(pid, Signal::KILL);
        atomos_syscall_process::process::kill_process(pid, Signal::KILL)
    });
}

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
/// [decision 0077]: ../../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md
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
    let mut bound = Bound::of(child.id(), bound);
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
/// what any of its threads waited on a run queue since, and the clock's
/// [`ceiling`] over it (the module's words, "Every thread's wait").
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
/// let mut bound = Bound::new(child.id(), Timeout::Answer);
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
    /// When its program's threads were last looked at.
    looked: Instant,
    /// Its program's own time as counted up to then.
    account: Account,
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
        let account = Account::of(counts_of(pid));
        let began = Instant::now();
        Self {
            pid,
            own: bound,
            began,
            looked: began,
            account,
        }
    }

    /// The program's own time up to the last look at its threads: the clock
    /// until then less every thread's wait for a processor, added.
    fn counted(&self) -> Duration {
        self.looked
            .saturating_duration_since(self.began)
            .saturating_sub(self.account.queued)
    }

    /// The rest of the wait by the clock, as long as the bound may still be
    /// met; how the program overran, where it may not. A wait given the rest
    /// that passes asks again: the program's own time may have grown less
    /// than the clock meanwhile, and the bound gives more. The rest is never
    /// longer than what is left of a [`SAMPLING_PERIOD`], so that its
    /// program's threads are looked at as often as one is due.
    ///
    /// # Errors
    ///
    /// The [`Overrun`], once the program's own time since the bound was set
    /// has reached it, or the clock its [`ceiling`].
    pub fn rest(&mut self) -> Result<Duration, Overrun> {
        let pid = self.pid;
        self.rest_at(Instant::now(), |thread| runnable(pid, thread))
    }

    /// [`Bound::rest`] at the moment `now`, the program's threads that are
    /// runnable then those `runnable` says.
    fn rest_at(
        &mut self,
        now: Instant,
        runnable: impl Fn(u32) -> bool,
    ) -> Result<Duration, Overrun> {
        let wall = now.saturating_duration_since(self.began);
        let limit = ceiling(self.own);
        // Its own time grows no faster than the clock: a look is due once
        // the bound may have been met by now, the clock has reached its
        // ceiling, or a sampling period has passed; nothing is decided
        // before.
        let unlooked = now.saturating_duration_since(self.looked);
        if unlooked >= SAMPLING_PERIOD
            || self.counted().saturating_add(unlooked) >= self.own
            || wall >= limit
        {
            self.account.looked(wall, counts_of(self.pid));
            self.looked = now;
        }
        // Where the bound is met, a wait still under way counts too: the
        // kernel adds it only once it ends (the module's words).
        let mut queued = self.account.queued;
        if self.counted() >= self.own {
            queued = queued.saturating_add(self.account.waiting(wall, runnable));
        }
        // An overrun is told only at a look taken now, so that its own time
        // is the clock's less the waits counted.
        let own = self
            .looked
            .saturating_duration_since(self.began)
            .saturating_sub(queued);
        if own >= self.own || wall >= limit {
            return Err(Overrun {
                wall,
                queued,
                threads: self.account.threads,
                accounting: Accounting::of(self.pid),
            });
        }
        // Each part is more than nothing: the look above was not due, or it
        // was taken now.
        let unlooked = now.saturating_duration_since(self.looked);
        Ok(self
            .own
            .saturating_sub(own.saturating_add(unlooked))
            .min(limit.saturating_sub(wall))
            .min(SAMPLING_PERIOD.saturating_sub(unlooked)))
    }
}

/// How often a [`Bound`] looks at its program's threads at the least: a
/// thread that ends takes with it the count of what it waited for a
/// processor since the last look, which its program's own time then holds
/// (the module's words, "Every thread's wait"). A tenth of a second is a
/// three-hundredth of the strictest bound, [`Timeout::Answer`]; a look
/// costs some 0.1 ms of a processor for a program of ten threads in a test
/// build (M0.380), a thousandth of the period, and its measurement holds
/// it below a hundredth.
pub const SAMPLING_PERIOD: Duration = Duration::from_millis(100);

/// What a program's threads waited for a processor, as its [`Bound`]
/// counted it up to its last look.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Account {
    /// Each of its threads, by its ID, as it was seen then.
    seen: BTreeMap<u32, Seen>,
    /// What its threads waited since the bound was set, added.
    queued: Duration,
    /// How many threads were counted.
    threads: usize,
}

/// A thread as a look saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    /// What the kernel counted of it then.
    counts: Counts,
    /// When, from the bound's start, a look last saw it moved -- given a
    /// processor, or longer on one, since the look before -- or first saw
    /// it.
    moved: Duration,
}

impl Account {
    /// The account of a program whose threads the kernel counted as
    /// `counts` at the bound's start: nothing waited yet.
    fn of(counts: BTreeMap<u32, Counts>) -> Self {
        Self {
            threads: counts.len(),
            seen: counts
                .into_iter()
                .map(|(thread, counts)| {
                    let moved = Duration::ZERO;
                    (thread, Seen { counts, moved })
                })
                .collect(),
            queued: Duration::ZERO,
        }
    }

    /// The account taken on to a look at `at` from the bound's start, at
    /// which the kernel counted the program's threads as `counts`: what
    /// each waited since the last look, added (the module's words). A thread
    /// not in the last look began since, and all its count is new; so is a
    /// thread whose counts went back, which the kernel never says of one
    /// thread: its ID is another's, given again after the first ended -- an
    /// ID the kernel gives again only once it has given every other of its
    /// range, so that one given again within a look and counted no lower is
    /// not told apart. A thread of the last look that is not in this one
    /// has ended, its count gone with it.
    fn looked(&mut self, at: Duration, counts: BTreeMap<u32, Counts>) {
        let (mut grown, mut begun) = (Duration::ZERO, 0);
        let seen = counts
            .into_iter()
            .map(|(thread, counts)| {
                let seen = match self.seen.get(&thread) {
                    Some(before) if counts.follows(before.counts) => {
                        grown = grown
                            .saturating_add(counts.waited.saturating_sub(before.counts.waited));
                        let moved = if counts.moved_from(before.counts) {
                            at
                        } else {
                            before.moved
                        };
                        Seen { counts, moved }
                    }
                    _ => {
                        begun += 1;
                        grown = grown.saturating_add(counts.waited);
                        Seen { counts, moved: at }
                    }
                };
                (thread, seen)
            })
            .collect();
        self.queued = self.queued.saturating_add(grown);
        self.threads = self.threads.saturating_add(begun);
        self.seen = seen;
    }

    /// What a wait the kernel has not added yet may hold at `at`, the moment
    /// of the last look: of the threads `runnable` says are runnable but no
    /// look since `moved` saw moved, the longest span since. Deliberately
    /// the stricter side: the longest, not the spans added as
    /// [`Account::looked`] adds the waits that ended -- the spans are
    /// inferred, not counted, and each may have been sleep before the
    /// thread woke -- so a program whose threads are all stuck at once is
    /// held to its own time less the longest of them, never less. A kernel
    /// that keeps no account gives no thread a turn: then nothing is
    /// inferred, and the clock alone counts.
    fn waiting(&self, at: Duration, runnable: impl Fn(u32) -> bool) -> Duration {
        if !self.seen.values().any(|seen| seen.counts.turns > 0) {
            return Duration::ZERO;
        }
        self.seen
            .iter()
            .filter(|(_, seen)| seen.moved < at)
            .filter(|&(&thread, _)| runnable(thread))
            .map(|(_, seen)| at.saturating_sub(seen.moved))
            .max()
            .unwrap_or_default()
    }
}

/// What the kernel counts of a thread's scheduling (its `schedstat`, as
/// the kernel's `sched-stats.rst` names its three fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Counts {
    /// Its time on a processor.
    ran: Duration,
    /// Its time waiting on a run queue, each wait added when it ends.
    waited: Duration,
    /// How many times it was given a processor.
    turns: u64,
}

impl Counts {
    /// What a `schedstat` line says, in nanoseconds but the turns: none
    /// where it says not all three.
    fn said(schedstat: &str) -> Option<Self> {
        let mut fields = schedstat.split_whitespace();
        let mut next = || fields.next()?.parse::<u64>().ok();
        Some(Self {
            ran: Duration::from_nanos(next()?),
            waited: Duration::from_nanos(next()?),
            turns: next()?,
        })
    }

    /// Whether these are a later look at the thread `before` was of: no
    /// count lower.
    fn follows(self, before: Self) -> bool {
        self.ran >= before.ran && self.waited >= before.waited && self.turns >= before.turns
    }

    /// Whether the thread was given a processor, or ran on longer, since
    /// `before`.
    fn moved_from(self, before: Self) -> bool {
        self.ran != before.ran || self.turns != before.turns
    }
}

/// How the time went of a program that overran its bound: what it took by
/// the clock, how much of that was its own, how long its threads waited for
/// a processor, and what else it waited for as the kernel accounts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overrun {
    /// How long it was waited for by the clock.
    pub wall: Duration,
    /// How long its threads waited on a run queue meanwhile, added over
    /// them, as its bound counted them at its last look, taken as it
    /// overran -- a wait still under way then among them.
    pub queued: Duration,
    /// How many of its threads were counted, those that ended among them.
    pub threads: usize,
    /// What else it waited for.
    pub accounting: Accounting,
}

impl Overrun {
    /// Its own time: the clock less its threads' waits for a processor,
    /// never less than nothing (the module's words, "Every thread's wait").
    #[must_use]
    pub fn own(&self) -> Duration {
        self.wall.saturating_sub(self.queued)
    }
}

impl std::fmt::Display for Overrun {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:?} by the clock and {:?} of its own time, {:?} waiting for a processor added \
             over its threads (threads counted: {}), {}",
            self.wall,
            self.own(),
            self.queued,
            self.threads,
            self.accounting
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

/// The field of `/proc/<pid>/stat` that names the state.
const STATE: usize = 3;
/// The field that names the process group.
const GROUP: usize = 5;
/// The field that counts the major page faults.
const MAJOR_FAULTS: usize = 12;
/// The field that counts the waits for block I/O.
const BLOCK_IO: usize = 42;

/// Field `field` of a `/proc/<pid>/stat` line, counted from one as
/// `proc_pid_stat(5)` counts them, as a number; none where there is none.
fn stat_field(stat: &str, field: usize) -> Option<u64> {
    stat_word(stat, field)?.parse().ok()
}

/// Field `field` of a `/proc/<pid>/stat` line, counted from one as
/// `proc_pid_stat(5)` counts them, from the third; none where there is
/// none. The command's name, the second, may hold spaces and `)`: the
/// fields are counted from its last `) `.
fn stat_word(stat: &str, field: usize) -> Option<&str> {
    stat.rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(field.checked_sub(3)?)
}

/// Whether the thread `thread` of the process `pid` is runnable -- on a
/// processor, or waiting for one: `R`, the state its `stat` says -- and
/// not where it is not there.
fn runnable(pid: u32, thread: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/task/{thread}/stat"))
        .is_ok_and(|stat| stat_word(&stat, STATE) == Some("R"))
}

/// What the kernel counts of each thread of the process `pid`, by its ID,
/// as its `schedstat` says (`/proc/<pid>/task/<tid>/schedstat`): none
/// where the process is not there. A thread that ended between the listing
/// and its reading, or whose counts say nothing readable, is not among
/// them.
fn counts_of(pid: u32) -> BTreeMap<u32, Counts> {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return BTreeMap::new();
    };
    threads
        .filter_map(Result::ok)
        .filter_map(|thread| {
            let id = thread.file_name().to_str()?.parse().ok()?;
            let schedstat = std::fs::read_to_string(thread.path().join("schedstat")).ok()?;
            Some((id, Counts::said(&schedstat)?))
        })
        .collect()
}

/// The run queue's wait a `schedstat` line says -- its second field, in
/// nanoseconds, after the time on a processor and before the turns: none
/// where it says not all three.
pub(crate) fn waited_for_a_processor(schedstat: &str) -> Option<Duration> {
    Counts::said(schedstat).map(|counts| counts.waited)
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
mod tests;
