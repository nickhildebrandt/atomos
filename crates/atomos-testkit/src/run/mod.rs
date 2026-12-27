// SPDX-License-Identifier: Apache-2.0

//! A program a test runs to its end: its arguments, environment and
//! directory, what it is typed on standard input, and what it says --
//! standard output and standard error apart, or together as a terminal
//! shows them -- all within a deadline, a [`Timeout`] category.
//!
//! A [`Run`] is a builder with the words of `std::process::Command`, and its
//! [`Run::output`] is the standard library's `std::process::Output`. It runs
//! the program through atomos's one runner
//! (`atomos_syscall_process::supervision`, decision 0200, roadmap M0.294),
//! held to the test's bound by the clock below. What it adds is what
//! `Command::output` lacks:
//!
//! - **Standard input, typed.** It is always a pipe, written as the program
//!   reads it and then closed, so that a program that reads to the end of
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
//! - **A deadline over the whole run, of the program's own time.** The
//!   program is started in a process group of its own, and the run ends
//!   when the program has ended *and* every process holding its output has
//!   closed it -- a program that leaves a child behind holding the pipe has
//!   not finished saying what it says. Where that is not so within the
//!   [`Timeout`] -- [`Timeout::Answer`] where none is given, the strictest
//!   (CONTRIBUTING.md §5d rule 35) -- counted on the program's own time
//!   (below), the whole group is asked to end (`SIGTERM`) and ended
//!   (`SIGKILL`) the runner's grace later -- the one ending of every
//!   program atomos starts, so that a run past its bound may take that
//!   grace longer by the clock --, and the run is an
//!   [`Error::TimedOut`] that says what ran, the deadline, how the time
//!   went ([`Overrun`]) and what it had said until then: never an exit
//!   status that the program did not give.
//!   Its end is learnt without reaping it -- a descriptor of its process
//!   (`pidfd_open(2)`) is readable once it ended -- and it is reaped only
//!   once the run is over, so that its process id -- its group's -- is no
//!   other process's when the group is signalled.
//!
//! **One wait, in the caller's thread.** What the program says on either
//! stream, what is typed to it and its end are all waited for by one
//! `poll(2)` in the thread that asked for the run, each wait given the
//! rest of its [`Bound`]: the pipes' ends nonblocking, so that a read or a
//! write takes what is there and never waits past the bound. A thread for
//! each stream and one for the end, told over a channel, cost three thread
//! starts and their wake-ups per run: an oracle that runs `getopt` a
//! million times took 750 s, 1239 s of it in the kernel, where the
//! standard library's one-thread `output` had taken 179 s and 401 s
//! (build16, 2026-12-27).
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
//! deadline, and what that process holds of the output is read no further.
//! A run that ends in time ends with its program: a process of its group
//! that holds none of its streams -- a `sleep 60 >/dev/null &` -- is not
//! killed, so that what of the program ends with it is never cut off
//! (the runner's rule; `Program::ends_its_group` where a caller wants
//! otherwise). A test process that is itself killed
//! leaves its programs
//! running in their groups, but their input is closed, and a write of
//! theirs to an output nobody reads ends them with `SIGPIPE`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{PipeReader, PipeWriter, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::process::PidfdFlags;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal};
use atomos_syscall_process::supervision::{self, Environment, Program};

use crate::bus;
use crate::timeout::Timeout;

/// A program to run: what it is given, how what it says is kept, and how
/// long it may take.
#[derive(Debug)]
pub struct Run {
    /// The program, its arguments, environment and directory.
    program: Program,
    /// What it is typed on standard input.
    input: Vec<u8>,
    /// How long the whole run may take.
    within: Timeout,
    /// Whether standard error is the same pipe as standard output.
    merged: bool,
    /// What answers what it says, where something does.
    answerer: Option<Answerer>,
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

/// What a run follows of its program besides its end: the streams it reads
/// and the one it types on, each until it is closed.
#[derive(Debug, Default)]
struct Streams {
    /// Standard output, and standard error too where they are merged.
    output: Option<PipeReader>,
    /// Standard error, where it is apart.
    errors: Option<PipeReader>,
    /// Standard input, where the run types it.
    typing: Option<Typing>,
}

/// Standard input as a run types it: what is still to be written, and what
/// answers what the program says, where something does.
#[derive(Debug)]
struct Typing {
    /// The pipe's end it is written to; none once it is closed.
    pipe: Option<PipeWriter>,
    /// What is typed and not written yet.
    pending: Vec<u8>,
    /// What answers the program; none once it answered its last, and the
    /// pipe is closed once all is written.
    answerer: Option<Answerer>,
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
        let program = match &builds {
            Some(group) => self::program(PLACING_SHELL).args([
                OsStr::new("-c"),
                OsStr::new(PLACING),
                group.as_os_str(),
                program.as_ref(),
            ]),
            None => self::program(program),
        };
        Self {
            program,
            input: Vec::new(),
            within: Timeout::default(),
            merged: false,
            answerer: None,
            builds,
        }
    }

    /// Run in `directory`.
    #[must_use]
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.program = self.program.current_dir(directory);
        self
    }

    /// With the variable `key` set to `value`.
    #[must_use]
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.program = self.program.env(key, value);
        self
    }

    /// Without the variable `key`, whether the test process has it or an
    /// earlier [`Run::env`] set it.
    #[must_use]
    pub fn env_remove(mut self, key: impl AsRef<OsStr>) -> Self {
        self.program = self.program.env_remove(key);
        self
    }

    /// With `arguments` after those given before.
    #[must_use]
    pub fn args(mut self, arguments: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Self {
        self.program = self.program.args(arguments);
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

    /// The program run to its end -- its own and that of every process
    /// holding its output -- with its status and what it said.
    ///
    /// # Errors
    ///
    /// [`Error::NotStarted`] where it cannot be started,
    /// [`Error::NotFollowed`] where what it says or its end cannot be read,
    /// and [`Error::TimedOut`] where it has not come to its end within its
    /// [`Timeout`]; its process group is ended for either of the last two.
    ///
    /// Where its thread records a test ([`crate::evidence`]), the run is a
    /// phase of the test's, and the program is told where its timeline
    /// goes ([`crate::evidence::TIMINGS`]) and where it keeps its machines'
    /// consoles ([`crate::evidence::CONSOLES`]), each unless the test told
    /// it.
    pub fn output(mut self) -> Result<Output, Error> {
        let ran = self.ran();
        let (mut marked, told) = {
            let mut words = std::iter::once(self.program.file())
                .chain(self.program.arguments().iter().map(OsString::as_os_str))
                .skip(self.placing());
            let program = words.next().unwrap_or_default();
            let arguments: Vec<&OsStr> = words.collect();
            crate::evidence::program(program, &arguments)
        };
        for (variable, place) in told {
            if !self.program.names_variable(variable) {
                self.program = self.program.env(variable, place);
            }
        }
        let output = self.followed(ran);
        if !output.as_ref().is_ok_and(|output| output.status.success()) {
            marked.failed();
        }
        output
    }

    /// How many of the program's words are the shell that places the
    /// program, before the program itself.
    fn placing(&self) -> usize {
        if self.builds.is_some() {
            1 + PLACING_ARGUMENTS
        } else {
            0
        }
    }

    /// The program and its arguments -- not the shell that places it -- as
    /// a person would type them.
    fn ran(&self) -> String {
        std::iter::once(self.program.file())
            .chain(self.program.arguments().iter().map(OsString::as_os_str))
            .skip(self.placing())
            .map(OsStr::to_string_lossy)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The program started in a process group of its own by the runner,
    /// a thread typing what its answerer answers where it has one, and
    /// followed to its end within its bound of its own time; its status and
    /// what it said, or why it was not followed to its end.
    fn followed(self, ran: String) -> Result<Output, Error> {
        let Self {
            program,
            input,
            within,
            merged,
            answerer,
            ..
        } = self;
        let mut program = if answerer.is_some() {
            program.input_kept()
        } else {
            program.input(input.clone())
        };
        if merged {
            program = program.merged();
        }
        let mut started = program
            .start(supervision::Streams::Piped, |_| {})
            .map_err(|source| Error::NotStarted {
                ran: ran.clone(),
                source,
            })?;
        let mut answering = match (answerer, started.take_input()) {
            (Some(answerer), Some(typing)) => {
                let (answers, more) = mpsc::channel();
                typed(typing, input, more).map_err(Error::unfollowed(&ran))?;
                Some(Answering { answerer, answers })
            }
            _ => None,
        };
        answered(&mut answering, b"");
        let pid = started
            .id()
            .map_or(0, |pid| pid.as_raw_nonzero().get().cast_unsigned());
        let mut bound = Bound::of(pid, within.duration());
        let said = started.output_answered(&mut bound, None, &mut |said| {
            answered(&mut answering, said);
        });
        // Its end heard, nothing more is typed: the typing thread closes
        // standard input once its sender is dropped.
        drop(answering);
        match said {
            Ok(said) => Ok(Output {
                status: said.exit.into(),
                stdout: said.output,
                stderr: said.errors,
            }),
            Err(error) => Err(Error::of(error, ran, within, bound.overrun.take())),
        }
    }
}

impl Error {
    /// The error of the run of `ran` within `within` that the runner gave up
    /// on so -- its bound's clock having said how it overran, where it did.
    fn of(
        error: supervision::Error,
        ran: String,
        within: Timeout,
        overrun: Option<Overrun>,
    ) -> Self {
        match (error, overrun) {
            (supervision::Error::Start { source, .. }, _) => Self::NotStarted { ran, source },
            (supervision::Error::Overran { said, .. }, Some(overrun)) => Self::TimedOut {
                ran,
                within,
                overrun,
                said: String::from_utf8_lossy(&said).into_owned(),
            },
            // A wait the kernel refused, or an end that is no run's of a
            // test -- a signal its process noted, a stop, a cap, a bound
            // no clock of the test's said -- is no run followed to its end.
            (other, _) => Self::unfollowed(&ran)(std::io::Error::other(other)),
        }
    }

    /// What says `ran` was not followed to its end, for the reason given.
    fn unfollowed(ran: &str) -> impl FnOnce(std::io::Error) -> Self + '_ {
        move |source| Self::NotFollowed {
            ran: ran.to_owned(),
            source,
        }
    }
}

/// `command` started in a process group of its own -- unless its test named
/// one -- with a pipe on standard input that `input` is typed on, where
/// there is one, and after it what its answerer answers; and a pipe on each
/// stream its test did not give it, standard error on standard output's
/// pipe where `merged`: the program, and what of it is to be followed. A
/// stream its test gave is the program's as given, but for a pipe it asked
/// for on standard output or error, which is read as the standard library's
/// `output` reads it; a pipe its test asked for on standard input is closed
/// at once, as `output` closes it.
///
/// The command holds this process's copies of the program's ends of the
/// pipes until it is given other streams: given back those a start has where
/// none is named -- whether the start came about or not -- the program and
/// its children hold the only copies, so that its output ends when they
/// close it, and a write to its input fails once none can read it.
fn started(
    command: &mut std::process::Command,
    input: Option<(Vec<u8>, Option<Answerer>)>,
    merged: bool,
    given: Given,
    grouped: bool,
) -> Result<(Child, Streams), std::io::Error> {
    let typed_input = input.is_some();
    let spawned = spawned(command, input, merged, given, grouped);
    if !given.output {
        command.stdout(Stdio::inherit());
    }
    if !given.errors {
        command.stderr(Stdio::inherit());
    }
    if typed_input {
        command.stdin(Stdio::inherit());
    }
    let (mut child, mut streams) = spawned?;
    drop(child.stdin.take());
    if let Some(output) = child.stdout.take() {
        streams.output = Some(PipeReader::from(OwnedFd::from(output)));
    }
    if let Some(errors) = child.stderr.take() {
        streams.errors = Some(PipeReader::from(OwnedFd::from(errors)));
    }
    Ok((child, streams))
}

/// [`started`]'s pipes made and given to `command`, and the program
/// started: the program, and its streams so far.
fn spawned(
    command: &mut std::process::Command,
    input: Option<(Vec<u8>, Option<Answerer>)>,
    merged: bool,
    given: Given,
    grouped: bool,
) -> Result<(Child, Streams), std::io::Error> {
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
        Some((pending, answerer)) => {
            let (reading, typing) = std::io::pipe()?;
            command.stdin(reading);
            Some(Typing {
                pipe: Some(typing),
                pending,
                answerer,
            })
        }
        None => None,
    };
    if !grouped {
        command.process_group(0);
    }
    let streams = Streams {
        output,
        errors,
        typing,
    };
    Ok((command.spawn()?, streams))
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
    /// `child` followed until it has ended and its `streams` are at their
    /// end ([`Streams::followed`]), and then reaped: its status and what it
    /// said. Cut short -- by the deadline, or by what cannot be read -- its
    /// group is killed.
    fn followed(self, mut child: Child, streams: Streams) -> Result<Output, Error> {
        let mut bound = Bound::new(child.id(), self.within);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        #[expect(
            clippy::disallowed_methods,
            reason = "the kit's own reaping of a program it saw end, so that its wait answers at once (CONTRIBUTING.md §5d rule 35)"
        )]
        let reaped = streams
            .followed(&child, &mut bound, (&mut stdout, &mut stderr))
            // It has ended, so this reaps it at once.
            .and_then(|()| child.wait().map_err(Cut::Unread));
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

/// `input` written to `typing` -- a pipe, or a program's standard input --
/// by a thread of its own, and then what comes from `more` until its
/// sender is dropped; `typing` closed then. A write that fails is the program's not reading -- a pipe's write
/// fails only where nobody can read it any more -- and what the program did
/// instead its status and its output say, so it is no failure here, and
/// nothing is written after it.
fn typed(
    mut typing: impl Write + Send + 'static,
    input: Vec<u8>,
    more: mpsc::Receiver<Vec<u8>>,
) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let _ = std::iter::once(input)
                .chain(more)
                .try_for_each(|bytes| typing.write_all(&bytes));
        })
        .map(drop)
}

/// A run's answerer and the way to its typing thread ([`typed`]).
#[derive(Debug)]
struct Answering {
    /// The answerer.
    answerer: Answerer,
    /// Where its answers go to be typed; dropped, standard input closes.
    answers: mpsc::Sender<Vec<u8>>,
}

/// The answerer of `answering`, where there is one, asked what to type now
/// that the program said `said`: its answer sent to the typing thread, and
/// -- after the last -- the answerer dropped, so that standard input closes
/// once all is typed.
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

/// How much of a stream one read takes at the most: a pipe's whole
/// capacity as Linux makes one, so that a full pipe is emptied by one read.
const READ_AT_ONCE: usize = 1 << 16;

/// What a [`Streams::followed`] wait found ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ready {
    /// Standard output: something to read, or its end.
    Output,
    /// Standard error, where it is apart: something to read, or its end.
    Errors,
    /// Standard input: room to write, or nobody left to read it.
    Input,
    /// The program's end.
    End,
}

impl Streams {
    /// `child` followed until it has ended and these streams are at their
    /// end -- what it says on standard output answered, where an answerer
    /// is -- by one `poll(2)` in this thread, of the pipes and of a
    /// descriptor of its process (`pidfd_open(2)`), readable once it ended
    /// (the module's words, "One wait"): what it said added to `stdout`
    /// and `stderr` as it is read. `child` is left unreaped, a zombie: its
    /// process id, which is its group's, is no other process's until the
    /// caller reaps it, so that a `SIGKILL` to the group reaches the group
    /// and nothing else.
    fn followed(
        mut self,
        child: &Child,
        bound: &mut Bound,
        (stdout, stderr): (&mut Vec<u8>, &mut Vec<u8>),
    ) -> Result<(), Cut> {
        let process = descriptor(child).map_err(Cut::Unread)?;
        // Nonblocking, so that a read takes what is there and a write what
        // there is room for: a wait is the poll's alone, within the bound.
        let input = self.typing.as_ref().and_then(|typing| typing.pipe.as_ref());
        for pipe in [
            self.output.as_ref().map(AsFd::as_fd),
            self.errors.as_ref().map(AsFd::as_fd),
            input.map(AsFd::as_fd),
        ]
        .into_iter()
        .flatten()
        {
            nonblocking(&pipe).map_err(Cut::Unread)?;
        }
        if let Some(typing) = &mut self.typing {
            typing.answered(stdout);
        }
        let mut ended = false;
        let mut buffer = vec![0; READ_AT_ONCE];
        loop {
            if ended && self.output.is_none() && self.errors.is_none() {
                return Ok(());
            }
            let rest = Timespec::from(bound.rest().map_err(Cut::Deadline)?);
            if let Some(typing) = &mut self.typing {
                typing.closed_once_typed();
            }
            for ready in self.ready(&process, ended, &rest).map_err(Cut::Unread)? {
                match ready {
                    Ready::Output => {
                        if read(&mut self.output, &mut buffer, stdout).map_err(Cut::Unread)?
                            && let Some(typing) = &mut self.typing
                        {
                            typing.answered(stdout);
                        }
                    }
                    Ready::Errors => {
                        read(&mut self.errors, &mut buffer, stderr).map_err(Cut::Unread)?;
                    }
                    // Asked only where something is pending for its pipe.
                    Ready::Input => self.typing.iter_mut().for_each(Typing::written),
                    Ready::End => ended = true,
                }
            }
        }
    }

    /// Which of the open streams -- standard input where something is
    /// pending for it -- and, where the program has not `ended`, its
    /// `process`, are ready: one `poll(2)` of them, for no longer than
    /// `rest`. None where the rest passed first, or a signal ended the wait:
    /// whether the bound has passed by the program's own time too, the next
    /// look says.
    fn ready(
        &self,
        process: &OwnedFd,
        ended: bool,
        rest: &Timespec,
    ) -> Result<Vec<Ready>, std::io::Error> {
        let mut asked = Vec::with_capacity(4);
        let mut waited = Vec::with_capacity(4);
        if let Some(pipe) = &self.output {
            asked.push(Ready::Output);
            waited.push(PollFd::new(pipe, PollFlags::IN));
        }
        if let Some(pipe) = &self.errors {
            asked.push(Ready::Errors);
            waited.push(PollFd::new(pipe, PollFlags::IN));
        }
        if let Some(Typing {
            pipe: Some(pipe),
            pending,
            ..
        }) = &self.typing
            && !pending.is_empty()
        {
            asked.push(Ready::Input);
            waited.push(PollFd::new(pipe, PollFlags::OUT));
        }
        if !ended {
            asked.push(Ready::End);
            waited.push(PollFd::new(process, PollFlags::IN));
        }
        atomos_syscall::event::poll(&mut waited, Some(rest)).or_else(interrupted)?;
        // Whatever the kernel answered -- ready, hung up, an error -- the
        // read or the write tells what it is.
        Ok(asked
            .into_iter()
            .zip(&waited)
            .filter(|(_, polled)| !polled.revents().is_empty())
            .map(|(ready, _)| ready)
            .collect())
    }
}

/// A descriptor of `child`'s process (`pidfd_open(2)`), readable once it
/// ended, for a [`Streams::followed`] wait: `ESRCH` where there is no such
/// process -- one reaped already, as for a process ID of none.
fn descriptor(child: &Child) -> Result<OwnedFd, std::io::Error> {
    Pid::from_child(child.id())
        .ok_or(Errno::SRCH)
        .and_then(|pid| atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()))
        .map_err(std::io::Error::from)
}

/// `pipe` made nonblocking, for a [`Streams::followed`] wait: its status
/// flags as a pipe is made but for `O_NONBLOCK`, which no other flag of
/// the run's pipes is. What the kernel refuses -- `EBADF` for a descriptor
/// that names a place and opens nothing -- as it said it.
fn nonblocking(pipe: &impl AsFd) -> Result<(), std::io::Error> {
    Ok(atomos_syscall::fs::fcntl_setfl(pipe, OFlags::NONBLOCK)?)
}

/// What a `poll(2)` answered, but for a signal that ended it first: a
/// wait that came back with nothing ready, which the next look repeats. A
/// test's process installs no signal handler, so it is seldom; every other
/// error stands.
fn interrupted(errno: Errno) -> Result<usize, Errno> {
    if errno == Errno::INTR {
        Ok(0)
    } else {
        Err(errno)
    }
}

/// What one read of a stream found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    /// Something, added to what it said.
    Said,
    /// Nothing there after all, or a signal came first: the next wait asks
    /// again.
    Nothing,
    /// Its end: every process that held it closed it.
    Ended,
}

/// What `reading` holds now, read once by way of `buffer` and added to
/// `said`; what it refused, as it said it.
fn taken(
    reading: &mut impl std::io::Read,
    buffer: &mut [u8],
    said: &mut Vec<u8>,
) -> Result<Taken, std::io::Error> {
    match reading.read(buffer) {
        Ok(0) => Ok(Taken::Ended),
        Ok(count) => {
            said.extend_from_slice(buffer.get(..count).unwrap_or_default());
            Ok(Taken::Said)
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Taken::Nothing)
        }
        Err(error) => Err(error),
    }
}

/// What `pipe` holds now, read once by way of `buffer` and added to
/// `said`: whether anything was. Read where it is open, as
/// [`Streams::ready`] polls no other; at its end -- every process that held
/// it closed it -- it is closed here too, and none any more.
fn read(
    pipe: &mut Option<PipeReader>,
    buffer: &mut [u8],
    said: &mut Vec<u8>,
) -> Result<bool, std::io::Error> {
    let found = pipe
        .as_mut()
        .map_or(Ok(Taken::Nothing), |reading| taken(reading, buffer, said))?;
    if found == Taken::Ended {
        *pipe = None;
    }
    Ok(found == Taken::Said)
}

impl Typing {
    /// The answerer, where there is one, asked what to type now that the
    /// program said `said`: its answer to be typed after what is pending,
    /// and -- after the last -- the answerer dropped, and standard input to
    /// be closed once all is written.
    fn answered(&mut self, said: &[u8]) {
        let Some(answerer) = &mut self.answerer else {
            return;
        };
        let (typed, last) = match (answerer.0)(&String::from_utf8_lossy(said)) {
            Answer::Waiting => return,
            Answer::Typed(text) => (text, false),
            Answer::Last(text) => (text, true),
        };
        // Where a write failed already, nothing is typed any more.
        if self.pipe.is_some() {
            self.pending.extend(typed.into_bytes());
        }
        if last {
            self.answerer = None;
        }
    }

    /// As much of what is pending written as the pipe takes now. A write
    /// that fails is the program's not reading -- a pipe's write fails only
    /// where nobody can read it any more -- and what the program did instead
    /// its status and its output say, so it is no failure here: the pipe is
    /// closed, and nothing is written after it.
    fn written(&mut self) {
        if let Some(pipe) = &mut self.pipe
            && !put(pipe, &mut self.pending)
        {
            self.pipe = None;
            self.pending = Vec::new();
        }
    }

    /// Standard input closed where all is written and nothing more is to be
    /// typed, so that a program that reads to its end finds it.
    fn closed_once_typed(&mut self) {
        if self.pending.is_empty() && self.answerer.is_none() {
            self.pipe = None;
        }
    }
}

/// As much of `pending` written to `writing` as it takes now, and taken
/// out of it: `false` where the write failed, and `true` where it took
/// some, or no room was there after all or a signal came first, which the
/// next wait asks again.
fn put(writing: &mut impl std::io::Write, pending: &mut Vec<u8>) -> bool {
    match writing.write(pending) {
        Ok(written) => {
            drop(pending.drain(..written));
            true
        }
        Err(error) => matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ),
    }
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
    // Killed by now, so its end comes at once, and its status is kept.
    let _ = reaped(server, Timeout::Answer);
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
pub fn command(program: impl AsRef<OsStr>) -> Command {
    Command {
        inner: self::program(program).command(),
        within: Timeout::default(),
        given: Given::default(),
        grouped: false,
    }
}

/// `program` as the testkit starts every program, for the runner
/// ([`atomos_syscall_process::supervision`]): with the test process's
/// environment, its buses and its state directory as [`command`] gives
/// them. A test that holds a program to a bound, or follows one as a
/// product's code does, starts it from here.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test starts a program: given its buses and its state here"
)]
pub fn program(program: impl AsRef<OsStr>) -> Program {
    let given = std::env::var_os(bus::GIVEN).is_some();
    [
        (bus::SYSTEM_BUS, bus::CLOSED),
        (bus::SESSION_BUS, bus::CLOSED),
        (STATE_HOME, NO_STATE),
    ]
    .into_iter()
    .fold(
        Program::new(program, Environment::Machine),
        |program, (variable, closed)| match std::env::var_os(variable) {
            Some(passed) if given => program.env(variable, passed),
            _ => program.env(variable, closed),
        },
    )
    .env(bus::GIVEN, "1")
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
    from_words(crate::oracle::words(program))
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
    from_words(crate::oracle::kept_words(program))
}

/// The command of `words`' first, given the others, as [`command`] starts
/// every program.
fn from_words(words: Vec<OsString>) -> Command {
    let mut words = words.into_iter();
    let mut program = command(words.next().unwrap_or_default());
    program.args(words);
    program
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

    /// The variables set or removed over the test process's own, as the
    /// standard library's `get_envs` says them: the buses and the state
    /// directory [`command`] gave, and what its test named since -- a
    /// removed one as none -- for a test that starts the program by other
    /// means and hands it the same environment.
    pub fn get_envs(&self) -> std::process::CommandEnvs<'_> {
        self.inner.get_envs()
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

    /// The standard library's command it is built as, for the kit's own
    /// tests to read what it was given.
    #[cfg(test)]
    pub(crate) fn built(&self) -> &std::process::Command {
        &self.inner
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
        // Standard input empty where none is given: nothing typed, and no
        // answerer, so it is closed at once.
        let input = (!self.given.input).then(|| (Vec::new(), None));
        let (child, streams) = started(&mut self.inner, input, false, self.given, self.grouped)?;
        following
            .followed(child, streams)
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
/// Where what it says or its end cannot be read, and, of the kind
/// `TimedOut`, where it has not come to its end within `within`.
pub fn finished(mut child: Child, within: Timeout) -> Result<Output, std::io::Error> {
    drop(child.stdin.take());
    let streams = Streams {
        output: child
            .stdout
            .take()
            .map(|output| PipeReader::from(OwnedFd::from(output))),
        errors: child
            .stderr
            .take()
            .map(|errors| PipeReader::from(OwnedFd::from(errors))),
        typing: None,
    };
    Following {
        ran: format!("the process {}", child.id()),
        within,
    }
    .followed(child, streams)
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
    let mut bound = Bound::of(child.id(), bound);
    loop {
        let rest = match bound.rest() {
            Ok(rest) => Timespec::from(rest),
            Err(overrun) => return Ok(Err(overrun)),
        };
        // Readable once it ended; nothing yet where the rest has passed. No
        // signal ends the wait early (`atomos_syscall::event`).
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
    /// When its program's threads were last looked at.
    looked: Instant,
    /// Its program's own time as counted up to then.
    account: Account,
    /// How its program overran, once the runner it held asked it last
    /// ([`supervision::Clock`]).
    overrun: Option<Overrun>,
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
            overrun: None,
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

/// A [`Bound`] holds a run of the runner's to its program's own time: the
/// runner waits by its rest, and asks again where the rest passed.
impl supervision::Clock for Bound {
    fn rest(&mut self) -> Option<Duration> {
        match Self::rest(self) {
            Ok(rest) => Some(rest),
            Err(overrun) => {
                self.overrun = Some(overrun);
                None
            }
        }
    }

    fn within(&self) -> Duration {
        self.own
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

#[cfg(test)]
mod tests;
