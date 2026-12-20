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
//! - **A deadline over the whole run.** The program is started in a process
//!   group of its own, and the run ends when the program has ended *and*
//!   every process holding its output has closed it -- a program that
//!   leaves a child behind holding the pipe has not finished saying what it
//!   says. Where that is not so within the [`Timeout`] -- [`Timeout::Answer`]
//!   where none is given, the strictest (CONTRIBUTING.md §5d rule 35) --
//!   the whole group is sent `SIGKILL`, and the run is an
//!   [`Error::TimedOut`] that says what ran, the deadline and what it had
//!   said until then: never an exit status that the program did not give.
//!   Its end is learnt without reaping it (`waitid` with `WNOWAIT`), and it
//!   is reaped only once the run is over, so that its process id -- its
//!   group's -- is no other process's when the group is signalled.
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

use std::ffi::OsStr;
use std::io::{PipeReader, PipeWriter, Write};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Output};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Instant;

use atomos_syscall::process::{Pid, Signal, WaitId, WaitIdOptions};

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
        "`{ran}` did not end within {:?} (Timeout::{within:?}), and its process group was \
         killed; what it had said until then:\n{said}",
        within.duration()
    )]
    TimedOut {
        /// The program and its arguments.
        ran: String,
        /// The deadline it was given.
        within: Timeout,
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
    /// process's environment and directory, an empty standard input,
    /// [`Timeout::Answer`], and its two streams apart.
    #[must_use]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            command: Command::new(program),
            input: Vec::new(),
            within: Timeout::default(),
            merged: false,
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
    pub fn output(self) -> Result<Output, Error> {
        let following = self.following();
        // Held until the run is followed to its end, so that the channel is
        // never empty and disconnected: what comes back empty is the
        // deadline.
        let (to, heard) = mpsc::channel();
        match self.started(&to) {
            Ok((child, open)) => following.followed(child, open, &heard),
            Err(source) => Err(Error::NotStarted {
                ran: following.ran,
                source,
            }),
        }
    }

    /// What is followed of this run: the program and its arguments, and its
    /// deadline from now.
    fn following(&self) -> Following {
        Following {
            ran: std::iter::once(self.command.get_program())
                .chain(self.command.get_args())
                .map(OsStr::to_string_lossy)
                .collect::<Vec<_>>()
                .join(" "),
            within: self.within,
            deadline: Instant::now() + self.within.duration(),
        }
    }

    /// The program started in a process group of its own, a thread typing
    /// its input, one reading each of its streams and one waiting for its
    /// end, each telling `to`: the program, and how many streams are read.
    fn started(self, to: &Sender<Heard>) -> std::io::Result<(Child, usize)> {
        let Self {
            mut command,
            input,
            merged,
            ..
        } = self;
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
        typed(typing, input)?;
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
        Ok((child, open))
    }
}

/// A run being followed to its end.
#[derive(Debug)]
struct Following {
    /// The program and its arguments.
    ran: String,
    /// Its deadline's category.
    within: Timeout,
    /// When it is.
    deadline: Instant,
}

/// Why a run was not followed to its end.
#[derive(Debug)]
enum Cut {
    /// What it said, or its end, could not be read.
    Unread(std::io::Error),
    /// Its deadline came first.
    Deadline,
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
        let (mut stdout, mut stderr, mut ended) = (Vec::new(), Vec::new(), false);
        let reaped = loop {
            if open == 0 && ended {
                // It has ended, so this reaps it at once.
                break child.wait().map_err(Cut::Unread);
            }
            match heard.recv_timeout(self.deadline.saturating_duration_since(Instant::now())) {
                Err(_) => break Err(Cut::Deadline),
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
            Cut::Deadline => {
                stdout.extend(stderr);
                Error::TimedOut {
                    ran: self.ran,
                    within: self.within,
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
fn typed(mut typing: PipeWriter, input: Vec<u8>) -> std::io::Result<()> {
    std::thread::Builder::new()
        .spawn(move || {
            let _ = typing.write_all(&input);
        })
        .map(drop)
}

/// Every byte of `pipe`, told to `to` as `stream` by a thread of its own as
/// it is read, and then that the pipe is at its end.
fn forwarded(stream: Stream, mut pipe: PipeReader, to: Sender<Heard>) -> std::io::Result<()> {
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
fn waited(pid: Receiver<Option<Pid>>, to: Sender<Heard>) -> std::io::Result<()> {
    std::thread::Builder::new()
        .spawn(move || {
            if let Ok(Some(pid)) = pid.recv() {
                let waited = atomos_syscall::process::waitid(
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
        .map(|group| atomos_syscall::process::kill_process_group(group, Signal::KILL));
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = child.wait();
    });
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

    use super::{Error, Heard, Run};
    use crate::timeout::Timeout;

    /// A shell running `script`, which names no program but the shell's
    /// own commands unless it says so.
    fn shell(script: &str) -> Run {
        Run::new("/bin/sh").args(["-c", script])
    }

    /// What `run` said and how it ended; its error, said whole, fails the
    /// test.
    fn ran(run: Run) -> std::process::Output {
        run.output()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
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
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !has_ended(pid) {
            assert!(Instant::now() < deadline, "process {pid} still runs");
            std::thread::sleep(Duration::from_millis(10));
        }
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
        let said = atomos_journal::said(&error);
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
    fn a_program_that_never_ends_is_killed_at_the_strictest_deadline() {
        // No timeout given: the strictest, which ends the program and says
        // what it had said.
        let run = shell("echo $$; echo waiting >&2; exec sleep 3600");
        assert_eq!(run.within, Timeout::Answer);
        let began = Instant::now();
        let error = run.output().expect_err("never ends");
        assert!(began.elapsed() >= Timeout::Answer.duration());
        let Error::TimedOut { ran, within, said } = &error else {
            panic!("{}", atomos_journal::said(&error));
        };
        assert_eq!(*within, Timeout::Answer);
        assert!(ran.starts_with("/bin/sh -c echo $$;"), "{ran}");
        let (pid, rest) = said.split_once('\n').expect("its process id, and more");
        assert_eq!(rest, "waiting\n", "standard output, then standard error");
        let told = error.to_string();
        assert!(
            told.ends_with(&format!(
                "did not end within {:?} (Timeout::Answer), and its process group was killed; \
                 what it had said until then:\n{said}",
                Timeout::Answer.duration()
            )),
            "{}",
            atomos_journal::said(&error)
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
            panic!("{}", atomos_journal::said(&error));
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
            let said = atomos_journal::said(&error);
            assert!(matches!(error, Error::NotFollowed { .. }), "{said}");
            assert!(
                said.starts_with("`/bin/sh -c exit 0` could not be followed to its end")
                    && said.contains("is un"),
                "{said}"
            );
        }
    }
}
