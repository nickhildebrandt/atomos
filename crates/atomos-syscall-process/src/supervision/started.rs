// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A program started in a process group of its own -- and in a control
//! group of its own, where this process may make one --, followed to its
//! end.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{ChildStdin, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::bound::{Clock, Deadline, GRACE, RELAYED, Stop};
use super::{Error, Input, Leftovers, Program};
use crate::Errno;
use crate::control_group::{Group, Hierarchy};
use crate::event::{PollFd, left_of, poll};
use crate::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, noted_signal,
    noted_signals, pidfd_open, wait4, waitid,
};

/// What a caller asks with all a program said on one of its streams so
/// far, each time it says more there ([`Started::output_answered`],
/// [`Started::output_heard`]).
type Answer<'a> = &'a mut dyn FnMut(&[u8]);

/// What a caller is told of each stream as it grows, standard output's
/// first: none of a stream nobody asks after.
type Told<'a> = [Option<Answer<'a>>; 2];

/// The thread that waits for a started program's end ([`watcher`]): the
/// time it woke at, or what the kernel answered its wait with.
pub(super) type Watcher = JoinHandle<Result<Instant, Errno>>;

/// What a start says of a child whose ID is nought, which none is.
const NO_ID: &str = "the program started has no process ID";

/// How much of a stream is read at once.
const CHUNK: usize = 64 * 1024;

/// Where a started program's standard output and error go.
#[derive(Debug)]
pub enum Streams {
    /// Pipes of the runner's, drained as they fill ([`Started::output`]):
    /// apart, or one for both where the program is
    /// [`merged`](Program::merged).
    Piped,
    /// Both to this file, in the order the program wrote them: a job's log.
    Into(File),
    /// Each where its [`Destination`] says: a program whose notes reach
    /// whoever reads its caller's errors as it says them, while its output
    /// goes where its caller's goes, or nowhere.
    Apart {
        /// Where its standard output goes.
        output: Destination,
        /// Where its standard error goes.
        errors: Destination,
    },
    /// Both to `/dev/null`.
    Discarded,
}

/// Where one of a started program's streams goes, apart from the other
/// ([`Streams::Apart`]).
#[derive(Debug)]
pub enum Destination {
    /// Into this file.
    Into(File),
    /// Where the same stream of its caller goes: the caller's own
    /// descriptor, handed on as it is.
    Callers,
    /// To `/dev/null`.
    Discarded,
}

impl From<Destination> for Stdio {
    fn from(destination: Destination) -> Self {
        match destination {
            Destination::Into(file) => file.into(),
            Destination::Callers => Self::inherit(),
            Destination::Discarded => Self::null(),
        }
    }
}

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// With this status.
    Code(i32),
    /// Ended by this signal.
    Signal(i32),
}

impl Exit {
    /// How a program the standard library waited for ended.
    #[must_use]
    pub fn of(status: std::process::ExitStatus) -> Self {
        status.code().map_or_else(
            || Self::Signal(status.signal().unwrap_or_default()),
            Self::Code,
        )
    }

    /// Whether it ended well: with status 0.
    #[must_use]
    pub fn success(self) -> bool {
        self == Self::Code(0)
    }

    /// The status a shell would report for it: its own, or 128 and the
    /// signal's number.
    #[must_use]
    pub fn status(self) -> i32 {
        match self {
            Self::Code(code) => code,
            Self::Signal(signal) => 128 + signal,
        }
    }
}

impl From<Exit> for std::process::ExitStatus {
    /// The standard library's status of the same end.
    fn from(exit: Exit) -> Self {
        Self::from_raw(match exit {
            Exit::Code(code) => (code & 0xff) << 8,
            Exit::Signal(signal) => signal & 0x7f,
        })
    }
}

impl std::fmt::Display for Exit {
    /// As the standard library says an exit status: `exit status: 3`,
    /// `signal: 9 (SIGKILL)`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::process::ExitStatus::from(*self).fmt(formatter)
    }
}

/// How a wait for a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// It ended by itself, so.
    Exited(Exit),
    /// It ran past its bound, and was ended.
    Overran,
    /// This process noted this signal while it ran, and ended it.
    Interrupted(i32),
    /// Its caller's stop was set while it ran, and it was ended.
    Stopped,
    /// It said more than its cap on a stream, and was ended.
    Excess,
}

/// What a program said, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// How it ended.
    pub exit: Exit,
    /// Its standard output -- and its standard error, where the two were
    /// [`merged`](Program::merged).
    pub output: Vec<u8>,
    /// Its standard error, where it was apart.
    pub errors: Vec<u8>,
}

/// What a poll waited on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The program's pidfd: its end.
    End,
    /// A signal this process noted.
    Noted,
    /// Its caller's stop.
    Stop,
    /// One of its streams, by its place in [`Started::streams`].
    Stream(usize),
}

/// A program started in a process group of its own. Dropped before it was
/// reaped -- its caller gave up on it, on an error of its own --, its group
/// is ended and it is reaped: nothing started outlives the value that holds
/// it.
#[derive(Debug)]
pub struct Started {
    said: String,
    /// Its group: its own ID, as it leads it.
    group: Pid,
    /// Its pidfd, readable once it ended; none once it is reaped.
    pidfd: Option<OwnedFd>,
    /// When it was asked to start: before it was.
    began: Instant,
    /// The thread that waits for its end, blocked in the kernel
    /// (`waitid(2)` with `WNOWAIT`, which leaves it unreaped), and takes
    /// the clock as soon as it runs once the kernel woke it -- a handler of
    /// this process's restarts the wait (`SA_RESTART`): the end's time, or
    /// what the kernel answered the wait with, until the end is learnt.
    pub(super) watcher: Option<Watcher>,
    /// When it ended, once that is learnt: the watcher's time.
    time_of_end: Option<Instant>,
    /// Whether it has ended, as a wait that did not reap it learnt.
    exited: bool,
    /// How it ended, once it was reaped: its ID, and its group's, then no
    /// own to signal.
    reaped: Option<Exit>,
    /// Whether its caller asked it to end, or ended it, before it had.
    asked: bool,
    /// When its group was asked to end as it ran past its bound.
    overran: Option<Instant>,
    /// The kernel's account of it as it ended: its `/proc/<pid>/stat`,
    /// read before it was reaped.
    account: Option<String>,
    /// What it spent of the processor, once reaped.
    processor: Option<Duration>,
    /// Its standard input, where its caller writes it.
    input: Option<ChildStdin>,
    /// Its output and its errors as they are read: none where a stream is
    /// no pipe of the runner's, or where it ended.
    streams: [Option<File>; 2],
    /// What each stream carried, up to one byte past [`Started::cap`].
    heard: [Vec<u8>; 2],
    /// How much a stream may carry, where it is capped.
    cap: Option<u64>,
    /// What of its group is left running where it ended by itself
    /// ([`Program::ends_its_group`]).
    leftovers: Leftovers,
    /// Its control group of its own, where it was started in one
    /// ([`group_of_its_own`]): none once it was ended and removed.
    control: Option<Group>,
}

impl Drop for Started {
    fn drop(&mut self) {
        if self.reaped.is_none() {
            self.kill();
            let _ = self.waited();
        }
    }
}

impl Started {
    /// `command`, `program`'s, started with its streams as `streams` says,
    /// its end watched by the thread `watch` makes ([`watcher`]), and
    /// placed in `control` -- a group of its own, its `cgroup.procs` open to
    /// write ([`group_of_its_own`]) -- before it runs, where one is given;
    /// the group removed where it did not start.
    pub(super) fn spawned_in(
        program: &Program,
        mut command: Command,
        streams: Streams,
        watch: fn(Pid) -> Result<Watcher, std::io::Error>,
        control: Option<(Group, OwnedFd)>,
    ) -> Result<Self, std::io::Error> {
        let control = control.map(|(group, procs)| {
            crate::raw::process::placed(&mut command, procs);
            group
        });
        let started = Self::spawned_placed(program, command, streams, watch, control.clone());
        if started.is_err()
            && let Some(control) = control
        {
            let _ = control.removed();
        }
        started
    }

    /// [`Started::spawned_in`] once `command` is placed in `control`.
    fn spawned_placed(
        program: &Program,
        mut command: Command,
        streams: Streams,
        watch: fn(Pid) -> Result<Watcher, std::io::Error>,
        control: Option<Group>,
    ) -> Result<Self, std::io::Error> {
        let mut merged = None;
        match streams {
            Streams::Piped if program.merged => {
                let (reading, writing) = std::io::pipe()?;
                command.stderr(writing.try_clone()?).stdout(writing);
                merged = Some(OwnedFd::from(reading));
            }
            Streams::Piped => {
                command.stdout(Stdio::piped()).stderr(Stdio::piped());
            }
            Streams::Into(file) => {
                command.stdout(file.try_clone()?).stderr(file);
            }
            Streams::Apart { output, errors } => {
                command.stdout(output).stderr(errors);
            }
            Streams::Discarded => {
                command.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        // Before it starts, so that the time it ran is no less than its own.
        let began = Instant::now();
        let mut child = command.spawn()?;
        // The command holds this process's copies of the program's ends of
        // its pipes as long as it lives: dropped, the program and what it
        // starts hold the only ones, so that its output ends when they
        // close it.
        drop(command);
        // A child's ID is never nought: an error, never met.
        let group = Pid::from_child(child.id()).ok_or_else(|| std::io::Error::other(NO_ID))?;
        let streams = match merged {
            Some(merged) => [Some(File::from(merged)), None],
            None => [
                child
                    .stdout
                    .take()
                    .map(|output| File::from(OwnedFd::from(output))),
                child
                    .stderr
                    .take()
                    .map(|errors| File::from(OwnedFd::from(errors))),
            ],
        };
        let input = child.stdin.take();
        let mut started = Self {
            said: program.said(),
            group,
            pidfd: None,
            began,
            watcher: None,
            time_of_end: None,
            exited: false,
            reaped: None,
            asked: false,
            overran: None,
            account: None,
            processor: None,
            input: None,
            streams,
            heard: [Vec::new(), Vec::new()],
            cap: program.cap,
            leftovers: program.leftovers,
            control,
        };
        // Opened while it is not reaped, so that its ID is still its own.
        // Where it is gone already -- the kernel took its status itself,
        // as it does where this process ignores `SIGCHLD` -- there is none,
        // and the first look at its end says the kernel refused the wait.
        // Any other refusal is the start's: without its pidfd no wait
        // would hear its end.
        started.pidfd = pidfd_open(group, 0).map(Some).or_else(unless_gone)?;
        // Where no thread can be made to watch its end, the value is
        // dropped: its group ended, and it reaped.
        started.watcher = Some(watch(group)?);
        match (&program.input, input) {
            (Input::Given(bytes), Some(input)) => given(input, bytes.clone())?,
            (_, input) => started.input = input,
        }
        Ok(started)
    }

    /// Its standard output -- and its errors, where they are merged --
    /// where it is a pipe of the runner's, for its caller to read itself:
    /// the first time it is asked for. The runner reads it no further, and
    /// a wait no longer waits for its end.
    pub fn take_output(&mut self) -> Option<File> {
        self.streams[0].take()
    }

    /// Its standard error, where it is a pipe of the runner's apart, the
    /// same.
    pub fn take_errors(&mut self) -> Option<File> {
        self.streams[1].take()
    }

    /// Its standard input, where it was [kept](Program::input_kept) for
    /// its caller to write and close: the first time it is asked for.
    pub fn take_input(&mut self) -> Option<ChildStdin> {
        self.input.take()
    }

    /// Whether it has ended, learnt without reaping it (`waitid(2)` with
    /// `WNOWAIT`): until [`Started::waited`] reaps it, its ID is no other
    /// process's, and its group is still the one to signal.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn ended(&mut self) -> Result<bool, std::io::Error> {
        self.ended_at().map(|end| end.is_some())
    }

    /// When it ended, where it has, learnt as [`Started::ended`] learns it:
    /// the time of its end, however late this look, never the look's own
    /// ([`Started::overran`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn ended_at(&mut self) -> Result<Option<Instant>, std::io::Error> {
        if self.time_of_end.is_none() && self.reaped.is_none() {
            self.exited = waitid(
                WaitId::Pid(self.group),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
            )?
            .is_some();
            if self.exited {
                self.time_of_end = Some(self.watched_end()?);
            }
        }
        Ok(self.time_of_end)
    }

    /// When it ended: the time its watcher took once the kernel woke it --
    /// waited for where it has not ended yet, and for no longer than the
    /// watcher's wait for a processor where it has -- or now, where no
    /// watcher is left. A watcher that panicked passes its panic on.
    fn watched_end(&mut self) -> Result<Instant, std::io::Error> {
        match self.watcher.take() {
            Some(watcher) => watcher
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                .map_err(std::io::Error::from),
            None => Ok(Instant::now()),
        }
    }

    /// What waits for its end on a thread of the caller's: it returns once
    /// the program has ended, without reaping it (`waitid(2)` with
    /// `WNOWAIT`), so that [`Started::waited`] reaps it afterwards and its
    /// group is still its own to signal until then -- the event of its end,
    /// rather than a look at it now and then.
    pub fn end_waiter(&self) -> impl FnOnce() + Send + 'static {
        let group = self.id();
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
        move || {
            // Asked again where a signal interrupted the wait.
            let _ = group.and_then(|pid| {
                std::iter::repeat_with(|| waitid(WaitId::Pid(pid), options))
                    .find(|answer| answer.as_ref().err() != Some(&Errno::INTR))
            });
        }
    }

    /// How it ended, waited for and reaped (`wait4(2)`): at once where
    /// [`Started::ended`] said it had, and the same again once it was
    /// reaped -- never a wait for an ID another process may have by then.
    /// What it spent of the processor is [`Started::processor`] from then
    /// on.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn waited(&mut self) -> Result<Exit, std::io::Error> {
        if let Some(exit) = self.reaped {
            return Ok(exit);
        }
        // Its end's time, before it is reaped: the watcher's wait for it
        // ends with the end, never with a reaping.
        if self.time_of_end.is_none() {
            self.time_of_end = Some(self.watched_end()?);
        }
        // Its account, while it is still there to read: an ended process
        // not yet reaped keeps its `/proc/<pid>/stat`, with the processor
        // time of its own and of every child it waited for (proc(5)).
        self.account =
            std::fs::read_to_string(format!("/proc/{}/stat", self.group.as_raw_nonzero())).ok();
        let reaped = wait4(self.group)?;
        self.processor = Some(reaped.processor.total());
        let exit = Exit::of(std::process::ExitStatus::from_raw(reaped.status));
        self.exited = true;
        self.reaped = Some(exit);
        self.pidfd = None;
        self.group_ended();
        Ok(exit)
    }

    /// Its control group, where it has one, ended with the program, which
    /// was reaped: what is left in it ended at once where the program was
    /// asked to end, ran past its bound or ends its group; where it ended
    /// by itself, given a [`GRACE`] to end by itself -- a test's profile of
    /// its coverage being written -- and ended then. Then the group,
    /// empty, is removed: the end of a run is the end of its whole group
    /// (decision 0200, D-20261231-1827).
    fn group_ended(&mut self) {
        let Some(control) = self.control.take() else {
            return;
        };
        let at_once = self.asked || self.overran.is_some() || self.leftovers == Leftovers::Ended;
        if at_once || !control.emptied_within(GRACE).unwrap_or(false) {
            let _ = control.kill();
            let _ = control.emptied_within(GRACE);
        }
        let _ = control.removed();
    }

    /// The kernel's account of it as it ended -- its `/proc/<pid>/stat`,
    /// read before it was reaped -- where it was: the processor time of it
    /// and of its own children alone.
    #[must_use]
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// What it, and every descendant it waited for, spent of the
    /// processor, as the kernel counted it when it was reaped
    /// ([`crate::process::ProcessorTime`]): none before. Its work, never
    /// the clock's, which counts every wait for a processor on a loaded
    /// machine (CONTRIBUTING §5d rule 45).
    #[must_use]
    pub fn processor(&self) -> Option<Duration> {
        self.processor
    }

    /// Whether its caller asked it to end, or ended it, before it had: an
    /// end of its caller's, not of its own.
    #[must_use]
    pub fn asked(&self) -> bool {
        self.asked
    }

    /// Whether it ran past its bound, `within` of its start: its group
    /// asked to end for it ([`Started::hold_to`]), or its end come later
    /// than that, by the time of the end, however late the look that
    /// learnt it ([`Started::ended`]) -- a close case, an end within its
    /// watcher's wait for a processor before the bound, judged past it.
    /// One its caller asked to end before its bound -- on a signal, or on
    /// another job's failure -- is left to that.
    #[must_use]
    pub fn overran(&self, within: Duration) -> bool {
        self.overran.is_some()
            || (!self.asked
                && self
                    .time_of_end
                    .is_some_and(|end| end.duration_since(self.began) > within))
    }

    /// When its group was asked to end as it ran past its bound: none
    /// where it did not.
    #[must_use]
    pub fn overran_at(&self) -> Option<Instant> {
        self.overran
    }

    /// Held to its bound, `within` of its start, without waiting -- for a
    /// supervisor that follows many programs side by side and calls it at
    /// each of its looks: once past it, its group is asked to end
    /// (`SIGTERM`), and ended (`SIGKILL`) a [`GRACE`] later where it has not
    /// ended by then. One that ended, or that its caller asked to end
    /// before its bound, is left to that.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn hold_to(&mut self, within: Duration) -> Result<(), std::io::Error> {
        match self.overran {
            None => {
                if self.due(within)? {
                    self.end();
                    self.overran = Some(Instant::now());
                }
            }
            Some(asked) => {
                if asked.elapsed() >= GRACE && !self.ended()? {
                    self.kill();
                }
            }
        }
        Ok(())
    }

    /// Whether [`Started::hold_to`] asks its group to end at this look:
    /// past its bound, `within` of its start, it has not ended, and neither
    /// its bound nor its caller asked it to end before. A supervisor asks it
    /// first where it keeps what the program was doing before the first
    /// signal changes it (the CI's `atomos_ci::stacks`).
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn due(&mut self, within: Duration) -> Result<bool, std::io::Error> {
        Ok(self.overran.is_none()
            && !self.asked
            && self.began.elapsed() >= within
            && !self.ended()?)
    }

    /// Its group asked to end, `SIGTERM` to every process in it.
    pub fn end(&mut self) {
        self.signal(Signal::TERM);
    }

    /// Its group ended at once, `SIGKILL` to every process in it -- and in
    /// its control group, where it has one, which holds what left its
    /// process group too: a `setsid(2)`, a daemon's double fork.
    pub fn kill(&mut self) {
        if let Some(control) = &self.control {
            // A group that is gone already has nothing left to end.
            let _ = control.kill();
        }
        self.signal(Signal::KILL);
    }

    /// Whether it was started in a control group of its own
    /// ([`group_of_its_own`]), which ends with it whatever of it left its
    /// process group: none once it was ended and removed.
    #[must_use]
    pub fn control_group(&self) -> Option<&Group> {
        self.control.as_ref()
    }

    fn signal(&mut self, signal: Signal) {
        if self.reaped.is_some() {
            // Its ID may be another process's by now.
            return;
        }
        self.asked |= !self.exited;
        // A group that is gone already has nothing left to end.
        let _ = kill_process_group(self.group, signal);
        if !self.exited {
            // And the program itself, where it left the group it led:
            // unreaped, its ID is its own.
            let _ = kill_process(self.group, signal);
        }
    }

    /// Waited for to its end, held to `clock`, until this process notes a
    /// signal -- then its group is asked to end, and ended a [`RELAYED`]
    /// later -- or until `stop` is set -- then a [`GRACE`] later -- and
    /// reaped: how the wait ended. Its streams, where they are the
    /// runner's, are read to their ends within the same bound.
    ///
    /// # Errors
    ///
    /// What the kernel answered a wait or a read with.
    pub fn wait(
        &mut self,
        clock: &mut dyn Clock,
        stop: Option<&Stop>,
    ) -> Result<Waited, std::io::Error> {
        self.followed(clock, stop, [None, None])
    }

    /// Waited for as [`Started::wait`] waits: how it exited.
    ///
    /// # Errors
    ///
    /// What the kernel answered a wait with; that it ran past its bound,
    /// that this process noted a signal, that `stop` was set, or that it
    /// said more than its cap, and was ended.
    pub fn finished(&mut self, clock: &mut dyn Clock, stop: Option<&Stop>) -> Result<Exit, Error> {
        let waited = self.followed(clock, stop, [None, None]);
        self.judged(waited, clock.within()).map(|(exit, _)| exit)
    }

    /// Run to its end as [`Started::wait`] waits, what it says kept: its
    /// status and its output.
    ///
    /// # Errors
    ///
    /// As [`Started::finished`].
    pub fn output(&mut self, clock: &mut dyn Clock, stop: Option<&Stop>) -> Result<Said, Error> {
        let waited = self.followed(clock, stop, [None, None]);
        self.judged(waited, clock.within())
            .map(|(exit, [output, errors])| Said {
                exit,
                output,
                errors,
            })
    }

    /// [`Started::output`], `answer` asked with all it said on its standard
    /// output so far each time it says more there: a program whose
    /// standard input its caller writes ([`Program::input_kept`]) as it
    /// reads what it asks.
    ///
    /// # Errors
    ///
    /// As [`Started::finished`].
    pub fn output_answered(
        &mut self,
        clock: &mut dyn Clock,
        stop: Option<&Stop>,
        answer: &mut dyn FnMut(&[u8]),
    ) -> Result<Said, Error> {
        let waited = self.followed(clock, stop, [Some(answer), None]);
        self.judged(waited, clock.within())
            .map(|(exit, [output, errors])| Said {
                exit,
                output,
                errors,
            })
    }

    /// [`Started::output_answered`], and `hear` told all it said on its
    /// standard error so far each time it says more there, where its errors
    /// are apart: a program whose caller follows what it says it does as it
    /// does it -- a test that acts once a program says it holds a lock.
    ///
    /// # Errors
    ///
    /// As [`Started::finished`].
    pub fn output_heard(
        &mut self,
        clock: &mut dyn Clock,
        stop: Option<&Stop>,
        answer: &mut dyn FnMut(&[u8]),
        hear: &mut dyn FnMut(&[u8]),
    ) -> Result<Said, Error> {
        let waited = self.followed(clock, stop, [Some(answer), Some(hear)]);
        self.judged(waited, clock.within())
            .map(|(exit, [output, errors])| Said {
                exit,
                output,
                errors,
            })
    }

    /// What `waited` says of this program, bounded `within`: how it exited
    /// and what it said, or why it was ended.
    fn judged(
        &mut self,
        waited: Result<Waited, std::io::Error>,
        within: Duration,
    ) -> Result<(Exit, [Vec<u8>; 2]), Error> {
        let program = self.said.clone();
        let heard = std::mem::take(&mut self.heard);
        match waited.map_err(|source| Error::Wait {
            program: program.clone(),
            source,
        })? {
            Waited::Exited(exit) => Ok((exit, heard)),
            Waited::Overran => Err(Error::Overran {
                program,
                within,
                said: heard.concat(),
            }),
            Waited::Stopped => Err(Error::Stopped { program }),
            Waited::Interrupted(signal) => Err(Error::Interrupted { program, signal }),
            Waited::Excess => Err(Error::Excess {
                program,
                cap: self.cap.unwrap_or_default(),
            }),
        }
    }

    /// How long it ran: to its end, once that is learnt
    /// ([`Started::ended`]), however late the look that learnt it; to now
    /// while it runs.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.time_of_end.map_or_else(
            || self.began.elapsed(),
            |end| end.duration_since(self.began),
        )
    }

    /// When it was asked to start: before it was, the moment its bound and
    /// the time it ran are counted from.
    #[must_use]
    pub fn began(&self) -> Instant {
        self.began
    }

    /// Its ID, which leads its group, until it is reaped: none once it is.
    #[must_use]
    pub fn id(&self) -> Option<Pid> {
        self.reaped.is_none().then_some(self.group)
    }

    /// Whether every stream of the runner's is at its end: every process
    /// that held it closed it.
    fn heard_all(&self) -> bool {
        self.streams.iter().all(Option::is_none)
    }

    /// Whether a stream carried more than its cap.
    fn excess(&self) -> bool {
        self.cap.is_some_and(|cap| {
            self.heard
                .iter()
                .any(|heard| u64::try_from(heard.len()).unwrap_or(u64::MAX) > cap)
        })
    }

    /// The one wait: on its pidfd, on its streams, on a signal this process
    /// noted and on `stop`, each poll bounded by what `clock` says is left
    /// -- until it ended and its streams are at their ends, or until one of
    /// the others ends it. Each of `told`, where given, is told its stream
    /// whole as it grows.
    fn followed(
        &mut self,
        clock: &mut dyn Clock,
        stop: Option<&Stop>,
        mut told: Told<'_>,
    ) -> Result<Waited, std::io::Error> {
        // Its stop's descriptor, and whether it is set already.
        let (stopping, mut stopped) = match stop.map(Stop::heard).transpose()? {
            Some(None) => (None, true),
            Some(Some(stopping)) => (Some(stopping), false),
            None => (None, false),
        };
        // Its own end is asked first, then a noted signal, then the stop:
        // one that ended by itself is said so, whatever came after.
        loop {
            // Asked before its end: one that said too much and ended at
            // once is refused for it, never answered with what was cut off.
            if self.excess() {
                self.ended_within(GRACE)?;
                return Ok(Waited::Excess);
            }
            if self.ended()? && self.heard_all() {
                // Past its bound by the time of its end, however late this
                // look: judged as one ended at its bound -- unless its
                // caller asked it to end before, whose end it is.
                let overran =
                    self.overran.is_some() || (!self.asked && clock.overrun_by(self.elapsed()));
                // Asked to end, or past its bound, what it started may
                // outlive it in its group: ended too, before it is reaped
                // and its group's ID is free. One that ended by itself in
                // time is left its group, unless its caller wants it whole.
                if self.asked || overran || self.leftovers == Leftovers::Ended {
                    self.kill();
                }
                let exit = self.waited()?;
                return Ok(if overran {
                    Waited::Overran
                } else {
                    Waited::Exited(exit)
                });
            }
            if let Some(signal) = noted_signal() {
                self.ended_within(RELAYED)?;
                return Ok(Waited::Interrupted(signal.as_raw()));
            }
            if stopped {
                self.ended_within(GRACE)?;
                return Ok(Waited::Stopped);
            }
            let Some(rest) = clock.rest() else {
                self.overran = Some(Instant::now());
                self.ended_within(GRACE)?;
                return Ok(Waited::Overran);
            };
            for source in self.ready(rest, stopping, true)? {
                match source {
                    // Learnt at the next turn, which asks without reaping,
                    // its end first.
                    Source::End | Source::Noted => {}
                    Source::Stop => stopped = true,
                    Source::Stream(index) => {
                        let grew = self.read(index)?;
                        if grew && let Some(Some(tell)) = told.get_mut(index) {
                            tell(&self.heard[index]);
                        }
                    }
                }
            }
        }
    }

    /// What of its pidfd, its streams, `stopping` and -- where `noted` --
    /// the noted signals is ready within `rest`: none where the rest passed
    /// first, or a signal interrupted the wait.
    fn ready(
        &self,
        rest: Duration,
        stopping: Option<BorrowedFd<'_>>,
        noted: bool,
    ) -> Result<Vec<Source>, std::io::Error> {
        let mut sources: Vec<(Source, BorrowedFd<'_>)> = Vec::new();
        if !self.exited
            && let Some(pidfd) = &self.pidfd
        {
            sources.push((Source::End, pidfd.as_fd()));
        }
        if let Some(signals) = noted_signals().filter(|_| noted) {
            sources.push((Source::Noted, signals));
        }
        if let Some(stopping) = stopping {
            sources.push((Source::Stop, stopping));
        }
        for (index, stream) in self.streams.iter().enumerate() {
            if let Some(stream) = stream {
                sources.push((Source::Stream(index), stream.as_fd()));
            }
        }
        let descriptors: Vec<BorrowedFd<'_>> =
            sources.iter().map(|(_, descriptor)| *descriptor).collect();
        // A signal this process notes wakes the wait by its descriptor,
        // never by the wait's end: one wait goes on with what is left.
        let ready = readable(&descriptors, Some(rest))?;
        Ok(sources
            .iter()
            .zip(ready)
            .filter(|(_, ready)| *ready)
            .map(|((source, _), _)| *source)
            .collect())
    }

    /// What the stream at `index` holds, read once: whether it grew. At
    /// its end -- every process that held it closed it -- it is let go.
    /// What a capped stream carries past one byte more than its cap is read
    /// and let go, so that the program is never kept waiting to write it.
    fn read(&mut self, index: usize) -> Result<bool, std::io::Error> {
        let kept = self.cap.map_or(usize::MAX, |cap| {
            usize::try_from(cap.saturating_add(1)).unwrap_or(usize::MAX)
        });
        // Read straight into what is heard, past its end, and cut back to
        // what is kept: no buffer of its own each time. A read a signal's
        // handler interrupts is restarted (`SA_RESTART`).
        let heard = &mut self.heard[index];
        let start = heard.len();
        heard.resize(start + CHUNK, 0);
        let read = self.streams[index]
            .as_mut()
            .map_or(Ok(0), |stream| stream.read(&mut heard[start..]));
        let room = kept.saturating_sub(start).min(*read.as_ref().unwrap_or(&0));
        heard.truncate(start + room);
        if read? == 0 {
            self.streams[index] = None;
            return Ok(false);
        }
        Ok(room > 0)
    }

    /// Its group asked to end, and ended `grace` later where it has not --
    /// its streams read on meanwhile, so that it is never kept from ending
    /// by a pipe nobody empties --; what is left of its group ended as it
    /// ended; reaped.
    pub(super) fn ended_within(&mut self, grace: Duration) -> Result<Exit, std::io::Error> {
        self.end();
        let mut clock = Deadline::within(grace);
        while !self.ended()? {
            let Some(rest) = clock.rest() else {
                break;
            };
            // Not the noted signals: a signal that ended the wait leaves
            // their descriptor readable for good.
            for source in self.ready(rest, None, false)? {
                if let Source::Stream(index) = source {
                    self.read(index)?;
                }
            }
        }
        // What it started may outlive it in its group: ended too, before
        // it is reaped and its group's ID is free.
        self.kill();
        self.waited()
    }
}

/// What the name of a program's control group of its own begins with
/// ([`group_of_its_own`]), the rest the kernel's randomness.
const GROUP_PREFIX: &str = "atomos-program-";

/// A control group of a program's own, made beneath the group this process
/// is in, and its `cgroup.procs` open to write -- where the kernel lets
/// this process make one and move a process into it (cgroup-v2.rst,
/// "Delegation"): systemd's delegation of a unit's or a scope's group to
/// its user, or a group of root's to root. None where it does not -- a
/// person's login shell, whose session's scope is root's --: the program
/// is then held by its process group alone, which a `setsid(2)` or a
/// double fork leaves.
pub(super) fn group_of_its_own(hierarchy: &Hierarchy) -> Option<(Group, OwnedFd)> {
    let own = hierarchy.own_group().ok()?;
    // A process is moved only by one that may write the `cgroup.procs` of
    // the group above both its old and its new one: this process's own.
    writable(&own.path().join("cgroup.procs"))?;
    let name = crate::temporary::random_name(GROUP_PREFIX).ok()?;
    let group = own.made(name.to_str()?).ok()?;
    let Some(procs) = writable(&group.path().join("cgroup.procs")) else {
        let _ = group.removed();
        return None;
    };
    Some((group, procs))
}

/// The file at `path` opened to write, never made; none where it cannot be.
fn writable(path: &std::path::Path) -> Option<OwnedFd> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .ok()
        .map(OwnedFd::from)
}

/// `bytes` written to `input` by a thread of its own, which ends once the
/// program has read them or can no longer: a program that reads late never
/// holds its caller, and one that stops reading early says why itself.
fn given(mut input: ChildStdin, bytes: Vec<u8>) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .name("supervision-input".to_owned())
        .spawn(move || {
            use std::io::Write as _;
            let _ = input.write_all(&bytes);
        })
        .map(drop)
}

/// A thread that waits, blocked in the kernel, for the end of the program
/// `pid` (`waitid(2)` with `WNOWAIT`, which leaves it unreaped), and takes
/// the clock as soon as it runs once the kernel woke it.
///
/// # Errors
///
/// Why the thread could not be made: the processes and threads the
/// machine allows are all taken, or the memory for its stack is not there.
pub(super) fn watcher(pid: Pid) -> Result<Watcher, std::io::Error> {
    std::thread::Builder::new()
        .name("supervision-end".to_owned())
        .spawn(move || {
            waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            )
            .map(|_| Instant::now())
        })
}

/// No pidfd where the process is gone already ([`Errno::SRCH`]); any other
/// refusal of `pidfd_open(2)` as the start's error.
fn unless_gone(refused: Errno) -> Result<Option<OwnedFd>, std::io::Error> {
    (refused == Errno::SRCH)
        .then_some(None)
        .ok_or_else(|| refused.into())
}

/// Which of `descriptors` have something to read -- or their writer gone,
/// or their process ended -- once one has, or `within` has passed (never,
/// for `None`): `poll(2)` through the one wrapper ([`crate::event`]), which
/// a signal never ends sooner.
///
/// # Errors
///
/// What the kernel answered.
pub(super) fn readable(
    descriptors: &[BorrowedFd<'_>],
    within: Option<Duration>,
) -> Result<Vec<bool>, Errno> {
    let mut asked: Vec<PollFd<'_>> = descriptors
        .iter()
        .map(|descriptor| PollFd::new(*descriptor, libc::POLLIN))
        .collect();
    poll(&mut asked, |passed| {
        within.map(|within| left_of(within, passed))
    })?;
    Ok(asked.iter().map(|asked| asked.revents() != 0).collect())
}
