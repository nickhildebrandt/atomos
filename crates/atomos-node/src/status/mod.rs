// SPDX-License-Identifier: Apache-2.0

//! `atomos-node serve-status`: the machine's status evaluated once, on the
//! machine, and served read-only on `/run/atomos-node/de.ts13.atomos.Status`
//! (decision 0302; roadmap M17.45, M17.14's socket).
//!
//! - [`readings`]: what is read, each by its one reader.
//! - [`evaluator`]: each reading judged by its runtime catalogue entry's
//!   evaluator into the status model's item, and the open findings, raised
//!   and cleared in the journal.
//! - [`interface`]: the Varlink interface `de.ts13.atomos.Status`, every
//!   call read into a typed request.
//! - [`tier`]: who sees what, by the uid the kernel names.
//! - [`server`]: the socket, its connections and their bounds.
//!
//! The agent holds no capability, runs no command and listens on no
//! network (Q-497): systemd binds the socket and hands it over, and every
//! source here is one an account of the agent's own may read. What only
//! root may read reaches it as a record a root oneshot wrote (M7.19), each
//! with the item that reads it.
//!
//! It evaluates every [`ROUND`], at root's check and as soon as the time
//! service's record is written; between, every call is answered from the
//! last evaluation. A power supply's change waits for the next round: the
//! kernel announces it only in the host's network namespace, which the
//! agent, on no network and with Unix sockets alone, never joins.
//!
//! Root's `Check` evaluates anew what the agent reads; it starts nothing.
//! Starting what is due of the root oneshots and the claims runner over
//! systemd's D-Bus, and waiting for them with a bound before `Check` is
//! asked, is `run0 atomos status --check`'s (roadmap M17.53): no right is
//! added anywhere.

pub mod evaluator;
pub mod interface;
pub mod readings;
pub mod server;
pub mod tier;

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_status::Timestamp;
use atomos_syscall::event::PollFd;
use atomos_syscall::event::PollFlags;
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::program::say;
use evaluator::Evaluator;
use readings::Places;
use server::Server;

/// Where the interface is answered: the socket systemd listens on and
/// hands the agent, every user's to connect to (decision 0302).
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-node", "Status");

/// How often the machine is evaluated without a call asking it: every
/// minute, as its metrics are read.
pub const ROUND: Duration = Duration::from_mins(1);

/// What ended a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Woken {
    /// A time passed, or a descriptor watched is ready.
    Otherwise,
    /// systemd asked the agent to stop.
    Stop,
}

/// Why the agent cannot wait.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// systemd's word to stop could not be listened for.
    #[error("systemd's word to stop could not be listened for")]
    Stop(#[source] Errno),
    /// The boot clock's timer could not be made.
    #[error("a timer of the boot clock could not be made")]
    Timer(#[source] Errno),
    /// The descriptors could not be waited for.
    #[error("the socket and its connections could not be waited for")]
    Wait(#[source] Errno),
}

/// How the agent waits: for systemd's word to stop, for what its socket's
/// connections send, or for time to pass.
pub trait Waiting {
    /// Waits until systemd asks the agent to stop, one of `watched` is
    /// ready, or `longest` has passed; says which. A stop asked comes
    /// first.
    ///
    /// # Errors
    ///
    /// [`Error`], where it cannot wait.
    fn wait(
        &mut self,
        watched: &[(BorrowedFd<'_>, PollFlags)],
        longest: Duration,
    ) -> Result<Woken, Error>;
}

/// systemd's word to stop and a timer of the boot clock, which counts the
/// time the machine was suspended, as `poll(2)`'s own timeout does not.
/// atomos-power's service waits the same way; the one serving loop,
/// `atomos_serving::Service`, takes both where it is beneath (the
/// coordinator's ruling of 2026-12-28).
#[derive(Debug)]
pub struct Kernel {
    /// Readable once systemd asked the agent to stop.
    stop: OwnedFd,
    /// What a wait for a time waits on.
    timer: OwnedFd,
}

impl Kernel {
    /// Listening for systemd's `SIGTERM`, blocked in the calling thread and
    /// every thread it starts after, and read from a signal descriptor
    /// (signalfd(2)), so that no handler runs and no call is interrupted.
    /// The program calls it first, before it starts a thread.
    ///
    /// # Errors
    ///
    /// [`Error::Stop`], the signal; [`Error::Timer`], the timer.
    pub fn open() -> Result<Self, Error> {
        let terminate = SignalSet::empty().with(Signal::TERM).map_err(Error::Stop)?;
        signal::pthread_sigmask(Masking::Block, terminate).map_err(Error::Stop)?;
        let flags = SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC;
        Self::over(signal::signalfd(terminate, flags).map_err(Error::Stop)?)
    }

    /// The word to stop on `stop`, readable once it is said.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`], where the kernel makes no timer.
    pub fn over(stop: OwnedFd) -> Result<Self, Error> {
        let timer = atomos_syscall::time::timerfd_create(
            TimerfdClockId::Boottime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(Error::Timer)?;
        Ok(Self { stop, timer })
    }
}

impl Waiting for Kernel {
    fn wait(
        &mut self,
        watched: &[(BorrowedFd<'_>, PollFlags)],
        longest: Duration,
    ) -> Result<Woken, Error> {
        // A wait of nought is a look, and no timer: a timer set to nought
        // is disarmed. Setting it clears what it counted before.
        let nought = Timespec::from(Duration::ZERO);
        let (timeout, until) = if longest.is_zero() {
            (Some(nought), nought)
        } else {
            (None, Timespec::from(longest))
        };
        atomos_syscall::time::timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::empty(),
            &Itimerspec {
                it_interval: nought,
                it_value: until,
            },
        )
        .map_err(Error::Wait)?;
        let mut asked: Vec<PollFd<'_>> = Vec::with_capacity(watched.len() + 2);
        asked.push(PollFd::new(&self.stop, PollFlags::IN));
        asked.push(PollFd::new(&self.timer, PollFlags::IN));
        asked.extend(
            watched
                .iter()
                .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
        );
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut asked, timeout.as_ref())
        })
        .map_err(Error::Wait)?;
        if asked[0].revents().is_empty() {
            Ok(Woken::Otherwise)
        } else {
            Ok(Woken::Stop)
        }
    }
}

/// The clocks the agent reads: the moment, and the boot clock its
/// watchdog is told by.
pub trait Clock {
    /// Now.
    fn now(&self) -> Timestamp;
    /// The time since the boot, the time suspended counted.
    fn boot(&self) -> Duration;
}

/// The system's clocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }

    fn boot(&self) -> Duration {
        // The kernel always keeps it; where it said none, the boot's first
        // moment, which makes no beat due.
        atomos_syscall::time::clock_gettime(ClockId::Boottime).map_or(Duration::ZERO, |now| {
            Duration::new(
                u64::try_from(now.tv_sec).unwrap_or(0),
                u32::try_from(now.tv_nsec).unwrap_or(0),
            )
        })
    }
}

/// What the agent watches of the time service's record, so that a record
/// written is judged at once rather than at the next round -- at boot, the
/// first record the synchroniser writes: the record's directory, or, until
/// the time service has made it, the directory it is made in.
#[derive(Debug)]
struct Recorded(OwnedFd);

impl Recorded {
    /// `record`'s directory watched for a record written, renamed into it
    /// or taken away -- and, as every watch is, for its own end, which the
    /// kernel tells whatever was asked; where it is not there, the
    /// directory above it for its making.
    fn of(record: &Path) -> Result<Self, Errno> {
        let inotify = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        let directory = record.parent().unwrap_or(record);
        let written = WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVED_TO
            | WatchFlags::MOVED_FROM
            | WatchFlags::CREATE
            | WatchFlags::DELETE;
        match inotify::add_watch(&inotify, directory, written) {
            Ok(_) => {}
            Err(Errno::NOENT) => {
                let above = directory.parent().unwrap_or(directory);
                inotify::add_watch(&inotify, above, WatchFlags::CREATE | WatchFlags::MOVED_TO)?;
            }
            Err(refused) => return Err(refused),
        }
        Ok(Self(inotify))
    }

    /// Whether anything was told since the last look: every event read,
    /// and passed over -- which of them it was, the record read again says.
    fn told(&self) -> bool {
        let mut events = [0_u8; 4096];
        let mut told = false;
        while atomos_syscall::io::read(&self.0, &mut events).is_ok_and(|read| read > 0) {
            told = true;
        }
        told
    }
}

/// The agent's status service run until it is asked to stop or cannot go
/// on: `socket` -- what systemd handed it -- taken, the machine at
/// `places` evaluated and `supervisor` told it is ready; then each call
/// answered, the machine evaluated again every [`ROUND`], at root's check
/// and as soon as the time service's record changes, and `supervisor` told
/// it is alive once half its watchdog's time has passed on the boot clock
/// since it last told it, where it watches -- never more often, however
/// many calls keep it from waiting. The exit status: 0 once systemd asked
/// it to stop, said; 1 where it cannot wait, or `socket` is no listening
/// Unix stream socket.
pub fn serve(
    places: &Places,
    socket: Result<OwnedFd, io::Error>,
    supervisor: &mut dyn Supervisor,
    waiting: Result<impl Waiting, Error>,
    clock: &dyn Clock,
    journal: &mut dyn Journal,
) -> u8 {
    let mut waiting = match waiting {
        Ok(waiting) => waiting,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    let handed = socket
        .map_err(|error| {
            format!(
                "systemd's socket could not be taken from the standard input: {}",
                said(&error)
            )
        })
        .and_then(|socket| {
            Server::handed(socket).map_err(|refused| {
                format!(
                    "systemd's socket was not handed as the standard input: {}",
                    said(&refused)
                )
            })
        });
    let mut server = match handed {
        Ok(server) => server,
        Err(why) => {
            say(journal, Priority::Error, why);
            return 1;
        }
    };
    let mut recorded = match Recorded::of(&places.time) {
        Ok(recorded) => Some(recorded),
        Err(refused) => {
            say(
                journal,
                Priority::Warning,
                format!(
                    "the time service's record cannot be watched, and is read each round \
                     alone: {}",
                    said(&refused)
                ),
            );
            None
        }
    };
    let mut evaluator = Evaluator::new();
    let mut status = evaluator.evaluate(&readings::read(places), clock.now(), journal);
    supervisor.tell("READY=1");
    let beat = supervisor.watchdog().map(|watchdog| watchdog / 2);
    let mut beaten = clock.boot();
    loop {
        // The record written since the last look, and its directory watched
        // anew: one the time service made since, or took away and made
        // again, is watched as it is now. Watched anew before it is read,
        // so that no record written between is missed.
        let written = recorded.as_ref().is_some_and(Recorded::told);
        if written && let Ok(again) = Recorded::of(&places.time) {
            recorded = Some(again);
        }
        // A record written, or a round due, is evaluated before the calls
        // that came are answered; root's check that came, after.
        let now = clock.now();
        let due = now.duration_since(status.at).unsigned_abs() >= ROUND;
        if written || due {
            status = evaluated(&mut evaluator, &mut server, places, clock, journal);
        }
        if server.serve(&status, now) {
            status = evaluated(&mut evaluator, &mut server, places, clock, journal);
        }
        server.flush();
        let since_beaten = clock.boot().saturating_sub(beaten);
        if let Some(beat) = beat
            && since_beaten >= beat
        {
            supervisor.tell("WATCHDOG=1");
            beaten = clock.boot();
        }
        // The next round, or sooner the moment a check waiting is due, a
        // quiet connection is to be ended, or the watchdog's next beat.
        let since = clock.now().duration_since(status.at).unsigned_abs();
        let mut next = server.quiet_until(clock.now(), ROUND.saturating_sub(since));
        if server.checking() {
            next = next.min(server::CHECKED.saturating_sub(since));
        }
        if let Some(beat) = beat {
            next = next.min(beat.saturating_sub(clock.boot().saturating_sub(beaten)));
        }
        let longest = if server.ready() { Duration::ZERO } else { next };
        let mut watched = server.watched();
        if let Some(recorded) = &recorded {
            watched.push((recorded.0.as_fd(), PollFlags::IN));
        }
        match waiting.wait(&watched, longest) {
            Ok(Woken::Stop) => {
                drop(watched);
                for (priority, note) in server.notes() {
                    say(journal, priority, note);
                }
                supervisor.tell("STOPPING=1");
                say(journal, Priority::Info, "systemd asked it to stop");
                return 0;
            }
            Ok(Woken::Otherwise) => {}
            Err(error) => {
                say(journal, Priority::Error, said(&error));
                return 1;
            }
        }
    }
}

/// The machine at `places` evaluated anew at `clock`'s now, told to
/// `server`'s callers, and what the socket made the agent say since the
/// last said -- at each evaluation alone, so that no caller's connections
/// make it say more than its bound a round.
fn evaluated(
    evaluator: &mut Evaluator,
    server: &mut Server,
    places: &Places,
    clock: &dyn Clock,
    journal: &mut dyn Journal,
) -> atomos_status::Status {
    let status = evaluator.evaluate(&readings::read(places), clock.now(), journal);
    server.evaluated(&status);
    for (priority, note) in server.notes() {
        say(journal, priority, note);
    }
    status
}
