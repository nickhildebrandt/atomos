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

use std::convert::Infallible;
use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::{
    FileChange, FileWatch, Generic, LoopHandle, PostAction, RegistrationToken, TimeoutAction,
    Timer, TimerClock,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority, Said};
use atomos_serving::Service;
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_status::Timestamp;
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

/// Why the agent cannot serve.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A descriptor could not be had a second time, for the loop to wait
    /// on.
    #[error("a descriptor could not be had a second time for the loop to wait on")]
    Duplicated(#[source] io::Error),
    /// The serving loop failed.
    #[error("the socket and its connections could not be waited for")]
    Loop(#[from] atomos_serving::Error),
}

/// What the agent waits for of the kernel's beside its socket, its
/// connections, the time service's record and the loop's timer of the boot
/// clock, each a source of the one serving loop, `atomos_serving::Service`
/// (the coordinator's ruling of 2026-12-28): where systemd's word to stop
/// is no signal of the loop's, the descriptor it is said on.
#[derive(Debug)]
pub struct Kernel {
    /// Readable once the word to stop is said, where it is not a signal.
    stop: Option<OwnedFd>,
}

impl Kernel {
    /// systemd's word to stop as the loop's signal, `SIGTERM` ([`serve`]'s
    /// `stop_on`).
    #[must_use]
    pub fn open() -> Self {
        Self { stop: None }
    }

    /// The word to stop said on `stop`, readable once it is said, rather
    /// than as a signal: the agent run in a thread beside others, which no
    /// signal of the process's reaches alone.
    #[must_use]
    pub fn over(stop: OwnedFd) -> Self {
        Self { stop: Some(stop) }
    }
}

/// The clock the agent reads the moment by.
pub trait Clock {
    /// Now.
    fn now(&self) -> Timestamp;
}

/// The system's clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// What the agent watches of the time service's record, so that a record
/// written is judged at once rather than at the next round -- at boot, the
/// first record the synchroniser writes: the record's directory, or, until
/// the time service has made it, the directory it is made in -- by the one
/// watch of the file system, `atomos_event_loop::FileWatch` (decision 0149
/// as amended 2026-12-27), which tells the loop's data
/// ([`Agent::recorded`]).
#[derive(Debug)]
struct Recorded {
    /// Its source in the loop.
    token: RegistrationToken,
}

impl Recorded {
    /// `record`'s directory watched, a source of `handle`'s loop: told a
    /// record written, renamed into it or out of it, or taken away, and the
    /// directory's own end -- and, where it is not there, the directory
    /// above it, told the record's directory made there or moved in. Each
    /// such change tells the agent ([`Agent::recorded`]); a write still
    /// under way waits for its close. Where it cannot be watched, said,
    /// and the record read each round alone.
    fn watched(
        record: &Path,
        handle: &LoopHandle<Agent>,
        journal: &mut dyn Journal,
    ) -> Option<Self> {
        let directory = record.parent().unwrap_or(record);
        let inserted = match FileWatch::directory(directory) {
            Ok(watch) => handle.insert_source(watch, |change, agent: &mut Agent| {
                agent.recorded |= !matches!(
                    change,
                    FileChange::Changed(_) | FileChange::MetadataChanged(_)
                );
            }),
            Err(atomos_event_loop::Error::Kernel {
                errno: Errno::NOENT,
                ..
            }) => {
                let made = directory.file_name().map(OsStr::to_os_string);
                FileWatch::directory(directory.parent().unwrap_or(directory)).and_then(|watch| {
                    handle.insert_source(watch, move |change, agent: &mut Agent| {
                        agent.recorded |= match &change {
                            FileChange::Created(name) | FileChange::Moved { to: name, .. } => {
                                made.as_ref() == Some(name)
                            }
                            FileChange::Lost | FileChange::Ended => true,
                            _ => false,
                        };
                    })
                })
            }
            Err(refused) => Err(refused),
        };
        match inserted {
            Ok(token) => Some(Self { token }),
            Err(error) => {
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "the time service's record cannot be watched, and is read each round \
                         alone: {}",
                        said(&error)
                    ),
                );
                None
            }
        }
    }
}

/// What the loop's sources hand the agent between two rounds.
#[derive(Debug, Default)]
struct Agent {
    /// The socket's connections.
    server: Server,
    /// The connections the socket's accepting took since the last round.
    accepted: Vec<UnixStream>,
    /// What the socket's accepting said since the last round.
    said: Vec<Said>,
    /// What ended the run, where it cannot go on.
    failed: Option<Error>,
    /// Whether the watch of the time service's record ([`Recorded`]) told
    /// a change since the last round.
    recorded: bool,
    /// The loop's timer of the boot clock that wakes it for the next
    /// round, while one is set.
    waking: Option<RegistrationToken>,
}

impl Agent {
    /// The loop's timer of the boot clock set to ring once `longest` has
    /// passed, in place of the one set before: none for nought -- a wait of
    /// nought is a look at what is ready. The boot clock counts the time
    /// the machine was suspended, which a wait's own timeout does not.
    ///
    /// # Errors
    ///
    /// The loop's, where the timer before cannot leave it or this one
    /// cannot be put into it.
    fn wake(
        &mut self,
        longest: Duration,
        handle: &LoopHandle<Self>,
    ) -> Result<(), atomos_event_loop::Error> {
        if let Some(token) = self.waking.take() {
            handle.remove(token)?;
        }
        if longest.is_zero() {
            return Ok(());
        }
        let timer = Timer::on(TimerClock::Boottime, longest);
        // It only wakes the loop: the round after it reads what is due.
        let token = handle.insert_source(timer, |_, agent: &mut Self| {
            agent.waking = None;
            TimeoutAction::Drop
        })?;
        self.waking = Some(token);
        Ok(())
    }
}

/// The agent's status service run until it is asked to stop or cannot go
/// on: the stop signals of `stop_on` blocked first -- `SIGTERM`, systemd's
/// word to stop, where the kernel does not say it on a descriptor of its
/// own --, `socket` -- what systemd handed it -- taken, the machine at
/// `places` evaluated and `supervisor` told it is ready; then each call
/// answered, the machine evaluated again every [`ROUND`] on the boot clock,
/// at root's check and as soon as the time service's record changes, and
/// `supervisor` told it is alive at each half of its watchdog's time, where
/// it watches, and that it stops -- all on the one serving loop,
/// `atomos_serving::Service`. The exit status: 0 once systemd asked it to
/// stop, said; 1 where it cannot wait, or `socket` is no listening Unix
/// stream socket.
pub fn serve(
    places: &Places,
    socket: Result<OwnedFd, io::Error>,
    supervisor: &mut dyn Supervisor,
    kernel: &Kernel,
    clock: &dyn Clock,
    journal: &mut dyn Journal,
    stop_on: &[Signal],
) -> u8 {
    // The stop signals blocked first, while the program runs its one
    // thread: one that comes while the machine is read waits for the loop.
    let serving = Service::new(stop_on);
    let handed = socket
        .map_err(|error| {
            format!(
                "systemd's socket could not be taken from the standard input: {}",
                said(&error)
            )
        })
        .and_then(|socket| {
            server::handed(socket).map_err(|refused| {
                format!(
                    "systemd's socket was not handed as the standard input: {}",
                    said(&refused)
                )
            })
        });
    let listener = match handed {
        Ok(listener) => listener,
        Err(why) => {
            say(journal, Priority::Error, why);
            return 1;
        }
    };
    let served = serving.map_err(Error::Loop).and_then(|serving| {
        served(
            places, serving, listener, kernel, supervisor, clock, journal,
        )
    });
    match served {
        Ok(()) => {
            say(journal, Priority::Info, "systemd asked it to stop");
            0
        }
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            1
        }
    }
}

/// The machine at `places` served on `serving`, its loop: `listener`'s
/// connections accepted by the loop's one accepting path, and each a
/// source of it, beside the loop's timer of the boot clock, `kernel`'s word
/// to stop and the time service's record, until a stop signal or the word
/// to stop comes.
///
/// # Errors
///
/// [`Error`], where a source cannot be put into the loop or the loop fails.
fn served(
    places: &Places,
    mut serving: Service<Agent>,
    listener: UnixListener,
    kernel: &Kernel,
    supervisor: &mut dyn Supervisor,
    clock: &dyn Clock,
    journal: &mut dyn Journal,
) -> Result<(), Error> {
    let handle = serving.handle();
    // A failure to accept -- a process out of descriptors -- pauses the
    // socket for the one backoff's time, said at each doubling, and never
    // turns the loop without a wait; a connection ended frees it at once.
    let accepting = Accepting::new(listener, SOCKET);
    let closing = accepting.closing();
    let accept = handle
        .insert_source(accepting, |accepted, agent: &mut Agent| match accepted {
            Accepted::Connection(stream) => agent.accepted.push(stream),
            Accepted::Resumed(said)
            | Accepted::Shut(said)
            | Accepted::Refused {
                said: Some(said), ..
            } => agent.said.push(said),
            Accepted::Refused { said: None, .. } => {}
        })
        .map_err(atomos_serving::Error::from)?;
    let stop = serving.stop();
    if let Some(told) = &kernel.stop {
        let told = told.try_clone().map_err(Error::Duplicated)?;
        let stopping = stop.clone();
        handle
            .insert_source(Generic::new(told), move |_, _: &mut Agent| {
                stopping.stop();
                Ok::<_, Infallible>(PostAction::Remove)
            })
            .map_err(atomos_serving::Error::from)?;
    }
    let mut agent = Agent::default();
    let mut recorded = Recorded::watched(&places.time, &handle, journal);
    let mut evaluator = Evaluator::new();
    let mut status = evaluator.evaluate(&readings::read(places), clock.now(), journal);
    // The run ends by a stop signal, the word to stop said on its
    // descriptor, or a failure, which is said.
    serving.serve(&mut agent, supervisor, |agent| {
        // The record written since the last look, and its directory
        // watched anew: one the time service made since, or took away and
        // made again, is watched as it is now. Watched anew before it is
        // read, so that no record written between is missed.
        let written = std::mem::take(&mut agent.recorded);
        if written && let Some(old) = recorded.take() {
            let _ = handle.remove(old.token);
            recorded = Recorded::watched(&places.time, &handle, journal);
        }
        // The connections taken at `now`, each a source of the loop.
        let now = clock.now();
        for stream in std::mem::take(&mut agent.accepted) {
            if let Some((id, conversation)) = agent.server.admit(stream, now) {
                let inserted = handle.insert_source(conversation, move |_, agent: &mut Agent| {
                    agent.server.turn(id)
                });
                match inserted {
                    Ok(token) => agent.server.watched_by(id, token),
                    Err(error) => agent.failed = Some(Error::Loop(error.into())),
                }
            }
        }
        // A record written, or a round due, is evaluated before the calls
        // that came are answered; root's check that came, after.
        let due = now.duration_since(status.at).unsigned_abs() >= ROUND;
        if written || due {
            status = evaluated(&mut evaluator, &mut agent.server, places, clock, journal);
        }
        if agent.server.serve(&status, now) {
            status = evaluated(&mut evaluator, &mut agent.server, places, clock, journal);
        }
        agent.server.flush();
        for (priority, message, line) in agent.said.drain(..) {
            journal.say(priority, message, line);
        }
        // The sources of the connections that ended leave the loop, and a
        // socket paused for want of a descriptor is watched again at once.
        let registrations = agent.server.registrations();
        let freed = !registrations.left.is_empty() && closing.closed();
        let removed = (registrations.left.into_iter()).try_for_each(|token| handle.remove(token));
        let updated = (registrations.changed.into_iter())
            .chain(freed.then_some(accept))
            .try_for_each(|token| handle.update(token));
        // The next round, or sooner the moment a check waiting is due, on
        // the loop's timer of the boot clock, set anew by every round; at
        // once where a call waits.
        let since = clock.now().duration_since(status.at).unsigned_abs();
        let mut next = agent
            .server
            .quiet_until(clock.now(), ROUND.saturating_sub(since));
        if agent.server.checking() {
            next = next.min(server::CHECKED.saturating_sub(since));
        }
        let at_once = agent.server.ready() || next.is_zero();
        let set = agent.wake(if at_once { Duration::ZERO } else { next }, &handle);
        let refused = removed
            .and(updated)
            .and(set)
            .map_err(|error| Error::Loop(error.into()));
        agent.failed = (agent.failed.take()).or(refused.err());
        if agent.failed.is_some() {
            stop.stop();
        }
        at_once.then_some(Duration::ZERO)
    })?;
    if let Some(error) = agent.failed.take() {
        return Err(error);
    }
    for (priority, note) in agent.server.notes() {
        say(journal, priority, note);
    }
    Ok(())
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
