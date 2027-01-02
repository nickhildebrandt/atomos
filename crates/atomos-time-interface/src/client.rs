// SPDX-License-Identifier: Apache-2.0

//! The one client of the interface: the synchronisation asked
//! ([`Client::status`]) and followed ([`Client::watch`], [`Watching`]),
//! each wait bounded by a deadline its caller names; and the waits for a
//! synchronised clock that every waiter makes: bounded ([`wait`]), and
//! for as long as it takes ([`synchronised`]).
//!
//! **A service started again is followed.** Its socket is systemd's and
//! outlives the process (socket activation): a watch whose connection the
//! service ended after answering it is made again on a new connection,
//! which systemd holds until the service started anew answers. A
//! connection ended before any answer is a service that does not answer,
//! and no new one is made for it: a service that fails at its start is
//! never asked in a loop.
//!
//! **A service that does not answer is an error of its own.** Every wait
//! has its deadline: a call sent and a first answer had within the bound
//! the caller names -- [`ANSWERED_WITHIN`] for the programs of the machine
//! -- or [`Error::Unanswered`], never a clock set and never a wait without
//! an end. A wait for the clock that is to last as long as the clock takes
//! ([`synchronised`]) is made of bounded steps: each connection's first
//! answer within its bound, each later read within [`READ_AGAIN_AFTER`],
//! after which the service is watched again on a new connection and must
//! answer again in time.
//!
//! **A socket gone away is waited for, by its directory's events.** A wait
//! whose service's socket is not there, or refuses -- its unit not started
//! or stopped, which leaves its file (systemd.socket(5), `RemoveOnStop=`)
//! -- waits for the socket's directory to change (atomos-event-loop's
//! `FileWatch`, the one watch of the file system) and asks
//! again. The bounded wait ([`wait`]) waits so until its time is up, as it
//! waits for the clock, and a socket still away then is its failure, never
//! a clock set. The wait with no bound ([`synchronised`]) says so once
//! ([`Presence::Away`]) and once that it is back ([`Presence::Back`]): it
//! does not end, so that nothing starts it again and again while the
//! socket is away.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, FileChange, FileWatch, RegistrationToken};
use atomos_json::Map;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::Error as Carried;
use atomos_varlink::message::Call;

use crate::wire::{LONGEST, Malformed};
use crate::{STATUS, Standing, Synchronisation, WATCH};

/// How long a program of the machine gives the time service to answer --
/// its call sent and its first answer had: ten seconds. The service
/// answers from what it holds, at once; socket activation starts it at the
/// first connection, which it then answers once it has started, as a
/// process of its own does within a second. A service that has not
/// answered by then does not answer ([`Error::Unanswered`]).
pub const ANSWERED_WITHIN: Duration = Duration::from_secs(10);

atomos_error::error! {
    /// Why the time service said no synchronisation.
    #[derive(Debug)]
    pub enum Error {
        /// The connection failed, or no answer came in time.
        #[error(transparent)]
        Carried(#[from] Carried),
        /// The service answered with an error.
        #[error("the time service answered {error}")]
        Failed {
            /// The error, by its name.
            error: String,
        },
        /// The service answered with what is no synchronisation.
        #[error("the time service's answer is no synchronisation")]
        Malformed(#[from] Malformed),
        /// The service ended a watch with a last reply.
        #[error("the time service ended the watch")]
        Ended,
        /// Its socket gone away, the directory it is in could not be watched
        /// for its return.
        #[error("the time service's socket could not be waited for")]
        Unwatched(#[source] atomos_event_loop::Error),
        /// The service took the call and gave no answer in time: a service
        /// that does not answer, which is no clock.
        #[error("the time service gave no answer within {} s", within.as_secs())]
        Unanswered {
            /// How long its answer was waited for.
            within: Duration,
        },
    }
}

impl Error {
    /// Whether no answer came in time, the connection standing.
    #[must_use]
    pub const fn timed_out(&self) -> bool {
        matches!(self, Self::Carried(Carried::TimedOut(_)))
    }

    /// Whether the service's socket is away: not there, or refusing every
    /// connection -- its unit stopped, which leaves the file.
    const fn away(&self) -> bool {
        matches!(
            self,
            Self::Carried(Carried::Socket(Errno::NOENT | Errno::CONNREFUSED))
        )
    }

    /// Whether the service ended the connection -- between replies or
    /// within one, as it does to a watcher too far behind -- or the watch.
    const fn ended(&self) -> bool {
        matches!(
            self,
            Self::Carried(Carried::Ended | Carried::EndedInMessage | Carried::Socket(_))
                | Self::Ended
        )
    }
}

/// A client of the time service.
#[derive(Debug)]
pub struct Client {
    varlink: atomos_varlink::client::Client,
}

impl Client {
    /// A client of the service at `path` -- [`crate::SOCKET`] on the
    /// machine -- connected within [`ANSWERED_WITHIN`] at most: a service
    /// whose queue of connections stays full that long is one that does
    /// not answer, never one that is waited for without end.
    ///
    /// # Errors
    ///
    /// [`Error::Carried`], where it cannot be connected to, or not within
    /// that bound.
    pub fn connect(path: &Path) -> Result<Self, Error> {
        Ok(Self {
            varlink: atomos_varlink::client::Client::connect(path, LONGEST, ANSWERED_WITHIN)?,
        })
    }

    /// The synchronisation now, its call and its answer each `within` at
    /// most.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub fn status(&mut self, within: Duration) -> Result<Synchronisation, Error> {
        let answer = self
            .varlink
            .call(&Call::new(STATUS, Map::new()), Vec::new(), within)?;
        read(&answer.reply)
    }

    /// The synchronisation followed: `Watch` called with more, sent
    /// `within` at most. Its answers are [`Watching::next`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::Carried`], where the call could not be sent.
    pub fn watch(mut self, within: Duration) -> Result<Watching, Error> {
        let mut call = Call::new(WATCH, Map::new());
        call.more = true;
        self.varlink.send(&call, Vec::new(), within)?;
        Ok(Watching {
            varlink: self.varlink,
        })
    }
}

/// A synchronisation followed.
#[derive(Debug)]
pub struct Watching {
    varlink: atomos_varlink::client::Client,
}

impl Watching {
    /// The next synchronisation the service says, `within` at most: the
    /// one now first, then each change of it.
    ///
    /// # Errors
    ///
    /// [`Error`]; [`Error::timed_out`] says that none came in time, and
    /// the watch stands.
    pub fn next(&mut self, within: Duration) -> Result<Synchronisation, Error> {
        let reply = self.varlink.receive(within)?.reply;
        let said = read(&reply)?;
        if reply.continues {
            Ok(said)
        } else {
            Err(Error::Ended)
        }
    }
}

/// The synchronisation `reply` carries, or the error it says.
fn read(reply: &atomos_varlink::message::Reply) -> Result<Synchronisation, Error> {
    if let Some(error) = &reply.error {
        return Err(Error::Failed {
            error: error.clone(),
        });
    }
    Ok(Synchronisation::replied(&reply.parameters)?)
}

/// What a wait for a synchronised clock came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waited {
    /// The clock is synchronised, as the service said last.
    Synchronised(Synchronisation),
    /// Nothing this machine reaches can set it, as the service said last,
    /// and why.
    Unsettable {
        /// Why, as the service said it.
        reason: String,
    },
    /// The time ran out with neither said: what the service said last --
    /// it answered, as a wait that ends so always was; one that did not
    /// answer is a failure ([`Error::Unanswered`]).
    NotYet(Synchronisation),
}

/// The clock waited for at `path` -- [`crate::SOCKET`] on the machine --
/// until the service says it is synchronised, or that nothing can set it,
/// or `within` is up; the first answer waited for `answered_within` at
/// least, so that a wait of no time at all is told how the clock stands
/// now. A watch the service ended after answering is made again on a new
/// connection, its answers waited for while time is left -- each time,
/// where the Settings' follower of the interface (`feeds::TimeWatch` of
/// `atomos-system-settings`) watches again at once only once in a row,
/// until a watch brings a change; one rule that both drive is roadmap
/// M5.232 (decision 0207, amended 2026-12-25). A socket away -- not there,
/// or refusing -- is waited for by its directory's changes while time is
/// left, as the clock is: a service not started yet, or started again, is
/// asked as it comes.
///
/// # Errors
///
/// [`Error`], where the service could not be reached for another reason,
/// or its socket was still away as the time was up and it had not
/// answered before; where its socket's directory could not be watched,
/// the service ended a connection before it answered, gave no first
/// answer in time ([`Error::Unanswered`]), or answered what is no
/// synchronisation.
pub fn wait(path: &Path, within: Duration, answered_within: Duration) -> Result<Waited, Error> {
    let started = Instant::now();
    // The first answer by the bound or by the bound for an answer, the
    // later; every later one by the bound.
    let first_by = (started + within).max(started + answered_within);
    let mut last: Option<Synchronisation> = None;
    loop {
        let client = match Client::connect(path) {
            // A socket away is waited for while the time is left; still
            // away at its end, the last word stands where there is one.
            Err(error) if error.away() => {
                match returned(
                    path,
                    error,
                    Some(started + within),
                    &mut |_: &Presence| {},
                    &mut Client::connect,
                ) {
                    Err(error) if error.away() => {
                        return last.map(Waited::NotYet).ok_or(error);
                    }
                    other => other?,
                }
            }
            connected => connected?,
        };
        let mut watching = client.watch(answered_within)?;
        let mut answered = false;
        loop {
            let by = if last.is_some() {
                started + within
            } else {
                first_by
            };
            match watching.next(by.saturating_duration_since(Instant::now())) {
                Ok(said) => {
                    answered = true;
                    match said.standing {
                        Standing::Synchronised => return Ok(Waited::Synchronised(said)),
                        Standing::Unsettable { reason } => {
                            return Ok(Waited::Unsettable { reason });
                        }
                        Standing::Unset | Standing::Holdover => {}
                    }
                    if started.elapsed() >= within {
                        return Ok(Waited::NotYet(said));
                    }
                    last = Some(said);
                }
                Err(error) if error.timed_out() => {
                    return last.map(Waited::NotYet).ok_or(Error::Unanswered {
                        within: first_by.saturating_duration_since(started),
                    });
                }
                // The service started again after it answered: watched
                // again, on a new connection -- where the time is up, its
                // first answer is not waited for.
                Err(error) if answered && error.ended() => break,
                Err(error) => return Err(error),
            }
        }
    }
}

/// What a wait with no bound ([`synchronised`]) tells its caller of the
/// service's socket, each change once.
#[derive(Debug)]
pub enum Presence {
    /// The socket is not there, or refuses -- why, as the connection
    /// failed: from now on its directory's changes are waited for.
    Away(Error),
    /// It takes connections again.
    Back,
}

/// How long a wait for a socket gone away asks again after its directory
/// changed, and how often: a socket's file is made as it is bound, before
/// it listens (bind(2), listen(2)), so that a connection made at once may
/// be refused, and nothing changes in the directory as it starts to listen.
/// Ten milliseconds apart for a second at most after each change, then the
/// next change waited for.
const SETTLING: (Duration, u32) = (Duration::from_millis(10), 100);

/// How long one read of a watch that was answered waits where nothing
/// bounds the wait it is part of ([`synchronised`]): an hour, after which
/// the service is watched again on a new connection, whose first answer
/// is waited for within its own bound. So that every wait of the client is
/// bounded, as every wait of atomos's is (CONTRIBUTING.md §14), and a
/// service that stopped answering is found out; the clock's changes come
/// as the service says them, never by this.
pub const READ_AGAIN_AFTER: Duration = Duration::from_hours(1);

/// The clock waited for at `path` -- [`crate::SOCKET`] on the machine --
/// until the service says it is synchronised, however long that takes:
/// unset, in holdover, or unsettable -- which a hypervisor's clock read
/// later withdraws -- it waits on. What a unit waits for that is to reach
/// a state once the clock is synchronised, whenever it is
/// (`atomos-time-synchronised.target`), where [`wait`] would end, short of
/// it, at its bound or at a word that nothing can set the clock.
///
/// Every step of it has its deadline: each connection's call sent and its
/// first answer had within `answered_within`, or [`Error::Unanswered`];
/// each later read within [`READ_AGAIN_AFTER`], after which the service is
/// watched again on a new connection, which must answer in time again --
/// so that a service that stops answering is found out, never waited for
/// without an end. A watch the service ended after answering is made again
/// on a new connection, as [`wait`] makes it. A socket not there, or
/// refusing, is waited for by its directory's changes, told to `told` once
/// as it goes away and once as it is back ([`Presence`]). Nothing but the
/// clock synchronised ends it well, so it says nothing else.
///
/// # Errors
///
/// [`Error`], where the service could not be reached for another reason,
/// its socket's directory could not be watched, its call was not sent or
/// its first answer not had within `answered_within`, the connection ended
/// before the service answered, or the service answered what is no
/// synchronisation.
pub fn synchronised(
    path: &Path,
    answered_within: Duration,
    told: &mut dyn FnMut(&Presence),
) -> Result<Synchronisation, Error> {
    loop {
        let client = match Client::connect(path) {
            // A socket away is waited for, never a failure.
            Err(error) if error.away() => returned(path, error, None, told, &mut Client::connect)?,
            connected => connected?,
        };
        let mut watching = client.watch(answered_within)?;
        let mut answered = false;
        loop {
            let within = if answered {
                READ_AGAIN_AFTER
            } else {
                answered_within
            };
            match watching.next(within) {
                Ok(said) if said.standing == Standing::Synchronised => return Ok(said),
                Ok(_) => answered = true,
                // Quiet for its while: watched again, on a new connection
                // that must answer in time.
                Err(error) if answered && error.timed_out() => break,
                Err(error) if error.timed_out() => {
                    return Err(Error::Unanswered {
                        within: answered_within,
                    });
                }
                // The service started again after it answered: watched
                // again, on a new connection.
                Err(error) if answered && error.ended() => break,
                Err(error) => return Err(error),
            }
        }
    }
}

/// The synchronisation at `path` -- [`crate::SOCKET`] on the machine --
/// followed for as long as `told` answers `true`: each synchronisation the
/// service says handed to `told` as it says it, and each failure too -- a
/// socket away, a call or a first answer not had within
/// `answered_within` ([`Error::Unanswered`]), a connection ended before
/// the service answered -- so that a follower knows nothing of the clock
/// from then on, never what it heard last. What the status agent reads the
/// clock by (decision 0302).
///
/// Every step of it has its deadline, as [`synchronised`]'s: a socket away
/// is waited for by its directory's changes, told once as it goes away; a
/// service that took the connection and did not answer in time is told
/// so and asked again on a new connection, whose first answer is due in
/// time again -- one that never answers is told unanswered at each
/// `answered_within`, never taken for a clock; a watch quiet for
/// [`READ_AGAIN_AFTER`] is made again on a new connection, as a service
/// started again after it answered is. After any other failure it rests
/// `answered_within`, or until the socket's directory changes, before it
/// asks again. Ends where the socket's directory cannot be watched, which
/// `told` is told last.
pub fn followed(
    path: &Path,
    answered_within: Duration,
    told: &mut dyn FnMut(Result<&Synchronisation, &Error>) -> bool,
) {
    loop {
        let connected = match Client::connect(path) {
            Err(error) if error.away() => returned(
                path,
                error,
                None,
                &mut |presence: &Presence| {
                    if let Presence::Away(error) = presence {
                        told(Err(error));
                    }
                },
                &mut Client::connect,
            ),
            connected => connected,
        };
        let mut watching = match connected.and_then(|client| client.watch(answered_within)) {
            Ok(watching) => watching,
            Err(error @ Error::Unwatched(_)) => {
                told(Err(&error));
                return;
            }
            Err(error) => {
                if !told(Err(&error)) || !rested(path, answered_within) {
                    return;
                }
                continue;
            }
        };
        let mut answered = false;
        loop {
            let within = if answered {
                READ_AGAIN_AFTER
            } else {
                answered_within
            };
            match watching.next(within) {
                Ok(said) => {
                    answered = true;
                    if !told(Ok(&said)) {
                        return;
                    }
                }
                // Quiet for its while, or started again after it answered:
                // watched again, on a new connection that must answer in
                // time.
                Err(error) if answered && (error.timed_out() || error.ended()) => break,
                // No answer in time: no clock, and asked again at once on
                // a new connection, which waits its own time for one.
                Err(error) if error.timed_out() => {
                    if !told(Err(&Error::Unanswered {
                        within: answered_within,
                    })) {
                        return;
                    }
                    break;
                }
                Err(error) => {
                    if !told(Err(&error)) || !rested(path, answered_within) {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

/// A rest of `within` at most after a failure, ended early by a change in
/// the directory of the socket at `path` -- the service started again, or
/// its socket made anew; `false` where the directory cannot be watched.
fn rested(path: &Path, within: Duration) -> bool {
    Returning::of(path)
        .and_then(|mut directory| directory.changed(within))
        .is_ok()
}

/// How far the clock may be believed for a judgement that cannot be undone
/// -- one whose answer decides whether a version older than one already
/// taken may run or be written, or whether security evidence is taken
/// away for its age (decision 0078, amended 2026-12-31, the coordinator's
/// rulings on clockjudge: a check is not weakened by a tidy-up): the time
/// service's word, the one way to learn
/// how the clock stands (D-20261224-1329-4), and beside it the kernel's
/// own flag, the guard against a service that lies -- the synchronising
/// process faces the internet and has no right over the clock, while only
/// the steerer, which holds `CAP_SYS_TIME`, clears `STA_UNSYNC`. Programs
/// that only show the time, or wait for it, ask the service alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForWhatCannotBeUndone {
    /// The service says the clock is synchronised, and the kernel's flag
    /// agrees: the clock may be believed.
    Believed,
    /// The service does not say the clock is synchronised: not set, the
    /// kernel not asked.
    NotSaid,
    /// The service says the clock is synchronised and the kernel does not
    /// ([`Kernel`]): not believed, both answers said.
    Disagreeing(Kernel),
}

atomos_error::error! {
    /// What the kernel said where the time service said the clock is
    /// synchronised and the kernel did not agree: each the refusal's words,
    /// naming both answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kernel {
        /// Marked unsynchronised, or its maximum error past a second
        /// ([`atomos_syscall::time::synchronised`]).
        #[error(
            "the time service says the clock is synchronised, but the kernel marks it unsynchronised \
         (`STA_UNSYNC`, or an error past a second), which only the time service's steerer clears"
        )]
        Unsynchronised,
        /// The kernel would not say, `adjtimex(2)` read only refused.
        #[error(
            "the time service says the clock is synchronised, but the kernel would not say how it \
         marks the clock: {0}"
        )]
        Unread(Errno),
    }
}

/// Whether the clock may be believed for a judgement that cannot be undone
/// ([`ForWhatCannotBeUndone`]): the time service having said it is
/// synchronised, `said_synchronised` -- the answer that came, which is the event: no wait
/// is added -- and then, only then, the kernel's flag read once by
/// `kernel` ([`kernel_marks_synchronised`] on a machine).
pub fn for_what_cannot_be_undone(
    said_synchronised: bool,
    kernel: impl FnOnce() -> Result<bool, Errno>,
) -> ForWhatCannotBeUndone {
    if !said_synchronised {
        return ForWhatCannotBeUndone::NotSaid;
    }
    match kernel() {
        Ok(true) => ForWhatCannotBeUndone::Believed,
        Ok(false) => ForWhatCannotBeUndone::Disagreeing(Kernel::Unsynchronised),
        Err(errno) => ForWhatCannotBeUndone::Disagreeing(Kernel::Unread(errno)),
    }
}

/// Whether the kernel marks the clock synchronised: its discipline read
/// alone, `adjtimex(2)` writing nothing ([`atomos_syscall::time::Timex::READ`]),
/// `STA_UNSYNC` clear and a second of error at most
/// ([`atomos_syscall::time::synchronised`]). A unit that reads it is
/// granted the reading and nothing to change the clock.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] where the unit's filter
/// refuses the call (`ProtectClock=`).
pub fn kernel_marks_synchronised() -> Result<bool, Errno> {
    atomos_syscall::time::clock_adjtime(&atomos_syscall::time::Timex::READ)
        .map(|(_, read)| read.synchronised())
}

/// Where a wait for a socket gone away stands ([`returned`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Gone {
    /// Whether it was told away ([`Presence::Away`]).
    said: bool,
    /// How many of [`SETTLING`]'s asks are left after the last change of
    /// the socket's directory.
    settling: u32,
}

/// What a wait for a socket gone away saw last: what the socket answered
/// as it was asked again, or what its directory did while it was waited
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// The socket took the connection.
    Taken,
    /// It is away still: not there, or refusing.
    Away,
    /// It failed otherwise.
    Failed,
    /// Its directory changed.
    Changed,
    /// Its directory did not change in the time it was waited for.
    Unchanged,
}

/// What a wait for a socket gone away does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// The connection kept, its socket told back where it was told away.
    Kept {
        /// Whether it is told back.
        back: bool,
    },
    /// The failure ended on.
    Failed,
    /// Its directory waited for `within`, the socket told away first where
    /// it was not yet.
    Wait {
        /// Whether it is told away now.
        away: bool,
        /// How long the directory is waited for.
        within: Duration,
    },
    /// The socket asked again.
    Ask,
}

/// The step of a wait for a socket gone away: where it stands and what it
/// saw last make where it stands next and what it does.
const fn step(gone: Gone, seen: Seen) -> (Gone, Next) {
    match seen {
        Seen::Taken => (gone, Next::Kept { back: gone.said }),
        Seen::Failed => (gone, Next::Failed),
        Seen::Away => {
            let (settling, within) = match gone.settling.checked_sub(1) {
                Some(left) => (left, SETTLING.0),
                None => (0, READ_AGAIN_AFTER),
            };
            let next = Next::Wait {
                away: !gone.said,
                within,
            };
            (
                Gone {
                    said: true,
                    settling,
                },
                next,
            )
        }
        Seen::Changed => (
            Gone {
                said: gone.said,
                settling: SETTLING.1,
            },
            Next::Ask,
        ),
        Seen::Unchanged => (gone, Next::Ask),
    }
}

/// A client of the service at `path` once its socket, `away` as the first
/// connection failed, takes connections again: watched first, then asked
/// again, and only then, where it is still away, told to `told` -- once --
/// and waited for by its directory's changes, said once more as it is
/// back ([`step`]); by the moment `by` at most, where one is given, after
/// which its last failure, the socket away, is returned. Each time asked by
/// `connect`: [`Client::connect`], or a test's answers in its place.
fn returned(
    path: &Path,
    away: Error,
    by: Option<Instant>,
    told: &mut dyn FnMut(&Presence),
    connect: &mut dyn FnMut(&Path) -> Result<Client, Error>,
) -> Result<Client, Error> {
    let mut directory = Returning::of(path).map_err(Error::Unwatched)?;
    let mut first = Some(away);
    let mut gone = Gone::default();
    loop {
        let asked = connect(path);
        let seen = match &asked {
            Ok(_) => Seen::Taken,
            Err(error) if error.away() => Seen::Away,
            Err(_) => Seen::Failed,
        };
        let (now, mut next) = step(gone, seen);
        gone = now;
        while let Next::Wait { away, within } = next {
            if let Some(first) = first.take().filter(|_| away) {
                told(&Presence::Away(first));
            }
            let within = match by.map(|by| by.saturating_duration_since(Instant::now())) {
                Some(left) if left.is_zero() => return asked,
                Some(left) => within.min(left),
                None => within,
            };
            let changed = directory.changed(within).map_err(Error::Unwatched)?;
            (gone, next) = step(gone, Seen::of_change(changed));
        }
        match next {
            Next::Kept { back } => {
                if back {
                    told(&Presence::Back);
                }
                return asked;
            }
            Next::Failed => return asked,
            Next::Wait { .. } | Next::Ask => {}
        }
    }
}

impl Seen {
    /// What a wait for the socket's directory saw: whether it `changed`.
    const fn of_change(changed: bool) -> Self {
        if changed {
            Self::Changed
        } else {
            Self::Unchanged
        }
    }
}

/// The directory of a socket gone away, watched for its return through
/// the one watch of the file system (atomos-event-loop's [`FileWatch`],
/// never an inotify descriptor of its own): every change of a name in it,
/// and -- watched as a file of its parent -- the directory made again or
/// replaced, after which its own watch is made anew.
#[derive(Debug)]
struct Returning {
    /// The loop the watches tell their changes in.
    changes: EventLoop<Told>,
    /// The socket's directory.
    directory: PathBuf,
    /// The directory's own watch, while it is there.
    watch: Option<RegistrationToken>,
}

/// What a dispatch of [`Returning`]'s watches told.
#[derive(Debug, Default)]
struct Told {
    /// Anything changed: a name in the directory, or the directory.
    changed: bool,
    /// The directory itself was made, moved in or replaced -- or changes of
    /// it were lost -- so that its own watch is made anew.
    made: bool,
    /// The directory's own watch ended: the directory is gone.
    ended: bool,
}

impl Returning {
    /// The directory of the socket at `path` watched from now on: as a
    /// file of its parent, where it has one -- the root and the working
    /// directory have none, and are always there -- and on its own where it
    /// is there yet, from when it is made again where it is not.
    fn of(path: &Path) -> Result<Self, atomos_event_loop::Error> {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let changes = EventLoop::new()?;
        if directory.file_name().is_some() {
            changes.handle().insert_source(
                FileWatch::file(&directory)?,
                |change, told: &mut Told| {
                    told.changed = true;
                    told.made |= !matches!(change, FileChange::Deleted(_));
                },
            )?;
        }
        let mut returning = Self {
            changes,
            directory,
            watch: None,
        };
        returning.watched()?;
        Ok(returning)
    }

    /// The directory's own watch made, where it is there and has none: a
    /// directory not made yet is watched once its parent says it is.
    fn watched(&mut self) -> Result<(), atomos_event_loop::Error> {
        if self.watch.is_some() {
            return Ok(());
        }
        let watch = match FileWatch::directory(&self.directory) {
            Ok(watch) => watch,
            Err(atomos_event_loop::Error::Kernel {
                errno: Errno::NOENT,
                ..
            }) => return Ok(()),
            Err(error) => return Err(error),
        };
        self.watch = Some(self.changes.handle().insert_source(
            watch,
            |change, told: &mut Told| {
                told.changed = true;
                told.ended |= change == FileChange::Ended;
            },
        )?);
        Ok(())
    }

    /// Whether anything changed within `within` -- whether the socket is
    /// back is asked of the socket, not of the changes -- and the
    /// directory, made again, watched again.
    fn changed(&mut self, within: Duration) -> Result<bool, atomos_event_loop::Error> {
        let mut told = Told::default();
        self.changes.dispatch(Some(within), &mut told)?;
        if told.ended {
            // Its watch left the loop as it ended.
            self.watch = None;
        }
        if let Some(watch) = self.watch.take_if(|_| told.made) {
            // A directory made anew is watched anew; the old one's watch
            // may have left the loop already.
            let _ = self.changes.handle().remove(watch);
        }
        if told.changed {
            self.watched()?;
        }
        Ok(told.changed)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_json::Map;
    use atomos_serving::accepting::{Accepted, Accepting, Polled};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::message::Reply;

    use super::{
        Carried, Client, Error, ForWhatCannotBeUndone, Gone, Kernel, Next, Presence,
        READ_AGAIN_AFTER, Returning, SETTLING, Seen, followed, for_what_cannot_be_undone, returned,
        step, synchronised, wait,
    };
    use crate::{INTERFACE, Standing, Synchronisation};

    /// Requirement: decision 0078 as amended 2026-12-31 (the coordinator's
    /// ruling on clockjudge) -- the clock is believed for what cannot be undone
    /// where the time service says it is synchronised and the kernel's flag
    /// agrees; the kernel asked only once the service said so; a
    /// disagreement, the flag set or not read, never believed, and named.
    /// Technique: decision table over the service's word and the kernel's
    /// three answers. Oracle: the ruling's rule -- both, or not believed.
    #[test]
    fn the_clock_is_believed_for_what_cannot_be_undone_where_the_service_and_the_kernel_agree() {
        assert_eq!(
            for_what_cannot_be_undone(false, || panic!("the kernel asked")),
            ForWhatCannotBeUndone::NotSaid
        );
        assert_eq!(
            for_what_cannot_be_undone(true, || Ok(true)),
            ForWhatCannotBeUndone::Believed
        );
        assert_eq!(
            for_what_cannot_be_undone(true, || Ok(false)),
            ForWhatCannotBeUndone::Disagreeing(Kernel::Unsynchronised)
        );
        let unread = for_what_cannot_be_undone(true, || Err(Errno::PERM));
        assert_eq!(
            unread,
            ForWhatCannotBeUndone::Disagreeing(Kernel::Unread(Errno::PERM))
        );
        for kernel in [Kernel::Unsynchronised, Kernel::Unread(Errno::PERM)] {
            let said = kernel.to_string();
            assert!(
                said.starts_with("the time service says the clock is synchronised, but the kernel"),
                "{said}"
            );
        }
    }

    /// The next connection `listener` takes, accepted by the serving
    /// core's one paused accept, as every server of atomos's takes its
    /// own, within an answer's bound.
    fn taken(listener: &UnixListener) -> UnixStream {
        let copy = listener.try_clone().expect("a copy");
        copy.set_nonblocking(true).expect("not waiting");
        let mut polled = Polled::new(Accepting::new(copy, "a test")).expect("polled");
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            assert!(Instant::now() < deadline, "no connection in time");
            // The test kit's look: until a connection waits, an answer's
            // bound at most.
            let _ = atomos_testkit::peers::readable(&polled, Timeout::Answer);
            for accepted in polled.taken().expect("taken") {
                if let Accepted::Connection(stream) = accepted {
                    stream.set_nonblocking(false).expect("waiting");
                    return stream;
                }
            }
        }
    }

    /// The next connection `listener` takes, sent `reply` once its call
    /// came whole, and kept open.
    fn answered(listener: &UnixListener, reply: &Reply) -> UnixStream {
        let mut stream = taken(listener);
        let mut byte = [0_u8; 1];
        loop {
            stream.read_exact(&mut byte).expect("a call");
            if byte[0] == 0 {
                break;
            }
        }
        let mut sent = reply.json();
        sent.push(0);
        stream.write_all(&sent).expect("replied");
        stream
    }

    /// Requirement: the brief of D-20261224-1329-4 -- a waiter is told
    /// what the service said, an error by its name, a watch the service
    /// ended by its last reply as ended. Technique: a service of the
    /// test's, answering each call once as told. Oracle: the varlink
    /// specification's reply, its `error` and `continues`.
    #[test]
    fn an_error_answered_is_a_failure_and_a_watch_ended_by_its_reply_is_ended() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&path).expect("bound");
        let within = Timeout::Answer.duration();
        let refused = Reply {
            parameters: Map::new(),
            continues: false,
            error: Some("org.varlink.service.MethodNotFound".to_owned()),
        };
        let failed = std::thread::scope(|scope| {
            let asking = scope.spawn(|| Client::connect(&path).expect("connected").status(within));
            let _kept = answered(&listener, &refused);
            asking.join().expect("asked")
        });
        assert!(
            matches!(&failed, Err(Error::Failed { error }) if error == "org.varlink.service.MethodNotFound"),
            "{failed:?}"
        );
        let last = Synchronisation::default().reply(false);
        let ended = std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                Client::connect(&path)
                    .expect("connected")
                    .watch(within)
                    .expect("watched")
                    .next(within)
            });
            let _kept = answered(&listener, &last);
            asking.join().expect("asked")
        });
        assert!(matches!(ended, Err(Error::Ended)), "{ended:?}");
    }

    /// Requirement: the client's wait for a socket gone away (the module's
    /// words) -- asked again at once, told away once, its directory waited
    /// for an hour or, after a change, ten milliseconds at a time for a
    /// second, told back only where it was told away. Technique: decision
    /// table, a row for each state and what was seen. Oracle: the module's
    /// words, row by row.
    #[test]
    fn a_wait_for_a_socket_gone_away_steps_by_its_table() {
        let fresh = Gone::default();
        let told = Gone {
            said: true,
            settling: 0,
        };
        let settling = Gone {
            said: true,
            settling: 3,
        };
        let changed = |said| Gone {
            said,
            settling: SETTLING.1,
        };
        let rows = [
            // Back by the time its directory is watched: kept, nothing told.
            (fresh, Seen::Taken, fresh, Next::Kept { back: false }),
            (told, Seen::Taken, told, Next::Kept { back: true }),
            // Failing otherwise than away: the failure ended on.
            (fresh, Seen::Failed, fresh, Next::Failed),
            (told, Seen::Failed, told, Next::Failed),
            // Away: told once, then waited for, an hour where nothing changed.
            (
                fresh,
                Seen::Away,
                told,
                Next::Wait {
                    away: true,
                    within: READ_AGAIN_AFTER,
                },
            ),
            (
                told,
                Seen::Away,
                told,
                Next::Wait {
                    away: false,
                    within: READ_AGAIN_AFTER,
                },
            ),
            // Settling after a change: ten milliseconds, one ask fewer.
            (
                settling,
                Seen::Away,
                Gone {
                    said: true,
                    settling: 2,
                },
                Next::Wait {
                    away: false,
                    within: SETTLING.0,
                },
            ),
            // A change -- the directory made, before it was there to watch,
            // or a name in it -- asks again, settling anew.
            (fresh, Seen::Changed, changed(false), Next::Ask),
            (settling, Seen::Changed, changed(true), Next::Ask),
            // Nothing changed in the time waited: asked again as it stands.
            (settling, Seen::Unchanged, settling, Next::Ask),
            (told, Seen::Unchanged, told, Next::Ask),
        ];
        for (from, seen, to, next) in rows {
            assert_eq!(step(from, seen), (to, next), "{from:?}, {seen:?}");
        }
        assert_eq!(Seen::of_change(true), Seen::Changed);
        assert_eq!(Seen::of_change(false), Seen::Unchanged);
    }

    /// Requirement: a socket's directory waited for says whether anything
    /// changed in the time it was given. Technique: state transition -- a
    /// directory left alone, then a name made in it. Oracle: inotify(7).
    /// The socket's directory below one of the test's own: its parent is
    /// watched too, and the shared temporary directory, where other tests
    /// make names at any moment, is no directory left alone.
    #[test]
    fn a_directory_waited_for_says_whether_it_changed() {
        let root = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let directory = root.path().join("run");
        std::fs::create_dir(&directory).expect("the socket's directory");
        let mut returning = Returning::of(&directory.join(INTERFACE)).expect("watched");
        assert!(!returning.changed(Duration::ZERO).expect("waited"));
        std::fs::write(directory.join("made"), b"").expect("made");
        assert!(
            returning
                .changed(Timeout::Answer.duration())
                .expect("waited")
        );
    }

    /// Requirement: a socket that takes the connection by the time its
    /// directory is watched is kept, nothing told; one that fails otherwise
    /// than away -- a file where its directory should be -- is a failure.
    /// Technique: equivalence partitioning. Oracle: connect(2), ENOTDIR.
    #[test]
    fn a_socket_back_at_once_is_kept_and_one_failing_otherwise_ends_the_wait() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let _listening = UnixListener::bind(&path).expect("bound");
        let mut told = 0_u32;
        let away = || Error::Carried(Carried::Socket(Errno::NOENT));
        let taken = returned(
            &path,
            away(),
            None,
            &mut |_: &Presence| told += 1,
            &mut Client::connect,
        );
        assert!(taken.is_ok(), "{taken:?}");
        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("a file");
        let failed = returned(
            &file.join(INTERFACE),
            away(),
            None,
            &mut |_: &Presence| told += 1,
            &mut Client::connect,
        );
        assert!(matches!(&failed, Err(error) if !error.away()), "{failed:?}");
        assert_eq!(told, 0, "nothing told");
    }

    /// Requirement: a socket still away when asked again after its
    /// directory changed is waited for again, told away no more than once,
    /// and told back once it takes the connection. Technique: state
    /// transition -- away, a change, away again, a change, taken -- by
    /// answers of the test's in place of connect(2), each made after a
    /// change in the socket's directory, which the wait then sees at once.
    /// Oracle: the presences told, in order.
    #[test]
    fn a_socket_away_again_after_a_change_is_waited_for_again_and_told_away_once() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let _listening = UnixListener::bind(&path).expect("bound");
        let mut asked = 0_u32;
        let mut connect = |at: &Path| {
            asked += 1;
            if asked > 2 {
                return Client::connect(at);
            }
            std::fs::write(directory.path().join(asked.to_string()), b"").expect("a change");
            Err(Error::Carried(Carried::Socket(Errno::NOENT)))
        };
        let mut told = Vec::new();
        let taken = returned(
            &path,
            Error::Carried(Carried::Socket(Errno::NOENT)),
            None,
            &mut |presence: &Presence| told.push(matches!(presence, Presence::Back)),
            &mut connect,
        );
        assert!(taken.is_ok(), "{taken:?}");
        assert_eq!(asked, 3, "asked until it took the connection");
        assert_eq!(told, [false, true], "told away once, then back");
    }

    /// Requirement: the bounded wait's wait for a socket gone away (the
    /// module's words) -- asked again as its directory changes while its
    /// time is left, and its last failure, the socket away, returned once
    /// the time is up. Technique: boundary -- a time already up, and one
    /// left -- by answers of the test's in place of connect(2), each made
    /// after a change in the socket's directory. Oracle: what the wait
    /// returned, and how often it asked.
    #[test]
    fn a_bounded_wait_for_a_socket_gone_away_asks_while_its_time_is_left() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let away = || Error::Carried(Carried::Socket(Errno::NOENT));
        let mut asked = 0_u32;
        let over = returned(
            &path,
            away(),
            Some(Instant::now()),
            &mut |_: &Presence| {},
            &mut |_: &Path| {
                asked += 1;
                Err(away())
            },
        );
        assert!(matches!(&over, Err(error) if error.away()), "{over:?}");
        assert_eq!(asked, 1, "asked once, its time up");
        let _listening = UnixListener::bind(&path).expect("bound");
        let mut asked = 0_u32;
        let mut connect = |at: &Path| {
            asked += 1;
            if asked > 2 {
                return Client::connect(at);
            }
            std::fs::write(directory.path().join(asked.to_string()), b"").expect("a change");
            Err(away())
        };
        let taken = returned(
            &path,
            away(),
            Some(Instant::now() + Timeout::Answer.duration()),
            &mut |_: &Presence| {},
            &mut connect,
        );
        assert!(taken.is_ok(), "{taken:?}");
        assert_eq!(asked, 3, "asked until it took the connection");
    }

    /// Requirement: the wait with no bound waits for a socket whose
    /// directory is not there yet -- told away once -- watches the
    /// directory as it is made, and ends at the service's word that the
    /// clock is synchronised, told back. Technique: state transition -- no
    /// directory, the directory made, the socket bound and answering.
    /// Oracle: the varlink specification's reply, and the presences told.
    #[test]
    fn a_socket_whose_directory_is_made_later_is_waited_for() {
        let root = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let later = root.path().join("later");
        let path = later.join(INTERFACE);
        let (heard, presences) = std::sync::mpsc::channel();
        let waited = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                synchronised(
                    &path,
                    Timeout::Answer.duration(),
                    &mut |presence: &Presence| {
                        let _ = heard.send(matches!(presence, Presence::Back));
                    },
                )
            });
            let back = presences.recv_timeout(Timeout::Answer.duration());
            assert_eq!(back, Ok(false), "told away first");
            std::fs::create_dir(&later).expect("made");
            let listener = UnixListener::bind(&path).expect("bound");
            let said = Synchronisation {
                standing: Standing::Synchronised,
                ..Synchronisation::default()
            };
            let _kept = answered(&listener, &said.reply(true));
            waiter.join().expect("waited")
        });
        assert!(
            matches!(&waited, Ok(said) if said.standing == Standing::Synchronised),
            "{waited:?}"
        );
        assert_eq!(
            presences.recv_timeout(Timeout::Answer.duration()),
            Ok(true),
            "told back"
        );
    }

    /// Requirement: the wait with no bound ends at an error the service
    /// answers its watch with, the error by its name, and tells nothing.
    /// Technique: error guessing -- a service refusing the watch. Oracle:
    /// the varlink specification's reply with an `error`.
    #[test]
    fn the_wait_with_no_bound_ends_at_a_watch_refused() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&path).expect("bound");
        let refused = Reply {
            parameters: Map::new(),
            continues: false,
            error: Some("org.varlink.service.MethodNotFound".to_owned()),
        };
        let mut told = 0_u32;
        let within = Timeout::Answer.duration();
        let waited = std::thread::scope(|scope| {
            let serving = scope.spawn(|| answered(&listener, &refused));
            let waited = synchronised(&path, within, &mut |_: &Presence| told += 1);
            let _kept = serving.join().expect("served");
            waited
        });
        assert!(
            matches!(&waited, Err(Error::Failed { error }) if error == "org.varlink.service.MethodNotFound"),
            "{waited:?}"
        );
        assert_eq!(told, 0, "nothing told");
    }

    /// Requirement: the coordinator's ruling on timeinterface (point 4) --
    /// a service that does not answer is an error of its own, never a
    /// clock set and never a wait without an end. Technique: fault
    /// injection, a service that takes the call and says nothing.
    /// Oracle: [`Error::Unanswered`] within the bound named, for the
    /// bounded wait and the wait with no bound alike.
    #[test]
    fn a_service_that_takes_the_call_and_never_answers_is_an_error_in_time() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&path).expect("bound");
        let bound = Duration::from_millis(50);
        let (bounded, unbounded) = std::thread::scope(|scope| {
            let asking = scope.spawn(|| wait(&path, Duration::ZERO, bound));
            let _silent = taken(&listener);
            let bounded = asking.join().expect("waited");
            let asking = scope.spawn(|| synchronised(&path, bound, &mut |_: &Presence| {}));
            let _silent = taken(&listener);
            (bounded, asking.join().expect("waited"))
        });
        assert!(
            matches!(bounded, Err(Error::Unanswered { within }) if within == bound),
            "{bounded:?}"
        );
        assert!(
            matches!(unbounded, Err(Error::Unanswered { within }) if within == bound),
            "{unbounded:?}"
        );
    }

    /// Requirement: decision 0302 as the coordinator ruled on nodestatus --
    /// the status agent follows the clock's state through this client,
    /// told each synchronisation as the service says it, and a service
    /// that takes the call and never answers is unknown within the bound,
    /// never a clock. Technique: a service of the test's that answers a
    /// watch twice and ends it, then one that says nothing. Oracle: the
    /// synchronisations as the service said them, then
    /// [`Error::Unanswered`] within the bound named; a watch ended after it
    /// was answered is watched again without a word.
    #[test]
    fn a_follower_is_told_each_synchronisation_and_a_silent_service_as_unanswered() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&path).expect("bound");
        let within = Timeout::Answer.duration();
        let synchronised = Synchronisation {
            standing: Standing::Synchronised,
            offset: Some(2_000_000),
            ..Synchronisation::default()
        };
        let mut heard: Vec<Result<Synchronisation, String>> = Vec::new();
        std::thread::scope(|scope| {
            let serving = scope.spawn(|| {
                let mut watched = answered(&listener, &Synchronisation::default().reply(true));
                let mut sent = synchronised.reply(true).json();
                sent.push(0);
                watched.write_all(&sent).expect("replied again");
                drop(watched);
                taken(&listener)
            });
            followed(&path, within, &mut |said| {
                heard.push(said.cloned().map_err(|error| atomos_error::said(error)));
                heard.len() < 3
            });
            let _silent = serving.join().expect("served");
        });
        assert_eq!(
            heard[..2],
            [Ok(Synchronisation::default()), Ok(synchronised)],
            "{heard:?}"
        );
        assert_eq!(
            heard.get(2),
            Some(&Err(atomos_error::said(&Error::Unanswered { within }))),
            "{heard:?}"
        );
    }
}
