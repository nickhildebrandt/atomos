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
//! **A socket gone away is waited for, by its directory's events.** A wait
//! with no bound ([`synchronised`]) whose service's socket is not there,
//! or refuses -- its unit stopped, which leaves its file (systemd.socket(5),
//! `RemoveOnStop=`) -- says so once ([`Presence::Away`]), waits for the
//! socket's directory to change (inotify(7)), and says once that it is
//! back ([`Presence::Back`]): it does not end, so that nothing starts it
//! again and again while the socket is away.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_json::Map;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::Error as Carried;
use atomos_varlink::message::Call;

use crate::wire::{LONGEST, Malformed};
use crate::{STATUS, Standing, Synchronisation, WATCH};

/// How long the time service is given to answer a call: its start, where
/// the call started it (its socket's activation), and a round of its own --
/// what every caller gives its first answer, a waiter of no time at all
/// among them.
pub const ANSWERED_WITHIN: Duration = Duration::from_secs(10);

/// Why the time service said no synchronisation.
#[derive(Debug, thiserror::Error)]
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
    Unwatched(#[source] Errno),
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
    /// machine.
    ///
    /// # Errors
    ///
    /// [`Error::Carried`], where it cannot be connected to.
    pub fn connect(path: &Path) -> Result<Self, Error> {
        Ok(Self {
            varlink: atomos_varlink::client::Client::connect(path, LONGEST)?,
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
    /// The time ran out with neither said; the service said this last,
    /// where it said anything.
    NotYet(Option<Synchronisation>),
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
/// M5.232 (decision 0207, amended 2026-12-25).
///
/// # Errors
///
/// [`Error`], where the service could not be reached, ended a connection
/// before it answered, or answered what is no synchronisation.
pub fn wait(path: &Path, within: Duration, answered_within: Duration) -> Result<Waited, Error> {
    let started = Instant::now();
    // The first answer by the bound or by the bound for an answer, the
    // later; every later one by the bound.
    let first_by = (started + within).max(started + answered_within);
    let mut last: Option<Synchronisation> = None;
    loop {
        let mut watching = Client::connect(path)?.watch(answered_within)?;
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
                        return Ok(Waited::NotYet(Some(said)));
                    }
                    last = Some(said);
                }
                Err(error) if error.timed_out() => return Ok(Waited::NotYet(last)),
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

/// How long one read of a watch waits where nothing bounds the wait it is
/// part of ([`synchronised`]): an hour, after which the same watch is read
/// again -- nothing asked anew, no connection made anew. So that every wait
/// of the client is bounded, as every wait of atomos's is (CONTRIBUTING.md
/// §14), and the wait as a whole is not; the clock's changes come as the
/// service says them, never by this.
const READ_AGAIN_AFTER: Duration = Duration::from_hours(1);

/// The clock waited for at `path` -- [`crate::SOCKET`] on the machine --
/// until the service says it is synchronised, however long that takes:
/// unset, in holdover, or unsettable -- which a hypervisor's clock read
/// later withdraws -- it waits on, and on a service that has not answered
/// yet, whose start socket activation may hold behind its own ordering --
/// the network online -- for longer than any first answer's bound. What a
/// unit waits for that is to reach a state once the clock is synchronised,
/// whenever it is (`atomos-time-synchronised.target`), where [`wait`]
/// would end, short of it, at its bound or at a word that nothing can set
/// the clock. Its call sent within `sent_within`; a watch the service ended
/// after answering is made again on a new connection, as [`wait`] makes
/// it. A socket not there, or refusing, is waited for by its directory's
/// changes, told to `told` once as it goes away and once as it is back
/// ([`Presence`]). Nothing but the clock synchronised ends it well, so it
/// says nothing else.
///
/// # Errors
///
/// [`Error`], where the service could not be reached for another reason,
/// its socket's directory could not be watched, its call was not sent
/// within `sent_within`, the connection ended before the service answered,
/// or the service answered what is no synchronisation.
pub fn synchronised(
    path: &Path,
    sent_within: Duration,
    told: &mut dyn FnMut(&Presence),
) -> Result<Synchronisation, Error> {
    loop {
        let client = match Client::connect(path) {
            // A socket away is waited for, never a failure.
            Err(error) if error.away() => returned(path, error, told, &mut Client::connect)?,
            connected => connected?,
        };
        let mut watching = client.watch(sent_within)?;
        let mut answered = false;
        loop {
            match watching.next(READ_AGAIN_AFTER) {
                Ok(said) if said.standing == Standing::Synchronised => return Ok(said),
                Ok(_) => answered = true,
                // The same watch read again.
                Err(error) if error.timed_out() => {}
                // The service started again after it answered: watched
                // again, on a new connection.
                Err(error) if answered && error.ended() => break,
                Err(error) => return Err(error),
            }
        }
    }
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
/// back ([`step`]). Each time asked by `connect`: [`Client::connect`], or
/// a test's answers in its place.
fn returned(
    path: &Path,
    away: Error,
    told: &mut dyn FnMut(&Presence),
    connect: &mut dyn FnMut(&Path) -> Result<Client, Error>,
) -> Result<Client, Error> {
    let directory = Returning::of(path).map_err(Error::Unwatched)?;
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

/// Where a socket is: its directory, and that one's parent, in which the
/// directory is made again -- the root its own parent, as `..` of `/` is
/// `/` (POSIX.1-2024, 4.13 "Pathname Resolution").
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// The socket's directory.
    directory: PathBuf,
    /// The directory's parent.
    parent: PathBuf,
}

impl Place {
    /// The place of the socket at `path`.
    fn of(path: &Path) -> Self {
        let directory = path.parent().unwrap_or(path).to_owned();
        let parent = directory.parent().unwrap_or(&directory).to_owned();
        Self { directory, parent }
    }
}

/// The directory of a socket gone away, watched for its return: every
/// name made, moved in or changed in it, and the directory made again in
/// its parent.
#[derive(Debug)]
struct Returning {
    /// The watches.
    changes: OwnedFd,
    /// The socket's directory.
    directory: PathBuf,
}

impl Returning {
    /// The directory of the socket at `path`, and its parent, watched from
    /// now on: the directory where it is there yet, and from when it is
    /// made again where it is not.
    fn of(path: &Path) -> Result<Self, Errno> {
        let place = Place::of(path);
        let changes = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        inotify::add_watch(
            &changes,
            &place.parent,
            WatchFlags::CREATE | WatchFlags::MOVED_TO,
        )?;
        let returning = Self {
            changes,
            directory: place.directory,
        };
        returning.watched()?;
        Ok(returning)
    }

    /// The directory watched, where it is there: a watch added again where
    /// one stands is the same, and a directory not made yet is watched once
    /// its parent says it is.
    fn watched(&self) -> Result<(), Errno> {
        let added = inotify::add_watch(
            &self.changes,
            &self.directory,
            WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::ATTRIB,
        );
        if matches!(added, Err(Errno::NOENT)) {
            return Ok(());
        }
        added.map(drop)
    }

    /// Whether anything changed within `within`, every event read and let
    /// go -- whether the socket is back is asked of the socket, not of
    /// them -- and the directory, made again, watched again.
    fn changed(&self, within: Duration) -> Result<bool, Errno> {
        let timeout = Timespec::from(within);
        let ready = retry_on_intr(|| {
            poll(
                &mut [PollFd::new(&self.changes, PollFlags::IN)],
                Some(&timeout),
            )
        })?;
        if ready == 0 {
            return Ok(false);
        }
        drained(|events| atomos_syscall::io::read(&self.changes, events))?;
        self.watched()?;
        Ok(true)
    }
}

/// Every event `read` reads, read and let go, until it has none: a read
/// that would wait, or that reads nothing, is the end of them; any other
/// failure is said.
fn drained(mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>) -> Result<(), Errno> {
    let mut events = [0_u8; 4096];
    loop {
        match read(&mut events) {
            Ok(0) | Err(Errno::AGAIN) => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::Duration;

    use atomos_json::Map;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::message::Reply;

    use super::{
        Carried, Client, Error, Gone, Next, Place, Presence, READ_AGAIN_AFTER, Returning, SETTLING,
        Seen, drained, returned, step, synchronised,
    };
    use crate::{INTERFACE, Standing, Synchronisation};

    /// The next connection `listener` takes, sent `reply` once its call
    /// came whole, and kept open.
    fn answered(listener: &UnixListener, reply: &Reply) -> UnixStream {
        let (mut stream, _) = listener.accept().expect("accepted");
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
        let directory = tempfile::tempdir().expect("a directory");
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

    /// Requirement: a socket's directory and the parent it is made again
    /// in, the root its own parent (POSIX.1-2024, 4.13). Technique:
    /// equivalence partitioning, a socket below the root and in it.
    /// Oracle: POSIX's pathname resolution.
    #[test]
    fn a_socket_s_place_always_has_a_parent() {
        assert_eq!(
            Place::of(Path::new("/run/atomos-time/de.ts13.atomos.Time")),
            Place {
                directory: "/run/atomos-time".into(),
                parent: "/run".into(),
            }
        );
        assert_eq!(
            Place::of(Path::new("/socket")),
            Place {
                directory: "/".into(),
                parent: "/".into(),
            }
        );
    }

    /// Requirement: a watch's events read until none is left, a read that
    /// would wait or reads nothing their end, any other failure said.
    /// Technique: decision table over a reader's answers. Oracle: read(2)
    /// on inotify(7), nonblocking.
    #[test]
    fn a_directory_s_events_are_read_until_none_is_left() {
        for (answers, ended) in [
            (vec![Ok(16), Ok(32), Ok(0)], Ok(())),
            (vec![Ok(16), Err(Errno::AGAIN)], Ok(())),
            (vec![Ok(16), Err(Errno::IO)], Err(Errno::IO)),
        ] {
            let mut answers = answers.into_iter();
            assert_eq!(
                drained(|_| answers.next().unwrap_or(Ok(0))),
                ended,
                "{answers:?}"
            );
        }
    }

    /// Requirement: a socket's directory waited for says whether anything
    /// changed in the time it was given. Technique: state transition -- a
    /// directory left alone, then a name made in it. Oracle: inotify(7).
    /// The socket's directory below one of the test's own: its parent is
    /// watched too, and the shared temporary directory, where other tests
    /// make names at any moment, is no directory left alone.
    #[test]
    fn a_directory_waited_for_says_whether_it_changed() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("run");
        std::fs::create_dir(&directory).expect("the socket's directory");
        let returning = Returning::of(&directory.join(INTERFACE)).expect("watched");
        assert_eq!(returning.changed(Duration::ZERO), Ok(false));
        std::fs::write(directory.join("made"), b"").expect("made");
        assert_eq!(returning.changed(Timeout::Answer.duration()), Ok(true));
    }

    /// Requirement: a socket that takes the connection by the time its
    /// directory is watched is kept, nothing told; one that fails otherwise
    /// than away -- a file where its directory should be -- is a failure.
    /// Technique: equivalence partitioning. Oracle: connect(2), ENOTDIR.
    #[test]
    fn a_socket_back_at_once_is_kept_and_one_failing_otherwise_ends_the_wait() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(INTERFACE);
        let _listening = UnixListener::bind(&path).expect("bound");
        let mut told = 0_u32;
        let away = || Error::Carried(Carried::Socket(Errno::NOENT));
        let taken = returned(
            &path,
            away(),
            &mut |_: &Presence| told += 1,
            &mut Client::connect,
        );
        assert!(taken.is_ok(), "{taken:?}");
        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("a file");
        let failed = returned(
            &file.join(INTERFACE),
            away(),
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
        let directory = tempfile::tempdir().expect("a directory");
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
            &mut |presence: &Presence| told.push(matches!(presence, Presence::Back)),
            &mut connect,
        );
        assert!(taken.is_ok(), "{taken:?}");
        assert_eq!(asked, 3, "asked until it took the connection");
        assert_eq!(told, [false, true], "told away once, then back");
    }

    /// Requirement: the wait with no bound waits for a socket whose
    /// directory is not there yet -- told away once -- watches the
    /// directory as it is made, and ends at the service's word that the
    /// clock is synchronised, told back. Technique: state transition -- no
    /// directory, the directory made, the socket bound and answering.
    /// Oracle: the varlink specification's reply, and the presences told.
    #[test]
    fn a_socket_whose_directory_is_made_later_is_waited_for() {
        let root = tempfile::tempdir().expect("a directory");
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
            let back = atomos_testkit::waited::received(&presences, Timeout::Answer);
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
            atomos_testkit::waited::received(&presences, Timeout::Answer),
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
        let directory = tempfile::tempdir().expect("a directory");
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
}
