// SPDX-License-Identifier: GPL-3.0-or-later

//! The sound server's socket in the daemon's one wait (decision 0215): the
//! person's `PulseAudio` socket, `pulse/native` in their runtime directory,
//! where PipeWire's `PulseAudio` server listens and where the Settings reach
//! it too (decision 0241). Its descriptor is waited on beside the daemon's
//! others, for reading always and for writing while something waits to be
//! sent; whatever woke the wait, [`Connection::serve`] follows.
//!
//! **Idle means silent** (rulebook R22.5): with the server reached, every
//! request answered and no change held, nothing here asks for a wake; the
//! server says each change. The wait is bounded only while a request waits
//! for its answer -- by its deadline --, while a change is held over the
//! readings -- by the same bound, after which the server's word is shown
//! ([`Session::settle`]) --, and while the server is not reached -- by the
//! next attempt. One round reads at most [`ROUND`] bytes, so that a server
//! that never stops sending holds back none of the daemon's other work: the
//! rest is read in the next round, which the wait starts at once.
//!
//! **What fails, and what it does then.**
//!
//! - The socket not there, refused, or its backlog full: said, and tried
//!   again after the daemon's first wait, then at doubling intervals up to
//!   its longest (the power service's [`crate::program::Pace`]), set back
//!   once a session lasted the first wait.
//! - The server ending a session that had read its state -- restarted, as a
//!   socket-activated server is at once --: said, and reached again at
//!   once, at most once in the first wait, so that a server that ends every
//!   session is tried at the doubling intervals; where that fails, as
//!   above.
//! - A request unanswered past its deadline -- [`ANSWER`] on a machine, a
//!   server that hangs --, judged after what came is read, a packet
//!   that breaks the protocol, a refusal of the session's own requests, a
//!   server that reads nothing of what waits: said, the session ended, and
//!   the server tried again as above.
//!
//! Meanwhile nothing is known of the sound, which the object publishes as
//! none, and a change asked is refused as having no server.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::settingsd::{
    SETTINGSD_SOUND_CHANGE_REFUSED, SETTINGSD_SOUND_SERVER_REACHED,
    SETTINGSD_SOUND_SERVER_UNREACHED, SETTINGSD_SOUND_SESSION_ENDED,
};
use atomos_syscall::event::PollFlags;
use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};

use super::session::{Error, Heard, Session};
use super::{Change, Refusal, Snapshot, requests};

/// How long a request waits for its answer: decision 0217's ten seconds.
pub const ANSWER: Duration = Duration::from_secs(10);

/// How much is read at a time.
const CHUNK: usize = 64 * 1024;

/// How much one round reads at most: four reads.
pub const ROUND: usize = 4 * CHUNK;

/// The server reached, or the next attempt.
#[derive(Debug)]
enum Reached {
    /// A session over the socket.
    Open {
        /// The socket, which never waits.
        stream: UnixStream,
        /// The protocol, boxed: a connection waiting holds an instant alone.
        session: Box<Session>,
        /// When it was opened.
        opened: Instant,
    },
    /// Not reached: tried again at the instant.
    Waiting(Instant),
}

/// The sound server's connection.
#[derive(Debug)]
pub struct Connection {
    /// The server's socket.
    place: PathBuf,
    /// The first wait before the server is tried again, and the longest.
    waits: (Duration, Duration),
    /// The wait before the next attempt after this one fails.
    retry: Duration,
    /// How long a request waits for its answer, and a change is held.
    answer: Duration,
    /// When the server was last reached again at once after a session
    /// ended.
    at_once: Option<Instant>,
    /// The server reached, or the next attempt.
    reached: Reached,
}

impl Connection {
    /// The server at `place` tried at once, then after `waits` -- the first
    /// wait, doubled up to the longest -- each said to `journal`; each
    /// request answered within `answer`.
    pub fn start(
        place: &Path,
        waits: (Duration, Duration),
        answer: Duration,
        now: Instant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Self {
        let mut connection = Self {
            place: place.to_owned(),
            waits,
            retry: waits.0,
            answer,
            at_once: None,
            reached: Reached::Waiting(now),
        };
        connection.attempt(now, journal);
        connection
    }

    /// The state last read, where the server is reached and said it.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&Snapshot> {
        match &self.reached {
            Reached::Open { session, .. } => session.snapshot(),
            Reached::Waiting(_) => None,
        }
    }

    /// The descriptor to wait on, and for what: reading, and writing while
    /// something waits to be sent; none while the server is not reached.
    #[must_use]
    pub fn watched(&self) -> Option<(BorrowedFd<'_>, PollFlags)> {
        match &self.reached {
            Reached::Open {
                stream, session, ..
            } => {
                let flags = if session.outgoing().is_empty() {
                    PollFlags::IN
                } else {
                    PollFlags::IN | PollFlags::OUT
                };
                Some((stream.as_fd(), flags))
            }
            Reached::Waiting(_) => None,
        }
    }

    /// How long the wait may last at most, from `now`: until the oldest
    /// request's deadline or the bound of the change held longest, or until
    /// the next attempt; none where nothing is due.
    #[must_use]
    pub fn longest(&self, now: Instant) -> Option<Duration> {
        let due = match &self.reached {
            Reached::Open { session, .. } => session
                .oldest()
                .into_iter()
                .chain(session.held())
                .min()
                .map(|sent| sent + self.answer),
            Reached::Waiting(at) => Some(*at),
        }?;
        Some(due.saturating_duration_since(now))
    }

    /// What is due at `now` done: what came read, what waits sent, a request
    /// past its deadline or an attempt due taken. Whether the state shown
    /// changed.
    pub fn serve(&mut self, now: Instant, journal: &mut dyn atomos_journal::Journal) -> bool {
        let (stream, session, opened) = match &mut self.reached {
            Reached::Open {
                stream,
                session,
                opened,
            } => (stream, session, *opened),
            Reached::Waiting(at) => {
                // A session opened has read nothing yet: nothing shown
                // changes.
                if now >= *at {
                    self.attempt(now, journal);
                }
                return false;
            }
        };
        let had = session.snapshot().is_some();
        let served = exchanged(stream, session, now, self.answer);
        let read = match served {
            Ok(read) => read,
            Err(why) => {
                self.ended(&why, had, opened, now, journal);
                return had;
            }
        };
        // A change past its bound: the server's word shown.
        let settled = now
            .checked_sub(self.answer)
            .is_some_and(|before| session.settle(before));
        for heard in &read {
            if let Heard::Refused(code) = heard {
                journal.say(
                    Priority::Warning,
                    &SETTINGSD_SOUND_CHANGE_REFUSED,
                    format_args!(
                        "the sound server refused a change (error {code}); what it holds is read again"
                    ),
                );
            }
        }
        !read.is_empty() || settled
    }

    /// `change` asked at `now`: its requests sent, and taken into the state
    /// shown. Whether that changed it.
    ///
    /// # Errors
    ///
    /// [`Refusal`] where no server is reached or said its state, or the
    /// change names no device of the server's; [`Refusal::NoServer`] where
    /// sending it ended the session -- the server reads nothing, or the
    /// socket broke --, the change lost with it.
    pub fn ask(
        &mut self,
        change: &Change,
        now: Instant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<bool, Refusal> {
        let Reached::Open {
            stream,
            session,
            opened,
        } = &mut self.reached
        else {
            return Err(Refusal::NoServer);
        };
        let asked = requests(session.snapshot().ok_or(Refusal::NoServer)?, change)?;
        let sent = session
            .change(&asked, now)
            .map_err(Ended::from)
            .and_then(|()| written(stream, session));
        if let Err(why) = sent {
            let opened = *opened;
            self.ended(&why, true, opened, now, journal);
            return Err(Refusal::NoServer);
        }
        Ok(!asked.is_empty())
    }

    /// The server tried at `now`: a session opened, or the next attempt set.
    fn attempt(&mut self, now: Instant, journal: &mut dyn atomos_journal::Journal) {
        match connected(&self.place) {
            Ok(stream) => {
                journal.say(
                    Priority::Info,
                    &SETTINGSD_SOUND_SERVER_REACHED,
                    format_args!("speaking to the sound server at {}", self.place.display()),
                );
                // What the session opens with is sent as the wait finds the
                // socket writable, at once.
                self.reached = Reached::Open {
                    stream,
                    session: Box::new(Session::new(now)),
                    opened: now,
                };
            }
            Err(error) => self.later(Some(&error), now, journal),
        }
    }

    /// The session `opened` then ended for `why` at `now`: the server
    /// reached again at once where the session `had` read its state -- a
    /// server restarted --, unless it was so reached within the first wait;
    /// else at the next attempt. A session that lasted the first wait sets
    /// the waits back to the first.
    fn ended(
        &mut self,
        why: &Ended,
        had: bool,
        opened: Instant,
        now: Instant,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        journal.say(
            Priority::Warning,
            &SETTINGSD_SOUND_SESSION_ENDED,
            format_args!("the sound server's session ended: {}", said(why)),
        );
        self.reached = Reached::Waiting(now);
        if now.saturating_duration_since(opened) >= self.waits.0 {
            self.retry = self.waits.0;
        }
        let lately = self
            .at_once
            .is_some_and(|at| now.saturating_duration_since(at) < self.waits.0);
        if had && !lately {
            self.at_once = Some(now);
            self.attempt(now, journal);
        } else {
            self.later(None, now, journal);
        }
    }

    /// The next attempt set after the wait due, said with `why` where there
    /// is one; the wait after it doubled, up to the longest.
    fn later(
        &mut self,
        why: Option<&dyn std::error::Error>,
        now: Instant,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let wait = self.retry;
        if let Some(why) = why {
            journal.say(
                Priority::Notice,
                &SETTINGSD_SOUND_SERVER_UNREACHED,
                format_args!(
                    "the sound server at {} is not reached ({}): the sound is not known, tried again in {} s",
                    self.place.display(),
                    said(why),
                    wait.as_secs_f64()
                ),
            );
        }
        self.reached = Reached::Waiting(now + wait);
        self.retry = (wait * 2).min(self.waits.1);
    }
}

atomos_error::error! {
    /// Why a session with the sound server ended, or a server was not reached.
    #[derive(Debug)]
    enum Ended {
        /// The oldest request was not answered in time.
        #[error("a request was not answered within {} s", .0.as_secs_f64())]
        Unanswered(Duration),
        /// The server shut its end.
        #[error("the server ended the connection")]
        Closed,
        /// What the server sent ended the session.
        #[error("the session failed")]
        Session(#[from] Error),
        /// The socket failed.
        #[error("the socket failed")]
        Socket(#[from] std::io::Error),
    }
}

/// What `stream` and `session` exchange at `now`: what waits sent, what came
/// read and heard, the oldest request judged by its deadline, `answer`
/// after it was sent.
fn exchanged(
    stream: &mut UnixStream,
    session: &mut Session,
    now: Instant,
    answer: Duration,
) -> Result<Vec<Heard>, Ended> {
    written(stream, session)?;
    let mut heard = Vec::new();
    let mut chunk = vec![0; CHUNK];
    let mut taken = 0;
    while taken < ROUND {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Ended::Closed),
            Ok(count) => {
                taken += count;
                heard.extend(session.received(&chunk[..count], now)?);
            }
            // A socket that never waits is never interrupted either.
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => return Err(Ended::Socket(error)),
        }
    }
    // Judged after what came is read: an answer that came in time, read
    // late, is no server's fault.
    if session
        .oldest()
        .is_some_and(|sent| now.saturating_duration_since(sent) >= answer)
    {
        return Err(Ended::Unanswered(answer));
    }
    // What the server's packets asked -- a reading -- sent at once.
    written(stream, session)?;
    Ok(heard)
}

/// What waits in `session` written to `stream`, as much as it takes now;
/// the rest when the wait finds it writable again.
fn written(stream: &mut UnixStream, session: &mut Session) -> Result<(), Ended> {
    while !session.outgoing().is_empty() {
        match stream.write(session.outgoing()) {
            Ok(count) => session.sent(count),
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => return Err(Ended::Socket(error)),
        }
    }
    Ok(())
}

/// A socket connected to `place` that never waits: a connection the server
/// cannot take at once -- its backlog full -- is refused as one not there,
/// so that a hung server never holds the daemon.
fn connected(place: &Path) -> Result<UnixStream, std::io::Error> {
    let address = SocketAddrUnix::new(place).map_err(std::io::Error::from)?;
    let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
        .map_err(std::io::Error::from)?;
    let stream = UnixStream::from(socket);
    stream.set_nonblocking(true)?;
    atomos_syscall::net::connect(&stream, &address).map_err(std::io::Error::from)?;
    Ok(stream)
}
