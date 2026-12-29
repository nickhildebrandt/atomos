// SPDX-License-Identifier: GPL-3.0-or-later

//! The sound server's socket in the daemon's one wait (decision 0215):
//! PipeWire's own, `pipewire-0` in the person's runtime directory
//! (decision 0241, amended 2026-12-29; the Settings reach it there from
//! 03-pipewirestream on), spoken
//! to by [`atomos_pipewire`] without ever waiting
//! ([`atomos_pipewire::sound::session`]). Its descriptor is waited on
//! beside the daemon's others, for reading always and for writing while
//! something waits to be written; whatever woke the wait,
//! [`Connection::serve`] follows.
//!
//! **Idle means silent** (rulebook R22.5): with the server reached, every
//! request answered and no change held, nothing here asks for a wake; the
//! server says each change. The wait is bounded only while something asked
//! waits for its answer -- by its deadline --, while a change is held over
//! the readings -- by the same bound, after which the server's word is
//! shown ([`Shown::settle`]) --, and while the server is not reached -- by
//! the next attempt.
//!
//! **What fails, and what it does then.**
//!
//! - The socket not there, refused, or its queue of connections full:
//!   said, and tried again after the daemon's first wait, then at doubling
//!   intervals up to its longest (the power service's
//!   [`crate::program::Pace`]), set back once a session lasted the first
//!   wait.
//! - The server ending a session that had read its state -- restarted, as a
//!   socket-activated server is at once --: said, and reached again at
//!   once, at most once in the first wait, so that a server that ends every
//!   session is tried at the doubling intervals; where that fails, as
//!   above.
//! - Something asked unanswered past its deadline -- [`ANSWER`] on a
//!   machine since the server's last answer, a server that hangs --,
//!   judged after what came is read, a message that breaks the protocol, a
//!   server that reads nothing of what waits: said, the session ended, and
//!   the server tried again as above.
//! - A change the server refuses: said, and every change held let go, so
//!   that its word is shown.
//!
//! Meanwhile nothing is known of the sound, which the object publishes as
//! none, and a change asked is refused as having no server.

use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::settingsd::{
    SETTINGSD_SOUND_CHANGE_REFUSED, SETTINGSD_SOUND_SERVER_REACHED,
    SETTINGSD_SOUND_SERVER_UNREACHED, SETTINGSD_SOUND_SESSION_ENDED,
};
use atomos_pipewire::connection::{self, Connection as Socket, SOCKET};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::sound::session::{self, Session};
use atomos_syscall::event::PollFlags;

use super::session::{NAME, Shown};
use super::{Change, Refusal, Snapshot, requests};

/// How long something asked waits for its answer: decision 0217's ten
/// seconds.
pub const ANSWER: Duration = Duration::from_secs(10);

/// The server reached, or the next attempt.
#[derive(Debug)]
enum Reached {
    /// A session over the socket.
    Open {
        /// The connection, which never waits; boxed, as the session and
        /// what is shown are: a connection waiting holds an instant alone.
        socket: Box<Socket>,
        /// The sound read on it.
        session: Box<Session>,
        /// What is shown of it.
        shown: Box<Shown>,
        /// When it was opened.
        opened: Instant,
        /// Since when something asked waits for its answer -- since the
        /// server's last answer, where it answered since --; none where
        /// everything is answered.
        asked: Option<Instant>,
        /// How many answers the session had when it was last served.
        answers: u64,
    },
    /// Not reached: tried again at the instant.
    Waiting(Instant),
}

/// The sound server's connection.
#[derive(Debug)]
pub struct Connection {
    /// The person's runtime directory, where the server's socket is.
    runtime: PathBuf,
    /// The first wait before the server is tried again, and the longest.
    waits: (Duration, Duration),
    /// The wait before the next attempt after this one fails.
    retry: Duration,
    /// How long something asked waits for its answer, and a change is
    /// held.
    answer: Duration,
    /// When the server was last reached again at once after a session
    /// ended.
    at_once: Option<Instant>,
    /// The server reached, or the next attempt.
    reached: Reached,
}

impl Connection {
    /// The server's socket in the runtime directory `runtime` tried at
    /// once, then after `waits` -- the first wait, doubled up to the
    /// longest -- each said to `journal`; everything asked answered within
    /// `answer`.
    pub fn start(
        runtime: &Path,
        waits: (Duration, Duration),
        answer: Duration,
        now: Instant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Self {
        let mut connection = Self {
            runtime: runtime.to_owned(),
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
    pub fn snapshot(&self) -> Option<&Snapshot> {
        match &self.reached {
            Reached::Open { shown, .. } => shown.snapshot(),
            Reached::Waiting(_) => None,
        }
    }

    /// Whether the server is reached and answered everything asked of it:
    /// its state read whole, each change written followed by its answer.
    #[must_use]
    pub const fn answered(&self) -> bool {
        matches!(self.reached, Reached::Open { asked: None, .. })
    }

    /// The descriptor to wait on, and for what: reading, and writing while
    /// something waits to be written; none while the server is not
    /// reached.
    #[must_use]
    pub fn watched(&self) -> Option<(BorrowedFd<'_>, PollFlags)> {
        match &self.reached {
            Reached::Open { socket, .. } => {
                let flags = if socket.wants_write() {
                    PollFlags::IN | PollFlags::OUT
                } else {
                    PollFlags::IN
                };
                Some((socket.as_fd(), flags))
            }
            Reached::Waiting(_) => None,
        }
    }

    /// How long the wait may last at most, from `now`: nothing where what
    /// the server sent waits to be served -- more than one round takes --,
    /// else until what was asked first is past its deadline or the change
    /// held longest is past its bound, or until the next attempt; none
    /// where nothing is due.
    #[must_use]
    pub fn longest(&self, now: Instant) -> Option<Duration> {
        let due = match &self.reached {
            Reached::Open { socket, .. } if socket.pending() => return Some(Duration::ZERO),
            Reached::Open { shown, asked, .. } => asked
                .iter()
                .copied()
                .chain(shown.held())
                .min()
                .map(|since| since + self.answer),
            Reached::Waiting(at) => Some(*at),
        }?;
        Some(due.saturating_duration_since(now))
    }

    /// What is due at `now` done: what waits written, what came read, a
    /// wait past its deadline or an attempt due taken. Whether the state
    /// shown changed.
    pub fn serve(&mut self, now: Instant, journal: &mut dyn atomos_journal::Journal) -> bool {
        let (socket, session, shown, opened, asked, answers) = match &mut self.reached {
            Reached::Open {
                socket,
                session,
                shown,
                opened,
                asked,
                answers,
            } => (socket, session, shown, *opened, asked, answers),
            Reached::Waiting(at) => {
                // A session opened has read nothing yet: nothing shown
                // changes.
                if now >= *at {
                    self.attempt(now, journal);
                }
                return false;
            }
        };
        let had = shown.snapshot().is_some();
        let served = socket
            .flush()
            .map_err(session::Error::from)
            .and_then(|()| session.serve(socket))
            .and_then(|refused| {
                socket
                    .flush()
                    .map(|()| refused)
                    .map_err(session::Error::from)
            });
        let refused = match served {
            Ok(refused) => refused,
            Err(why) => {
                self.ended(&Ended::Session(why), had, opened, now, journal);
                return had;
            }
        };
        let mut changed = false;
        for refusal in &refused {
            journal.say(
                Priority::Warning,
                &SETTINGSD_SOUND_CHANGE_REFUSED,
                format_args!(
                    "the sound server refused a change ({refusal}); what it holds is shown again"
                ),
            );
            changed |= shown.refused();
        }
        if let Some(sound) = session.sound() {
            changed |= shown.read(sound);
        }
        // Judged after what came is read: an answer that came in time,
        // read late, is no server's fault; and from the last answer, as
        // what an answer brings may ask more.
        if session.answers() != *answers {
            *answers = session.answers();
            *asked = asked.map(|_| now);
        }
        if session.answered() {
            *asked = None;
        } else if now.saturating_duration_since(*asked.get_or_insert(now)) >= self.answer {
            self.ended(&Ended::Unanswered(self.answer), had, opened, now, journal);
            return had;
        }
        // A change past its bound: the server's word shown.
        let settled = now
            .checked_sub(self.answer)
            .is_some_and(|before| shown.settle(before));
        changed || settled
    }

    /// `change` asked at `now`: what it is written as written, and taken
    /// into the state shown. Whether that changed it.
    ///
    /// # Errors
    ///
    /// [`Refusal`] where no server is reached or said its state, or the
    /// change names no device of the server's; [`Refusal::NoServer`] where
    /// writing it ended the session -- the server reads nothing, or the
    /// socket broke --, the change lost with it.
    pub fn ask(
        &mut self,
        change: &Change,
        now: Instant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<bool, Refusal> {
        let Reached::Open {
            socket,
            session,
            shown,
            opened,
            asked,
            ..
        } = &mut self.reached
        else {
            return Err(Refusal::NoServer);
        };
        let writes = requests(shown.snapshot().ok_or(Refusal::NoServer)?, change)?;
        for write in &writes {
            match session.change(socket, write) {
                Ok(()) => {}
                // The daemon's own word holds no device or defaults to
                // write it to -- none, or one gone, whose reading is on its
                // way: written nothing.
                Err(
                    session::Error::Refused(_)
                    | session::Error::Unbound(_)
                    | session::Error::Text(_),
                ) => return Err(Refusal::NoDevice),
                Err(why @ session::Error::Connection(_)) => {
                    let opened = *opened;
                    self.ended(&Ended::Session(why), true, opened, now, journal);
                    return Err(Refusal::NoServer);
                }
            }
        }
        asked.get_or_insert(now);
        shown.change(&writes, now);
        Ok(!writes.is_empty())
    }

    /// The server tried at `now`: a session opened, or the next attempt set.
    fn attempt(&mut self, now: Instant, journal: &mut dyn atomos_journal::Journal) {
        match connected(&self.runtime) {
            Ok((socket, registry)) => {
                journal.say(
                    Priority::Info,
                    &SETTINGSD_SOUND_SERVER_REACHED,
                    format_args!(
                        "speaking to the sound server at {}",
                        self.runtime.join(SOCKET).display()
                    ),
                );
                self.reached = Reached::Open {
                    socket: Box::new(socket),
                    session: Box::new(Session::new(registry)),
                    shown: Box::new(Shown::new()),
                    opened: now,
                    asked: Some(now),
                    answers: 0,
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
                    "the sound server at {} is not reached ({}): the sound is not known, tried \
                     again in {} s",
                    self.runtime.join(SOCKET).display(),
                    said(why),
                    wait.as_secs_f64()
                ),
            );
        }
        self.reached = Reached::Waiting(now + wait);
        self.retry = (wait * 2).min(self.waits.1);
    }
}

/// Why a session with the sound server ended, or a server was not reached.
#[derive(Debug, thiserror::Error)]
enum Ended {
    /// Something asked was not answered in time.
    #[error("a request was not answered within {} s", .0.as_secs_f64())]
    Unanswered(Duration),
    /// The connection failed: the server ended it, or broke its protocol
    /// -- or the session asked of an object it never bound, its own fault.
    #[error("the connection failed")]
    Session(#[from] session::Error),
}

/// Why the server was not reached.
#[derive(Debug, thiserror::Error)]
enum Unreached {
    /// The runtime directory could not be opened.
    #[error("the runtime directory could not be opened")]
    Directory(#[from] std::io::Error),
    /// The socket could not be connected to.
    #[error(transparent)]
    Socket(#[from] connection::Error),
}

/// A connection to the server's socket in `runtime` started -- connected,
/// greeted and its registry asked for, waiting for nothing: a server that
/// cannot take the connection at once, its queue full, is refused as one
/// not there, so that a hung server never holds the daemon -- and the
/// sequence of the sync that ends its registry.
fn connected(runtime: &Path) -> Result<(Socket, i32), Unreached> {
    let directory = File::open(runtime)?;
    let properties = Properties::new()
        .with(word("application.name"), word(NAME))
        .with(
            word("application.id"),
            word("de.ts13.atomos.SettingsDaemon"),
        );
    Ok(Socket::start(directory.as_fd(), SOCKET, &properties)?)
}

/// A word of the program's own as the protocol's text: no nought is in
/// one.
fn word(word: &'static str) -> atomos_pipewire::pod::Text {
    word.parse().unwrap_or_default()
}
