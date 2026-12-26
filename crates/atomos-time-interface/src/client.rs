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

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_varlink::connection::Error as Carried;
use atomos_varlink::message::Call;
use serde_json::Map;

use crate::wire::{LONGEST, Malformed};
use crate::{STATUS, Standing, Synchronisation, WATCH};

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
}

impl Error {
    /// Whether no answer came in time, the connection standing.
    #[must_use]
    pub const fn timed_out(&self) -> bool {
        matches!(self, Self::Carried(Carried::TimedOut(_)))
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
/// connection, its answers waited for while time is left.
///
/// # Errors
///
/// [`Error`], where the service could not be reached, ended a connection
/// before it answered, or answered what is no synchronisation.
pub fn wait(path: &Path, within: Duration, answered_within: Duration) -> Result<Waited, Error> {
    followed(path, Some(within), answered_within)
}

/// How long one read of a watch waits where nothing bounds the wait it is
/// part of ([`synchronised`]): an hour, after which the same watch is read
/// again -- nothing asked anew, no connection made anew. So that every wait
/// of the client is bounded, as every wait of atomos's is (CONTRIBUTING.md
/// §14), and the wait as a whole is not; the clock's changes come as the
/// service says them, never by this.
const READ_AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);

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
/// it.
///
/// # Errors
///
/// [`Error`], where the service could not be reached, its call not sent
/// within `sent_within`, the connection ended before the service answered,
/// or the service answered what is no synchronisation.
pub fn synchronised(path: &Path, sent_within: Duration) -> Result<Synchronisation, Error> {
    // Nothing but the clock synchronised ends a wait with no bound, which
    // is so waited for again where anything else would.
    loop {
        if let Waited::Synchronised(said) = followed(path, None, sent_within)? {
            return Ok(said);
        }
    }
}

/// The clock followed at `path` until the service says it is synchronised
/// -- or, where the wait is bounded (`within`), that nothing can set it, or
/// `within` is up, the first answer waited for `answered_within` at least;
/// with no bound, past both, and past any time a first answer takes. The
/// call sent within `answered_within`; a watch the service ended after
/// answering made again on a new connection.
fn followed(
    path: &Path,
    within: Option<Duration>,
    answered_within: Duration,
) -> Result<Waited, Error> {
    let started = Instant::now();
    let first_by = within.map(|within| (started + within).max(started + answered_within));
    let mut last: Option<Synchronisation> = None;
    loop {
        let mut watching = Client::connect(path)?.watch(answered_within)?;
        let mut answered = false;
        loop {
            // A bounded wait's first answer by its deadline or its bound
            // for an answer, the later; every later one by its deadline.
            let by = match (within, &last) {
                (Some(within), Some(_)) => Some(started + within),
                (Some(_), None) => first_by,
                (None, _) => None,
            };
            let left = by.map_or(READ_AGAIN_AFTER, |by| {
                by.saturating_duration_since(Instant::now())
            });
            match watching.next(left) {
                Ok(said) => {
                    answered = true;
                    match said.standing {
                        Standing::Synchronised => return Ok(Waited::Synchronised(said)),
                        Standing::Unsettable { reason } if within.is_some() => {
                            return Ok(Waited::Unsettable { reason });
                        }
                        Standing::Unsettable { .. } | Standing::Unset | Standing::Holdover => {}
                    }
                    if within.is_some_and(|within| started.elapsed() >= within) {
                        return Ok(Waited::NotYet(Some(said)));
                    }
                    last = Some(said);
                }
                // With no bound, the same watch read again.
                Err(error) if error.timed_out() && within.is_none() => {}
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::message::Reply;
    use serde_json::Map;

    use super::{Client, Error};
    use crate::{INTERFACE, Synchronisation};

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
}
