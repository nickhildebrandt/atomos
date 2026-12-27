// SPDX-License-Identifier: Apache-2.0

//! One connection answered: the answerer's work, a process of its own for
//! each connection, which systemd starts with the connection as its
//! standard input (`Accept=yes`) and bounds -- connections at once, and of
//! one user (`MaxConnections=`, `MaxConnectionsPerSource=`) -- so that no
//! caller holds another's answer up, and a caller's fault ends its own
//! process alone (decision 0369).
//!
//! Each call is answered in turn, from the rates held, read anew for each:
//! `Rates` with the day, whether it is the newest the ECB has published by
//! the machine's clock, and each rate; `NotHeld` where none are held; the
//! service interface every Varlink service answers. The answerer reaches no
//! network and fetches nothing: what a caller asks makes nothing leave the
//! machine. The connection ends when its caller ends it, breaks the
//! protocol, sends a message longer than [`LONGEST`], or when
//! [`PATIENCE`] since it began is over, whatever it sent.

use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{self, Connection, Descriptors, Filled, Received};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::Info;
use jiff::Timestamp;

use crate::cache::{self, Cache};
use crate::calendar;
use crate::interface::{self, DEFINITION, LONGEST, Request};

/// How long a connection is answered, from its start: a caller asks once
/// and goes.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// Why a connection ended otherwise than by its caller.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection broke the protocol, or its socket failed.
    #[error("the connection was ended")]
    Varlink(#[from] connection::Error),
    /// A wait on the socket failed.
    #[error("the connection could not be waited on")]
    Waited(#[source] Errno),
}

impl atomos_error::Sided for Error {
    /// The connection's ending, as Varlink says on whose side it lies: a
    /// protocol broken, a connection ended early or past its patience is
    /// the caller's (decision 0369), a socket that is none the service's.
    /// A wait that failed is the service's own.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::Varlink(ended) => atomos_error::Sided::side(ended),
            Self::Waited(_) => atomos_error::Side::Own,
        }
    }
}

/// What the answerer says of itself to `org.varlink.service.GetInfo`.
fn info() -> Info {
    Info {
        vendor: "atomos".to_owned(),
        product: "atomos-exchange-rates".to_owned(),
        version: atomos_version::STATED.to_owned(),
        url: env!("CARGO_PKG_REPOSITORY").to_owned(),
        interfaces: vec![DEFINITION],
    }
}

/// The calls of `stream` answered from `cache`, by the clock `now` reads,
/// within `patience` of its start. A document held that does not read is
/// answered as none, and said by `say` once a connection, however often
/// its caller asks: a caller cannot fill the journal.
///
/// # Errors
///
/// [`Error`], where the connection was not ended by its caller.
pub fn answer(
    stream: UnixStream,
    cache: &Cache,
    now: &dyn Fn() -> Timestamp,
    patience: Duration,
    say: &mut dyn FnMut(&cache::Error),
) -> Result<(), Error> {
    let deadline = Instant::now() + patience;
    let mut connection = Connection::new(stream, LONGEST, Descriptors::Refused);
    let info = info();
    let mut unsaid = true;
    let mut once = |error: &cache::Error| {
        if std::mem::take(&mut unsaid) {
            say(error);
        }
    };
    loop {
        let Some(received) = next(&mut connection, deadline, patience)? else {
            return Ok(());
        };
        let Message::Call(call) = received.message else {
            return Err(Error::Varlink(connection::Error::Unexpected("reply")));
        };
        if call.oneway {
            continue;
        }
        let reply = info.answer(&call).unwrap_or_else(|| {
            interface::called(&call).map_or_else(
                |failure| failure.reply(),
                |Request::Rates| held(cache, now(), &mut once),
            )
        });
        connection.send(&reply.json(), Vec::new());
        waited(
            &mut connection,
            PollFlags::OUT,
            deadline,
            patience,
            |connection| Ok(connection.flush()?.then_some(())),
        )?;
    }
}

/// The reply to `Rates` at `now`: the rates held in `cache`, or `NotHeld`.
fn held(cache: &Cache, now: Timestamp, say: &mut dyn FnMut(&cache::Error)) -> Reply {
    match cache.held() {
        Ok(Some(rates)) => {
            // Rates of a day after today in Frankfurt are none the ECB has
            // published: the machine's clock is behind them.
            let newest = (calendar::newest(now)..=calendar::today(now)).contains(&rates.date);
            interface::rates(&rates, newest)
        }
        Ok(None) => interface::not_held(),
        Err(error) => {
            say(&error);
            interface::not_held()
        }
    }
}

/// The next message of `connection`; none once its caller ended it.
fn next(
    connection: &mut Connection,
    deadline: Instant,
    patience: Duration,
) -> Result<Option<Received>, Error> {
    waited(
        connection,
        PollFlags::IN,
        deadline,
        patience,
        |connection| {
            loop {
                if let Some(received) = connection.received()? {
                    return Ok(Some(Some(received)));
                }
                match connection.fill()? {
                    Filled::Read => {}
                    Filled::Ended => return Ok(Some(None)),
                    Filled::Waiting => return Ok(None),
                }
            }
        },
    )
}

/// What `step` gives once it gives it, `connection` waited on for
/// `events` between its tries, until `deadline` at most.
fn waited<T>(
    connection: &mut Connection,
    events: PollFlags,
    deadline: Instant,
    patience: Duration,
    mut step: impl FnMut(&mut Connection) -> Result<Option<T>, connection::Error>,
) -> Result<T, Error> {
    loop {
        if let Some(done) = step(connection)? {
            return Ok(done);
        }
        let polled = retry_on_intr(|| {
            let left = deadline.saturating_duration_since(Instant::now());
            let left = Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(left.subsec_nanos()),
            };
            atomos_syscall::event::poll(
                &mut [PollFd::new(&connection.as_fd(), events)],
                Some(&left),
            )
        });
        ready(polled, patience)?;
    }
}

/// What a wait that ended with `polled` -- how many sockets were ready, or
/// why the wait failed -- leaves: the next try, or the end of the
/// connection once `patience` is over with none ready.
fn ready(polled: Result<usize, Errno>, patience: Duration) -> Result<(), Error> {
    match polled {
        Ok(0) => Err(Error::Varlink(connection::Error::TimedOut(patience))),
        Ok(_) => Ok(()),
        Err(errno) => Err(Error::Waited(errno)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall_process::Errno;
    use atomos_varlink::connection;

    use super::{Error, ready};

    /// Verifies: REQ-RATES-10, REQ-RATES-13. Technique: partition, a wait
    /// that saw the socket ready, one that saw none before the deadline,
    /// one that failed. Oracle: specification, the next try, the
    /// connection ended for its patience, the service's own fault.
    #[test]
    fn a_wait_gives_the_next_try_the_end_of_patience_or_its_failure() {
        let patience = Duration::ZERO;
        assert!(ready(Ok(1), patience).is_ok());
        assert!(matches!(
            ready(Ok(0), patience),
            Err(Error::Varlink(connection::Error::TimedOut(Duration::ZERO)))
        ));
        assert!(matches!(
            ready(Err(Errno::NOMEM), patience),
            Err(Error::Waited(Errno::NOMEM))
        ));
    }
}
