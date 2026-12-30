// SPDX-License-Identifier: Apache-2.0

//! A client: calls sent and replies received over one connection, each
//! wait bounded by a deadline the caller names.
//!
//! The socket itself is given no timeout (§5d rule 38): the client waits
//! in poll(2) for as long as is left of its deadline, and a signal that
//! interrupts the wait makes it wait again for what is left, never longer
//! and never by starting over.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_secret::Buffer;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::connection::{Connection, Descriptors, Error, Filled};
use crate::message::{Call, Message, Reply};

/// A reply received, with the descriptors that came with it.
#[derive(Debug)]
pub struct Answer {
    /// The reply.
    pub reply: Reply,
    /// Its descriptors.
    pub descriptors: Vec<OwnedFd>,
}

/// A client of one Varlink service.
#[derive(Debug)]
pub struct Client {
    connection: Connection,
}

/// Waits until `socket` is ready for `events`, or `deadline` -- the end of
/// `within` from when the wait was asked -- has passed; a signal makes it
/// wait again for what is left (CONTRIBUTING.md §5d rule 38). The one
/// bounded wait of a Varlink peer's socket: the client's own, and a
/// service's or a client's that took the socket over from Varlink.
///
/// # Errors
///
/// [`Error::TimedOut`] with `within` where the deadline passed first, and
/// [`Error::Socket`] with what the kernel answered where it refused the
/// wait.
pub fn ready(
    socket: impl AsFd,
    events: PollFlags,
    deadline: Instant,
    within: Duration,
) -> Result<(), Error> {
    let timeout = Timespec::from(deadline.saturating_duration_since(Instant::now()));
    let ready = atomos_syscall::event::poll(&mut [PollFd::new(&socket, events)], Some(&timeout))
        .map_err(Error::Socket)?;
    if ready == 0 {
        return Err(Error::TimedOut(within));
    }
    Ok(())
}

impl Client {
    /// A client of the service at `path`, its replies at most `limit`
    /// bytes long.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], where it cannot be connected to.
    pub fn connect(path: &Path, limit: usize) -> Result<Self, Error> {
        let stream = UnixStream::connect(path)
            .map_err(|error| Error::Socket(Errno::from_io_error(&error).unwrap_or(Errno::IO)))?;
        Ok(Self::over(stream, limit))
    }

    /// A client over a connected `stream`.
    #[must_use]
    pub fn over(stream: UnixStream, limit: usize) -> Self {
        Self {
            connection: Connection::new(stream, limit, Descriptors::Taken),
        }
    }

    /// Sends `call` with `descriptors`, `within` at most -- or finds it
    /// answered already: a service that will not take a caller may answer
    /// before the call comes, and end the connection without waiting for
    /// it (a refusal, `org.varlink.service.PermissionDenied`); the call
    /// then finds the connection ended, and its answer is what the service
    /// left, which [`Client::receive`] reads.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], and [`Error::Socket`] -- where the service
    /// ended the connection under the call (`EPIPE`, `ECONNRESET`), only
    /// where it left nothing to read.
    pub fn send(
        &mut self,
        call: &Call,
        descriptors: Vec<OwnedFd>,
        within: Duration,
    ) -> Result<(), Error> {
        self.connection.send(&call.json(), descriptors);
        self.flushed(within)
    }

    /// Sends `frame` -- a call that carries a secret,
    /// [`secret_call`](crate::message::secret_call)'s -- `within` at most:
    /// its bytes kept in the secret memory they were written into until
    /// they are sent, and wiped -- or finds it answered already, as
    /// [`Client::send`] does.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`] and [`Error::Socket`], as [`Client::send`]
    /// says them.
    pub fn send_secret(&mut self, frame: Buffer, within: Duration) -> Result<(), Error> {
        self.connection.send_secret(frame, Vec::new());
        self.flushed(within)
    }

    /// What is queued, sent `within` at most, or found answered already
    /// where the service ended the connection under it.
    fn flushed(&mut self, within: Duration) -> Result<(), Error> {
        let deadline = Instant::now() + within;
        loop {
            match self.connection.flush() {
                Ok(true) => return Ok(()),
                Ok(false) => ready(&self.connection, PollFlags::OUT, deadline, within)?,
                Err(error) => return self.answered_before_the_end(error),
            }
        }
    }

    /// Whether the service that ended the connection under a call, as
    /// `error` says, answered before it did: nothing is left to send, and
    /// its answer waits to be read. `error` itself otherwise.
    fn answered_before_the_end(&mut self, error: Error) -> Result<(), Error> {
        let ended = matches!(
            error,
            Error::Socket(errno) if errno == Errno::PIPE || errno == Errno::CONNRESET
        );
        if ended && matches!(self.connection.fill(), Ok(Filled::Read)) {
            return Ok(());
        }
        Err(error)
    }

    /// The next reply, `within` at most.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], [`Error::Ended`] where the service ended the
    /// connection, [`Error::Unexpected`] for a call, and what reading
    /// fails with.
    pub fn receive(&mut self, within: Duration) -> Result<Answer, Error> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(received) = self.connection.received()? {
                return match received.message {
                    Message::Reply(reply) => Ok(Answer {
                        reply,
                        descriptors: received.descriptors,
                    }),
                    Message::Call(_) => Err(Error::Unexpected("call")),
                };
            }
            match self.connection.fill()? {
                Filled::Read => {}
                Filled::Ended => return Err(Error::Ended),
                Filled::Waiting => ready(&self.connection, PollFlags::IN, deadline, within)?,
            }
        }
    }

    /// How many bytes the replies received so far were on the wire, each's
    /// NUL among them -- however much white space a service padded them
    /// with: what a reader bounds a service's answers by.
    #[must_use]
    pub const fn received_bytes(&self) -> u64 {
        self.connection.consumed()
    }

    /// The connection after the reply to a call that asked to `upgrade`:
    /// the socket, and the bytes read past that reply, the first of the
    /// protocol it carries from then on ([`Connection::upgraded`]).
    #[must_use]
    pub fn upgraded(self) -> (UnixStream, Vec<u8>) {
        self.connection.upgraded()
    }

    /// `call` sent with `descriptors`, and its first reply, each `within`
    /// at most.
    ///
    /// # Errors
    ///
    /// What [`Client::send`] and [`Client::receive`] fail with.
    pub fn call(
        &mut self,
        call: &Call,
        descriptors: Vec<OwnedFd>,
        within: Duration,
    ) -> Result<Answer, Error> {
        self.send(call, descriptors, within)?;
        self.receive(within)
    }
}
