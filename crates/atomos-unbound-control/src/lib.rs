// SPDX-License-Identifier: Apache-2.0

//! Unbound's remote control, spoken over its local socket by atomos's own
//! client (decision 0313), in place of Debian's `unbound-control`.
//!
//! Unbound listens for commands on the socket its configuration names in
//! `control-interface:` -- on every atomos machine [`SOCKET`], a path, over
//! which Unbound speaks no TLS. One connection carries one command: the
//! client writes the six bytes `UBCT1 ` (the protocol's magic and version
//! 1), then the command on one line; Unbound runs it, writes its answer and
//! closes the connection. Its own client takes an answer whose first line
//! begins with `error` for a refusal, and any other for the command done
//! (`smallapp/unbound-control.c`, `go_cmd`; `daemon/remote.c`,
//! `handle_req`, of Unbound 1.26).
//!
//! - [`command`]: the commands atomos gives -- a zone read again, records
//!   added and taken away, the configuration read again and the status
//!   that answers once it is, a zone of a view's set and taken away, what
//!   it learnt of the servers it asks forgotten and its authority zones
//!   listed --
//!   each written as the one line Unbound reads as that command, and a
//!   line for each record it carries, and nothing else: a name's every
//!   byte that is no letter, digit, `-` or `_` escaped, so that no space or
//!   line ends it early, within the lines Unbound reads.
//! - [`reply`]: Unbound's answer read: done, said, or refused with its
//!   reason; and a list of its authority zones read, a zone a line.
//! - [`tell`]: one command given and its answer read, once connected
//!   within a bound of time the caller sets, and of bytes the crate does
//!   ([`reply::MOST`]),
//!   and judged by what it asked: records are done only where Unbound took
//!   every one ([`command::judged`]).
//!
//! What it does not do: Unbound's control over TCP and TLS, which no atomos
//! machine opens; and running the commands' effects twice -- a command
//! whose connection broke may or may not have run, as with Unbound's own
//! client, and the caller, which knows whether it can be given again, says
//! so.
//!
//! The commands it knows are the ones atomos gives: a new user adds its
//! command to [`command::Command`], with its line and its tests. Among
//! them, the flushes a way out's return tells: what Unbound learnt of its
//! servers, the questions waiting on them and the failed answers it kept,
//! forgotten, and a name forgotten for a claim to ask it anew.

#![forbid(unsafe_code)]

pub mod command;
pub mod reply;

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::command::Command;
use crate::reply::{Malformed, Reply};

/// Unbound's control socket on every atomos machine, which its
/// configuration names (`control-interface:`) and its unit's runtime
/// directory holds; its group's members reach it.
pub const SOCKET: &str = "/run/unbound/control";

/// Unbound's configuration on every atomos machine, which reads
/// [`FRAGMENTS`] last: named here for its writer and for the reload, which
/// names it where Unbound could not read it again.
pub const CONFIGURATION: &str = "/etc/unbound/unbound.conf";

/// The directory of fragments Unbound's configuration on every atomos
/// machine reads last (`include-toplevel:`): a served network's file, and
/// on a test image the world's key and a breaker's moment. Named here, as
/// the socket is, for the configuration's writer and for the reload, which
/// names it where Unbound could not read what it was told to read again.
pub const FRAGMENTS: &str = "/etc/unbound/atomos.d";

atomos_error::error! {
    /// Why a command was not given, or its answer not read. A refusal of
    /// Unbound's is no error here, but the [`Reply`] it gave.
    #[derive(Debug)]
    pub enum Error {
        /// The socket could not be connected to: Unbound not running, or the
        /// caller in no group that may reach it.
        #[error("Unbound's control socket {} could not be reached", socket.display())]
        Unreachable {
            /// The socket.
            socket: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The command could not be written, or the answer not read, through
        /// to its end.
        #[error("the exchange with Unbound broke off")]
        Broken(#[source] std::io::Error),
        /// Unbound did not end its answer within the time given.
        #[error("Unbound did not answer within {} ms", within.as_millis())]
        Unanswered {
            /// The time given.
            within: Duration,
        },
        /// Unbound's answer is none it gives.
        #[error("Unbound's answer could not be read")]
        Malformed(#[from] Malformed),
    }
}

/// `command` given to the Unbound listening on `socket`, and its answer
/// judged by what it asked ([`command::judged`]) -- an empty answer is the
/// said one of no lines where Unbound answers so what it has nothing to
/// list ([`command::answers_nothing_where_none`]), and no answer otherwise:
/// the command and the answer within `within` together, and at most
/// [`reply::MOST`] bytes of answer read. Each write and each read waits no longer than what is left
/// of `within`, and is made again with what is left where a signal
/// interrupted it -- a stop and a continue of the caller's process, which
/// a socket with a timeout answers with `EINTR` (signal(7)). Connecting to a
/// local socket waits only while Unbound's queue of connections not yet
/// accepted is full -- and that wait `within` does not bound, which the
/// standard library's socket gives no way to (decision 0313's threats):
/// the time it took is counted against `within` once connected.
///
/// # Errors
///
/// [`Error`]: a socket not reached; an exchange broken off; no whole answer
/// within `within`; or an answer that does not read. A refusal of
/// Unbound's is `Ok`, as [`Reply::Refused`].
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-unbound-control depends on atomos-dns alone, never on atomos-cryptography's OpenSSL: each write and each read of its one socket is given what is left of the exchange's time and made again where a signal interrupted it (tests/interrupted.rs; CONTRIBUTING.md §5d rule 38)"
)]
pub fn tell(socket: &Path, command: &Command, within: Duration) -> Result<Reply, Error> {
    let request = command::request(command);
    // A time too long to be a moment bounds each step by itself.
    let deadline = Instant::now().checked_add(within);
    let mut stream = UnixStream::connect(socket).map_err(|source| Error::Unreachable {
        socket: socket.to_owned(),
        source,
    })?;
    let mut written = 0;
    while let Some(rest) = request.get(written..).filter(|rest| !rest.is_empty()) {
        written += bounded(deadline, within, |left| {
            stream.set_write_timeout(Some(left))?;
            stream.write(rest)
        })?;
    }
    let mut answer = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let read = bounded(deadline, within, |left| {
            stream.set_read_timeout(Some(left))?;
            stream.read(&mut chunk)
        })?;
        let Some(read) = chunk.get(..read).filter(|read| !read.is_empty()) else {
            break;
        };
        answer.extend_from_slice(read);
        if answer.len() > reply::MOST {
            break;
        }
    }
    let reply = match reply::read(&answer) {
        // A list of what Unbound has none of: no line, and no `ok` after.
        Err(Malformed::Empty) if command::answers_nothing_where_none(command) => {
            Reply::Said(String::new())
        }
        read => read?,
    };
    Ok(command::judged(command, reply))
}

/// One write or read, `step`, given what is left before `deadline` -- all of
/// `within` where there is none to reach -- and made again with what is
/// left where a signal interrupted it: its result, or the time out once
/// nothing is left or the socket's timeout ended it, or the exchange broken
/// off.
fn bounded<T>(
    deadline: Option<Instant>,
    within: Duration,
    mut step: impl FnMut(Duration) -> Result<T, std::io::Error>,
) -> Result<T, Error> {
    loop {
        let left = deadline.map_or(within, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        if left.is_zero() {
            return Err(Error::Unanswered { within });
        }
        match step(left) {
            Ok(done) => return Ok(done),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Error::Unanswered { within });
            }
            Err(error) => return Err(Error::Broken(error)),
        }
    }
}
