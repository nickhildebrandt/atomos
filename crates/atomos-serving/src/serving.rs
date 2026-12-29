// SPDX-License-Identifier: Apache-2.0

//! A service's listening socket as a source of its loop: each connection
//! accepted ([`crate::accepting`]), its user named by the kernel, and held
//! to the service's [`Caps`] -- one over a cap closed as it came.

use std::convert::Infallible;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_event_loop::{EventSource, Poll, PostAction, Readiness, Token, TokenFactory};
use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::journal::{CONNECTION_CLOSED_AS_IT_CAME, HOLDING_AGAIN};
use atomos_peer::User;

use crate::accepting::{Accepted, Accepting};
use crate::caps::{Caps, Census, Full, Place};

/// A connection a service holds: its stream, and its place in the
/// service's census -- counted for the user the kernel named at its
/// `connect` --, given back as it is dropped with the rest.
#[derive(Debug)]
pub struct Connection {
    /// The connection, which does not wait.
    pub stream: UnixStream,
    /// Its place among those the caps allow.
    pub place: Place,
}

/// What a service's socket hands its callback.
#[derive(Debug)]
pub enum Served {
    /// A connection the caps admit.
    Connection(Connection),
    /// A line to say: a run of failures to accept or of connections over a
    /// cap, at its first and each doubling, or its end; or the socket's end,
    /// shut for reading, after which it is out of the loop -- each made
    /// where it was met, its place its own share of the journal.
    Said(Deferred),
}

/// A service's listening socket, accepted from with the one backoff and
/// held to the service's caps.
#[derive(Debug)]
pub struct Serving {
    accepting: Accepting<UnixListener>,
    holding: Holding,
}

/// What admits an accepted connection: the service's rule of who may
/// connect, the census, the service's rule for its reserve, and the run of
/// connections closed over a cap or refused.
#[derive(Debug)]
struct Holding {
    /// What the journal calls the socket.
    name: String,
    admitting: Admitting,
    census: Census,
    reserved: Reserved,
    /// How many connections in a row were closed as they came.
    closed: u32,
}

/// A service's rule, judged by a connection as it is accepted.
type Rule<Judged> = Box<dyn Fn(&UnixStream) -> Judged>;

/// The service's rule of who may connect: why the caller on the other end
/// of a connection may not, where it may not.
struct Admitting(Rule<Option<String>>);

impl std::fmt::Debug for Admitting {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Admitting")
    }
}

/// The service's rule for its reserve past the total: whether the caller
/// on the other end of a connection is one it keeps the reserve for.
struct Reserved(Rule<bool>);

impl std::fmt::Debug for Reserved {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Reserved")
    }
}

impl Serving {
    /// `listener`, called `name` in what is said of it, its connections
    /// held to `caps`; made not to wait.
    ///
    /// # Errors
    ///
    /// What the kernel answered where it could not be made not to wait.
    pub fn new(listener: UnixListener, name: &str, caps: Caps) -> Result<Self, io::Error> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            accepting: Accepting::new(listener, name),
            holding: Holding {
                name: name.to_owned(),
                admitting: Admitting(Box::new(|_| None)),
                census: Census::new(caps),
                reserved: Reserved(Box::new(|_| false)),
                closed: 0,
            },
        })
    }

    /// Only the callers `rule` admits held, judged by their connection as
    /// it is accepted -- `rule` says why one may not connect, where it may
    /// not --: one it refuses closed as it comes, said as one over a cap
    /// is. Everyone, otherwise; who may ask what stays the service's to
    /// judge at each call.
    #[must_use]
    pub fn admitting(mut self, rule: impl Fn(&UnixStream) -> Option<String> + 'static) -> Self {
        self.holding.admitting = Admitting(Box::new(rule));
        self
    }

    /// The reserve of its caps ([`Caps::with_reserve`]) kept for the
    /// callers `rule` admits, judged by their connection: nobody's
    /// otherwise.
    #[must_use]
    pub fn reserved_for(mut self, rule: impl Fn(&UnixStream) -> bool + 'static) -> Self {
        self.holding.reserved = Reserved(Box::new(rule));
        self
    }
}

impl Holding {
    /// One accepted connection held -- its user named by the kernel, its
    /// caller admitted by the service's rule, and counted -- or closed: each closed in a row said at the first and
    /// each doubling, and the run's end with the next one held.
    fn admitted(&mut self, stream: UnixStream, callback: &mut impl FnMut(Served)) {
        let held = User::of(&stream)
            .map_err(said)
            .and_then(|user| (self.admitting.0)(&stream).map_or(Ok(user), Err))
            .and_then(|user| {
                self.census
                    .admit(user, || (self.reserved.0)(&stream))
                    .map_err(|full: Full| format!("{} (user {})", said(full), user.uid()))
            })
            .and_then(|held| stream.set_nonblocking(true).map(|()| held).map_err(said));
        match held {
            Ok(place) => {
                let closed = std::mem::take(&mut self.closed);
                if closed > 0 {
                    callback(Served::Said(Deferred::new(
                        Priority::Info,
                        &HOLDING_AGAIN,
                        format!(
                            "{}: holding connections again, after {closed} closed in a row",
                            self.name
                        ),
                    )));
                }
                callback(Served::Connection(Connection { stream, place }));
            }
            Err(why) => {
                self.closed = self.closed.saturating_add(1);
                if self.closed.is_power_of_two() {
                    callback(Served::Said(Deferred::new(
                        Priority::Warning,
                        &CONNECTION_CLOSED_AS_IT_CAME,
                        format!(
                            "{}: a connection was closed as it came, {} time(s) in a row: {why}",
                            self.name, self.closed
                        ),
                    )));
                }
            }
        }
    }
}

impl EventSource for Serving {
    type Event = Served;
    type Ret = ();
    /// A failure to accept pauses the socket, and fails nothing.
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Served),
    {
        let Self { accepting, holding } = self;
        accepting.process_events(readiness, token, |event| match event {
            Accepted::Connection(stream) => holding.admitted(stream, &mut callback),
            Accepted::Resumed(said)
            | Accepted::Shut(said)
            | Accepted::Refused {
                said: Some(said), ..
            } => callback(Served::Said(said)),
            Accepted::Refused { said: None, .. } => {}
        })
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.accepting.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.accepting.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.accepting.unregister(poll)
    }
}

/// `error` as the text a line says of it, its causes with it.
fn said(error: impl std::error::Error) -> String {
    atomos_error::said(&error)
}
