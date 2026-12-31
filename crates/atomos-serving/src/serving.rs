// SPDX-License-Identifier: Apache-2.0

//! A service's listening socket as a source of its loop: each connection
//! accepted ([`crate::accepting`]), its user named by the kernel, its
//! caller judged once by the service's rule of who may connect, and held to
//! the service's [`Caps`] -- one over a cap closed as it came -- with what
//! the rule judged.

use std::convert::Infallible;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_event_loop::{EventSource, Poll, PostAction, Readiness, Token, TokenFactory};
use atomos_journal::message::journal::{CONNECTION_CLOSED_AS_IT_CAME, HOLDING_AGAIN};
use atomos_journal::{Priority, Said};
use atomos_peer::User;
use atomos_syscall::net::{Shutdown, shutdown};

use crate::accepting::{Accepted, Accepting};
use crate::{Caps, Census, Place};

/// A connection a service holds: its stream, its place in the service's
/// census -- counted for the user the kernel named at its `connect` --,
/// given back as it is dropped with the rest, and what the service's rule
/// judged of its caller as it was accepted ([`Serving::judging`]).
#[derive(Debug)]
pub struct Connection<Judged = ()> {
    /// The connection, which does not wait.
    pub stream: UnixStream,
    /// Its place among those the caps allow.
    pub place: Place,
    /// What the service's rule judged of its caller: nothing where it
    /// judges none.
    pub judged: Judged,
}

/// What a service's socket hands its callback.
#[derive(Debug)]
pub enum Served<Judged = ()> {
    /// A connection the caps admit.
    Connection(Connection<Judged>),
    /// A line to say: a run of failures to accept or of connections over a
    /// cap, at its first and each doubling, or its end; or the socket's end,
    /// shut for reading, after which it is out of the loop.
    Said(Said),
}

/// A service's listening socket, accepted from with the one backoff and
/// held to the service's caps, each connection handed on with what the
/// service's rule judged of its caller.
#[derive(Debug)]
pub struct Serving<Judged = ()> {
    accepting: Accepting<UnixListener>,
    holding: Holding<Judged>,
}

/// What admits an accepted connection: the service's rule of who may
/// connect, the census, the service's rule for its reserve, and the run of
/// connections closed over a cap or refused.
#[derive(Debug)]
struct Holding<Judged> {
    /// What the journal calls the socket.
    name: String,
    judging: Judging<Judged>,
    census: Census<User>,
    reserved: Reserved<Judged>,
    /// How many connections in a row were closed as they came.
    closed: u32,
}

/// The service's rule of who may connect, judged by a connection as it is
/// accepted.
struct Judging<Judged>(Box<JudgingRule<Judged>>);

/// What the service's rule of who may connect judges of the caller on a
/// connection's other end, or why that caller may not connect, said.
type JudgingRule<Judged> = dyn Fn(&UnixStream) -> Result<Judged, String>;

impl<Judged> std::fmt::Debug for Judging<Judged> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Judging")
    }
}

/// The service's rule for its reserve past the total: whether the caller
/// on the other end of a connection, as it was judged, is one it keeps the
/// reserve for.
struct Reserved<Judged>(Box<ReserveRule<Judged>>);

/// Whether the caller on a connection's other end, as it was judged, is
/// one the reserve is kept for.
type ReserveRule<Judged> = dyn Fn(&UnixStream, &Judged) -> bool;

impl<Judged> std::fmt::Debug for Reserved<Judged> {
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
        let census = Census::new(caps);
        Ok(Self {
            accepting: Accepting::new(listener, name),
            holding: Holding {
                name: name.to_owned(),
                judging: Judging(Box::new(|_| Ok(()))),
                census,
                reserved: Reserved(Box::new(|_, ()| false)),
                closed: 0,
            },
        })
    }
}

impl<Judged> Serving<Judged> {
    /// Only the callers `rule` admits held, judged once, by their
    /// connection as it is accepted: `rule` answers what it judged of the
    /// caller -- handed on with the connection ([`Connection::judged`]),
    /// so that nothing of it is read again -- or why it may not connect,
    /// its error, and one it refuses is closed as it comes, said as one
    /// over a cap is, its error said whole.
    /// Everyone, otherwise; who may ask what stays the service's to judge
    /// at each call. Its reserve's rule ([`Serving::reserved_for`]) is set
    /// after it, as it reads what it judged.
    #[must_use]
    pub fn judging<Then, Refused: std::error::Error>(
        self,
        rule: impl Fn(&UnixStream) -> Result<Then, Refused> + 'static,
    ) -> Serving<Then> {
        let Holding {
            name,
            census,
            closed,
            ..
        } = self.holding;
        Serving {
            accepting: self.accepting,
            holding: Holding {
                name,
                judging: Judging(Box::new(move |stream| rule(stream).map_err(said))),
                census,
                reserved: Reserved(Box::new(|_, _| false)),
                closed,
            },
        }
    }

    /// The reserve of its caps ([`Caps::with_reserve`]) kept for the
    /// callers `rule` admits, judged by their connection and what the
    /// service's rule of who may connect judged of them: nobody's
    /// otherwise.
    #[must_use]
    pub fn reserved_for(mut self, rule: impl Fn(&UnixStream, &Judged) -> bool + 'static) -> Self {
        self.holding.reserved = Reserved(Box::new(rule));
        self
    }
}

impl<Judged> Holding<Judged> {
    /// One accepted connection held -- its user named by the kernel, its
    /// caller judged and admitted by the service's rule, and counted -- or
    /// closed: each closed in a row said at the first and each doubling,
    /// and the run's end with the next one held.
    fn admitted(&mut self, stream: UnixStream, callback: &mut impl FnMut(Served<Judged>)) {
        let held = User::of(&stream)
            .map_err(said)
            .and_then(|user| (self.judging.0)(&stream).map(|judged| (user, judged)))
            .and_then(|(user, judged)| {
                self.census
                    .admit(&user, || (self.reserved.0)(&stream, &judged))
                    .map(|place| (place, judged))
                    .map_err(|full| format!("{} (user {})", said(full), user.uid()))
            })
            .and_then(|held| stream.set_nonblocking(true).map(|()| held).map_err(said));
        match held {
            Ok((place, judged)) => {
                let closed = std::mem::take(&mut self.closed);
                if closed > 0 {
                    callback(Served::Said((
                        Priority::Info,
                        &HOLDING_AGAIN,
                        format!(
                            "{}: holding connections again, after {closed} closed in a row",
                            self.name
                        ),
                    )));
                }
                callback(Served::Connection(Connection {
                    stream,
                    place,
                    judged,
                }));
            }
            Err(why) => {
                self.closed = self.closed.saturating_add(1);
                if self.closed.is_power_of_two() {
                    callback(Served::Said((
                        Priority::Warning,
                        &CONNECTION_CLOSED_AS_IT_CAME,
                        format!(
                            "{}: a connection was closed as it came, {} time(s) in a row: {why}",
                            self.name, self.closed
                        ),
                    )));
                }
                // Said before its peer reads its end; then shut both ways,
                // and closed as it goes: a close alone ends the connection
                // only once no other descriptor of it is open, and a child
                // the service forked holds one until it executes its
                // program (`pam_exec` in the login daemon). shutdown(2) of
                // a Unix stream socket refuses only a peer gone already:
                // nothing is left to end then.
                let _ = shutdown(&stream, Shutdown::Both);
            }
        }
    }
}

impl<Judged> EventSource for Serving<Judged> {
    type Event = Served<Judged>;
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
        F: FnMut(Served<Judged>),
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
