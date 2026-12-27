// SPDX-License-Identifier: GPL-3.0-or-later

//! A client's connection to the login daemon, `de.ts13.atomos.Login`: the
//! socket the compositor connected and handed on at descriptor 3, the first
//! after the standard streams, which `ATOMOS_LOGIN_SOCKET=3` names and the
//! program takes first in `main` (`taken`). A
//! client never connects by itself: the daemon answers the leader of the
//! client's session, the compositor, alone (`docs/desktop/login.md`, "Who
//! is answered").
//!
//! The socket is watched on GLib's main loop and never waited on: a call is
//! queued and sent as far as the socket takes it, the rest once it takes
//! more, and what arrives is read and cut into Varlink's messages by
//! `atomos-varlink`'s connection (decision 0136). One call is awaited at a
//! time, and its reply is handed over as it came: what it answers is the
//! client's to know.
//!
//! **An answer is the daemon's alone.** It is written by
//! `atomos_varlink::message::secret_call` straight into memory that is wiped
//! when it goes, queued in memory that is wiped once sent, and goes nowhere
//! else. The prompt lends it from where the password entry keeps it, in
//! memory that is wiped as well ([`crate::password_buffer`]).
//!
//! **Lost is lost.** A connection the daemon ended, a read or a write that
//! failed, a message that is no reply or one that says more follow -- none
//! of the client's calls asks for more --, a second message beside the
//! reply awaited, and a reply that did not come within [`REPLY_WITHIN`]
//! each end the connection, once ([`Heard::Lost`]): the client cannot make
//! another.

use std::cell::{Cell, RefCell};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::{Rc, Weak};
use std::time::Duration;

use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{self, Message};
use serde_json::{Map, Value};

/// The variable the compositor names the socket's number in.
pub const VARIABLE: &str = "ATOMOS_LOGIN_SOCKET";

/// The longest message read: the daemon's own longest (64 KiB), which its
/// replies are far shorter than.
pub const LONGEST: usize = 64 * 1024;

/// How long a reply is waited for: longer than the daemon waits for a step
/// of PAM's (30 s) or for systemd to take a session's start, so that a
/// reply that does not come within it is a daemon that hangs.
pub const REPLY_WITHIN: Duration = Duration::from_secs(60);

/// Why the socket could not be taken, or the connection was lost.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The variable is not set: no compositor handed a connection on.
    #[error("{VARIABLE} is not set: the compositor hands the login daemon's connection on")]
    Unset,
    /// What the process was handed could not be taken.
    #[error("the compositor's connection ({VARIABLE}) could not be taken")]
    Taken(#[source] atomos_syscall::io::Inheritance),
    /// The socket is no socket of the Unix domain.
    #[error("the socket {VARIABLE} names is no Unix socket")]
    Socket,
    /// The connection failed, or the daemon ended it.
    #[error("the login daemon's connection failed")]
    Connection(#[source] atomos_varlink::connection::Error),
    /// A call came where a reply was awaited.
    #[error("the login daemon sent a call")]
    Called,
    /// A message beside the reply awaited, which no call asked for.
    #[error("the login daemon sent more replies than calls were made")]
    Unasked,
    /// A reply that says more follow, which no call of the client's asks.
    #[error("the login daemon said more replies follow, which nothing asked")]
    Continues,
    /// No reply came in time.
    #[error("the login daemon did not answer within {0:?}")]
    Late(Duration),
}

/// What the connection hears.
#[derive(Debug)]
pub enum Heard {
    /// A reply.
    Reply(message::Reply),
    /// The connection is lost, and why.
    Lost(Error),
}

/// The socket the compositor handed on, which [`VARIABLE`] names: taken
/// by `atomos_syscall::io::take_inherited`, which a program calls once,
/// first in `main`, before GTK or anything else opens a descriptor. The
/// descriptor is this process's, closed on `exec`, and is checked to be a
/// Unix socket.
///
/// # Errors
///
/// [`Error::Taken`] where what was handed could not be taken,
/// [`Error::Unset`] where the variable named nothing, and
/// [`Error::Socket`].
pub fn handed() -> Result<UnixStream, Error> {
    taken(atomos_syscall::io::take_inherited(&[VARIABLE]))
}

/// The socket [`VARIABLE`] names out of `handed`, what the process was
/// handed, or why there is none.
fn taken(
    handed: Result<atomos_syscall::io::Inherited, atomos_syscall::io::Inheritance>,
) -> Result<UnixStream, Error> {
    match handed {
        Ok(mut handed) => handed.named(VARIABLE).map_or(Err(Error::Unset), socket),
        Err(error) => Err(Error::Taken(error)),
    }
}

/// `descriptor`, where it is a socket of the Unix domain.
///
/// # Errors
///
/// [`Error::Socket`] for any other descriptor, which is closed.
pub fn socket(descriptor: OwnedFd) -> Result<UnixStream, Error> {
    if atomos_syscall::net::sockopt::socket_domain(&descriptor)
        .is_ok_and(|family| family == atomos_syscall::net::AddressFamily::UNIX)
    {
        Ok(UnixStream::from(descriptor))
    } else {
        Err(Error::Socket)
    }
}

/// The connection to the login daemon.
#[derive(Clone)]
pub struct Login {
    inner: Rc<Inner>,
}

struct Inner {
    connection: RefCell<Connection>,
    descriptor: i32,
    within: Duration,
    heard: Box<dyn Fn(Heard)>,
    reading: RefCell<Option<glib::SourceId>>,
    writing: RefCell<Option<glib::SourceId>>,
    late: RefCell<Option<glib::SourceId>>,
    lost: Cell<bool>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Login")
            .field("lost", &self.inner.lost.get())
            .finish_non_exhaustive()
    }
}

/// `source` taken out of `slot` and removed, where there is one: a slot
/// holds a source only while it is alive.
pub fn removed(slot: &RefCell<Option<glib::SourceId>>) {
    if let Some(source) = slot.take() {
        source.remove();
    }
}

impl Login {
    /// The connection over `stream`, watched on the main loop: each reply,
    /// and its loss, to `heard`; a reply awaited `within` at most.
    #[must_use]
    pub fn new(stream: UnixStream, within: Duration, heard: impl Fn(Heard) + 'static) -> Self {
        let descriptor = stream.as_raw_fd();
        let inner = Rc::new(Inner {
            connection: RefCell::new(Connection::new(stream, LONGEST, Descriptors::Refused)),
            descriptor,
            within,
            heard: Box::new(heard),
            reading: RefCell::new(None),
            writing: RefCell::new(None),
            late: RefCell::new(None),
            lost: Cell::new(false),
        });
        let weak = Rc::downgrade(&inner);
        // A connection the daemon closed is readable too: the read finds its
        // end. poll(2) reports a hangup and an error whatever is asked, and
        // GLib passes them on.
        let source =
            glib_unix::unix_fd_add_local(descriptor, glib::IOCondition::IN, move |_, _| {
                Weak::upgrade(&weak).map_or(glib::ControlFlow::Break, |inner| inner.readable())
            });
        inner.reading.replace(Some(source));
        Self { inner }
    }

    /// Calls `method` with `parameters`.
    pub fn call(&self, method: &str, parameters: Map<String, Value>) {
        let frame = message::Call::new(method, parameters).json();
        self.inner
            .sent(|connection| connection.send(&frame, Vec::new()));
    }

    /// Calls `method` with the one parameter `name`, a secret: `answer`,
    /// what the person typed.
    pub fn call_with_secret(&self, method: &str, name: &str, answer: &str) {
        let frame = message::secret_call(method, name, answer);
        self.inner
            .sent(|connection| connection.send_secret(frame, Vec::new()));
    }

    /// Whether the connection is lost.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        self.inner.lost.get()
    }
}

impl Drop for Inner {
    /// The watches of a connection let go of with it.
    fn drop(&mut self) {
        removed(&self.reading);
        removed(&self.writing);
        removed(&self.late);
    }
}

impl Inner {
    /// A frame queued by `queue`, sent as far as the socket takes it, and
    /// its reply awaited.
    fn sent(self: &Rc<Self>, queue: impl FnOnce(&mut Connection)) {
        queue(&mut self.connection.borrow_mut());
        self.flushed();
        removed(&self.late);
        let weak = Rc::downgrade(self);
        let within = self.within;
        let late = glib::timeout_add_local_once(within, move || {
            weak.upgrade().inspect(|inner| {
                inner.late.take();
                inner.lose(Error::Late(within));
            });
        });
        self.late.replace(Some(late));
    }

    /// What is queued sent as far as the socket takes it; the rest once it
    /// takes more.
    fn flushed(self: &Rc<Self>) {
        let flushed = self.connection.borrow_mut().flush();
        match flushed {
            Err(error) => self.lose(Error::Connection(error)),
            Ok(true) => removed(&self.writing),
            Ok(false) => {
                removed(&self.writing);
                let weak = Rc::downgrade(self);
                let source = glib_unix::unix_fd_add_local(
                    self.descriptor,
                    glib::IOCondition::OUT,
                    move |_, _| {
                        weak.upgrade().inspect(|inner| {
                            inner.writing.take();
                            inner.flushed();
                        });
                        glib::ControlFlow::Break
                    },
                );
                self.writing.replace(Some(source));
            }
        }
    }

    /// What arrived, read and handed over; the end of the connection, or
    /// what it cannot carry, lost.
    ///
    /// Everything that came is read before anything is handed over: one
    /// call is awaited at a time, so a second message beside a reply is
    /// one no call asked for -- a stale reply would otherwise be taken for
    /// the answer to the call the first one leads to.
    fn readable(self: &Rc<Self>) -> glib::ControlFlow {
        if self.lost.get() {
            return glib::ControlFlow::Break;
        }
        let mut arrived = Vec::new();
        let mut ended = None;
        while arrived.len() < 2 && ended.is_none() {
            let received = self.connection.borrow_mut().received();
            match received {
                Err(error) => ended = Some(Error::Connection(error)),
                Ok(Some(received)) => arrived.push(received.message),
                Ok(None) => {
                    let filled = self.connection.borrow_mut().fill();
                    match filled {
                        Ok(Filled::Read) => {}
                        Ok(Filled::Waiting) => break,
                        Ok(Filled::Ended) => {
                            ended =
                                Some(Error::Connection(atomos_varlink::connection::Error::Ended));
                        }
                        Err(error) => ended = Some(Error::Connection(error)),
                    }
                }
            }
        }
        // The connection is not held while what came is handed over: what
        // the client does with it may call again.
        let mut arrived = arrived.into_iter();
        match (arrived.next(), arrived.next()) {
            (Some(_), Some(_)) => self.lose(Error::Unasked),
            (Some(Message::Call(_)), None) => self.lose(Error::Called),
            (Some(Message::Reply(reply)), None) if reply.continues => self.lose(Error::Continues),
            (Some(Message::Reply(reply)), None) => {
                removed(&self.late);
                (self.heard)(Heard::Reply(reply));
            }
            (None, _) => {}
        }
        if let Some(error) = ended {
            self.lose(error);
        }
        if self.lost.get() {
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    }

    /// The connection lost, once: every watch of it but the read's removed
    /// -- that one ends at its next call, as it finds the connection lost
    /// -- and `error` heard from the main loop, never from inside a call
    /// the client is making.
    fn lose(self: &Rc<Self>, error: Error) {
        if self.lost.replace(true) {
            return;
        }
        self.reading.replace(None);
        removed(&self.writing);
        removed(&self.late);
        let weak = Rc::downgrade(self);
        glib::idle_add_local_once(move || {
            weak.upgrade()
                .inspect(|inner| (inner.heard)(Heard::Lost(error)));
        });
    }
}
