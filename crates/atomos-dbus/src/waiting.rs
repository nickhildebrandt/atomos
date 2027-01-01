// SPDX-License-Identifier: Apache-2.0

//! A connection as a source of atomos's event loop (decision 0149), which
//! no wait sleeps over while it holds a message read already.
//!
//! A connection reads what its socket has in chunks, and a chunk may hold
//! more than the read was for: the answer a call waited for with a signal
//! or another's call behind it, a peer's first call with the end of its
//! authentication. What is read is the connection's, and the socket never
//! says it again. A program that waited on the socket alone would sleep
//! while a whole message waited to be handled -- until more came, or its
//! caller gave up. So a connection, or a client made of one, is a
//! [`Watched`], whose [`Watch`] carries the socket together with whether
//! something is held already -- its socket goes nowhere but into a
//! [`Source`] --, and a [`Source`] is asked before each of the loop's waits
//! ([`EventSource::before_sleep`]): while anything is held, the loop does
//! not wait, and the source's callback runs at once.
//!
//! A client that keeps work of its own beside its connection's -- a queue
//! of what it made of messages, a state to be read again -- says so in its
//! watch ([`Watch::or_held`]).
//!
//! A connection that has something queued to send -- what a program on the
//! loop sends without waiting (`crate::dispatch`) -- is waited for until
//! its socket has room to write too, and no longer: a socket with room is
//! ready at every wait ([`Watch::sending`]).
//!
//! A connection whose stream broke -- a header that breaks the protocol, a
//! write cut short -- stays held, so that its next receive says so at once:
//! a program that reads a failure from a connection ends it and takes its
//! source out of the loop ([`PostAction::Remove`]), and never waits on it
//! again, which would not wait at all.
//!
//! ```
//! use std::cell::RefCell;
//! use std::os::fd::OwnedFd;
//! use std::os::unix::net::UnixStream;
//! use std::rc::Rc;
//! use std::time::Duration;
//!
//! use atomos_dbus::authentication::Guid;
//! use atomos_dbus::peer_to_peer::PeerConnection;
//! use atomos_dbus::waiting::Source;
//! use atomos_event_loop::{EventLoop, PostAction};
//!
//! // A peer whose first call came with the end of its authentication:
//! // read with it, so that the socket will never say it.
//! let (server, mut client) = UnixStream::pair()?;
//! let call = atomos_dbus::message::Message::method_call("/", "Introspect")?
//!     .with_interface(atomos_dbus::specified::INTROSPECTABLE)?
//!     .encode(std::num::NonZeroU32::MIN)?;
//! let written = [atomos_dbus::authentication::GREETING, &call].concat();
//! std::io::Write::write_all(&mut client, &written)?;
//! let within = Duration::from_secs(5);
//! let peer = PeerConnection::accept(OwnedFd::from(server), Guid::new([1; 16]), within)?;
//! let peer = Rc::new(RefCell::new(peer));
//! let mut event_loop = EventLoop::<u32>::new()?;
//! let reading = Rc::clone(&peer);
//! event_loop
//!     .handle()
//!     .insert_source(Source::new(Rc::clone(&peer))?, move |(), came: &mut u32| {
//!         while let Ok(Some(_)) = reading.borrow_mut().receive(Duration::ZERO) {
//!             *came += 1;
//!         }
//!         PostAction::Continue
//!     })?;
//! // No wait at all: the call held is handed over at once.
//! let mut came = 0;
//! event_loop.dispatch(None, &mut came)?;
//! assert_eq!(came, 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::cell::RefCell;
use std::convert::Infallible;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::rc::Rc;

use atomos_event_loop::{
    EventSource, Generic, Interest, Poll, PostAction, Readiness, Token, TokenFactory,
};

/// What the loop waits on for D-Bus: a connection's socket, readable when
/// more came, and whether a message is held already, which the socket will
/// not say. Made by [`Watched::watch`]; its socket goes nowhere but into a
/// [`Source`].
#[derive(Debug, Clone, Copy)]
pub struct Watch<'a> {
    socket: BorrowedFd<'a>,
    held: bool,
    sending: bool,
}

impl<'a> Watch<'a> {
    /// The watch of a connection's `socket`: `held` where it holds a whole
    /// message read already, or what ends its stream; `sending` where it
    /// has something queued to send.
    pub(crate) const fn of(socket: BorrowedFd<'a>, held: bool, sending: bool) -> Self {
        Self {
            socket,
            held,
            sending,
        }
    }

    /// The same watch, held also where `also` holds: for a client that
    /// keeps work of its own beside its connection's.
    #[must_use]
    pub const fn or_held(self, also: bool) -> Self {
        Self {
            socket: self.socket,
            held: self.held || also,
            sending: self.sending,
        }
    }

    /// Whether something is held already: the loop does not wait while it
    /// is.
    #[must_use]
    pub const fn held(&self) -> bool {
        self.held
    }

    /// Whether something waits to be sent: the socket is then waited for
    /// until it has room to write too.
    #[must_use]
    pub const fn sending(&self) -> bool {
        self.sending
    }

    /// What its socket is waited for.
    const fn interest(self) -> Interest {
        if self.sending {
            Interest::BOTH
        } else {
            Interest::READ
        }
    }
}

/// A connection, or a client made of one: what a [`Source`] waits on.
pub trait Watched {
    /// Its socket, and whether it holds anything already.
    fn watch(&self) -> Watch<'_>;
}

atomos_error::error! {
    /// Why a watched thing could not be made a [`Source`].
    #[derive(Debug)]
    pub enum Error {
        /// It is borrowed mutably as it is made one: its socket cannot be
        /// read.
        #[error("the connection is in use as its source is made")]
        Busy,
        /// Its socket could not be duplicated: the process holds as many
        /// descriptors as it may, among the causes.
        #[error("the connection's socket could not be duplicated")]
        Duplicated(#[source] io::Error),
    }
}

/// A watched thing, shared, as a source of an [`atomos_event_loop`] loop:
/// its callback is handed `()` whenever the thing's socket is readable,
/// hung up or failed, and before the loop waits at all while anything is
/// held ([`EventSource::before_sleep`]). The callback reads from the thing
/// through its own share of it, and returns what the loop does with the
/// source; it has no failure to return: a connection that fails ends alone
/// ([`PostAction::Remove`]), never the loop.
///
/// The loop waits on a duplicate of the socket (`F_DUPFD_CLOEXEC`), which
/// the source closes as it leaves the loop: the connection itself stays
/// whose it is, and a program that drops a connection takes its source
/// out of the loop with it, as the duplicate keeps the socket open.
#[derive(Debug)]
pub struct Source<T> {
    watched: Rc<RefCell<T>>,
    socket: Generic<OwnedFd, Infallible>,
    /// Whether the socket is in the loop's polling: a source taken out of
    /// it ([`atomos_event_loop::LoopHandle::disable`]) holds nothing, as
    /// its events would be handed to no part.
    polled: bool,
}

impl<T: Watched> Source<T> {
    /// `watched` as a source, waited on once it is in a loop.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] where `watched` is borrowed mutably now, and
    /// [`Error::Duplicated`] where its socket cannot be duplicated.
    pub fn new(watched: Rc<RefCell<T>>) -> Result<Self, Error> {
        let socket = watched
            .try_borrow()
            .map_err(|_| Error::Busy)?
            .watch()
            .socket
            .try_clone_to_owned()
            .map_err(Error::Duplicated)?;
        Ok(Self {
            watched,
            socket: Generic::new(socket),
            polled: false,
        })
    }
}

impl<T: Watched> Source<T> {
    /// What the socket is to be waited for now, as its watch says: what it
    /// is waited for already where the thing is borrowed, which the loop
    /// asks again before its next wait.
    fn wanted(&self) -> Interest {
        self.watched.try_borrow().map_or_else(
            |_| self.socket.interest(),
            |watched| watched.watch().interest(),
        )
    }
}

impl<T: Watched> EventSource for Source<T> {
    type Event = ();
    type Ret = PostAction;
    type Error = Infallible;

    const ASKED_BEFORE_SLEEP: bool = true;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, Infallible>
    where
        C: FnMut(()) -> PostAction,
    {
        let done = self
            .socket
            .process_events(readiness, token, |_| Ok(callback(())))?;
        // What it is waited for follows what it has to send now: changed
        // by the callback, it is registered again.
        if done == PostAction::Continue && self.wanted() != self.socket.interest() {
            return Ok(PostAction::Reregister);
        }
        Ok(done)
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        let wanted = self.wanted();
        self.socket.set_interest(wanted);
        self.socket.register(poll, tokens)?;
        self.polled = true;
        Ok(())
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        let wanted = self.wanted();
        self.socket.set_interest(wanted);
        self.socket.reregister(poll, tokens)?;
        self.polled = true;
        Ok(())
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.socket.unregister(poll)?;
        self.polled = false;
        Ok(())
    }

    fn before_sleep(&mut self) -> Result<bool, atomos_event_loop::Error> {
        if !self.polled {
            return Ok(false);
        }
        Ok(self
            .watched
            .try_borrow()
            .map_err(|_| atomos_event_loop::Error::Busy)?
            .watch()
            .held())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Write as _;
    use std::num::NonZeroU32;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_event_loop::{EventLoop, PostAction, RegistrationToken, TimeoutAction, Timer};
    use atomos_testkit::bus::Scripted;
    use atomos_testkit::timeout::Timeout;

    use super::{Error, Source, Watch, Watched};
    use crate::connection::Connection;
    use crate::message::{Kind, Message};
    use crate::peer_to_peer::PeerConnection;
    use crate::peer_to_peer::tests::written_with_the_authentication;

    const WITHIN: Duration = Timeout::Answer.duration();

    /// The interface of the client's calls: one the connection hands on,
    /// as it answers `org.freedesktop.DBus.Peer` itself.
    const PEER: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Test", "Peer");

    /// A call of the client's, of `serial`.
    fn call(serial: u32) -> Vec<u8> {
        Message::method_call("/a", "Ask")
            .and_then(|call| call.with_interface(PEER))
            .and_then(|call| call.encode(NonZeroU32::new(serial).expect("a serial")))
            .expect("a call")
    }

    /// `connection`, shared between its source and its reader.
    fn shared<T>(connection: T) -> Rc<RefCell<T>> {
        Rc::new(RefCell::new(connection))
    }

    /// The test's patience as a timer of `event_loop`: still in the loop
    /// after a dispatch without a bound -- taken out by the test -- where
    /// the dispatch did not wait it out.
    fn patience<Data>(event_loop: &EventLoop<Data>) -> RegistrationToken {
        event_loop
            .handle()
            .insert_source(Timer::from_duration(WITHIN), |_, _| TimeoutAction::Drop)
            .expect("the patience's timer")
    }

    /// A source of `connection` in a loop whose data is the kinds of what
    /// its callback read: it reads everything there is, and asks the loop
    /// for what `asks` says at each count of messages read. The loop, and
    /// the source's place in it.
    fn reading<T: Watched + 'static>(
        connection: &Rc<RefCell<T>>,
        receive: fn(&mut T) -> Option<Kind>,
        asks: fn(usize) -> PostAction,
    ) -> (EventLoop<Vec<Kind>>, RegistrationToken) {
        let event_loop = EventLoop::<Vec<Kind>>::new().expect("a loop");
        let reading = Rc::clone(connection);
        let token = event_loop
            .handle()
            .insert_source(
                Source::new(Rc::clone(connection)).expect("a source"),
                move |(), came: &mut Vec<Kind>| {
                    while let Some(kind) = receive(&mut reading.borrow_mut()) {
                        came.push(kind);
                    }
                    asks(came.len())
                },
            )
            .expect("inserted");
        (event_loop, token)
    }

    /// The kind of `peer`'s next message read already or on its socket,
    /// without a wait.
    fn from_the_peer(peer: &mut PeerConnection) -> Option<Kind> {
        let message = peer.receive(Duration::ZERO).expect("received");
        message.map(|message| message.kind())
    }

    /// Verifies: REQ-BUS-155. Technique: fault-injection, state-transition.
    /// Oracle: specification.
    ///
    /// The forced order: a peer's call is read with the end of its
    /// authentication, and nothing more comes. The source's callback runs
    /// at the first dispatch, though its socket has nothing -- a dispatch
    /// without a bound, which a wait would end only at the patience's
    /// timer --; then for what the socket brings; and not once it left the
    /// loop.
    #[test]
    fn a_connection_s_source_is_dispatched_without_a_wait_while_it_holds_a_message() {
        let (server, mut client) = written_with_the_authentication(&call(1));
        let server = shared(server);
        assert!(server.borrow().watch().held());
        let (mut event_loop, _) = reading(&server, from_the_peer, |count| match count {
            3 => PostAction::Reregister,
            4 => PostAction::Remove,
            _ => PostAction::Continue,
        });
        let patience = patience(&event_loop);
        let mut came = Vec::new();
        event_loop.dispatch(None, &mut came).expect("a turn");
        assert_eq!(came, [Kind::MethodCall], "the held call was slept over");
        event_loop
            .handle()
            .remove(patience)
            .expect("the patience not waited out");
        assert!(!server.borrow().watch().held(), "taken, nothing is held");
        // Its third message asks it to be registered again, its fourth to
        // leave.
        for (serial, count) in [(2, 2), (3, 3), (4, 4)] {
            client.write_all(&call(serial)).expect("written");
            event_loop
                .dispatch(Some(WITHIN), &mut came)
                .expect("a turn");
            assert_eq!(came.len(), count, "the socket's call");
        }
        // Gone from the loop: what comes is no turn's.
        client.write_all(&call(5)).expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut came)
            .expect("a turn");
        assert_eq!(came.len(), 4);
        let unread = server.borrow_mut().receive(WITHIN).expect("received");
        assert_eq!(
            unread.map(|unread| unread.serial()),
            Some(NonZeroU32::new(5))
        );
    }

    /// Verifies: REQ-BUS-155. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// The forced order of a bus: its answer to `Hello` and a signal behind
    /// it in one write, read together as the connection opens. The
    /// connection's source hands the signal over at the first dispatch,
    /// without a wait.
    #[test]
    fn a_bus_connection_s_signal_read_with_its_greeting_is_handed_without_a_wait() {
        let bus = Scripted::serve(|client| {
            client.authenticate(true);
            // The client's `Hello`, made again as this crate's message --
            // the bus's is the crate's as the test kit links it -- to be
            // answered.
            let serial = client.message().serial().expect("Hello's serial");
            let hello = Message::method_call("/org/freedesktop/DBus", "Hello")
                .and_then(|hello| hello.encode(serial))
                .and_then(|hello| Message::read(&hello))
                .expect("Hello");
            let answer = Message::method_return(&hello)
                .and_then(|answer| answer.with_sender("org.freedesktop.DBus"))
                .and_then(|answer| answer.with_body(vec![Scripted::UNIQUE.into()]))
                .and_then(|answer| answer.encode(NonZeroU32::MIN))
                .expect("an answer");
            let signal = Message::signal("/a", PEER, "Told")
                .and_then(|signal| signal.encode(NonZeroU32::MIN.saturating_add(1)))
                .expect("a signal");
            client.write(&[answer, signal].concat());
            // Held open until the test is done with the connection.
            let _ended = client.message();
        });
        let connection = shared(Connection::open(bus.address(), WITHIN).expect("opened"));
        assert!(connection.borrow().watch().held());
        let (mut event_loop, _) = reading(
            &connection,
            |connection: &mut Connection| {
                let message = connection.receive(Duration::ZERO).expect("received");
                message.map(|message| message.kind())
            },
            |_| PostAction::Continue,
        );
        let patience = patience(&event_loop);
        let mut came = Vec::new();
        event_loop.dispatch(None, &mut came).expect("a turn");
        assert_eq!(came, [Kind::Signal], "the held signal was slept over");
        event_loop
            .handle()
            .remove(patience)
            .expect("the patience not waited out");
        drop(event_loop);
        let ping = Message::method_call("/", "Ping")
            .and_then(|call| call.with_interface(PEER))
            .expect("a call");
        connection.borrow_mut().send(&ping, WITHIN).expect("sent");
        bus.ended();
    }

    /// Verifies: REQ-BUS-155. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A source taken out of the polling holds nothing, so that the loop
    /// does not turn without a wait for a source it hands nothing -- nor
    /// asks the connection, borrowed or not --; enabled again, what it held
    /// is handed at once.
    #[test]
    fn a_disabled_source_holds_nothing_until_it_is_enabled_again() {
        let (server, _client) = written_with_the_authentication(&call(1));
        let server = shared(server);
        let (mut event_loop, token) = reading(&server, from_the_peer, |_| PostAction::Continue);
        let handle = event_loop.handle();
        handle.disable(token).expect("disabled");
        let mut came = Vec::new();
        let borrowed = server.borrow_mut();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut came)
            .expect("a turn");
        drop(borrowed);
        assert_eq!(came, []);
        handle.enable(token).expect("enabled");
        let patience = patience(&event_loop);
        event_loop.dispatch(None, &mut came).expect("a turn");
        assert_eq!(came, [Kind::MethodCall], "the held call was slept over");
        handle
            .remove(patience)
            .expect("the patience not waited out");
    }

    /// A client made of a connection that keeps work of its own: held
    /// while its connection holds a message or its own work waits.
    struct Client {
        connection: PeerConnection,
        queued: bool,
    }

    impl Watched for Client {
        fn watch(&self) -> Watch<'_> {
            self.connection.watch().or_held(self.queued)
        }
    }

    /// Verifies: REQ-BUS-155. Technique: partition -- nothing held, the
    /// client's own work alone. Oracle: specification.
    #[test]
    fn a_client_s_own_work_holds_its_source_as_a_message_does() {
        let (connection, _client) = written_with_the_authentication(&[]);
        let client = shared(Client {
            connection,
            queued: false,
        });
        assert!(!client.borrow().watch().held());
        let (mut event_loop, _) = reading(
            &client,
            |client: &mut Client| std::mem::take(&mut client.queued).then_some(Kind::Signal),
            |_| PostAction::Continue,
        );
        let mut came = Vec::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut came)
            .expect("a turn");
        assert_eq!(came, [], "nothing held, nothing ready");
        client.borrow_mut().queued = true;
        assert!(client.borrow().watch().held());
        let patience = patience(&event_loop);
        event_loop.dispatch(None, &mut came).expect("a turn");
        assert_eq!(came, [Kind::Signal], "the client's work was slept over");
        event_loop
            .handle()
            .remove(patience)
            .expect("the patience not waited out");
    }

    /// Verifies: REQ-BUS-155. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// A connection borrowed mutably is made no source, and a source
    /// whose connection is borrowed as the loop asks it ends the dispatch
    /// before its wait, and the loop.
    #[test]
    fn a_source_whose_connection_is_borrowed_is_neither_made_nor_asked() {
        let (server, _client) = written_with_the_authentication(&[]);
        let server = shared(server);
        let borrowed = server.borrow_mut();
        let made = Source::new(Rc::clone(&server));
        assert!(matches!(made, Err(Error::Busy)), "{made:?}");
        assert_eq!(
            made.map(drop).map_err(|refused| refused.to_string()),
            Err("the connection is in use as its source is made".to_owned())
        );
        // A socket that cannot be duplicated says why, its cause beneath:
        // `EMFILE`, the process's descriptors all taken.
        let unduplicated = Error::Duplicated(std::io::Error::from_raw_os_error(24));
        assert_eq!(
            (
                unduplicated.to_string(),
                std::error::Error::source(&unduplicated).map(ToString::to_string)
            ),
            (
                "the connection's socket could not be duplicated".to_owned(),
                Some(std::io::Error::from_raw_os_error(24).to_string())
            )
        );
        drop(borrowed);
        let (mut event_loop, _) = reading(&server, from_the_peer, |_| PostAction::Continue);
        let borrowed = server.borrow_mut();
        let asked = event_loop.dispatch(Some(Duration::ZERO), &mut Vec::new());
        assert!(
            matches!(asked, Err(atomos_event_loop::Error::Busy)),
            "{asked:?}"
        );
        drop(borrowed);
        assert!(matches!(
            event_loop.dispatch(Some(Duration::ZERO), &mut Vec::new()),
            Err(atomos_event_loop::Error::Ended)
        ));
    }
}
