// SPDX-License-Identifier: Apache-2.0

//! One connection to the bus: where it is in its life, the bytes and
//! descriptors that came and are not yet a whole message, and what waits
//! to be written to it.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use atomos_dbus::authentication::Server;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Message};
use atomos_syscall::net::MAX_DESCRIPTORS;

use super::ledger::{CONNECTION_DESCRIPTORS, Count, Held};
use super::outbox::Outbox;
use super::principal::{Place, Principal};
use super::{Credentials, PeerId};
use crate::identity::{Identity, Unidentified};

/// Where a connection is in its life.
#[derive(Debug)]
pub(super) enum State {
    /// It authenticates: SASL's lines, the server's side.
    Authenticating(Box<Server>),
    /// It began, and its first message is to be `Hello`.
    Welcoming,
    /// It said `Hello` and has its unique name.
    Registered,
    /// It became a monitor: it receives copies of what its rules match,
    /// and sends nothing.
    Monitor(Vec<MatchRule>),
}

atomos_error::error! {
    /// Why a connection's bytes end it: what of the protocol they broke.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Violation {
        /// Its authentication broke SASL's rules.
        #[error("its authentication broke the protocol")]
        Authentication(#[source] atomos_dbus::authentication::Error),
        /// A message that is none.
        #[error("it sent what is no message")]
        Message(#[source] message::Error),
        /// Descriptors with a message on a connection that did not agree to
        /// pass them, other than as many as the message declares, more than
        /// one message carries ([`MAX_DESCRIPTORS`]), or more waiting than two
        /// messages carry.
        #[error(
            "it sent descriptors it did not agree to, other than as many as its message declares, or \
             more than its messages carry"
        )]
        Descriptors,
        /// A first message other than `Hello`.
        #[error("its first message is not Hello")]
        NoHello,
        /// A method call or a signal carrying a `REPLY_SERIAL`: what a forged
        /// reply looks like to a client that matches replies by serial alone.
        #[error("a method call or a signal carries a REPLY_SERIAL")]
        ReplySerial,
        /// A message from a monitor, which sends none.
        #[error("a monitor sent a message")]
        Monitor,
        /// A message longer than the bus takes
        /// ([`super::Limits::longest_message`]), as `dbus-daemon` ends a
        /// connection for one over its `max_message_size`.
        #[error("it sent a message of {length} bytes, longer than the {longest} the bus takes")]
        Longer {
            /// How long the message says it is.
            length: usize,
            /// The longest the bus takes.
            longest: usize,
        },
    }
}

atomos_error::error! {
    /// Why the bus refused a connection as it was accepted, before its
    /// `Hello`: what is said of it in the journal, naming its user where its
    /// socket said it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unadmitted {
        /// Its user holds as many connections as one user may
        /// ([`super::Limits::connections`]).
        #[error("its user {user} holds {connections} connections, as many as one user may")]
        Connections {
            /// The user.
            user: u32,
            /// How many it holds.
            connections: usize,
        },
        /// Its user's share of what the users share is full: its user's
        /// sockets, pidfds and places' reserves, with what the connection takes
        /// -- its socket, its process's pidfd and its reserve, a place of its
        /// own until its unit is settled -- would pass it
        /// ([`super::Broker::descriptors_of`]), so that no user takes every
        /// reserve.
        #[error(
            "its user {user} holds its share of the bus's descriptors: its {places} places and their \
             connections take {held} of the {share} its share is, and the connection would take \
             {needed} more"
        )]
        Share {
            /// The user.
            user: u32,
            /// How many of its places hold a connection.
            places: usize,
            /// What its sockets, pidfds and reserves take.
            held: usize,
            /// What the connection would add.
            needed: usize,
            /// Its share.
            share: usize,
        },
        /// What is charged to the bus's users leaves no room for what the
        /// connection takes -- its socket, its process's pidfd and its reserve,
        /// a place of its own until its unit is settled
        /// ([`super::Broker::descriptors_charged`]).
        #[error(
            "its user {user} would take {needed} of the bus's descriptors, and its users are charged \
             {charged} of the {shared} they share"
        )]
        Descriptors {
            /// The user.
            user: u32,
            /// What the connection would add to what is charged.
            needed: usize,
            /// What is charged to the bus's users.
            charged: usize,
            /// What they share.
            shared: usize,
        },
        /// Who is at its other end could not be read from its socket, or the
        /// bus had no descriptor left for its process's own, which it judges
        /// the connection by ([`atomos_peer::Credentials`]): refused alone,
        /// never the bus.
        #[error(transparent)]
        Untold(atomos_peer::Untold),
        /// The kernel would not let the bus watch its socket (`epoll_ctl(2)`:
        /// `ENOSPC`, as many watches as the bus's user may make, or `ENOMEM`):
        /// refused alone, never the bus.
        #[error("the bus could not watch the connection of its user {user}")]
        Unwatched {
            /// The user.
            user: u32,
            /// What the kernel answered.
            #[source]
            errno: atomos_syscall_process::Errno,
        },
    }
}

impl Unadmitted {
    /// The user whose connection was refused; none where who is at its
    /// other end could not be read ([`atomos_peer::Untold::Kernel`]).
    #[must_use]
    pub const fn user(&self) -> Option<u32> {
        match *self {
            Self::Connections { user, .. }
            | Self::Share { user, .. }
            | Self::Descriptors { user, .. }
            | Self::Unwatched { user, .. }
            | Self::Untold(atomos_peer::Untold::Unheld { uid: user, .. }) => Some(user),
            Self::Untold(atomos_peer::Untold::Kernel(_)) => None,
        }
    }

    /// The bound the connection met, in words: what the journal says the
    /// refusals of one window were for, beyond the first said whole.
    #[must_use]
    pub const fn bound(&self) -> &'static str {
        match self {
            Self::Connections { .. } => "as many connections as one user may",
            Self::Share { .. } => "its user's share of the bus's descriptors",
            Self::Descriptors { .. } => "the descriptors its users share",
            Self::Untold(atomos_peer::Untold::Unheld { .. }) => "the descriptors the bus has left",
            Self::Untold(atomos_peer::Untold::Kernel(_)) => "who is at its other end, unread",
            Self::Unwatched { .. } => "the watches the kernel lets the bus make",
        }
    }
}

atomos_error::error! {
    /// Why the bus ended a connection: what is said of it in the journal.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Ending {
        /// It broke the protocol.
        #[error("it broke the protocol")]
        Violation(#[source] Violation),
        /// It does not read the bus's own messages: their answers, signals and
        /// lines to it, unread, would have gone over the budget the bus's own
        /// have in its outbox ([`super::Limits::outbox_bytes`]), whatever else
        /// waits there, as `dbus-broker` ends a peer that "does not have the
        /// resources to receive" what it asked for.
        #[error("it does not read the bus's own messages: they are over its outbox's budget")]
        Unread,
        /// It reads nothing: its outbox stayed over its budget, and it took
        /// none of it, for as long as the bus waits
        /// ([`super::Limits::stall`]).
        #[error("it took nothing of its outbox, over its budget, for as long as the bus waits")]
        Stalled,
        /// Who it is could not be settled: its process could not be placed,
        /// or no verdict came in time. It is refused alone, before its
        /// `Hello` is answered ([`crate::identity`]).
        #[error("who it is could not be settled")]
        Unidentified(#[source] Unidentified),
    }
}

/// One connection.
#[derive(Debug)]
pub(super) struct Peer {
    /// Its unique name, `:1.N`.
    pub(super) unique: String,
    /// Who it is, as the socket said when it connected.
    pub(super) credentials: Credentials,
    /// Who it is beyond that, once settled ([`crate::identity`]): until
    /// then its first message, `Hello`, waits unread.
    identity: Option<Identity>,
    /// Its unit's name, once its identity named one: shared with every
    /// outbox that counts its frames by its principal.
    unit: Option<Rc<str>>,
    /// Where it is in its life.
    pub(super) state: State,
    /// Whether descriptors pass on it: it asked, and the bus agreed.
    pub(super) unix_fds: bool,
    /// The bytes that came and are no whole message yet, from `consumed`.
    inbound: Vec<u8>,
    consumed: usize,
    /// How many bytes came, all told, authentication's among them.
    received: usize,
    /// Where `inbound[consumed]` is among them.
    position: usize,
    /// The descriptors that came and no message took yet, each batch with
    /// how many bytes had come when it did: the kernel ends a read with
    /// the bytes a batch came with, so a batch is the message's whose bytes
    /// it came by its end.
    fds: VecDeque<(usize, Vec<OwnedFd>)>,
    /// Its socket and its process's pidfd, counted for its user and the
    /// bus while it lives ([`super::ledger`]).
    _own: Held,
    /// The descriptors waiting in `fds`, counted where the ledger says
    /// ([`super::Ledger::waiting`]).
    waiting: Held,
    /// What waits to be written to it.
    pub(super) outbox: Outbox,
    /// Whether the bus is to end it.
    pub(super) ending: bool,
}

/// What a connection's bytes brought: authentication lines to answer, or
/// the next whole message.
#[derive(Debug)]
pub(super) enum Arrived {
    /// Lines to write back while it authenticates.
    Lines(Vec<u8>),
    /// A whole message, its descriptors attached: boxed, as a message is
    /// many times the size of the lines.
    Message(Box<Message>),
}

impl Peer {
    /// A connection of `credentials`, named `unique`, authenticating with
    /// `server`, holding `own` -- its socket and its pidfd.
    pub(super) fn new(unique: String, credentials: Credentials, server: Server, own: Held) -> Self {
        Self {
            unique,
            credentials,
            identity: None,
            unit: None,
            state: State::Authenticating(Box::new(server)),
            unix_fds: false,
            inbound: Vec::new(),
            consumed: 0,
            received: 0,
            position: 0,
            fds: VecDeque::new(),
            _own: own,
            waiting: Held::new(0, Vec::new()),
            outbox: Outbox::default(),
            ending: false,
        }
    }

    /// Who it is settled to be: `identity`.
    pub(super) fn identified(&mut self, identity: Identity) {
        self.unit = identity
            .unit
            .as_ref()
            .map(|placement| Rc::from(placement.unit.as_str()));
        self.identity = Some(identity);
    }

    /// Whether who it is is settled.
    pub(super) const fn is_identified(&self) -> bool {
        self.identity.is_some()
    }

    /// Who it acts for, as the connection `connection`: its user, its unit
    /// and itself ([`super::principal`]).
    pub(super) fn principal(&self, connection: PeerId) -> Principal {
        Principal {
            user: self.credentials.uid,
            place: Place::of(self.unit.as_ref(), connection),
            connection,
        }
    }

    /// How many descriptors came from it that no message took yet.
    pub(super) const fn waiting_fds(&self) -> usize {
        self.waiting.count()
    }

    /// The descriptors waiting counted in `counts` from now on: counted
    /// there before they are let go of where they were counted, so that
    /// they are never uncounted between.
    pub(super) fn count_waiting(&mut self, counts: Vec<Count>) {
        self.waiting = Held::new(self.waiting.count(), counts);
    }

    /// `bytes` and `fds` that came. Whether the descriptors may come, and
    /// as many, is judged when their message is whole: a client may send
    /// `BEGIN`, its `Hello` and a message with descriptors at once.
    ///
    /// # Errors
    ///
    /// [`Violation::Descriptors`] for more descriptors waiting than
    /// [`CONNECTION_DESCRIPTORS`] -- those of a message not yet whole, and
    /// of the next, whose first bytes may come in the read that ends the
    /// first --, which would hold the bus's descriptors.
    pub(super) fn take(&mut self, bytes: &[u8], fds: Vec<OwnedFd>) -> Result<(), Violation> {
        if self.waiting_fds() + fds.len() > CONNECTION_DESCRIPTORS {
            return Err(Violation::Descriptors);
        }
        self.inbound.extend_from_slice(bytes);
        self.received += bytes.len();
        if !fds.is_empty() {
            self.waiting.more(fds.len());
            self.fds.push_back((self.received, fds));
        }
        Ok(())
    }

    /// What the bytes that came make next: lines answering its
    /// authentication, a whole message of at most `longest` bytes, or
    /// `None` until more come.
    ///
    /// # Errors
    ///
    /// [`Violation`] for bytes that break the protocol, and
    /// [`Violation::Longer`] for a message longer than `longest`, known
    /// from its first bytes, before the bus gathers more of it.
    pub(super) fn next(&mut self, longest: usize) -> Result<Option<Arrived>, Violation> {
        if let State::Authenticating(server) = &mut self.state {
            let received = server
                .receive(&self.inbound[self.consumed..])
                .map_err(Violation::Authentication)?;
            self.inbound.clear();
            self.consumed = 0;
            let lines: Vec<u8> = received
                .replies
                .iter()
                .flat_map(|reply| format!("{reply}\r\n").into_bytes())
                .collect();
            let begun = received.begun.is_some();
            if let Some(begun) = received.begun {
                self.unix_fds = begun.unix_fds;
                self.position = self.received - begun.rest.len();
                self.inbound = begun.rest;
                self.state = State::Welcoming;
            }
            // Begun, its messages may follow in what came: the caller asks
            // again, even with no line to write.
            return Ok((begun || !lines.is_empty()).then_some(Arrived::Lines(lines)));
        }
        let available = &self.inbound[self.consumed..];
        let Some(length) = Message::length(available).map_err(Violation::Message)? else {
            self.compact();
            return Ok(None);
        };
        if length > longest {
            return Err(Violation::Longer { length, longest });
        }
        if available.len() < length {
            self.compact();
            return Ok(None);
        }
        let mut message = Message::read(&available[..length]).map_err(Violation::Message)?;
        self.consumed += length;
        self.position += length;
        // The batches that came by the message's end are its own: those of
        // a message before it it took.
        let mut fds = Vec::new();
        while let Some((_, batch)) = self.fds.pop_front_if(|(at, _)| *at <= self.position) {
            fds.extend(batch);
        }
        // Taken: counted with the frame they make, or let go of.
        self.waiting.fewer(fds.len());
        let declared = usize::try_from(message.unix_fds()).unwrap_or(usize::MAX);
        if fds.len() != declared || declared > MAX_DESCRIPTORS || (declared > 0 && !self.unix_fds) {
            return Err(Violation::Descriptors);
        }
        message.attach(fds).map_err(Violation::Message)?;
        Ok(Some(Arrived::Message(Box::new(message))))
    }

    /// The bytes taken already let go of.
    fn compact(&mut self) {
        if self.consumed > 0 {
            self.inbound.drain(..self.consumed);
            self.consumed = 0;
        }
    }

    /// Whether the bus is to end it: then it is sent nothing more and read
    /// no further.
    pub(super) const fn is_ending(&self) -> bool {
        self.ending
    }

    /// Whether it is held: it authenticated, and who it is is not yet
    /// settled -- its `Hello` and what follows wait unread, and its socket
    /// is read no further, so that what waits is bounded by the kernel's
    /// buffer.
    pub(super) const fn is_held(&self) -> bool {
        self.identity.is_none() && !matches!(self.state, State::Authenticating(_))
    }

    /// Whether it said `Hello` and is no monitor: one a message goes to.
    pub(super) const fn is_registered(&self) -> bool {
        matches!(self.state, State::Registered)
    }

    /// Whether it monitors the bus.
    pub(super) const fn is_monitor(&self) -> bool {
        matches!(self.state, State::Monitor(_))
    }
}
