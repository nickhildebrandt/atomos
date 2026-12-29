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

use super::ledger::{Count, Held};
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

/// Why a connection's bytes end it: what of the protocol they broke.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// Why the bus refused a connection as it was accepted, before its
/// `Hello`: what is said of it in the journal, naming its user.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// Its user holds its share of the descriptors the bus may hold: the
    /// connection's own would take it over ([`super::Broker::descriptors_of`]).
    #[error("its user {user} holds {held} of the bus's descriptors, its share of them")]
    Descriptors {
        /// The user.
        user: u32,
        /// How many of the bus's descriptors it holds.
        held: usize,
    },
}

/// Why the bus ended a connection: what is said of it in the journal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// It holds this many descriptors the bus passed it and it did not
    /// read, while the bus may pass no more to anyone: every descriptor
    /// passed and not yet read is in flight, counted against the bus's own
    /// user (unix(7)), and the bus keeps what its connections hold so
    /// under its own bound, over all of them
    /// ([`crate::event_loop::IN_FLIGHT`]; rulebook R22.64). Of the
    /// connections holding, it held the most.
    #[error(
        "it holds {0} descriptors the bus passed it and it did not read, the most of any \
         connection, while the bus may pass no more: its bound of descriptors in flight is \
         reached"
    )]
    Holding(usize),
}

/// The most descriptors that may wait on a connection: those of a message
/// not yet whole, and of the next, whose first bytes may come in the read
/// that ends the first.
pub(super) const WAITING: usize = 2 * MAX_DESCRIPTORS;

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
    /// What it holds itself, counted for its user and the bus: its socket,
    /// its process's pidfd and the descriptors waiting in `fds`
    /// ([`super::ledger`]).
    own: Held,
    /// The descriptors of its frames that outboxes hold, counted while they
    /// do ([`super::ledger`]).
    pub(super) sent: Count,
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
            own,
            sent: Count::default(),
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
    pub(super) fn waiting_fds(&self) -> usize {
        self.fds.iter().map(|(_, batch)| batch.len()).sum()
    }

    /// The descriptors it holds of its own: those that came from it that no
    /// message took yet, and those of its frames that outboxes hold.
    pub(super) fn own_fds(&self) -> usize {
        self.waiting_fds() + self.sent.get()
    }

    /// `bytes` and `fds` that came. Whether the descriptors may come, and
    /// as many, is judged when their message is whole: a client may send
    /// `BEGIN`, its `Hello` and a message with descriptors at once.
    ///
    /// # Errors
    ///
    /// [`Violation::Descriptors`] for more descriptors waiting than
    /// [`WAITING`], which would hold the bus's descriptors.
    pub(super) fn take(&mut self, bytes: &[u8], fds: Vec<OwnedFd>) -> Result<(), Violation> {
        if self.waiting_fds() + fds.len() > WAITING {
            return Err(Violation::Descriptors);
        }
        self.inbound.extend_from_slice(bytes);
        self.received += bytes.len();
        if !fds.is_empty() {
            self.own.more(fds.len());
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
        self.own.fewer(fds.len());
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
