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

use super::Credentials;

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
}

/// One message or one authentication line written to a connection: its
/// bytes and the descriptors that go with its first, shared among the
/// connections a broadcast goes to.
#[derive(Debug, Clone)]
pub(super) struct Frame {
    bytes: Rc<[u8]>,
    fds: Rc<[OwnedFd]>,
}

impl Frame {
    /// The frame of `bytes` and `fds`.
    pub(super) fn new(bytes: Vec<u8>, fds: Vec<OwnedFd>) -> Self {
        Self {
            bytes: Rc::from(bytes),
            fds: Rc::from(fds),
        }
    }

    /// How many descriptors go with it.
    pub(super) fn fd_count(&self) -> usize {
        self.fds.len()
    }
}

/// What waits to be written to a connection, in order.
#[derive(Debug, Default)]
pub struct Outbox {
    frames: VecDeque<Frame>,
    /// How much of the first frame is written already.
    sent: usize,
}

/// The next bytes to write to a connection, and the descriptors that go
/// with them: those of a frame of which nothing is written yet.
#[derive(Debug, Clone, Copy)]
pub struct Chunk<'a> {
    /// The bytes.
    pub bytes: &'a [u8],
    /// The descriptors.
    pub fds: &'a [OwnedFd],
}

impl Outbox {
    /// The next bytes to write, or `None` where nothing waits.
    #[must_use]
    pub fn chunk(&self) -> Option<Chunk<'_>> {
        self.frames.front().map(|frame| Chunk {
            bytes: &frame.bytes[self.sent..],
            fds: if self.sent == 0 { &frame.fds } else { &[] },
        })
    }

    /// `count` bytes of the next written, the descriptors with them.
    pub fn written(&mut self, count: usize) {
        let Some(frame) = self.frames.front() else {
            return;
        };
        self.sent += count;
        if self.sent >= frame.bytes.len() {
            self.frames.pop_front();
            self.sent = 0;
        }
    }

    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// `frame` to be written after what waits.
    pub(super) fn push(&mut self, frame: Frame) {
        self.frames.push_back(frame);
    }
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
    /// What waits to be written to it.
    pub(super) outbox: Outbox,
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
    /// `server`.
    pub(super) fn new(unique: String, credentials: Credentials, server: Server) -> Self {
        Self {
            unique,
            credentials,
            state: State::Authenticating(Box::new(server)),
            unix_fds: false,
            inbound: Vec::new(),
            consumed: 0,
            received: 0,
            position: 0,
            fds: VecDeque::new(),
            outbox: Outbox::default(),
        }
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
        let waiting: usize = self.fds.iter().map(|(_, batch)| batch.len()).sum();
        if waiting + fds.len() > WAITING {
            return Err(Violation::Descriptors);
        }
        self.inbound.extend_from_slice(bytes);
        self.received += bytes.len();
        if !fds.is_empty() {
            self.fds.push_back((self.received, fds));
        }
        Ok(())
    }

    /// What the bytes that came make next: lines answering its
    /// authentication, a whole message, or `None` until more come.
    ///
    /// # Errors
    ///
    /// [`Violation`] for bytes that break the protocol.
    pub(super) fn next(&mut self) -> Result<Option<Arrived>, Violation> {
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

    /// Whether it said `Hello` and is no monitor: one a message goes to.
    pub(super) const fn is_registered(&self) -> bool {
        matches!(self.state, State::Registered)
    }

    /// Whether it monitors the bus.
    pub(super) const fn is_monitor(&self) -> bool {
        matches!(self.state, State::Monitor(_))
    }
}
