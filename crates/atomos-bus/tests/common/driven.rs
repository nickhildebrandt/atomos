// SPDX-License-Identifier: Apache-2.0

//! A broker driven without a socket: its clients played by `atomos-dbus`'s
//! own messages and authentication, their bytes handed in and what the bus
//! writes them read back when a test lets them read -- so that a test
//! decides which client drains its outbox and which stalls.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;

use atomos_bus::broker::{
    Broker, Credentials, Ending, Limits, Monitoring, Options, Ownership, PeerId, Usage, Violation,
};
use atomos_dbus::authentication::{self, GREETING};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;

/// A client's side of a connection.
#[derive(Debug, Default)]
struct Client {
    authentication: authentication::Client,
    authenticated: bool,
    serial: u32,
    inbound: Vec<u8>,
    fds: Vec<OwnedFd>,
    /// How many bytes and descriptors it read, all told.
    read: (usize, usize),
}

/// A broker and its clients.
pub(crate) struct Driven {
    /// The broker.
    pub(crate) broker: Broker,
    clients: BTreeMap<PeerId, Client>,
}

impl Driven {
    /// A bus that lets anybody monitor it, held to `ownership` and
    /// `limits`, told it may hold the descriptors a broker holds where its
    /// unit says no bound ([`atomos_bus::program::DESCRIPTORS`]): its
    /// connections are no sockets and hold none of this process's, so its
    /// share is the test's to choose, never the soft limit of open files
    /// the test happens to run under -- under the 1,024 a service is given
    /// by default, two of the budgets' tests found their users' shares too
    /// small for 200 connections (archreview-r94's R94-5; the flakes
    /// stage's row of few descriptors, roadmap M0.100).
    pub(crate) fn new(ownership: Ownership, limits: Limits) -> Self {
        Self {
            broker: Broker::new(
                Options {
                    ownership,
                    limits,
                    ..super::bus::options(Monitoring::Permitted)
                },
                atomos_bus::program::DESCRIPTORS,
            ),
            clients: BTreeMap::new(),
        }
    }

    /// A connection of `uid`, authenticated with descriptors agreed, that
    /// has not said `Hello`; the bus's answers read.
    pub(crate) fn open(&mut self, uid: u32) -> PeerId {
        self.open_as(Credentials {
            uid,
            gids: vec![uid],
            pid: Some(4000 + uid),
            pidfd: None,
        })
    }

    /// A connection of `credentials`, as [`Driven::open`] opens one.
    pub(crate) fn open_as(&mut self, credentials: Credentials) -> PeerId {
        let peer = self.broker.connect(credentials).expect("admitted");
        self.broker
            .identify(peer, Ok(atomos_bus::identity::Identity::default()));
        self.clients.insert(peer, Client::default());
        self.broker
            .receive(peer, GREETING, Vec::new())
            .expect("a greeting");
        assert!(self.take(peer).is_empty());
        peer
    }

    /// A connection of `uid` that said `Hello`, its welcome read.
    pub(crate) fn join(&mut self, uid: u32) -> PeerId {
        let peer = self.open(uid);
        self.hello(peer)
    }

    /// `peer`, opened, said `Hello` and its welcome taken.
    pub(crate) fn hello(&mut self, peer: PeerId) -> PeerId {
        self.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
        assert_eq!(self.take(peer).len(), 2, "a name and NameAcquired");
        peer
    }

    /// `message` sent by `peer` with its next serial: the serial.
    pub(crate) fn send(
        &mut self,
        peer: PeerId,
        mut message: Message,
    ) -> Result<NonZeroU32, Violation> {
        let client = self.clients.entry(peer).or_default();
        client.serial += 1;
        let serial = NonZeroU32::new(client.serial).expect("not nought");
        let bytes = message.encode(serial).expect("written");
        self.broker
            .receive(peer, &bytes, message.take_fds())
            .map(|()| serial)
    }

    /// At most `most` bytes of what the bus wrote `peer` read, as a
    /// socket's read takes them, and kept for [`Driven::take`]: whether
    /// anything was.
    pub(crate) fn read_some(&mut self, peer: PeerId, mut most: usize) -> bool {
        let client = self.clients.entry(peer).or_default();
        let before = client.read.0;
        if let Some(outbox) = self.broker.outbox(peer) {
            while most > 0
                && let Some(chunk) = outbox.chunk()
            {
                let count = chunk.bytes.len().min(most);
                client.inbound.extend_from_slice(&chunk.bytes[..count]);
                client.read.0 += count;
                client.read.1 += chunk.fds.len();
                for fd in chunk.fds {
                    client
                        .fds
                        .push(atomos_syscall::io::dup(fd).expect("a copy"));
                }
                outbox.written(count);
                most -= count;
            }
        }
        client.read.0 > before
    }

    /// Everything the bus wrote `peer` since it last read, read as
    /// messages.
    pub(crate) fn take(&mut self, peer: PeerId) -> Vec<Message> {
        self.read_some(peer, usize::MAX);
        let client = self.clients.entry(peer).or_default();
        if !client.authenticated && !client.inbound.is_empty() {
            let bytes = std::mem::take(&mut client.inbound);
            if let Some(done) = client.authentication.receive(&bytes).expect("answers") {
                client.authenticated = true;
                client.inbound = done.rest;
            }
        }
        let mut messages = Vec::new();
        while let Some(length) = Message::length(&client.inbound).expect("a length") {
            if client.inbound.len() < length {
                break;
            }
            let mut message = Message::read(&client.inbound[..length]).expect("a message");
            client.inbound.drain(..length);
            let count = usize::try_from(message.unix_fds()).expect("small");
            message
                .attach(client.fds.drain(..count).collect())
                .expect("its descriptors");
            messages.push(message);
        }
        messages
    }

    /// `peer`'s call of the bus's `member` with `body`: the bus's answer,
    /// the last message `peer` reads.
    pub(crate) fn ask(&mut self, peer: PeerId, member: &str, body: Vec<Value>) -> Message {
        self.send(peer, bus_call(member, body)).expect("sent");
        self.take(peer).pop().expect("an answer")
    }

    /// How many bytes and descriptors `peer` read, all told: what its
    /// outbox's own count is held to.
    pub(crate) fn read(&self, peer: PeerId) -> (usize, usize) {
        self.clients.get(&peer).map_or((0, 0), |client| client.read)
    }

    /// What `peer` holds of the bus.
    pub(crate) fn usage(&self, peer: PeerId) -> Usage {
        self.broker.usage(peer).expect("connected")
    }

    /// The connections the bus ended since asked.
    pub(crate) fn ended(&mut self) -> Vec<(PeerId, Ending)> {
        self.broker.ended()
    }
}

/// The interface the tests' clients call and signal by: of no service's.
const EXAMPLE: ReverseDomainName = atomos_namespace::name!("Test");

/// A call of the bus's `member` with `body`.
pub(crate) fn bus_call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` on `/a` of `org.example` to `destination`, with
/// `body`.
pub(crate) fn call_to(destination: &str, member: &str, body: Vec<Value>) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| call.with_interface(EXAMPLE))
        .and_then(|call| call.with_destination(destination))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The signal `member` of `org.example` from `/a` with `body`.
pub(crate) fn signal(member: &str, body: Vec<Value>) -> Message {
    Message::signal("/a", EXAMPLE, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}

/// `message`'s error name, where it is an error.
pub(crate) fn error(message: &Message) -> String {
    assert_eq!(message.kind(), Kind::Error, "{message:?}");
    message
        .error_name()
        .map_or_else(String::new, ToString::to_string)
}

/// The number `message` answers.
pub(crate) fn number(message: &Message) -> u32 {
    message.body().expect("a body")[0]
        .uint32()
        .expect("a number")
}

/// `message`'s member.
pub(crate) fn member(message: &Message) -> String {
    message
        .member()
        .map_or_else(String::new, ToString::to_string)
}
