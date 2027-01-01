// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The broker driven without a socket: clients played by `atomos-dbus`'s
//! own messages and authentication, their bytes handed in and what the
//! bus writes them read back -- the spec's message bus, case by case.

#![cfg(test)]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use atomos_bus_policy::{Groups, Policy, Scope};
use atomos_dbus::authentication::{self, GREETING, Guid};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH, INTROSPECTABLE, MONITORING, PEER, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_peer::unit::Placement;
use atomos_syscall::net::MAX_DESCRIPTORS;
use atomos_testkit::descriptors::room_for;
use proptest::prelude::*;

use super::{Broker, Credentials, Ending, Limits, Monitoring, Options, PeerId, Violation};
use crate::identity::{Identity, Unidentified};

/// The interface the tests' clients call and signal by: of no service's.
const EXAMPLE: ReverseDomainName = atomos_namespace::name!("Test");

/// The bus's GUID in the tests.
const GUID: Guid = Guid::new([0x5a; 16]);

/// The machine's ID the tests' bus is told.
const MACHINE: &str = "0123456789abcdef0123456789abcdef";

/// The options of a bus that lets `monitoring` monitor it, told the
/// machine's ID where `machine`.
fn options(monitoring: Monitoring, machine: bool) -> Options {
    Options {
        guid: GUID,
        machine_id: machine.then(|| MACHINE.to_owned()),
        monitoring,
        policy: Policy::of(Scope::Session),
        limits: Limits::default(),
        activatable: std::collections::BTreeSet::new(),
        own_uid: 0,
        own_pid: 1,
    }
}

/// What a connection of the user `uid` is, as a socket would say.
fn credentials(uid: u32) -> Credentials {
    Credentials {
        uid,
        gids: Groups::of([uid, 27]),
        pid: Some(4000 + uid),
        pidfd: None,
    }
}

/// A client's side of a connection.
#[derive(Debug, Default)]
struct Client {
    authentication: authentication::Client,
    /// Whether it asked for no descriptors: its answers end with `OK`.
    plain: bool,
    authenticated: bool,
    unix_fds: bool,
    serial: u32,
    inbound: Vec<u8>,
    fds: Vec<OwnedFd>,
}

/// A bus and its clients.
pub(in crate::broker) struct Bus {
    pub(in crate::broker) broker: Broker,
    clients: BTreeMap<PeerId, Client>,
}

impl Bus {
    /// A bus of no connection.
    pub(in crate::broker) fn new(monitoring: Monitoring) -> Self {
        // The spec's longest message, so that the tests of the spec's
        // bound reach it; a bus's own, lower, is tested by itself.
        Self::limited(
            monitoring,
            Limits {
                longest_message: atomos_dbus::marshalling::LONGEST_MESSAGE,
                ..Limits::default()
            },
        )
    }

    /// A bus of no connection, each connection held to `limits`.
    pub(in crate::broker) fn limited(monitoring: Monitoring, limits: Limits) -> Self {
        Self {
            broker: Broker::new(
                Options {
                    limits,
                    ..options(monitoring, true)
                },
                crate::program::DESCRIPTORS,
            ),
            clients: BTreeMap::new(),
        }
    }

    /// A connection of `uid` accepted and authenticated, who it is not
    /// yet settled: held at its first message.
    pub(in crate::broker) fn held(&mut self, uid: u32) -> PeerId {
        let peer = self.broker.connect(credentials(uid)).expect("admitted");
        self.clients.insert(peer, Client::default());
        self.broker
            .receive(peer, GREETING, Vec::new())
            .expect("a greeting");
        assert!(self.take(peer).is_empty());
        peer
    }

    /// A connection of `credentials` accepted and judged as of no
    /// unit, as a bus a test runs judges one whose process is in none.
    fn connected(&mut self, credentials: Credentials) -> PeerId {
        self.connected_in(credentials, None)
    }

    /// A connection of `credentials` accepted and judged as of `unit`, a
    /// unit of the system's manager in `system.slice`, or of none.
    fn connected_in(&mut self, credentials: Credentials, unit: Option<&str>) -> PeerId {
        let peer = self.broker.connect(credentials).expect("admitted");
        let unit = unit.map(|unit| Placement {
            slices: vec!["system.slice".to_owned()],
            unit: unit.to_owned(),
        });
        self.broker.identify(peer, Ok(Identity { unit }));
        peer
    }

    /// A connection of `uid`, its greeting sent as `greeting`, and the
    /// answers read.
    fn open_with(&mut self, uid: u32, greeting: &[u8]) -> PeerId {
        self.open_in(uid, greeting, None)
    }

    /// A connection of `uid` of `unit`, or of none, its greeting sent as
    /// `greeting`, and the answers read.
    fn open_in(&mut self, uid: u32, greeting: &[u8], unit: Option<&str>) -> PeerId {
        let peer = self.connected_in(credentials(uid), unit);
        self.clients.insert(
            peer,
            Client {
                plain: greeting != GREETING,
                ..Client::default()
            },
        );
        self.broker
            .receive(peer, greeting, Vec::new())
            .expect("a greeting");
        assert!(self.take(peer).is_empty());
        peer
    }

    /// A connection of `uid`, authenticated, which agreed to pass
    /// descriptors and has not said `Hello`.
    fn open(&mut self, uid: u32) -> PeerId {
        self.open_with(uid, GREETING)
    }

    /// A bus of no connection whose users share `capacity` descriptors,
    /// as many connections a user may hold as there are descriptors.
    pub(in crate::broker) fn sharing(capacity: usize) -> Self {
        let mut bus = Self::new(Monitoring::Refused);
        bus.broker = Broker::new(
            Options {
                limits: Limits {
                    connections: capacity,
                    ..Limits::default()
                },
                ..options(Monitoring::Refused, true)
            },
            u64::try_from(capacity + super::RESERVED_DESCRIPTORS).expect("small"),
        );
        bus
    }

    /// A connection of `uid` that said `Hello`, its welcome taken, where
    /// the bus accepts it.
    fn try_join(&mut self, uid: u32) -> Option<PeerId> {
        let peer = self.broker.connect(credentials(uid)).ok()?;
        self.broker.identify(peer, Ok(Identity::default()));
        self.clients.insert(peer, Client::default());
        self.broker
            .receive(peer, GREETING, Vec::new())
            .expect("a greeting");
        self.take(peer);
        self.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
        self.take(peer);
        Some(peer)
    }

    /// A connection of `uid` that said `Hello`, its welcome taken.
    pub(in crate::broker) fn join(&mut self, uid: u32) -> PeerId {
        let peer = self.open(uid);
        self.welcomed(peer)
    }

    /// A connection of `uid` of the unit `unit` that said `Hello`, its
    /// welcome taken.
    pub(in crate::broker) fn join_in(&mut self, uid: u32, unit: &str) -> PeerId {
        let peer = self.open_in(uid, GREETING, Some(unit));
        self.welcomed(peer)
    }

    /// `peer`, authenticated, said `Hello`, its welcome taken.
    fn welcomed(&mut self, peer: PeerId) -> PeerId {
        self.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
        let welcome = self.take(peer);
        assert_eq!(welcome.len(), 2, "{welcome:?}");
        assert_eq!(first_text(&welcome[0]), peer.unique_name());
        assert_eq!(member(&welcome[1]), "NameAcquired");
        peer
    }

    /// `message` sent by `peer` with its next serial: the serial.
    pub(in crate::broker) fn send(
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

    /// Bytes sent by `peer` as they are.
    fn send_bytes(&mut self, peer: PeerId, bytes: &[u8]) -> Result<(), Violation> {
        self.broker.receive(peer, bytes, Vec::new())
    }

    /// What the bus wrote `peer` since last asked, read as messages.
    pub(in crate::broker) fn take(&mut self, peer: PeerId) -> Vec<Message> {
        let client = self.clients.entry(peer).or_default();
        if let Some(outbox) = self.broker.outbox(peer) {
            while let Some(chunk) = outbox.chunk() {
                client.inbound.extend_from_slice(chunk.bytes);
                for fd in chunk.fds {
                    client
                        .fds
                        .push(atomos_syscall::io::dup(fd).expect("a copy"));
                }
                let count = chunk.bytes.len();
                outbox.written(count);
            }
        }
        if client.plain && !client.authenticated {
            let text = String::from_utf8_lossy(&client.inbound).into_owned();
            let end = text
                .find("OK ")
                .and_then(|start| text[start..].find("\r\n").map(|end| start + end + 2));
            if let Some(end) = end {
                client.inbound.drain(..end);
                client.authenticated = true;
            }
        }
        if !client.authenticated && !client.inbound.is_empty() {
            let bytes = std::mem::take(&mut client.inbound);
            if let Some(done) = client.authentication.receive(&bytes).expect("answers") {
                client.authenticated = true;
                client.unix_fds = done.unix_fds;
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

    /// `peer`'s call of the bus's `member` with `body`: the bus's answer.
    pub(in crate::broker) fn ask(
        &mut self,
        peer: PeerId,
        member: &str,
        body: Vec<Value>,
    ) -> Message {
        self.send(peer, bus_call(member, body)).expect("sent");
        let mut answers = self.take(peer);
        assert!(!answers.is_empty(), "no answer to {member}");
        answers.remove(answers.len() - 1)
    }
}

/// A call of the bus's `member` with `body`.
pub(in crate::broker) fn bus_call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` of `interface` on the bus.
pub(in crate::broker) fn bus_call_of(
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` on `/a` to `destination`.
pub(in crate::broker) fn call_to(destination: &str, member: &str) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| call.with_interface(EXAMPLE))
        .and_then(|call| call.with_destination(destination))
        .expect("a call")
}

/// The signal `member` of `de.ts13.atomos.Test` from `/a/b` with `body`.
pub(in crate::broker) fn signal(member: &str, body: Vec<Value>) -> Message {
    Message::signal("/a/b", EXAMPLE, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}

/// The first text of `message`'s body.
pub(in crate::broker) fn first_text(message: &Message) -> String {
    message
        .body()
        .expect("a body")
        .first()
        .and_then(Value::string)
        .expect("a text")
        .to_owned()
}

/// `message`'s member.
pub(in crate::broker) fn member(message: &Message) -> String {
    message
        .member()
        .map_or_else(String::new, ToString::to_string)
}

/// `message`'s error name.
pub(in crate::broker) fn error(message: &Message) -> String {
    assert_eq!(message.kind(), Kind::Error, "{message:?}");
    message
        .error_name()
        .map_or_else(String::new, ToString::to_string)
}

/// The texts of `message`'s first argument, an array of them.
pub(in crate::broker) fn texts(message: &Message) -> Vec<String> {
    message.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|item| item.string().expect("a text").to_owned())
        .collect()
}

/// The number `message` answers.
pub(in crate::broker) fn number(message: &Message) -> u32 {
    message.body().expect("a body")[0]
        .uint32()
        .expect("a number")
}

#[test]
fn a_connection_says_hello_and_is_told_its_unique_name() {
    let mut bus = Bus::new(Monitoring::Refused);
    let watcher = bus.join(1000);
    assert_eq!(watcher, PeerId::new(1));
    assert_eq!(watcher.unique_name(), ":1.1");
    bus.ask(
        watcher,
        "AddMatch",
        vec!["member='NameOwnerChanged'".into()],
    );
    let other = bus.join(1000);
    let changed = bus.take(watcher);
    assert_eq!(changed.len(), 1);
    assert_eq!(
        changed[0].body().expect("a body"),
        [":1.2".into(), "".into(), ":1.2".into()]
    );
    assert_eq!(
        changed[0].sender().map(ToString::to_string).as_deref(),
        Some(BUS.word())
    );
    // Hello again is refused, and so is any message before it.
    assert_eq!(
        error(&bus.ask(other, "Hello", Vec::new())),
        "org.freedesktop.DBus.Error.Failed"
    );
    let early = bus.open(1000);
    assert_eq!(
        bus.send(early, call_to(":1.1", "Get")).map(drop),
        Err(Violation::NoHello)
    );
    assert!(!bus.broker.is_connected(early));
    // Hello with arguments is refused, and the connection waits for one
    // without.
    let picky = bus.open(1000);
    assert_eq!(
        error(&bus.ask(picky, "Hello", vec!["x".into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    assert_eq!(bus.broker.peers().count(), 3);
}

#[test]
fn authentication_that_breaks_its_rules_ends_the_connection() {
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.connected(credentials(1000));
    assert!(matches!(
        bus.send_bytes(peer, b"AUTH EXTERNAL\r\n"),
        Err(Violation::Authentication(_))
    ));
    assert!(!bus.broker.is_connected(peer));
    // Bytes for a connection that is gone are passed over.
    assert_eq!(bus.send_bytes(peer, b"\0"), Ok(()));
    assert!(bus.broker.outbox(peer).is_none());
    // Descriptors with authentication's lines: the first message takes
    // them, and it declares none.
    let other = bus.connected(credentials(1000));
    let null: OwnedFd = std::fs::File::open("/dev/null").expect("null").into();
    assert_eq!(bus.broker.receive(other, b"\0", vec![null]), Ok(()));
    let mut rest = GREETING[1..].to_vec();
    rest.extend(
        bus_call("Hello", Vec::new())
            .encode(NonZeroU32::MIN)
            .expect("written"),
    );
    assert_eq!(
        bus.broker.receive(other, &rest, Vec::new()),
        Err(Violation::Descriptors)
    );
}

#[test]
fn what_breaks_the_protocol_ends_its_sender() {
    let mut bus = Bus::new(Monitoring::Refused);
    let a = bus.join(1000);
    // A frame that names no byte order.
    assert!(matches!(
        bus.send_bytes(a, &[b'x'; 16]),
        Err(Violation::Message(_))
    ));
    // A frame whose header breaks the rules.
    let b = bus.join(1000);
    let mut bytes = call_to(":1.1", "Get")
        .encode(NonZeroU32::MIN)
        .expect("written");
    bytes[3] = 2;
    assert!(matches!(
        bus.send_bytes(b, &bytes),
        Err(Violation::Message(_))
    ));
    // A body that breaks its signature.
    let c = bus.join(1000);
    let mut bytes = signal("Changed", vec![Value::Boolean(true)])
        .encode(NonZeroU32::MIN)
        .expect("written");
    let last = bytes.len() - 4;
    bytes[last] = 2;
    assert!(matches!(
        bus.send_bytes(c, &bytes),
        Err(Violation::Message(_))
    ));
    // Fewer descriptors than declared.
    let d = bus.join(1000);
    let call = call_to(":1.1", "Get")
        .with_body(vec![Value::UnixFd(0)])
        .expect("a call")
        .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]);
    let bytes = call.encode(NonZeroU32::MIN).expect("written");
    assert_eq!(bus.send_bytes(d, &bytes), Err(Violation::Descriptors));
    assert_eq!(bus.broker.peers().count(), 0);
    assert_eq!(
        [
            Violation::NoHello,
            Violation::ReplySerial,
            Violation::Monitor,
            Violation::Descriptors
        ]
        .map(|violation| violation.to_string()),
        [
            "its first message is not Hello",
            "a method call or a signal carries a REPLY_SERIAL",
            "a monitor sent a message",
            "it sent descriptors it did not agree to, other than as many as its message \
             declares, or more than its messages carry",
        ]
    );
}

#[test]
fn a_message_its_sender_s_name_makes_too_long_is_refused_and_owes_nothing() {
    let mut bus = Bus::new(Monitoring::Permitted);
    let asker = bus.join(1000);
    let callee = bus.join(1000);
    let watcher = bus.join(1000);
    bus.ask(watcher, "AddMatch", vec!["member='Long'".into()]);
    let monitor = bus.join(1000);
    bus.send(
        monitor,
        bus_call_of(
            MONITORING,
            "BecomeMonitor",
            vec![
                Value::Array(
                    atomos_dbus::value::Array::new(
                        atomos_dbus::signature::Type::String,
                        Vec::new(),
                    )
                    .expect("rules"),
                ),
                Value::Uint32(0),
            ],
        ),
    )
    .expect("sent");
    bus.take(monitor);
    // A message as long as a message may be, but for a little less than
    // the SENDER field the bus writes into it: its body two arrays of
    // bytes, the longest an array may be and the rest, lengthened by
    // hand.
    let longest = |message: Message| {
        let empty = || {
            Value::Array(
                atomos_dbus::value::Array::new(atomos_dbus::signature::Type::Byte, Vec::new())
                    .expect("bytes"),
            )
        };
        let mut bytes = message
            .with_body(vec![empty(), empty()])
            .expect("a body")
            .encode(NonZeroU32::MIN)
            .expect("written");
        bytes.truncate(bytes.len() - 8);
        let first = atomos_dbus::marshalling::LONGEST_ARRAY;
        let second = atomos_dbus::marshalling::LONGEST_MESSAGE - 8 - bytes.len() - 8 - first;
        let length = |count: usize| u32::try_from(count).expect("small").to_le_bytes();
        bytes[4..8].copy_from_slice(&length(8 + first + second));
        for count in [first, second] {
            bytes.extend_from_slice(&length(count));
            bytes.resize(bytes.len() + count, 0);
        }
        bytes
    };
    let call = longest(call_to(":1.2", "Long"));
    assert_eq!(bus.send_bytes(asker, &call), Ok(()));
    assert_eq!(
        error(&bus.take(asker)[0]),
        "org.freedesktop.DBus.Error.LimitsExceeded"
    );
    // Nothing went to the callee, and no reply waits: one it makes up
    // is dropped.
    assert!(bus.take(callee).is_empty());
    let made_up = Message::error_to(
        ":1.1",
        NonZeroU32::MIN,
        atomos_namespace::name!("Test", "Made"),
        "up",
    )
    .expect("an error");
    bus.send(callee, made_up).expect("sent");
    assert!(bus.take(asker).is_empty());
    // A signal goes to nobody; a monitor sees neither.
    let long_signal = longest(signal("Long", Vec::new()));
    assert_eq!(bus.send_bytes(asker, &long_signal), Ok(()));
    assert!(bus.take(watcher).is_empty());
    assert!(
        bus.take(monitor)
            .iter()
            .all(|message| member(message) != "Long")
    );
}

/// `count` descriptors, each of `/dev/null`.
fn nulls(count: usize) -> Vec<OwnedFd> {
    (0..count)
        .map(|_| std::fs::File::open("/dev/null").expect("null").into())
        .collect()
}

/// A call of `member` to `destination` carrying `count` descriptors,
/// and `padding` bytes after them, waiting for no reply: its bytes and
/// its descriptors.
pub(in crate::broker) fn call_with_fds(
    destination: &str,
    member: &str,
    count: usize,
    padding: usize,
) -> (Vec<u8>, Vec<OwnedFd>) {
    let bytes = Value::Array(
        atomos_dbus::value::Array::new(
            atomos_dbus::signature::Type::Byte,
            vec![Value::Byte(0); padding],
        )
        .expect("bytes"),
    );
    let mut call = call_to(destination, member)
        .with_body(vec![Value::UnixFd(0), bytes])
        .expect("a call")
        .with_flags(Flags::NO_REPLY_EXPECTED)
        .with_fds(nulls(count));
    let written = call.encode(NonZeroU32::MIN).expect("written");
    (written, call.take_fds())
}

#[test]
fn more_descriptors_than_two_messages_carry_end_their_sender() {
    room_for(2 * MAX_DESCRIPTORS + 1);
    let mut bus = Bus::new(Monitoring::Refused);
    let taker = bus.join(1000);
    let flooder = bus.join(1000);
    // As many as a message not yet whole and the next carry, waiting
    // for their messages: taken.
    for _ in 0..2 {
        assert_eq!(
            bus.broker.receive(flooder, b"", nulls(MAX_DESCRIPTORS)),
            Ok(())
        );
    }
    // One more: the sender is ended before it holds more of the bus's
    // descriptors.
    assert_eq!(
        bus.broker.receive(flooder, b"", nulls(1)),
        Err(Violation::Descriptors)
    );
    assert!(!bus.broker.is_connected(flooder));
    assert!(bus.broker.is_connected(taker));
}

#[test]
fn a_message_s_descriptors_are_judged_when_it_is_whole() {
    // 401 sent, and as many copies taken.
    room_for(2 * 401);
    // The taker's outbox holds both messages' descriptors at once:
    // within their sender's share, a quarter of the budget.
    let mut bus = Bus::limited(
        Monitoring::Refused,
        Limits {
            outbox_fds: 1600,
            longest_message: atomos_dbus::marshalling::LONGEST_MESSAGE,
            ..Limits::default()
        },
    );
    let taker = bus.join(1000);
    // BEGIN, Hello and a call carrying a descriptor in one read, as a
    // client may send them: the descriptor is the call's.
    let eager = bus.connected(credentials(1000));
    let mut bytes = GREETING.to_vec();
    bytes.extend(
        bus_call("Hello", Vec::new())
            .encode(NonZeroU32::MIN)
            .expect("written"),
    );
    let (call, fds) = call_with_fds(":1.1", "Eager", 1, 0);
    bytes.extend(call);
    assert_eq!(bus.broker.receive(eager, &bytes, fds), Ok(()));
    let arrived = bus.take(taker);
    assert_eq!(member(&arrived[0]), "Eager");
    assert_eq!(arrived[0].fds().len(), 1);
    // A long message whose descriptors came with its first bytes, and
    // the next's descriptors in the read that ends it: each takes its
    // own, though both wait at once for more than one message carries.
    let sender = bus.join(1000);
    let (first, first_fds) = call_with_fds(":1.1", "First", 200, 70_000);
    let (second, second_fds) = call_with_fds(":1.1", "Second", 200, 0);
    assert_eq!(
        bus.broker.receive(sender, &first[..65_536], first_fds),
        Ok(())
    );
    let mut rest = first[65_536..].to_vec();
    rest.extend(second);
    assert_eq!(bus.broker.receive(sender, &rest, second_fds), Ok(()));
    let arrived = bus.take(taker);
    assert_eq!(
        arrived
            .iter()
            .map(|message| (member(message), message.fds().len()))
            .collect::<Vec<_>>(),
        [("First".to_owned(), 200), ("Second".to_owned(), 200)]
    );
}

#[test]
fn descriptors_other_than_a_message_declares_end_their_sender() {
    room_for(MAX_DESCRIPTORS + 4);
    let mut bus = Bus::new(Monitoring::Refused);
    bus.join(1000);
    // More than it declares.
    let more = bus.join(1000);
    let (call, _) = call_with_fds(":1.1", "More", 1, 0);
    assert_eq!(
        bus.broker.receive(more, &call, nulls(2)),
        Err(Violation::Descriptors)
    );
    // As many as it declares, but more than one message carries, in two
    // sends: no connection would be written it.
    let many = bus.join(1000);
    let (call, mut fds) = call_with_fds(":1.1", "Many", MAX_DESCRIPTORS + 1, 0);
    let rest = fds.split_off(MAX_DESCRIPTORS);
    assert_eq!(bus.broker.receive(many, &call[..8], fds), Ok(()));
    assert_eq!(
        bus.broker.receive(many, &call[8..], rest),
        Err(Violation::Descriptors)
    );
    // Any, on a connection that did not agree to pass them.
    let plain = bus.open_with(1000, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");
    bus.send(plain, bus_call("Hello", Vec::new()))
        .expect("Hello");
    let (call, fds) = call_with_fds(":1.1", "Plain", 1, 0);
    assert_eq!(
        bus.broker.receive(plain, &call, fds),
        Err(Violation::Descriptors)
    );
}

#[test]
fn a_call_carrying_a_reply_serial_is_a_forgery_and_ends_its_sender() {
    let mut bus = Bus::new(Monitoring::Refused);
    let victim = bus.join(1000);
    let forger = bus.join(1000);
    // A signal whose header says it answers the victim's call 1: what a
    // client matching replies by serial alone would take for the answer.
    let raw = reply_serial_signal(&victim.unique_name());
    assert_eq!(bus.send_bytes(forger, &raw), Err(Violation::ReplySerial));
    assert!(bus.take(victim).is_empty());
}

/// A signal to `destination` carrying the header field `REPLY_SERIAL` 1, as
/// a forger writes it.
fn reply_serial_signal(destination: &str) -> Vec<u8> {
    // The header of a signal on /a of org.example's Changed, written by
    // hand: l, kind 4, no flag, version 1, no body, serial 1, then the
    // fields.
    let mut fields: Vec<u8> = Vec::new();
    let mut field = |code: u8, signature: u8, value: &[u8]| {
        while !fields.len().is_multiple_of(8) {
            fields.push(0);
        }
        fields.extend_from_slice(&[code, 1, signature, 0]);
        fields.extend_from_slice(value);
    };
    let text = |text: &str| {
        let mut bytes = u32::try_from(text.len())
            .expect("short")
            .to_le_bytes()
            .to_vec();
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
        bytes
    };
    field(1, b'o', &text("/a"));
    field(2, b's', &text("org.example"));
    field(3, b's', &text("Changed"));
    field(5, b'u', &1_u32.to_le_bytes());
    field(6, b's', &text(destination));
    let mut bytes = vec![b'l', 4, 0, 1];
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(fields.len()).expect("short").to_le_bytes());
    bytes.extend_from_slice(&fields);
    while bytes.len() % 8 != 0 {
        bytes.push(0);
    }
    bytes
}

#[test]
fn names_are_requested_queued_replaced_and_released_with_their_signals() {
    let mut bus = Bus::new(Monitoring::Refused);
    let watcher = bus.join(1000);
    bus.ask(
        watcher,
        "AddMatch",
        vec!["type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.example.Service'".into()],
    );
    let first = bus.join(1000);
    let second = bus.join(1000);
    // Requested: NameAcquired, before the answer, as dbus-broker says it.
    bus.send(
        first,
        bus_call(
            "RequestName",
            vec!["org.example.Service".into(), Value::Uint32(1)],
        ),
    )
    .expect("sent");
    let told = bus.take(first);
    assert_eq!(member(&told[0]), "NameAcquired");
    assert_eq!(number(&told[1]), 1);
    let changed = bus.take(watcher);
    assert_eq!(
        changed[0].body().expect("a body"),
        ["org.example.Service".into(), "".into(), ":1.2".into()]
    );
    // Queued, then taking it over: NameLost to the first.
    assert_eq!(
        number(&bus.ask(
            second,
            "RequestName",
            vec!["org.example.Service".into(), Value::Uint32(0)]
        )),
        2
    );
    assert_eq!(
        texts(&bus.ask(
            second,
            "ListQueuedOwners",
            vec!["org.example.Service".into()]
        )),
        [":1.2", ":1.3"]
    );
    bus.send(
        second,
        bus_call(
            "RequestName",
            vec!["org.example.Service".into(), Value::Uint32(2)],
        ),
    )
    .expect("sent");
    let told = bus.take(second);
    assert_eq!(member(&told[0]), "NameAcquired");
    assert_eq!(number(&told[1]), 1);
    let lost = bus.take(first);
    assert_eq!(member(&lost[0]), "NameLost");
    assert_eq!(
        bus.take(watcher)[0].body().expect("a body"),
        ["org.example.Service".into(), ":1.2".into(), ":1.3".into()]
    );
    assert_eq!(
        first_text(&bus.ask(first, "GetNameOwner", vec!["org.example.Service".into()])),
        ":1.3"
    );
    // Released: the next in the queue owns it.
    assert_eq!(
        number(&bus.ask(first, "ReleaseName", vec!["org.example.Missing".into()])),
        2
    );
    bus.send(
        second,
        bus_call("ReleaseName", vec!["org.example.Service".into()]),
    )
    .expect("sent");
    assert_eq!(number(&bus.take(second)[1]), 1);
    assert_eq!(member(&bus.take(first)[0]), "NameAcquired");
    assert_eq!(
        bus.take(watcher)[0].body().expect("a body"),
        ["org.example.Service".into(), ":1.3".into(), ":1.2".into()]
    );
    // A disconnect releases it.
    bus.broker.hang_up(first);
    let gone = bus.take(watcher);
    assert_eq!(
        gone[0].body().expect("a body"),
        ["org.example.Service".into(), ":1.2".into(), "".into()]
    );
    assert!(
        !bus.ask(watcher, "NameHasOwner", vec!["org.example.Service".into()])
            .body()
            .expect("a body")[0]
            .boolean()
            .expect("a truth")
    );
}

#[test]
fn a_name_that_is_no_well_known_name_is_refused() {
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.join(1000);
    for name in [":1.9", "org.freedesktop.DBus", "no", "a..b"] {
        assert_eq!(
            error(&bus.ask(peer, "RequestName", vec![name.into(), Value::Uint32(0)])),
            "org.freedesktop.DBus.Error.InvalidArgs",
            "{name}"
        );
    }
    assert_eq!(
        error(&bus.ask(peer, "ReleaseName", vec![":1.1".into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    assert_eq!(
        error(&bus.ask(peer, "RequestName", vec!["a.b".into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
}

#[test]
fn a_call_is_routed_to_its_callee_and_its_reply_back_once() {
    let mut bus = Bus::new(Monitoring::Refused);
    let asker = bus.join(1000);
    let callee = bus.join(1001);
    let stranger = bus.join(1002);
    bus.ask(
        callee,
        "RequestName",
        vec!["org.example.Service".into(), Value::Uint32(0)],
    );
    bus.take(callee);
    // To the well-known name: the callee gets it, the sender stitched in.
    let serial = bus
        .send(
            asker,
            call_to("org.example.Service", "Get")
                .with_sender(":1.99")
                .expect("a forged sender"),
        )
        .expect("sent");
    let arrived = bus.take(callee);
    assert_eq!(arrived.len(), 1);
    assert_eq!(
        arrived[0].sender().map(ToString::to_string).as_deref(),
        Some(":1.1")
    );
    assert_eq!(arrived[0].serial(), Some(serial));
    // The same serial again, while the first waits, is refused.
    let mut again = call_to(":1.2", "Get");
    let bytes = again.encode(serial).expect("written");
    let _ = again.take_fds();
    bus.send_bytes(asker, &bytes).expect("sent");
    assert_eq!(
        error(&bus.take(asker)[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    // A stranger's reply to it is dropped, the callee's goes through, and
    // a second is dropped.
    let reply = || {
        Message::method_return(&arrived[0])
            .and_then(|reply| reply.with_body(vec!["answer".into()]))
            .expect("a reply")
    };
    bus.send(stranger, reply()).expect("sent");
    assert!(bus.take(asker).is_empty());
    bus.send(callee, reply()).expect("sent");
    let answered = bus.take(asker);
    assert_eq!(first_text(&answered[0]), "answer");
    assert_eq!(answered[0].reply_serial(), Some(serial));
    bus.send(callee, reply()).expect("sent");
    assert!(bus.take(asker).is_empty());
    // A reply to nobody answers nothing.
    let mut nowhere = Message::method_return(&arrived[0]).expect("a reply");
    nowhere = nowhere.with_destination(":1.1").expect("named");
    bus.send(callee, nowhere).expect("sent");
    assert!(bus.take(asker).is_empty());
    // A call that waits for no reply is forwarded and owes none.
    bus.send(
        asker,
        call_to(":1.2", "Set").with_flags(Flags::NO_REPLY_EXPECTED),
    )
    .expect("sent");
    assert_eq!(bus.take(callee).len(), 1);
}

#[test]
fn a_callee_that_leaves_owes_its_callers_no_reply() {
    let mut bus = Bus::new(Monitoring::Refused);
    let asker = bus.join(1000);
    let callee = bus.join(1000);
    let serial = bus.send(asker, call_to(":1.2", "Slow")).expect("sent");
    bus.take(callee);
    bus.broker.hang_up(callee);
    let answer = bus.take(asker);
    assert_eq!(error(&answer[0]), "org.freedesktop.DBus.Error.NoReply");
    assert_eq!(answer[0].reply_serial(), Some(serial));
    // A connection hung up twice is gone once.
    bus.broker.hang_up(callee);
}

#[test]
fn a_destination_nobody_holds_is_refused_by_its_kind() {
    let mut bus = Bus::new(Monitoring::Refused);
    let caller = bus.join(1000);
    let unwelcomed = bus.open(1000);
    for (destination, expected) in [
        (":1.77", "org.freedesktop.DBus.Error.NameHasNoOwner"),
        (":1.x", "org.freedesktop.DBus.Error.NameHasNoOwner"),
        // A connection that has not said Hello is no destination.
        (
            &*unwelcomed.unique_name(),
            "org.freedesktop.DBus.Error.NameHasNoOwner",
        ),
        (
            "org.example.Nobody",
            "org.freedesktop.DBus.Error.ServiceUnknown",
        ),
    ] {
        bus.send(caller, call_to(destination, "Get")).expect("sent");
        assert_eq!(error(&bus.take(caller)[0]), expected, "{destination}");
    }
    // A signal to nobody is dropped.
    bus.send(
        caller,
        signal("Changed", Vec::new())
            .with_destination(":1.77")
            .expect("named"),
    )
    .expect("sent");
    assert!(bus.take(caller).is_empty());
}

#[test]
fn descriptors_go_only_to_a_connection_that_takes_them() {
    let mut bus = Bus::new(Monitoring::Refused);
    let sender = bus.join(1000);
    let plain = bus.open_with(1000, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");
    bus.send(plain, bus_call("Hello", Vec::new()))
        .expect("Hello");
    bus.take(plain);
    let taker = bus.join(1000);
    let with_fd = |destination: &str| {
        call_to(destination, "Take")
            .with_body(vec![Value::UnixFd(0)])
            .expect("a call")
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()])
    };
    bus.send(sender, with_fd(&plain.unique_name()))
        .expect("sent");
    assert_eq!(
        error(&bus.take(sender)[0]),
        "org.freedesktop.DBus.Error.NotSupported"
    );
    bus.send(sender, with_fd(&taker.unique_name()))
        .expect("sent");
    let arrived = bus.take(taker);
    assert_eq!(arrived[0].fds().len(), 1);
    // A broadcast with a descriptor skips the connection that takes none.
    for peer in [plain, taker] {
        bus.ask(peer, "AddMatch", vec!["member='Fd'".into()]);
    }
    bus.send(
        sender,
        signal("Fd", vec![Value::UnixFd(0)])
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
    )
    .expect("sent");
    assert!(bus.take(plain).is_empty());
    assert_eq!(bus.take(taker)[0].fds().len(), 1);
    // The bus takes none.
    bus.send(
        sender,
        bus_call("GetId", vec![Value::UnixFd(0)])
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
    )
    .expect("sent");
    assert_eq!(
        error(&bus.take(sender)[0]),
        "org.freedesktop.DBus.Error.Failed"
    );
}

#[test]
fn a_broadcast_goes_to_every_matching_rule_and_a_well_known_sender_resolves() {
    let mut bus = Bus::new(Monitoring::Refused);
    let sender = bus.join(1000);
    bus.ask(
        sender,
        "RequestName",
        vec!["org.example.Service".into(), Value::Uint32(0)],
    );
    bus.take(sender);
    let by_name = bus.join(1000);
    let by_path = bus.join(1000);
    let by_argument = bus.join(1000);
    let nobody = bus.join(1000);
    bus.ask(
        by_name,
        "AddMatch",
        vec!["sender='org.example.Service'".into()],
    );
    bus.ask(by_path, "AddMatch", vec!["path_namespace='/a'".into()]);
    bus.ask(
        by_argument,
        "AddMatch",
        vec!["arg0namespace='org.example',arg1path='/x/'".into()],
    );
    bus.ask(nobody, "AddMatch", vec!["sender=':1.99'".into()]);
    bus.send(
        sender,
        signal("Changed", vec!["org.example.Thing".into(), "/x/y".into()]),
    )
    .expect("sent");
    for peer in [by_name, by_path, by_argument] {
        let arrived = bus.take(peer);
        assert_eq!(arrived.len(), 1, "{peer:?}");
        assert_eq!(member(&arrived[0]), "Changed");
    }
    assert!(bus.take(nobody).is_empty());
    // Removed, a rule matches no more; removed twice, it is not found.
    bus.ask(
        by_name,
        "RemoveMatch",
        vec!["sender='org.example.Service'".into()],
    );
    assert_eq!(
        error(&bus.ask(
            by_name,
            "RemoveMatch",
            vec!["sender='org.example.Service'".into()]
        )),
        "org.freedesktop.DBus.Error.MatchRuleNotFound"
    );
    bus.send(sender, signal("Changed", Vec::new()))
        .expect("sent");
    assert!(bus.take(by_name).is_empty());
    // A rule of no grammar, and eavesdropping, are refused.
    assert_eq!(
        error(&bus.ask(by_name, "AddMatch", vec!["colour='red'".into()])),
        "org.freedesktop.DBus.Error.MatchRuleInvalid"
    );
    assert_eq!(
        error(&bus.ask(by_name, "AddMatch", vec!["eavesdrop='true'".into()])),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
}

#[test]
fn the_bus_lists_names_and_says_who_owns_them() {
    let mut bus = Bus::new(Monitoring::Refused);
    let a = bus.join(1000);
    let _ = bus.open(1000);
    bus.ask(
        a,
        "RequestName",
        vec!["org.example.Service".into(), Value::Uint32(0)],
    );
    bus.take(a);
    assert_eq!(
        texts(&bus.ask(a, "ListNames", Vec::new())),
        [BUS.word(), ":1.1", "org.example.Service"]
    );
    assert_eq!(
        texts(&bus.ask(a, "ListActivatableNames", Vec::new())),
        [BUS.word()]
    );
    assert_eq!(
        first_text(&bus.ask(a, "GetNameOwner", vec![BUS.word().into()])),
        BUS.word()
    );
    assert_eq!(
        first_text(&bus.ask(a, "GetNameOwner", vec![":1.1".into()])),
        ":1.1"
    );
    assert_eq!(
        error(&bus.ask(a, "GetNameOwner", vec![":1.2".into()])),
        "org.freedesktop.DBus.Error.NameHasNoOwner"
    );
    assert_eq!(
        error(&bus.ask(a, "GetNameOwner", vec!["no".into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    assert_eq!(
        texts(&bus.ask(a, "ListQueuedOwners", vec![BUS.word().into()])),
        [BUS.word()]
    );
    assert_eq!(
        texts(&bus.ask(a, "ListQueuedOwners", vec![":1.1".into()])),
        [":1.1"]
    );
    assert_eq!(
        error(&bus.ask(a, "ListQueuedOwners", vec!["org.example.None".into()])),
        "org.freedesktop.DBus.Error.NameHasNoOwner"
    );
    // An owned name is no more activatable than another, as neither
    // reference starts it: `ServiceUnknown`, and a word that is no name
    // refused as such.
    assert_eq!(
        error(&bus.ask(
            a,
            "StartServiceByName",
            vec!["org.example.Service".into(), Value::Uint32(0)]
        )),
        "org.freedesktop.DBus.Error.ServiceUnknown"
    );
    assert_eq!(
        error(&bus.ask(
            a,
            "StartServiceByName",
            vec!["not a name".into(), Value::Uint32(0)]
        )),
        "org.freedesktop.DBus.Error.ServiceUnknown"
    );
    assert_eq!(
        error(&bus.ask(
            a,
            "StartServiceByName",
            vec!["org.example.None".into(), Value::Uint32(0)]
        )),
        "org.freedesktop.DBus.Error.ServiceUnknown"
    );
    assert_eq!(
        first_text(&bus.ask(a, "GetId", Vec::new())),
        GUID.to_string()
    );
}

#[test]
fn credentials_are_the_socket_s_and_the_bus_s_own() {
    let mut bus = Bus::new(Monitoring::Refused);
    let a = bus.join(1000);
    assert_eq!(
        number(&bus.ask(a, "GetConnectionUnixUser", vec![":1.1".into()])),
        1000
    );
    assert_eq!(
        number(&bus.ask(a, "GetConnectionUnixUser", vec![BUS.word().into()])),
        0
    );
    assert_eq!(
        number(&bus.ask(a, "GetConnectionUnixProcessID", vec![":1.1".into()])),
        5000
    );
    assert_eq!(
        number(&bus.ask(a, "GetConnectionUnixProcessID", vec![BUS.word().into()])),
        1
    );
    assert_eq!(
        error(&bus.ask(a, "GetConnectionUnixUser", vec![":1.5".into()])),
        "org.freedesktop.DBus.Error.NameHasNoOwner"
    );
    let answer = bus.ask(a, "GetConnectionCredentials", vec![":1.1".into()]);
    let dictionary = answer.body().expect("a body")[0]
        .array()
        .expect("a dictionary")
        .clone();
    let entry = |key: &str| dictionary.entry(key).and_then(Value::variant).cloned();
    assert_eq!(entry("UnixUserID"), Some(Value::Uint32(1000)));
    assert_eq!(entry("ProcessID"), Some(Value::Uint32(5000)));
    assert_eq!(
        entry("UnixGroupIDs").and_then(|groups| groups.array().map(|array| array.items().to_vec())),
        // In ascending order, as the kernel gives them and `Groups` keeps them.
        Some(vec![Value::Uint32(27), Value::Uint32(1000)])
    );
    assert_eq!(entry("ProcessFD"), None);
    let own = bus.ask(a, "GetConnectionCredentials", vec![BUS.word().into()]);
    assert_eq!(
        own.body().expect("a body")[0]
            .array()
            .expect("a dictionary")
            .items()
            .len(),
        2
    );
    for (method, expected) in [
        (
            "GetAdtAuditSessionData",
            "org.freedesktop.DBus.Error.AdtAuditDataUnknown",
        ),
        (
            "GetConnectionSELinuxSecurityContext",
            "org.freedesktop.DBus.Error.SELinuxSecurityContextUnknown",
        ),
    ] {
        assert_eq!(error(&bus.ask(a, method, vec![":1.1".into()])), expected);
        // A name nobody holds is said to be so first, as both references
        // say it.
        for nobody in [":1.9", "a.b"] {
            assert_eq!(
                error(&bus.ask(a, method, vec![nobody.into()])),
                "org.freedesktop.DBus.Error.NameHasNoOwner",
                "{method} {nobody}"
            );
        }
    }
}

#[test]
fn a_process_s_descriptor_goes_to_who_takes_descriptors() {
    let mut bus = Bus::new(Monitoring::Refused);
    let own = atomos_syscall::process::pidfd_open(
        atomos_syscall::process::getpid().expect("ours"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("a pidfd");
    let peer = bus.connected(Credentials {
        uid: 1000,
        gids: Groups::default(),
        pid: None,
        pidfd: Some(Rc::new(own)),
    });
    bus.clients.insert(peer, Client::default());
    bus.send_bytes(peer, GREETING).expect("greeted");
    bus.take(peer);
    bus.send(peer, bus_call("Hello", Vec::new()))
        .expect("Hello");
    bus.take(peer);
    let answer = bus.ask(
        peer,
        "GetConnectionCredentials",
        vec![peer.unique_name().into()],
    );
    let dictionary = answer.body().expect("a body")[0]
        .array()
        .expect("a dictionary")
        .clone();
    assert_eq!(
        dictionary.entry("ProcessFD").and_then(Value::variant),
        Some(&Value::UnixFd(0))
    );
    assert_eq!(answer.fds().len(), 1);
    assert_eq!(dictionary.entry("ProcessID"), None);
    assert_eq!(
        error(&bus.ask(
            peer,
            "GetConnectionUnixProcessID",
            vec![peer.unique_name().into()]
        )),
        "org.freedesktop.DBus.Error.UnixProcessIdUnknown"
    );
}

#[test]
fn a_call_to_the_bus_naming_no_interface_finds_the_one_with_its_member() {
    let mut bus = Bus::new(Monitoring::Refused);
    let unnamed = |member: &str, body: Vec<Value>| {
        Message::method_call(BUS_PATH, member)
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    };
    let a = bus.open_with(1000, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");
    bus.send(a, unnamed("Hello", Vec::new())).expect("Hello");
    assert_eq!(first_text(&bus.take(a)[0]), ":1.1");
    for (member, body, answered) in [
        ("GetId", Vec::new(), GUID.to_string()),
        ("GetMachineId", Vec::new(), MACHINE.to_owned()),
        ("Introspect", Vec::new(), "<node>".to_owned()),
    ] {
        bus.send(a, unnamed(member, body)).expect("sent");
        let answer = bus.take(a).remove(0);
        assert!(first_text(&answer).contains(&answered), "{member}");
    }
    bus.send(a, unnamed("Ping", Vec::new())).expect("sent");
    assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
    bus.send(a, unnamed("GetAll", vec![BUS.word().into()]))
        .expect("sent");
    assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
    // Monitoring's, refused on this bus by who may monitor, not by its
    // interface.
    let rules = Value::Array(
        atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
            .expect("an array"),
    );
    bus.send(a, unnamed("BecomeMonitor", vec![rules, Value::Uint32(0)]))
        .expect("sent");
    assert_eq!(
        error(&bus.take(a)[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    bus.send(a, unnamed("Frobnicate", Vec::new()))
        .expect("sent");
    assert_eq!(
        error(&bus.take(a)[0]),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
}

#[test]
fn every_other_interface_of_the_bus_answers_as_the_spec_says() {
    let mut bus = Bus::new(Monitoring::Refused);
    let a = bus.join(1000);
    let introspection = bus.ask(a, "Introspect", Vec::new());
    assert_eq!(
        error(&introspection),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    let introspection = {
        bus.send(a, bus_call_of(INTROSPECTABLE, "Introspect", Vec::new()))
            .expect("sent");
        bus.take(a).remove(0)
    };
    assert!(first_text(&introspection).contains("<interface name=\"org.freedesktop.DBus\">"));
    let ask = |bus: &mut Bus, interface: ReverseDomainName, member: &str, body: Vec<Value>| {
        bus.send(a, bus_call_of(interface, member, body))
            .expect("sent");
        bus.take(a).remove(0)
    };
    let properties = PROPERTIES;
    let features = ask(
        &mut bus,
        properties,
        "Get",
        vec![BUS.word().into(), "Features".into()],
    );
    assert_eq!(
        features.body().expect("a body")[0]
            .variant()
            .and_then(Value::array)
            .map(|array| array.items().to_vec()),
        Some(vec![Value::from("HeaderFiltering")])
    );
    let all = ask(&mut bus, properties, "GetAll", vec![BUS.word().into()]);
    assert_eq!(
        all.body().expect("a body")[0]
            .array()
            .expect("a dictionary")
            .items()
            .len(),
        2
    );
    for (member, body, expected) in [
        (
            "Get",
            vec![BUS.word().into(), "Colour".into()],
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            "Get",
            vec!["org.other".into(), "Features".into()],
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
        (
            "Set",
            vec![
                BUS.word().into(),
                "Features".into(),
                Value::Variant(Box::new(Value::Uint32(1))),
            ],
            "org.freedesktop.DBus.Error.PropertyReadOnly",
        ),
        (
            "Get",
            vec![BUS.word().into()],
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            "Reset",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
    ] {
        assert_eq!(
            error(&ask(&mut bus, properties, member, body)),
            expected,
            "{member}"
        );
    }
}

#[test]
fn the_bus_is_every_connection_s_peer_and_refuses_what_it_lacks() {
    let mut bus = Bus::new(Monitoring::Refused);
    let a = bus.join(1000);
    let ask = |bus: &mut Bus, interface: ReverseDomainName, member: &str, body: Vec<Value>| {
        bus.send(a, bus_call_of(interface, member, body))
            .expect("sent");
        bus.take(a).remove(0)
    };
    let peer = PEER;
    assert_eq!(
        ask(&mut bus, peer, "Ping", Vec::new()).kind(),
        Kind::MethodReturn
    );
    assert_eq!(
        first_text(&ask(&mut bus, peer, "GetMachineId", Vec::new())),
        MACHINE
    );
    assert_eq!(
        error(&ask(&mut bus, peer, "Poke", Vec::new())),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    for (interface, member) in [(MONITORING, "Watch"), (INTROSPECTABLE, "Look")] {
        assert_eq!(
            error(&ask(&mut bus, interface, member, Vec::new())),
            "org.freedesktop.DBus.Error.UnknownMethod"
        );
    }
    assert_eq!(
        error(&ask(&mut bus, EXAMPLE, "Get", Vec::new())),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    for (member, body, expected) in [
        (
            "UpdateActivationEnvironment",
            vec![Value::Array(
                atomos_dbus::value::Array::dictionary(
                    atomos_dbus::signature::Type::String,
                    atomos_dbus::signature::Type::String,
                    Vec::new(),
                )
                .expect("a dictionary"),
            )],
            "org.freedesktop.DBus.Error.AccessDenied",
        ),
        (
            "Frobnicate",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
    ] {
        let answer = bus.ask(a, member, body);
        assert_eq!(error(&answer), expected, "{member}");
    }
    // A call without a destination is one of the bus's Peer methods.
    let pathless = |interface: Option<ReverseDomainName>, member: &str| {
        let call = Message::method_call("/", member).expect("a call");
        match interface {
            Some(interface) => call.with_interface(interface).expect("named"),
            None => call,
        }
    };
    bus.send(a, pathless(None, "Ping")).expect("sent");
    assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
    bus.send(a, pathless(Some(peer), "Ping")).expect("sent");
    assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
    bus.send(a, pathless(Some(EXAMPLE), "Ping")).expect("sent");
    assert_eq!(
        error(&bus.take(a)[0]),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    // A call that waits for no reply is answered by nothing; a signal to
    // the bus is passed over.
    bus.send(
        a,
        bus_call("GetId", Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED),
    )
    .expect("sent");
    bus.send(
        a,
        signal("Changed", Vec::new())
            .with_destination(BUS.word())
            .expect("named"),
    )
    .expect("sent");
    assert!(bus.take(a).is_empty());
}

#[test]
fn a_bus_not_told_the_machine_s_id_says_so() {
    let mut blind = Bus {
        broker: Broker::new(
            options(Monitoring::Refused, false),
            crate::program::DESCRIPTORS,
        ),
        clients: BTreeMap::new(),
    };
    let b = blind.join(1000);
    blind
        .send(b, bus_call_of(PEER, "GetMachineId", Vec::new()))
        .expect("sent");
    assert_eq!(
        error(&blind.take(b)[0]),
        "org.freedesktop.DBus.Error.Failed"
    );
}

#[test]
fn a_monitor_sees_every_message_and_sends_none() {
    let mut bus = Bus::new(Monitoring::Permitted);
    let watched = bus.join(1000);
    let monitor = bus.join(1000);
    let callee = bus.join(1000);
    bus.ask(
        monitor,
        "RequestName",
        vec!["org.example.Monitor".into(), Value::Uint32(0)],
    );
    bus.take(monitor);
    let waiting = bus.send(monitor, call_to(":1.3", "Slow")).expect("sent");
    bus.take(callee);
    let _ = bus.send(callee, call_to(":1.2", "Ask")).expect("sent");
    bus.take(monitor);
    let rules = Value::Array(
        atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
            .expect("no rule"),
    );
    bus.send(
        monitor,
        bus_call_of(MONITORING, "BecomeMonitor", vec![rules, Value::Uint32(0)]),
    )
    .expect("sent");
    let told = bus.take(monitor);
    assert_eq!(told[0].kind(), Kind::MethodReturn);
    assert!(told.iter().any(|message| member(message) == "NameLost"));
    // Its call is forgotten; the call made to it is answered.
    assert_eq!(
        error(&bus.take(callee)[0]),
        "org.freedesktop.DBus.Error.NoReply"
    );
    let _ = waiting;
    // Every message is shown it: a call, and the bus's answer.
    bus.ask(watched, "GetId", Vec::new());
    let seen = bus.take(monitor);
    assert_eq!(seen.len(), 2);
    assert_eq!(member(&seen[0]), "GetId");
    assert_eq!(seen[1].kind(), Kind::MethodReturn);
    // A signal with a descriptor, and a refused call.
    bus.ask(callee, "AddMatch", vec!["member='Fd'".into()]);
    bus.take(monitor);
    bus.send(
        watched,
        signal("Fd", vec![Value::UnixFd(0)])
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
    )
    .expect("sent");
    assert_eq!(bus.take(monitor)[0].fds().len(), 1);
    bus.send(
        watched,
        call_to(":1.88", "Get")
            .with_body(vec![Value::UnixFd(0)])
            .expect("a call")
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
    )
    .expect("sent");
    // The call itself, with its descriptor, is shown nobody; the bus's
    // refusal is.
    let seen = bus.take(monitor);
    assert_eq!(seen.len(), 1);
    assert_eq!(error(&seen[0]), "org.freedesktop.DBus.Error.NameHasNoOwner");
    // It is no destination, and what it sends ends it.
    bus.send(watched, call_to(":1.2", "Get")).expect("sent");
    assert_eq!(
        error(&bus.take(watched)[0]),
        "org.freedesktop.DBus.Error.NameHasNoOwner"
    );
    bus.take(monitor);
    assert_eq!(
        bus.send(monitor, call_to(":1.1", "Get")).map(drop),
        Err(Violation::Monitor)
    );
    bus.broker.hang_up(monitor);
}

#[test]
fn a_monitor_s_rule_for_a_well_known_sender_sees_its_owner() {
    let mut bus = Bus::new(Monitoring::Permitted);
    let owner = bus.join(1000);
    let stranger = bus.join(1000);
    bus.ask(owner, "RequestName", vec!["a.b".into(), Value::Uint32(0)]);
    let monitor = bus.join(1000);
    let rules = Value::Array(
        atomos_dbus::value::Array::new(
            atomos_dbus::signature::Type::String,
            vec![
                "sender='a.b'".into(),
                "sender='org.freedesktop.DBus'".into(),
            ],
        )
        .expect("rules"),
    );
    bus.send(
        monitor,
        bus_call_of(MONITORING, "BecomeMonitor", vec![rules, Value::Uint32(0)]),
    )
    .expect("sent");
    bus.take(monitor);
    bus.send(stranger, signal("Other", Vec::new()))
        .expect("sent");
    bus.send(owner, signal("Owned", Vec::new())).expect("sent");
    // The bus's own messages, by the bus's own name.
    bus.ask(stranger, "GetId", Vec::new());
    let seen = bus.take(monitor);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(member(&seen[0]), "Owned");
    assert_eq!(seen[1].kind(), Kind::MethodReturn);
}

#[test]
fn a_monitor_s_rules_choose_what_it_sees_and_the_bus_chooses_who_monitors() {
    let rules = |texts: &[&str]| {
        Value::Array(
            atomos_dbus::value::Array::new(
                atomos_dbus::signature::Type::String,
                texts.iter().map(|text| Value::from(*text)).collect(),
            )
            .expect("rules"),
        )
    };
    let become_monitor = |rules: Value, flags: u32| {
        bus_call_of(
            MONITORING,
            "BecomeMonitor",
            vec![rules, Value::Uint32(flags)],
        )
    };
    let mut bus = Bus::new(Monitoring::Superuser);
    let user = bus.join(1000);
    bus.send(user, become_monitor(rules(&[]), 0)).expect("sent");
    assert_eq!(
        error(&bus.take(user)[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    let root = bus.join(0);
    bus.send(root, become_monitor(rules(&[]), 1)).expect("sent");
    assert_eq!(
        error(&bus.take(root)[0]),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    bus.send(root, become_monitor(rules(&["colour='red'"]), 0))
        .expect("sent");
    assert_eq!(
        error(&bus.take(root)[0]),
        "org.freedesktop.DBus.Error.MatchRuleInvalid"
    );
    bus.send(root, become_monitor(rules(&["member='Wanted'"]), 0))
        .expect("sent");
    bus.take(root);
    bus.send(user, signal("Other", Vec::new())).expect("sent");
    bus.send(user, signal("Wanted", Vec::new())).expect("sent");
    let seen = bus.take(root);
    assert_eq!(seen.len(), 1);
    assert_eq!(member(&seen[0]), "Wanted");
    let mut closed = Bus::new(Monitoring::Refused);
    let root = closed.join(0);
    closed
        .send(root, become_monitor(rules(&[]), 0))
        .expect("sent");
    assert_eq!(
        error(&closed.take(root)[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
}

#[test]
fn a_unique_name_is_read_only_in_its_one_writing() {
    assert_eq!(PeerId::of(":1.42"), Some(PeerId::new(42)));
    assert_eq!(PeerId::new(42).get(), 42);
    for other in [
        ":1.",
        ":1.042",
        ":2.4",
        ":1.4a",
        "org.a",
        ":1.99999999999999999999",
    ] {
        assert_eq!(PeerId::of(other), None, "{other}");
    }
    assert!(PeerId::MIN < PeerId::MAX);
}

#[test]
fn the_bus_s_serial_goes_round_past_its_last() {
    let mut broker = Broker::new(
        options(Monitoring::Refused, true),
        crate::program::DESCRIPTORS,
    );
    broker.serial = u32::MAX;
    assert_eq!(broker.next_serial(), NonZeroU32::MIN);
    assert_eq!(broker.next_serial().get(), 2);
}

#[test]
fn a_greeting_in_pieces_is_answered_as_it_comes() {
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.connected(credentials(1000));
    bus.clients.insert(peer, Client::default());
    // Half a line: nothing to answer yet.
    bus.send_bytes(peer, b"\0AUTH EXTER").expect("taken");
    assert!(
        bus.broker
            .outbox_of(peer)
            .is_some_and(super::Outbox::is_empty)
    );
    bus.send_bytes(peer, b"NAL\r\nDATA\r\nNEGOTIATE_UNIX_FD\r\n")
        .expect("taken");
    // BEGIN alone, which is answered by nothing, and Hello after it.
    let mut hello = bus_call("Hello", Vec::new());
    let mut bytes = b"BEGIN\r\n".to_vec();
    bytes.extend(hello.encode(NonZeroU32::MIN).expect("written"));
    let _ = hello.take_fds();
    bus.send_bytes(peer, &bytes).expect("taken");
    let welcome = bus.take(peer);
    assert_eq!(first_text(&welcome[0]), peer.unique_name());
    // An outbox written to its end takes no more.
    let outbox = bus.broker.outbox(peer).expect("its outbox");
    assert!(outbox.chunk().is_none());
    outbox.written(1);
    assert!(outbox.is_empty());
}

#[test]
fn a_signal_to_one_connection_reaches_it_alone_and_a_reply_to_nobody_is_dropped() {
    let mut bus = Bus::new(Monitoring::Refused);
    let sender = bus.join(1000);
    let receiver = bus.join(1000);
    let other = bus.join(1000);
    bus.ask(other, "AddMatch", vec!["member='Direct'".into()]);
    bus.send(
        sender,
        signal("Direct", Vec::new())
            .with_destination(&receiver.unique_name())
            .expect("named"),
    )
    .expect("sent");
    assert_eq!(member(&bus.take(receiver)[0]), "Direct");
    assert!(bus.take(other).is_empty());
    // A reply to nobody: no call waits for it, and nothing comes of it.
    let call = Message::read(
        &bus_call("GetId", Vec::new())
            .encode(NonZeroU32::MIN)
            .expect("written"),
    )
    .expect("read");
    let reply = Message::method_return(&call).expect("a reply");
    assert!(reply.destination().is_none());
    bus.send(sender, reply).expect("sent");
    assert!(bus.take(sender).is_empty());
}

/// A unit's identity, as the launcher's verdict names it.
fn of_unit(unit: &str) -> Identity {
    Identity {
        unit: Some(atomos_peer::unit::Placement {
            slices: vec!["system.slice".to_owned()],
            unit: unit.to_owned(),
        }),
    }
}

#[test]
fn a_hello_waits_until_who_it_is_is_settled_and_is_answered_then() {
    // Requirement: Hello's reply waits until the connection's identity
    // settles (research dbus-broker.md §4.1). Technique: state
    // transition. Oracle: the D-Bus Specification's Hello and its
    // NameAcquired, once and only then.
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.held(1000);
    assert!(bus.broker.is_held(peer));
    assert_eq!(bus.broker.awaiting(), 1);
    bus.send(peer, bus_call("Hello", Vec::new()))
        .expect("Hello");
    // A second message behind it waits too, in its order.
    bus.send(peer, bus_call("GetId", Vec::new()))
        .expect("GetId");
    assert!(bus.take(peer).is_empty(), "answered before it was judged");
    bus.broker
        .identify(peer, Ok(of_unit("atomos-example.service")));
    assert!(!bus.broker.is_held(peer));
    assert_eq!(bus.broker.awaiting(), 0);
    let answered = bus.take(peer);
    assert_eq!(
        answered.iter().map(member).collect::<Vec<_>>(),
        ["", "NameAcquired", ""],
        "{answered:?}"
    );
    assert_eq!(first_text(&answered[0]), peer.unique_name());
    assert_eq!(first_text(&answered[2]), GUID.to_string());
    // A second verdict, or one on a connection that is gone, is passed
    // over.
    bus.broker.identify(peer, Err(Unidentified::Late));
    bus.broker
        .identify(PeerId::new(99), Ok(Identity::default()));
    assert_eq!(bus.broker.ended(), []);
    assert!(bus.broker.is_connected(peer));
}

/// Requirement: authentication is not held, only the first message
/// (§4.1). Technique: state transition. Oracle: the D-Bus spec's SASL.
#[test]
fn authentication_goes_on_while_who_it_is_is_judged() {
    // The connection authenticates beside its judgment: only its first
    // message waits.
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.broker.connect(credentials(1000)).expect("admitted");
    assert!(!bus.broker.is_held(peer), "authenticating, not held");
    bus.broker
        .receive(peer, b"\0AUTH EXTERNAL 31303030\r\n", Vec::new())
        .expect("authenticated");
    let lines = bus
        .broker
        .outbox(peer)
        .and_then(|outbox| outbox.chunk().map(|chunk| chunk.bytes.to_vec()));
    assert!(
        lines.is_some_and(|lines| lines.starts_with(b"OK ")),
        "authentication answered"
    );
}

#[test]
fn a_connection_that_has_no_identity_is_refused_alone() {
    // Requirement: a connection that cannot be judged is refused, and
    // the bus serves the others (decision 0228, CVE-2026-16730's rule).
    // Technique: partition over the verdicts. Oracle: the endings the
    // bus names.
    let mut bus = Bus::new(Monitoring::Refused);
    let refused = bus.held(1000);
    let served = bus.held(1000);
    for peer in [refused, served] {
        bus.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
    }
    bus.broker.identify(refused, Err(Unidentified::Unnamed));
    assert_eq!(
        bus.broker.ended(),
        [(refused, Ending::Unidentified(Unidentified::Unnamed))]
    );
    assert!(!bus.broker.is_connected(refused));
    bus.broker.identify(served, Ok(Identity::default()));
    assert_eq!(bus.take(served).len(), 2, "the other is greeted");
    assert_eq!(
        Ending::Unidentified(Unidentified::Late).to_string(),
        "who it is could not be settled"
    );
}

/// Requirement: a held message is judged once read. Technique: state
/// transition. Oracle: the spec's header, a broken one ending its sender.
#[test]
fn a_held_connection_s_broken_message_ends_it_once_it_is_judged() {
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.held(1000);
    bus.send_bytes(peer, &[b'l', 9, 9, 9, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
        .expect("held, not read");
    bus.broker.identify(peer, Ok(Identity::default()));
    assert!(
        matches!(bus.broker.ended().as_slice(), [(ended, Ending::Violation(_))] if *ended == peer),
        "ended for what it sent"
    );
}

#[test]
fn a_reload_is_answered_once_the_policy_is_handed_in_and_the_next_request_meets_it() {
    // Requirement: ReloadConfig compiles the policy again and what the
    // next request meets is the new one (roadmap M22.37). Technique:
    // state transition. Oracle: dbus-daemon(1), "ReloadConfig";
    // decision 0240's AccessDenied.
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.join(1000);
    let serial = bus
        .send(peer, bus_call("ReloadConfig", Vec::new()))
        .expect("ReloadConfig");
    assert!(bus.take(peer).is_empty(), "answered before the policy came");
    assert!(bus.broker.reload_asked());
    assert!(!bus.broker.reload_asked(), "asked once");
    let quiet = bus_call("ReloadConfig", Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED);
    bus.send(peer, quiet).expect("ReloadConfig without a reply");
    bus.broker.configure(Options {
        policy: Policy::of(Scope::System),
        monitoring: Monitoring::Superuser,
        ..options(Monitoring::Refused, false)
    });
    let answered = bus.take(peer);
    assert_eq!(
        answered.len(),
        1,
        "one answer, the quiet one none: {answered:?}"
    );
    assert_eq!(answered[0].reply_serial(), Some(serial));
    assert_eq!(bus.broker.options().monitoring, Monitoring::Superuser);
    assert_eq!(bus.broker.options().guid, GUID, "the bus's GUID stays");
    let refused = bus.ask(
        peer,
        "RequestName",
        vec!["org.atomos.Kept".into(), 0_u32.into()],
    );
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    assert_eq!(
        bus.broker.refused(),
        [(peer, first_text(&refused))],
        "the refusal is said"
    );
    assert!(bus.broker.refused().is_empty(), "said once");
}

/// A reload's answer to a connection that left before the policy came is
/// sent nobody, and a monitor is shown it all the same, as it is shown
/// every message of the bus's.
#[test]
fn a_reload_answer_to_a_connection_gone_is_shown_a_monitor_alone() {
    let mut bus = Bus::new(Monitoring::Permitted);
    let monitor = bus.join(1000);
    let peer = bus.join(1000);
    let rules = Value::Array(
        atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
            .expect("no rule"),
    );
    bus.send(
        monitor,
        bus_call_of(MONITORING, "BecomeMonitor", vec![rules, Value::Uint32(0)]),
    )
    .expect("sent");
    bus.take(monitor);
    let serial = bus
        .send(peer, bus_call("ReloadConfig", Vec::new()))
        .expect("ReloadConfig");
    bus.broker.hang_up(peer);
    bus.take(monitor);
    bus.broker.configure(options(Monitoring::Permitted, false));
    let seen = bus.take(monitor);
    assert_eq!(seen.len(), 1, "the answer alone: {seen:?}");
    assert_eq!(seen[0].kind(), Kind::MethodReturn);
    assert_eq!(seen[0].reply_serial(), Some(serial));
    assert_eq!(
        seen[0].destination().map(ToString::to_string),
        Some(peer.unique_name())
    );
}

/// Verifies: REQ-PERM-115. Technique: state transition, a reload whose policy does not compile. Oracle: dbus-daemon(1), `ReloadConfig`, which keeps the configuration it has where the new one cannot be read.
/// A reload whose policy does not compile is refused `Failed` with why,
/// the quiet one answered nothing, and the bus keeps the policy it has.
#[test]
fn a_reload_whose_policy_does_not_compile_is_refused_and_the_policy_kept() {
    let mut bus = Bus::new(Monitoring::Refused);
    let peer = bus.join(1000);
    let serial = bus
        .send(peer, bus_call("ReloadConfig", Vec::new()))
        .expect("ReloadConfig");
    let quiet = bus_call("ReloadConfig", Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED);
    bus.send(peer, quiet).expect("ReloadConfig without a reply");
    bus.broker
        .unconfigured("its policy does not compile: /etc/dbus-1/session.d/x.conf, line 2");
    let answered = bus.take(peer);
    assert_eq!(
        answered.len(),
        1,
        "one answer, the quiet one none: {answered:?}"
    );
    assert_eq!(answered[0].reply_serial(), Some(serial));
    assert_eq!(error(&answered[0]), "org.freedesktop.DBus.Error.Failed");
    assert_eq!(
        first_text(&answered[0]),
        "the bus keeps the policy it has: its policy does not compile: \
         /etc/dbus-1/session.d/x.conf, line 2"
    );
    assert_eq!(bus.broker.options().policy, Policy::of(Scope::Session));
}

/// Verifies: REQ-PERM-274. Technique: error guessing, a policy of no rule. Oracle: dbus-daemon(1), "the default is to deny" where no rule matches.
/// A bus handed a policy of no rule at all denies every call, and says
/// that no rule allows it.
#[test]
fn a_policy_of_no_rule_denies_every_call_and_says_so() {
    let mut bus = Bus::new(Monitoring::Refused);
    let asker = bus.join(1000);
    let callee = bus.join(1001);
    bus.broker.configure(Options {
        policy: Policy::default(),
        ..options(Monitoring::Refused, true)
    });
    bus.send(asker, call_to(&callee.unique_name(), "Do"))
        .expect("sent");
    let refused = bus.take(asker);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        error(&refused[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert!(
        first_text(&refused[0]).ends_with(
            "may not send the method_call de.ts13.atomos.Test.Do to :1.2: \
             the bus's policy denies it, as no rule allows it"
        ),
        "{}",
        first_text(&refused[0])
    );
    assert!(bus.take(callee).is_empty(), "nothing arrived");
}

/// Requirement: `ReloadConfig` takes none and costs a pending reply.
/// Technique: partition, boundary. Oracle: dbus-daemon(1), decision 0240.
#[test]
fn a_reload_with_arguments_or_over_the_budget_is_refused() {
    let mut bus = Bus::limited(
        Monitoring::Refused,
        Limits {
            pending_replies: 1,
            ..Limits::default()
        },
    );
    let peer = bus.join(1000);
    let wrong = bus.ask(peer, "ReloadConfig", vec!["x".into()]);
    assert_eq!(error(&wrong), "org.freedesktop.DBus.Error.InvalidArgs");
    bus.send(peer, bus_call("ReloadConfig", Vec::new()))
        .expect("ReloadConfig");
    let over = bus.ask(peer, "ReloadConfig", Vec::new());
    assert_eq!(error(&over), "org.freedesktop.DBus.Error.LimitsExceeded");
    bus.broker.configure(options(Monitoring::Refused, true));
    assert_eq!(bus.take(peer).len(), 1, "the one waiting answered");
}

/// Requirement: one user holds at most [`Limits::connections`]
/// connections at once; one more is refused as it is accepted, naming
/// its user, while another user still connects, and one leaving makes
/// room (decision 0240, amended 2026-12-26: `dbus-daemon`'s
/// `max_connections_per_user`). Technique: boundary -- n - 1, n and
/// n + 1 connections. Oracle: the cap.
#[test]
fn a_user_holds_at_most_its_cap_of_connections_and_another_user_still_connects() {
    let mut bus = Bus::limited(
        Monitoring::Refused,
        Limits {
            connections: 3,
            ..Limits::default()
        },
    );
    let first = bus.join(1000);
    // n - 1 and n: taken.
    bus.join(1000);
    bus.join(1000);
    // n + 1: refused, before it says anything.
    let refused = bus.broker.connect(credentials(1000));
    assert_eq!(
        refused,
        Err(super::Unadmitted::Connections {
            user: 1000,
            connections: 3
        })
    );
    assert_eq!(
        refused.map(|_| ()).unwrap_err().to_string(),
        "its user 1000 holds 3 connections, as many as one user may"
    );
    // Another user is not held to the first's.
    let other = bus.join(1001);
    assert!(bus.broker.is_connected(other));
    // A connection gone makes room again.
    bus.broker.hang_up(first);
    assert!(bus.broker.connect(credentials(1000)).is_ok());
}

/// A call of `member` to `destination` carrying `count` descriptors that
/// waits for its reply.
pub(in crate::broker) fn asking_with_fds(destination: &str, member: &str, count: usize) -> Message {
    call_to(destination, member)
        .with_body(vec![Value::UnixFd(0)])
        .expect("a call")
        .with_fds(nulls(count))
}

/// Requirement: whatever a user does as a sender -- its connections each
/// sent a message's descriptors not yet whole, and calls with descriptors
/// sent to another user's connections that read nothing -- every other
/// user's connections are read, its unit's holder within its reserve and a
/// sibling within its part of the pool, a message of theirs whose
/// descriptors came in one read is read whole, they pass descriptors among
/// themselves, and a user new to the bus is admitted and read; the
/// flooder's siblings are read within its part of the pool and no further
/// (decision 0240, amended 2026-12-28 and 2026-12-29). The breaker of the
/// row's "one user can fill the shared room through a few connections, and
/// the bus then reads nobody". Technique: attack, the flooding sender.
/// Oracle: the property; the share's rule, worked by hand; what arrives;
/// the ledger's counts.
#[test]
fn a_flooding_sender_leaves_every_other_user_read_and_served() {
    room_for(900);
    let reserve = super::CONNECTION_DESCRIPTORS;
    // Room for two units' reserves and their twelve sockets, and a pool of
    // 10 000: the flooder's user's share 5 000, its unit's 2 500, divided
    // evenly among the unit's connections holding of it, half of each
    // one's part its own doing's.
    let capacity = 2 * reserve + 12 + 10_000;
    let mut bus = Bus::sharing(capacity);
    let victim = bus.join_in(1001, "victim.service");
    let other = bus.join_in(1001, "victim.service");
    let sibling = bus.join_in(1001, "victim.service");
    let taker = bus.join_in(1001, "victim.service");
    let holders: Vec<PeerId> = (0..6)
        .map(|_| bus.join_in(1000, "flooder.service"))
        .collect();
    let senders: Vec<PeerId> = (0..2)
        .map(|_| bus.join_in(1000, "flooder.service"))
        .collect();
    // Its connections each sent a message's 150 descriptors, not yet
    // whole, as long as the bus reads them: the first within its unit's
    // reserve, four more within the pool -- a read admitted while 253 more
    // fit in half of 2 500, 1 175, 733 and 512 -- and the last not, at
    // 380.
    let read: Vec<bool> = holders
        .iter()
        .map(|holder| {
            let admitted = bus.broker.admits_read(*holder);
            if admitted {
                assert_eq!(bus.broker.receive(*holder, b"", nulls(150)), Ok(()));
            }
            admitted
        })
        .collect();
    assert_eq!(read, [true, true, true, true, true, false]);
    assert_eq!(bus.broker.descriptors_of(1000), 8 + reserve + 4 * 150);
    // Calls with descriptors to the victim's connections, which read
    // nothing, until refused.
    let mut refusals = Vec::new();
    for _ in 0..16 {
        for (sender, target) in senders.iter().zip([victim, other]) {
            bus.send(*sender, asking_with_fds(&target.unique_name(), "Flood", 8))
                .expect("sent");
            refusals.extend(bus.take(*sender).iter().map(error));
        }
    }
    // Two calls taken by each, a lone sender's quarter of an outbox's 64
    // descriptors; the rest refused.
    assert_eq!(refusals.len(), 2 * (16 - 2));
    assert!(
        refusals
            .iter()
            .all(|refusal| refusal == "org.freedesktop.DBus.Error.LimitsExceeded")
    );
    // Every other user's connection is read.
    for peer in [victim, other, sibling, taker] {
        assert!(bus.broker.admits_read(peer));
    }
    // A message of the victim's whose descriptors came in its first read
    // is read whole, its unit's holder within its reserve; meanwhile a
    // sibling is read within its part of the pool: of its user's 3 133 its
    // unit's 1 566, a third of what the two flooded leave, 511, half its
    // own doing's.
    let (call, fds) = call_with_fds(&taker.unique_name(), "Whole", 32, 64);
    assert_eq!(bus.broker.receive(victim, &call[..16], fds), Ok(()));
    assert!(bus.broker.admits_read(victim));
    assert!(bus.broker.admits_read(sibling));
    assert_eq!(bus.broker.receive(sibling, b"", nulls(8)), Ok(()));
    assert_eq!(bus.broker.descriptors_of(1001), 4 + reserve + 2 * 16 + 8);
    assert_eq!(bus.broker.receive(victim, &call[16..], Vec::new()), Ok(()));
    let arrived = bus.take(taker);
    assert_eq!(member(&arrived[0]), "Whole");
    assert_eq!(arrived[0].fds().len(), 32);
    // They pass a descriptor among themselves.
    let (call, fds) = call_with_fds(&taker.unique_name(), "Passed", 1, 0);
    assert_eq!(bus.broker.receive(other, &call, fds), Ok(()));
    assert_eq!(member(&bus.take(taker)[0]), "Passed");
    // A user new to the bus is admitted, and read.
    let newcomer = bus.try_join(1002).expect("admitted");
    assert!(bus.broker.admits_read(newcomer));
    // Never past what the users share.
    assert!(bus.broker.descriptors_charged() <= capacity);
    assert!(bus.broker.descriptors_held() <= bus.broker.descriptors_charged());
}

/// Requirement: whatever a user does as a receiver -- its connections take
/// nothing of the descriptors another user's calls passed them, more than a
/// read's -- the sender is read on, its descriptors charged to the
/// receiver's user once queued, the receiver's user held to its share of
/// what the users share and the sender told so, and the sender's calls to a
/// third user still delivered (decision 0240, amended 2026-12-28; the
/// review of block busquotas, finding 5, where 253 of a sender's
/// descriptors left unread stopped its user's reads). Technique: attack,
/// the receiver that never takes. Oracle: the property; the share's rule,
/// worked by hand; the refusals said; the counts by user.
#[test]
fn a_receiver_that_never_takes_leaves_its_senders_read() {
    room_for(400);
    // Room for three units' reserves and their fourteen sockets, and a pool
    // of 3 000: the receivers' user's share 1 500, their unit's 750, divided
    // evenly among the takers holding of it, of each one's part the
    // sender's half -- eight calls of 32 descriptors, the ninth taker's
    // part 54.
    let reserve = super::CONNECTION_DESCRIPTORS;
    let capacity = 3 * reserve + 14 + 3000;
    let mut bus = Bus::sharing(capacity);
    let sender = bus.join_in(1000, "sender.service");
    let takers: Vec<PeerId> = (0..12)
        .map(|_| bus.join_in(1001, "takers.service"))
        .collect();
    let third = bus.join_in(1002, "third.service");
    let before = bus.broker.descriptors_of(1000);
    let mut refused = Vec::new();
    for _ in 0..4 {
        for taker in &takers {
            assert!(bus.broker.admits_read(sender));
            bus.send(sender, asking_with_fds(&taker.unique_name(), "Held", 32))
                .expect("sent");
            refused.extend(bus.take(sender).iter().map(first_text));
        }
    }
    // Charged to the receiver's user, not to the sender's: eight calls',
    // more than a read's descriptors, unread.
    assert_eq!(bus.broker.descriptors_of(1000), before);
    assert_eq!(bus.broker.descriptors_of(1001), 12 + reserve + 8 * 32);
    // Each first call beyond the receivers' share, and each after it to
    // those takers, refused for the descriptors; each further call to a
    // taker that holds one, for its outbox.
    let descriptors = "the sender's share of the descriptors the destination's user may hold is \
                       full: the destination's connections have not read what was sent them";
    let full = "the sender's share of the destination's outbox is full: the destination has not \
                read what the sender sent it";
    assert_eq!(
        refused.iter().filter(|text| *text == descriptors).count(),
        4 * 4
    );
    assert_eq!(refused.iter().filter(|text| *text == full).count(), 3 * 8);
    assert_eq!(refused.len(), 4 * 12 - 8);
    // Still read, and still served by a third user.
    assert!(bus.broker.admits_read(sender));
    bus.send(sender, asking_with_fds(&third.unique_name(), "Served", 32))
        .expect("sent");
    let arrived = bus.take(third);
    assert_eq!(member(&arrived[0]), "Served");
    assert_eq!(arrived[0].fds().len(), 32);
    assert!(bus.broker.descriptors_charged() <= capacity);
}

/// Verifies: REQ-BUS-113, REQ-BUS-114. Technique: boundary -- each share at its
/// last descriptor and one past it. Oracle: the share's rule, worked by hand;
/// the answers' texts.
///
/// A reply's descriptors are charged to its caller by the replier's user's
/// doing, and a pidfd the bus lends to its caller by its own user's: beyond
/// what the caller's part of the pool admits so, the reply is answered by the
/// bus's `LimitsExceeded` in its place and the lending call is refused, each
/// saying why (decision 0240, amended 2026-12-28 and 2026-12-29).
#[test]
fn a_reply_s_and_a_lent_descriptor_beyond_the_caller_s_part_are_refused() {
    room_for(400);
    let reserve = super::CONNECTION_DESCRIPTORS;
    // Two places' reserves and sockets, and a pool of 1 200: the asker's
    // user's share 600, its place's 300, its own the place's whole, the
    // giver's user's doing 150 of it.
    let mut bus = Bus::sharing(2 * reserve + 2 + 1200);
    let asker = bus.join(1000);
    let giver = bus.join(1001);
    let replies = |bus: &mut Bus, count: usize| {
        bus.send(asker, call_to(&giver.unique_name(), "Give"))
            .expect("sent");
        let arrived = bus.take(giver);
        let reply = Message::method_return(&arrived[0])
            .and_then(|reply| reply.with_body(vec![Value::UnixFd(0)]))
            .expect("a reply")
            .with_fds(nulls(count));
        bus.send(giver, reply).expect("sent");
        bus.take(asker)
    };
    let answered = replies(&mut bus, 150);
    assert_eq!(answered[0].fds().len(), 150);
    let refused = replies(&mut bus, 151);
    assert_eq!(
        error(&refused[0]),
        "org.freedesktop.DBus.Error.LimitsExceeded"
    );
    assert_eq!(
        first_text(&refused[0]),
        "the reply's descriptors have no room in what the caller's user may hold: the \
         caller's connections have not read what was sent them"
    );
    // A pidfd lent, by the caller's user's own doing, where another unit of
    // its user left its connection that part of the pool but `left`: a
    // pool of 1 600 gives the borrower's user 800, its place 400, the
    // connection 400, its own user's doing 200.
    for (left, lent) in [(1, true), (0, false)] {
        let mut bus = Bus::sharing(3 * reserve + 4 + 1600);
        let borrower = bus.join(1000);
        let filler = bus.join_in(1000, "filler.service");
        let own = atomos_syscall::process::pidfd_open(
            atomos_syscall::process::getpid().expect("ours"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("a pidfd");
        let holder = bus.connected(Credentials {
            uid: 1002,
            gids: Groups::default(),
            pid: None,
            pidfd: Some(Rc::new(own)),
        });
        bus.clients.insert(holder, Client::default());
        bus.send_bytes(holder, GREETING).expect("greeted");
        bus.send(holder, bus_call("Hello", Vec::new()))
            .expect("Hello");
        let (call, fds) = call_with_fds(&borrower.unique_name(), "Fill", 200 - left, 0);
        assert_eq!(bus.broker.receive(filler, &call, fds), Ok(()));
        assert!(bus.take(filler).is_empty(), "taken");
        let answer = bus.ask(
            borrower,
            "GetConnectionCredentials",
            vec![holder.unique_name().into()],
        );
        if lent {
            assert_eq!(answer.fds().len(), 1);
        } else {
            // The one text of a sender's user's own part held, as for a
            // message waiting for its callee's start.
            assert_eq!(error(&answer), "org.freedesktop.DBus.Error.LimitsExceeded");
            assert_eq!(
                first_text(&answer),
                "the sender's user holds its share of the descriptors the bus's users share: \
                 its connections' messages wait to be read or written"
            );
        }
    }
}

/// Requirement: a pidfd the bus lends is posted to its caller before a
/// monitor's copy of the answer is charged, so that no monitor takes the
/// room its caller's call was found to have: the caller is answered with
/// it, and the monitor is shown the answer where its own part holds it
/// (decision 0240, amended 2026-12-28 and 2026-12-29). Technique: state
/// transition, with a monitor of another user. Oracle: the share's rule,
/// worked by hand -- a pool of 1 600: the caller's own doing's 200, 199 of
/// it held, the last for the pidfd; had the monitor's user been charged
/// first, the caller's would have been 133.
#[test]
fn a_lent_descriptor_is_posted_to_its_caller_before_a_monitor_is_charged() {
    room_for(400);
    let reserve = super::CONNECTION_DESCRIPTORS;
    let mut bus = Bus::sharing(4 * reserve + 5 + 1600);
    let borrower = bus.join(1000);
    let filler = bus.join_in(1000, "filler.service");
    let own = atomos_syscall::process::pidfd_open(
        atomos_syscall::process::getpid().expect("ours"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("a pidfd");
    let holder = bus.connected(Credentials {
        uid: 1002,
        gids: Groups::default(),
        pid: None,
        pidfd: Some(Rc::new(own)),
    });
    bus.clients.insert(holder, Client::default());
    bus.send_bytes(holder, GREETING).expect("greeted");
    bus.send(holder, bus_call("Hello", Vec::new()))
        .expect("Hello");
    let (call, fds) = call_with_fds(&borrower.unique_name(), "Fill", 199, 0);
    assert_eq!(bus.broker.receive(filler, &call, fds), Ok(()));
    let mut options = bus.broker.options().clone();
    options.monitoring = Monitoring::Permitted;
    bus.broker.configure(options);
    let monitor = bus.join(0);
    let rules = Value::Array(
        atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
            .expect("no rule"),
    );
    bus.send(
        monitor,
        bus_call_of(MONITORING, "BecomeMonitor", vec![rules, Value::Uint32(0)]),
    )
    .expect("sent");
    bus.take(monitor);
    let answer = bus.ask(
        borrower,
        "GetConnectionCredentials",
        vec![holder.unique_name().into()],
    );
    assert_eq!(answer.kind(), Kind::MethodReturn);
    assert_eq!(answer.fds().len(), 1);
    // The monitor is shown the call and the answer, its own part holding
    // the pidfd.
    let seen = bus.take(monitor);
    assert_eq!(
        seen.iter().map(Message::kind).collect::<Vec<_>>(),
        [Kind::MethodCall, Kind::MethodReturn]
    );
    assert_eq!(seen[1].fds().len(), 1);
}

/// Verifies: REQ-BUS-114. Technique: boundary -- the share and the room at
/// their last descriptor. Oracle: the rule, worked by hand.
///
/// A connection is accepted as a place of its own only where its user's
/// sockets, pidfds and reserves with its own stay within its user's share --
/// half of what the users share for a lone user, a third of what it leaves for
/// the next -- and where what is charged leaves room for them; beyond either it
/// is refused alone, its journal line naming its user and the figures (decision
/// 0240, amended 2026-12-29: the coordinator's ruling 2).
#[test]
fn a_connection_is_refused_where_its_user_s_share_or_the_room_holds_no_reserve() {
    let reserve = super::CONNECTION_DESCRIPTORS;
    // The third connection's last descriptor: within a share of 1 521, of
    // 3 042 shared, and past one of 1 520.
    let mut wider = Bus::sharing(3042);
    for _ in 0..3 {
        assert!(wider.broker.connect(credentials(1000)).is_ok());
    }
    let capacity = 3041;
    let mut bus = Bus::sharing(capacity);
    let first = bus.broker.connect(credentials(1000)).expect("admitted");
    assert!(bus.broker.connect(credentials(1000)).is_ok());
    let refused = bus.broker.connect(credentials(1000));
    assert_eq!(
        refused,
        Err(super::Unadmitted::Share {
            user: 1000,
            places: 2,
            held: 2 * (reserve + 1),
            needed: reserve + 1,
            share: 1520,
        })
    );
    assert_eq!(
        refused.map(|_| ()).unwrap_err().to_string(),
        format!(
            "its user 1000 holds its share of the bus's descriptors: its 2 places and their \
             connections take {} of the 1520 its share is, and the connection would take {} \
             more",
            2 * (reserve + 1),
            reserve + 1
        )
    );
    // Another user, within its share, where the pool leaves no room: what
    // the first user's connection holds of it, 1 521, and the two places,
    // 1 014, leave 506 of the 3 041. Charged by hand, past what the pool
    // grants one user (half of it): the room's bound alone is looked at, in
    // a state the broker reaches only with users enough to fill the pool.
    let account = super::Principal {
        user: 1000,
        place: super::Place::Alone(first),
        connection: first,
    };
    let pooled = super::Held::new(1521, bus.broker.ledger.charge(&account, 1000));
    let refused = bus.broker.connect(credentials(1001));
    assert_eq!(
        refused,
        Err(super::Unadmitted::Descriptors {
            user: 1001,
            needed: reserve + 1,
            charged: 2535,
            shared: capacity,
        })
    );
    assert_eq!(
        refused.map(|_| ()).unwrap_err().to_string(),
        format!(
            "its user 1001 would take {} of the bus's descriptors, and its users are charged \
             2535 of the {capacity} they share",
            reserve + 1
        )
    );
    assert_eq!(
        super::Unadmitted::Connections {
            user: 7,
            connections: 1
        }
        .user(),
        Some(7)
    );
    assert_eq!(
        super::Unadmitted::Untold(atomos_peer::Untold::Kernel(
            atomos_syscall_process::Errno::NOTCONN
        ))
        .user(),
        None
    );
    // One descriptor less held: room to the last.
    drop(pooled);
    let _pooled = super::Held::new(1520, bus.broker.ledger.charge(&account, 1000));
    assert!(bus.broker.connect(credentials(1001)).is_ok());
    assert_eq!(bus.broker.descriptors_charged(), capacity);
    assert_eq!(bus.broker.descriptors_of(1000), 2 * (reserve + 1) + 1520);
    assert_eq!(bus.broker.descriptors_held(), 3);
    // A bus told less than its reserve shares nothing.
    let mut none = Broker::new(options(Monitoring::Refused, true), 3);
    assert_eq!(none.descriptors_shared(), 0);
    assert!(none.connect(credentials(1000)).is_err());
}

/// Requirement: a connection is read only while what waits in it admits
/// one read more within [`super::CONNECTION_DESCRIPTORS`]; the one of its
/// unit's that holds descriptors waiting is read within its unit's
/// reserve, another of its unit's within its part of the pool; a bus whose
/// first user's connections hold all their part of the pool admits still
/// reads the other user (decision 0240, amended 2026-12-28 and
/// 2026-12-29); and the holder gone, a sibling's descriptors move into the
/// reserve as it takes more. Technique: state transition -- a connection's
/// bound, its unit's holder, its part spent, the holder gone. Oracle: the
/// rule, and the share's, worked by hand.
#[test]
fn a_connection_is_read_within_its_bound_and_its_unit_s_reserve_or_share() {
    room_for(700);
    // Two units' reserves and their four sockets, and a pool of 2 600: the
    // first user's share 1 300, its unit's 650, a lone connection's own
    // doing's 325.
    let reserve = super::CONNECTION_DESCRIPTORS;
    let mut bus = Bus::sharing(2 * reserve + 4 + 2600);
    let other = bus.join_in(1001, "other.service");
    let first = bus.join_in(1000, "app.service");
    let second = bus.join_in(1000, "app.service");
    let third = bus.join_in(1000, "app.service");
    // Nothing waits: each is read.
    for peer in [other, first, second, third] {
        assert!(bus.broker.admits_read(peer));
    }
    // A message's descriptors, not yet whole, twice: its bound reached.
    assert_eq!(
        bus.broker.receive(first, b"", nulls(MAX_DESCRIPTORS)),
        Ok(())
    );
    assert!(bus.broker.admits_read(first));
    assert_eq!(
        bus.broker.receive(first, b"", nulls(MAX_DESCRIPTORS)),
        Ok(())
    );
    assert!(!bus.broker.admits_read(first));
    // A sibling within its part of the pool, once: 100 of its 325, and a
    // read more would pass it; the third's own doing's then 137.
    assert!(bus.broker.admits_read(second));
    assert_eq!(bus.broker.receive(second, b"", nulls(100)), Ok(()));
    assert!(!bus.broker.admits_read(second));
    assert!(!bus.broker.admits_read(third));
    assert_eq!(bus.broker.descriptors_charged(), 2 * reserve + 4 + 100);
    // Every other user is read, whatever the first holds.
    assert!(bus.broker.admits_read(other));
    let (call, fds) = call_with_fds(&other.unique_name(), "Whole", 32, 0);
    assert_eq!(bus.broker.receive(other, &call, fds), Ok(()));
    assert_eq!(bus.take(other)[0].fds().len(), 32);
    assert!(bus.broker.admits_read(other));
    assert!(bus.broker.descriptors_held() <= bus.broker.descriptors_charged());
    // The holder gone: its sibling is read within the reserve, and what
    // waited in it moves there as more comes; the third within the pool.
    bus.broker.hang_up(first);
    assert!(bus.broker.admits_read(second));
    assert_eq!(bus.broker.receive(second, b"", nulls(1)), Ok(()));
    assert_eq!(bus.broker.descriptors_charged(), 2 * reserve + 3);
    assert!(bus.broker.admits_read(third));
    assert!(!bus.broker.admits_read(PeerId::new(999)));
}

/// Requirement: each descriptor the bus holds is counted once in what it
/// holds, and charged to each user whose connection's outbox holds it --
/// a broadcast's to each of its receivers' users, by its sender's doing --
/// until written; a process's pidfd counted with its connection and
/// charged to the caller it is lent to; a sender's frames its receivers'
/// after it left (decision 0240, amended 2026-12-28; the receivers one
/// unit's, a reserve each user's, 2026-12-29). Technique: state
/// transition -- broadcast, a pidfd lent, sender gone, written. Oracle:
/// the descriptors the test opened and the bus took, and the reserves.
#[test]
fn each_descriptor_the_bus_holds_is_counted_once_and_charged_to_its_receivers() {
    let reserve = super::CONNECTION_DESCRIPTORS;
    let mut bus = Bus::new(Monitoring::Refused);
    let sender = bus.join(1000);
    let takers = [
        bus.join_in(1001, "takers.service"),
        bus.join_in(1001, "takers.service"),
        bus.join_in(1001, "takers.service"),
    ];
    for taker in takers {
        bus.ask(taker, "AddMatch", vec!["member='Fd'".into()]);
    }
    let own = atomos_syscall::process::pidfd_open(
        atomos_syscall::process::getpid().expect("ours"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("a pidfd");
    let holder = bus.connected(Credentials {
        uid: 1002,
        gids: Groups::default(),
        pid: None,
        pidfd: Some(Rc::new(own)),
    });
    bus.clients.insert(holder, Client::default());
    bus.send_bytes(holder, GREETING).expect("greeted");
    bus.send(holder, bus_call("Hello", Vec::new()))
        .expect("Hello");
    bus.take(holder);
    let counted = |bus: &Bus| {
        (
            bus.broker.descriptors_of(1000) - reserve,
            bus.broker.descriptors_of(1001) - reserve,
            bus.broker.descriptors_of(1002) - reserve,
            bus.broker.descriptors_held(),
        )
    };
    // Sockets, and the holder's pidfd.
    assert_eq!(counted(&bus), (1, 3, 2, 6));
    // One descriptor broadcast to three outboxes: held once, charged to
    // its receivers' user three times.
    bus.send(
        sender,
        signal("Fd", vec![Value::UnixFd(0)])
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
    )
    .expect("sent");
    assert_eq!(counted(&bus), (1, 6, 2, 7));
    // The holder's pidfd lent in a reply to another's call: held once,
    // with its connection, and charged to the caller's user.
    bus.send(
        takers[0],
        bus_call(
            "GetConnectionCredentials",
            vec![holder.unique_name().into()],
        ),
    )
    .expect("sent");
    assert_eq!(counted(&bus), (1, 7, 2, 7));
    // The sender gone: its socket closed, its frame still its receivers'.
    bus.broker.hang_up(sender);
    assert_eq!(bus.broker.descriptors_of(1000), 0);
    assert_eq!(bus.broker.descriptors_held(), 6);
    // Written: what is left are the sockets and the pidfd.
    for taker in takers {
        bus.take(taker);
    }
    assert_eq!(
        (
            bus.broker.descriptors_of(1001),
            bus.broker.descriptors_held()
        ),
        (3 + reserve, 5)
    );
}

/// The signal `Big` of `length` bytes, written, found by lengthening
/// its text a byte at a time.
fn of_length(length: usize) -> Vec<u8> {
    (0..length)
        .map(|count| {
            signal("Big", vec!["x".repeat(count).as_str().into()])
                .encode(NonZeroU32::MIN)
                .expect("written")
        })
        .find(|bytes| bytes.len() == length)
        .expect("a length a text reaches")
}

/// Requirement: a bus takes no message longer than its longest
/// ([`Limits::longest_message`], `dbus-daemon`'s `max_message_size`):
/// one of exactly the longest is taken, one a byte longer ends its
/// sender as soon as its first bytes say its length, and one its
/// sender's name, written in, makes longer is refused to a callee
/// (decision 0240, amended 2026-12-26). Technique: boundary -- n and
/// n + 1 bytes. Oracle: the longest, and the spec's 128 MiB on a
/// session bus.
#[test]
fn a_bus_takes_no_message_longer_than_its_longest() {
    let longest = 4096;
    let mut bus = Bus::limited(
        Monitoring::Refused,
        Limits {
            longest_message: longest,
            ..Limits::default()
        },
    );
    let sender = bus.join(1000);
    // Exactly the longest, to nobody: taken.
    let exact = of_length(longest);
    assert_eq!(bus.broker.receive(sender, &exact, Vec::new()), Ok(()));
    // A call of the longest to another: its sender's name makes it
    // longer, and it is refused, owing nothing.
    let callee = bus.join(1000);
    let mut text = 0;
    let bytes = loop {
        let tried = Message::method_call("/a", "Long")
            .and_then(|made| made.with_interface(EXAMPLE))
            .and_then(|made| made.with_destination(&callee.unique_name()))
            .and_then(|made| made.with_body(vec!["x".repeat(text).as_str().into()]))
            .and_then(|made| made.encode(NonZeroU32::MIN))
            .expect("written");
        if tried.len() >= longest - 7 {
            break tried;
        }
        text += 1;
    };
    assert!(bytes.len() <= longest);
    assert_eq!(bus.broker.receive(sender, &bytes, Vec::new()), Ok(()));
    let answers = bus.take(sender);
    assert_eq!(
        error(&answers[0]),
        "org.freedesktop.DBus.Error.LimitsExceeded"
    );
    assert!(bus.take(callee).is_empty());
    // A byte longer: the sender ended at its first sixteen bytes.
    let over = of_length(longest + 1);
    assert_eq!(
        bus.broker.receive(sender, &over[..16], Vec::new()),
        Err(Violation::Longer {
            length: longest + 1,
            longest
        })
    );
    assert_eq!(
        Violation::Longer {
            length: longest + 1,
            longest
        }
        .to_string(),
        "it sent a message of 4097 bytes, longer than the 4096 the bus takes"
    );
    assert!(!bus.broker.is_connected(sender));
    assert_eq!(Limits::session().longest_message, 128 << 20);
}

/// What a step of the model of connections and verdicts does.
#[derive(Debug, Clone)]
enum Step {
    /// A connection made, authenticated.
    Connect,
    /// Connection `n` (modulo those made) says Hello.
    Hello(usize),
    /// Connection `n` is judged.
    Identify(usize),
    /// Connection `n` is judged to have no identity.
    Refuse(usize),
    /// Connection `n` hangs up.
    HangUp(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        Just(Step::Connect),
        (0_usize..4).prop_map(Step::Hello),
        (0_usize..4).prop_map(Step::Identify),
        (0_usize..4).prop_map(Step::Refuse),
        (0_usize..4).prop_map(Step::HangUp),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// No Hello is answered before its connection's identity is
    /// settled, over any interleaving of connections, Hellos, verdicts
    /// and hang-ups; and once both came, it is answered exactly once
    /// (research §4.1). Technique: model-based, a brute-force model of
    /// each connection's state. Oracle: the model.
    #[test]
    fn no_hello_is_answered_before_its_connection_is_judged(
        steps in proptest::collection::vec(step(), 1..40)
    ) {
        #[derive(Clone, Copy, Default)]
        #[expect(clippy::struct_excessive_bools, reason = "the model is a connection's facts, each one known or not")]
        struct Model { said: bool, judged: bool, refused: bool, gone: bool, answered: bool, due: bool }
        let mut bus = Bus::new(Monitoring::Refused);
        let mut peers: Vec<(PeerId, Model)> = Vec::new();
        for step in steps {
            match step {
                Step::Connect => peers.push((bus.held(1000), Model::default())),
                Step::Hello(n) | Step::Identify(n) | Step::Refuse(n) | Step::HangUp(n)
                    if peers.is_empty() => { let _ = n; }
                Step::Hello(n) => {
                    let count = peers.len();
                    let (peer, model) = &mut peers[n % count];
                    if !model.said && !model.gone && !model.refused {
                        bus.send(*peer, bus_call("Hello", Vec::new())).expect("held");
                        model.said = true;
                    }
                }
                Step::Identify(n) => {
                    let count = peers.len();
                    let (peer, model) = &mut peers[n % count];
                    bus.broker.identify(*peer, Ok(Identity::default()));
                    if !model.gone && !model.refused {
                        model.judged = true;
                    }
                }
                Step::Refuse(n) => {
                    let count = peers.len();
                    let (peer, model) = &mut peers[n % count];
                    bus.broker.identify(*peer, Err(Unidentified::Late));
                    if !model.gone && !model.judged {
                        model.refused = true;
                    }
                }
                Step::HangUp(n) => {
                    let count = peers.len();
                    let (peer, model) = &mut peers[n % count];
                    bus.broker.hang_up(*peer);
                    model.gone = true;
                }
            }
            for (peer, model) in &mut peers {
                let replies = bus
                    .take(*peer)
                    .iter()
                    .filter(|message| message.kind() == Kind::MethodReturn)
                    .count();
                prop_assert!(replies == 0 || model.judged, "answered before judged");
                prop_assert!(replies <= 1 && !(replies == 1 && model.answered));
                model.answered |= replies == 1;
                // Once said and judged while connected, the answer is due
                // for good: a hang-up after it takes nothing back.
                model.due |= model.said && model.judged && !model.gone && !model.refused;
                prop_assert_eq!(model.answered, model.due);
                prop_assert_eq!(bus.broker.is_connected(*peer), !model.gone && !model.refused);
            }
            bus.broker.ended();
        }
    }
}
