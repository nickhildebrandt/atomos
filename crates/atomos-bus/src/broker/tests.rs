// SPDX-License-Identifier: Apache-2.0

//! The broker driven without a socket: clients played by `atomos-dbus`'s
//! own messages and authentication, their bytes handed in and what the
//! bus writes them read back -- the spec's message bus, case by case.

#![cfg(test)]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use atomos_dbus::authentication::{self, GREETING, Guid};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::value::Value;
use atomos_syscall::net::MAX_DESCRIPTORS;
use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
use proptest::prelude::*;

use super::{
    BUS_NAME, BUS_PATH, Broker, Credentials, Ending, FRAME_COST, Limits, Monitoring, Options,
    PeerId, Scope, Violation,
};
use crate::identity::{Identity, Unidentified};
use crate::policy::{Groups, Policy};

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
struct Bus {
    broker: Broker,
    clients: BTreeMap<PeerId, Client>,
}

impl Bus {
    /// A bus of no connection.
    fn new(monitoring: Monitoring) -> Self {
        Self::limited(monitoring, Limits::default())
    }

    /// A bus of no connection, each connection held to `limits`.
    fn limited(monitoring: Monitoring, limits: Limits) -> Self {
        Self {
            broker: Broker::new(Options {
                limits,
                ..options(monitoring, true)
            }),
            clients: BTreeMap::new(),
        }
    }

    /// A connection of `uid` accepted and authenticated, who it is not
    /// yet settled: held at its first message.
    fn held(&mut self, uid: u32) -> PeerId {
        let peer = self.broker.connect(credentials(uid));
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
        let peer = self.broker.connect(credentials);
        self.broker.identify(peer, Ok(Identity::default()));
        peer
    }

    /// A connection of `uid`, its greeting sent as `greeting`, and the
    /// answers read.
    fn open_with(&mut self, uid: u32, greeting: &[u8]) -> PeerId {
        let peer = self.connected(credentials(uid));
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

    /// A connection of `uid` that said `Hello`, its welcome taken.
    fn join(&mut self, uid: u32) -> PeerId {
        let peer = self.open(uid);
        self.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
        let welcome = self.take(peer);
        assert_eq!(welcome.len(), 2, "{welcome:?}");
        assert_eq!(first_text(&welcome[0]), peer.unique_name());
        assert_eq!(member(&welcome[1]), "NameAcquired");
        peer
    }

    /// `message` sent by `peer` with its next serial: the serial.
    fn send(&mut self, peer: PeerId, mut message: Message) -> Result<NonZeroU32, Violation> {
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
    fn take(&mut self, peer: PeerId) -> Vec<Message> {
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
    fn ask(&mut self, peer: PeerId, member: &str, body: Vec<Value>) -> Message {
        self.send(peer, bus_call(member, body)).expect("sent");
        let mut answers = self.take(peer);
        assert!(!answers.is_empty(), "no answer to {member}");
        answers.remove(answers.len() - 1)
    }
}

/// A call of the bus's `member` with `body`.
fn bus_call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS_NAME))
        .and_then(|call| call.with_destination(BUS_NAME))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` of `interface` on the bus.
fn bus_call_of(interface: &str, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(BUS_NAME))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` on `/a` to `destination`.
fn call_to(destination: &str, member: &str) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| call.with_interface("org.example"))
        .and_then(|call| call.with_destination(destination))
        .expect("a call")
}

/// The signal `member` of `org.example` from `/a/b` with `body`.
fn signal(member: &str, body: Vec<Value>) -> Message {
    Message::signal("/a/b", "org.example", member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}

/// The first text of `message`'s body.
fn first_text(message: &Message) -> String {
    message
        .body()
        .expect("a body")
        .first()
        .and_then(Value::string)
        .expect("a text")
        .to_owned()
}

/// `message`'s member.
fn member(message: &Message) -> String {
    message
        .member()
        .map_or_else(String::new, ToString::to_string)
}

/// `message`'s error name.
fn error(message: &Message) -> String {
    assert_eq!(message.kind(), Kind::Error, "{message:?}");
    message
        .error_name()
        .map_or_else(String::new, ToString::to_string)
}

/// The texts of `message`'s first argument, an array of them.
fn texts(message: &Message) -> Vec<String> {
    message.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|item| item.string().expect("a text").to_owned())
        .collect()
}

/// The number `message` answers.
fn number(message: &Message) -> u32 {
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
        Some(BUS_NAME)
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
            "org.freedesktop.DBus.Monitoring",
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
    let made_up =
        Message::error_to(":1.1", NonZeroU32::MIN, "org.example.Made", "up").expect("an error");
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

/// The most descriptors the tests of this binary that pass many hold
/// at once, side by side: three of them, each within [`PER_TEST`], and
/// room for every other test's few.
const BUDGET: u64 = 4096;

/// The most descriptors one test that passes many holds at once.
const PER_TEST: usize = 1024;

/// `limit` with its soft limit raised to its hard one, for a test that
/// holds `need` descriptors at once -- or why the budget cannot be
/// kept.
fn raised(limit: Rlimit, need: usize) -> Result<Rlimit, String> {
    if need > PER_TEST {
        return Err(format!(
            "a test holds {need} descriptors at once, more than the {PER_TEST} the budget \
             gives one"
        ));
    }
    match limit.maximum {
        Some(hard) if hard < BUDGET => Err(format!(
            "the hard limit of open descriptors is {hard}, below the {BUDGET} the \
             descriptor tests need side by side: raise it (ulimit -Hn)"
        )),
        hard => Ok(Rlimit {
            current: hard,
            maximum: hard,
        }),
    }
}

/// Room for a test that holds `need` descriptors at once, whatever the
/// soft limit it was started with -- a gate over ssh runs with 1024 --
/// and whatever other tests run beside it: the process's soft limit of
/// open descriptors raised to its hard one.
fn room_for(need: usize) {
    let limit = getrlimit(Resource::Nofile).expect("the limit");
    let wanted = raised(limit, need).unwrap_or_else(|why| panic!("{why}"));
    setrlimit(Resource::Nofile, wanted).expect("the soft limit raised");
}

#[test]
fn the_descriptor_budget_raises_the_soft_limit_or_says_why_it_cannot() {
    let ssh = Rlimit {
        current: Some(1024),
        maximum: Some(524_288),
    };
    assert_eq!(
        raised(ssh, 2 * MAX_DESCRIPTORS + 1),
        Ok(Rlimit {
            current: Some(524_288),
            maximum: Some(524_288),
        })
    );
    let unlimited = Rlimit {
        current: Some(1024),
        maximum: None,
    };
    assert_eq!(
        raised(unlimited, 1),
        Ok(Rlimit {
            current: None,
            maximum: None,
        })
    );
    // A hard limit too low for the tests side by side, and a test over
    // its share: each said, never a test that fails later as EMFILE.
    let low = Rlimit {
        current: Some(1024),
        maximum: Some(2048),
    };
    assert_eq!(
        raised(low, 1),
        Err(
            "the hard limit of open descriptors is 2048, below the 4096 the descriptor tests \
             need side by side: raise it (ulimit -Hn)"
                .to_owned()
        )
    );
    assert_eq!(
        raised(ssh, PER_TEST + 1),
        Err(
            "a test holds 1025 descriptors at once, more than the 1024 the budget gives one"
                .to_owned()
        )
    );
    // And the process's own: raised, kept so.
    room_for(1);
    let now = getrlimit(Resource::Nofile).expect("the limit");
    assert_eq!(now.current, now.maximum);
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
fn call_with_fds(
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
    // within their sender's share, half the budget.
    let mut bus = Bus::limited(
        Monitoring::Refused,
        Limits {
            outbox_fds: 800,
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
        [BUS_NAME, ":1.1", "org.example.Service"]
    );
    assert_eq!(
        texts(&bus.ask(a, "ListActivatableNames", Vec::new())),
        [BUS_NAME]
    );
    assert_eq!(
        first_text(&bus.ask(a, "GetNameOwner", vec![BUS_NAME.into()])),
        BUS_NAME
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
        texts(&bus.ask(a, "ListQueuedOwners", vec![BUS_NAME.into()])),
        [BUS_NAME]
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
        number(&bus.ask(a, "GetConnectionUnixUser", vec![BUS_NAME.into()])),
        0
    );
    assert_eq!(
        number(&bus.ask(a, "GetConnectionUnixProcessID", vec![":1.1".into()])),
        5000
    );
    assert_eq!(
        number(&bus.ask(a, "GetConnectionUnixProcessID", vec![BUS_NAME.into()])),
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
    let own = bus.ask(a, "GetConnectionCredentials", vec![BUS_NAME.into()]);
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
            .and_then(|call| call.with_destination(BUS_NAME))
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
    bus.send(a, unnamed("GetAll", vec![BUS_NAME.into()]))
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
        bus.send(
            a,
            bus_call_of(
                "org.freedesktop.DBus.Introspectable",
                "Introspect",
                Vec::new(),
            ),
        )
        .expect("sent");
        bus.take(a).remove(0)
    };
    assert!(first_text(&introspection).contains("<interface name=\"org.freedesktop.DBus\">"));
    let ask = |bus: &mut Bus, interface: &str, member: &str, body: Vec<Value>| {
        bus.send(a, bus_call_of(interface, member, body))
            .expect("sent");
        bus.take(a).remove(0)
    };
    let properties = "org.freedesktop.DBus.Properties";
    let features = ask(
        &mut bus,
        properties,
        "Get",
        vec![BUS_NAME.into(), "Features".into()],
    );
    assert_eq!(
        features.body().expect("a body")[0]
            .variant()
            .and_then(Value::array)
            .map(|array| array.items().to_vec()),
        Some(vec![Value::from("HeaderFiltering")])
    );
    let all = ask(&mut bus, properties, "GetAll", vec![BUS_NAME.into()]);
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
            vec![BUS_NAME.into(), "Colour".into()],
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
                BUS_NAME.into(),
                "Features".into(),
                Value::Variant(Box::new(Value::Uint32(1))),
            ],
            "org.freedesktop.DBus.Error.PropertyReadOnly",
        ),
        (
            "Get",
            vec![BUS_NAME.into()],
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
    let ask = |bus: &mut Bus, interface: &str, member: &str, body: Vec<Value>| {
        bus.send(a, bus_call_of(interface, member, body))
            .expect("sent");
        bus.take(a).remove(0)
    };
    let peer = "org.freedesktop.DBus.Peer";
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
    for (interface, member) in [
        ("org.freedesktop.DBus.Monitoring", "Watch"),
        ("org.freedesktop.DBus.Introspectable", "Look"),
    ] {
        assert_eq!(
            error(&ask(&mut bus, interface, member, Vec::new())),
            "org.freedesktop.DBus.Error.UnknownMethod"
        );
    }
    assert_eq!(
        error(&ask(&mut bus, "org.example", "Get", Vec::new())),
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
    let pathless = |interface: Option<&str>, member: &str| {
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
    bus.send(a, pathless(Some("org.example"), "Ping"))
        .expect("sent");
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
            .with_destination(BUS_NAME)
            .expect("named"),
    )
    .expect("sent");
    assert!(bus.take(a).is_empty());
}

#[test]
fn a_bus_not_told_the_machine_s_id_says_so() {
    let mut blind = Bus {
        broker: Broker::new(options(Monitoring::Refused, false)),
        clients: BTreeMap::new(),
    };
    let b = blind.join(1000);
    blind
        .send(
            b,
            bus_call_of("org.freedesktop.DBus.Peer", "GetMachineId", Vec::new()),
        )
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
        bus_call_of(
            "org.freedesktop.DBus.Monitoring",
            "BecomeMonitor",
            vec![rules, Value::Uint32(0)],
        ),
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
        bus_call_of(
            "org.freedesktop.DBus.Monitoring",
            "BecomeMonitor",
            vec![rules, Value::Uint32(0)],
        ),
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
            "org.freedesktop.DBus.Monitoring",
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
    let mut broker = Broker::new(options(Monitoring::Refused, true));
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
    let peer = bus.broker.connect(credentials(1000));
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
            "may not send the method_call org.example.Do to :1.2: \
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

mod activation {
    //! The broker's activation driven without a socket: what waits for an
    //! activatable name nobody owns, its start answered, failed or past its
    //! patience, and what may not start a name (decision 0228, amended
    //! 2026-12-26).

    use std::num::NonZeroU32;
    use std::time::{Duration, Instant};

    use atomos_dbus::message::{Flags, Kind};
    use atomos_dbus::value::Value;

    use super::{
        BUS_NAME, Bus, FRAME_COST, Limits, Monitoring, bus_call, bus_call_of, call_to, error,
        first_text, member, number, signal, texts,
    };

    /// A bus that may start `org.example.Started`, `org.example.Other`
    /// and `org.example.Slow`.
    fn activating() -> Bus {
        let mut bus = Bus::new(Monitoring::Permitted);
        let mut options = bus.broker.options().clone();
        options.activatable = [
            "org.example.Started",
            "org.example.Other",
            "org.example.Slow",
        ]
        .map(str::to_owned)
        .into();
        bus.broker.configure(options);
        bus
    }

    /// Requirement: a message to an activatable name nobody owns waits for
    /// its owner, the name asked to be started once, and the owner is handed
    /// what waited in order, before its `RequestName` is answered, as
    /// `dbus-broker` hands it (the D-Bus Specification's activation;
    /// decision 0228, amended 2026-12-26). Technique: state transition,
    /// unowned to starting to owned. Oracle: the specification; `StartServiceByName`'s
    /// `DBUS_START_REPLY_SUCCESS` (1) and `ALREADY_RUNNING` (2).
    #[test]
    fn what_waits_for_an_activatable_name_goes_to_its_owner_in_order() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let starter = bus.join(1001);
        let service = bus.join(1002);
        assert_eq!(
            texts(&bus.ask(asker, "ListActivatableNames", Vec::new())),
            [
                BUS_NAME,
                "org.example.Other",
                "org.example.Slow",
                "org.example.Started"
            ]
        );
        let first = bus
            .send(asker, call_to("org.example.Started", "First"))
            .expect("sent");
        let second = bus
            .send(asker, call_to("org.example.Started", "Second"))
            .expect("sent");
        let requested = bus
            .send(
                starter,
                bus_call(
                    "StartServiceByName",
                    vec!["org.example.Started".into(), Value::Uint32(0)],
                ),
            )
            .expect("sent");
        // A request that asks no answer waits as well, and is answered by
        // none.
        bus.send(
            starter,
            bus_call(
                "StartServiceByName",
                vec!["org.example.Started".into(), Value::Uint32(0)],
            )
            .with_flags(Flags::NO_REPLY_EXPECTED),
        )
        .expect("sent");
        assert!(
            bus.take(asker).is_empty() && bus.take(starter).is_empty(),
            "they wait"
        );
        assert_eq!(bus.broker.activations_asked(), ["org.example.Started"]);
        assert!(bus.broker.activations_asked().is_empty(), "asked once");
        bus.send(
            service,
            bus_call(
                "RequestName",
                vec!["org.example.Started".into(), Value::Uint32(0)],
            ),
        )
        .expect("sent");
        let arrived: Vec<(String, Option<NonZeroU32>)> = bus
            .take(service)
            .iter()
            .map(|message| (member(message), message.serial()))
            .collect();
        assert_eq!(arrived[0].0, "NameAcquired");
        assert_eq!(
            arrived[1..3],
            [
                ("First".to_owned(), Some(first)),
                ("Second".to_owned(), Some(second)),
            ]
        );
        assert_eq!(arrived.len(), 4, "the request's answer last: {arrived:?}");
        let answers = bus.take(starter);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].reply_serial(), Some(requested));
        assert_eq!(number(&answers[0]), 1);
        // Owned now: a request is answered at once, a call goes straight.
        assert_eq!(
            number(&bus.ask(
                starter,
                "StartServiceByName",
                vec!["org.example.Started".into(), Value::Uint32(7)]
            )),
            2
        );
        // A request without its flags is no request.
        assert_eq!(
            error(&bus.ask(
                starter,
                "StartServiceByName",
                vec!["org.example.Started".into()]
            )),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        bus.send(asker, call_to("org.example.Started", "Third"))
            .expect("sent");
        assert_eq!(member(&bus.take(service)[0]), "Third");
        assert_eq!(bus.broker.activations_asked(), Vec::<String>::new());
    }

    /// Requirement: a start that failed answers every call and request that
    /// waited with the one error that says why, a signal answered by
    /// nothing, each seen by a monitor; and what a sender that left had
    /// waiting goes to nobody (decision 0228, amended 2026-12-26).
    /// Technique: state transition, starting to failed. Oracle: the error
    /// the launcher names.
    #[test]
    fn a_start_that_fails_answers_what_waited_with_why() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let leaver = bus.join(1001);
        let monitor = bus.join(1000);
        bus.send(
            monitor,
            bus_call_of(
                "org.freedesktop.DBus.Monitoring",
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
        let serial = bus
            .send(asker, call_to("org.example.Other", "Get"))
            .expect("sent");
        let said = bus
            .send(
                asker,
                signal("Said", Vec::new())
                    .with_destination("org.example.Other")
                    .expect("a signal"),
            )
            .expect("sent");
        bus.send(
            asker,
            bus_call(
                "StartServiceByName",
                vec!["org.example.Other".into(), Value::Uint32(0)],
            )
            .with_flags(Flags::NO_REPLY_EXPECTED),
        )
        .expect("sent");
        bus.send(leaver, call_to("org.example.Other", "Get"))
            .expect("sent");
        bus.broker.hang_up(leaver);
        assert_eq!(bus.broker.activations_asked(), ["org.example.Other"]);
        bus.take(monitor);
        bus.broker.activation_failed(
            "org.example.Other",
            "org.freedesktop.systemd1.NoSuchUnit",
            "Unit other@1000.service not found.",
        );
        // A monitor sees what waited -- the call, with the error it is
        // answered with, and the signal answered by nothing -- as it sees
        // what is refused at once.
        let seen = bus.take(monitor);
        assert_eq!(
            seen.iter()
                .map(|message| (message.kind(), message.serial(), message.reply_serial()))
                .collect::<Vec<_>>()[..],
            [
                (Kind::MethodCall, Some(serial), None),
                (Kind::Error, seen[1].serial(), Some(serial)),
                (Kind::Signal, Some(said), None),
            ],
            "{seen:?}"
        );
        let refused = bus.take(asker);
        assert_eq!(
            refused.len(),
            1,
            "one answer, to the call alone: {refused:?}"
        );
        assert_eq!(refused[0].reply_serial(), Some(serial));
        assert_eq!(error(&refused[0]), "org.freedesktop.systemd1.NoSuchUnit");
        assert_eq!(
            first_text(&refused[0]),
            "Unit other@1000.service not found."
        );
        // A failure of a name nothing waits for is passed over.
        bus.broker.activation_failed(
            "org.example.Other",
            "org.freedesktop.DBus.Error.Failed",
            "x",
        );
        assert!(bus.take(asker).is_empty());
    }

    /// Requirement: a start that takes longer than its patience answers
    /// every request that waited `TimedOut` (decision 0228, amended
    /// 2026-12-26). Technique: boundary value analysis on the deadline.
    /// Oracle: `dbus-daemon` 1.16's `service_start_timeout` and its
    /// `TimedOut`.
    #[test]
    fn a_start_that_takes_too_long_answers_what_waited_timed_out() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let requested = bus
            .send(
                asker,
                bus_call(
                    "StartServiceByName",
                    vec!["org.example.Slow".into(), Value::Uint32(0)],
                ),
            )
            .expect("sent");
        assert_eq!(bus.broker.activations_asked(), ["org.example.Slow"]);
        let now = Instant::now();
        assert_eq!(
            bus.broker.expire(now),
            Some(crate::broker::ACTIVATION_PATIENCE)
        );
        assert_eq!(
            bus.broker.expire(
                now + crate::broker::ACTIVATION_PATIENCE.saturating_sub(Duration::from_millis(1))
            ),
            Some(Duration::from_millis(1))
        );
        assert!(bus.take(asker).is_empty());
        assert_eq!(
            bus.broker.expire(now + crate::broker::ACTIVATION_PATIENCE),
            None
        );
        let timed_out = bus.take(asker);
        assert_eq!(timed_out[0].reply_serial(), Some(requested));
        assert_eq!(error(&timed_out[0]), "org.freedesktop.DBus.Error.TimedOut");
        assert_eq!(
            first_text(&timed_out[0]),
            "the name org.example.Slow was not taken within 120 s of its start"
        );
    }

    /// Requirement: a message that asks that nothing be started, a name the
    /// bus may not start, and the activation environment are answered as
    /// both references answer them, but the environment, which no caller
    /// changes (decision 0228, amended 2026-12-26). Technique:
    /// equivalence partitioning. Oracle: `dbus-daemon` 1.16 and
    /// `dbus-broker` 37 (`NameHasNoOwner` for `NO_AUTO_START`,
    /// `ServiceUnknown` for a name no service file names).
    #[test]
    fn what_may_not_start_a_name_is_refused_as_the_references_refuse_it() {
        let mut bus = activating();
        let asker = bus.join(1000);
        for name in ["org.example.Started", "org.example.Unlisted"] {
            bus.send(asker, call_to(name, "Get").with_flags(Flags::NO_AUTO_START))
                .expect("sent");
            assert_eq!(
                error(&bus.take(asker)[0]),
                "org.freedesktop.DBus.Error.NameHasNoOwner",
                "{name}"
            );
        }
        assert_eq!(bus.broker.activations_asked(), Vec::<String>::new());
        let unknown = bus.ask(
            asker,
            "StartServiceByName",
            vec!["org.example.Unlisted".into(), Value::Uint32(0)],
        );
        assert_eq!(error(&unknown), "org.freedesktop.DBus.Error.ServiceUnknown");
        assert_eq!(
            first_text(&unknown),
            "the name \"org.example.Unlisted\" is not activatable: no service file of the bus names it"
        );
        let environment = bus.ask(
            asker,
            "UpdateActivationEnvironment",
            vec![Value::Array(
                atomos_dbus::value::Array::dictionary(
                    atomos_dbus::signature::Type::String,
                    atomos_dbus::signature::Type::String,
                    vec![("PATH".into(), "/tmp".into())],
                )
                .expect("a dictionary"),
            )],
        );
        assert_eq!(
            error(&environment),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(bus.broker.refused().len(), 1, "said in the journal");
    }

    /// Requirement: nothing starts the accessibility bus -- no image
    /// carries `org.a11y.Bus`'s service file --, and a GTK program's ask
    /// for its address is refused at once and quietly: answered
    /// `ServiceUnknown` in the round it came, never waited for, no start
    /// asked, nothing said in the journal (the owner, 2026-12-26, relayed
    /// by the coordinator: atomos's own interface library comes without
    /// accessibility services). Technique: scenario, GTK's ask as it makes
    /// it (`GetAddress`, and a start of the name). Oracle: `dbus-daemon`
    /// 1.16's `ServiceUnknown` for a name no service file names.
    #[test]
    fn an_ask_for_the_accessibility_bus_is_refused_at_once_and_quietly() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let serial = bus
            .send(asker, call_to("org.a11y.Bus", "GetAddress"))
            .expect("sent");
        let answered = bus.take(asker);
        assert_eq!(answered.len(), 1, "answered in the round it came");
        assert_eq!(answered[0].reply_serial(), Some(serial));
        assert_eq!(
            error(&answered[0]),
            "org.freedesktop.DBus.Error.ServiceUnknown"
        );
        let started = bus.ask(
            asker,
            "StartServiceByName",
            vec!["org.a11y.Bus".into(), Value::Uint32(0)],
        );
        assert_eq!(error(&started), "org.freedesktop.DBus.Error.ServiceUnknown");
        assert_eq!(bus.broker.activations_asked(), Vec::<String>::new());
        assert_eq!(bus.broker.refused(), Vec::new(), "nothing said");
    }

    /// Requirement: what waits for names is bounded per name and per
    /// sender, refused `LimitsExceeded` past either, and no connection
    /// takes a name's whole queue: another's call still waits for the
    /// name's start (CONTRIBUTING §12; the brief sessionactivation, item 2;
    /// the review of 2026-12-26, finding 2). Technique: boundary value
    /// analysis. Oracle: a lone sender's half of `ACTIVATION_QUEUED`, as
    /// `dbus-broker`'s `user_charge_check` shares, and the sender's outbox
    /// budget.
    #[test]
    fn what_waits_for_a_name_is_bounded_and_refused_past_its_bound() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let other = bus.join(1001);
        for _ in 0..crate::broker::ACTIVATION_QUEUED / 2 {
            bus.send(asker, call_to("org.example.Started", "Get"))
                .expect("sent");
        }
        assert!(bus.take(asker).is_empty());
        bus.send(asker, call_to("org.example.Started", "Get"))
            .expect("sent");
        let refused = bus.take(asker);
        assert_eq!(
            error(&refused[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        assert!(
            first_text(&refused[0]).starts_with("the sender has its share of the 1024 messages")
        );
        let request = bus.ask(
            asker,
            "StartServiceByName",
            vec!["org.example.Started".into(), Value::Uint32(0)],
        );
        assert_eq!(error(&request), "org.freedesktop.DBus.Error.LimitsExceeded");
        // Another connection's call still waits for the name's start.
        bus.send(other, call_to("org.example.Started", "Get"))
            .expect("sent");
        assert!(bus.take(other).is_empty(), "it waits");
        // A sender's waiting, over every name, is held to its outbox budget:
        // two calls fit it, and a third, half as long again, does not.
        let long = |name: &str| {
            call_to(name, "Get")
                .with_body(vec!["x".repeat(150).into()])
                .expect("a call")
        };
        let length = long("org.example.A")
            .with_sender(":1.1")
            .and_then(|call| call.encode(NonZeroU32::MIN))
            .expect("written")
            .len();
        let mut bus = Bus::limited(
            Monitoring::Refused,
            Limits {
                outbox_bytes: 2 * (length + FRAME_COST) + length / 2,
                ..Limits::default()
            },
        );
        let mut options = bus.broker.options().clone();
        options.activatable = ["org.example.A", "org.example.B"].map(str::to_owned).into();
        bus.broker.configure(options);
        let asker = bus.join(1000);
        assert_eq!(asker.unique_name(), ":1.1");
        bus.send(asker, long("org.example.A")).expect("sent");
        bus.send(asker, long("org.example.B")).expect("sent");
        assert!(bus.take(asker).is_empty(), "two within the budget");
        bus.send(asker, long("org.example.A")).expect("sent");
        let refused = bus.take(asker);
        assert_eq!(
            error(&refused[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        assert!(first_text(&refused[0]).contains("org.example.A among them"));
    }

    /// Requirement: a start the system's manager or polkit refuses
    /// `AccessDenied` is passed on to what waited, and is not recorded as
    /// the bus's own refusal of the caller -- the one refused was the
    /// launcher (decision 0228, amended 2026-12-26; the review of
    /// 2026-12-26, finding 5). Technique: equivalence partitioning, the
    /// error the bus records its own refusals by. Oracle: the broker's
    /// record of what it refused (`Broker::refused`), which the program
    /// writes to the journal as the bus's.
    #[test]
    fn a_start_refused_access_is_passed_on_and_not_recorded_as_the_bus_s() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let serial = bus
            .send(asker, call_to("org.example.Other", "Get"))
            .expect("sent");
        assert_eq!(bus.broker.activations_asked(), ["org.example.Other"]);
        bus.broker.activation_failed(
            "org.example.Other",
            "org.freedesktop.DBus.Error.AccessDenied",
            "Interactive authentication required.",
        );
        let refused = bus.take(asker);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].reply_serial(), Some(serial));
        assert_eq!(
            error(&refused[0]),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(bus.broker.refused(), Vec::new(), "not the bus's refusal");
    }
}
