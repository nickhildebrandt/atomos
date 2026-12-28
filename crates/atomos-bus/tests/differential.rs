// SPDX-License-Identifier: Apache-2.0

//! The broker held to the reference, Debian's `dbus-daemon`, conversation
//! for conversation: the same conversations, as the atomos Desktop's
//! programs hold them on their buses, run on both brokers by atomos's own
//! client, and what each connection was told -- every answer, error and
//! signal, in its order -- is to be the same on both (the owner, 2026-12-22:
//! every test meets atomos's own broker, and `dbus-daemon` stays as this
//! oracle alone).
//!
//! What a conversation is told is written down as it is seen, with each
//! connection's unique name written as the party's (`a`, `b`, `c`) and the
//! user as `uid`: the rest is the brokers' own. What the two brokers say
//! apart on purpose stays out of these conversations, each with its
//! decision: an eavesdropping match rule, refused by the broker (decision
//! 0228) and allowed by `dbus-daemon`'s session policy; an error's text;
//! the bus's introspection data and properties; a message that breaks the
//! protocol, which ends its sender on the broker; and the refusal of a
//! signal to a name nobody owns, which `dbus-daemon` answers its sender
//! with and the broker, answering a refusal to a call that waits for a
//! reply alone, does not (decision 0228).
//!
//! The service files the reference reads as it starts are held to the
//! broker's reader of them too (`atomos_dbus::service::read`, the one key
//! file reader in dbus-daemon's dialect, decision 0342): what it reads the
//! reference makes activatable under the same name, and what it refuses
//! the reference refuses or reads otherwise than GLib.
//!
//! The broker reads every message with `atomos-dbus`'s own codec, the
//! client's: a fault the two share passes both. `dbus-daemon` parses with
//! libdbus's, and so the values of every type in both byte orders,
//! descriptors both ways and a message larger than a socket holds -- what
//! `atomos-dbus`'s tests sent through `dbus-daemon` before they met the
//! broker -- are a conversation here too.
//!
//! A system bus's policy is held to it the same way: one conversation under
//! policies of each kind a package's file writes -- a user's, a group's by
//! prefix, the default context's, rules that undo one another -- compiled
//! by the broker's compiler and read by `dbus-daemon` from the same text
//! after the defaults both hold (`atomos_bus_policy`).
//!
//! And by principal: three parties, each a user of its own and two of
//! them sharing a group, take steps drawn from a fixed seed -- names asked
//! for and let go, calls and signals to well-known and unique names --
//! under policies whose user and group contexts allow one party what they
//! deny another. The kernel names each party's user and groups to both
//! brokers as it would on a machine: the test runs itself again as root
//! of a user namespace that maps the person's subordinate IDs, starts both
//! brokers there, and each party connects from a process of its own run as
//! its user and groups, which hands the socket over.
//!
//! Oracles (§5d rule 33): they ask Debian's `dbus-daemon`, as an image
//! installs it, pinned and laid over the machine's own in a namespace of
//! its own (decision 0077), and the mechanism stage lays it out and runs
//! them (their oracle group, in `ci/oracles.tsv`).

mod common;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _, Write as _};
use std::num::NonZeroU32;
use std::os::fd::{AsFd, OwnedFd};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_bus::broker::{Monitoring, Options};
use atomos_bus_policy::{Accounts, Policy, Scope, compile_text};
use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::marshalling::Endianness;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::signature::{Signature, Type};
use atomos_dbus::specified::{BUS, PEER};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, name};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::net::{RecvFlags, SendFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::run::{Run, SETPRIV};
use atomos_testkit::simulation::{Draws, Seed};
use atomos_testkit::timeout::Timeout;

use common::bus::{Bus, PATIENCE, options, started};
use common::reference::Reference;

/// The name the conversations own, and the interface they call by.
const DIFFERENTIAL: ReverseDomainName = name!("Test", "Differential");

/// [`DIFFERENTIAL`]'s text, a destination.
const NAME: &str = DIFFERENTIAL.word();

/// A name below [`NAME`].
const PART: &str = "de.ts13.atomos.Differential.Part";

/// An interface of no rule.
const OTHER: ReverseDomainName = name!("Other");

/// A name nobody owns.
const NOBODY: &str = atomos_namespace::reverse_domain!("Test", "Nobody");

/// The error systemd's manager refuses a start of a unit it does not have
/// with: a name of another program's, which the bus relays and never
/// coins.
const NO_SUCH_UNIT: ReverseDomainName = ReverseDomainName::standard(
    atomos_namespace::Standard::FreeDesktop,
    "org.freedesktop.systemd1.NoSuchUnit",
);

/// The object the conversations call and signal at.
const OBJECT: &str = atomos_namespace::reverse_domain_path!("Test", "Differential");

/// `RequestName`'s `DO_NOT_QUEUE`.
const DO_NOT_QUEUE: u32 = 4;

/// The parties of a conversation, in the order they connect.
const PARTIES: [&str; 3] = ["a", "b", "c"];

/// A party's end of a conversation's bus: what a conversation asks of it.
trait Party {
    /// The name the bus gave it.
    fn unique_name(&self) -> String;

    /// `call` sent, and its answer, within `within`.
    fn call(&mut self, call: &Message, within: Duration) -> Result<Message, Error>;

    /// `message` sent, within `within`.
    fn send(&mut self, message: &Message, within: Duration) -> Result<NonZeroU32, Error>;

    /// The next message that came and no call took, within `within`.
    fn receive(&mut self, within: Duration) -> Result<Option<Message>, Error>;

    /// The bus asked to send it what `rule` matches.
    fn add_match(&mut self, rule: &MatchRule, within: Duration) -> Result<(), Error> {
        self.call(
            &of_the_bus("AddMatch", vec![rule.to_string().into()]),
            within,
        )
        .map(drop)
    }

    /// The bus asked to stop sending it what `rule` matches.
    fn remove_match(&mut self, rule: &MatchRule, within: Duration) -> Result<(), Error> {
        self.call(
            &of_the_bus("RemoveMatch", vec![rule.to_string().into()]),
            within,
        )
        .map(drop)
    }
}

impl Party for Connection {
    fn unique_name(&self) -> String {
        Connection::unique_name(self).to_string()
    }

    fn call(&mut self, call: &Message, within: Duration) -> Result<Message, Error> {
        Connection::call(self, call, within)
    }

    fn send(&mut self, message: &Message, within: Duration) -> Result<NonZeroU32, Error> {
        Connection::send(self, message, within)
    }

    fn receive(&mut self, within: Duration) -> Result<Option<Message>, Error> {
        Connection::receive(self, within)
    }

    fn add_match(&mut self, rule: &MatchRule, within: Duration) -> Result<(), Error> {
        Connection::add_match(self, rule, within)
    }

    fn remove_match(&mut self, rule: &MatchRule, within: Duration) -> Result<(), Error> {
        Connection::remove_match(self, rule, within)
    }
}

/// A conversation on one broker: its parties' connections, and what each
/// was told.
struct Conversation {
    parties: Vec<Option<Box<dyn Party>>>,
    /// Each party's unique name, with the party's.
    names: BTreeMap<String, &'static str>,
    told: Vec<String>,
}

impl Conversation {
    /// The parties connected, in their order, to the broker at `address`.
    fn open(address: &str) -> Self {
        Self::of(PARTIES.map(|party| {
            let connection = Connection::open(address, PATIENCE)
                .unwrap_or_else(|error| panic!("{party}: {}", atomos_error::said(&error)));
            Box::new(connection) as Box<dyn Party>
        }))
    }

    /// The parties `connected` makes, in their order, each connected as it
    /// is made.
    fn of(connected: impl IntoIterator<Item = Box<dyn Party>>) -> Self {
        let mut parties = Vec::new();
        let mut names = BTreeMap::new();
        for (party, connection) in PARTIES.into_iter().zip(connected) {
            names.insert(connection.unique_name(), party);
            parties.push(Some(connection));
        }
        let mut conversation = Self {
            parties,
            names,
            told: Vec::new(),
        };
        conversation.settled();
        conversation
    }

    /// `text` with each party's unique name written as the party's, the
    /// longest first, so that `:1.10` is not read as `:1.1` and a `0`.
    fn written(&self, text: &str) -> String {
        let mut names: Vec<(&String, &&str)> = self.names.iter().collect();
        names.sort_by_key(|(unique, _)| std::cmp::Reverse(unique.len()));
        let uid = atomos_syscall::process::getuid().as_raw();
        names
            .into_iter()
            .fold(text.to_owned(), |text, (unique, party)| {
                text.replace(unique.as_str(), party)
            })
            .replace(&format!("Uint32({uid})"), "uid")
    }

    /// Party `index`'s connection.
    fn party(&mut self, index: usize) -> &mut dyn Party {
        self.parties[index]
            .as_deref_mut()
            .expect("a party still connected")
    }

    /// Party `index`'s unique name.
    fn unique(&self, index: usize) -> String {
        self.parties[index]
            .as_deref()
            .map(Party::unique_name)
            .expect("a party still connected")
    }

    /// What `message` is, as it is written down: a call and its return
    /// with the byte order they came in, and the descriptors they carry;
    /// an error by its name alone.
    fn seen(&self, message: &Message) -> String {
        let body = message.body().map_or_else(
            |error| format!("<{}>", atomos_error::said(&error)),
            written_body,
        );
        let carried = match message.fds().len() {
            0 => String::new(),
            count => format!(" with {count} descriptor(s)"),
        };
        let order = match message.endianness() {
            Endianness::Big => "big-endian",
            Endianness::Little => "little-endian",
        };
        let said = match message.kind() {
            Kind::MethodCall => format!(
                "call {}.{} from {}, {order}{carried}, {}",
                message.interface().map_or_default(ToString::to_string),
                message.member().map_or_default(ToString::to_string),
                message.sender().map_or_default(ToString::to_string),
                message.signature(),
            ),
            Kind::MethodReturn => format!("return, {order}{carried}, {}", message.signature()),
            Kind::Error => format!(
                "error {}",
                message.error_name().map_or_default(ToString::to_string)
            ),
            Kind::Signal => format!(
                "signal {}.{} from {} to {}",
                message.interface().map_or_default(ToString::to_string),
                message.member().map_or_default(ToString::to_string),
                message.sender().map_or_default(ToString::to_string),
                message
                    .destination()
                    .map_or_else(|| "all".to_owned(), ToString::to_string),
            ),
        };
        if message.kind() == Kind::Error {
            // An error's text is each broker's own (the module's list).
            return self.written(&said);
        }
        self.written(&format!("{said} {body}"))
    }

    /// Each party still connected asks the bus for its ID, and what it was
    /// told before the answer is written down: everything the bus sent it
    /// for what was done before, since a broker keeps the order of what
    /// it handles.
    fn settled(&mut self) {
        self.settled_from(0);
    }

    /// [`Conversation::settled`], party `first` asking first: what it sent
    /// is handled by the bus before the others ask, since the bus keeps
    /// the order of what one connection sends, and not of what several do.
    fn settled_from(&mut self, first: usize) {
        let order: Vec<usize> = std::iter::once(first)
            .chain((0..self.parties.len()).filter(|index| *index != first))
            .collect();
        for index in order {
            if self.parties[index].is_none() {
                continue;
            }
            let ping = driver(PEER, "Ping", Vec::new());
            let answer = self.party(index).call(&ping, PATIENCE);
            assert!(answer.is_ok(), "{}: {answer:?}", PARTIES[index]);
            while let Some(message) = self
                .party(index)
                .receive(std::time::Duration::ZERO)
                .expect("received")
            {
                let seen = self.seen(&message);
                self.told.push(format!("{} told {seen}", PARTIES[index]));
            }
        }
    }

    /// Party `index` calls `call`, which the bus answers: written down,
    /// and then what every party was told meanwhile.
    fn asked(&mut self, index: usize, call: &Message) {
        let what = format!(
            "{} asks {}",
            PARTIES[index],
            call.member().map_or_default(ToString::to_string)
        );
        let answer = match self.party(index).call(call, PATIENCE) {
            Ok(answer) => self.seen(&answer),
            Err(Error::Refused { name, .. }) => format!("error {name}"),
            Err(other) => panic!("{what}: {}", atomos_error::said(&other)),
        };
        self.told.push(format!("{what}: {answer}"));
        self.settled();
    }

    /// Party `asking` calls `call` of party `serving`, which answers it
    /// with `body`.
    fn served(&mut self, asking: usize, serving: usize, call: &Message, body: Vec<Value>) {
        self.answered_by(asking, serving, call, |_, received| {
            Message::method_return(received)
                .and_then(|answer| answer.with_body(body))
                .expect("an answer")
        });
    }

    /// Party `asking` calls `call` of party `serving`, which answers it
    /// with what `answer` makes of it -- what it was handed written down
    /// there -- and what `asking` was handed with the answer, its
    /// descriptors' contents, written down after it.
    fn answered_by(
        &mut self,
        asking: usize,
        serving: usize,
        call: &Message,
        answer: impl FnOnce(&mut Self, &mut Message) -> Message,
    ) {
        self.party(asking).send(call, PATIENCE).expect("sent");
        let received = loop {
            let message = self
                .party(serving)
                .receive(PATIENCE)
                .expect("received")
                .expect("the call in time");
            if message.kind() == Kind::MethodCall {
                break message;
            }
            let seen = self.seen(&message);
            self.told.push(format!("{} told {seen}", PARTIES[serving]));
        };
        let mut received = received;
        let seen = self.seen(&received);
        self.told.push(format!("{} told {seen}", PARTIES[serving]));
        let answer = answer(self, &mut received);
        self.party(serving)
            .send(&answer, PATIENCE)
            .expect("answered");
        let answered = loop {
            let message = self
                .party(asking)
                .receive(PATIENCE)
                .expect("received")
                .expect("the answer in time");
            if matches!(message.kind(), Kind::MethodReturn | Kind::Error) {
                break message;
            }
            let seen = self.seen(&message);
            self.told.push(format!("{} told {seen}", PARTIES[asking]));
        };
        let mut answered = answered;
        let seen = self.seen(&answered);
        self.told.push(format!("{} told {seen}", PARTIES[asking]));
        self.handed(asking, &mut answered);
        self.settled();
    }

    /// What the descriptors `message`, told to party `index`, carries hold:
    /// written down, in their order.
    fn handed(&mut self, index: usize, message: &mut Message) {
        for (at, descriptor) in message.take_fds().into_iter().enumerate() {
            let held = String::from_utf8_lossy(&contents(descriptor)).into_owned();
            self.told.push(format!(
                "{} reads descriptor {at}: {held:?}",
                PARTIES[index]
            ));
        }
    }

    /// Party `asking` calls `call`, which the bus may refuse by its
    /// policy: the bus answers `asking`'s next call once it has judged
    /// it, and then every other party is told what it was handed and
    /// answers a call it was handed, empty, once it has read all it was
    /// handed -- so that `asking`, where it called itself, reads the
    /// answer after what it was told -- and `asking` waits for that
    /// answer.
    fn tried(&mut self, asking: usize, call: &Message) {
        let what = format!(
            "{} calls {} of {}",
            PARTIES[asking],
            call.member().map_or_default(ToString::to_string),
            self.written(&call.destination().map_or_default(ToString::to_string))
        );
        self.told.push(what);
        self.party(asking).send(call, PATIENCE).expect("sent");
        let mut served = false;
        for index in
            std::iter::once(asking).chain((0..self.parties.len()).filter(|index| *index != asking))
        {
            if self.parties[index].is_none() {
                continue;
            }
            let ping = driver(PEER, "Ping", Vec::new());
            let answer = self.party(index).call(&ping, PATIENCE);
            assert!(answer.is_ok(), "{}: {answer:?}", PARTIES[index]);
            let mut answers = Vec::new();
            while let Some(message) = self
                .party(index)
                .receive(std::time::Duration::ZERO)
                .expect("received")
            {
                let seen = self.seen(&message);
                self.told.push(format!("{} told {seen}", PARTIES[index]));
                if message.kind() == Kind::MethodCall {
                    answers.push(Message::method_return(&message).expect("an answer"));
                }
            }
            for answer in answers {
                self.party(index).send(&answer, PATIENCE).expect("answered");
                served = true;
            }
        }
        if served {
            loop {
                let message = self
                    .party(asking)
                    .receive(PATIENCE)
                    .expect("received")
                    .expect("the answer in time");
                let seen = self.seen(&message);
                self.told.push(format!("{} told {seen}", PARTIES[asking]));
                if message.kind() == Kind::MethodReturn {
                    break;
                }
            }
        }
        self.settled();
    }

    /// Party `index` sends `message`, which nobody answers.
    fn sent(&mut self, index: usize, message: &Message) {
        self.party(index).send(message, PATIENCE).expect("sent");
        self.settled_from(index);
    }

    /// Party `index` hangs up.
    fn gone(&mut self, index: usize) {
        drop(self.parties[index].take());
        self.told.push(format!("{} hangs up", PARTIES[index]));
        self.settled();
    }
}

/// A body as it is written down: a byte array longer than a line is
/// written by its length and the sum of its bytes, the rest as it is.
fn written_body(body: &[Value]) -> String {
    match body {
        [Value::Array(bytes)] if *bytes.element() == Type::Byte && bytes.items().len() > 64 => {
            let sum: u64 = bytes
                .items()
                .iter()
                .map(|byte| match byte {
                    Value::Byte(byte) => u64::from(*byte),
                    other => panic!("a byte array holds {other:?}"),
                })
                .sum();
            format!("[{} bytes summing to {sum}]", bytes.items().len())
        }
        _ => format!("{body:?}"),
    }
}

/// A file holding `contents`, read from its start.
fn holding(contents: &[u8]) -> OwnedFd {
    let mut file = tempfile::tempfile().expect("a file");
    file.write_all(contents).expect("written");
    file.rewind().expect("rewound");
    file.into()
}

/// What the file of `descriptor` holds, from where it is.
fn contents(descriptor: OwnedFd) -> Vec<u8> {
    let mut contents = Vec::new();
    std::fs::File::from(descriptor)
        .read_to_end(&mut contents)
        .expect("read");
    contents
}

/// A value of every type.
fn every_type() -> Vec<Value> {
    vec![
        Value::Byte(200),
        Value::Boolean(true),
        Value::Int16(-2),
        Value::Uint16(2),
        Value::Int32(-4),
        Value::Uint32(4),
        Value::Int64(-8),
        Value::Uint64(8),
        Value::Double(0.25),
        Value::from("text"),
        ObjectPath::read(atomos_namespace::reverse_domain_path!("Test", "a"))
            .expect("good")
            .into(),
        Signature::read("a{sv}").expect("good").into(),
        Array::dictionary(
            Type::String,
            Type::Variant,
            vec![
                ("one".into(), Value::Variant(Box::new(Value::Uint32(1)))),
                (
                    "nested".into(),
                    Value::Variant(Box::new(Value::Struct(vec![
                        Value::Byte(1),
                        Value::Variant(Box::new(Value::from("deep"))),
                    ]))),
                ),
            ],
        )
        .expect("a dictionary")
        .into(),
        Value::Struct(vec![Value::Int64(1), Value::from("")]),
        Array::new(Type::Uint64, Vec::new()).expect("empty").into(),
    ]
}

/// `member` of the bus's `interface`, with `body`.
fn driver(interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(atomos_dbus::specified::BUS_PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// `member` of `org.freedesktop.DBus`, with `body`.
fn of_the_bus(member: &str, body: Vec<Value>) -> Message {
    driver(BUS, member, body)
}

/// What `conversation`, named `name`, was told on the broker and on the
/// reference: each written down whole, so that where they part is read in
/// place.
fn held(name: &str, conversation: fn(&mut Conversation)) {
    let ours = {
        let bus = started();
        let mut held = Conversation::open(bus.address());
        conversation(&mut held);
        held.told
    };
    let reference = {
        let reference = Reference::start();
        let mut held = Conversation::open(&reference.address);
        conversation(&mut held);
        held.told
    };
    assert_eq!(
        ours.join("\n"),
        reference.join("\n"),
        "{name}: the broker (left) and dbus-daemon (right) parted"
    );
}

/// What `conversation`, named `name`, was told on a system bus with
/// `policies` -- `<policy>` elements, as a package's file in
/// `/etc/dbus-1/system.d/` writes them -- on the broker and on the
/// reference.
fn judged(name: &str, policies: &str, conversation: fn(&mut Conversation)) {
    let ours = {
        let compiled = compile_text(
            Policy::of(Scope::System),
            "/etc/dbus-1/system.d/test.conf",
            &format!("<busconfig>{policies}</busconfig>"),
            &Accounts::default(),
        )
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let options = Options {
            policy: compiled.policy,
            ..options(Monitoring::Refused)
        };
        let bus = Bus::configured("bus", options.into());
        let mut held = Conversation::open(bus.address());
        conversation(&mut held);
        held.told
    };
    let reference = {
        let reference = Reference::system(policies);
        let mut held = Conversation::open(&reference.address);
        conversation(&mut held);
        held.told
    };
    assert_eq!(
        ours.join("\n"),
        reference.join("\n"),
        "{name}: the broker (left) and dbus-daemon (right) parted"
    );
}

/// A system bus's policy at work: names owned and refused, a name queued
/// for, calls by well-known and unique name with and without an
/// interface, signals to all and to one -- as a system service, its
/// package's policy file and its clients meet.
fn under_a_policy(conversation: &mut Conversation) {
    let request =
        |name: &str, flags: u32| of_the_bus("RequestName", vec![name.into(), Value::Uint32(flags)]);
    conversation.asked(0, &request(NAME, DO_NOT_QUEUE));
    conversation.asked(1, &request(NAME, 0));
    conversation.asked(2, &request(PART, DO_NOT_QUEUE));
    let said = MatchRule::new().interface(NAME).expect("a rule");
    for index in [1, 2] {
        conversation
            .party(index)
            .add_match(&said, PATIENCE)
            .expect("watched");
    }
    let (a, b) = (conversation.unique(0), conversation.unique(1));
    let call = |destination: &str, interface: Option<ReverseDomainName>, member: &str| {
        let call = Message::method_call("/org/atomos/Differential", member)
            .and_then(|call| call.with_destination(destination))
            .expect("a call");
        match interface {
            Some(interface) => call.with_interface(interface).expect("a call"),
            None => call,
        }
    };
    for destination in [NAME, a.as_str(), b.as_str()] {
        conversation.tried(2, &call(destination, Some(DIFFERENTIAL), "Echo"));
        conversation.tried(2, &call(destination, Some(OTHER), "Echo"));
        conversation.tried(2, &call(destination, None, "Echo"));
        conversation.tried(2, &call(destination, Some(DIFFERENTIAL), "Quiet"));
    }
    let signal = |member: &str, destination: Option<&str>| {
        let signal =
            Message::signal("/org/atomos/Differential", DIFFERENTIAL, member).expect("a signal");
        match destination {
            Some(destination) => signal.with_destination(destination).expect("a signal"),
            None => signal,
        }
    };
    let c = conversation.unique(2);
    conversation.sent(0, &signal("Said", None));
    conversation.sent(0, &signal("Spoken", None));
    conversation.sent(0, &signal("Said", Some(&c)));
    conversation.sent(1, &signal("Said", None));
    // A signal to one, which a policy may deny its sender.
    conversation.sent(2, &signal("Told", Some(&a)));
}

/// The policies `under_a_policy` is held to, by name: each the elements of
/// a file of `/etc/dbus-1/system.d/`, written for the user and the group
/// the test runs as.
fn policies() -> Vec<(&'static str, String)> {
    let uid = atomos_syscall::process::getuid().as_raw();
    let gid = atomos_syscall::process::getgid().as_raw();
    let other = uid.wrapping_add(1);
    vec![
        ("the defaults alone", String::new()),
        (
            "the user's own name and calls of one interface",
            format!(
                "<policy user=\"{uid}\"><allow own=\"{NAME}\"/></policy>\
                 <policy context=\"default\"><allow send_destination=\"{NAME}\" send_interface=\"{NAME}\"/></policy>"
            ),
        ),
        (
            "another user's name",
            format!(
                "<policy user=\"{other}\"><allow own=\"{NAME}\"/></policy>\
                 <policy context=\"default\"><allow send_destination=\"{NAME}\"/></policy>"
            ),
        ),
        (
            "the group's names by prefix",
            format!(
                "<policy group=\"{gid}\"><allow own_prefix=\"{NAME}\"/>\
                 <allow send_destination_prefix=\"{NAME}\"/></policy>"
            ),
        ),
        (
            "the last rule that matches decides",
            format!(
                "<policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"{NAME}\"/>\
                 <deny send_destination=\"{NAME}\" send_interface=\"{NAME}\" send_member=\"Quiet\"/>\
                 <deny send_destination=\"{NAME}\" send_interface=\"{NAME}\" send_member=\"Told\"/>\
                 <deny receive_sender=\"{NAME}\" receive_path=\"*\" receive_member=\"Spoken\"/></policy>\
                 <policy user=\"{uid}\"><deny own=\"{PART}\"/></policy>"
            ),
        ),
        (
            "everything allowed, a session bus's way",
            "<policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/>\
             <allow receive_sender=\"*\"/></policy>"
                .to_owned(),
        ),
    ]
}

/// Names: owned, queued, refused, asked about, released and passed on,
/// and their owners' signals -- as an app registers its name, a second
/// instance finds it taken, and a service is followed by its name.
fn names(conversation: &mut Conversation) {
    let owners = MatchRule::new()
        .member("NameOwnerChanged")
        .expect("a rule")
        .argument(0, NAME)
        .expect("a rule");
    conversation
        .party(2)
        .add_match(&owners, PATIENCE)
        .expect("watched");
    let request = |flags: u32| of_the_bus("RequestName", vec![NAME.into(), Value::Uint32(flags)]);
    conversation.asked(0, &request(DO_NOT_QUEUE));
    conversation.asked(1, &request(0));
    conversation.asked(2, &request(DO_NOT_QUEUE));
    conversation.asked(0, &request(DO_NOT_QUEUE));
    conversation.asked(2, &of_the_bus("ListQueuedOwners", vec![NAME.into()]));
    conversation.asked(2, &of_the_bus("GetNameOwner", vec![NAME.into()]));
    conversation.asked(2, &of_the_bus("NameHasOwner", vec![NAME.into()]));
    conversation.asked(2, &of_the_bus("GetNameOwner", vec![NOBODY.into()]));
    conversation.asked(2, &of_the_bus("NameHasOwner", vec![NOBODY.into()]));
    conversation.asked(0, &of_the_bus("ReleaseName", vec![NAME.into()]));
    conversation.asked(0, &of_the_bus("ReleaseName", vec![NAME.into()]));
    conversation.asked(2, &of_the_bus("ReleaseName", vec![NOBODY.into()]));
    conversation.asked(2, &of_the_bus("GetNameOwner", vec![NAME.into()]));
    conversation.gone(1);
    conversation.asked(2, &of_the_bus("NameHasOwner", vec![NAME.into()]));
    conversation.asked(2, &of_the_bus("ListNames", Vec::new()));
}

/// Calls, their answers and their errors, and signals by match rule and to
/// one connection -- as a program asks a service and follows its signals.
fn calls_and_signals(conversation: &mut Conversation) {
    conversation.asked(
        0,
        &of_the_bus(
            "RequestName",
            vec![NAME.into(), Value::Uint32(DO_NOT_QUEUE)],
        ),
    );
    let said = MatchRule::new()
        .interface(DIFFERENTIAL.word())
        .expect("a rule");
    conversation
        .party(2)
        .add_match(&said, PATIENCE)
        .expect("watched");
    let call = |destination: &str| {
        Message::method_call(OBJECT, "Echo")
            .and_then(|call| call.with_interface(DIFFERENTIAL))
            .and_then(|call| call.with_destination(destination))
            .and_then(|call| call.with_body(vec!["word".into(), Value::Uint32(7)]))
            .expect("a call")
    };
    conversation.served(2, 0, &call(NAME), vec!["echoed".into()]);
    conversation.asked(2, &call(NOBODY));
    let unique = conversation.unique(1);
    conversation.served(2, 1, &call(&unique), vec![Value::Uint32(1)]);
    let signal = |destination: Option<&str>| {
        let signal = Message::signal(OBJECT, DIFFERENTIAL, "Said")
            .and_then(|signal| signal.with_body(vec!["word".into()]))
            .expect("a signal");
        match destination {
            Some(destination) => signal.with_destination(destination).expect("a signal"),
            None => signal,
        }
    };
    // To all: the party with the rule is told, the others not.
    conversation.sent(0, &signal(None));
    // To one, with no rule of its own: it is told all the same.
    conversation.sent(0, &signal(Some(&unique)));
    conversation
        .party(2)
        .remove_match(&said, PATIENCE)
        .expect("no longer watched");
    conversation.sent(0, &signal(None));
}

/// The bus's own interface beyond names: who a connection is, what may be
/// started, and a method it has not.
fn the_bus_s_own_interface(conversation: &mut Conversation) {
    let unique = conversation.unique(0);
    conversation.asked(
        0,
        &of_the_bus(
            "RequestName",
            vec![NAME.into(), Value::Uint32(DO_NOT_QUEUE)],
        ),
    );
    conversation.asked(
        1,
        &of_the_bus("GetConnectionUnixUser", vec![unique.as_str().into()]),
    );
    conversation.asked(1, &of_the_bus("GetConnectionUnixUser", vec![NAME.into()]));
    conversation.asked(1, &of_the_bus("GetConnectionUnixUser", vec![NOBODY.into()]));
    conversation.asked(
        1,
        &of_the_bus("StartServiceByName", vec![NAME.into(), Value::Uint32(0)]),
    );
    conversation.asked(
        1,
        &of_the_bus("StartServiceByName", vec![NOBODY.into(), Value::Uint32(0)]),
    );
    conversation.asked(
        1,
        &of_the_bus(
            "StartServiceByName",
            vec!["org.freedesktop.DBus".into(), Value::Uint32(0)],
        ),
    );
    conversation.asked(
        1,
        &of_the_bus(
            "StartServiceByName",
            vec!["not a name".into(), Value::Uint32(0)],
        ),
    );
    conversation.asked(1, &of_the_bus("ListActivatableNames", Vec::new()));
    conversation.asked(1, &of_the_bus("NoSuchMethod", Vec::new()));
    conversation.asked(1, &driver(PEER, "Ping", Vec::new()));
    conversation.asked(
        1,
        &of_the_bus("AddMatch", vec!["type='signal',member='Said'".into()]),
    );
    conversation.asked(
        1,
        &of_the_bus("RemoveMatch", vec!["type='signal',member='Said'".into()]),
    );
    conversation.asked(
        1,
        &of_the_bus("RemoveMatch", vec!["type='signal',member='Said'".into()]),
    );
}

/// What a call carries between two parties, read by a second parser: a
/// value of every type in each byte order, each answered in the other;
/// descriptors one way and back; and a message of 4 MiB, larger than a
/// socket holds -- as `atomos-dbus`'s own tests sent them through
/// `dbus-daemon` before they met the broker.
fn values_descriptors_and_a_large_message(conversation: &mut Conversation) {
    conversation.asked(
        0,
        &of_the_bus(
            "RequestName",
            vec![NAME.into(), Value::Uint32(DO_NOT_QUEUE)],
        ),
    );
    let call = |member: &str, body: Vec<Value>| {
        Message::method_call(OBJECT, member)
            .and_then(|call| call.with_interface(DIFFERENTIAL))
            .and_then(|call| call.with_destination(NAME))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    };
    for (order, other) in [
        (Endianness::Big, Endianness::Little),
        (Endianness::Little, Endianness::Big),
    ] {
        conversation.answered_by(
            1,
            0,
            &call("Echo", every_type()).with_endianness(order),
            |_, received| {
                Message::method_return(received)
                    .and_then(|answer| answer.with_body(received.body().expect("a body").to_vec()))
                    .expect("an answer")
                    .with_endianness(other)
            },
        );
    }
    conversation.answered_by(
        1,
        0,
        &call("Join", vec![Value::UnixFd(0), Value::UnixFd(1)])
            .with_fds(vec![holding(b"one,"), holding(b"two")]),
        |conversation, received| {
            let joined: Vec<u8> = received.take_fds().into_iter().flat_map(contents).collect();
            conversation
                .told
                .push(format!("a joins {:?}", String::from_utf8_lossy(&joined)));
            Message::method_return(received)
                .and_then(|answer| answer.with_body(vec![Value::UnixFd(0)]))
                .expect("an answer")
                .with_fds(vec![holding(&joined)])
        },
    );
    let large: Vec<Value> = (0_u8..=255)
        .cycle()
        .take(4 << 20)
        .map(Value::Byte)
        .collect();
    conversation.answered_by(
        1,
        0,
        &call(
            "Echo",
            vec![Array::new(Type::Byte, large).expect("bytes").into()],
        ),
        |_, received| {
            Message::method_return(received)
                .and_then(|answer| answer.with_body(received.body().expect("a body").to_vec()))
                .expect("an answer")
        },
    );
}

/// An error another program answers a call with, relayed to the caller
/// under the name that came -- as systemd's manager refuses the start of a
/// unit it does not have with `org.freedesktop.systemd1.NoSuchUnit`, which
/// reaches whoever asked under that name, never one the bus coins
/// (decision 0319, the coordinator's ruling (b)).
fn a_relayed_error(conversation: &mut Conversation) {
    conversation.asked(
        0,
        &of_the_bus(
            "RequestName",
            vec![NAME.into(), Value::Uint32(DO_NOT_QUEUE)],
        ),
    );
    let start = Message::method_call(OBJECT, "StartUnit")
        .and_then(|call| call.with_interface(DIFFERENTIAL))
        .and_then(|call| call.with_destination(NAME))
        .and_then(|call| call.with_body(vec!["missing@1000.service".into(), "replace".into()]))
        .expect("a call");
    conversation.answered_by(2, 0, &start, |_, received| {
        Message::error(
            received,
            NO_SUCH_UNIT,
            "Unit missing@1000.service not found.",
        )
        .expect("an error")
    });
    let refused = conversation
        .told
        .iter()
        .find(|line| line.starts_with("c told error"))
        .expect("the caller told the error");
    assert!(
        refused.starts_with(&format!("c told error {}", NO_SUCH_UNIT.word())),
        "{refused}"
    );
}
/// A service file of [`service_file_cases`]: its file's name
/// (`<name>.service`) and its text; the name the broker's reader reads,
/// none where its dialect refuses the file; and the name the reference
/// makes activatable by it, none where it refuses it.
type ServiceFileCase = (
    &'static str,
    String,
    Option<&'static str>,
    Option<&'static str>,
);

/// The service files held to the reference: read alike, refused by both,
/// and read otherwise -- each of the daemon's `bus/desktop-file.c` 1.16.
fn service_file_cases() -> Vec<ServiceFileCase> {
    /// The tail every file's group ends with: the daemon wants an `Exec`,
    /// the broker's reader a unit.
    const TAIL: &str = "Exec=/bin/false\nSystemdService=a.service\n";
    vec![
        // Read alike: a group's name with a backslash, which neither
        // unescapes (`parse_section_start`); blank lines of a carriage
        // return or a form feed (`is_blank_line`); spaces around `=`.
        (
            "org.example.Escaped",
            format!(
                "[D-BUS\\sService]\nName=org.example.Evil\n{TAIL}[D-BUS Service]\n\
                 Name=org.example.Escaped\n{TAIL}[G\\q]\nKey=a\n"
            ),
            Some("org.example.Escaped"),
            Some("org.example.Escaped"),
        ),
        (
            "org.example.Crlf",
            "[D-BUS Service]\r\n\r\nName=org.example.Crlf\r\nExec=/bin/false\r\n\
             SystemdService=a.service\r\n"
                .to_owned(),
            Some("org.example.Crlf"),
            Some("org.example.Crlf"),
        ),
        (
            "org.example.FormFeed",
            format!("[D-BUS Service]\n\u{c}\n \t\u{c}\nName = org.example.FormFeed\n{TAIL}"),
            Some("org.example.FormFeed"),
            Some("org.example.FormFeed"),
        ),
        // Refused by both: a line that begins with a blank, a key with
        // `_`, a tab before `=`, a value that does not unescape, anything
        // after a group's `]`, a group's name not printable ASCII.
        (
            "org.example.Indented",
            format!("[D-BUS Service]\n Name=org.example.Indented\n{TAIL}"),
            None,
            None,
        ),
        (
            "org.example.Underscore",
            format!("[D-BUS Service]\nName=org.example.Underscore\n{TAIL}X_Y=1\n"),
            None,
            None,
        ),
        (
            "org.example.Tab",
            format!("[D-BUS Service]\nName\t=org.example.Tab\n{TAIL}"),
            None,
            None,
        ),
        (
            "org.example.Escape",
            format!("[D-BUS Service]\nName=org.example.Escape\n{TAIL}User=a\\q\n"),
            None,
            None,
        ),
        (
            "org.example.Tail",
            format!("[D-BUS Service] \nName=org.example.Tail\n{TAIL}"),
            None,
            None,
        ),
        (
            "org.example.Accent",
            format!("[Gr\u{fc}\u{df}e]\nA=1\n[D-BUS Service]\nName=org.example.Accent\n{TAIL}"),
            None,
            None,
        ),
        // Read otherwise: the reference takes a key's first value and a
        // group's first appearance, GLib the last and both.
        (
            "org.example.KeyFirst",
            format!(
                "[D-BUS Service]\nName=org.example.KeyFirst\nName=org.example.KeyLast\n\
                 {TAIL}"
            ),
            None,
            Some("org.example.KeyFirst"),
        ),
        (
            "org.example.GroupFirst",
            format!(
                "[D-BUS Service]\nName=org.example.GroupFirst\n{TAIL}[D-BUS Service]\n\
                 Name=org.example.GroupSecond\n"
            ),
            None,
            Some("org.example.GroupFirst"),
        ),
    ]
}

/// Service files, each the reference reads as it starts and the broker's
/// reader (`atomos_dbus::service::read`, the one key file reader in
/// dbus-daemon's dialect) reads: a file the reader reads makes the same
/// name activatable on the reference, and one it refuses as the daemon's
/// dialect is one the reference refuses or reads to another name than
/// GLib (REQ-SEC-249; decision 0342, amended 2026-12-27). The reference's
/// reading is what it answers `ListActivatableNames`.
fn service_files_are_read_as_the_reference_reads_them() {
    let cases = service_file_cases();
    let files: Vec<(String, &str)> = cases
        .iter()
        .map(|(name, text, _, _)| (format!("{name}.service"), text.as_str()))
        .collect();
    let named: Vec<(&str, &str)> = files
        .iter()
        .map(|(file, text)| (file.as_str(), *text))
        .collect();
    let reference = Reference::serving(&named);
    let mut connection = Connection::open(&reference.address, PATIENCE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let answer = connection
        .call(&of_the_bus("ListActivatableNames", Vec::new()), PATIENCE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let listed: std::collections::BTreeSet<String> = match answer.body().expect("its body") {
        [Value::Array(activatable)] => activatable
            .items()
            .iter()
            .filter_map(Value::string)
            .map(str::to_owned)
            .collect(),
        other => panic!("no list of names: {other:?}"),
    };
    let mut expected: std::collections::BTreeSet<String> =
        std::iter::once("org.freedesktop.DBus".to_owned()).collect();
    for (name, text, ours, theirs) in &cases {
        let read = atomos_dbus::service::read(&format!("{name}.service"), text);
        match ours {
            Some(ours) => {
                assert_eq!(
                    read.map(|service| service.name).as_deref(),
                    Ok(*ours),
                    "{text:?}"
                );
                assert_eq!(Some(*ours), *theirs, "{text:?}");
            }
            None => assert!(
                matches!(read, Err(atomos_dbus::service::Error::KeyFile(_))),
                "refused in the daemon's dialect: {text:?}: {read:?}"
            ),
        }
        expected.extend(theirs.map(str::to_owned));
    }
    assert_eq!(listed, expected, "the names the reference made activatable");
}

/// Held by each test of this binary while it runs, so that no test starts a
/// program while another's party hangs up -- a program started holds every
/// descriptor of the test's process until it runs, a party's among them,
/// and the bus would see that party hang up only then (seen 2026-12-22:
/// three conversations at once, a hang-up was said after an answer to a
/// later call).
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Every conversation, one after another, held to the reference, and then
/// the service files: in one test, so that no party hangs up while another
/// conversation starts a program ([`ONE_AT_A_TIME`]).
#[test]
#[ignore = "an oracle: needs the pinned dbus-daemon and setpriv, and unshare, and the mechanism stage runs it"]
fn every_conversation_goes_as_it_goes_on_the_reference() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    for (name, conversation) in [
        ("names", names as fn(&mut Conversation)),
        ("calls and signals", calls_and_signals),
        ("the bus's own interface", the_bus_s_own_interface),
        (
            "values, descriptors and a large message",
            values_descriptors_and_a_large_message,
        ),
        ("a relayed error", a_relayed_error),
    ] {
        held(name, conversation);
    }
    for (name, policies) in policies() {
        judged(name, &policies, under_a_policy);
    }
    service_files_are_read_as_the_reference_reads_them();
}

/// A name the parties of a generated conversation ask for beside [`NAME`]
/// and [`PART`].
const SPARE: &str = "de.ts13.atomos.Spare";

/// The flags a generated `RequestName` carries: none, `ALLOW_REPLACEMENT`
/// (1), `REPLACE_EXISTING` (2), both, `DO_NOT_QUEUE` (4), and it with
/// `REPLACE_EXISTING`.
const REQUEST_FLAGS: [u32; 6] = [0, 1, 2, 3, 4, 6];

/// The seed the generated conversations are drawn from: fixed, so that
/// every run holds both brokers to the same steps, and a parting is met
/// again as it was met.
const SEED: Seed = Seed(20_261_226);

/// How many steps a generated conversation takes after its parties' match
/// rules.
const STEPS: usize = 64;

/// The group two of the generated conversations' users share.
const CREW: u32 = 2000;

/// The test whose binary runs again, in a user namespace of its own and as
/// each party's connector.
const PRINCIPALS_TEST: &str = "generated_conversations_of_three_principals_go_as_on_the_reference";

/// Set where the test runs in its user namespace.
const INSIDE: &str = "ATOMOS_BUS_DIFFERENTIAL_INSIDE";

/// Set, to the abstract name of a bus's socket, where the test's binary
/// runs as a party's connector.
const CONNECTS_TO: &str = "ATOMOS_BUS_DIFFERENTIAL_CONNECTS_TO";

/// The name service of the users and groups laid over the machine's: their
/// files alone.
const NSSWITCH: &str = "passwd: files\ngroup: files\nshadow: files\n";

/// A user of the generated conversations.
struct Account {
    /// Their name.
    name: &'static str,
    /// Their user ID.
    uid: u32,
    /// Their groups: their own, their primary group, first.
    groups: &'static [u32],
}

/// The users of a generated conversation, its parties in their order: two
/// who share the group [`CREW`] and one who does not, each with a group of
/// their own -- IDs the test's user namespace maps from the person's
/// subordinate IDs.
const ACCOUNTS: [Account; 3] = [
    Account {
        name: "ada",
        uid: 1000,
        groups: &[1000, CREW],
    },
    Account {
        name: "ben",
        uid: 1001,
        groups: &[1001, CREW],
    },
    Account {
        name: "cyd",
        uid: 1002,
        groups: &[1002],
    },
];

/// The users' `passwd(5)`, root's first.
fn passwd() -> String {
    ACCOUNTS.iter().fold(
        "root:x:0:0:root:/root:/usr/sbin/nologin\n".to_owned(),
        |text, account| {
            format!(
                "{text}{}:x:{}:{}::/nonexistent:/usr/sbin/nologin\n",
                account.name, account.uid, account.groups[0]
            )
        },
    )
}

/// The users' `group(5)`: root's, each user's own, and [`CREW`] with its
/// members.
fn group() -> String {
    let own = ACCOUNTS.iter().fold(String::new(), |text, account| {
        format!("{text}{}:x:{}:\n", account.name, account.groups[0])
    });
    let crew: Vec<&str> = ACCOUNTS
        .iter()
        .filter(|account| account.groups.contains(&CREW))
        .map(|account| account.name)
        .collect();
    format!("root:x:0:\n{own}crew:x:{CREW}:{}\n", crew.join(","))
}

/// The policies the generated conversations are held to, by name: each the
/// elements of a file of `/etc/dbus-1/system.d/`, written for the users of
/// [`ACCOUNTS`] by their names and their IDs and for their groups, so that
/// what one party may do another may not.
fn principal_policies() -> Vec<(&'static str, String)> {
    vec![
        ("the defaults alone", String::new()),
        (
            "everything allowed",
            "<policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/>\
             <allow receive_sender=\"*\"/></policy>"
                .to_owned(),
        ),
        (
            "a user's name, a group's calls and a user's exceptions",
            format!(
                "<policy user=\"ada\"><allow own=\"{NAME}\"/></policy>\
                 <policy group=\"crew\"><allow own_prefix=\"{PART}\"/>\
                 <allow send_destination=\"{NAME}\"/><allow send_destination_prefix=\"{PART}\"/></policy>\
                 <policy user=\"1001\"><deny send_destination=\"{NAME}\" send_interface=\"{NAME}\" send_member=\"Quiet\"/>\
                 <deny own=\"{PART}\"/></policy>\
                 <policy user=\"cyd\"><allow own=\"{SPARE}\"/><allow send_destination=\"{SPARE}\"/>\
                 <allow send_destination=\"{PART}\" send_interface=\"{NAME}\"/></policy>"
            ),
        ),
        (
            "a group denies and a user allows again",
            format!(
                "<policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/></policy>\
                 <policy group=\"crew\"><deny send_interface=\"{OTHER}\"/><deny own=\"{SPARE}\"/>\
                 <deny receive_sender=\"{NAME}\" receive_path=\"*\" receive_member=\"Spoken\"/></policy>\
                 <policy user=\"ada\"><allow send_interface=\"{OTHER}\"/><allow own=\"{SPARE}\"/></policy>\
                 <policy group=\"1002\"><deny send_destination=\"{PART}\"/></policy>"
            ),
        ),
        (
            "what each receives, by user and by group",
            format!(
                "<policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/></policy>\
                 <policy group=\"crew\"><deny receive_type=\"signal\" receive_interface=\"{OTHER}\"/></policy>\
                 <policy user=\"ben\"><allow receive_type=\"signal\" receive_interface=\"{OTHER}\" \
                 receive_member=\"Said\"/></policy>\
                 <policy user=\"cyd\"><deny receive_sender=\"{NAME}\"/>\
                 <deny receive_interface=\"{NAME}\" receive_member=\"Told\"/></policy>\
                 <policy user=\"1000\"><deny own_prefix=\"{PART}\"/></policy>"
            ),
        ),
        (
            "signals by group and by user",
            format!(
                "<policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/>\
                 <deny send_type=\"signal\" send_interface=\"{NAME}\" send_member=\"Told\"/></policy>\
                 <policy group=\"crew\"><allow send_type=\"signal\" send_interface=\"{NAME}\" send_member=\"Told\"/></policy>\
                 <policy user=\"ben\"><deny send_type=\"signal\" send_destination=\"{NAME}\"/></policy>"
            ),
        ),
    ]
}

/// Where a generated message goes.
#[derive(Debug, Clone, Copy)]
enum Destination {
    /// A well-known name.
    Name(&'static str),
    /// A party, by its unique name.
    Party(usize),
}

impl std::fmt::Display for Destination {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name(name) => formatter.write_str(name),
            Self::Party(party) => formatter.write_str(PARTIES[*party]),
        }
    }
}

/// A step of a generated conversation, taken by party `party`.
#[derive(Debug, Clone)]
enum Step {
    /// The party asks the bus for the signals `rule` matches.
    Watch {
        /// The party.
        party: usize,
        /// The match rule.
        rule: String,
    },
    /// The party asks for `name`, with `flags`.
    Request {
        /// The party.
        party: usize,
        /// The name.
        name: &'static str,
        /// `RequestName`'s flags.
        flags: u32,
    },
    /// The party lets `name` go.
    Release {
        /// The party.
        party: usize,
        /// The name.
        name: &'static str,
    },
    /// The party calls `member` of `destination`, of `interface` where it
    /// names one.
    Call {
        /// The party.
        party: usize,
        /// Where the call goes.
        destination: Destination,
        /// Its interface, where it names one.
        interface: Option<ReverseDomainName>,
        /// Its member.
        member: &'static str,
    },
    /// The party sends the signal `member` of `interface`, to
    /// `destination` or, where it names none, to everyone who asked.
    Signal {
        /// The party.
        party: usize,
        /// Where it goes, where it goes to one.
        destination: Option<Destination>,
        /// Its interface.
        interface: ReverseDomainName,
        /// Its member.
        member: &'static str,
    },
}

impl std::fmt::Display for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Watch { party, rule } => write!(formatter, "{} watches {rule}", PARTIES[*party]),
            Self::Request { party, name, flags } => write!(
                formatter,
                "{} asks for {name} with flags {flags}",
                PARTIES[*party]
            ),
            Self::Release { party, name } => {
                write!(formatter, "{} lets {name} go", PARTIES[*party])
            }
            Self::Call {
                party,
                destination,
                interface,
                member,
            } => write!(
                formatter,
                "{} calls {member} of {destination}, {}",
                PARTIES[*party],
                interface.map_or_else(|| "of no interface".to_owned(), |name| format!("of {name}"))
            ),
            Self::Signal {
                party,
                destination,
                interface,
                member,
            } => write!(
                formatter,
                "{} sends {interface}.{member} to {}",
                PARTIES[*party],
                destination.map_or_else(|| "all".to_owned(), |destination| destination.to_string())
            ),
        }
    }
}

/// The steps of a conversation `seed` draws: each party's match rule, or
/// none, and then [`STEPS`] steps, each by a party drawn -- a name asked
/// for or let go, a call to a well-known name, a party or a name nobody
/// owns, with an interface or without, and a signal to all, to a party or
/// to a well-known name.
fn drawn_steps(seed: Seed) -> Vec<Step> {
    let mut draws = Draws::of(seed);
    let names = [NAME, PART, SPARE];
    let rules = [
        "type='signal'".to_owned(),
        format!("type='signal',interface='{NAME}'"),
        "type='signal',member='Said'".to_owned(),
    ];
    let mut steps = Vec::new();
    for party in 0..PARTIES.len() {
        if let Some(rule) = rules.get(draws.below(rules.len() + 1)) {
            steps.push(Step::Watch {
                party,
                rule: rule.clone(),
            });
        }
    }
    for _ in 0..STEPS {
        let party = draws.below(PARTIES.len());
        let step = match draws.below(10) {
            0 | 1 => Step::Request {
                party,
                name: names[draws.below(names.len())],
                flags: REQUEST_FLAGS[draws.below(REQUEST_FLAGS.len())],
            },
            2 => Step::Release {
                party,
                name: names[draws.below(names.len())],
            },
            3..=6 => Step::Call {
                party,
                destination: match draws.below(5) {
                    3 => Destination::Party(draws.below(PARTIES.len())),
                    4 => Destination::Name(NOBODY),
                    which => Destination::Name(names[which]),
                },
                interface: [Some(DIFFERENTIAL), Some(OTHER), None][draws.below(3)],
                member: ["Echo", "Quiet"][draws.below(2)],
            },
            _ => Step::Signal {
                party,
                destination: match draws.below(4) {
                    2 => Some(Destination::Party(draws.below(PARTIES.len()))),
                    3 => Some(Destination::Name(names[draws.below(names.len())])),
                    _ => None,
                },
                interface: [DIFFERENTIAL, OTHER][draws.below(2)],
                member: ["Said", "Spoken", "Told"][draws.below(3)],
            },
        };
        steps.push(step);
    }
    steps
}

/// `steps` taken in `conversation`, each written down before what it was
/// told: a call carries its step's number, which its callee is told.
fn generated(conversation: &mut Conversation, steps: &[Step]) {
    for (number, step) in steps.iter().enumerate() {
        conversation.told.push(format!("step {number}: {step}"));
        let body = vec![Value::from(format!("step {number}").as_str())];
        match step {
            Step::Watch { party, rule } => {
                conversation.asked(*party, &of_the_bus("AddMatch", vec![rule.as_str().into()]));
            }
            Step::Request { party, name, flags } => conversation.asked(
                *party,
                &of_the_bus("RequestName", vec![(*name).into(), Value::Uint32(*flags)]),
            ),
            Step::Release { party, name } => {
                conversation.asked(*party, &of_the_bus("ReleaseName", vec![(*name).into()]));
            }
            Step::Call {
                party,
                destination,
                interface,
                member,
            } => {
                let destination = conversation.addressed(*destination);
                let call = Message::method_call("/org/atomos/Differential", member)
                    .and_then(|call| call.with_destination(&destination))
                    .and_then(|call| call.with_body(body))
                    .expect("a call");
                let call = match interface {
                    Some(interface) => call.with_interface(*interface).expect("a call"),
                    None => call,
                };
                conversation.tried(*party, &call);
            }
            Step::Signal {
                party,
                destination,
                interface,
                member,
            } => {
                // Expecting no reply, as libdbus, GDBus and sd-bus send a
                // signal.
                let signal = Message::signal("/org/atomos/Differential", *interface, member)
                    .and_then(|signal| signal.with_body(body))
                    .expect("a signal")
                    .with_flags(Flags::NO_REPLY_EXPECTED);
                let signal = match destination {
                    Some(destination) => signal
                        .with_destination(&conversation.addressed(*destination))
                        .expect("a signal"),
                    None => signal,
                };
                let before = conversation.told.len();
                conversation.sent(*party, &signal);
                if let Some(Destination::Name(_)) = destination {
                    // What the brokers say apart on purpose: a signal to a
                    // name nobody owns is refused with `ServiceUnknown` by
                    // `dbus-daemon` -- though it waits for no reply -- and
                    // by nobody on the broker, which answers a refusal to
                    // a call that waits for a reply alone (decision 0228).
                    let refused = format!(
                        "{} told error org.freedesktop.DBus.Error.ServiceUnknown",
                        PARTIES[*party]
                    );
                    let told = conversation.told.split_off(before);
                    conversation
                        .told
                        .extend(told.into_iter().filter(|line| *line != refused));
                }
            }
        }
    }
}

impl Conversation {
    /// The parties of [`ACCOUNTS`], in their order, each connected as its
    /// user and groups to the bus listening on the abstract socket `name`
    /// by its connector, `program`.
    fn of_principals(name: &str, program: &Path) -> Self {
        Self::of(ACCOUNTS.iter().map(|account| {
            Box::new(Principal::connected(account, name, program)) as Box<dyn Party>
        }))
    }

    /// The bus name `destination` is on this conversation's bus.
    fn addressed(&self, destination: Destination) -> String {
        match destination {
            Destination::Name(name) => name.to_owned(),
            Destination::Party(party) => self.unique(party),
        }
    }
}

/// A party of a generated conversation: its connection, which its
/// connector made -- the test's binary run again as the party's user and
/// groups, which connects to the bus and hands the socket over, the
/// kernel having taken its credentials as it connected -- and the
/// connector, which lives as long as the connection, so that the process
/// the kernel names as the connection's peer is alive throughout.
struct Principal {
    connection: PeerConnection,
    unique: String,
    /// The test's end of the pair the socket came over: the connector ends
    /// once it is closed.
    control: Option<UnixStream>,
    connector: Child,
}

impl Principal {
    /// `account`'s party, connected to the bus listening on the abstract
    /// socket `name`, authenticated and greeted; its connector `program`,
    /// the test's binary where every party may run it ([`PartiesProgram`]).
    fn connected(account: &Account, name: &str, program: &Path) -> Self {
        let (control, theirs) = UnixStream::pair().expect("a pair of sockets");
        let groups: Vec<String> = account.groups.iter().map(u32::to_string).collect();
        let mut command = atomos_testkit::run::command(SETPRIV);
        command
            .arg(format!("--reuid={}", account.uid))
            .arg(format!("--regid={}", account.groups[0]))
            .arg(format!("--groups={}", groups.join(",")))
            .arg("--")
            .arg(program)
            .args([
                "--exact",
                PRINCIPALS_TEST,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CONNECTS_TO, name)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null());
        let connector = command.spawn().unwrap_or_else(|error| {
            panic!(
                "{}'s connector: {}",
                account.name,
                atomos_error::said(&error)
            )
        });
        let socket = handed_over(&control, account.name);
        atomos_syscall::fs::fcntl_setfl(&socket, OFlags::NONBLOCK).expect("not blocking");
        let mut connection = PeerConnection::client(socket, PATIENCE)
            .unwrap_or_else(|error| panic!("{}: {}", account.name, atomos_error::said(&error)));
        let welcome = connection
            .call(&of_the_bus("Hello", Vec::new()), PATIENCE)
            .unwrap_or_else(|error| panic!("{}: {}", account.name, atomos_error::said(&error)));
        let unique = welcome
            .body()
            .ok()
            .and_then(|body| body.first().and_then(Value::string).map(str::to_owned))
            .unwrap_or_else(|| panic!("{}: welcomed without a name: {welcome:?}", account.name));
        Self {
            connection,
            unique,
            control: Some(control),
            connector,
        }
    }
}

impl Party for Principal {
    fn unique_name(&self) -> String {
        self.unique.clone()
    }

    fn call(&mut self, call: &Message, within: Duration) -> Result<Message, Error> {
        self.connection.call(call, within)
    }

    fn send(&mut self, message: &Message, within: Duration) -> Result<NonZeroU32, Error> {
        self.connection.send(message, within)
    }

    fn receive(&mut self, within: Duration) -> Result<Option<Message>, Error> {
        self.connection.receive(within)
    }
}

impl Drop for Principal {
    fn drop(&mut self) {
        drop(self.control.take());
        let _ = atomos_testkit::run::ended(&self.connector, Timeout::Answer);
        let _ = self.connector.wait();
    }
}

/// Waits until `file` is readable, or its other end hung up, before
/// `deadline`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn readable(file: &impl AsFd, deadline: Instant, what: &str) {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "{what}: nothing came in time");
        match atomos_syscall::event::poll(
            &mut [PollFd::new(file, PollFlags::IN)],
            Some(&Timespec::from(left)),
        ) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return,
            Err(errno) => panic!("{what}: {errno:?}"),
        }
    }
}

/// The socket `who`'s connector hands over on `control`, within
/// [`Timeout::Start`]: it starts the test's binary first.
fn handed_over(control: &UnixStream, who: &str) -> OwnedFd {
    readable(
        control,
        Instant::now() + Timeout::Start.duration(),
        &format!("{who}'s connector"),
    );
    let mut byte = [0_u8; 1];
    let received = atomos_syscall::io::retry_on_intr(|| {
        atomos_syscall::net::recvmsg(control, &mut byte, RecvFlags::DONTWAIT)
    })
    .unwrap_or_else(|errno| panic!("{who}'s connector: {errno:?}"));
    received.descriptors.into_iter().next().unwrap_or_else(|| {
        panic!("{who}'s connector ended without handing a socket over: its error is above")
    })
}

/// A connector's part: connected to the bus at the abstract socket `name`
/// as the user and the groups it runs as, it hands the socket over on its
/// standard input -- a socket the test keeps the other end of -- and waits
/// until the test hangs that end up.
fn connector(name: &OsStr) {
    let address = SocketAddr::from_abstract_name(name.as_bytes()).expect("an abstract name");
    let connected = UnixStream::connect_addr(&address)
        .unwrap_or_else(|error| panic!("the bus: {}", atomos_error::said(&error)));
    let control = std::io::stdin();
    atomos_syscall::io::retry_on_intr(|| {
        atomos_syscall::net::sendmsg(&control, b"s", &[connected.as_fd()], SendFlags::NOSIGNAL)
    })
    .unwrap_or_else(|errno| panic!("the socket handed over: {errno:?}"));
    drop(connected);
    readable(
        &control,
        Instant::now() + Timeout::Scenario.duration(),
        "the test's hang-up",
    );
}

/// The test run again in a user namespace of its own that maps the person
/// to root and the person's subordinate IDs beside (`unshare
/// --map-root-user --map-auto`, through `newuidmap` and `newgidmap`): it
/// passes where it passed there.
fn in_a_user_namespace() {
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("the test's own binary: {}", atomos_error::said(&error)));
    let arguments: Vec<OsString> = ["--map-root-user", "--map-auto"]
        .into_iter()
        .map(OsString::from)
        .chain([program.into_os_string()])
        .chain(
            [
                "--exact",
                PRINCIPALS_TEST,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ]
            .into_iter()
            .map(OsString::from),
        )
        .collect();
    let out = Run::new("unshare")
        .args(arguments)
        .env(INSIDE, "1")
        .timeout(Timeout::Scenario)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// Where `ours` and `reference`, what a generated conversation was told on
/// each, part, where they do: every step whose lines differ -- the step's
/// line and what was told after it -- as each wrote it down, so that one
/// parting hides no later one.
fn parting(ours: &[String], reference: &[String]) -> Option<String> {
    let by_step = |told: &[String]| -> Vec<String> {
        told.chunk_by(|_, line| !line.starts_with("step "))
            .map(|lines| lines.join("\n"))
            .collect()
    };
    let (ours, reference) = (by_step(ours), by_step(reference));
    let parted: Vec<String> = ours
        .iter()
        .zip(&reference)
        .filter(|(ours, reference)| ours != reference)
        .map(|(ours, reference)| format!("-- the broker:\n{ours}\n-- dbus-daemon:\n{reference}"))
        .collect();
    let counted = (ours.len() != reference.len()).then(|| {
        format!(
            "-- the broker wrote down {} steps, dbus-daemon {}",
            ours.len(),
            reference.len()
        )
    });
    let parted: Vec<String> = parted.into_iter().chain(counted).collect();
    (!parted.is_empty()).then(|| parted.join("\n"))
}

/// The test's own binary copied where every party's user may run it: a
/// directory of the test's own in the system's temporary directory, mode
/// 0755, every directory above it searchable by all. The checkout may lie
/// where no other user may pass -- a gate's lies in its person's home, of
/// mode 0700 -- and a party's connector, run as the party's user, starts
/// from its path.
struct PartiesProgram {
    /// The directory, removed with it.
    directory: tempfile::TempDir,
}

impl PartiesProgram {
    /// The copy, laid.
    fn laid() -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        // A plain one, not the kit's: no socket is below it, and the kit's
        // is reached through a link in /tmp, which the kernel follows for
        // no other user (`protected_symlinks`).
        let directory = tempfile::Builder::new()
            .prefix("atomos-parties-")
            .tempdir()
            .expect("a directory of its own");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the directory it just made to every party"
        )]
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))
            .expect("open to every party");
        for above in directory.path().ancestors().skip(1) {
            let mode = std::fs::metadata(above)
                .unwrap_or_else(|error| {
                    panic!("{}: {}", above.display(), atomos_error::said(&error))
                })
                .permissions()
                .mode();
            assert!(
                mode & 0o001 != 0,
                "{} is not searchable by other users (mode {mode:o}): no party's connector could \
                 start below it; a TMPDIR every user may pass is the test's need",
                above.display()
            );
        }
        let own = std::env::current_exe().unwrap_or_else(|error| {
            panic!("the test's own binary: {}", atomos_error::said(&error))
        });
        let laid = Self { directory };
        // Written by a process of its own, never through a descriptor of
        // this one that a fork could hold open as a party starts it
        // (CONTRIBUTING.md §5d rule 36).
        let contents = std::fs::read(&own)
            .unwrap_or_else(|error| panic!("{}: {}", own.display(), atomos_error::said(&error)));
        atomos_testkit::executable::write(laid.path(), contents, 0o755);
        laid
    }

    /// The copy's path.
    fn path(&self) -> PathBuf {
        self.directory.path().join("party")
    }
}

/// The generated conversation's steps under each of
/// [`principal_policies`], on the broker and on the reference, both
/// listening on abstract sockets in the test's user namespace, whose users
/// and groups `accounts` holds.
fn principals_compared() {
    let accounts = tempfile::Builder::new()
        .prefix("accounts")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let etc = accounts.path().join("etc");
    std::fs::create_dir(&etc).expect("made");
    for (file, text) in [
        ("passwd", passwd()),
        ("group", group()),
        ("nsswitch.conf", NSSWITCH.to_owned()),
    ] {
        std::fs::write(etc.join(file), text).expect("written");
    }
    let steps = drawn_steps(SEED);
    let program = PartiesProgram::laid();
    let parted: Vec<String> = principal_policies()
        .into_iter()
        .enumerate()
        .filter_map(|(index, (name, policies))| {
            let socket = |side: &str| {
                format!(
                    "atomos-bus-differential-{}-{index}-{side}",
                    std::process::id()
                )
            };
            let ours =
                principals_on_the_broker(name, &policies, &socket("ours"), &steps, &program.path());
            let reference = principals_on_the_reference(
                &policies,
                accounts.path(),
                &socket("reference"),
                &steps,
                &program.path(),
            );
            parting(&ours, &reference).map(|parting| format!("{name}:\n{parting}"))
        })
        .collect();
    assert!(
        parted.is_empty(),
        "the broker and dbus-daemon parted on the conversation of seed {SEED}:\n\n{}",
        parted.join("\n\n")
    );
}

/// What the parties of a conversation of `steps` were told on the broker,
/// its system bus holding `policies`, named `name`, and listening on the
/// abstract socket `socket`, each party connected by `program`.
fn principals_on_the_broker(
    name: &str,
    policies: &str,
    socket: &str,
    steps: &[Step],
    program: &Path,
) -> Vec<String> {
    let compiled = compile_text(
        Policy::of(Scope::System),
        "/etc/dbus-1/system.d/test.conf",
        &format!("<busconfig>{policies}</busconfig>"),
        &Accounts::of(&passwd(), &group()),
    )
    .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    let options = Options {
        policy: compiled.policy,
        ..options(Monitoring::Refused)
    };
    let address = SocketAddr::from_abstract_name(socket.as_bytes()).expect("an abstract name");
    let listener = UnixListener::bind_addr(&address).expect("the bus's socket, listening");
    let directory =
        atomos_testkit::shallow::directory("bus-principals").expect("a directory of its own");
    let _bus = Bus::serving(directory, listener.into(), options.into());
    let mut held = Conversation::of_principals(socket, program);
    generated(&mut held, steps);
    held.told
}

/// What the parties of a conversation of `steps` were told on the
/// reference, its system bus holding `policies`, its users and groups
/// those of `accounts`, and listening on the abstract socket `socket`,
/// each party connected by `program`.
fn principals_on_the_reference(
    policies: &str,
    accounts: &Path,
    socket: &str,
    steps: &[Step],
    program: &Path,
) -> Vec<String> {
    let _reference = Reference::system_of_principals(policies, accounts, socket);
    let mut held = Conversation::of_principals(socket, program);
    generated(&mut held, steps);
    held.told
}

/// Verifies: REQ-PERM-110, REQ-PERM-111, REQ-PERM-274. Technique: differential testing, generated from a fixed seed. Oracle: dbus-daemon 1.16.6 (the pinned reference).
///
/// Three parties, each its own user -- two sharing a group, one not --
/// take the same generated steps on the broker and on the reference --
/// names asked for and let go, calls to well-known and unique names with
/// an interface and without, signals to all and to one -- under policies
/// whose user and group contexts allow one party what they deny another,
/// and what each party was told is to be the same on both. The parties'
/// users are real to both brokers: the test runs itself again as root of
/// a user namespace that maps the person's subordinate IDs, starts both
/// brokers there, and each party connects from a process of its own run
/// as its user and groups (`setpriv`), which hands the socket over, so
/// that the kernel names that user and those groups to the bus
/// (`SO_PEERCRED`, `SO_PEERGROUPS`) as it would on a machine.
#[test]
#[ignore = "an oracle: needs the pinned dbus-daemon, unshare and setpriv, newuidmap and newgidmap with a subordinate range of the person's, and the mechanism stage runs it"]
fn generated_conversations_of_three_principals_go_as_on_the_reference() {
    if let Some(name) = std::env::var_os(CONNECTS_TO) {
        connector(&name);
    } else if std::env::var_os(INSIDE).is_some() {
        principals_compared();
    } else {
        let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        in_a_user_namespace();
    }
}
