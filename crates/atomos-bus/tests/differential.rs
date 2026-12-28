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
//! the bus's introspection data and properties; and a message that breaks
//! the protocol, which ends its sender on the broker.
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
//! Oracles (§5d rule 33): they ask Debian's `dbus-daemon`, as an image
//! installs it, pinned and laid over the machine's own in a namespace of
//! its own (decision 0077), and the mechanism stage lays it out and runs
//! them (their oracle group, in `ci/oracles.tsv`).

mod common;

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::OwnedFd;

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::marshalling::Endianness;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::{Signature, Type};
use atomos_dbus::specified::{BUS, PEER};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, name};

use common::bus::{PATIENCE, started};
use common::reference::Reference;

/// The name the conversations own, and the interface they call by.
const DIFFERENTIAL: ReverseDomainName = name!("Test", "Differential");

/// [`DIFFERENTIAL`]'s text, a destination.
const NAME: &str = DIFFERENTIAL.word();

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

/// A conversation on one broker: its parties' connections, and what each
/// was told.
struct Conversation {
    parties: Vec<Option<Connection>>,
    /// Each party's unique name, with the party's.
    names: BTreeMap<String, &'static str>,
    told: Vec<String>,
}

impl Conversation {
    /// The parties connected, in their order, to the broker at `address`.
    fn open(address: &str) -> Self {
        let mut parties = Vec::new();
        let mut names = BTreeMap::new();
        for party in PARTIES {
            let connection = Connection::open(address, PATIENCE)
                .unwrap_or_else(|error| panic!("{party}: {}", atomos_error::said(&error)));
            names.insert(connection.unique_name().to_string(), party);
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
    fn party(&mut self, index: usize) -> &mut Connection {
        self.parties[index]
            .as_mut()
            .expect("a party still connected")
    }

    /// What `message` is, as it is written down: a call and its return
    /// with the byte order they came in, and the descriptors they carry.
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
        self.written(&format!("{said} {body}"))
    }

    /// Each party still connected asks the bus for its ID, and what it was
    /// told before the answer is written down: everything the bus sent it
    /// for what was done before, since a broker keeps the order of what
    /// it handles.
    fn settled(&mut self) {
        for index in 0..self.parties.len() {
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

    /// Party `index` sends `message`, which nobody answers.
    fn sent(&mut self, index: usize, message: &Message) {
        self.party(index).send(message, PATIENCE).expect("sent");
        self.settled();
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
    let unique = conversation.parties[1]
        .as_ref()
        .map(|party| party.unique_name().to_string())
        .expect("b");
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
    let unique = conversation.parties[0]
        .as_ref()
        .map(|party| party.unique_name().to_string())
        .expect("a");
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

/// Every conversation, one after another, held to the reference, and then
/// the service files: in one test, so that no other test of this binary
/// starts a program while a party hangs up -- a program started holds
/// every descriptor of the test's process until it runs, a party's among
/// them, and the bus would see that party hang up only then (seen
/// 2026-12-22: the three run at once, a hang-up was said after an answer to
/// a later call).
#[test]
#[ignore = "an oracle: needs the pinned dbus-daemon and setpriv, and unshare, and the mechanism stage runs it"]
fn every_conversation_goes_as_it_goes_on_the_reference() {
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
    service_files_are_read_as_the_reference_reads_them();
}
