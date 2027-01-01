// SPDX-License-Identifier: Apache-2.0

//! A portal that asks, on a bus of the test's own: the shape every asking
//! portal of the front end takes, through `atomos_portal::request` and
//! `atomos_portal::session` alone. Each of its callers is told by the
//! unit it runs in, as the portal tells them; a request is opened, answered
//! and closed, a session opened, used and ended, as the test's own calls of
//! its interface say -- the person's answer and the portal's end of a
//! session, which a real portal takes from its dialog and its source.
//!
//! For the portal client's tests it also answers a request before its
//! call's reply (`AskAnswered`), replies with another path than the token
//! makes (`AskElsewhere`, `BeginElsewhere`), replies with no path
//! (`Unshaped`), never replies (`Later`), refuses (`Refuse`),
//! tells a session's holder a signal of its interface (`Tell`), says a
//! setting changed (`Change`), leaves the bus (`Leave`), and says the path
//! of every `Close` it was sent since it was last asked (`Closes`).

use std::path::PathBuf;
use std::thread::JoinHandle;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::owner;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_portal::call;
use atomos_portal::caller;
use atomos_portal::handle::{self, Ended, Objects};
use atomos_portal_interface::desktop::{NAME, PATH};
use atomos_portal_interface::request::Response;
use atomos_portal_interface::settings;
use atomos_testkit::timeout::Timeout;

use super::bus::{Bus, PATIENCE};
use super::portal::{HOST, directory, running_in};

/// The test portal's interface.
pub(crate) const ASKING: ReverseDomainName = atomos_namespace::name!("Test", "Asking");

/// Where the portal tells its callers: the user, and the processes' files.
pub(crate) struct Telling {
    /// The person's user.
    pub(crate) uid: u32,
    /// The processes' files ([`super::portal::running_in`]).
    pub(crate) processes: PathBuf,
}

/// The portal's state: its one registry of requests and sessions, each
/// with the label its caller gave it, and the labels of those that ended by
/// their caller's `Close` or its departure, in the order they ended; the
/// path of every `Close` it was sent, whether an object lived there or
/// not; and whether it leaves the bus.
struct Asking {
    telling: Telling,
    objects: Objects<String, String>,
    ended: Vec<String>,
    closes: Vec<String>,
    leaving: bool,
}

/// The test portal serving on `bus`, its name taken and departures followed
/// before this returns, its callers told as `telling` says: its thread ends
/// when the bus stops.
pub(crate) fn asking(bus: &Bus, telling: Telling) -> JoinHandle<()> {
    let mut connection = bus.connect();
    handle::follow(&mut connection, PATIENCE).expect("departures followed");
    assert_eq!(
        connection.request_name(NAME, 4, PATIENCE).expect("asked"),
        1,
        "the portal holds its name"
    );
    let mut portal = Asking {
        telling,
        objects: Objects::new(),
        ended: Vec::new(),
        closes: Vec::new(),
        leaving: false,
    };
    std::thread::spawn(move || {
        loop {
            // Where messages were let go while it waited for an answer, a
            // departure may be among them: the bus is asked about each
            // owner, as every asking portal does.
            if connection.let_go() > 0 {
                portal.resync(&mut connection);
            }
            // Nothing, where nothing came within the wait: it waits again.
            let message = match connection.receive(PATIENCE) {
                Err(connection::Error::Closed) => return,
                received => received.expect("received"),
            };
            if let Some(mut message) = message {
                portal.handle(&mut connection, &mut message);
            }
            // Its connection dropped with the thread: the bus says it left.
            if portal.leaving {
                return;
            }
        }
    })
}

impl Asking {
    /// Every owner the bus says is gone ended, as its departure would.
    fn resync(&mut self, connection: &mut Connection) {
        let ended = self.objects.resync(connection, PATIENCE).expect("asked");
        self.ended.extend(ended.into_iter().map(label));
    }

    /// One message: a departure followed, a call of its own interface or of
    /// a request's or a session's object answered.
    fn handle(&mut self, connection: &mut Connection, message: &mut Message) {
        let departed = self.objects.departed(message);
        self.ended.extend(departed.into_iter().map(label));
        if message.kind() != Kind::MethodCall {
            return;
        }
        let reply = if message
            .interface()
            .is_some_and(|interface| **interface == *ASKING.word())
        {
            // A call it answers later, which is never.
            let Some(reply) = self.asked(connection, message) else {
                return;
            };
            reply
        } else {
            if message.member().is_some_and(|member| **member == *"Close") {
                let path = message.path().map(ToString::to_string);
                self.closes.extend(path);
            }
            let call = call::read(message);
            let answered = self
                .objects
                .answer(message, &call)
                .expect("an answer")
                .unwrap_or_else(|| {
                    panic!("the test asks the portal's object nothing but its own: {call:?}")
                });
            self.ended.extend(answered.ended.map(label));
            answered.reply
        };
        if !message.flags().contains(Flags::NO_REPLY_EXPECTED) {
            connection.send(&reply, PATIENCE).expect("answered");
        }
    }

    /// The reply to a call of the test portal's own interface: none for
    /// one it never answers.
    fn asked(&mut self, connection: &mut Connection, message: &Message) -> Option<Message> {
        let member = message
            .member()
            .map_or_else(String::new, ToString::to_string);
        let body = message.body().expect("a body").to_vec();
        let returned = |values: Vec<Value>| {
            Message::method_return(message)
                .and_then(|reply| reply.with_body(values))
                .expect("a reply")
        };
        let refused = |error: &handle::Error| {
            Message::error(message, error.refusal(), &error.to_string()).expect("a refusal")
        };
        Some(match (member.as_str(), body.as_slice()) {
            ("Ask", [Value::String(label), Value::Array(options)]) => {
                let caller = self.told(connection, message);
                match self.objects.requests().open(caller, options, label.clone()) {
                    Ok(path) => returned(vec![Value::ObjectPath(path)]),
                    Err(error) => refused(&error),
                }
            }
            ("Begin", [Value::String(label), Value::Array(options)]) => {
                let caller = self.told(connection, message);
                match self.objects.sessions().open(caller, options, label.clone()) {
                    Ok(path) => returned(vec![Value::ObjectPath(path)]),
                    Err(error) => refused(&error),
                }
            }
            ("Use", [Value::ObjectPath(path)]) => {
                let caller = self.told(connection, message);
                match self.objects.sessions().held(path, &caller) {
                    Ok(label) => returned(vec![label.clone().into()]),
                    Err(error) => refused(&error),
                }
            }
            ("Answer", [Value::ObjectPath(path), Value::Uint32(code)]) => {
                let response = match code {
                    0 => Response::Success,
                    1 => Response::Cancelled,
                    _ => Response::Other,
                };
                let results = vec![("answered".to_owned(), Value::from(true))];
                let signal = self
                    .objects
                    .requests()
                    .respond(path, response, results)
                    .expect("a signal");
                returned(vec![Value::Boolean(Self::sent(connection, signal))])
            }
            ("End", [Value::ObjectPath(path)]) => {
                let details = vec![("ended".to_owned(), Value::from("by the portal"))];
                let signal = self
                    .objects
                    .sessions()
                    .end(path, details)
                    .expect("a signal");
                returned(vec![Value::Boolean(Self::sent(connection, signal))])
            }
            ("Mark", []) => {
                let marked = Message::signal(PATH, ASKING, "Marked").expect("a signal");
                connection.send(&marked, PATIENCE).expect("sent");
                returned(Vec::new())
            }
            ("Ended", []) => {
                let ended = std::mem::take(&mut self.ended);
                let ended = ended.into_iter().map(Value::from).collect();
                returned(vec![Value::Array(
                    Array::new(Type::String, ended).expect("texts"),
                )])
            }
            ("Closes", []) => {
                let closes = std::mem::take(&mut self.closes);
                let closes = closes.into_iter().map(Value::from).collect();
                returned(vec![Value::Array(
                    Array::new(Type::String, closes).expect("texts"),
                )])
            }
            _ => return self.asked_by_the_client(connection, message, &member, &body),
        })
    }

    /// The reply to a call of the test portal's own interface the client's
    /// tests ask: none for one it never answers.
    fn asked_by_the_client(
        &mut self,
        connection: &mut Connection,
        message: &Message,
        member: &str,
        body: &[Value],
    ) -> Option<Message> {
        let returned = |values: Vec<Value>| {
            Message::method_return(message)
                .and_then(|reply| reply.with_body(values))
                .expect("a reply")
        };
        Some(match (member, body) {
            // A request answered before the call's reply: the order the
            // client must hear it in.
            ("AskAnswered", [Value::String(label), Value::Array(options)]) => {
                let caller = self.told(connection, message);
                let path = self
                    .objects
                    .requests()
                    .open(caller, options, label.clone())
                    .expect("opened");
                let results = vec![("answered".to_owned(), Value::from(true))];
                let signal = self
                    .objects
                    .requests()
                    .respond(&path, Response::Success, results)
                    .expect("a signal");
                assert!(Self::sent(connection, signal), "answered at once");
                returned(vec![Value::ObjectPath(path)])
            }
            // A request made, and another path replied.
            ("AskElsewhere", [Value::String(label), Value::Array(options)]) => {
                let caller = self.told(connection, message);
                self.objects
                    .requests()
                    .open(caller, options, label.clone())
                    .expect("opened");
                let elsewhere = ObjectPath::read("/org/freedesktop/portal/desktop/request/0_0/t1")
                    .expect("a path");
                returned(vec![Value::ObjectPath(elsewhere)])
            }
            // A session made, and another path replied.
            ("BeginElsewhere", [Value::String(label), Value::Array(options)]) => {
                let caller = self.told(connection, message);
                self.objects
                    .sessions()
                    .open(caller, options, label.clone())
                    .expect("opened");
                let elsewhere = ObjectPath::read("/org/freedesktop/portal/desktop/session/0_0/t1")
                    .expect("a path");
                returned(vec![Value::ObjectPath(elsewhere)])
            }
            // A reply of no path.
            ("Unshaped", _) => returned(vec![Value::Uint32(0)]),
            // Never answered.
            ("Later", _) => return None,
            // Refused, as a portal refuses a caller it may not serve.
            ("Refuse", _) => {
                let error = handle::Error::Unheld("nothing".to_owned());
                Message::error(message, error.refusal(), &error.to_string()).expect("a refusal")
            }
            ("Tell", [Value::ObjectPath(path), Value::Uint32(number)]) => {
                let signal = self
                    .objects
                    .sessions()
                    .tell(path, (ASKING, "Told"), vec![Value::Uint32(*number)])
                    .expect("a signal");
                let told = signal.is_some_and(|signal| {
                    connection.send(&signal, PATIENCE).expect("sent");
                    true
                });
                returned(vec![Value::Boolean(told)])
            }
            // A setting changed, said to every connection, as the Settings
            // portal says it.
            ("Change", [Value::String(key), Value::Uint32(number)]) => {
                let changed = Message::signal(PATH, settings::INTERFACE, settings::CHANGED)
                    .and_then(|signal| {
                        signal.with_body(vec![
                            settings::APPEARANCE.into(),
                            key.clone().into(),
                            Value::Variant(Box::new(Value::Uint32(*number))),
                        ])
                    })
                    .expect("a signal");
                connection.send(&changed, PATIENCE).expect("sent");
                returned(Vec::new())
            }
            ("Leave", []) => {
                self.leaving = true;
                returned(Vec::new())
            }
            other => panic!("the test asks no {other:?}"),
        })
    }

    /// The caller of `message`, told as the portal tells it.
    fn told(&self, connection: &mut Connection, message: &Message) -> caller::Caller {
        caller::of(
            connection,
            message,
            self.telling.uid,
            &self.telling.processes,
            PATIENCE,
        )
        .unwrap_or_else(|error| panic!("the caller told: {}", atomos_error::said(&error)))
    }

    /// Whether there was a signal to send, `signal`: sent where there was.
    fn sent(connection: &mut Connection, signal: Option<(Message, String)>) -> bool {
        signal.is_some_and(|(signal, _)| {
            connection.send(&signal, PATIENCE).expect("sent");
            true
        })
    }
}

/// A call of `member` of the test portal's interface, holding `body`.
pub(crate) fn ask(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(ASKING))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` of `interface` on the object at `path`, holding
/// `body`.
pub(crate) fn call_at(
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Message {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// Options of `entries`, each value in its variant.
pub(crate) fn options(entries: Vec<(&str, Value)>) -> Value {
    Value::Array(Array::variant_dictionary(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value)),
    ))
}

/// The path the bus's unique name `name` and `token` make below `root`.
pub(crate) fn handle_of(root: &str, name: &str, token: &str) -> String {
    format!(
        "{root}/{}/{token}",
        atomos_portal_interface::handle::element(name).expect("a unique name")
    )
}

/// The one path of the answer to `call`.
pub(crate) fn path_of(connection: &mut Connection, call: &Message) -> ObjectPath {
    let answer = connection
        .call(call, PATIENCE)
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    match answer.body().expect("a body") {
        [Value::ObjectPath(path)] => path.clone(),
        other => panic!("a path, not {other:?}"),
    }
}

/// The label of what ended.
fn label(ended: Ended<String, String>) -> String {
    match ended {
        Ended::Request(label) | Ended::Session(label) => label,
    }
}

/// A portal that asks, on a bus of the test's own, its callers the host:
/// the bus, the home the callers' placement is written in, and the
/// portal's thread.
pub(crate) fn started() -> (Bus, tempfile::TempDir, JoinHandle<()>) {
    let bus = Bus::start("handles");
    let home = directory();
    let telling = Telling {
        uid: atomos_syscall::process::getuid().as_raw(),
        processes: running_in(home.path(), HOST),
    };
    let portal = asking(&bus, telling);
    (bus, home, portal)
}

/// The bus stopped, and the portal's end waited for.
pub(crate) fn stopped(mut bus: Bus, portal: JoinHandle<()>) {
    bus.stop();
    portal.join().expect("the portal ended");
}

/// The values of the answer to `call`.
pub(crate) fn values_of(connection: &mut Connection, call: &Message) -> Vec<Value> {
    let answer = connection
        .call(call, PATIENCE)
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    answer.body().expect("a body").to_vec()
}

/// The next message `connection` receives, within [`Timeout::Answer`].
pub(crate) fn received(connection: &mut Connection) -> Message {
    connection
        .receive(Timeout::Answer.duration())
        .expect("received")
        .expect("a message in time")
}

/// The texts of the one array `values` holds.
pub(crate) fn texts(values: &[Value]) -> Vec<String> {
    match values {
        [Value::Array(items)] => items
            .items()
            .iter()
            .filter_map(Value::string)
            .map(str::to_owned)
            .collect(),
        other => panic!("texts, not {other:?}"),
    }
}

/// What the portal says ended by a caller's `Close` or departure since it
/// was last asked.
pub(crate) fn ended_by_callers(person: &mut Connection) -> Vec<String> {
    texts(&values_of(person, &ask("Ended", Vec::new())))
}

/// `connection`, which followed departures, waits for the bus to say that
/// `name` left: the portal, which follows them too, was told before.
pub(crate) fn departure_of(connection: &mut Connection, name: &str) {
    while owner::left(&received(connection))
        .as_ref()
        .map(AsRef::as_ref)
        != Some(name)
    {}
}
