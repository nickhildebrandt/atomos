// SPDX-License-Identifier: Apache-2.0

//! A portal that asks, on a bus of the test's own: the shape every asking
//! portal of the front end takes, through `atomos_portal::request` and
//! `atomos_portal::session` alone. Each of its callers is told by the
//! unit it runs in, as the portal tells them; a request is opened, answered
//! and closed, a session opened, used and ended, as the test's own calls of
//! its interface say -- the person's answer and the portal's end of a
//! session, which a real portal takes from its dialog and its source.

use std::path::PathBuf;
use std::thread::JoinHandle;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_portal::call::{self, PATH};
use atomos_portal::caller;
use atomos_portal::handle::{self, Ended, Objects};
use atomos_portal::request::Response;
use atomos_portal::service::NAME;

use super::bus::{Bus, PATIENCE};

/// The test portal's interface.
pub(crate) const ASKING: &str = "org.atomos.test.Asking";

/// Where the portal tells its callers: the user, and the processes' files.
pub(crate) struct Telling {
    /// The person's user.
    pub(crate) uid: u32,
    /// The processes' files ([`super::portal::running_in`]).
    pub(crate) processes: PathBuf,
}

/// The portal's state: its one registry of requests and sessions, each
/// with the label its caller gave it, and the labels of those that ended by
/// their caller's `Close` or its departure, in the order they ended.
struct Asking {
    telling: Telling,
    objects: Objects<String, String>,
    ended: Vec<String>,
}

/// The test portal serving on `bus`, its name taken and departures followed
/// before this returns, its callers told as `telling` says: its thread ends
/// when the bus stops.
pub(crate) fn asking(bus: &Bus, telling: Telling) -> JoinHandle<()> {
    let mut connection = bus.connect();
    handle::follow(&mut connection, PATIENCE).expect("departures followed");
    assert_eq!(
        connection
            .request_name(
                const { ReverseDomainName::standard(Standard::FreeDesktop, NAME) },
                4,
                PATIENCE,
            )
            .expect("asked"),
        1,
        "the portal holds its name"
    );
    let mut portal = Asking {
        telling,
        objects: Objects::new(),
        ended: Vec::new(),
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
            .is_some_and(|interface| **interface == *ASKING)
        {
            self.asked(connection, message)
        } else {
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

    /// The reply to a call of the test portal's own interface.
    fn asked(&mut self, connection: &mut Connection, message: &Message) -> Message {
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
        match (member.as_str(), body.as_slice()) {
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
            other => panic!("the test asks no {other:?}"),
        }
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
        .and_then(|call| call.with_destination(NAME))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A call of `member` of `interface` on the object at `path`, holding
/// `body`.
pub(crate) fn call_at(path: &str, interface: &str, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME))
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
        handle::element(name).expect("a unique name")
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
