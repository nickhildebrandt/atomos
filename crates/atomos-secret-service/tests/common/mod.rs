// SPDX-License-Identifier: Apache-2.0

//! What the provider's tests share: calls made as a bus delivers them, a
//! client of the core without a socket, secrets carried through an
//! encrypted session, and a bus of the test's own -- atomos's own broker,
//! hosted by atomos-testkit -- with a connection to it.

#![allow(
    dead_code,
    reason = "each test file uses its own part of the helpers, and the rest is dead there"
)]

use std::num::NonZeroU32;
use std::time::Duration;

use atomos_cryptography::secret_service::{Exchange, TransferKey};
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_secret::{KEY, Key, SecretBox};
use atomos_secret_service::service::{Caller, Outcome, Program, Service};
use atomos_secret_service::store::{Sealed, Store};
use atomos_secret_service::transfer::{Peer, byte_array, bytes_value};
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit::bus::Bus;

/// How long every answer on a bus, or of the provider, is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// A session bus whose every connection may watch every message
/// (`BecomeMonitor`), as on a test image's: for a test that looks at what
/// the bus carried.
pub(crate) fn watched_bus() -> Bus {
    Bus::configured("secrets", Configuration::session().monitored())
}

/// A connection to `bus`.
pub(crate) fn connected(bus: &Bus) -> Connection {
    Connection::open(bus.address(), PATIENCE)
        .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
}

/// The service over `store`, kept nowhere but in memory.
pub(crate) fn in_memory(store: Store) -> Service {
    Service::new(store, key(), |_| Ok(()))
}

/// The key a test's store seals each secret under.
pub(crate) fn key() -> Key {
    SecretBox::new(Box::new([1; KEY]))
}

/// `secret` sealed as a test's store holds it.
pub(crate) fn sealed(secret: &[u8]) -> Sealed {
    Sealed::new(&key(), secret).expect("sealed")
}

/// The service's path.
pub(crate) const SERVICE: &str = "/org/freedesktop/secrets";

/// The login collection's path.
pub(crate) const LOGIN: &str = "/org/freedesktop/secrets/collection/login";

/// The default alias's path, where libsecret stores.
pub(crate) const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";

/// The encrypted transfer's name.
pub(crate) const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// `member` of `interface` -- one of freedesktop.org's, the Secret Service
/// specification's or D-Bus's own -- on `path`, carrying `body`, as it
/// arrives from `sender`: read from its bytes, as a connection reads it.
pub(crate) fn call(
    path: &str,
    interface: Option<&'static str>,
    member: &str,
    body: Vec<Value>,
    serial: u32,
    sender: Option<&str>,
) -> Message {
    let mut message = Message::method_call(path, member).expect("a call");
    if let Some(interface) = interface {
        message = message
            .with_interface(ReverseDomainName::standard(
                Standard::FreeDesktop,
                interface,
            ))
            .expect("an interface");
    }
    if let Some(sender) = sender {
        message = message.with_sender(sender).expect("a sender");
    }
    let message = message.with_body(body).expect("a body");
    let bytes = message
        .encode(NonZeroU32::new(serial).expect("a serial"))
        .expect("encoded");
    Message::read(&bytes).expect("read")
}

/// What an answer is, as the recorded oracle writes it: `reply (<its
/// signature>)` or `error <its name>`.
pub(crate) fn answer_line(reply: &Message) -> String {
    match reply.error_name() {
        Some(name) => format!("error {name}"),
        None => format!("reply ({})", reply.signature().as_ref()),
    }
}

/// A client of the core: the service, and who the client is.
pub(crate) struct Client {
    /// The service.
    pub(crate) service: Service,
    /// Who asks.
    pub(crate) caller: Caller,
    serial: u32,
    /// The time it says.
    pub(crate) now: u64,
}

impl Client {
    /// A client of a person's first store, as `peer`.
    pub(crate) fn new(peer: Peer) -> Self {
        Self::of(in_memory(Store::first(100)), peer)
    }

    /// A client of `service`, as `peer`.
    pub(crate) fn of(service: Service, peer: Peer) -> Self {
        Self {
            service,
            caller: Caller {
                peer,
                program: Program::Outside,
            },
            serial: 0,
            now: 200,
        }
    }

    /// The outcome of `member` of `interface` on `path` with `body`.
    pub(crate) fn outcome(
        &mut self,
        path: &str,
        interface: &'static str,
        member: &str,
        body: Vec<Value>,
    ) -> Outcome {
        self.serial += 1;
        let message = call(
            path,
            Some(interface),
            member,
            body,
            self.serial,
            Some(&self.caller.peer.0),
        );
        self.service.answer(&message, &self.caller, self.now)
    }

    /// The answer to `member` of `interface` on `path` with `body`.
    pub(crate) fn ask(
        &mut self,
        path: &str,
        interface: &'static str,
        member: &str,
        body: Vec<Value>,
    ) -> Message {
        self.outcome(path, interface, member, body)
            .reply
            .expect("an answer")
    }

    /// The body of a successful answer.
    pub(crate) fn values(
        &mut self,
        path: &str,
        interface: &'static str,
        member: &str,
        body: Vec<Value>,
    ) -> Vec<Value> {
        let reply = self.ask(path, interface, member, body);
        assert_eq!(reply.error_name(), None, "{:?}", reply.error_text());
        reply.body().expect("a body").to_vec()
    }

    /// An encrypted session's path and its key.
    pub(crate) fn encrypted(&mut self) -> (String, TransferKey) {
        let exchange = Exchange::new().expect("a pair");
        let opened = self.values(
            SERVICE,
            "org.freedesktop.Secret.Service",
            "OpenSession",
            vec![
                DH.into(),
                Value::Variant(Box::new(bytes_value(&exchange.public().expect("public")))),
            ],
        );
        let theirs = byte_array(opened[0].variant().expect("a variant")).expect("bytes");
        (
            opened[1].string_or_path().expect("a path").to_owned(),
            exchange.agree(&theirs).expect("agreed"),
        )
    }
}

/// `value`, of `content_type`, as the API carries it through the encrypted
/// `session` whose key is `key`: encrypted under it, with a fresh IV.
pub(crate) fn carried(session: &str, key: &TransferKey, value: &[u8], content_type: &str) -> Value {
    let (iv, sealed) = key.encrypt(value).expect("encrypted");
    secret(session, &iv, &sealed, content_type)
}

/// The secret a `(oayays)` the provider handed out through a session whose
/// key is `key` carries, decrypted.
pub(crate) fn decrypted(key: &TransferKey, handed: &Value) -> Vec<u8> {
    let fields = handed.fields().expect("a secret");
    key.decrypt(
        &byte_array(&fields[1]).expect("its IV"),
        &byte_array(&fields[2]).expect("its value"),
    )
    .expect("decrypted")
    .expose_secret()
    .to_vec()
}

/// A secret as the API carries it.
pub(crate) fn secret(session: &str, parameters: &[u8], value: &[u8], content_type: &str) -> Value {
    Value::Struct(vec![
        Value::from(atomos_dbus::names::ObjectPath::read(session).expect("a path")),
        bytes_value(parameters),
        bytes_value(value),
        Value::from(content_type),
    ])
}

/// `CreateItem`'s properties: a label and attributes.
pub(crate) fn item_properties(label: &str, attributes: &[(&str, &str)]) -> Value {
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::Array;
    let attributes = Array::dictionary(
        Type::String,
        Type::String,
        attributes
            .iter()
            .map(|(name, value)| (Value::from(*name), Value::from(*value)))
            .collect(),
    )
    .expect("a dictionary");
    Value::Array(
        Array::dictionary(
            Type::String,
            Type::Variant,
            vec![
                (
                    Value::from("org.freedesktop.Secret.Item.Label"),
                    Value::Variant(Box::new(Value::from(label))),
                ),
                (
                    Value::from("org.freedesktop.Secret.Item.Attributes"),
                    Value::Variant(Box::new(Value::Array(attributes))),
                ),
            ],
        )
        .expect("a dictionary"),
    )
}

/// An `a{ss}`.
pub(crate) fn attributes(entries: &[(&str, &str)]) -> Value {
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::Array;
    Value::Array(
        Array::dictionary(
            Type::String,
            Type::String,
            entries
                .iter()
                .map(|(name, value)| (Value::from(*name), Value::from(*value)))
                .collect(),
        )
        .expect("a dictionary"),
    )
}

/// An `ao`.
pub(crate) fn object_paths(paths: &[&str]) -> Value {
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::Array;
    Value::Array(
        Array::new(
            Type::ObjectPath,
            paths
                .iter()
                .map(|path| {
                    Value::from(atomos_dbus::names::ObjectPath::read(path).expect("a path"))
                })
                .collect(),
        )
        .expect("an array"),
    )
}

/// An `o`.
pub(crate) fn path(path: &str) -> Value {
    Value::from(atomos_dbus::names::ObjectPath::read(path).expect("a path"))
}

/// The members of `signals`, in order.
pub(crate) fn members(signals: &[Message]) -> Vec<String> {
    signals
        .iter()
        .map(|signal| signal.member().expect("a member").to_string())
        .collect()
}

/// The paths of an `ao`.
pub(crate) fn paths_of(value: &Value) -> Vec<String> {
    value
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|path| path.string_or_path().expect("a path").to_owned())
        .collect()
}
