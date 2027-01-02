// SPDX-License-Identifier: Apache-2.0

//! atomos-dbus's messages carried by GDBus, on the harness's private bus
//! (decision 0393): an object served from its one description answers a
//! call, refuses one as its implementation says and one of another shape
//! before it, refuses as `Failed` a property its implementation gives
//! another type, is introspected by its document, is not served twice at
//! one path and is served no more once dropped; a signal is heard as the
//! message its sender sent, and one a stranger sends on the same interface
//! is not.

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use atomos_dbus::description::{Access, Argument, Interface, Method, Object, Property, Signal};
use atomos_dbus::message::Message;
use atomos_dbus::served::{Failure, Implementation, Outcome};
use atomos_dbus::specified::{FAILED, INTROSPECTABLE, INVALID_ARGS, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_desktop_kit::carried::{self, Error};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until_undrained};
use atomos_namespace::ReverseDomainName;
use atomos_testkit::timeout::Timeout;

/// Where the test serves.
const PATH: &str = "/test/atomos/Carried";

/// The test's interface.
const NAME: ReverseDomainName = atomos_namespace::name!("KitTest", "Carried");

/// How long an answer is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The interface served: `Say(s) -> s`, the signal `Said(s)` and the
/// property `Text` (`s`).
static DESCRIPTION: Interface = Interface::new(
    NAME,
    &[Method::new(
        "Say",
        &[Argument::new("text", "s")],
        &[Argument::new("said", "s")],
    )],
    &[Signal::new("Said", &[Argument::new("text", "s")])],
    &[Property::new("Text", "s", Access::Read)],
);

/// What the test serves: says back what it is told, refuses "no", and
/// gives its property `Text` a value of another type than its own.
struct Echo;

impl Implementation for Echo {
    fn call(&mut self, _: &'static Interface, _: &'static Method, call: &Message) -> Outcome {
        let body = call.body().unwrap_or_default();
        match body.first().and_then(Value::string) {
            Some("no") => Outcome::Failed(Failure::new(FAILED, "refused")),
            Some(text) => Outcome::Returned(vec![format!("said {text}").into()]),
            None => Outcome::Failed(Failure::new(FAILED, "nothing said")),
        }
    }

    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        Value::from(false)
    }
}

fn main() -> ExitCode {
    Harness::new(vec![
        Test::new(
            "an_object_served_answers_refuses_and_is_introspected_by_its_document",
            served,
        ),
        Test::new(
            "a_signal_is_heard_as_sent_and_a_stranger_s_is_not",
            signalled,
        ),
    ])
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A connection of the test's own to the private bus.
fn connection() -> gio::DBusConnection {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What a subscriber heard: the sender and the values.
type Signalled = (Option<String>, Vec<Value>);

/// The unique name of `connection`.
fn unique(connection: &gio::DBusConnection) -> String {
    connection
        .unique_name()
        .map_or_else(String::new, |name| name.to_string())
}

/// `call` asked from `client`, waited for.
fn carried_call(client: &gio::DBusConnection, call: &Message) -> Result<Message, Error> {
    glib::MainContext::default().block_on(carried::call(client, call, PATIENCE))
}

/// `Say(text)` of the object `provider` serves.
fn say(provider: &gio::DBusConnection, text: Value) -> Message {
    Message::method_call(PATH, "Say")
        .and_then(|call| call.with_interface(NAME))
        .and_then(|call| call.with_destination(&unique(provider)))
        .and_then(|call| call.with_body(vec![text]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-BUS-165, R14.1. Technique: scenario (a call answered, one
/// refused, one of another shape, a property of another type than its
/// own refused as `Failed`, `Introspect`, the object served again at its
/// path, the object dropped). Oracle: specification (the D-Bus
/// Specification: `InvalidArgs` before the call is served; the
/// introspection is the one description's; GDBus: one registration of an
/// interface at a path).
fn served() {
    let (provider, client) = (connection(), connection());
    let object = Rc::new(
        Object::new(&[&DESCRIPTION])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    let echo: Rc<RefCell<dyn Implementation>> = Rc::new(RefCell::new(Echo));
    let served = carried::serve(&provider, PATH, object, echo)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let answer = carried_call(&client, &say(&provider, "hello".into()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        answer.body().unwrap_or_default(),
        [Value::from("said hello")]
    );
    match carried_call(&client, &say(&provider, "no".into())) {
        Err(Error::Refused { name, text }) => {
            assert_eq!(name, FAILED.word());
            assert_eq!(text, "refused");
        }
        other => panic!("not refused: {other:?}"),
    }
    let text = Message::method_call(PATH, "Get")
        .and_then(|call| call.with_interface(PROPERTIES))
        .and_then(|call| call.with_destination(&unique(&provider)))
        .and_then(|call| call.with_body(vec![NAME.word().into(), "Text".into()]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    match carried_call(&client, &text) {
        Err(Error::Refused { name, .. }) => assert_eq!(name, FAILED.word()),
        other => panic!("a value of another type sent: {other:?}"),
    }
    match carried_call(&client, &say(&provider, Value::from(true))) {
        Err(Error::Refused { name, .. }) => assert!(
            name == INVALID_ARGS.word() || name == "org.freedesktop.DBus.Error.UnknownMethod",
            "{name}"
        ),
        other => panic!("a call of another shape answered: {other:?}"),
    }
    let introspect = Message::method_call(PATH, "Introspect")
        .and_then(|call| call.with_interface(INTROSPECTABLE))
        .and_then(|call| call.with_destination(&unique(&provider)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let document = carried_call(&client, &introspect)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let document = document.body().unwrap_or_default()[0]
        .string()
        .unwrap_or_default()
        .to_owned();
    assert!(document.contains(&format!("<interface name=\"{}\">", NAME.word())));
    assert!(document.contains("<method name=\"Say\">"));
    assert!(document.contains("<signal name=\"Said\">"));
    // The interface served at the path already: GDBus refuses it again.
    match carried::serve(
        &provider,
        PATH,
        Rc::new(
            Object::new(&[&DESCRIPTION])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
        Rc::new(RefCell::new(Echo)),
    ) {
        Err(Error::Unserved { path, source }) => {
            assert_eq!(path, PATH);
            assert!(source.matches(gio::IOErrorEnum::Exists), "{source}");
        }
        other => panic!("served twice at one path: {other:?}"),
    }
    drop(served);
    assert!(matches!(
        carried_call(&client, &say(&provider, "again".into())),
        Err(Error::Refused { .. })
    ));
    assert!(matches!(
        carried::serve(
            &provider,
            "no path",
            Rc::new(
                Object::new(&[&DESCRIPTION])
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            ),
            Rc::new(RefCell::new(Echo)),
        ),
        Err(Error::Path { .. })
    ));
}

/// `Said(text)` as `sender` sends it.
fn said_signal(text: &str) -> Message {
    Message::signal(PATH, NAME, "Said")
        .and_then(|signal| signal.with_body(vec![text.into()]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: R22.35, REQ-BUS-165. Technique: fault injection (a stranger
/// sends the interface's signal). Oracle: specification (a signal is heard
/// of its sender alone, as it was sent).
fn signalled() {
    let (provider, client, stranger) = (connection(), connection(), connection());
    let heard: Rc<RefCell<Vec<Signalled>>> = Rc::default();
    let kept = Rc::clone(&heard);
    let _subscription = carried::subscribe(
        &client,
        Some(&unique(&provider)),
        Some(PATH),
        NAME.word(),
        "Said",
        move |signal| {
            let signal = signal.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            kept.borrow_mut().push((
                signal.sender().map(ToString::to_string),
                signal.body().unwrap_or_default().to_vec(),
            ));
        },
    );
    // The subscription reaches the bus before anything is sent.
    let ping = Message::method_call("/org/freedesktop/DBus", "GetId")
        .and_then(|call| call.with_interface(atomos_dbus::specified::BUS))
        .and_then(|call| call.with_destination("org.freedesktop.DBus"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = carried_call(&client, &ping);
    carried::send(&stranger, &said_signal("forged"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    carried::send(&provider, &said_signal("true"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("the provider's signal heard", || !heard.borrow().is_empty());
    drained();
    assert_eq!(
        *heard.borrow(),
        [(Some(unique(&provider)), vec![Value::from("true")])]
    );
    // What GDBus hands over as a value, read as the wire carries it.
    assert_eq!(
        carried::value(&glib::prelude::ToVariant::to_variant(&vec!["a", "b"])).ok(),
        Some(Value::Array(atomos_dbus::value::Array::of_strings(vec![
            "a".to_owned(),
            "b".to_owned()
        ])))
    );
    assert!(matches!(
        carried::values(&glib::prelude::ToVariant::to_variant("no tuple")),
        Err(Error::Carried(_))
    ));
    // And back: what atomos-dbus writes, as GDBus reads it.
    let written = vec![
        Value::from("a"),
        Value::Array(atomos_dbus::value::Array::of_strings(vec!["b".to_owned()])),
    ];
    let variant = carried::variant(written.clone())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(variant.type_().as_str(), "(sas)");
    assert_eq!(carried::values(&variant).ok(), Some(written));
    let empty = carried::variant(Vec::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(empty.type_().as_str(), "()");
}
