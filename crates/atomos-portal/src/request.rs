// SPDX-License-Identifier: Apache-2.0

//! A call to the portal, read: which of its methods it asks, with which
//! arguments -- or the error the D-Bus specification names for a call it
//! does not serve. Reading decides nothing the portal's state answers, so
//! every call any client sends is read here alone, and fuzzed alone
//! (`read_portal_input`).
//!
//! **What is read.** The object first: only `/org/freedesktop/portal/desktop`
//! is served. Then the interface, or the one served that has the method
//! where the call leaves it out, as the D-Bus specification lets it. Then
//! the arguments, by their decoded values: a call whose body does not read
//! is refused as arguments that do not fit, never ends the portal.

use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    INTROSPECTABLE, INVALID_ARGS, PROPERTIES, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;

use crate::{settings, trash};

/// The portal's one object.
pub const PATH: &str = "/org/freedesktop/portal/desktop";

/// The methods of each interface served.
const METHODS: [(ReverseDomainName, &[&str]); 4] = [
    (INTROSPECTABLE, &["Introspect"]),
    (PROPERTIES, &["Get", "GetAll", "Set"]),
    (settings::INTERFACE, &["ReadAll", "Read", "ReadOne"]),
    (trash::INTERFACE, &["TrashFile"]),
];

/// A call, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `Introspectable.Introspect`.
    Introspect,
    /// `Properties.Get` of the property `property` of `interface`.
    Get {
        /// The interface.
        interface: String,
        /// The property.
        property: String,
    },
    /// `Properties.GetAll` of `interface`.
    GetAll {
        /// The interface.
        interface: String,
    },
    /// `Properties.Set`, of any property: the portal's are read-only.
    Set,
    /// `Settings.ReadAll` of the namespaces `patterns` match.
    ReadAll {
        /// The patterns.
        patterns: Vec<String>,
    },
    /// `Settings.Read` (`old`, answered in two variants) or
    /// `Settings.ReadOne` of `key` in `namespace`.
    ReadOne {
        /// The namespace.
        namespace: String,
        /// The key.
        key: String,
        /// Whether it is the deprecated `Read`.
        old: bool,
    },
    /// `Trash.TrashFile` of the call's descriptor of this index.
    TrashFile {
        /// The index.
        descriptor: u32,
    },
    /// A call the portal does not serve: the error's name, and its text.
    Refused(ReverseDomainName, String),
}

/// The request `call` makes.
#[must_use]
pub fn read(call: &Message) -> Request {
    if call.path().is_none_or(|path| **path != *PATH) {
        let path = call.path().map_or_else(String::new, ToString::to_string);
        return Request::Refused(UNKNOWN_OBJECT, format!("there is no object at {path}"));
    }
    let member = call.member().map_or_else(String::new, ToString::to_string);
    // The interface served the call is of, or the one its method implies
    // where it names none.
    let served = match call.interface() {
        Some(named) => METHODS
            .iter()
            .map(|(interface, _)| *interface)
            .find(|interface| *named == *interface),
        None => implied(&member),
    };
    let named = call.interface().map(ToString::to_string);
    let interface = named
        .as_deref()
        .or_else(|| served.map(ReverseDomainName::word))
        .unwrap_or_default();
    let Ok(body) = call.body() else {
        let text = format!("the arguments of {interface}.{member} do not read");
        return Request::Refused(INVALID_ARGS, text);
    };
    let invalid = || {
        let text = format!("{interface}.{member} takes no ({})", call.signature());
        Request::Refused(INVALID_ARGS, text)
    };
    match (served, member.as_str(), body) {
        (Some(INTROSPECTABLE), "Introspect", []) => Request::Introspect,
        (Some(PROPERTIES), "Get", [Value::String(interface), Value::String(property)]) => {
            Request::Get {
                interface: interface.clone(),
                property: property.clone(),
            }
        }
        (Some(PROPERTIES), "GetAll", [Value::String(interface)]) => Request::GetAll {
            interface: interface.clone(),
        },
        (Some(PROPERTIES), "Set", [Value::String(_), Value::String(_), Value::Variant(_)]) => {
            Request::Set
        }
        (Some(settings::INTERFACE), "ReadAll", [Value::Array(patterns)]) => {
            if *patterns.element() == Type::String {
                let patterns = patterns.items().iter().filter_map(Value::string);
                Request::ReadAll {
                    patterns: patterns.map(str::to_owned).collect(),
                }
            } else {
                invalid()
            }
        }
        (
            Some(settings::INTERFACE),
            "Read" | "ReadOne",
            [Value::String(namespace), Value::String(key)],
        ) => Request::ReadOne {
            namespace: namespace.clone(),
            key: key.clone(),
            old: member == "Read",
        },
        (Some(trash::INTERFACE), "TrashFile", [Value::UnixFd(descriptor)]) => Request::TrashFile {
            descriptor: *descriptor,
        },
        (Some(served), _, _) => {
            if known(served, &member) {
                invalid()
            } else {
                let text = format!("{interface} has no method {member}");
                Request::Refused(UNKNOWN_METHOD, text)
            }
        }
        _ => Request::Refused(
            UNKNOWN_INTERFACE,
            format!("the portal serves no {interface}"),
        ),
    }
}

/// The interface a call without one means: the one served that has its
/// method, as the D-Bus specification lets a call leave it out.
fn implied(member: &str) -> Option<ReverseDomainName> {
    METHODS
        .iter()
        .find(|(_, methods)| methods.contains(&member))
        .map(|(interface, _)| *interface)
}

/// Whether `interface` has the method `member`.
fn known(interface: ReverseDomainName, member: &str) -> bool {
    METHODS
        .iter()
        .any(|(name, methods)| *name == interface && methods.contains(&member))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::PROPERTIES;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};
    use proptest::prelude::*;

    use super::{
        INVALID_ARGS, PATH, Request, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT, read,
    };
    use crate::{settings, trash};

    /// A call of `member` on the portal's object, of `interface` where one
    /// is named, holding `body`.
    fn call(interface: Option<ReverseDomainName>, member: &str, body: Vec<Value>) -> Message {
        let call = Message::method_call(PATH, member).expect("a call");
        let call = match interface {
            Some(interface) => call.with_interface(interface).expect("an interface"),
            None => call,
        };
        call.with_body(body).expect("a body")
    }

    /// The error a request refuses with, where it refuses.
    fn refusal(request: &Request) -> Option<ReverseDomainName> {
        match request {
            Request::Refused(name, _) => Some(*name),
            _ => None,
        }
    }

    #[test]
    fn every_method_served_is_read_with_its_arguments() {
        let texts = |items: &[&str]| {
            let items = items.iter().map(|item| Value::from(*item)).collect();
            Value::Array(Array::new(Type::String, items).expect("strings"))
        };
        for (message, request) in [
            (
                call(Some(super::INTROSPECTABLE), "Introspect", Vec::new()),
                Request::Introspect,
            ),
            (
                call(Some(PROPERTIES), "Get", vec!["i".into(), "version".into()]),
                Request::Get {
                    interface: "i".to_owned(),
                    property: "version".to_owned(),
                },
            ),
            (
                call(Some(PROPERTIES), "GetAll", vec!["i".into()]),
                Request::GetAll {
                    interface: "i".to_owned(),
                },
            ),
            (
                call(
                    Some(PROPERTIES),
                    "Set",
                    vec![
                        "i".into(),
                        "p".into(),
                        Value::Variant(Box::new(1_u32.into())),
                    ],
                ),
                Request::Set,
            ),
            (
                call(
                    Some(settings::INTERFACE),
                    "ReadAll",
                    vec![texts(&["org.gnome.*", ""])],
                ),
                Request::ReadAll {
                    patterns: vec!["org.gnome.*".to_owned(), String::new()],
                },
            ),
            (
                call(
                    Some(settings::INTERFACE),
                    "Read",
                    vec!["n".into(), "k".into()],
                ),
                Request::ReadOne {
                    namespace: "n".to_owned(),
                    key: "k".to_owned(),
                    old: true,
                },
            ),
            // Without its interface: the one served that has the method.
            (
                call(None, "ReadOne", vec!["n".into(), "k".into()]),
                Request::ReadOne {
                    namespace: "n".to_owned(),
                    key: "k".to_owned(),
                    old: false,
                },
            ),
            (
                call(Some(trash::INTERFACE), "TrashFile", vec![Value::UnixFd(3)]),
                Request::TrashFile { descriptor: 3 },
            ),
        ] {
            assert_eq!(read(&message), request);
        }
    }

    #[test]
    fn a_call_the_portal_does_not_serve_is_refused_by_the_name_of_why() {
        let elsewhere = Message::method_call("/elsewhere", "Introspect").expect("a call");
        assert_eq!(
            read(&elsewhere),
            Request::Refused(
                UNKNOWN_OBJECT,
                "there is no object at /elsewhere".to_owned()
            )
        );
        let numbers = Value::Array(Array::new(Type::Int32, Vec::new()).expect("numbers"));
        for (message, name) in [
            (
                call(Some(settings::INTERFACE), "ReadOne", vec!["n".into()]),
                INVALID_ARGS,
            ),
            (
                call(Some(settings::INTERFACE), "ReadAll", vec![numbers]),
                INVALID_ARGS,
            ),
            (
                call(Some(settings::INTERFACE), "Write", Vec::new()),
                UNKNOWN_METHOD,
            ),
            (
                call(
                    Some(ReverseDomainName::standard(
                        Standard::FreeDesktop,
                        "org.freedesktop.portal.FileChooser",
                    )),
                    "OpenFile",
                    Vec::new(),
                ),
                UNKNOWN_INTERFACE,
            ),
            (call(None, "Nothing", Vec::new()), UNKNOWN_INTERFACE),
        ] {
            assert_eq!(refusal(&read(&message)), Some(name), "{message:?}");
        }
        assert_eq!(
            read(&call(Some(trash::INTERFACE), "TrashFile", vec!["f".into()])),
            Request::Refused(
                INVALID_ARGS,
                "org.freedesktop.portal.Trash.TrashFile takes no (s)".to_owned()
            )
        );
    }

    #[test]
    fn a_call_whose_arguments_do_not_read_is_refused_as_invalid() {
        let message = call(
            Some(settings::INTERFACE),
            "ReadOne",
            vec!["QQQQ".into(), "k".into()],
        );
        let mut bytes = message.encode(NonZeroU32::MIN).expect("encoded");
        let at = bytes
            .windows(4)
            .rposition(|window| window == b"QQQQ")
            .expect("the text");
        bytes[at..at + 4].copy_from_slice(&[0xff; 4]);
        let broken = Message::read(&bytes).expect("its header reads");
        assert_eq!(
            read(&broken),
            Request::Refused(
                INVALID_ARGS,
                "the arguments of org.freedesktop.portal.Settings.ReadOne do not read".to_owned()
            )
        );
    }

    proptest! {
        #[test]
        fn any_message_is_read_or_refused_never_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let mut framed = b"l\x01\x00\x01".to_vec();
            framed.extend_from_slice(&bytes);
            for candidate in [&bytes, &framed] {
                if let Ok(message) = Message::read(candidate) {
                    let _ = read(&message);
                }
            }
        }
    }
}
