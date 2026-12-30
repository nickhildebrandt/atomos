// SPDX-License-Identifier: Apache-2.0

//! A call to the portal, read: the object it is aimed at, which of that
//! object's methods it asks and with which arguments -- or the error the
//! D-Bus specification names for a call it does not serve. Reading decides
//! nothing the portal's state answers, so every call any client sends is
//! read here alone, and fuzzed alone (`read_portal_input`).
//!
//! **What is read.** The object first: the portal's one object,
//! `/org/freedesktop/portal/desktop`, or the path of a request's or a
//! session's object below it ([`crate::request`], [`crate::session`]) --
//! whether such an object lives, and whose it is, is the state's to say,
//! not the reading's. Then the interface, or the one of the object's that
//! has the method where the call leaves it out, as the D-Bus specification
//! lets it. Then the arguments, by their decoded values: a call whose body
//! does not read is refused as arguments that do not fit, never ends the
//! portal.

use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    INTROSPECTABLE, INVALID_ARGS, PROPERTIES, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::{memory, network, power, proxy, request, session, settings, trash};

/// The portal's one object.
pub const PATH: &str = "/org/freedesktop/portal/desktop";

/// `org.freedesktop.portal.Error.Exists`: the portal specification's error
/// for what is there already.
pub const EXISTS: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Error.Exists");
/// `org.freedesktop.portal.Error.Failed`: the portal specification's error
/// for a call that could not be carried out.
pub const FAILED: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Error.Failed");

/// `org.freedesktop.portal.Error.InvalidArgument`: the portal
/// specification's error for an argument the call cannot take.
pub const INVALID_ARGUMENT: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.Error.InvalidArgument",
);

/// The interfaces' names as texts, for a call's to be matched against.
mod named {
    use crate::{network, proxy, request, session, settings, trash};

    /// Introspection's.
    pub(super) const INTROSPECTABLE: &str = atomos_dbus::specified::INTROSPECTABLE.word();
    /// The properties'.
    pub(super) const PROPERTIES: &str = atomos_dbus::specified::PROPERTIES.word();
    /// The settings'.
    pub(super) const SETTINGS: &str = settings::INTERFACE.word();
    /// The trash's.
    pub(super) const TRASH: &str = trash::INTERFACE.word();
    /// The network monitor's.
    pub(super) const NETWORK: &str = network::INTERFACE.word();
    /// The proxy resolver's.
    pub(super) const PROXY: &str = proxy::INTERFACE.word();
    /// A request's.
    pub(super) const REQUEST: &str = request::INTERFACE.word();
    /// A session's.
    pub(super) const SESSION: &str = session::INTERFACE.word();
}

/// The methods of each interface of the portal's one object.
const PORTAL: &[(ReverseDomainName, &[&str])] = &[
    (INTROSPECTABLE, &["Introspect"]),
    (PROPERTIES, &["Get", "GetAll", "Set"]),
    (settings::INTERFACE, &["ReadAll", "Read", "ReadOne"]),
    (trash::INTERFACE, &["TrashFile"]),
    (
        network::INTERFACE,
        &[
            "GetAvailable",
            "GetMetered",
            "GetConnectivity",
            "GetStatus",
            "CanReach",
        ],
    ),
    (proxy::INTERFACE, &["Lookup"]),
    // A signal alone, and a property alone.
    (memory::INTERFACE, &[]),
    (power::INTERFACE, &[]),
];

/// The methods of each interface of a request's object: the Request
/// interface has no property.
const REQUEST: &[(ReverseDomainName, &[&str])] = &[
    (INTROSPECTABLE, &["Introspect"]),
    (request::INTERFACE, &["Close"]),
];

/// The methods of each interface of a session's object.
const SESSION: &[(ReverseDomainName, &[&str])] = &[
    (INTROSPECTABLE, &["Introspect"]),
    (PROPERTIES, &["Get", "GetAll", "Set"]),
    (session::INTERFACE, &["Close"]),
];

/// A call, read: the object it asks, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// A call of the portal's one object.
    Portal(Method),
    /// A call of the request's object at the path.
    Request(String, RequestMethod),
    /// A call of the session's object at the path.
    Session(String, SessionMethod),
    /// A call the portal does not serve: the error's name, and its text.
    Refused(ReverseDomainName, String),
}

/// A method of the portal's one object, with its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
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
    /// A question of `NetworkMonitor`'s.
    Network(Question),
    /// `ProxyResolver.Lookup` of the proxies to reach `uri` through.
    Lookup {
        /// The URI.
        uri: String,
    },
}

/// What `NetworkMonitor` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// `GetAvailable`.
    Available,
    /// `GetMetered`.
    Metered,
    /// `GetConnectivity`.
    Connectivity,
    /// `GetStatus`.
    Status,
    /// `CanReach` of `host` at `port`.
    CanReach {
        /// The host, as the caller names it.
        host: String,
        /// The port.
        port: u32,
    },
}

/// A method of a request's object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestMethod {
    /// `Introspectable.Introspect`.
    Introspect,
    /// `Request.Close`.
    Close,
}

/// A method of a session's object, with its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionMethod {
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
    /// `Properties.Set`, of any property: a session's are read-only.
    Set,
    /// `Session.Close`.
    Close,
}

/// The objects a call may ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Object {
    /// The portal's one object.
    Portal,
    /// A request's object.
    Request,
    /// A session's object.
    Session,
}

impl Object {
    /// The object at `path`: none where it is neither the portal's object
    /// nor a handle's path below `request::ROOT` or `session::ROOT`.
    fn at(path: &str) -> Option<Self> {
        if path == PATH {
            Some(Self::Portal)
        } else if is_handle(path, request::ROOT) {
            Some(Self::Request)
        } else if is_handle(path, session::ROOT) {
            Some(Self::Session)
        } else {
            None
        }
    }

    /// The methods of each of its interfaces.
    const fn interfaces(self) -> &'static [(ReverseDomainName, &'static [&'static str])] {
        match self {
            Self::Portal => PORTAL,
            Self::Request => REQUEST,
            Self::Session => SESSION,
        }
    }
}

/// Whether `path` is a handle's below `root`: two elements under it, the
/// caller's and the token's (`crate::handle`), neither empty, as no
/// element of a path the message's header read is.
fn is_handle(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, token)| !token.contains('/'))
}

/// The text a call to the absent object at `path` is refused with.
#[must_use]
pub fn absent(path: &str) -> String {
    format!("there is no object at {path}")
}

/// The call `call` makes.
#[must_use]
pub fn read(call: &Message) -> Call {
    let path = call.path().map_or_else(String::new, ToString::to_string);
    let Some(object) = Object::at(&path) else {
        return Call::Refused(UNKNOWN_OBJECT, absent(&path));
    };
    let member = call.member().map_or_else(String::new, ToString::to_string);
    let interface = call.interface().map(ToString::to_string);
    let interface = interface
        .as_deref()
        .unwrap_or_else(|| implied(object, &member));
    let Ok(body) = call.body() else {
        let text = format!("the arguments of {interface}.{member} do not read");
        return Call::Refused(INVALID_ARGS, text);
    };
    let read = match object {
        Object::Portal => portal(interface, &member, body).map(Call::Portal),
        Object::Request => {
            request(interface, &member, body).map(|method| Call::Request(path, method))
        }
        Object::Session => {
            session(interface, &member, body).map(|method| Call::Session(path, method))
        }
    };
    read.unwrap_or_else(|| refused(object, interface, &member, call))
}

/// A method of the portal's object, where `body` fits it.
fn portal(interface: &str, member: &str, body: &[Value]) -> Option<Method> {
    Some(match (interface, member, body) {
        (named::INTROSPECTABLE, "Introspect", []) => Method::Introspect,
        (named::PROPERTIES, "Get", [Value::String(interface), Value::String(property)]) => {
            Method::Get {
                interface: interface.clone(),
                property: property.clone(),
            }
        }
        (named::PROPERTIES, "GetAll", [Value::String(interface)]) => Method::GetAll {
            interface: interface.clone(),
        },
        (named::PROPERTIES, "Set", [Value::String(_), Value::String(_), Value::Variant(_)]) => {
            Method::Set
        }
        (named::SETTINGS, "ReadAll", [Value::Array(patterns)])
            if *patterns.element() == Type::String =>
        {
            let patterns = patterns.items().iter().filter_map(Value::string);
            Method::ReadAll {
                patterns: patterns.map(str::to_owned).collect(),
            }
        }
        (named::SETTINGS, "Read" | "ReadOne", [Value::String(namespace), Value::String(key)]) => {
            Method::ReadOne {
                namespace: namespace.clone(),
                key: key.clone(),
                old: member == "Read",
            }
        }
        (named::TRASH, "TrashFile", [Value::UnixFd(descriptor)]) => Method::TrashFile {
            descriptor: *descriptor,
        },
        (named::NETWORK, "GetAvailable", []) => Method::Network(Question::Available),
        (named::NETWORK, "GetMetered", []) => Method::Network(Question::Metered),
        (named::NETWORK, "GetConnectivity", []) => Method::Network(Question::Connectivity),
        (named::NETWORK, "GetStatus", []) => Method::Network(Question::Status),
        (named::NETWORK, "CanReach", [Value::String(host), Value::Uint32(port)]) => {
            Method::Network(Question::CanReach {
                host: host.clone(),
                port: *port,
            })
        }
        (named::PROXY, "Lookup", [Value::String(uri)]) => Method::Lookup { uri: uri.clone() },
        _ => return None,
    })
}

/// A method of a request's object, where `body` fits it.
fn request(interface: &str, member: &str, body: &[Value]) -> Option<RequestMethod> {
    match (interface, member, body) {
        (named::INTROSPECTABLE, "Introspect", []) => Some(RequestMethod::Introspect),
        (named::REQUEST, "Close", []) => Some(RequestMethod::Close),
        _ => None,
    }
}

/// A method of a session's object, where `body` fits it.
fn session(interface: &str, member: &str, body: &[Value]) -> Option<SessionMethod> {
    Some(match (interface, member, body) {
        (named::INTROSPECTABLE, "Introspect", []) => SessionMethod::Introspect,
        (named::PROPERTIES, "Get", [Value::String(interface), Value::String(property)]) => {
            SessionMethod::Get {
                interface: interface.clone(),
                property: property.clone(),
            }
        }
        (named::PROPERTIES, "GetAll", [Value::String(interface)]) => SessionMethod::GetAll {
            interface: interface.clone(),
        },
        (named::PROPERTIES, "Set", [Value::String(_), Value::String(_), Value::Variant(_)]) => {
            SessionMethod::Set
        }
        (named::SESSION, "Close", []) => SessionMethod::Close,
        _ => return None,
    })
}

/// The refusal of `call`, of `member` of `interface` on `object`, that
/// none of the object's methods read: its arguments do not fit a method it
/// has, it has no such method, or no such interface.
fn refused(object: Object, interface: &str, member: &str, call: &Message) -> Call {
    match object
        .interfaces()
        .iter()
        .find(|(name, _)| name.word() == interface)
    {
        Some((_, methods)) if methods.contains(&member) => Call::Refused(
            INVALID_ARGS,
            format!("{interface}.{member} takes no ({})", call.signature()),
        ),
        Some(_) => Call::Refused(
            UNKNOWN_METHOD,
            format!("{interface} has no method {member}"),
        ),
        None => Call::Refused(
            UNKNOWN_INTERFACE,
            format!("the portal serves no {interface}"),
        ),
    }
}

/// The interface a call of `member` on `object` without one means: the
/// object's that has the method, as the D-Bus specification lets a call
/// leave it out.
fn implied(object: Object, member: &str) -> &'static str {
    object
        .interfaces()
        .iter()
        .find(|(_, methods)| methods.contains(&member))
        .map_or("", |(interface, _)| interface.word())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{
        INTROSPECTABLE, INVALID_ARGS, PROPERTIES, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
    };
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};
    use proptest::prelude::*;

    use super::{Call, Method, PATH, Question, RequestMethod, SessionMethod, read};
    use crate::{memory, network, power, proxy, request, session, settings, trash};

    /// A request's path, and a session's.
    const REQUEST: &str = "/org/freedesktop/portal/desktop/request/1_7/t1";
    const SESSION: &str = "/org/freedesktop/portal/desktop/session/1_7/t1";

    /// A call of `member` on the object at `path`, of `interface` where one
    /// is named, holding `body`.
    fn call_at(
        path: &str,
        interface: Option<ReverseDomainName>,
        member: &str,
        body: Vec<Value>,
    ) -> Message {
        let call = Message::method_call(path, member).expect("a call");
        let call = match interface {
            Some(interface) => call.with_interface(interface).expect("an interface"),
            None => call,
        };
        call.with_body(body).expect("a body")
    }

    /// A call of `member` on the portal's object.
    fn call(interface: Option<ReverseDomainName>, member: &str, body: Vec<Value>) -> Message {
        call_at(PATH, interface, member, body)
    }

    /// The error a call refuses with.
    fn refusal(call: &Call) -> &str {
        match call {
            Call::Refused(name, _) => name.word(),
            _ => "no refusal",
        }
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- each method of the
    /// Network Monitor and the Proxy Resolver, each with arguments of
    /// another signature, a method the interface has not, and the two
    /// interfaces that have no method. Oracle: specification -- the
    /// portal's `NetworkMonitor` (version 3) and `ProxyResolver` (version
    /// 1), and the D-Bus specification's errors.
    #[test]
    fn the_network_s_and_the_proxies_methods_are_read_with_their_arguments() {
        let network = Some(network::INTERFACE);
        for (member, question) in [
            ("GetAvailable", Question::Available),
            ("GetMetered", Question::Metered),
            ("GetConnectivity", Question::Connectivity),
            ("GetStatus", Question::Status),
        ] {
            assert_eq!(
                read(&call(network, member, Vec::new())),
                Call::Portal(Method::Network(question.clone()))
            );
            // Named without its interface, as the D-Bus specification lets
            // a call be.
            assert_eq!(
                read(&call(None, member, Vec::new())),
                Call::Portal(Method::Network(question))
            );
            assert_eq!(
                refusal(&read(&call(network, member, vec![1_u32.into()]))),
                INVALID_ARGS.word()
            );
        }
        assert_eq!(
            read(&call(
                network,
                "CanReach",
                vec!["example.org".into(), 443_u32.into()]
            )),
            Call::Portal(Method::Network(Question::CanReach {
                host: "example.org".to_owned(),
                port: 443
            }))
        );
        assert_eq!(
            refusal(&read(&call(
                network,
                "CanReach",
                vec!["example.org".into()]
            ))),
            INVALID_ARGS.word()
        );
        assert_eq!(
            read(&call(
                Some(proxy::INTERFACE),
                "Lookup",
                vec!["https://example.org/".into()]
            )),
            Call::Portal(Method::Lookup {
                uri: "https://example.org/".to_owned()
            })
        );
        assert_eq!(
            refusal(&read(&call(Some(proxy::INTERFACE), "Lookup", Vec::new()))),
            INVALID_ARGS.word()
        );
        for interface in [
            network::INTERFACE,
            proxy::INTERFACE,
            memory::INTERFACE,
            power::INTERFACE,
        ] {
            assert_eq!(
                refusal(&read(&call(Some(interface), "Watch", Vec::new()))),
                UNKNOWN_METHOD.word(),
                "{interface}"
            );
        }
    }

    #[test]
    fn every_method_of_the_portal_s_object_is_read_with_its_arguments() {
        let texts = |items: &[&str]| {
            let items = items.iter().map(|item| Value::from(*item)).collect();
            Value::Array(Array::new(Type::String, items).expect("strings"))
        };
        for (message, method) in [
            (
                call(Some(INTROSPECTABLE), "Introspect", Vec::new()),
                Method::Introspect,
            ),
            (
                call(Some(PROPERTIES), "Get", vec!["i".into(), "version".into()]),
                Method::Get {
                    interface: "i".to_owned(),
                    property: "version".to_owned(),
                },
            ),
            (
                call(Some(PROPERTIES), "GetAll", vec!["i".into()]),
                Method::GetAll {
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
                Method::Set,
            ),
            (
                call(
                    Some(settings::INTERFACE),
                    "ReadAll",
                    vec![texts(&["org.gnome.*", ""])],
                ),
                Method::ReadAll {
                    patterns: vec!["org.gnome.*".to_owned(), String::new()],
                },
            ),
            (
                call(
                    Some(settings::INTERFACE),
                    "Read",
                    vec!["n".into(), "k".into()],
                ),
                Method::ReadOne {
                    namespace: "n".to_owned(),
                    key: "k".to_owned(),
                    old: true,
                },
            ),
            // Without its interface: the one served that has the method.
            (
                call(None, "ReadOne", vec!["n".into(), "k".into()]),
                Method::ReadOne {
                    namespace: "n".to_owned(),
                    key: "k".to_owned(),
                    old: false,
                },
            ),
            (
                call(Some(trash::INTERFACE), "TrashFile", vec![Value::UnixFd(3)]),
                Method::TrashFile { descriptor: 3 },
            ),
        ] {
            assert_eq!(read(&message), Call::Portal(method));
        }
    }

    #[test]
    fn every_method_of_a_request_s_and_a_session_s_object_is_read_with_its_path() {
        for (interface, member, method) in [
            (
                Some(INTROSPECTABLE),
                "Introspect",
                RequestMethod::Introspect,
            ),
            (Some(request::INTERFACE), "Close", RequestMethod::Close),
            (None, "Close", RequestMethod::Close),
        ] {
            assert_eq!(
                read(&call_at(REQUEST, interface, member, Vec::new())),
                Call::Request(REQUEST.to_owned(), method)
            );
        }
        for (interface, member, body, method) in [
            (
                Some(INTROSPECTABLE),
                "Introspect",
                Vec::new(),
                SessionMethod::Introspect,
            ),
            (
                Some(PROPERTIES),
                "Get",
                vec![session::INTERFACE.word().into(), "version".into()],
                SessionMethod::Get {
                    interface: session::INTERFACE.word().to_owned(),
                    property: "version".to_owned(),
                },
            ),
            (
                None,
                "GetAll",
                vec!["i".into()],
                SessionMethod::GetAll {
                    interface: "i".to_owned(),
                },
            ),
            (
                Some(PROPERTIES),
                "Set",
                vec![
                    "i".into(),
                    "p".into(),
                    Value::Variant(Box::new(1_u32.into())),
                ],
                SessionMethod::Set,
            ),
            (
                Some(session::INTERFACE),
                "Close",
                Vec::new(),
                SessionMethod::Close,
            ),
        ] {
            assert_eq!(
                read(&call_at(SESSION, interface, member, body)),
                Call::Session(SESSION.to_owned(), method)
            );
        }
    }

    #[test]
    fn a_handle_s_path_is_two_elements_below_its_root_and_nothing_else() {
        // The roots themselves, a caller's element alone, and a path a
        // level deeper are no object; a root's sibling is none either.
        for path in [
            request::ROOT,
            "/org/freedesktop/portal/desktop/request/1_7",
            "/org/freedesktop/portal/desktop/request/1_7/t1/more",
            "/org/freedesktop/portal/desktop/requests/1_7/t1",
            session::ROOT,
            "/org/freedesktop/portal/desktop/session/1_7",
            "/org/freedesktop/portal/desktop/session/1_7/t1/more",
            "/org/freedesktop/portal",
        ] {
            assert_eq!(
                read(&call_at(
                    path,
                    Some(INTROSPECTABLE),
                    "Introspect",
                    Vec::new()
                )),
                Call::Refused(UNKNOWN_OBJECT, format!("there is no object at {path}")),
                "{path}"
            );
        }
    }

    #[test]
    fn a_call_the_portal_does_not_serve_is_refused_by_the_name_of_why() {
        let elsewhere = Message::method_call("/elsewhere", "Introspect").expect("a call");
        assert_eq!(
            read(&elsewhere),
            Call::Refused(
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
            // A request's object has no properties, and its Close no
            // arguments; the portal's object has no Close.
            (
                call_at(REQUEST, Some(PROPERTIES), "GetAll", vec!["i".into()]),
                UNKNOWN_INTERFACE,
            ),
            (
                call_at(REQUEST, Some(request::INTERFACE), "Close", vec!["x".into()]),
                INVALID_ARGS,
            ),
            (
                call_at(REQUEST, Some(request::INTERFACE), "Open", Vec::new()),
                UNKNOWN_METHOD,
            ),
            (call(None, "Close", Vec::new()), UNKNOWN_INTERFACE),
            (
                call_at(
                    SESSION,
                    Some(session::INTERFACE),
                    "Close",
                    vec![1_u32.into()],
                ),
                INVALID_ARGS,
            ),
            (
                call_at(SESSION, Some(PROPERTIES), "Get", vec!["i".into()]),
                INVALID_ARGS,
            ),
            (
                call_at(SESSION, Some(request::INTERFACE), "Close", Vec::new()),
                UNKNOWN_INTERFACE,
            ),
            (
                call_at(SESSION, Some(session::INTERFACE), "Start", Vec::new()),
                UNKNOWN_METHOD,
            ),
        ] {
            assert_eq!(refusal(&read(&message)), name.word(), "{message:?}");
        }
        assert_eq!(
            read(&call(Some(trash::INTERFACE), "TrashFile", vec!["f".into()])),
            Call::Refused(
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
            Call::Refused(
                INVALID_ARGS,
                "the arguments of org.freedesktop.portal.Settings.ReadOne do not read".to_owned()
            )
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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
