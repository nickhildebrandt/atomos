// SPDX-License-Identifier: Apache-2.0

//! What `wpa_supplicant` tells, read from its signals into typed
//! [`Event`]s: [`read`], the one reader of them.
//!
//! Only what atomos acts on is read: the bus's word that the supplicant's
//! name changed hands, an interface's and a BSS's changed properties (the
//! standard `org.freedesktop.DBus.Properties.PropertiesChanged`; the
//! interfaces' own deprecated signal of the same name, which `wpa_supplicant`
//! sends beside it, is passed over so that no change is read twice), a
//! scan's end, a BSS seen or gone, an interface gone, and the supplicant's
//! request for a secret. Whoever sent a message is the caller's to judge
//! ([`crate::supplicant::Supplicant`] keeps only the supplicant's and the
//! bus's): this reads its shape alone.

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;

use crate::supplicant::properties::{self, Bss, Interface};
use crate::supplicant::{BSS, INTERFACE, PATH, ROOT, SERVICE};

/// Why a signal was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A signal atomos reads whose body is not its shape.
    #[error("the signal {member} does not carry what its API says")]
    Shape {
        /// The signal.
        member: &'static str,
    },
    /// Properties that could not be read.
    #[error("the signal {member} carries properties that cannot be read")]
    Properties {
        /// The signal.
        member: &'static str,
        /// Why.
        #[source]
        source: properties::Error,
    },
}

/// What `wpa_supplicant` told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The supplicant's name changed hands: its new owner, or none -- it
    /// went, and every interface and network it held went with it.
    Owner(Option<String>),
    /// An interface's properties changed.
    Interface {
        /// The interface.
        path: String,
        /// What changed.
        change: Interface,
    },
    /// An interface is gone.
    InterfaceRemoved {
        /// The interface.
        path: String,
    },
    /// A scan ended.
    ScanDone {
        /// The interface.
        path: String,
        /// Whether it succeeded.
        success: bool,
    },
    /// A BSS was seen first.
    BssAdded {
        /// The interface.
        path: String,
        /// The BSS.
        bss: String,
        /// Its properties.
        properties: Bss,
    },
    /// A BSS's properties changed.
    BssChanged {
        /// The BSS.
        bss: String,
        /// What changed.
        change: Bss,
    },
    /// A BSS is gone.
    BssRemoved {
        /// The interface.
        path: String,
        /// The BSS.
        bss: String,
    },
    /// The supplicant asks for a secret of a network (`NetworkRequest`).
    NetworkRequest {
        /// The interface.
        path: String,
        /// The network.
        network: String,
        /// The field it asks for: `PSK_PASSPHRASE`, `PASSWORD`,
        /// `IDENTITY`, ...
        field: String,
    },
}

/// What `message` tells, where it is a signal atomos reads; `None` for any
/// other message.
///
/// # Errors
///
/// [`Error`] where a signal atomos reads does not carry what its API says.
pub fn read(message: &Message) -> Result<Option<Event>, Error> {
    if message.kind() != Kind::Signal {
        return Ok(None);
    }
    // A signal carries all three (the specification's section on message
    // types), which the bus's reader holds it to.
    let path: &str = message.path().map_or("", |path| path);
    let interface = message.interface().and_then(|interface| known(interface));
    let member: &str = message.member().map_or("", |member| member);
    let body = message.body().unwrap_or(&[]);
    let event = match (interface, member) {
        (Some(BUS), "NameOwnerChanged") if path == BUS_PATH => {
            let (Some(name), Some(_), Some(owner)) = (
                body.first().and_then(Value::string),
                body.get(1).and_then(Value::string),
                body.get(2).and_then(Value::string),
            ) else {
                return Err(Error::Shape {
                    member: "NameOwnerChanged",
                });
            };
            if name != SERVICE {
                return Ok(None);
            }
            Event::Owner((!owner.is_empty()).then(|| owner.to_owned()))
        }
        (Some(PROPERTIES), "PropertiesChanged") if is_ours(path) => {
            let (Some(changed), Some(map)) = (body.first().and_then(Value::string), body.get(1))
            else {
                return Err(Error::Shape {
                    member: "PropertiesChanged",
                });
            };
            let properties = |source| Error::Properties {
                member: "PropertiesChanged",
                source,
            };
            match known(changed) {
                Some(INTERFACE) => Event::Interface {
                    path: path.to_owned(),
                    change: Interface::read(map).map_err(properties)?,
                },
                Some(BSS) => Event::BssChanged {
                    bss: path.to_owned(),
                    change: Bss::read(map).map_err(properties)?,
                },
                _ => return Ok(None),
            }
        }
        (Some(ROOT), "InterfaceRemoved") => Event::InterfaceRemoved {
            path: first_path(body, "InterfaceRemoved")?,
        },
        (Some(INTERFACE), "ScanDone") => Event::ScanDone {
            path: path.to_owned(),
            success: body
                .first()
                .and_then(Value::boolean)
                .ok_or(Error::Shape { member: "ScanDone" })?,
        },
        (Some(INTERFACE), "BSSAdded") => Event::BssAdded {
            path: path.to_owned(),
            bss: first_path(body, "BSSAdded")?,
            properties: Bss::read(body.get(1).ok_or(Error::Shape { member: "BSSAdded" })?)
                .map_err(|source| Error::Properties {
                    member: "BSSAdded",
                    source,
                })?,
        },
        (Some(INTERFACE), "BSSRemoved") => Event::BssRemoved {
            path: path.to_owned(),
            bss: first_path(body, "BSSRemoved")?,
        },
        (Some(INTERFACE), "NetworkRequest") => Event::NetworkRequest {
            path: path.to_owned(),
            network: first_path(body, "NetworkRequest")?,
            field: body
                .get(1)
                .and_then(Value::string)
                .ok_or(Error::Shape {
                    member: "NetworkRequest",
                })?
                .to_owned(),
        },
        _ => return Ok(None),
    };
    Ok(Some(event))
}

/// The interface of the bus's or the supplicant's this reads that `text`
/// names, where it names one.
fn known(text: &str) -> Option<ReverseDomainName> {
    [BUS, PROPERTIES, ROOT, INTERFACE, BSS]
        .into_iter()
        .find(|name| *name == text)
}

/// Whether `path` is `wpa_supplicant`'s or below it.
fn is_ours(path: &str) -> bool {
    path.strip_prefix(PATH)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The object path a signal's first argument is.
fn first_path(body: &[Value], member: &'static str) -> Result<String, Error> {
    body.first()
        .and_then(Value::object_path)
        .map(ToString::to_string)
        .ok_or(Error::Shape { member })
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{BUS, BUS_PATH, PROPERTIES};
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::ReverseDomainName;

    use super::{Error, Event, is_ours, read};
    use crate::supplicant::network::dictionary;
    use crate::supplicant::properties::{Bss, Interface, State};
    use crate::supplicant::{BSS, INTERFACE, ROOT, SERVICE};

    const IFACE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";
    const ONE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/1";

    fn signal(path: &str, interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
        Message::signal(path, interface, member)
            .unwrap()
            .with_body(body)
            .unwrap()
    }

    fn path(path: &str) -> Value {
        Value::ObjectPath(ObjectPath::read(path).unwrap())
    }

    fn strings(items: &[&str]) -> Value {
        Value::Array(
            Array::new(
                Type::String,
                items.iter().map(|item| (*item).into()).collect(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn the_supplicant_s_name_changing_hands_is_read() {
        let came = signal(
            BUS_PATH,
            BUS,
            "NameOwnerChanged",
            vec![SERVICE.into(), "".into(), ":1.7".into()],
        );
        assert_eq!(read(&came), Ok(Some(Event::Owner(Some(":1.7".to_owned())))));
        let went = signal(
            BUS_PATH,
            BUS,
            "NameOwnerChanged",
            vec![SERVICE.into(), ":1.7".into(), "".into()],
        );
        assert_eq!(read(&went), Ok(Some(Event::Owner(None))));
        let other = signal(
            BUS_PATH,
            BUS,
            "NameOwnerChanged",
            vec!["org.example".into(), "".into(), ":1.8".into()],
        );
        assert_eq!(read(&other), Ok(None));
        let cut = signal(BUS_PATH, BUS, "NameOwnerChanged", vec![SERVICE.into()]);
        assert_eq!(
            read(&cut),
            Err(Error::Shape {
                member: "NameOwnerChanged"
            })
        );
        // The bus's signal from another path is no word of the bus's.
        let elsewhere = signal(
            "/x",
            BUS,
            "NameOwnerChanged",
            vec![SERVICE.into(), "".into(), ":1.9".into()],
        );
        assert_eq!(read(&elsewhere), Ok(None));
    }

    #[test]
    fn changed_properties_are_read_for_interfaces_and_bsss_alone() {
        let changed = dictionary(vec![("State", "completed".into())]).unwrap();
        let message = signal(
            IFACE,
            PROPERTIES,
            "PropertiesChanged",
            vec![INTERFACE.word().into(), changed.clone(), strings(&[])],
        );
        assert_eq!(
            read(&message),
            Ok(Some(Event::Interface {
                path: IFACE.to_owned(),
                change: Interface {
                    state: Some(State::Completed),
                    ..Interface::default()
                },
            }))
        );
        let signal_changed = dictionary(vec![("Signal", Value::Int16(-70))]).unwrap();
        let message = signal(
            ONE,
            PROPERTIES,
            "PropertiesChanged",
            vec![BSS.word().into(), signal_changed, strings(&[])],
        );
        assert_eq!(
            read(&message),
            Ok(Some(Event::BssChanged {
                bss: ONE.to_owned(),
                change: Bss {
                    signal: Some(-70),
                    ..Bss::default()
                },
            }))
        );
        // A network's changes, and anything outside `wpa_supplicant`'s paths,
        // are not read.
        let network = signal(
            IFACE,
            PROPERTIES,
            "PropertiesChanged",
            vec![
                "fi.w1.wpa_supplicant1.Network".into(),
                changed.clone(),
                strings(&[]),
            ],
        );
        assert_eq!(read(&network), Ok(None));
        let foreign = signal(
            "/org/example",
            PROPERTIES,
            "PropertiesChanged",
            vec![INTERFACE.word().into(), changed.clone(), strings(&[])],
        );
        assert_eq!(read(&foreign), Ok(None));
        // The deprecated signal of the interface's own is passed over.
        let deprecated = signal(IFACE, INTERFACE, "PropertiesChanged", vec![changed]);
        assert_eq!(read(&deprecated), Ok(None));
    }

    #[test]
    fn properties_that_cannot_be_read_refuse_the_signal() {
        let wrong = dictionary(vec![("State", Value::Int32(1))]).unwrap();
        let message = signal(
            IFACE,
            PROPERTIES,
            "PropertiesChanged",
            vec![INTERFACE.word().into(), wrong, strings(&[])],
        );
        let error = read(&message).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the signal PropertiesChanged carries properties that cannot be read"
        );
        assert_eq!(
            atomos_error::said(&error),
            "the signal PropertiesChanged carries properties that cannot be read: the property State is not an s"
        );
        let wrong = dictionary(vec![("Signal", Value::Int32(1))]).unwrap();
        let message = signal(
            ONE,
            PROPERTIES,
            "PropertiesChanged",
            vec![BSS.word().into(), wrong.clone(), strings(&[])],
        );
        assert!(matches!(read(&message), Err(Error::Properties { .. })));
        let message = signal(IFACE, INTERFACE, "BSSAdded", vec![path(ONE), wrong]);
        assert!(matches!(
            read(&message),
            Err(Error::Properties {
                member: "BSSAdded",
                ..
            })
        ));
        let cut = signal(
            IFACE,
            PROPERTIES,
            "PropertiesChanged",
            vec![INTERFACE.word().into()],
        );
        assert_eq!(
            read(&cut),
            Err(Error::Shape {
                member: "PropertiesChanged"
            })
        );
    }

    #[test]
    fn an_interface_s_signals_are_read() {
        let gone = signal(
            "/fi/w1/wpa_supplicant1",
            ROOT,
            "InterfaceRemoved",
            vec![path(IFACE)],
        );
        assert_eq!(
            read(&gone),
            Ok(Some(Event::InterfaceRemoved {
                path: IFACE.to_owned()
            }))
        );
        let done = signal(IFACE, INTERFACE, "ScanDone", vec![true.into()]);
        assert_eq!(
            read(&done),
            Ok(Some(Event::ScanDone {
                path: IFACE.to_owned(),
                success: true
            }))
        );
        let seen = dictionary(vec![("Frequency", Value::Uint16(2412))]).unwrap();
        let added = signal(IFACE, INTERFACE, "BSSAdded", vec![path(ONE), seen]);
        assert_eq!(
            read(&added),
            Ok(Some(Event::BssAdded {
                path: IFACE.to_owned(),
                bss: ONE.to_owned(),
                properties: Bss {
                    frequency: Some(2412),
                    ..Bss::default()
                },
            }))
        );
        let removed = signal(IFACE, INTERFACE, "BSSRemoved", vec![path(ONE)]);
        assert_eq!(
            read(&removed),
            Ok(Some(Event::BssRemoved {
                path: IFACE.to_owned(),
                bss: ONE.to_owned()
            }))
        );
        let asked = signal(
            IFACE,
            INTERFACE,
            "NetworkRequest",
            vec![path("/n"), "PSK_PASSPHRASE".into(), "".into()],
        );
        assert_eq!(
            read(&asked),
            Ok(Some(Event::NetworkRequest {
                path: IFACE.to_owned(),
                network: "/n".to_owned(),
                field: "PSK_PASSPHRASE".to_owned(),
            }))
        );
        let other = signal(IFACE, INTERFACE, "EAP", vec!["started".into(), "".into()]);
        assert_eq!(read(&other), Ok(None));
    }

    #[test]
    fn a_signal_without_its_arguments_is_refused_naming_it() {
        let cases = [
            (
                signal(
                    "/fi/w1/wpa_supplicant1",
                    ROOT,
                    "InterfaceRemoved",
                    vec!["x".into()],
                ),
                "InterfaceRemoved",
            ),
            (signal(IFACE, INTERFACE, "ScanDone", vec![]), "ScanDone"),
            (
                signal(IFACE, INTERFACE, "BSSAdded", vec![path(ONE)]),
                "BSSAdded",
            ),
            (signal(IFACE, INTERFACE, "BSSRemoved", vec![]), "BSSRemoved"),
            (
                signal(IFACE, INTERFACE, "NetworkRequest", vec![path("/n")]),
                "NetworkRequest",
            ),
            (
                signal(IFACE, INTERFACE, "NetworkRequest", vec![]),
                "NetworkRequest",
            ),
        ];
        for (message, member) in cases {
            assert_eq!(read(&message), Err(Error::Shape { member }));
            assert_eq!(
                read(&message).unwrap_err().to_string(),
                format!("the signal {member} does not carry what its API says")
            );
        }
    }

    #[test]
    fn what_is_no_signal_is_not_read() {
        let call = Message::method_call(IFACE, "Scan")
            .unwrap()
            .with_interface(INTERFACE)
            .unwrap();
        assert_eq!(read(&call), Ok(None));
        let bare = Message::method_call(IFACE, "Scan").unwrap();
        assert_eq!(read(&bare), Ok(None));
        assert!(is_ours("/fi/w1/wpa_supplicant1"));
        assert!(is_ours(IFACE));
        assert!(!is_ours("/fi/w1/wpa_supplicant10"));
        assert!(!is_ours("/"));
    }
}
