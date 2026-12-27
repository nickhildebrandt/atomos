// SPDX-License-Identifier: Apache-2.0

//! The two halves -- over atomos's own client and over GIO -- asked the same
//! requests of an app played on a bus of the test's own: one table of
//! cases, each held to both. A request either half asks reaches the app as
//! the same call, and either half refuses, or is refused, alike.

#![cfg(feature = "gio")]

use atomos_activation::{ACTIVATE, ACTIVATE_ACTION, OPEN, Refused, Request};
use atomos_dbus::message::Message;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_testkit::bus::{Bus, Service, answer, refusal};
use atomos_testkit::timeout::Timeout;
use glib::prelude::*;

/// The app the test plays.
const PLAYED: &str = "de.ts13.atomos.Played";

/// A name nobody owns on the test's bus, which starts nothing.
const NOBODY: &str = "de.ts13.atomos.Nobody";

/// The action the played app refuses.
const REFUSED_ACTION: &str = "refused";

/// The error the played app refuses it with.
const NOT_SUPPORTED: &str = "org.freedesktop.DBus.Error.NotSupported";

/// The error the bus answers a call to a name nobody owns with.
const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";

/// A request of the table, its parameter an integer each half makes its
/// own value of.
#[derive(Debug, Clone, Copy)]
enum Asked {
    /// `Activate`.
    Activate,
    /// `Open` of the URIs.
    Open(&'static [&'static str]),
    /// `ActivateAction` of the name, with the parameter where there is one.
    Action(&'static str, Option<i32>),
}

/// What becomes of a request.
#[derive(Debug, Clone)]
enum Outcome {
    /// The app is called: the method, the arguments before the platform
    /// data, and the token the platform data carries, if any.
    Called(&'static str, Vec<Value>, Option<&'static str>),
    /// Refused before any bus is reached.
    Refused(Refused),
    /// The call is answered with the error named.
    Answered(&'static str, Vec<Value>),
}

/// One case: the name asked, the request, the token, and what becomes of
/// it.
struct Case {
    /// The bus name asked.
    name: &'static str,
    /// The request.
    asked: Asked,
    /// The token handed.
    token: Option<&'static str>,
    /// What becomes of it.
    outcome: Outcome,
}

/// The URIs of the `Open` cases.
const TWO: &[&str] = &["file:///a", "b"];

/// A URI holding a NUL character.
const WITH_A_NUL: &[&str] = &["file:///a\0b", "c"];

/// `uris` as the call carries them, `as`.
fn strings(uris: &[&str]) -> Value {
    Value::Array(
        Array::new(
            atomos_dbus::signature::Type::String,
            uris.iter().map(|uri| Value::from(*uri)).collect(),
        )
        .expect("an array of strings"),
    )
}

/// An action's parameter as the call carries it, `av`.
fn boxed(parameter: Option<i32>) -> Value {
    Value::Array(
        Array::new(
            atomos_dbus::signature::Type::Variant,
            parameter
                .map(|value| Value::Variant(Box::new(Value::Int32(value))))
                .into_iter()
                .collect(),
        )
        .expect("an array of variants"),
    )
}

/// The table: equivalence classes of the request (each method, an action
/// with and without its parameter), of the token (none, one, empty, one
/// holding a NUL), of the name (the app's, an invalid one, one nobody
/// owns) and of the answer (done, refused by the app).
fn table() -> Vec<Case> {
    let called = |method, arguments, token| Outcome::Called(method, arguments, token);
    vec![
        Case {
            name: PLAYED,
            asked: Asked::Activate,
            token: None,
            outcome: called(ACTIVATE, Vec::new(), None),
        },
        Case {
            name: PLAYED,
            asked: Asked::Activate,
            token: Some("token-7"),
            outcome: called(ACTIVATE, Vec::new(), Some("token-7")),
        },
        Case {
            name: PLAYED,
            asked: Asked::Activate,
            token: Some(""),
            outcome: called(ACTIVATE, Vec::new(), None),
        },
        Case {
            name: PLAYED,
            asked: Asked::Activate,
            token: Some("token\0tail"),
            outcome: called(ACTIVATE, Vec::new(), None),
        },
        Case {
            name: PLAYED,
            asked: Asked::Open(TWO),
            token: Some("token-7"),
            outcome: called(OPEN, vec![strings(TWO)], Some("token-7")),
        },
        Case {
            name: PLAYED,
            asked: Asked::Action("zoom", Some(7)),
            token: None,
            outcome: called(
                ACTIVATE_ACTION,
                vec![Value::from("zoom"), boxed(Some(7))],
                None,
            ),
        },
        Case {
            name: PLAYED,
            asked: Asked::Action("quit", None),
            token: None,
            outcome: called(
                ACTIVATE_ACTION,
                vec![Value::from("quit"), boxed(None)],
                None,
            ),
        },
        Case {
            name: "not a name",
            asked: Asked::Activate,
            token: None,
            outcome: Outcome::Refused(Refused::Name("not a name".to_owned())),
        },
        Case {
            name: PLAYED,
            asked: Asked::Open(WITH_A_NUL),
            token: None,
            outcome: Outcome::Refused(Refused::Nul("Open([\"file:///a\\0b\", \"c\"])".to_owned())),
        },
        Case {
            name: PLAYED,
            asked: Asked::Action("zoom\0in", None),
            token: None,
            outcome: Outcome::Refused(Refused::Nul(
                "Action { name: \"zoom\\0in\", parameter: None }".to_owned(),
            )),
        },
        Case {
            name: NOBODY,
            asked: Asked::Activate,
            token: None,
            outcome: Outcome::Answered(SERVICE_UNKNOWN, Vec::new()),
        },
        Case {
            name: PLAYED,
            asked: Asked::Action(REFUSED_ACTION, None),
            token: None,
            outcome: Outcome::Answered(
                NOT_SUPPORTED,
                vec![Value::from(REFUSED_ACTION), boxed(None)],
            ),
        },
    ]
}

/// What became of a request asked by one half: done, refused before any
/// bus with the refusal said, or answered with the error named.
#[derive(Debug, PartialEq, Eq)]
enum Became {
    /// Done.
    Done,
    /// Refused before any bus, as said.
    Refused(String),
    /// Answered with the error named.
    Answered(String),
    /// Anything else, said.
    Other(String),
}

/// `case` asked by the half over atomos-dbus.
fn over_atomos_dbus(bus: &Bus, case: &Case) -> Became {
    let uris = uris(case.asked);
    let parameter = match case.asked {
        Asked::Action(_, parameter) => parameter.map(Value::Int32),
        _ => None,
    };
    let request = request(case.asked, &uris, parameter.as_ref());
    match atomos_activation::dbus::ask(
        bus.address(),
        case.name,
        request,
        case.token,
        Timeout::Answer.duration(),
    ) {
        Ok(()) => Became::Done,
        Err(atomos_activation::dbus::Error::Refused(refused)) => {
            Became::Refused(refused.to_string())
        }
        Err(error) => error.refusal().map_or_else(
            || Became::Other(atomos_error::said(&error)),
            |name| Became::Answered(name.to_owned()),
        ),
    }
}

/// `case` asked by the half over GIO, on a connection of its own to the
/// test's bus.
fn over_gio(bus: &Bus, case: &Case) -> Became {
    let connection = gio::DBusConnection::for_address_sync(
        bus.address(),
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let uris = uris(case.asked);
    let parameter = match case.asked {
        Asked::Action(_, parameter) => parameter.map(|value| value.to_variant()),
        _ => None,
    };
    let request = request(case.asked, &uris, parameter.as_ref());
    let asked = glib::MainContext::new().block_on(atomos_activation::ask_on(
        &connection,
        case.name,
        request,
        case.token,
    ));
    match asked {
        Ok(()) => Became::Done,
        Err(error) if error.matches(gio::IOErrorEnum::InvalidArgument) => {
            Became::Refused(error.message().to_owned())
        }
        Err(error) => gio::DBusError::remote_error(&error).map_or_else(
            || Became::Other(atomos_error::said(&error)),
            |name| Became::Answered(name.to_string()),
        ),
    }
}

/// The URIs of `asked`, owned, as a request borrows them.
fn uris(asked: Asked) -> Vec<String> {
    match asked {
        Asked::Open(uris) => uris.iter().map(|uri| (*uri).to_owned()).collect(),
        _ => Vec::new(),
    }
}

/// `asked` as either half's request, with its `uris` and its `parameter`.
fn request<'a, P>(asked: Asked, uris: &'a [String], parameter: Option<&'a P>) -> Request<'a, P> {
    match asked {
        Asked::Activate => Request::Activate,
        Asked::Open(_) => Request::Open(uris),
        Asked::Action(name, _) => Request::Action { name, parameter },
    }
}

/// The arguments of `body` before its platform data, and the platform
/// data's entries, each a key and its string, sorted: GLib writes a
/// dictionary in an order of its own.
fn read(body: &[Value]) -> (Vec<Value>, Vec<(String, String)>) {
    let (platform, arguments) = body.split_last().expect("a body with platform data");
    let mut entries: Vec<(String, String)> = platform
        .array()
        .expect("platform data, a{sv}")
        .entries()
        .map(|(key, value)| {
            (
                key.string().expect("a key").to_owned(),
                value
                    .variant()
                    .and_then(Value::string)
                    .expect("a string")
                    .to_owned(),
            )
        })
        .collect();
    entries.sort();
    (arguments.to_vec(), entries)
}

/// The platform data's entries a launcher sends with `token`, sorted.
fn carrying(token: Option<&str>) -> Vec<(String, String)> {
    token.map_or_else(Vec::new, |token| {
        vec![
            ("activation-token".to_owned(), token.to_owned()),
            ("desktop-startup-id".to_owned(), token.to_owned()),
        ]
    })
}

/// A half: a case asked of the played app on a bus, and what it became.
type Half = fn(&Bus, &Case) -> Became;

/// Verifies: decision 0239's launcher asks an app the same way over both
/// clients. Technique: equivalence classes of the request, the token, the
/// name and the answer, one table run against both halves. Oracle: the
/// Desktop Entry Specification's `org.freedesktop.Application`, read as
/// the played app receives each call, and the D-Bus Specification's
/// errors.
#[test]
fn both_halves_ask_alike_and_refuse_alike() {
    let bus = Bus::start("activation-halves");
    let played = Service::start(
        &bus,
        &[const { ReverseDomainName::atomos(PLAYED) }],
        |call: &Message| {
            let refused =
                call.body().ok().and_then(<[Value]>::first) == Some(&Value::from(REFUSED_ACTION));
            vec![if refused {
                refusal(call, NOT_SUPPORTED, "the played app does not do it")
            } else {
                answer(call, Vec::new())
            }]
        },
    );
    let halves: [(&str, Half); 2] = [("atomos-dbus", over_atomos_dbus), ("gio", over_gio)];
    for case in table() {
        for (half, ask) in halves {
            let before = played.calls().len();
            let became = ask(&bus, &case);
            let calls = played.calls();
            let made = &calls[before..];
            let said = format!("{half}: {:?} with {:?}", case.asked, case.token);
            match &case.outcome {
                Outcome::Called(method, arguments, token) => {
                    assert_eq!(became, Became::Done, "{said}");
                    let [call] = made else {
                        panic!("{said}: the app was made {made:?}");
                    };
                    assert_eq!(&call.member, method, "{said}");
                    assert_eq!(call.path, "/de/ts13/atomos/Played", "{said}");
                    assert_eq!(
                        call.interface.as_deref(),
                        Some("org.freedesktop.Application"),
                        "{said}"
                    );
                    assert_eq!(
                        read(&call.body),
                        (arguments.clone(), carrying(*token)),
                        "{said}"
                    );
                }
                Outcome::Refused(refused) => {
                    assert_eq!(became, Became::Refused(refused.to_string()), "{said}");
                    assert!(made.is_empty(), "{said}: the app was made {made:?}");
                }
                Outcome::Answered(name, arguments) => {
                    assert_eq!(became, Became::Answered((*name).to_owned()), "{said}");
                    match (made, arguments.is_empty()) {
                        ([], true) => {}
                        ([call], false) => assert_eq!(read(&call.body).0, *arguments, "{said}"),
                        _ => panic!("{said}: the app was made {made:?}"),
                    }
                }
            }
        }
    }
}
