// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.Location` (its description is
//! `data/de.ts13.atomos.Location.varlink`), and the one reader of what reaches
//! the service on it: [`read`], and [`called`] for a call already read.
//!
//! Every call is read into a closed, typed [`Request`], every value
//! bounded, before the service acts on it: a message is at most
//! [`LONGEST`] bytes; an application's name printable ASCII of at most
//! [`APPLICATION`] bytes, never empty; a distance at most the Earth's half
//! circumference, an interval at most a day. A parameter the method does
//! not take, one missing, or one of another type refuses the call with
//! `org.varlink.service.InvalidParameter` naming it; a method the
//! interface does not have, with `MethodNotFound`, and one of another
//! interface's with `InterfaceNotFound` -- the service interface every
//! Varlink service answers is the program's, before this; `Watch` and `Uses`
//! without `more`, with `ExpectedMore`, since each answers for as long as
//! the caller listens.

use std::str::FromStr;

use atomos_json::{Map, Value, json};
use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::{Failure, Interface};

use crate::accuracy::{Accuracy, Grant};
use crate::position::Position;
use crate::ranking::Source;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Location"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Location"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The longest message the service reads, NUL not counted.
pub const LONGEST: usize = 4 * 1024;

/// The longest application name, in bytes: a desktop file's identifier.
pub const APPLICATION: usize = 255;

/// The longest distance a session may ask to be told of, in metres.
pub const LONGEST_DISTANCE: u64 = 20_015_087;

/// The longest interval a session may ask for, in seconds.
pub const LONGEST_INTERVAL: u64 = 86_400;

/// The error a caller over the service's bounds is answered with.
pub const TOO_MANY: &str = atomos_namespace::reverse_domain!("Location", "TooMany");

/// The error a session is answered with where nothing can ever measure
/// where the machine is: the project chose no lookup service.
pub const NO_SOURCE: &str = atomos_namespace::reverse_domain!("Location", "NoSource");

/// One application's session, as `Watch` asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    /// The application, as the portal names it.
    pub application: String,
    /// What a person granted it.
    pub grant: Grant,
    /// What it asked for.
    pub accuracy: Accuracy,
    /// How far the position moves before it is told again, in metres.
    pub distance: u64,
    /// How long at least between two fixes, in seconds.
    pub interval: u64,
}

/// What a call asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A session's fixes.
    Watch(Watch),
    /// Who uses the position.
    Uses,
}

/// Why a message is no call the service takes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is no Varlink message.
    #[error("the message is no Varlink message")]
    Message(#[source] message::Error),
    /// It is a reply, where calls are answered.
    #[error("a reply came where calls are answered")]
    Reply,
    /// It is a call the service refuses.
    #[error("the call is refused: {0}")]
    Refused(Failure),
}

/// Read one message's bytes, its NUL taken off, into the call it is.
///
/// # Errors
///
/// [`Error`], as the message is no Varlink message, a reply, or a call the
/// service refuses.
pub fn read(input: &[u8]) -> Result<Request, Error> {
    match message::read(input).map_err(Error::Message)? {
        Message::Call(call) => called(&call).map_err(Error::Refused),
        Message::Reply(_) => Err(Error::Reply),
    }
}

/// What `call` asks.
///
/// # Errors
///
/// The [`Failure`] it is answered with.
pub fn called(call: &Call) -> Result<Request, Failure> {
    let Some((interface, method)) = message::split(&call.method) else {
        return Err(Failure::MethodNotFound(call.method.clone()));
    };
    let request = match (interface, method) {
        (INTERFACE, "Watch") => Request::Watch(watch(&call.parameters)?),
        (INTERFACE, "Uses") => {
            only(&call.parameters, &[])?;
            Request::Uses
        }
        (INTERFACE, _) => return Err(Failure::MethodNotFound(call.method.clone())),
        _ => return Err(Failure::InterfaceNotFound(interface.to_owned())),
    };
    if matches!(request, Request::Watch(_) | Request::Uses) && !call.more {
        return Err(Failure::ExpectedMore);
    }
    Ok(request)
}

/// Refuse a parameter none of `taken` names.
fn only(parameters: &Map<String, Value>, taken: &[&str]) -> Result<(), Failure> {
    match parameters.keys().find(|key| !taken.contains(&key.as_str())) {
        Some(key) => Err(Failure::InvalidParameter(key.clone())),
        None => Ok(()),
    }
}

/// A `Watch` call's parameters.
fn watch(parameters: &Map<String, Value>) -> Result<Watch, Failure> {
    only(
        parameters,
        &["application", "grant", "accuracy", "distance", "interval"],
    )?;
    let invalid = |name: &str| Failure::InvalidParameter(name.to_owned());
    let text = |name: &str| {
        parameters
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(name))
    };
    let word = |name: &str| -> Result<String, Failure> { text(name).map(str::to_owned) };
    let bounded = |name: &str, most: u64| {
        parameters
            .get(name)
            .and_then(Value::as_u64)
            .filter(|value| *value <= most)
            .ok_or_else(|| invalid(name))
    };
    let application = text("application")?;
    if application.is_empty()
        || application.len() > APPLICATION
        || !application.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid("application"));
    }
    Ok(Watch {
        application: application.to_owned(),
        grant: Grant::from_str(&word("grant")?).map_err(|_| invalid("grant"))?,
        accuracy: Accuracy::from_str(&word("accuracy")?).map_err(|_| invalid("accuracy"))?,
        distance: bounded("distance", LONGEST_DISTANCE)?,
        interval: bounded("interval", LONGEST_INTERVAL)?,
    })
}

/// A `Watch` reply's parameters: the position, and -- for a position not
/// coarsened alone -- where it came from and how many seconds ago it was
/// found.
#[must_use]
pub fn fix(position: &Position, origin: Option<(Source, u64)>) -> Map<String, Value> {
    let mut fix = json!({
        "latitude": position.latitude(),
        "longitude": position.longitude(),
        "radius": position.radius(),
    });
    if let (Some((source, age)), Value::Object(fields)) = (origin, &mut fix) {
        fields.insert("source".to_owned(), json!(source.word()));
        fields.insert("age".to_owned(), json!(age));
    }
    let mut parameters = Map::new();
    parameters.insert("fix".to_owned(), fix);
    parameters
}

/// A `Uses` reply's parameters: each application, its grant and what it
/// is given.
#[must_use]
pub fn uses(using: &[(String, Grant, Accuracy)]) -> Map<String, Value> {
    let mut parameters = Map::new();
    parameters.insert(
        "uses".to_owned(),
        Value::Array(
            using
                .iter()
                .map(|(application, grant, accuracy)| {
                    json!({
                        "application": application,
                        "grant": grant.word(),
                        "accuracy": accuracy.word(),
                    })
                })
                .collect(),
        ),
    );
    parameters
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;

    use super::{
        APPLICATION, DESCRIPTION, Error, INTERFACE, Request, Watch, called, fix, read, uses,
    };
    use crate::accuracy::{Accuracy, Grant};
    use crate::position::Position;
    use crate::ranking::Source;

    fn call(method: &str, parameters: Value, more: bool) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        Call {
            method: method.to_owned(),
            parameters,
            more,
            ..Call::default()
        }
    }

    fn watching(parameters: Value) -> Result<Request, Failure> {
        called(&call("de.ts13.atomos.Location.Watch", parameters, true))
    }

    fn session() -> Value {
        json!({
            "application": "org.chromium.Chromium",
            "grant": "approximate",
            "accuracy": "exact",
            "distance": 0,
            "interval": 30,
        })
    }

    #[test]
    fn a_watch_is_read_whole_and_bounded() {
        assert_eq!(
            watching(session()),
            Ok(Request::Watch(Watch {
                application: "org.chromium.Chromium".to_owned(),
                grant: Grant::Approximate,
                accuracy: Accuracy::Exact,
                distance: 0,
                interval: 30,
            }))
        );
        let with = |name: &str, value: Value| {
            let mut parameters = session();
            parameters[name] = value;
            watching(parameters)
        };
        for (name, value) in [
            ("application", json!("")),
            ("application", json!("a b")),
            ("application", json!("x".repeat(APPLICATION + 1))),
            ("application", json!(7)),
            ("grant", json!("total")),
            ("grant", json!(1)),
            ("accuracy", json!("neighborhood")),
            ("distance", json!(-1)),
            ("distance", json!(20_015_088)),
            ("interval", json!(86_401)),
            ("interval", json!("30")),
        ] {
            assert_eq!(
                with(name, value.clone()),
                Err(Failure::InvalidParameter(name.to_owned())),
                "{name} {value}"
            );
        }
        let mut extra = session();
        extra["altitude"] = json!(true);
        assert_eq!(
            watching(extra),
            Err(Failure::InvalidParameter("altitude".to_owned()))
        );
        let mut missing = session();
        missing
            .as_object_mut()
            .expect("an object")
            .remove("interval");
        assert_eq!(
            watching(missing),
            Err(Failure::InvalidParameter("interval".to_owned()))
        );
    }

    #[test]
    fn a_stream_is_asked_with_more_and_nothing_else_is_answered() {
        assert_eq!(
            called(&call("de.ts13.atomos.Location.Watch", session(), false)),
            Err(Failure::ExpectedMore)
        );
        assert_eq!(
            called(&call("de.ts13.atomos.Location.Uses", json!({}), false)),
            Err(Failure::ExpectedMore)
        );
        assert_eq!(
            called(&call("de.ts13.atomos.Location.Uses", json!({}), true)),
            Ok(Request::Uses)
        );
        assert_eq!(
            called(&call(
                "de.ts13.atomos.Location.Uses",
                json!({ "all": true }),
                true
            )),
            Err(Failure::InvalidParameter("all".to_owned()))
        );
        assert_eq!(
            called(&call("de.ts13.atomos.Location.Set", json!({}), true)),
            Err(Failure::MethodNotFound(
                "de.ts13.atomos.Location.Set".to_owned()
            ))
        );
        assert_eq!(
            called(&call("org.freedesktop.GeoClue2.Start", json!({}), true)),
            Err(Failure::InterfaceNotFound(
                "org.freedesktop.GeoClue2".to_owned()
            ))
        );
        assert_eq!(
            called(&call("nonsense", json!({}), true)),
            Err(Failure::MethodNotFound("nonsense".to_owned()))
        );
        assert_eq!(
            called(&call("org.varlink.service.GetInfo", json!({}), false)),
            Err(Failure::InterfaceNotFound("org.varlink.service".to_owned()))
        );
    }

    #[test]
    fn bytes_are_read_into_their_call_or_refused() {
        let watch = call("de.ts13.atomos.Location.Uses", json!({}), true);
        assert_eq!(read(&watch.json()).ok(), Some(Request::Uses));
        assert!(matches!(read(b"{"), Err(Error::Message(_))));
        assert!(matches!(read(br#"{"parameters":{}}"#), Err(Error::Reply)));
        assert!(matches!(
            read(br#"{"method":"de.ts13.atomos.Location.Uses"}"#),
            Err(Error::Refused(Failure::ExpectedMore))
        ));
        assert_eq!(
            Error::Reply.to_string(),
            "a reply came where calls are answered"
        );
        assert_eq!(
            Error::Refused(Failure::ExpectedMore).to_string(),
            "the call is refused: org.varlink.service.ExpectedMore"
        );
        assert!(
            atomos_error::said(&read(b"{").expect_err("refused"))
                .starts_with("the message is no Varlink message: ")
        );
    }

    #[test]
    fn replies_say_a_fix_and_the_uses() {
        let position = Position::new(52.52, 13.405, 2_000.0).expect("a place");
        assert_eq!(
            Value::Object(fix(&position, Some((Source::Address, 3)))),
            json!({ "fix": {
                "latitude": 52.52, "longitude": 13.405, "radius": 2000.0,
                "source": "address", "age": 3,
            }})
        );
        // A coarsened position says neither where it came from nor when.
        assert_eq!(
            Value::Object(fix(&position, None)),
            json!({ "fix": { "latitude": 52.52, "longitude": 13.405, "radius": 2000.0 }})
        );
        assert_eq!(
            Value::Object(uses(&[(
                "org.gnome.Maps".to_owned(),
                Grant::Precise,
                Accuracy::Exact
            )])),
            json!({ "uses": [
                { "application": "org.gnome.Maps", "grant": "precise", "accuracy": "exact" }
            ]})
        );
        assert_eq!(Value::Object(uses(&[])), json!({ "uses": [] }));
    }

    #[test]
    fn the_description_is_the_interface_s() {
        assert!(DESCRIPTION.contains(&format!("interface {INTERFACE}\n")));
        for member in [
            "method Watch(",
            "method Uses()",
            "error TooMany ()",
            "error NoSource ()",
            "type Fix (",
        ] {
            assert!(DESCRIPTION.contains(member), "{member}");
        }
        // The sources it names are the ranking's, and no other.
        let words: Vec<&str> = [Source::Wireless, Source::Address]
            .into_iter()
            .map(Source::word)
            .collect();
        assert!(
            DESCRIPTION.contains(&format!("type Source ({})\n", words.join(", "))),
            "{DESCRIPTION}"
        );
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name, its errors and its socket. Oracle: specification, decision
    /// 0319's names.
    #[test]
    fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(super::DEFINITION.name(), "de.ts13.atomos.Location");
        assert_eq!(INTERFACE, "de.ts13.atomos.Location");
        assert_eq!(
            crate::program::SOCKET,
            "/run/atomos-location/de.ts13.atomos.Location"
        );
        assert_eq!(super::TOO_MANY, "de.ts13.atomos.Location.TooMany");
        assert_eq!(super::NO_SOURCE, "de.ts13.atomos.Location.NoSource");
    }
}
