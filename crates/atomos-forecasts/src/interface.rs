// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.Forecasts` (its description is
//! `data/de.ts13.atomos.Forecasts.varlink`): the one reader of what reaches the
//! service on it, [`read`] -- and [`called`] for a call already read --
//! and the writer of its replies.
//!
//! Every call is read into a closed, typed [`Request`] before the service
//! acts on it: a message is at most [`LONGEST`] bytes; `Forecast` and
//! `Held` take a `latitude` and a `longitude`, numbers of degrees on the
//! Earth, and nothing else, and a call is turned into its cell at once --
//! the position itself goes no further. A parameter the method does not
//! take, one missing, of another type or beyond the Earth refuses the call
//! with `org.varlink.service.InvalidParameter` naming it; a method the
//! interface does not have, with `MethodNotFound`; one of another
//! interface's, with `InterfaceNotFound` -- the service interface every
//! Varlink service answers is the program's, before this.

use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call, Message, Reply};
use atomos_varlink::service::{Failure, Interface};

use crate::cell::{Cell, Outside};
use crate::forecast::Forecast;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Forecasts"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Forecasts"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// Where the service listens: its socket unit's `ListenStream=`, which
/// every person's apps may connect to.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-forecasts", "Forecasts");

/// The longest message the service reads, NUL not counted: a call is some
/// hundred bytes.
pub const LONGEST: usize = 4 * 1024;

/// The error a call for a cell with nothing held is answered with.
pub const NOT_HELD: &str = atomos_namespace::reverse_domain!("Forecasts", "NotHeld");

/// The error a call is answered with where nothing is held and nothing
/// could be fetched.
pub const UNAVAILABLE: &str = atomos_namespace::reverse_domain!("Forecasts", "Unavailable");

/// The error a caller over the service's bounds is answered with.
pub const TOO_MANY: &str = atomos_namespace::reverse_domain!("Forecasts", "TooMany");

/// What a call asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// The forecast of the cell, fetched where the one held expired.
    Forecast(Cell),
    /// The forecast held for the cell, never fetched.
    Held(Cell),
}

/// Why no forecast could be had, as the interface's `Cause` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The network failed, or MET answered with a failure of its own.
    Network,
    /// MET throttled the machine (429).
    Throttled,
    /// MET refused the machine (403).
    Refused,
    /// MET's answer was no forecast.
    Malformed,
    /// The service could not read or keep its own state, which its limits
    /// are kept in: it asks MET nothing until it can.
    State,
}

impl Cause {
    /// The word the interface writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Throttled => "throttled",
            Self::Refused => "refused",
            Self::Malformed => "malformed",
            Self::State => "state",
        }
    }
}

/// Why a message is no call the service takes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is longer than [`LONGEST`].
    #[error("the message is longer than the {LONGEST} bytes read")]
    TooLong,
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
/// [`Error`], as the message is too long, no Varlink message, a reply, or
/// a call the service refuses.
pub fn read(input: &[u8]) -> Result<Request, Error> {
    if input.len() > LONGEST {
        return Err(Error::TooLong);
    }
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
    match (interface, method) {
        (INTERFACE, "Forecast") => Ok(Request::Forecast(cell(&call.parameters)?)),
        (INTERFACE, "Held") => Ok(Request::Held(cell(&call.parameters)?)),
        (INTERFACE, _) => Err(Failure::MethodNotFound(call.method.clone())),
        _ => Err(Failure::InterfaceNotFound(interface.to_owned())),
    }
}

/// The cell of the position `parameters` give.
fn cell(parameters: &Map<String, Value>) -> Result<Cell, Failure> {
    if let Some(key) = parameters
        .keys()
        .find(|key| !["latitude", "longitude"].contains(&key.as_str()))
    {
        return Err(Failure::InvalidParameter(key.clone()));
    }
    let degrees = |name: &str| {
        parameters
            .get(name)
            .and_then(Value::as_f64)
            .ok_or_else(|| Failure::InvalidParameter(name.to_owned()))
    };
    Cell::of(degrees("latitude")?, degrees("longitude")?)
        .map_err(|outside: Outside| Failure::InvalidParameter(outside.word().to_owned()))
}

/// The reply that gives `forecast`.
#[must_use]
pub fn forecast(forecast: &Forecast) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("forecast".to_owned(), forecast.json());
    Reply::new(parameters)
}

/// The reply that says nothing is held for the cell.
#[must_use]
pub fn not_held() -> Reply {
    Reply::failed(NOT_HELD, Map::new())
}

/// The reply that says nothing is held and nothing could be fetched, for
/// `cause`.
#[must_use]
pub fn unavailable(cause: Cause) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("cause".to_owned(), Value::from(cause.word()));
    Reply::failed(UNAVAILABLE, parameters)
}

/// The reply that says the service holds no more connections, or fetches
/// no more cells this hour.
#[must_use]
pub fn too_many() -> Reply {
    Reply::failed(TOO_MANY, Map::new())
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::{Call, Message};
    use atomos_varlink::service::Failure;

    use super::{
        Cause, DESCRIPTION, Error, INTERFACE, LONGEST, Request, called, forecast, not_held, read,
        too_many, unavailable,
    };
    use crate::cell::Cell;
    use crate::forecast::Forecast;

    fn call(method: &str, parameters: Value) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        Call::new(method, parameters)
    }

    fn oslo() -> Cell {
        Cell::of(59.913_868, 10.752_245).expect("a cell")
    }

    #[test]
    fn a_call_is_read_into_its_method_and_cell() {
        let position = json!({ "latitude": 59.913_868, "longitude": 10.752_245 });
        assert_eq!(
            called(&call("de.ts13.atomos.Forecasts.Forecast", position.clone())),
            Ok(Request::Forecast(oslo()))
        );
        assert_eq!(
            called(&call("de.ts13.atomos.Forecasts.Held", position)),
            Ok(Request::Held(oslo()))
        );
        // A whole number of degrees is a number of degrees.
        assert_eq!(
            called(&call(
                "de.ts13.atomos.Forecasts.Held",
                json!({ "latitude": 0, "longitude": 0 })
            )),
            Ok(Request::Held(Cell::of(0.0, 0.0).expect("a cell")))
        );
    }

    #[test]
    fn a_parameter_missing_extra_mistyped_or_beyond_the_earth_is_named() {
        for (parameters, named) in [
            (json!({ "latitude": 1.0 }), "longitude"),
            (json!({ "longitude": 1.0 }), "latitude"),
            (json!({ "latitude": "1", "longitude": 1.0 }), "latitude"),
            (
                json!({ "latitude": 1.0, "longitude": 1.0, "accuracy": 5 }),
                "accuracy",
            ),
            (json!({ "latitude": 91.0, "longitude": 1.0 }), "latitude"),
            (json!({ "latitude": 1.0, "longitude": -181.0 }), "longitude"),
            (json!({ "latitude": 1e300, "longitude": 1.0 }), "latitude"),
        ] {
            assert_eq!(
                called(&call(
                    "de.ts13.atomos.Forecasts.Forecast",
                    parameters.clone()
                )),
                Err(Failure::InvalidParameter(named.to_owned())),
                "{parameters}"
            );
        }
    }

    #[test]
    fn another_method_or_interface_is_not_found() {
        assert_eq!(
            called(&call("de.ts13.atomos.Forecasts.Fetch", json!({}))),
            Err(Failure::MethodNotFound(
                "de.ts13.atomos.Forecasts.Fetch".to_owned()
            ))
        );
        assert_eq!(
            called(&call("de.ts13.atomos.Location.Watch", json!({}))),
            Err(Failure::InterfaceNotFound(
                "de.ts13.atomos.Location".to_owned()
            ))
        );
        assert_eq!(
            called(&call("nonsense", json!({}))),
            Err(Failure::MethodNotFound("nonsense".to_owned()))
        );
    }

    #[test]
    fn bytes_are_read_into_their_call_or_refused() {
        let asked = call(
            "de.ts13.atomos.Forecasts.Held",
            json!({ "latitude": 59.91, "longitude": 10.75 }),
        );
        assert_eq!(read(&asked.json()).ok(), Some(Request::Held(oslo())));
        assert!(matches!(read(b"{"), Err(Error::Message(_))));
        assert!(matches!(read(br#"{"parameters":{}}"#), Err(Error::Reply)));
        assert!(matches!(
            read(&vec![b' '; LONGEST + 1]),
            Err(Error::TooLong)
        ));
        assert_eq!(
            Error::TooLong.to_string(),
            "the message is longer than the 4096 bytes read"
        );
        assert_eq!(
            Error::Reply.to_string(),
            "a reply came where calls are answered"
        );
        assert_eq!(
            atomos_error::said(
                &read(br#"{"method":"de.ts13.atomos.Forecasts.Held"}"#).expect_err("refused")
            ),
            "the call is refused: org.varlink.service.InvalidParameter (latitude)"
        );
        assert!(
            atomos_error::said(&read(b"{").expect_err("refused"))
                .starts_with("the message is no Varlink message: ")
        );
    }

    #[test]
    fn each_reply_reads_back_as_the_interface_says_it() {
        let held = Forecast {
            latitude: 59.92,
            longitude: 10.76,
            ..Forecast::default()
        };
        let reply = forecast(&held);
        assert_eq!(reply.error, None);
        assert_eq!(reply.parameters["forecast"], held.json());
        for (reply, error, parameters) in [
            (not_held(), "de.ts13.atomos.Forecasts.NotHeld", json!({})),
            (too_many(), "de.ts13.atomos.Forecasts.TooMany", json!({})),
            (
                unavailable(Cause::Network),
                "de.ts13.atomos.Forecasts.Unavailable",
                json!({ "cause": "network" }),
            ),
        ] {
            let Ok(Message::Reply(read)) = atomos_varlink::message::read(&reply.json()) else {
                panic!("a reply");
            };
            assert_eq!(read.error.as_deref(), Some(error));
            assert_eq!(Value::Object(read.parameters), parameters);
        }
        for (cause, word) in [
            (Cause::Network, "network"),
            (Cause::Throttled, "throttled"),
            (Cause::Refused, "refused"),
            (Cause::Malformed, "malformed"),
            (Cause::State, "state"),
        ] {
            assert_eq!(cause.word(), word);
            assert!(DESCRIPTION.contains(word), "{word}");
        }
    }

    #[test]
    fn the_description_is_the_interface_s() {
        assert!(DESCRIPTION.contains(&format!("interface {INTERFACE}\n")));
        for member in [
            "type CellForecast (",
            "method Forecast(latitude: float, longitude: float) -> (forecast: CellForecast)",
            "method Held(latitude: float, longitude: float) -> (forecast: CellForecast)",
            "error NotHeld ()",
            "error Unavailable (cause: Cause)",
            "error TooMany ()",
            "type Cause (network, throttled, refused, malformed, state)",
        ] {
            assert!(DESCRIPTION.contains(member), "{member}");
        }
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name, its errors and its socket. Oracle: specification, decision
    /// 0319's names.
    #[test]
    fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(super::DEFINITION.name(), "de.ts13.atomos.Forecasts");
        assert_eq!(INTERFACE, "de.ts13.atomos.Forecasts");
        assert_eq!(
            super::SOCKET,
            "/run/atomos-forecasts/de.ts13.atomos.Forecasts"
        );
        assert_eq!(super::NOT_HELD, "de.ts13.atomos.Forecasts.NotHeld");
        assert_eq!(super::UNAVAILABLE, "de.ts13.atomos.Forecasts.Unavailable");
        assert_eq!(super::TOO_MANY, "de.ts13.atomos.Forecasts.TooMany");
    }
}
