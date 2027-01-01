// SPDX-License-Identifier: Apache-2.0

//! A call of `de.ts13.atomos.Forecasts`: its method ([`Method`]) and the
//! position it asks for ([`Position`]), written ([`call`]) and read
//! ([`read`]).
//!
//! Both methods take a `latitude` and a `longitude`, numbers of degrees,
//! and nothing else. A parameter the method does not take, one missing or
//! of another type refuses the call with `org.varlink.service.
//! InvalidParameter` naming it; a method the interface does not have, with
//! `MethodNotFound`; one of another interface's, with `InterfaceNotFound`.
//! Whether the position is one on the Earth is the service's to judge, as
//! it turns the position into its cell.

use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call};
use atomos_varlink::service::Failure;

use crate::INTERFACE;

/// What a call asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// The forecast of the position's cell, fetched where the one held has
    /// expired.
    Forecast,
    /// The forecast held for the position's cell, never fetched: what a
    /// search asks.
    Held,
}

impl Method {
    /// The method's name in the interface.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Forecast => "Forecast",
            Self::Held => "Held",
        }
    }
}

/// The position a call asks for, in degrees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Position {
    /// Degrees north.
    pub latitude: f64,
    /// Degrees east.
    pub longitude: f64,
}

/// The call of `method` for `at`.
#[must_use]
pub fn call(method: Method, at: Position) -> Call {
    let mut parameters = Map::new();
    parameters.insert("latitude".to_owned(), Value::from(at.latitude));
    parameters.insert("longitude".to_owned(), Value::from(at.longitude));
    Call::new(&format!("{INTERFACE}.{}", method.word()), parameters)
}

/// What `call` asks: its method and its position.
///
/// # Errors
///
/// The [`Failure`] the call is answered with.
pub fn read(call: &Call) -> Result<(Method, Position), Failure> {
    let Some((interface, name)) = message::split(&call.method) else {
        return Err(Failure::MethodNotFound(call.method.clone()));
    };
    if interface != INTERFACE {
        return Err(Failure::InterfaceNotFound(interface.to_owned()));
    }
    let method = [Method::Forecast, Method::Held]
        .into_iter()
        .find(|method| method.word() == name)
        .ok_or_else(|| Failure::MethodNotFound(call.method.clone()))?;
    Ok((method, position(&call.parameters)?))
}

/// The position `parameters` give.
fn position(parameters: &Map<String, Value>) -> Result<Position, Failure> {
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
    Ok(Position {
        latitude: degrees("latitude")?,
        longitude: degrees("longitude")?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_testkit::floats;
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;
    use proptest::prelude::*;

    use super::{Method, Position, call, read};
    use crate::DEFINITION;

    fn asked(method: &str, parameters: Value) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        Call::new(method, parameters)
    }

    /// Technique: example, each method. Oracle: specification, the
    /// interface's description: `Forecast` and `Held` of a latitude and a
    /// longitude.
    #[test]
    fn a_call_written_reads_back_as_its_method_and_position() {
        let description = DEFINITION.description();
        let oslo = Position {
            latitude: 59.913_868,
            longitude: 10.752_245,
        };
        for method in [Method::Forecast, Method::Held] {
            assert!(
                description.contains(&format!(
                    "method {}(latitude: float, longitude: float)",
                    method.word()
                )),
                "{method:?}"
            );
            let written = call(method, oslo);
            assert_eq!(
                written.method,
                format!("de.ts13.atomos.Forecasts.{}", method.word())
            );
            assert_eq!(read(&written), Ok((method, oslo)));
        }
        // A whole number of degrees is a number of degrees.
        assert_eq!(
            read(&asked(
                "de.ts13.atomos.Forecasts.Held",
                json!({ "latitude": 0, "longitude": 0 })
            )),
            Ok((
                Method::Held,
                Position {
                    latitude: 0.0,
                    longitude: 0.0
                }
            ))
        );
    }

    /// Technique: partition, a parameter missing, extra and mistyped.
    /// Oracle: specification, Varlink's `InvalidParameter` naming it.
    #[test]
    fn a_parameter_missing_extra_or_mistyped_is_named() {
        for (parameters, named) in [
            (json!({ "latitude": 1.0 }), "longitude"),
            (json!({ "longitude": 1.0 }), "latitude"),
            (json!({ "latitude": "1", "longitude": 1.0 }), "latitude"),
            (
                json!({ "latitude": 1.0, "longitude": 1.0, "accuracy": 5 }),
                "accuracy",
            ),
        ] {
            assert_eq!(
                read(&asked(
                    "de.ts13.atomos.Forecasts.Forecast",
                    parameters.clone()
                )),
                Err(Failure::InvalidParameter(named.to_owned())),
                "{parameters}"
            );
        }
    }

    /// Technique: partition, another method, another interface and no
    /// interface. Oracle: specification, Varlink's errors for them.
    #[test]
    fn another_method_or_interface_is_not_found() {
        assert_eq!(
            read(&asked("de.ts13.atomos.Forecasts.Fetch", json!({}))),
            Err(Failure::MethodNotFound(
                "de.ts13.atomos.Forecasts.Fetch".to_owned()
            ))
        );
        assert_eq!(
            read(&asked("de.ts13.atomos.Location.Watch", json!({}))),
            Err(Failure::InterfaceNotFound(
                "de.ts13.atomos.Location".to_owned()
            ))
        );
        assert_eq!(
            read(&asked("nonsense", json!({}))),
            Err(Failure::MethodNotFound("nonsense".to_owned()))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property, any finite position of either method.
        /// Oracle: round trip, the call written reads back as itself.
        #[test]
        fn any_call_written_reads_back_as_itself(
            held in any::<bool>(),
            latitude in floats::within(-90.0_f64..=90.0),
            longitude in floats::within(-180.0_f64..=180.0),
        ) {
            let method = if held { Method::Held } else { Method::Forecast };
            let at = Position { latitude, longitude };
            prop_assert_eq!(read(&call(method, at)), Ok((method, at)));
        }
    }
}
