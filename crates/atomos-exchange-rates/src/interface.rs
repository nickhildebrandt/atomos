// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.ExchangeRates` (its description is
//! `data/de.ts13.atomos.ExchangeRates.varlink`): the one reader of the
//! calls that reach the answerer, [`called`], and the writer of its
//! replies.
//!
//! A call is read into a closed [`Request`] before anything is done for
//! it: `Rates` takes no parameter, and a call that gives one is refused
//! with `org.varlink.service.InvalidParameter` naming it; a method the
//! interface does not have, with `MethodNotFound`; one of another
//! interface's, with `InterfaceNotFound` -- the service interface every
//! Varlink service answers is the answerer's, before this.

use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call, Reply};
use atomos_varlink::service::{Failure, Interface};

use crate::rates::Rates;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("ExchangeRates"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("ExchangeRates"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Where the answerer listens: its socket unit's `ListenStream=`, which
/// every person's apps may connect to.
pub const SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-exchange-rates", "ExchangeRates");

/// The longest message the answerer reads, NUL not counted: a call is
/// some fifty bytes, and `GetInterfaceDescription` some eighty.
pub const LONGEST: usize = 1024;

/// The error a call is answered with where no rates are held.
pub const NOT_HELD: &str = atomos_namespace::reverse_domain!("ExchangeRates", "NotHeld");

/// What a call asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// The rates held.
    Rates,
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
        (INTERFACE, "Rates") => match call.parameters.keys().next() {
            Some(parameter) => Err(Failure::InvalidParameter(parameter.clone())),
            None => Ok(Request::Rates),
        },
        (INTERFACE, _) => Err(Failure::MethodNotFound(call.method.clone())),
        _ => Err(Failure::InterfaceNotFound(interface.to_owned())),
    }
}

/// The reply that gives `rates`, `newest` where they are the newest the
/// ECB has published.
#[must_use]
pub fn rates(rates: &Rates, newest: bool) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("date".to_owned(), Value::from(rates.date.to_string()));
    parameters.insert("newest".to_owned(), Value::from(newest));
    let given: Map<String, Value> = rates
        .rates
        .iter()
        .map(|(currency, rate)| (currency.to_string(), Value::from(rate.to_string())))
        .collect();
    parameters.insert("rates".to_owned(), Value::Object(given));
    Reply::new(parameters)
}

/// The reply that says no rates are held.
#[must_use]
pub fn not_held() -> Reply {
    Reply::failed(NOT_HELD, Map::new())
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;
    use jiff::civil::date;

    use super::{DEFINITION, INTERFACE, NOT_HELD, Request, SOCKET, called, not_held, rates};
    use crate::rates::{Currency, Rate, Rates};

    fn call(method: &str, parameters: Value) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        Call::new(method, parameters)
    }

    /// Verifies: REQ-RATES-10. Technique: partition, the one method, a
    /// parameter it does not take, a method the interface does not have, a
    /// method of another interface and a name of no interface. Oracle:
    /// specification, the interface's description and the Varlink
    /// specification's errors.
    #[test]
    fn a_call_is_read_into_the_one_method_or_refused_by_the_service_interface() {
        assert_eq!(
            called(&call("de.ts13.atomos.ExchangeRates.Rates", json!({}))),
            Ok(Request::Rates)
        );
        assert_eq!(
            called(&call(
                "de.ts13.atomos.ExchangeRates.Rates",
                json!({ "currency": "USD" })
            )),
            Err(Failure::InvalidParameter("currency".to_owned()))
        );
        assert_eq!(
            called(&call("de.ts13.atomos.ExchangeRates.Fetch", json!({}))),
            Err(Failure::MethodNotFound(
                "de.ts13.atomos.ExchangeRates.Fetch".to_owned()
            ))
        );
        assert_eq!(
            called(&call("org.example.Other.Rates", json!({}))),
            Err(Failure::InterfaceNotFound("org.example.Other".to_owned()))
        );
        assert_eq!(
            called(&call("Rates", json!({}))),
            Err(Failure::MethodNotFound("Rates".to_owned()))
        );
    }

    /// Verifies: REQ-RATES-9. Technique: scenario, a day's rates written.
    /// Oracle: specification, the method's description: the date, whether
    /// they are the newest, each rate a decimal as written.
    #[test]
    fn the_rates_are_answered_with_their_day_and_each_decimal_as_written() {
        let held = Rates {
            date: date(2026, 12, 24),
            rates: vec![
                (
                    Currency::of("USD").expect("a currency"),
                    Rate::of("1.0695").expect("a rate"),
                ),
                (
                    Currency::of("SEK").expect("a currency"),
                    Rate::of("11.2380").expect("a rate"),
                ),
            ],
        };
        let reply = rates(&held, false);
        assert_eq!(reply.error, None);
        assert_eq!(
            Value::Object(reply.parameters),
            json!({
                "date": "2026-12-24",
                "newest": false,
                "rates": { "USD": "1.0695", "SEK": "11.2380" },
            })
        );
        assert_eq!(rates(&held, true).parameters["newest"], json!(true));
        let none = not_held();
        assert_eq!(none.error.as_deref(), Some(NOT_HELD));
        assert_eq!(NOT_HELD, "de.ts13.atomos.ExchangeRates.NotHeld");
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: scenario, the interface's
    /// names. Oracle: specification, decision 0319's names and sockets.
    #[test]
    fn the_interface_and_its_socket_are_named_within_atomos_s_namespace() {
        assert_eq!(INTERFACE, "de.ts13.atomos.ExchangeRates");
        assert_eq!(
            SOCKET,
            "/run/atomos-exchange-rates/de.ts13.atomos.ExchangeRates"
        );
        assert!(
            DEFINITION
                .description()
                .contains("method Rates() -> (date: string, newest: bool, rates: [string]string)")
        );
    }
}
