// SPDX-License-Identifier: Apache-2.0

//! A reply of `de.ts13.atomos.Forecasts`: the forecast of the cell asked
//! for, `{"forecast": {...}}` ([`forecast()`], read by [`read`]), or one of
//! the interface's three errors ([`Refusal`], read by [`refusal`]) --
//! written by the service and read by the Weather, by this one
//! definition.
//!
//! A reply is read as strictly as the interface types it: a parameter the
//! reply does not declare is refused, not read past -- the service and the
//! Weather are built from one tree and shipped in one image, so an unknown
//! field is a mismatch between them, which is said ([`crate::forecast`]).

use atomos_json::{Map, Value};
use atomos_varlink::message::Reply;

use crate::forecast::{self, Error, Forecast, invalid, object, only};
use crate::{INTERFACE, NOT_HELD, TOO_MANY, UNAVAILABLE};

/// Why no forecast could be had, as the interface's `Cause` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// Every cause, in the order the interface lists them.
pub const CAUSES: [Cause; 5] = [
    Cause::Network,
    Cause::Throttled,
    Cause::Refused,
    Cause::Malformed,
    Cause::State,
];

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

impl std::fmt::Display for Cause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Network => "the network failed",
            Self::Throttled => "MET Norway throttles the machine for a while",
            Self::Refused => "MET Norway refuses the machine for a while",
            Self::Malformed => "MET Norway's answer was no forecast",
            Self::State => "the forecast service could not read or keep its own state",
        })
    }
}

/// An error of the interface's: why the service answers no forecast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// `NotHeld`: no forecast is held for the cell, which a search asks
    /// for alone.
    NotHeld,
    /// `Unavailable`: none is held, and none could be fetched.
    Unavailable(Cause),
    /// `TooMany`: the service serves or fetches as many as it holds.
    TooMany,
}

impl Refusal {
    /// The error's name.
    #[must_use]
    pub fn error(self) -> &'static str {
        match self {
            Self::NotHeld => NOT_HELD,
            Self::Unavailable(_) => UNAVAILABLE,
            Self::TooMany => TOO_MANY,
        }
    }

    /// The reply that says it.
    #[must_use]
    pub fn reply(self) -> Reply {
        let mut parameters = Map::new();
        if let Self::Unavailable(cause) = self {
            parameters.insert("cause".to_owned(), Value::from(cause.word()));
        }
        Reply::failed(self.error(), parameters)
    }
}

/// The reply that gives `forecast`.
#[must_use]
pub fn forecast(forecast: &Forecast) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("forecast".to_owned(), forecast.json());
    Reply::new(parameters)
}

/// The parameters of a reply that gives a forecast read: `{"forecast":
/// {...}}`, the interface's `CellForecast`.
///
/// # Errors
///
/// [`Error::Invalid`], naming the field and what is wrong with it.
pub fn read(parameters: &Value) -> Result<Forecast, Error> {
    let fields = object(parameters, "parameters")?;
    only(fields, &["forecast"], "parameters")?;
    let value = forecast::field(fields, "forecast", "parameters")?;
    forecast::from_value(value, "forecast")
}

/// The refusal an error reply says: its name, `de.ts13.atomos.Forecasts.
/// <error>`, and its parameters -- none where the name is no error of the
/// interface's, such as one of Varlink's own.
///
/// # Errors
///
/// [`Error::Invalid`], where the parameters are not the error's.
pub fn refusal(error: &str, parameters: &Value) -> Result<Option<Refusal>, Error> {
    let fields = object(parameters, "parameters")?;
    let name = error
        .strip_prefix(INTERFACE)
        .and_then(|rest| rest.strip_prefix('.'));
    let refusal = match name {
        Some("NotHeld") => Refusal::NotHeld,
        Some("TooMany") => Refusal::TooMany,
        Some("Unavailable") => {
            let word = forecast::field(fields, "cause", "parameters")?;
            let cause = CAUSES
                .into_iter()
                .find(|cause| word.as_str() == Some(cause.word()))
                .ok_or_else(|| invalid("parameters.cause", "is no cause of the interface"))?;
            Refusal::Unavailable(cause)
        }
        _ => return Ok(None),
    };
    let declared: &[&str] = match refusal {
        Refusal::Unavailable(_) => &["cause"],
        Refusal::NotHeld | Refusal::TooMany => &[],
    };
    only(fields, declared, "parameters")?;
    Ok(Some(refusal))
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::Message;
    use proptest::prelude::*;

    use super::{CAUSES, Cause, Refusal, forecast, read, refusal};
    use crate::DEFINITION;
    use crate::forecast::tests::sample;

    /// What `parameters` are refused with, said.
    fn refused(parameters: &Value) -> String {
        atomos_error::said(&read(parameters).expect_err("refused"))
    }

    /// Technique: example, a forecast of every field. Oracle: round trip,
    /// the reply the service writes is the forecast the Weather reads.
    #[test]
    fn a_forecast_s_reply_reads_back_as_the_forecast() {
        let written = forecast(&sample());
        assert_eq!(written.error, None);
        assert_eq!(written.parameters["forecast"], sample().json());
        assert_eq!(
            read(&Value::Object(written.parameters)).expect("a forecast"),
            sample()
        );
    }

    /// Technique: partition, a reply's parameters that are no object, lack
    /// the forecast, or hold another. Oracle: specification, the
    /// interface's reply `(forecast: CellForecast)`.
    #[test]
    fn a_reply_that_is_not_the_interface_s_is_refused_by_where_it_is() {
        let forecast = sample().json();
        for (parameters, said) in [
            (json!([]), "parameters is no object"),
            (json!({}), "parameters.forecast is missing"),
            (
                json!({ "forecast": forecast, "more": 1 }),
                "parameters.more is no field of the interface",
            ),
            (json!({ "forecast": 1 }), "forecast is no object"),
        ] {
            assert_eq!(refused(&parameters), said, "{parameters}");
        }
    }

    /// Technique: partition, each refusal. Oracle: specification, the
    /// interface's errors and their parameters, written and read back.
    #[test]
    fn each_refusal_written_reads_back_as_itself() {
        let description = DEFINITION.description();
        let mut refusals = vec![Refusal::NotHeld, Refusal::TooMany];
        refusals.extend(CAUSES.map(Refusal::Unavailable));
        for written in refusals {
            let reply = written.reply();
            let Ok(Message::Reply(read)) = atomos_varlink::message::read(&reply.json()) else {
                panic!("a reply");
            };
            let error = read.error.expect("an error");
            assert_eq!(error, written.error());
            let name = error.rsplit_once('.').expect("a member").1;
            assert!(description.contains(&format!("error {name} (")), "{name}");
            assert_eq!(
                refusal(&error, &Value::Object(read.parameters)).expect("read"),
                Some(written)
            );
        }
        assert_eq!(
            Refusal::Unavailable(Cause::Network).reply().parameters["cause"],
            "network"
        );
    }

    /// Technique: partition, a name of another interface's, a cause the
    /// interface has not, a parameter no error declares and parameters that
    /// are no object. Oracle: specification, the interface's errors.
    #[test]
    fn an_error_not_the_interface_s_is_none_and_wrong_parameters_refused() {
        assert_eq!(
            refusal(
                "org.varlink.service.InvalidParameter",
                &json!({ "parameter": "x" })
            )
            .expect("read"),
            None
        );
        assert_eq!(
            refusal("de.ts13.atomos.Forecasts.Gone", &json!({})).expect("read"),
            None
        );
        for (name, parameters, said) in [
            (
                "de.ts13.atomos.Forecasts.Unavailable",
                json!({ "cause": "rain" }),
                "parameters.cause is no cause of the interface",
            ),
            (
                "de.ts13.atomos.Forecasts.Unavailable",
                json!({ "cause": 1 }),
                "parameters.cause is no cause of the interface",
            ),
            (
                "de.ts13.atomos.Forecasts.Unavailable",
                json!({}),
                "parameters.cause is missing",
            ),
            (
                "de.ts13.atomos.Forecasts.Unavailable",
                json!({ "cause": "state", "since": 1 }),
                "parameters.since is no field of the interface",
            ),
            (
                "de.ts13.atomos.Forecasts.NotHeld",
                json!({ "cause": "state" }),
                "parameters.cause is no field of the interface",
            ),
            (
                "de.ts13.atomos.Forecasts.TooMany",
                json!(null),
                "parameters is no object",
            ),
        ] {
            assert_eq!(
                atomos_error::said(&refusal(name, &parameters).expect_err("refused")),
                said,
                "{name} {parameters}"
            );
        }
    }

    /// Technique: partition, each cause. Oracle: specification, the
    /// interface's `Cause` and what each says.
    #[test]
    fn each_cause_is_the_interface_s_word_and_says_what_happened() {
        for (cause, word, said) in [
            (Cause::Network, "network", "the network failed"),
            (
                Cause::Throttled,
                "throttled",
                "MET Norway throttles the machine for a while",
            ),
            (
                Cause::Refused,
                "refused",
                "MET Norway refuses the machine for a while",
            ),
            (
                Cause::Malformed,
                "malformed",
                "MET Norway's answer was no forecast",
            ),
            (
                Cause::State,
                "state",
                "the forecast service could not read or keep its own state",
            ),
        ] {
            assert_eq!(cause.word(), word);
            assert_eq!(cause.to_string(), said);
        }
        let description = DEFINITION.description();
        assert!(description.contains(&format!(
            "type Cause ({})",
            CAUSES.map(Cause::word).join(", ")
        )));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property, any error name and any parameters.
        /// Oracle: robustness, a refusal, none or an error, never a panic.
        #[test]
        fn any_error_reply_is_read_or_refused_and_never_a_panic(
            name in "[A-Za-z.]{0,40}",
            cause in ".{0,12}",
        ) {
            let parameters = json!({ "cause": cause });
            let _ = refusal(&name, &parameters);
            let _ = refusal(&format!("de.ts13.atomos.Forecasts.{name}"), &parameters);
            let _ = read(&json!({ "forecast": { "latitude": name } }));
        }
    }
}
