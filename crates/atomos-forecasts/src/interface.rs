// SPDX-License-Identifier: Apache-2.0

//! A call of `de.ts13.atomos.Forecasts` read into what the service does:
//! [`read`] -- and [`called`] for a call already read -- the one reader of
//! what reaches the service on it.
//!
//! Every call is read into a closed, typed [`Request`] before the service
//! acts on it: a message is at most [`LONGEST`] bytes; the interface's
//! reader of a call (`atomos_forecasts_interface::call`) takes its method
//! and its position, and the position is turned into its cell at once --
//! the position itself goes no further. A position beyond the Earth
//! refuses the call with `org.varlink.service.InvalidParameter` naming the
//! degree that is; the service interface every Varlink service answers is
//! the program's, before this.

use atomos_forecasts_interface::call::{self, Method};
use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::Failure;

use crate::cell::{Cell, Outside};

/// The longest message the service reads, NUL not counted: a call is some
/// hundred bytes.
pub const LONGEST: usize = 4 * 1024;

/// What a call asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// The forecast of the cell, fetched where the one held expired.
    Forecast(Cell),
    /// The forecast held for the cell, never fetched.
    Held(Cell),
}

atomos_error::error! {
    /// Why a message is no call the service takes.
    #[derive(Debug)]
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
    let (method, at) = call::read(call)?;
    let asked = Cell::of(at.latitude, at.longitude)
        .map_err(|outside: Outside| Failure::InvalidParameter(outside.word().to_owned()))?;
    Ok(match method {
        Method::Forecast => Request::Forecast(asked),
        Method::Held => Request::Held(asked),
    })
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;

    use super::{Error, LONGEST, Request, called, read};
    use crate::cell::Cell;

    fn call(method: &str, parameters: Value) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        Call::new(method, parameters)
    }

    fn oslo() -> Cell {
        Cell::of(59.913_868, 10.752_245).expect("a cell")
    }

    /// Technique: example, each method. Oracle: specification, the
    /// interface's methods, each asking for the position's cell.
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
    }

    /// Technique: partition, a position beyond the Earth by either degree
    /// and a call the interface's reader refuses. Oracle: specification,
    /// `InvalidParameter` naming the parameter.
    #[test]
    fn a_position_beyond_the_earth_or_a_call_of_no_position_is_named() {
        for (parameters, named) in [
            (json!({ "latitude": 91.0, "longitude": 1.0 }), "latitude"),
            (json!({ "latitude": 1.0, "longitude": -181.0 }), "longitude"),
            (json!({ "latitude": 1e300, "longitude": 1.0 }), "latitude"),
            (json!({ "latitude": 1.0 }), "longitude"),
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

    /// Technique: partition, a call, no JSON, a reply and too many bytes.
    /// Oracle: specification, what the service reads and what it refuses.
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
}
