// SPDX-License-Identifier: Apache-2.0

//! The half over atomos's own synchronous client of the bus (`atomos-dbus`,
//! decision 0150), which links no GLib: a request asked of the application
//! that owns its name on the bus at an address its caller names. The half
//! every build has, and the one that stays when GIO's leaves with GLib
//! (D-20261226-2224).
//!
//! The library reads no environment: a program names the bus it asks on --
//! the session bus its `DBUS_SESSION_BUS_ADDRESS` names, say -- and the
//! call waits for its answer no longer than it is given.

use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{self, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};

use crate::{ACTIVATION_TOKEN, INTERFACE, Refused, Request, STARTUP_ID, carried, object_path};

/// Why a request was not done.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Refused before any bus was reached ([`crate::refused`]).
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The call could not be made of what it was given.
    #[error("the call of {method} could not be made")]
    Message {
        /// The method.
        method: &'static str,
        /// Why not.
        #[source]
        source: message::Error,
    },
    /// An argument of the call could not be made: an action's parameter of
    /// a type its array refuses.
    #[error("an argument of {method} could not be made")]
    Value {
        /// The method.
        method: &'static str,
        /// Why not.
        #[source]
        source: value::Error,
    },
    /// The bus was not reached, or did not take the connection.
    #[error("the bus at {address} was not reached")]
    Unreached {
        /// Its address, as given.
        address: String,
        /// Why not.
        #[source]
        source: connection::Error,
    },
    /// The call was refused -- by the application, or by the bus for it --
    /// or not answered in time.
    #[error("{bus_name} did not do {method}")]
    Unanswered {
        /// The application's name.
        bus_name: String,
        /// The method.
        method: &'static str,
        /// Why not: [`connection::Error::Refused`] names the error the
        /// answer is.
        #[source]
        source: connection::Error,
    },
    /// The answer carried a body, where the method answers none.
    #[error("{bus_name} answered {method} with a body, where the method answers none")]
    Body {
        /// The application's name.
        bus_name: String,
        /// The method.
        method: &'static str,
    },
}

impl Error {
    /// The name of the error the answer was, where the application or the
    /// bus refused the call: `org.freedesktop.DBus.Error.ServiceUnknown`
    /// for a name nobody owns that the bus does not start.
    #[must_use]
    pub fn refusal(&self) -> Option<&str> {
        match self {
            Self::Unanswered {
                source: connection::Error::Refused { name, .. },
                ..
            } => Some(name),
            _ => None,
        }
    }
}

/// The platform data a launcher sends, `a{sv}`: the activation token under
/// both [`ACTIVATION_TOKEN`] and [`STARTUP_ID`], as strings, and empty for
/// none.
fn platform_data(token: Option<&str>) -> Value {
    Value::Array(Array::variant_dictionary(
        carried(token).into_iter().flat_map(|token| {
            [ACTIVATION_TOKEN, STARTUP_ID].map(|key| (key.to_owned(), Value::from(token)))
        }),
    ))
}

/// The call of `request` with `token` to the application owning
/// `bus_name`: [`INTERFACE`]'s method at the name's [`object_path`].
fn call(
    bus_name: &str,
    request: Request<'_, Value>,
    token: Option<&str>,
) -> Result<Message, Error> {
    let method = request.method();
    let array = |element: Type, items: Vec<Value>| {
        Array::new(element, items)
            .map(Value::Array)
            .map_err(|source| Error::Value { method, source })
    };
    let body = match request {
        Request::Activate => vec![platform_data(token)],
        Request::Open(uris) => vec![
            array(
                Type::String,
                uris.iter().map(|uri| Value::from(uri.as_str())).collect(),
            )?,
            platform_data(token),
        ],
        Request::Action { name, parameter } => vec![
            Value::from(name),
            array(
                Type::Variant,
                parameter
                    .map(|parameter| Value::Variant(Box::new(parameter.clone())))
                    .into_iter()
                    .collect(),
            )?,
            platform_data(token),
        ],
    };
    Message::method_call(&object_path(bus_name), method)
        .and_then(|call| call.with_interface(INTERFACE))
        .and_then(|call| call.with_destination(bus_name))
        .and_then(|call| call.with_body(body))
        .map_err(|source| Error::Message { method, source })
}

/// Asks the application owning `bus_name` on the bus at `address` for
/// `request` with `token`, as a launcher asks it: [`INTERFACE`]'s method at
/// [`object_path`] of `bus_name`, the connection made, greeted and the
/// answer come within `within` in all, and no body expected. The
/// bus starts an application that does not run yet, as its service file
/// says, before it hands it the call.
///
/// # Errors
///
/// [`Error::Refused`] before any bus is reached, as [`crate::refused`]
/// refuses; [`Error::Unreached`] where the bus is not; [`Error::Unanswered`]
/// where the call is refused -- its error named ([`Error::refusal`]) -- or
/// not answered within `within`; [`Error::Body`] for an answer with a
/// body.
pub fn ask(
    address: &str,
    bus_name: &str,
    request: Request<'_, Value>,
    token: Option<&str>,
    within: Duration,
) -> Result<(), Error> {
    crate::refused(bus_name, request)?;
    let made = call(bus_name, request, token)?;
    let began = Instant::now();
    let mut bus = Connection::open(address, within).map_err(|source| Error::Unreached {
        address: address.to_owned(),
        source,
    })?;
    let method = request.method();
    let left = within.saturating_sub(began.elapsed());
    let answer = bus.call(&made, left).map_err(|source| Error::Unanswered {
        bus_name: bus_name.to_owned(),
        method,
        source,
    })?;
    if answer.body().is_ok_and(<[Value]>::is_empty) {
        Ok(())
    } else {
        Err(Error::Body {
            bus_name: bus_name.to_owned(),
            method,
        })
    }
}
