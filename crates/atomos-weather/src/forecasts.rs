// SPDX-License-Identifier: GPL-3.0-or-later

//! The forecast service's client: `de.ts13.atomos.Forecasts`, asked over
//! Varlink at the socket its unit listens on (decision 0206 points 2 and 5;
//! `crates/atomos-forecasts/data/de.ts13.atomos.Forecasts.varlink`). The app
//! reaches no network: every forecast it shows is the service's.
//!
//! A call is made off the main thread ([`asked`], R12.1, R12.4) and every
//! wait of it is bounded by its method's deadline -- the send and the
//! reply together, never each on its own -- so that a service that does
//! not answer is said, never waited for without end (F11). Its result is
//! matched three ways (R12.2): the forecast, the error, and a reader that
//! panicked, which is an error too. The caller cancels a call that no
//! longer matters by aborting the task's handle (R12.3): the thread's call
//! ends by its deadline, and its answer is dropped.
//!
//! `Held` is what the search provider asks, never `Forecast`: a search
//! never makes the service fetch (F7).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_json::{Map, Value};
use atomos_places::Coordinates;
use atomos_varlink::client::Client;
use atomos_varlink::connection;
use atomos_varlink::message::{Call, Reply};
use atomos_weather_model::forecast::{self, Forecast};

/// Where the service listens: the socket its unit names
/// (`crates/atomos-forecasts/data/atomos-forecasts.socket`).
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-forecasts", "Forecasts");

/// The interface the service serves.
pub const INTERFACE: &str = forecast::INTERFACE;

/// The longest reply read: a forecast of ten days of MET's steps is about
/// 60 KiB, and a reply longer than this is no forecast of the service's.
pub const REPLY_LIMIT: usize = 1 << 20;

/// What the service is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// The forecast of the place's cell, fetched where the one held has
    /// expired.
    Forecast,
    /// The forecast held for the place's cell, never fetched.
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

    /// How long a call of it is waited for at most, its send and its reply
    /// together: a fetch from MET Norway behind `Forecast`, which the
    /// service bounds itself, and an answer from the service's cache
    /// behind `Held`, which a search waits for while a person types.
    ///
    /// `Held` may find the service stopped -- it ends after a minute idle
    /// -- and wait for its start: measured on 2026-12-21 on the build
    /// machine under load (load average about 30), the release service
    /// answered `Held` 3 to 11 ms after the connection that started it
    /// under `systemd-socket-activate`, and a unit with the service's
    /// sandbox took 35 to 190 ms from `systemd-run` to its end. Half a
    /// second covers both with room.
    #[must_use]
    pub fn deadline(self) -> Duration {
        match self {
            Self::Forecast => Duration::from_secs(20),
            Self::Held => Duration::from_millis(500),
        }
    }
}

/// Why no forecast came.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The service's socket could not be connected to: no service runs.
    #[error("the forecast service at {path} could not be reached")]
    Unreachable {
        /// The socket.
        path: PathBuf,
        /// Why.
        #[source]
        source: connection::Error,
    },
    /// The call was not answered, or its answer could not be read.
    #[error("the forecast service did not answer {method}")]
    Unanswered {
        /// The method called.
        method: &'static str,
        /// Why.
        #[source]
        source: connection::Error,
    },
    /// The service answered no forecast: one of its interface's errors,
    /// or an answer the engine does not read as one.
    #[error("the forecast service answered no forecast")]
    Answered(#[source] forecast::Error),
    /// The thread that asked ended by a panic.
    #[error("the call of the forecast service ended by a panic")]
    Panicked,
}

/// The service: the socket it listens on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The socket.
    path: PathBuf,
}

impl Service {
    /// The machine's service, at [`SOCKET`].
    #[must_use]
    pub fn system() -> Self {
        Self::at(Path::new(SOCKET))
    }

    /// A service at `path`: a test's own.
    #[must_use]
    pub fn at(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
        }
    }

    /// The forecast `method` answers for the cell `at` falls in, waited for
    /// until `deadline` at most. Blocks: called off the main thread.
    ///
    /// # Errors
    ///
    /// [`Error`]: the service unreachable or silent, its errors, and an
    /// answer that is no forecast.
    pub fn ask(
        &self,
        method: Method,
        at: Coordinates,
        deadline: Instant,
    ) -> Result<Forecast, Error> {
        let mut client =
            Client::connect(&self.path, REPLY_LIMIT).map_err(|source| Error::Unreachable {
                path: self.path.clone(),
                source,
            })?;
        let unanswered = |source| Error::Unanswered {
            method: method.word(),
            source,
        };
        let left = || deadline.saturating_duration_since(Instant::now());
        client
            .send(&call(method, at), Vec::new(), left())
            .map_err(unanswered)?;
        let answer = client.receive(left()).map_err(unanswered)?;
        forecast_of(answer.reply)
    }
}

/// The call of `method` for `at`.
#[must_use]
pub fn call(method: Method, at: Coordinates) -> Call {
    let mut parameters = Map::new();
    parameters.insert("latitude".to_owned(), Value::from(at.latitude));
    parameters.insert("longitude".to_owned(), Value::from(at.longitude));
    Call::new(&format!("{INTERFACE}.{}", method.word()), parameters)
}

/// The forecast a reply holds, or the error it names, as the engine reads
/// either.
///
/// # Errors
///
/// [`Error::Answered`], for the interface's errors and an answer that is
/// no forecast.
pub fn forecast_of(reply: Reply) -> Result<Forecast, Error> {
    let parameters = Value::Object(reply.parameters);
    match reply.error {
        None => forecast::read(&parameters).map_err(Error::Answered),
        Some(error) => Err(Error::Answered(forecast::failed(&error, &parameters))),
    }
}

/// Asks `service` with `method` for the cell `at` falls in, on a thread of
/// GIO's pool, within the method's deadline; the forecast, or why none
/// came.
///
/// # Errors
///
/// [`Error`], as [`Service::ask`] and [`answered`] say it.
pub async fn asked(service: Service, method: Method, at: Coordinates) -> Result<Forecast, Error> {
    let deadline = Instant::now() + method.deadline();
    answered(gio::spawn_blocking(move || service.ask(method, at, deadline)).await)
}

/// A call's result from GIO's pool, its panic an error (R12.2).
///
/// # Errors
///
/// The call's [`Error`], and [`Error::Panicked`] where it panicked.
pub fn answered(
    result: Result<Result<Forecast, Error>, Box<dyn std::any::Any + Send>>,
) -> Result<Forecast, Error> {
    match result {
        Ok(Ok(forecast)) => Ok(forecast),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(Error::Panicked),
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Method, answered};

    #[test]
    fn a_panic_of_the_asking_thread_is_an_error() {
        let result = answered(Err(Box::new("the reader panicked")));
        assert!(matches!(result, Err(Error::Panicked)), "{result:?}");
    }

    #[test]
    fn a_search_waits_less_than_a_fetch() {
        assert!(Method::Held.deadline() < Method::Forecast.deadline());
        assert_eq!(Method::Held.word(), "Held");
    }
}
