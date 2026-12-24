// SPDX-License-Identifier: Apache-2.0

//! A request of the one HTTPS client's: its headers, the bounds of its own
//! that stand in for its client's, and its sending.

use std::fmt;
use std::time::Duration;

use ureq::typestate::{WithBody, WithoutBody};

use crate::{Error, Response, Step};

/// A request, made by a [`crate::Client`] for one method and address,
/// sent by [`Request::call`] or [`Request::send`].
pub struct Request {
    building: Building,
}

/// A request as the HTTP library builds it: of a method without a body --
/// `GET`, `HEAD`, `DELETE` -- or of one with -- `POST`.
enum Building {
    Bodiless(ureq::RequestBuilder<WithoutBody>),
    Bodied(ureq::RequestBuilder<WithBody>),
}

/// Neither its address nor its headers, which may carry a secret.
impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Request").finish_non_exhaustive()
    }
}

impl Request {
    /// A request of a method without a body.
    pub(crate) fn bodiless(request: ureq::RequestBuilder<WithoutBody>) -> Self {
        Self {
            building: Building::Bodiless(request),
        }
    }

    /// A request of a method with a body.
    pub(crate) fn bodied(request: ureq::RequestBuilder<WithBody>) -> Self {
        Self {
            building: Building::Bodied(request),
        }
    }

    /// The request, naming `value` as its header `name` -- in place of one
    /// the client writes, `Host` and `User-Agent` among them. A name or
    /// value that is none a header may be fails the request
    /// ([`Error::Address`]).
    #[must_use]
    pub fn header(self, name: &str, value: &str) -> Self {
        let building = match self.building {
            Building::Bodiless(request) => Building::Bodiless(request.header(name, value)),
            Building::Bodied(request) => Building::Bodied(request.header(name, value)),
        };
        Self { building }
    }

    /// The request, `step` given `within` in place of the time its client's
    /// configuration gives it.
    #[must_use]
    pub fn timeout(self, step: Step, within: Duration) -> Self {
        let building = match self.building {
            Building::Bodiless(request) => Building::Bodiless(bounded(request, step, within)),
            Building::Bodied(request) => Building::Bodied(bounded(request, step, within)),
        };
        Self { building }
    }

    /// The request answered whatever its status, a status of 400 or more
    /// a [`Response`] like any other, and following no redirect: a
    /// redirect's answer is the answer -- in place of what its client's
    /// configuration says of both.
    #[must_use]
    pub fn answered_as_it_is(self) -> Self {
        let building = match self.building {
            Building::Bodiless(request) => Building::Bodiless(as_it_is(request)),
            Building::Bodied(request) => Building::Bodied(as_it_is(request)),
        };
        Self { building }
    }

    /// The request sent with no body: its answer.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be sent or was not answered, or where
    /// its answer's status is one its client takes for no answer.
    pub fn call(self) -> Result<Response, Error> {
        match self.building {
            Building::Bodiless(request) => request.call(),
            Building::Bodied(request) => request.send_empty(),
        }
        .map(Response::new)
        .map_err(Error::of)
    }

    /// The request sent with `body`: its answer.
    ///
    /// # Errors
    ///
    /// [`Error`] as [`Request::call`].
    pub fn send(self, body: &[u8]) -> Result<Response, Error> {
        match self.building {
            Building::Bodiless(request) => request.force_send_body().send(body),
            Building::Bodied(request) => request.send(body),
        }
        .map(Response::new)
        .map_err(Error::of)
    }
}

/// `request`, `step` given `within`.
fn bounded<B>(
    request: ureq::RequestBuilder<B>,
    step: Step,
    within: Duration,
) -> ureq::RequestBuilder<B> {
    let config = request.config();
    let within = Some(within);
    match step {
        Step::Whole => config.timeout_global(within),
        Step::Resolve => config.timeout_resolve(within),
        Step::Connect => config.timeout_connect(within),
        Step::SendRequest => config.timeout_send_request(within),
        Step::SendBody => config.timeout_send_body(within),
        Step::ReceiveResponse => config.timeout_recv_response(within),
        Step::ReceiveBody => config.timeout_recv_body(within),
    }
    .build()
}

/// `request` answered whatever its status, following no redirect.
fn as_it_is<B>(request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
    request
        .config()
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
}
