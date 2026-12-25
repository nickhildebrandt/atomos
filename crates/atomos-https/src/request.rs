// SPDX-License-Identifier: Apache-2.0

//! A request of the one HTTPS client's: its headers, the bounds of its own
//! that stand in for its client's, and its sending.

use std::fmt;
use std::io::Read;
use std::time::Duration;

use ureq::http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use ureq::typestate::{WithBody, WithoutBody};

use crate::{Error, Response, Step, Unframed};

/// A request, made by a [`crate::Client`] for one method and address,
/// sent by [`Request::call`], [`Request::send`] or [`Request::stream`].
pub struct Request {
    building: Building,
    /// Whether an answer of a status of 400 or more is an error: its
    /// client's [`crate::Configuration::status_as_error`], unless the
    /// request is answered as it is.
    status_as_error: bool,
    /// Whether it is a `HEAD`, whose answer has no body whatever its
    /// framing fields say.
    head: bool,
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
    /// A request of a method without a body, a status of 400 or more an
    /// error where `status_as_error` says so.
    pub(crate) fn bodiless(
        request: ureq::RequestBuilder<WithoutBody>,
        status_as_error: bool,
    ) -> Self {
        Self {
            building: Building::Bodiless(request),
            status_as_error,
            head: false,
        }
    }

    /// The request a `HEAD`: its answer's framing fields describe the body
    /// a `GET` would have had, and frame none (RFC 9110 section 9.3.2).
    pub(crate) fn of_head(self) -> Self {
        Self { head: true, ..self }
    }

    /// A request of a method with a body, a status of 400 or more an error
    /// where `status_as_error` says so.
    pub(crate) fn bodied(request: ureq::RequestBuilder<WithBody>, status_as_error: bool) -> Self {
        Self {
            building: Building::Bodied(request),
            status_as_error,
            head: false,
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
        Self { building, ..self }
    }

    /// The request, `step` given `within` in place of the time its client's
    /// configuration gives it.
    #[must_use]
    pub fn timeout(self, step: Step, within: Duration) -> Self {
        let building = match self.building {
            Building::Bodiless(request) => Building::Bodiless(bounded(request, step, within)),
            Building::Bodied(request) => Building::Bodied(bounded(request, step, within)),
        };
        Self { building, ..self }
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
        Self {
            building,
            status_as_error: false,
            ..self
        }
    }

    /// The request sent with no body: its answer.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be sent or was not answered, where its
    /// answer's body is framed in more than one way or in none the client
    /// reads ([`Error::Unframed`]), or where its answer's status is one its
    /// client takes for no answer.
    pub fn call(self) -> Result<Response, Error> {
        let asked = match self.building {
            Building::Bodiless(request) => request.call(),
            Building::Bodied(request) => request.send_empty(),
        };
        answered(asked, self.status_as_error, self.head)
    }

    /// The request sent with `body`: its answer.
    ///
    /// # Errors
    ///
    /// [`Error`] as [`Request::call`].
    pub fn send(self, body: &[u8]) -> Result<Response, Error> {
        let asked = match self.building {
            Building::Bodiless(request) => request.force_send_body().send(body),
            Building::Bodied(request) => request.send(body),
        };
        answered(asked, self.status_as_error, self.head)
    }

    /// The request sent with `body` copied into it as it is read, never
    /// held whole -- in chunks (RFC 9112 section 7.1), as a document a
    /// printer is sent goes: its answer.
    ///
    /// # Errors
    ///
    /// [`Error`] as [`Request::call`]; one of reading `body` as the
    /// system's error it read with ([`Error::Io`]).
    pub fn stream(self, body: &mut dyn Read) -> Result<Response, Error> {
        let asked = match self.building {
            Building::Bodiless(request) => request
                .force_send_body()
                .send(ureq::SendBody::from_reader(body)),
            Building::Bodied(request) => request.send(ureq::SendBody::from_reader(body)),
        };
        answered(asked, self.status_as_error, self.head)
    }
}

/// What the HTTP library was `asked`, as the request's answer: refused
/// where it has a body -- it answers no `HEAD`, as `head` says, and its
/// status is none of 1xx, 204 and 304 (RFC 9112 section 6.3, rule 1) --
/// framed in more than one way or in none the client reads, before a byte
/// of it is read, never kept for the next request: its connection closed
/// with it, or, over a device's link, the link drained by its framing or
/// reset ([`crate::framing`]); and then an error where `status_as_error`
/// says its status is one.
fn answered(
    asked: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    status_as_error: bool,
    head: bool,
) -> Result<Response, Error> {
    let answer = asked.map_err(Error::of)?;
    let status = answer.status().as_u16();
    let bodiless = head || (100..200).contains(&status) || matches!(status, 204 | 304);
    if !bodiless {
        framed(&answer).map_err(Error::Unframed)?;
    }
    if status_as_error && status >= 400 {
        return Err(Error::Status(status));
    }
    Ok(Response::new(answer))
}

/// Whether `answer`'s body is framed one way alone (RFC 9112 section 6.3):
/// not by both `Transfer-Encoding` and `Content-Length`, and by a
/// `Transfer-Encoding` only where it is one field that names `chunked`
/// alone, in HTTP/1.1 -- the one coding atomos reads, and the one reading
/// of it the HTTP library shares, which takes its first field alone and
/// `chunked` wherever that names it. Two lengths that differ, or one that
/// is no number, the HTTP library refuses itself ([`Error::of`]). The field
/// is read as its list, its empty elements passed over (RFC 9110 section
/// 5.6.1.2).
fn framed(answer: &ureq::http::Response<ureq::Body>) -> Result<(), Unframed> {
    let headers = answer.headers();
    if headers.contains_key(CONTENT_LENGTH) && headers.contains_key(TRANSFER_ENCODING) {
        return Err(Unframed::Both);
    }
    let mut fields = headers.get_all(TRANSFER_ENCODING).iter();
    let Some(field) = fields.next() else {
        return Ok(());
    };
    let mut codings = field
        .as_bytes()
        .split(|&byte| byte == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|coding| !coding.is_empty());
    let chunked_alone = codings
        .next()
        .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"))
        && codings.next().is_none();
    if chunked_alone && fields.next().is_none() && answer.version() == ureq::http::Version::HTTP_11
    {
        Ok(())
    } else {
        Err(Unframed::Coding)
    }
}

/// `request`, `step` given `within`.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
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

/// `request` following no redirect: its status, whatever it is, is
/// judged by [`Request`] alone.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn as_it_is<B>(request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
    request.config().max_redirects(0).build()
}
