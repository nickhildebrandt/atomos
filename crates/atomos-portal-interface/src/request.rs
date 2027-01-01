// SPDX-License-Identifier: Apache-2.0

//! A request (the XDG Desktop Portal specification,
//! `org.freedesktop.portal.Request`): how a portal that waits for a person
//! -- a file picked, a location allowed, a camera granted -- answers.
//!
//! **What a request is.** The portal does not keep its caller's call open:
//! it makes a request object at the path the caller's unique name and the
//! token it named in its options make ([`TOKEN`], [`crate::handle`]),
//! replies with that path at once, and answers later on it with the signal
//! `Response(u response, a{sv} results)` ([`Responded`]) to its caller
//! alone. The caller knows the path before it calls, and follows the
//! signal first: the specification's order, in which no answer is lost,
//! however soon the portal sends it ([`crate::client`]). The caller's
//! `Close` of the object ([`CLOSE`]) takes the request back, and no
//! `Response` follows.
//!
//! **The codes** ([`Response`]): 0 where the portal answers with its
//! results, 1 where the person refused -- the specification's "the user
//! cancelled the interaction", a window closed, a "Don't allow" --, and 2
//! for every other end: refused by a rule, or failed. Every asking portal
//! answers a refusal by the one rule [`Ending::response`], and every client
//! reads the code by [`Response::read`], so that a person's "no" and a
//! failure are told apart the same way everywhere (08-locationconsent's
//! clarity-r4 addendum; the coordinator's addendum of coretech-r6).

use atomos_dbus::message::Message;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::results::{self, Error, Results};

/// The interface of a request's object.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Request");

/// The path every request's object lies below.
pub const ROOT: &str = "/org/freedesktop/portal/desktop/request";

/// The option a caller names its request's token by.
pub const TOKEN: &str = "handle_token";

/// The signal a request is answered by.
pub const RESPONSE: &str = "Response";

/// The method its caller takes it back by.
pub const CLOSE: &str = "Close";

/// How a request ended, as `Response` says it to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// The portal answered, and the results say what: `0`.
    Success,
    /// The person refused: `1`.
    Cancelled,
    /// It ended in some other way -- refused by a rule, or failed: `2`.
    Other,
}

impl Response {
    /// The number the specification gives it.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Success => 0,
            Self::Cancelled => 1,
            Self::Other => 2,
        }
    }

    /// The response the number `code` says, where the specification names
    /// one.
    #[must_use]
    pub const fn read(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            1 => Some(Self::Cancelled),
            2 => Some(Self::Other),
            _ => None,
        }
    }
}

/// Why a portal ends a request without its results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The person refused: they closed the dialog, or answered no.
    Person,
    /// Anything else: a rule refused it, or what the portal waited on
    /// failed or is missing.
    Otherwise,
}

impl Ending {
    /// The response the portal answers it with: the person's refusal
    /// [`Response::Cancelled`], every other end [`Response::Other`].
    #[must_use]
    pub const fn response(self) -> Response {
        match self {
            Self::Person => Response::Cancelled,
            Self::Otherwise => Response::Other,
        }
    }
}

/// The signature of `Response`.
const SHAPE: &str = "ua{sv}";

/// A request's answer: its `Response` signal read.
#[derive(Debug, Clone, PartialEq)]
pub struct Responded {
    /// How it ended.
    pub response: Response,
    /// What the portal answered.
    pub results: Results,
}

impl Responded {
    /// The answer `signal`, a `Response`, says.
    ///
    /// # Errors
    ///
    /// Where its body is not `(ua{sv})`, its code none the specification
    /// names ([`Error::Code`]), or its results no dictionary of results
    /// ([`Results::read`]).
    pub fn read(signal: &Message) -> Result<Self, Error> {
        let [code, results] = results::shaped(signal, SHAPE)?;
        let code = results::typed(code.uint32(), signal, SHAPE)?;
        Ok(Self {
            response: Response::read(code).ok_or(Error::Code(code))?,
            results: Results::read(results)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::value::{Array, Value};

    use super::{Ending, INTERFACE, RESPONSE, Responded, Response};
    use crate::results::Error;

    /// `Response` of `body`.
    fn response(body: Vec<Value>) -> Message {
        Message::signal("/r", INTERFACE, RESPONSE)
            .and_then(|signal| signal.with_body(body))
            .expect("a signal")
    }

    /// Verifies: REQ-PERM-177. Technique: partition (each code, and the
    /// first past them). Oracle: specification -- `Request.Response`'s
    /// codes.
    #[test]
    fn the_response_codes_are_the_specification_s_and_no_other_is_read() {
        let all = [Response::Success, Response::Cancelled, Response::Other];
        assert_eq!(all.map(Response::code), [0, 1, 2]);
        assert_eq!(
            all.map(|response| Response::read(response.code())),
            all.map(Some)
        );
        assert_eq!(Response::read(3), None);
        assert_eq!(Response::read(u32::MAX), None);
    }

    /// Requirement: the person's refusal is answered 1 and every other end
    /// 2 (coretech-r6's addendum). Technique: decision table. Oracle:
    /// specification -- "the user cancelled the interaction".
    #[test]
    fn a_person_s_refusal_is_cancelled_and_every_other_end_is_other() {
        assert_eq!(Ending::Person.response(), Response::Cancelled);
        assert_eq!(Ending::Otherwise.response(), Response::Other);
    }

    /// Verifies: REQ-PERM-177. Technique: partition (an answer, a code
    /// past the specification's, another shape, results of another type).
    /// Oracle: specification -- `Response(u, a{sv})`.
    #[test]
    fn a_response_is_read_as_its_code_and_results_and_any_other_shape_refused() {
        let results = Array::variant_dictionary([("uris".to_owned(), Value::from("file:///a"))]);
        let read = Responded::read(&response(vec![
            Value::Uint32(1),
            Value::Array(results.clone()),
        ]))
        .expect("read");
        assert_eq!(read.response, Response::Cancelled);
        assert_eq!(read.results.string("uris"), Ok(Some("file:///a")));
        assert_eq!(
            Responded::read(&response(vec![Value::Uint32(7), Value::Array(results)])),
            Err(Error::Code(7))
        );
        assert_eq!(
            Responded::read(&response(vec![Value::Uint32(0)])),
            Err(Error::Signature {
                expected: "ua{sv}",
                found: "u".to_owned()
            })
        );
        let strings = Array::string_dictionary([("k".to_owned(), "v".to_owned())]);
        assert_eq!(
            Responded::read(&response(vec![Value::Uint32(0), Value::Array(strings)])),
            Err(Error::Signature {
                expected: "ua{sv}",
                found: "ua{ss}".to_owned()
            })
        );
    }
}
