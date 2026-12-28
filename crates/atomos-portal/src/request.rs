// SPDX-License-Identifier: Apache-2.0

//! The request objects of the portals that wait for a person (the XDG
//! Desktop Portal specification, `org.freedesktop.portal.Request`): the
//! one module through which every asking portal answers.
//!
//! **What a request is.** A portal whose answer waits for a person -- a
//! file picked, a location allowed, a screen chosen -- does not keep its
//! caller's call open: it makes a request object, returns its path at once
//! and answers later on it, with the signal `Response(u response, a{sv}
//! results)` ([`Response`]). The caller names the path's last element in
//! its options (`handle_token`, [`TOKEN`]), so that it follows the signal
//! before it calls; the path and the token's grammar are [`crate::handle`]'s.
//!
//! **What the module does, and what the asking portal does.** An asking
//! portal [`Requests::open`]s a request for its caller with a value of its
//! own -- what it waits for -- and replies with the path: the request lives
//! before the path is returned, by construction. When the person has
//! answered, the portal [`Requests::respond`]s, which ends the request and
//! gives back the signal to send, to the caller's unique name alone.
//! Every call of a request's object the call reader read
//! ([`crate::call::Call::Request`]) the portal hands to
//! [`crate::handle::Objects::answer`]: `Close` from the caller ends the
//! request and gives the portal its value back to end what it waited for,
//! and no `Response` follows (the specification); from any other connection
//! the object is not there. When a caller leaves the bus,
//! [`crate::handle::Objects::departed`] ends every request it held. The
//! requests are one half of the one [`crate::handle::Objects`] a program
//! holds, and made nowhere else.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use atomos_dbus::message::{self, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::call::RequestMethod;
use crate::caller::Caller;
use crate::handle::{self, Answered, Error, Handles};

/// The interface of a request's object.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Request");

/// The path every request's object lies below.
pub const ROOT: &str = "/org/freedesktop/portal/desktop/request";

/// The option a caller names its request's token by.
pub const TOKEN: &str = "handle_token";

/// What introspection of a request's object answers.
pub const INTROSPECTION: &str = include_str!("../data/introspection/request.xml");

/// How a request ended, as `Response` says it to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// The person answered, and the results say what: `0`.
    Success,
    /// The person cancelled: `1`.
    Cancelled,
    /// It ended in some other way -- refused, or failed: `2`.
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
}

/// The live requests, each with the value of the asking portal's that
/// waits on it.
#[derive(Debug)]
pub struct Requests<P> {
    handles: Handles<P>,
}

impl<P> Requests<P> {
    /// No requests: made only by [`crate::handle::Objects`], the one of each a
    /// portal holds.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            handles: Handles::new(ROOT),
        }
    }

    /// A request of `caller`'s, its token from the call's `options` (an
    /// `a{sv}`), waited on with `purpose`: its path, at which it lives
    /// before this returns.
    ///
    /// # Errors
    ///
    /// [`handle::token`]'s for the option, and [`Error::Unnamed`],
    /// [`Error::Limit`] and [`Error::Live`]; each answered as
    /// [`Error::refusal`] names.
    pub fn open(
        &mut self,
        caller: Caller,
        options: &Array,
        purpose: P,
    ) -> Result<ObjectPath, Error> {
        let token = handle::token(options, TOKEN)?;
        self.handles.open(caller, token, purpose)
    }

    /// The request at `path` ended as `response` with `results`: the
    /// signal `Response` to its caller alone, and the portal's value --
    /// none where it lives no more, closed or its caller gone, when no
    /// signal is to be sent.
    ///
    /// # Errors
    ///
    /// Where the signal cannot be written -- a result nested deeper than a
    /// message holds --, which ends nothing.
    pub fn respond(
        &mut self,
        path: &str,
        response: Response,
        results: Vec<(String, Value)>,
    ) -> Result<Option<(Message, P)>, message::Error> {
        let Some(owner) = self.handles.owner(path) else {
            return Ok(None);
        };
        let results = Value::Array(Array::variant_dictionary(results));
        let signal = Message::signal(path, INTERFACE, "Response")
            .and_then(|signal| signal.with_destination(&owner.name))
            .and_then(|signal| signal.with_body(vec![response.code().into(), results]))?;
        // Written once here, so that a signal that cannot be sent ends
        // nothing: its caller would wait for it for ever.
        signal.encode(NonZeroU32::MIN)?;
        Ok(self
            .handles
            .remove(path)
            .map(|(_, purpose)| (signal, purpose)))
    }

    /// The answer to `call`, read as `method`, on the request's object at
    /// `path`:
    /// the object is there only for the connection that made it, and its
    /// `Close` ends it.
    ///
    /// # Errors
    ///
    /// Where the answer makes no message: `call` is no method call.
    pub(crate) fn answer(
        &mut self,
        call: &Message,
        path: &str,
        method: RequestMethod,
    ) -> Result<Answered<P>, message::Error> {
        let sender = call.sender().map_or("", |sender| &**sender);
        if !self.handles.is_held_by(path, sender) {
            return Answered::absent(call, path);
        }
        match method {
            RequestMethod::Introspect => Answered::returned(call, vec![INTROSPECTION.into()]),
            RequestMethod::Close => {
                let mut answered = Answered::returned(call, Vec::new())?;
                answered.ended = self.handles.remove(path).map(|(_, purpose)| purpose);
                Ok(answered)
            }
        }
    }

    /// Every request of the connection `name`, which left the bus, ended:
    /// the portal's values, in the order of their paths.
    pub(crate) fn depart(&mut self, name: &str) -> Vec<P> {
        self.handles.depart(name)
    }

    /// The unique names of the connections that hold a request: whom the
    /// portal asks the bus about where it may have missed a departure.
    #[must_use]
    pub(crate) fn owners(&self) -> BTreeSet<String> {
        self.handles.owners()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::specified::{INVALID_ARGS, UNKNOWN_OBJECT};
    use atomos_dbus::value::{Array, Value};
    use atomos_peer::unit::Principal;

    use super::{INTERFACE, INTROSPECTION, ROOT, Requests, Response, TOKEN};
    use crate::call::{self, Call, RequestMethod};
    use crate::caller::Caller;
    use crate::handle::Error;

    /// The host's caller on the connection `name`.
    fn host(name: &str) -> Caller {
        Caller {
            name: name.to_owned(),
            app: Principal::Host,
        }
    }

    /// Options naming the token `token`.
    fn token(token: &str) -> Array {
        Array::variant_dictionary([(TOKEN.to_owned(), token.into())])
    }

    /// The call of `method` on the request's object at `path`, as it comes
    /// from `sender`, read.
    fn asked(sender: &str, path: &str, member: &str) -> (Message, Call) {
        let call = Message::method_call(path, member)
            .and_then(|call| call.with_sender(sender))
            .expect("a call");
        let call =
            Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read back");
        let read = call::read(&call);
        (call, read)
    }

    /// The answer of `requests` to `member` on `path` from `sender`.
    fn answer(
        requests: &mut Requests<&'static str>,
        sender: &str,
        path: &str,
        member: &str,
    ) -> (Message, Option<&'static str>) {
        let (call, read) = asked(sender, path, member);
        let Call::Request(at, method) = read else {
            panic!("a request's call, not {read:?}")
        };
        let answered = requests.answer(&call, &at, method).expect("answered");
        (answered.reply, answered.ended)
    }

    #[test]
    fn the_response_codes_are_the_specification_s() {
        assert_eq!(
            [Response::Success, Response::Cancelled, Response::Other].map(Response::code),
            [0, 1, 2]
        );
    }

    #[test]
    fn an_opened_request_lives_at_its_token_s_path_until_it_responds_to_its_caller_alone() {
        let mut requests = Requests::new();
        let path = requests
            .open(host(":1.7"), &token("gtk1"), "pick")
            .expect("opened");
        assert_eq!(&*path, "/org/freedesktop/portal/desktop/request/1_7/gtk1");
        assert_eq!(requests.owners().into_iter().collect::<Vec<_>>(), [":1.7"]);
        let results = vec![("uris".to_owned(), Value::from("file:///a"))];
        let (signal, purpose) = requests
            .respond(&path, Response::Success, results)
            .expect("a signal")
            .expect("it lived");
        assert_eq!(purpose, "pick");
        assert_eq!(signal.kind(), Kind::Signal);
        assert_eq!(
            signal.path().map(ToString::to_string),
            Some(path.to_string())
        );
        assert_eq!(
            signal.interface().map(ToString::to_string).as_deref(),
            Some(INTERFACE.word())
        );
        assert_eq!(
            signal.member().map(ToString::to_string).as_deref(),
            Some("Response")
        );
        assert_eq!(
            signal.destination().map(ToString::to_string).as_deref(),
            Some(":1.7")
        );
        let body = signal.body().expect("a body");
        assert_eq!(body[0], Value::Uint32(0));
        let Value::Array(results) = &body[1] else {
            panic!("results, not {body:?}")
        };
        assert_eq!(
            results.entry("uris"),
            Some(&Value::Variant(Box::new("file:///a".into())))
        );
        // Responded once: it lives no more, and responds no more.
        assert!(requests.owners().is_empty());
        assert!(
            requests
                .respond(&path, Response::Other, Vec::new())
                .expect("nothing to make")
                .is_none()
        );
    }

    #[test]
    fn a_token_that_breaks_its_grammar_opens_no_request() {
        let mut requests = Requests::new();
        for (options, error) in [
            (token(""), Error::Empty),
            (token("a-b"), Error::Character('-')),
            (
                Array::variant_dictionary([(TOKEN.to_owned(), Value::Uint32(7))]),
                Error::Kind {
                    key: TOKEN.to_owned(),
                    found: "u".to_owned(),
                },
            ),
        ] {
            assert_eq!(
                requests.open(host(":1.7"), &options, ()),
                Err(error.clone())
            );
            assert_eq!(error.refusal(), INVALID_ARGS);
        }
        assert!(requests.owners().is_empty());
    }

    #[test]
    fn its_caller_closes_it_and_no_response_follows() {
        let mut requests = Requests::new();
        let path = requests
            .open(host(":1.7"), &token("t9"), "pick")
            .expect("opened");
        let (reply, ended) = answer(&mut requests, ":1.7", &path, "Introspect");
        assert_eq!(reply.kind(), Kind::MethodReturn);
        assert_eq!(reply.body().expect("a body"), [Value::from(INTROSPECTION)]);
        assert_eq!(ended, None);
        let (reply, ended) = answer(&mut requests, ":1.7", &path, "Close");
        assert_eq!(reply.kind(), Kind::MethodReturn);
        assert_eq!(
            reply.destination().map(ToString::to_string).as_deref(),
            Some(":1.7")
        );
        assert_eq!(ended, Some("pick"));
        assert!(
            requests
                .respond(&path, Response::Success, Vec::new())
                .expect("nothing to make")
                .is_none()
        );
        // Closed, it is not there for its caller either.
        let (reply, ended) = answer(&mut requests, ":1.7", &path, "Close");
        assert_eq!(
            reply.error_name().map(ToString::to_string).as_deref(),
            Some(UNKNOWN_OBJECT.word())
        );
        assert_eq!(ended, None);
    }

    #[test]
    fn another_connection_finds_no_object_at_a_caller_s_request() {
        let mut requests = Requests::new();
        let path = requests
            .open(host(":1.7"), &token("t9"), "pick")
            .expect("opened");
        for member in ["Close", "Introspect"] {
            let (reply, ended) = answer(&mut requests, ":1.8", &path, member);
            assert_eq!(
                reply.error_name().map(ToString::to_string).as_deref(),
                Some(UNKNOWN_OBJECT.word())
            );
            assert_eq!(
                reply.error_text(),
                Some(format!("there is no object at {path}").as_str())
            );
            assert_eq!(ended, None);
        }
        // The same answer as for a path where nothing lives.
        let (reply, _) = answer(&mut requests, ":1.8", &format!("{ROOT}/1_8/t9"), "Close");
        assert_eq!(
            reply.error_name().map(ToString::to_string).as_deref(),
            Some(UNKNOWN_OBJECT.word())
        );
        // The caller's request is still there, and responds.
        assert!(
            requests
                .respond(&path, Response::Cancelled, Vec::new())
                .expect("a signal")
                .is_some()
        );
    }

    #[test]
    fn a_departed_caller_s_requests_end_and_respond_no_more() {
        let mut requests = Requests::new();
        let first = requests
            .open(host(":1.7"), &token("a"), "a")
            .expect("opened");
        requests
            .open(host(":1.7"), &token("b"), "b")
            .expect("opened");
        let kept = requests
            .open(host(":1.8"), &token("a"), "c")
            .expect("opened");
        assert_eq!(requests.depart(":1.7"), ["a", "b"]);
        assert!(
            requests
                .respond(&first, Response::Success, Vec::new())
                .expect("nothing to make")
                .is_none()
        );
        assert_eq!(requests.owners().into_iter().collect::<Vec<_>>(), [":1.8"]);
        assert!(
            requests
                .respond(&kept, Response::Success, Vec::new())
                .expect("a signal")
                .is_some()
        );
    }

    #[test]
    fn a_response_that_cannot_be_written_ends_nothing() {
        let mut requests = Requests::new();
        let path = requests
            .open(host(":1.7"), &token("a"), "a")
            .expect("opened");
        // Arrays nested past the 64 containers a message may hold.
        let mut deep = Value::from(1_u32);
        for _ in 0..70 {
            deep = Value::Array(Array::new(deep.type_of(), vec![deep]).expect("an array"));
        }
        assert!(
            requests
                .respond(&path, Response::Success, vec![("deep".to_owned(), deep)])
                .is_err()
        );
        assert_eq!(requests.owners().into_iter().collect::<Vec<_>>(), [":1.7"]);
        assert!(matches!(
            requests.respond(&path, Response::Success, Vec::new()),
            Ok(Some((_, "a")))
        ));
    }

    #[test]
    fn a_call_from_no_sender_is_answered_as_absent() {
        let mut requests = Requests::<()>::new();
        let path = format!("{ROOT}/1_7/a");
        let call = Message::method_call(&path, "Close").expect("a call");
        let call =
            Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read back");
        let answered = requests
            .answer(&call, &path, RequestMethod::Close)
            .expect("answered");
        assert_eq!(
            answered
                .reply
                .error_name()
                .map(ToString::to_string)
                .as_deref(),
            Some(UNKNOWN_OBJECT.word())
        );
    }
}
