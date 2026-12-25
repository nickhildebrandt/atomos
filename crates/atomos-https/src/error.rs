// SPDX-License-Identifier: Apache-2.0

//! What a request over the one HTTPS client failed with, in words of this
//! crate's own: one kind for each distinction a caller acts on, and never
//! the address, a header or a body the request carried (§6).
//!
//! The HTTP library under the client says some of its errors with what it
//! was handed -- an address that does not read, a plain address refused
//! for HTTPS alone, whole -- and an address may carry a secret: a key in a
//! query, a token in a path. Each kind here is a fixed sentence, or holds
//! a cause of the standard library's `io`, of atomos-cryptography's TLS or
//! of this crate's proxy, none of which says the address asked for, so
//! that a crate a secret passes through may hold an [`Error`] as its cause
//! (the lint stage's rule §6 secret causes, `atomos-conformance`).

use std::fmt;
use std::io;

use atomos_cryptography::tls;

use crate::closure::Incomplete;
use crate::framing::Unended;
use crate::proxy::{Unforwarded, Untunnelled};

/// A failure of a request over the one HTTPS client, said without anything
/// the request carried.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server answered with a status of 400 or more, which the client
    /// takes for no answer where its configuration says so
    /// ([`crate::Configuration::status_as_error`]).
    #[error("the server answered HTTP {0}")]
    Status(u16),
    /// A step of the request took longer than it was given.
    #[error("{0} took longer than it was given")]
    Timeout(Step),
    /// The host's name has no address.
    #[error("the host was not found")]
    HostNotFound,
    /// No step of the client's made a connection.
    #[error("no connection could be made")]
    ConnectionFailed,
    /// The connection could not be made, broke, or could not be read or
    /// written: the system's error, or TLS's in its words. One that ended
    /// before the answer did is of the kind
    /// [`io::ErrorKind::UnexpectedEof`].
    #[error("the connection failed")]
    Io(#[source] io::Error),
    /// The server ended a connection over TLS without TLS's closure before
    /// its response was whole by its framing -- or at all, where it is one
    /// of atomos's own ([`crate::Client::trusting_only`]): RFC 9112 section
    /// 9.8's incomplete close, the response cut short (decision 0261,
    /// amended 2026-12-23).
    #[error(transparent)]
    Incomplete(Incomplete),
    /// atomos's TLS client refused the server, or could not be made: the
    /// machine has no trust store, or one that yields no root; or a
    /// device showed a key that was not confirmed for it
    /// ([`Error::device_refusal`]).
    #[error("TLS refused the server")]
    Tls(#[source] tls::Error),
    /// The proxy of the address's scheme opened no tunnel to it, or could
    /// not be reached.
    #[error("no tunnel through the proxy was opened")]
    Tunnel(#[source] Untunnelled),
    /// A request to a plain-HTTP address was not sent through its forward
    /// proxy, or the proxy refused it.
    #[error("the request was not forwarded by the proxy")]
    Forwarding(#[source] Unforwarded),
    /// The address, or a header, is none a request is made with.
    #[error("the address is none a request is made to")]
    Address,
    /// The address is a plain-HTTP one -- a redirect's included -- and the
    /// client asks over HTTPS alone ([`crate::Configuration::https_only`]).
    #[error("the address is no HTTPS one, and the request is made over HTTPS alone")]
    HttpsRequired,
    /// The answer redirected the request more often than the client
    /// follows ([`crate::Configuration::redirects`]).
    #[error("the answer redirected the request more often than it is followed")]
    TooManyRedirects,
    /// A redirect named no address that could be followed.
    #[error("a redirect could not be followed")]
    Redirect,
    /// The answer's body is longer than the most the caller reads of it:
    /// that most, in bytes.
    #[error("the answer is longer than the {0} bytes it may be")]
    BodyTooLong(u64),
    /// The answer's head is longer than the client reads.
    #[error("the answer's head is longer than it may be")]
    HeadTooLong,
    /// The server's answer is no HTTP.
    #[error("the server's answer is no HTTP")]
    Protocol,
    /// The answer's body is framed in more than one way, or in none the
    /// client reads: refused before any of it is read (RFC 9112 section
    /// 6.3). Its connection is closed, never asked again; over a device's
    /// link, which never closes, the link is drained by its framing or
    /// reset before it carries another ([`crate::framing`]).
    #[error(transparent)]
    Unframed(Unframed),
    /// A step of the client's own could not make the connection over TLS:
    /// what it said, in a sentence of its own.
    #[error("{0}")]
    Connector(&'static str),
    /// Any other failure, which names no kind of its own.
    #[error("the request failed")]
    Other,
}

/// Why an answer's body has no one framing the client reads it by (RFC
/// 9112 section 6.3): what lets a server's answer be read two ways -- one
/// end of it to the client, another to whatever stands between -- so that
/// it is refused whole, not kept for the next request: its connection
/// closed, or, over a device's link, the link drained by its framing or
/// reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unframed {
    /// Both `Transfer-Encoding` and `Content-Length`, which a sender must
    /// never send together (RFC 9112 section 6.2): a response split or
    /// smuggled where the two are read apart.
    #[error("the answer names both Transfer-Encoding and Content-Length (RFC 9112 section 6.3)")]
    Both,
    /// A `Transfer-Encoding` other than one field of `chunked` alone -- a
    /// coding after it, whose body ends only with the connection, or one
    /// before it, which atomos does not read -- or one in an answer of
    /// HTTP/1.0: nothing atomos asks for is answered so.
    #[error(
        "the answer's Transfer-Encoding is no chunked alone, or is sent in HTTP/1.0 (RFC 9112 section 6.1)"
    )]
    Coding,
    /// A `Content-Length` that is no number of digits, or two that differ.
    #[error(
        "the answer's Content-Length is no number, or its values differ (RFC 9110 section 8.6)"
    )]
    Length,
    /// Over a device's link, which never closes, an answer whose end the
    /// link's framing cannot know: one that says no length and no chunks,
    /// or whose head or chunks do not read ([`crate::framing`]). The link
    /// is reset before it carries another.
    #[error(transparent)]
    Unended(Unended),
}

/// A step of a request, each of which may be bounded in time
/// ([`crate::Timeouts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The whole of it, from the first lookup to the answer's last byte.
    Whole,
    /// The host's name looked up.
    Resolve,
    /// The connection made, a proxy's tunnel and TLS's handshake among it.
    Connect,
    /// The request's head sent.
    SendRequest,
    /// The request's body sent.
    SendBody,
    /// The answer's head awaited.
    ReceiveResponse,
    /// The answer's body received.
    ReceiveBody,
}

impl fmt::Display for Step {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Whole => "the whole request",
            Self::Resolve => "looking up the host's name",
            Self::Connect => "connecting",
            Self::SendRequest => "sending the request",
            Self::SendBody => "sending the request's body",
            Self::ReceiveResponse => "waiting for the answer",
            Self::ReceiveBody => "receiving the answer's body",
        })
    }
}

impl Step {
    /// The step as the HTTP library names its timeout.
    pub(crate) fn timeout(self) -> ureq::Timeout {
        match self {
            Self::Whole => ureq::Timeout::Global,
            Self::Resolve => ureq::Timeout::Resolve,
            Self::Connect => ureq::Timeout::Connect,
            Self::SendRequest => ureq::Timeout::SendRequest,
            Self::SendBody => ureq::Timeout::SendBody,
            Self::ReceiveResponse => ureq::Timeout::RecvResponse,
            Self::ReceiveBody => ureq::Timeout::RecvBody,
        }
    }

    /// The step the HTTP library's `timeout` bounds. A call's own bound,
    /// which no configuration here sets, is the whole request's; the wait
    /// for a `100 Continue`, which no request here asks for, is the body's
    /// sending.
    pub(crate) fn of(timeout: ureq::Timeout) -> Self {
        match timeout {
            ureq::Timeout::Resolve => Self::Resolve,
            ureq::Timeout::Connect => Self::Connect,
            ureq::Timeout::SendRequest => Self::SendRequest,
            ureq::Timeout::SendBody | ureq::Timeout::Await100 => Self::SendBody,
            ureq::Timeout::RecvResponse => Self::ReceiveResponse,
            ureq::Timeout::RecvBody => Self::ReceiveBody,
            _ => Self::Whole,
        }
    }
}

impl Error {
    /// What the HTTP library said, as this crate says it: a cause it holds
    /// kept where it is one of atomos's own or the system's, anything that
    /// carries the address dropped for its kind.
    pub(crate) fn of(error: ureq::Error) -> Self {
        match error {
            ureq::Error::StatusCode(status) => Self::Status(status),
            ureq::Error::Timeout(timeout) => Self::Timeout(Step::of(timeout)),
            ureq::Error::Io(error) => Self::from(error),
            ureq::Error::Other(other) => match other.downcast::<tls::Error>() {
                Ok(refusal) => Self::Tls(*refusal),
                Err(other) => other.downcast::<Self>().map_or(Self::Other, |own| *own),
            },
            ureq::Error::HostNotFound => Self::HostNotFound,
            ureq::Error::ConnectionFailed => Self::ConnectionFailed,
            ureq::Error::BadUri(_) | ureq::Error::Http(_) => Self::Address,
            ureq::Error::RequireHttpsOnly(_) | ureq::Error::TlsRequired => Self::HttpsRequired,
            ureq::Error::TooManyRedirects => Self::TooManyRedirects,
            ureq::Error::RedirectFailed => Self::Redirect,
            // The library is given one byte more than the most its caller
            // names, so that a body of exactly that most is read whole
            // ([`crate::Response::body`]): the most is one less.
            ureq::Error::BodyExceedsLimit(limit) => Self::BodyTooLong(limit.saturating_sub(1)),
            ureq::Error::LargeResponseHeader(..) => Self::HeadTooLong,
            ureq::Error::Protocol(
                ureq_proto::Error::TooManyContentLengthHeaders
                | ureq_proto::Error::BadContentLengthHeader,
            ) => Self::Unframed(Unframed::Length),
            ureq::Error::Protocol(_) | ureq::Error::BodyStalled => Self::Protocol,
            ureq::Error::Tls(what) => Self::Connector(what),
            _ => Self::Other,
        }
    }

    /// This error as the HTTP library carries it through its steps, so
    /// that [`Error::of`] finds it again: the system's error, a name not
    /// found and a timeout as its own -- which the TCP step reads, a
    /// proxy's lookup among them -- and any other boxed whole.
    pub(crate) fn carried(self) -> ureq::Error {
        match self {
            Self::Io(error) => ureq::Error::Io(error),
            Self::HostNotFound => ureq::Error::HostNotFound,
            Self::Timeout(step) => ureq::Error::Timeout(step.timeout()),
            other => ureq::Error::Other(Box::new(other)),
        }
    }

    /// Whether this is an answer cut short: ended before the end its
    /// framing says ([`Error::Io`] of the kind
    /// [`io::ErrorKind::UnexpectedEof`]), or by a connection over TLS that
    /// ended without the closure before the response was whole
    /// ([`Error::Incomplete`]) -- either way never a whole one.
    #[must_use]
    pub fn cut_short(&self) -> bool {
        match self {
            Self::Incomplete(_) => true,
            Self::Io(error) => error.kind() == io::ErrorKind::UnexpectedEof,
            _ => false,
        }
    }

    /// Whether this says the device a request over its links went to is no
    /// longer attached ([`crate::Client::over`]): a link's
    /// [`io::ErrorKind::NotConnected`], never a time run out (SC-7).
    #[must_use]
    pub fn device_gone(&self) -> bool {
        matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::NotConnected)
    }

    /// Whether this is a proxy's refusal that a request made again meets
    /// again, so that asking again is pointless: a tunnel it refused with
    /// a `4xx` -- a `407` among them -- or an answer that is no HTTP; a
    /// forward proxy's `407`; its address no address; a request it is not
    /// asked ([`Untunnelled::lasting`], [`Unforwarded`]). A `5xx` of the
    /// proxy's, which says it could not reach the target, and a connection
    /// it closed are no such refusal.
    #[must_use]
    pub fn refused_by_proxy(&self) -> bool {
        match self {
            Self::Tunnel(untunnelled) => untunnelled.lasting(),
            Self::Forwarding(_) => true,
            _ => false,
        }
    }

    /// The refusal of a device a client for one device made no request to
    /// ([`crate::Client::for_device`]): the key it showed was not confirmed
    /// for it ([`tls::Error::Unconfirmed`]), or was another than the one
    /// confirmed ([`tls::Error::Changed`]). Any other failure is none.
    #[must_use]
    pub fn device_refusal(&self) -> Option<&tls::Error> {
        match self {
            Self::Tls(refusal @ (tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. })) => {
                Some(refusal)
            }
            _ => None,
        }
    }
}

/// An error of reading an answer's body ([`crate::Reader`]), as this crate
/// says it: one of its own that the reader carried, found again; a
/// proxy's refusal the connection carried; the incomplete close of a
/// connection over TLS; an answer on a device's link whose end its framing
/// cannot know; the system's error otherwise.
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        let carried = error.get_ref().is_some_and(|inner| {
            inner.is::<Self>()
                || inner.is::<Untunnelled>()
                || inner.is::<Unforwarded>()
                || inner.is::<Incomplete>()
                || inner.is::<Unended>()
        });
        if !carried {
            return Self::Io(error);
        }
        error
            .into_inner()
            .map_or(Self::Other, |inner| match inner.downcast::<Self>() {
                Ok(own) => *own,
                Err(inner) => match inner.downcast::<Untunnelled>() {
                    Ok(untunnelled) => Self::Tunnel(*untunnelled),
                    Err(inner) => match inner.downcast::<Incomplete>() {
                        Ok(incomplete) => Self::Incomplete(*incomplete),
                        Err(inner) => match inner.downcast::<Unended>() {
                            Ok(unended) => Self::Unframed(Unframed::Unended(*unended)),
                            Err(inner) => inner
                                .downcast::<Unforwarded>()
                                .map_or(Self::Other, |unforwarded| Self::Forwarding(*unforwarded)),
                        },
                    },
                },
            })
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use atomos_cryptography::tls;

    use super::{Error, Step, Unframed};
    use crate::framing::Unended;
    use crate::proxy::{Unforwarded, Untunnelled};

    /// What an error of the HTTP library's comes to, said whole.
    fn said(error: ureq::Error) -> String {
        atomos_error::said(&Error::of(error))
    }

    /// §6: no error says what the request carried. The oracle is the
    /// secret the address, the proxy's line and the answer held, which no
    /// error made of them may contain (one case per kind of the HTTP
    /// library's error, equivalence classes of what each carries).
    #[test]
    fn each_error_of_the_library_is_said_by_its_kind_and_never_with_what_the_request_carried() {
        let secret = "https://example.com/?key=s3cr3t-key";
        for (error, expected) in [
            (
                ureq::Error::BadUri(secret.to_owned()),
                "the address is none a request is made to",
            ),
            (
                ureq::Error::Http(
                    ureq::http::Request::builder()
                        .uri("\u{0}")
                        .body(())
                        .expect_err("no address"),
                ),
                "the address is none a request is made to",
            ),
            (
                ureq::Error::RequireHttpsOnly(secret.to_owned()),
                "the address is no HTTPS one, and the request is made over HTTPS alone",
            ),
            (
                ureq::Error::TlsRequired,
                "the address is no HTTPS one, and the request is made over HTTPS alone",
            ),
            (
                ureq::Error::ConnectProxyFailed(secret.to_owned()),
                "the request failed",
            ),
            (ureq::Error::InvalidProxyUrl, "the request failed"),
            (ureq::Error::HostNotFound, "the host was not found"),
            (ureq::Error::ConnectionFailed, "no connection could be made"),
            (
                ureq::Error::RedirectFailed,
                "a redirect could not be followed",
            ),
            (
                ureq::Error::TooManyRedirects,
                "the answer redirected the request more often than it is followed",
            ),
            (
                ureq::Error::BodyExceedsLimit(3),
                "the answer is longer than the 2 bytes it may be",
            ),
            (
                ureq::Error::LargeResponseHeader(2, 1),
                "the answer's head is longer than it may be",
            ),
            (ureq::Error::Tls("no TLS provider"), "no TLS provider"),
            (ureq::Error::BodyStalled, "the server's answer is no HTTP"),
            (ureq::Error::StatusCode(503), "the server answered HTTP 503"),
            (
                ureq::Error::Timeout(ureq::Timeout::Connect),
                "connecting took longer than it was given",
            ),
            (
                ureq::Error::Other(Box::new(io::Error::other(secret))),
                "the request failed",
            ),
        ] {
            let said = said(error);
            assert_eq!(said, expected);
            assert!(!said.contains("s3cr3t"), "{said}");
        }
    }

    /// Each timeout the library names is the step it bounds, and each step
    /// is carried as the library's own timeout and found again.
    #[test]
    fn each_timeout_is_the_step_it_bounds_and_comes_back_as_it() {
        for (timeout, step, words) in [
            (ureq::Timeout::Global, Step::Whole, "the whole request"),
            (ureq::Timeout::PerCall, Step::Whole, "the whole request"),
            (
                ureq::Timeout::Resolve,
                Step::Resolve,
                "looking up the host's name",
            ),
            (ureq::Timeout::Connect, Step::Connect, "connecting"),
            (
                ureq::Timeout::SendRequest,
                Step::SendRequest,
                "sending the request",
            ),
            (
                ureq::Timeout::SendBody,
                Step::SendBody,
                "sending the request's body",
            ),
            (
                ureq::Timeout::Await100,
                Step::SendBody,
                "sending the request's body",
            ),
            (
                ureq::Timeout::RecvResponse,
                Step::ReceiveResponse,
                "waiting for the answer",
            ),
            (
                ureq::Timeout::RecvBody,
                Step::ReceiveBody,
                "receiving the answer's body",
            ),
        ] {
            let error = Error::of(ureq::Error::Timeout(timeout));
            assert!(
                matches!(error, Error::Timeout(got) if got == step),
                "{timeout:?}"
            );
            assert_eq!(
                error.to_string(),
                format!("{words} took longer than it was given")
            );
            assert!(matches!(
                Error::of(Error::Timeout(step).carried()),
                Error::Timeout(again) if again == step
            ));
        }
    }

    /// The system's error and atomos's own TLS refusal are kept as the
    /// cause beneath, which a caller may ask (§5d rule 39); and every other
    /// error of this crate's own is carried through the library whole.
    #[test]
    fn the_system_s_error_a_tls_refusal_and_an_own_error_are_kept() {
        let broken = Error::of(ureq::Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset by peer",
        )));
        assert!(
            matches!(&broken, Error::Io(source) if source.kind() == io::ErrorKind::ConnectionReset)
        );
        assert_eq!(
            atomos_error::said(&broken),
            "the connection failed: reset by peer"
        );
        let refusal = tls::Error::Rootless;
        let words = refusal.to_string();
        let refused = Error::of(ureq::Error::Other(Box::new(refusal)));
        assert!(matches!(refused, Error::Tls(tls::Error::Rootless)));
        assert_eq!(
            atomos_error::said(&refused),
            format!("TLS refused the server: {words}")
        );
        for own in [Error::HostNotFound, Error::Address, Error::Status(404)] {
            let words = own.to_string();
            assert_eq!(Error::of(own.carried()).to_string(), words);
        }
        let reset = Error::Io(io::Error::from(io::ErrorKind::ConnectionReset));
        assert!(matches!(
            Error::of(reset.carried()),
            Error::Io(error) if error.kind() == io::ErrorKind::ConnectionReset
        ));
    }

    /// A proxy's refusal carried in the system's error is the proxy's, and
    /// only a lasting one is final.
    #[test]
    fn a_proxy_s_refusal_is_found_beneath_and_judged_lasting_or_not() {
        let proxy = || "http://proxy.test:3128".to_owned();
        let carried = |inner: Box<dyn std::error::Error + Send + Sync>| {
            Error::of(ureq::Error::Io(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                inner,
            )))
        };
        let refused = carried(Box::new(Untunnelled::Refused {
            proxy: proxy(),
            status: 403,
            line: "HTTP/1.1 403 Forbidden".to_owned(),
        }));
        assert!(matches!(
            refused,
            Error::Tunnel(Untunnelled::Refused { .. })
        ));
        assert!(refused.refused_by_proxy());
        assert_eq!(
            atomos_error::said(&refused),
            "no tunnel through the proxy was opened: the proxy http://proxy.test:3128 \
             refused the tunnel: HTTP/1.1 403 Forbidden"
        );
        let closed = carried(Box::new(Untunnelled::Closed { proxy: proxy() }));
        assert!(!closed.refused_by_proxy());
        let unforwarded = carried(Box::new(Unforwarded::Lineless));
        assert!(matches!(
            unforwarded,
            Error::Forwarding(Unforwarded::Lineless)
        ));
        assert!(unforwarded.refused_by_proxy());
        for none in [
            Error::Timeout(Step::Connect),
            Error::Io(io::Error::from(io::ErrorKind::ConnectionRefused)),
            Error::Other,
        ] {
            assert!(!none.refused_by_proxy(), "{none:?}");
        }
    }

    /// An error a reader carries in the system's error is found again; the
    /// system's own is the system's; an empty carrier says nothing more.
    #[test]
    fn an_error_a_reader_carried_is_found_again() {
        let carried = io::Error::other(Error::BodyTooLong(1));
        assert!(matches!(Error::from(carried), Error::BodyTooLong(1)));
        let cut = io::Error::new(io::ErrorKind::UnexpectedEof, "Peer disconnected");
        assert!(matches!(
            Error::from(cut),
            Error::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        let other = io::Error::other("something else");
        assert!(matches!(Error::from(other), Error::Io(_)));
        let untunnelled = io::Error::other(Untunnelled::Closed {
            proxy: "http://proxy.test:3128".to_owned(),
        });
        assert!(matches!(Error::from(untunnelled), Error::Tunnel(_)));
        // A link's framing that cannot know an answer's end is the one
        // refusal of framing, as over TCP.
        let unended = io::Error::new(io::ErrorKind::InvalidData, Unended::Unbounded);
        let found = Error::from(unended);
        assert!(
            matches!(
                found,
                Error::Unframed(Unframed::Unended(Unended::Unbounded))
            ),
            "{found:?}"
        );
        assert_eq!(
            atomos_error::said(&found),
            "the response does not say where it ends, which a link that never closes needs"
        );
    }

    /// Partition of a request's failures: cut short by the HTTP library's
    /// framing or by the incomplete close of a connection over TLS -- as
    /// the library hands either on, a request's error or a body's reader's
    /// -- or neither.
    #[test]
    fn a_response_cut_short_is_told_by_either_end() {
        let ended = Error::of(ureq::Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Peer disconnected",
        )));
        assert!(ended.cut_short(), "{ended:?}");
        let incomplete =
            || io::Error::other(crate::Incomplete(io::ErrorKind::ConnectionReset.into()));
        for found in [
            Error::of(ureq::Error::Io(incomplete())),
            Error::from(incomplete()),
        ] {
            assert!(matches!(found, Error::Incomplete(_)), "{found:?}");
            assert!(found.cut_short());
            assert_eq!(
                atomos_error::said(&found),
                "the server ended the connection before its response was whole, without \
                 TLS's close_notify (RFC 9112 section 9.8): connection reset"
            );
        }
        let reset = Error::of(ureq::Error::Io(io::ErrorKind::ConnectionReset.into()));
        assert!(!reset.cut_short());
        assert!(!Error::of(ureq::Error::BodyStalled).cut_short());
        assert!(!Error::Timeout(Step::ReceiveBody).cut_short());
    }

    /// Partition of the failures of a request over a device's links: its
    /// device gone, and every other -- a time run out among them (SC-7).
    #[test]
    fn a_device_gone_is_told_from_any_other_failure() {
        let gone = Error::of(ureq::Error::Io(io::Error::new(
            io::ErrorKind::NotConnected,
            "the device is no longer attached",
        )));
        assert!(gone.device_gone(), "{gone:?}");
        for other in [
            Error::Io(io::ErrorKind::BrokenPipe.into()),
            Error::Timeout(Step::Connect),
            Error::Other,
        ] {
            assert!(!other.device_gone(), "{other:?}");
        }
    }

    /// A device's refusal is a TLS refusal of a key; any other is none.
    #[test]
    fn a_device_s_refusal_is_a_key_unconfirmed_or_changed_and_nothing_else() {
        let rootless = Error::Tls(tls::Error::Rootless);
        assert!(rootless.device_refusal().is_none());
        assert!(Error::Other.device_refusal().is_none());
    }
}
