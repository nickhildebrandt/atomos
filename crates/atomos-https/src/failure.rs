// SPDX-License-Identifier: Apache-2.0

//! What the one HTTPS client failed with, said in words of its own: never
//! the address, a header or a body it was handed (§6).
//!
//! The HTTP library under the client may say what it was handed -- an
//! address it could not read, one it would not ask over plain HTTP, carry
//! the address whole -- and an address may carry a secret: a key in a
//! query, a token in a path. An error of a crate a secret passes through
//! holds no cause of another crate's that could echo it (the lint stage's
//! rule §6 secret causes, `atomos-conformance`), so every request of the
//! one client fails as a [`Failure`]: the step that took too long, the
//! system's error, the TLS refusal of atomos's own TLS client, or what kind
//! of failure it was, in a fixed sentence. Its kinds are this crate's own,
//! so that no caller names the library under it.

use std::fmt;
use std::io;

use atomos_cryptography::tls;

/// A failure of a request over the one HTTPS client, said without anything
/// the request carried.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// A step took longer than it was given.
    #[error("the step `{0}` took longer than it was given")]
    Late(Step),
    /// The connection broke, or could not be read or written: the system's
    /// error, or a proxy's refusal this crate said.
    #[error("the connection failed")]
    Connection(#[source] io::Error),
    /// atomos's TLS client refused the server.
    #[error("TLS refused the server")]
    Refused(#[source] tls::Error),
    /// The host has no address the resolver knows.
    #[error("the host was not found")]
    Unfound,
    /// No address of the host took a connection.
    #[error("no connection could be made")]
    Unconnected,
    /// The address, or one it was redirected to, is a plain HTTP one, and
    /// the request is made over HTTPS alone ([`crate::policy::Scheme::Https`]).
    #[error("the address is no HTTPS one, and the request is made over HTTPS alone")]
    Insecure,
    /// The address names a host its program does not reach
    /// ([`crate::policy::Reach`]): nothing was sent.
    #[error("the address names a host its program does not reach")]
    Unreached,
    /// A redirect of the request to `from` led to `to`, a host its program
    /// does not reach ([`crate::policy::Reach::Named`]): it was neither
    /// looked up nor connected to. Hosts alone, never an address's path or
    /// query (§6).
    #[error("{from} redirected the request to {to}, a host its program does not reach")]
    RedirectedOutside {
        /// The host the request was made to.
        from: String,
        /// The host a redirect led to.
        to: String,
    },
    /// A redirect could not be followed, or more were asked for than the
    /// program follows ([`crate::policy::Policy::redirects`]).
    #[error("a redirect could not be followed")]
    Redirected,
    /// The body could not be coded as the request was to send it
    /// ([`crate::Request::send_coded`]): the encoder's error; nothing was
    /// sent.
    #[error("the body could not be coded")]
    Uncoded(#[source] io::Error),
    /// Any other failure, by its kind alone.
    #[error("{0}")]
    Other(&'static str),
}

impl Failure {
    /// Whether the device a request went to is no longer attached: a
    /// link's [`io::ErrorKind::NotConnected`], never a time run out
    /// ([`crate::Links`]).
    #[must_use]
    pub fn device_gone(&self) -> bool {
        matches!(self, Self::Connection(error) if error.kind() == io::ErrorKind::NotConnected)
    }

    /// The refusal of a device a client for one device made no request to
    /// ([`crate::Client::for_device`]): the key it showed was not confirmed
    /// for it ([`tls::Error::Unconfirmed`]), or was another than the one
    /// confirmed ([`tls::Error::Changed`]). Any other failure is none.
    #[must_use]
    pub fn device_refusal(&self) -> Option<&tls::Error> {
        let Self::Refused(refusal) = self else {
            return None;
        };
        matches!(
            refusal,
            tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. }
        )
        .then_some(refusal)
    }

    /// Whether a proxy refused in a way a request made again meets again,
    /// so that asking again is pointless: a tunnel it refused with a `4xx`
    /// -- a `407` among them -- or an answer that is no HTTP; a forward
    /// proxy's `407`; its address no address; a request it is not asked
    /// ([`crate::Untunnelled::lasting`], [`crate::Unforwarded`]). A `5xx` of
    /// the proxy's, which says it could not reach the target, and a
    /// connection it closed are no such refusal.
    #[must_use]
    pub fn refused_by_proxy(&self) -> bool {
        let Self::Connection(error) = self else {
            return false;
        };
        let Some(inner) = error.get_ref() else {
            return false;
        };
        match inner.downcast_ref::<crate::Untunnelled>() {
            Some(untunnelled) => untunnelled.lasting(),
            None => inner.is::<crate::Unforwarded>(),
        }
    }
}

/// A step of a request that is given a time of its own
/// ([`crate::policy::Steps`]), or the whole of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The whole request, its answer's body included
    /// ([`crate::policy::Policy::deadline`]).
    Whole,
    /// Looking its host's name up.
    Resolve,
    /// Connecting, TLS's handshake included.
    Connect,
    /// Sending the request's head.
    Send,
    /// Sending the request's body.
    SendBody,
    /// Waiting for the answer's head.
    Answer,
    /// Receiving the answer's body ([`crate::Bound::within`]).
    Body,
}

impl fmt::Display for Step {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Whole => "whole",
            Self::Resolve => "resolve",
            Self::Connect => "connect",
            Self::Send => "send request",
            Self::SendBody => "send body",
            Self::Answer => "receive response",
            Self::Body => "receive body",
        })
    }
}

impl From<ureq::Timeout> for Step {
    /// The step the library under the client names: its whole and per-call
    /// times are the request's whole ([`Step::Whole`]), its wait for a
    /// `100 Continue`, which no client of atomos's asks for, the wait for
    /// the answer.
    fn from(timeout: ureq::Timeout) -> Self {
        match timeout {
            ureq::Timeout::Resolve => Self::Resolve,
            ureq::Timeout::Connect => Self::Connect,
            ureq::Timeout::SendRequest => Self::Send,
            ureq::Timeout::SendBody => Self::SendBody,
            ureq::Timeout::Await100 | ureq::Timeout::RecvResponse => Self::Answer,
            ureq::Timeout::RecvBody => Self::Body,
            _ => Self::Whole,
        }
    }
}

impl From<ureq::Error> for Failure {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::Timeout(step) => Self::Late(step.into()),
            ureq::Error::Io(source) => Self::Connection(source),
            ureq::Error::Other(other) => other
                .downcast::<tls::Error>()
                .map_or(Self::Other("the request failed"), |refusal| {
                    Self::Refused(*refusal)
                }),
            ureq::Error::Tls(what) => Self::Other(what),
            ureq::Error::HostNotFound => Self::Unfound,
            ureq::Error::ConnectionFailed => Self::Unconnected,
            ureq::Error::BadUri(_) | ureq::Error::Http(_) => {
                Self::Other("the address is none a request is made to")
            }
            ureq::Error::RequireHttpsOnly(_) | ureq::Error::TlsRequired => Self::Insecure,
            ureq::Error::RedirectFailed | ureq::Error::TooManyRedirects => Self::Redirected,
            ureq::Error::BodyExceedsLimit(_) | ureq::Error::LargeResponseHeader(..) => {
                Self::Other("the answer is longer than it may be")
            }
            ureq::Error::InvalidProxyUrl | ureq::Error::ConnectProxyFailed(_) => {
                Self::Other("the proxy could not be asked")
            }
            // A status is never an error of the client's (every client
            // reads its answer's status itself), and the rest are an
            // answer that is no HTTP.
            _ => Self::Other("the server's answer is no HTTP"),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls;

    use super::{Failure, Step};

    /// What a failure says of `error`, with every cause under it.
    fn said(error: ureq::Error) -> String {
        atomos_error::said(&Failure::from(error))
    }

    /// Each step the library names is the client's, in the library's own
    /// word for it; its wait for a `100 Continue` is the wait for the
    /// answer, and its whole and per-call times the whole. Technique:
    /// decision table (every timeout of the library's). Oracle: the
    /// library's names of its timeouts (`ureq::Timeout`'s Display).
    #[test]
    fn every_step_the_library_names_is_the_client_s_in_its_word() {
        for (timeout, step, word) in [
            (ureq::Timeout::Global, Step::Whole, "whole"),
            (ureq::Timeout::PerCall, Step::Whole, "whole"),
            (ureq::Timeout::Resolve, Step::Resolve, "resolve"),
            (ureq::Timeout::Connect, Step::Connect, "connect"),
            (ureq::Timeout::SendRequest, Step::Send, "send request"),
            (ureq::Timeout::SendBody, Step::SendBody, "send body"),
            (ureq::Timeout::Await100, Step::Answer, "receive response"),
            (
                ureq::Timeout::RecvResponse,
                Step::Answer,
                "receive response",
            ),
            (ureq::Timeout::RecvBody, Step::Body, "receive body"),
        ] {
            assert_eq!(Step::from(timeout), step, "{timeout:?}");
            assert_eq!(step.to_string(), word, "{timeout:?}");
        }
    }

    /// §6: no failure says what the request carried. The oracle is the
    /// secret the address, the proxy's line and the answer held, which no
    /// failure made of them may contain (one case per kind of `ureq`'s
    /// error, equivalence classes of what each carries).
    #[test]
    fn a_failure_says_its_kind_and_never_what_the_request_carried() {
        let secret = "https://example.com/?key=s3cr3t-key";
        for (error, expected) in [
            (
                ureq::Error::BadUri(secret.to_owned()),
                "the address is none a request is made to",
            ),
            (
                ureq::Error::RequireHttpsOnly(secret.to_owned()),
                "the address is no HTTPS one, and the request is made over HTTPS alone",
            ),
            (
                ureq::Error::ConnectProxyFailed(secret.to_owned()),
                "the proxy could not be asked",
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
                ureq::Error::TlsRequired,
                "the address is no HTTPS one, and the request is made over HTTPS alone",
            ),
            (ureq::Error::InvalidProxyUrl, "the proxy could not be asked"),
            (ureq::Error::HostNotFound, "the host was not found"),
            (ureq::Error::ConnectionFailed, "no connection could be made"),
            (
                ureq::Error::RedirectFailed,
                "a redirect could not be followed",
            ),
            (
                ureq::Error::TooManyRedirects,
                "a redirect could not be followed",
            ),
            (
                ureq::Error::BodyExceedsLimit(1),
                "the answer is longer than it may be",
            ),
            (
                ureq::Error::LargeResponseHeader(2, 1),
                "the answer is longer than it may be",
            ),
            (ureq::Error::Tls("no TLS provider"), "no TLS provider"),
            (ureq::Error::BodyStalled, "the server's answer is no HTTP"),
            (
                ureq::Error::StatusCode(503),
                "the server's answer is no HTTP",
            ),
            (
                ureq::Error::Timeout(ureq::Timeout::Connect),
                "the step `connect` took longer than it was given",
            ),
            (
                ureq::Error::Other(Box::new(std::io::Error::other(secret))),
                "the request failed",
            ),
        ] {
            let said = said(error);
            assert_eq!(said, expected);
            assert!(!said.contains("s3cr3t"), "{said}");
        }
    }

    /// The system's error and atomos's own TLS refusal are kept as the
    /// cause beneath, which a caller may ask (§5d rule 39).
    #[test]
    fn the_system_s_error_and_a_tls_refusal_are_kept_beneath() {
        let broken = Failure::from(ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset by peer",
        )));
        assert!(
            matches!(&broken, Failure::Connection(source) if source.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert_eq!(
            atomos_error::said(&broken),
            "the connection failed: reset by peer"
        );
        let refusal = tls::Error::Rootless;
        let words = refusal.to_string();
        let refused = Failure::from(ureq::Error::Other(Box::new(refusal)));
        assert!(matches!(refused, Failure::Refused(tls::Error::Rootless)));
        assert_eq!(
            atomos_error::said(&refused),
            format!("TLS refused the server: {words}")
        );
    }
}
