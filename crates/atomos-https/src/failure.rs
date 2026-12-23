// SPDX-License-Identifier: Apache-2.0

//! What the one HTTPS client failed with, said in words of its own: never
//! the address, a header or a body it was handed (§6).
//!
//! `ureq`'s own error may say what it was handed -- `BadUri` and
//! `RequireHttpsOnly` carry the address whole -- and an address may carry a
//! secret: a key in a query, a token in a path. An error of a crate a secret
//! passes through holds no cause of another crate's that could echo it
//! (the lint stage's rule §6 secret causes, `atomos-conformance`), so such
//! a crate holds a [`Failure`] in its stead: the status, the step that took
//! too long, the system's error, the TLS refusal of atomos's own TLS client,
//! or what kind of failure it was, in a fixed sentence.

use std::io;

use atomos_cryptography::tls;

/// A failure of a request over the one HTTPS client, said without anything
/// the request carried.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The server answered with a status the caller took for no answer.
    #[error("the server answered HTTP {0}")]
    Status(u16),
    /// A step took longer than it was given: `ureq`'s name of the step.
    #[error("the step `{0}` took longer than it was given")]
    Late(ureq::Timeout),
    /// The connection broke, or could not be read or written: the system's
    /// error, or a proxy's refusal this crate said.
    #[error("the connection failed")]
    Connection(#[source] io::Error),
    /// atomos's TLS client refused the server.
    #[error("TLS refused the server")]
    Refused(#[source] tls::Error),
    /// Any other failure, by its kind alone.
    #[error("{0}")]
    Other(&'static str),
}

impl From<ureq::Error> for Failure {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::StatusCode(status) => Self::Status(status),
            ureq::Error::Timeout(step) => Self::Late(step),
            ureq::Error::Io(source) => Self::Connection(source),
            ureq::Error::Other(other) => other
                .downcast::<tls::Error>()
                .map_or(Self::Other("the request failed"), |refusal| {
                    Self::Refused(*refusal)
                }),
            ureq::Error::Tls(what) => Self::Other(what),
            ureq::Error::HostNotFound => Self::Other("the host was not found"),
            ureq::Error::ConnectionFailed => Self::Other("no connection could be made"),
            ureq::Error::BadUri(_) | ureq::Error::Http(_) => {
                Self::Other("the address is none a request is made to")
            }
            ureq::Error::RequireHttpsOnly(_) | ureq::Error::TlsRequired => {
                Self::Other("the address is no HTTPS one, and the request is made over HTTPS alone")
            }
            ureq::Error::RedirectFailed | ureq::Error::TooManyRedirects => {
                Self::Other("a redirect could not be followed")
            }
            ureq::Error::BodyExceedsLimit(_) | ureq::Error::LargeResponseHeader(..) => {
                Self::Other("the answer is longer than it may be")
            }
            ureq::Error::InvalidProxyUrl | ureq::Error::ConnectProxyFailed(_) => {
                Self::Other("the proxy could not be asked")
            }
            _ => Self::Other("the server's answer is no HTTP"),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls;

    use super::Failure;

    /// What a failure says of `error`, with every cause under it.
    fn said(error: ureq::Error) -> String {
        atomos_error::said(&Failure::from(error))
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
            (ureq::Error::StatusCode(503), "the server answered HTTP 503"),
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
