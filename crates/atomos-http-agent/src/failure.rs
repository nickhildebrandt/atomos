// SPDX-License-Identifier: Apache-2.0

//! What the one HTTPS client failed with, said in words of its own: never
//! the address, a header or a body it was handed (§6).
//!
//! An address may carry a secret -- a key in a query, a token in a path --
//! and so may a header. An error of a crate a secret passes through holds
//! no cause that could echo it (the lint stage's rule §6 secret causes,
//! `atomos-conformance`), so every request of the one client fails as a
//! [`Failure`]: the step that took too long, the system's error, the TLS
//! refusal of atomos's own TLS client (`atomos-https`'s connections),
//! atomos-http's refusal of an answer
//! -- which names a line and a limit, never a byte of what it read -- or
//! what kind of failure it was, in a fixed sentence.

use std::fmt;
use std::io;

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
    /// atomos's TLS client refused the server: `atomos-https`'s refusal,
    /// held beneath as the system's kind of error holds a cause, which
    /// `atomos_https::device_refusal` reads for a device's.
    #[error("TLS refused the server")]
    Refused(#[source] io::Error),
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
    /// The server's answer is none atomos-http reads: a head past its
    /// limits or out of its grammar, a framing two readers could read
    /// apart, a content that breaks its framing (decision 0395).
    #[error("the server's answer is no HTTP/1.1")]
    Malformed(#[source] atomos_http::client::Failed),
    /// The request is none HTTP/1.1 writes: a header's name or value out
    /// of its grammar, or one the client writes itself -- the framing's,
    /// the connection's.
    #[error("the request is none HTTP/1.1 writes")]
    Unwritable(#[source] atomos_http::Invalid),
    /// An answer over a device's link whose content ends with the close
    /// alone (RFC 9112 section 6.3, rule 8), which a link never makes:
    /// refused at its head, never waited on to its time ([`crate::Links`]).
    #[error("the device's answer says no end of its content, and a link never closes")]
    Unbounded,
    /// The body could not be coded as the request was to send it
    /// ([`crate::Request::send_coded`]): the encoder's error; nothing was
    /// sent.
    #[error("the body could not be coded")]
    Uncoded(#[source] io::Error),
    /// Any other failure, by its kind alone.
    #[error("{0}")]
    Other(&'static str),
    /// Its caller asked it to end ([`crate::Request::until`]): heard
    /// within each step, whatever was left of the step's time.
    #[error("it was asked to stop")]
    Stopped,
}

impl Failure {
    /// Whether the device a request went to is no longer attached: a
    /// link's [`io::ErrorKind::NotConnected`], never a time run out
    /// ([`crate::Links`]).
    #[must_use]
    pub fn device_gone(&self) -> bool {
        matches!(self, Self::Connection(error) if error.kind() == io::ErrorKind::NotConnected)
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

/// The connection ended without TLS's closure before the answer was whole
/// by its framing (RFC 9112 section 9.8; decision 0261, amended
/// 2026-12-23): what came before it may be cut short anywhere.
#[derive(Debug, thiserror::Error)]
#[error(
    "the server ended the connection before its response was whole, without TLS's \
     close_notify (RFC 9112 section 9.8)"
)]
pub struct Incomplete(#[source] pub io::Error);

#[cfg(test)]
mod tests {
    use super::{Failure, Incomplete, Step};

    /// Each step's word, as a person reads it. Technique: every step.
    #[test]
    fn every_step_is_said_in_its_word() {
        for (step, word) in [
            (Step::Whole, "whole"),
            (Step::Resolve, "resolve"),
            (Step::Connect, "connect"),
            (Step::Send, "send request"),
            (Step::SendBody, "send body"),
            (Step::Answer, "receive response"),
            (Step::Body, "receive body"),
        ] {
            assert_eq!(step.to_string(), word);
        }
    }

    /// §6: no failure says what the request carried. Technique: one case
    /// per kind of failure. Oracle: each one's fixed words.
    #[test]
    fn a_failure_says_its_kind_and_never_what_the_request_carried() {
        for (failure, expected) in [
            (
                Failure::Insecure,
                "the address is no HTTPS one, and the request is made over HTTPS alone",
            ),
            (Failure::Unfound, "the host was not found"),
            (Failure::Unconnected, "no connection could be made"),
            (Failure::Redirected, "a redirect could not be followed"),
            (
                Failure::Unreached,
                "the address names a host its program does not reach",
            ),
            (
                Failure::Late(Step::Connect),
                "the step `connect` took longer than it was given",
            ),
            (
                Failure::Malformed(atomos_http::client::Failed::Interim { most: 16 }),
                "the server's answer is no HTTP/1.1: the server sent more than 16 interim answers",
            ),
            (
                Failure::Unwritable(atomos_http::Invalid::FieldName),
                "the request is none HTTP/1.1 writes: a field's name is a token (RFC 9110 section 5.1)",
            ),
            (
                Failure::Unbounded,
                "the device's answer says no end of its content, and a link never closes",
            ),
            (
                Failure::Other("the answer was cut short"),
                "the answer was cut short",
            ),
            (Failure::Stopped, "it was asked to stop"),
        ] {
            assert_eq!(atomos_error::said(&failure), expected);
        }
        let incomplete = Incomplete(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        assert!(
            incomplete
                .to_string()
                .starts_with("the server ended the connection before its response was whole"),
            "{incomplete}"
        );
    }

    /// The system's error and atomos's own TLS refusal are kept as the
    /// cause beneath, which a caller may ask (§5d rule 39).
    #[test]
    fn the_system_s_error_and_a_tls_refusal_are_kept_beneath() {
        let broken = Failure::Connection(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset by peer",
        ));
        assert_eq!(
            atomos_error::said(&broken),
            "the connection failed: reset by peer"
        );
        assert!(!broken.device_gone());
        let gone = Failure::Connection(std::io::Error::from(std::io::ErrorKind::NotConnected));
        assert!(gone.device_gone());
        let refused = Failure::Refused(std::io::Error::other("no root is trusted"));
        assert_eq!(
            atomos_error::said(&refused),
            "TLS refused the server: no root is trusted"
        );
    }
}
