// SPDX-License-Identifier: Apache-2.0

//! What the one HTTPS client failed with, said in words of its own: one
//! variant a condition, each naming what it concerns -- the host, or its
//! host and port -- and never the address, a header or a body it was
//! handed (§6).
//!
//! An address may carry a secret -- a key in a query, a token in a path --
//! and so may a header. An error of a crate a secret passes through holds
//! no cause that could echo it (the lint stage's rule §6 secret causes,
//! `atomos-conformance`), so every request of the one client fails as a
//! [`Failure`]: a time that passed, by the step it ended and the time it
//! was given ([`Late`]); the system's error or the resolver's beneath the
//! host it concerns; the TLS refusal of atomos's own TLS client
//! (`atomos-https`'s connections); atomos-http's refusal of an answer --
//! which names a line and a limit, never a byte of what it read -- or of
//! an address, which names a component and a byte's place in it. Another
//! program's words -- the C library's, the kernel's -- are a cause beneath
//! atomos's sentence, said once.

use std::fmt;
use std::io;
use std::time::Duration;

use crate::client::Unaddressed;

atomos_error::error! {
    /// A failure of a request over the one HTTPS client, said without anything
    /// the request carried.
    #[derive(Debug)]
    pub enum Failure {
        /// A step ended at the time it was given, or at the whole request's.
        #[error("{0}")]
        Late(Late),
        /// The machine's resolver could not be asked, or failed: its failure,
        /// by its code, beneath.
        #[error("the machine's resolver could not look {host} up")]
        Unresolved {
            /// The host looked up.
            host: String,
            /// The resolver's failure.
            #[source]
            cause: io::Error,
        },
        /// The host has no address the machine's resolver knows: it said the
        /// name is unknown (`EAI_NONAME`) -- its words beneath --, or answered
        /// none.
        #[error("the machine's resolver knows no address of {host}")]
        Unfound {
            /// The host looked up.
            host: String,
            /// The resolver's words, where it said the name unknown.
            #[source]
            cause: Option<io::Error>,
        },
        /// The host has addresses, none of them IPv4, and the program connects
        /// over IPv4 alone ([`crate::policy::Family::V4`]).
        #[error(
            "the machine's resolver knows no IPv4 address of {host}, and its program connects over IPv4 alone"
        )]
        Unfamiliar {
            /// The host looked up.
            host: String,
        },
        /// No address of the host took a connection: the system's error of the
        /// last one tried beneath.
        #[error("no connection to {at} could be made")]
        Unconnected {
            /// The host and port connected to.
            at: String,
            /// Why the last address tried took none.
            #[source]
            cause: io::Error,
        },
        /// The connection broke, or could not be read or written: the system's
        /// error, or the end of a connection before its answer, beneath.
        #[error("the connection to {at} failed")]
        Connection {
            /// The host and port of the connection.
            at: String,
            /// The system's error, or what ended it.
            #[source]
            cause: io::Error,
        },
        /// The proxy a request was asked through refused it or failed:
        /// `atomos-https`'s refusal of a proxy, which names the proxy, held as
        /// the system's kind of error holds a cause, which
        /// `atomos_https::refused_by_proxy` reads.
        #[error(transparent)]
        Proxy(io::Error),
        /// atomos's TLS client refused the server: `atomos-https`'s refusal,
        /// held beneath as the system's kind of error holds a cause, which
        /// `atomos_https::device_refusal` reads for a device's.
        #[error("TLS refused the server {at}")]
        Refused {
            /// The host and port of the server.
            at: String,
            /// The refusal.
            #[source]
            cause: io::Error,
        },
        /// The address, or one it was redirected to, is a plain HTTP one, and
        /// the request is made over HTTPS alone ([`crate::policy::Scheme::Https`]).
        #[error("the address of {host} is a plain HTTP one, and the request is made over HTTPS alone")]
        Insecure {
            /// The address's host.
            host: String,
        },
        /// The address names a host its program does not reach
        /// ([`crate::policy::Reach`]): nothing was sent.
        #[error("the address names {host}, a host its program does not reach")]
        Unreached {
            /// The address's host.
            host: String,
        },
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
        /// A redirect asked for once the request had been redirected as often
        /// as its program follows ([`crate::policy::Policy::redirects`]): a
        /// loop, or a chain longer than the program allows.
        #[error(
            "{at} redirected the request once more after {most} redirects, the most its program follows"
        )]
        Redirects {
            /// The host and port whose answer redirected it once more.
            at: String,
            /// The most redirects its program follows.
            most: u32,
        },
        /// A redirect whose `Location` resolves to no address a request is
        /// made to: why, beneath.
        #[error("{at} redirected the request to an address no request is made to")]
        Unlocated {
            /// The host and port whose answer redirected it.
            at: String,
            /// Why the address it named is none.
            #[source]
            cause: Unaddressed,
        },
        /// The address the request was made to is none a request is made to:
        /// why, beneath -- a component and a byte's place, never the address.
        #[error("the address is none a request is made to")]
        Unaddressed(#[source] Unaddressed),
        /// The server's answer is none atomos-http reads: a head past its
        /// limits or out of its grammar, a framing two readers could read
        /// apart, a content that breaks its framing (decision 0395).
        #[error("the answer of {at} is no HTTP/1.1")]
        Malformed {
            /// The host and port of the server.
            at: String,
            /// atomos-http's refusal.
            #[source]
            cause: atomos_http::client::Failed,
        },
        /// The request is none HTTP/1.1 writes: a header's name or value out
        /// of its grammar, or one the client writes itself -- the framing's,
        /// the connection's.
        #[error("the request to {at} is none HTTP/1.1 writes")]
        Unwritable {
            /// The host and port it is made to.
            at: String,
            /// atomos-http's refusal.
            #[source]
            cause: atomos_http::Invalid,
        },
        /// The request's body is not as its head framed it: longer or shorter
        /// than the length it said.
        #[error("the request's body to {at} is not as its head framed it")]
        Unsent {
            /// The host and port it is made to.
            at: String,
            /// atomos-http's refusal.
            #[source]
            cause: atomos_http::Unwritten,
        },
        /// The reader of a request's body sent as it is read
        /// ([`crate::Request::send_from`]) failed: its error beneath.
        #[error("the request's body could not be read")]
        BodyUnread(#[source] io::Error),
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
    }
}

impl Failure {
    /// Whether the device a request went to is no longer attached: a
    /// link's [`io::ErrorKind::NotConnected`], never a time run out
    /// ([`crate::Links`]).
    #[must_use]
    pub fn device_gone(&self) -> bool {
        matches!(self, Self::Connection { cause, .. } if cause.kind() == io::ErrorKind::NotConnected)
    }
}

/// A step of a request that is given a time of its own
/// ([`crate::policy::Steps`]), or the answer's body, given its
/// [`crate::Bound::within`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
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
    /// Receiving the answer's body.
    Body,
}

/// The time a step was given, and whose it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given {
    /// The step's own: its policy's or its request's step time, or the
    /// body's [`crate::Bound::within`].
    Step(Duration),
    /// The whole request's ([`crate::policy::Policy::deadline`], or the
    /// request's own), which ended first.
    Request(Duration),
}

impl Given {
    /// How long it is.
    #[must_use]
    pub const fn duration(self) -> Duration {
        match self {
            Self::Step(given) | Self::Request(given) => given,
        }
    }
}

/// How much of an answer's body came before it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Came {
    /// The bytes of its content that came.
    pub bytes: u64,
    /// The length its head stated, where it stated one.
    pub of: Option<u64>,
}

/// The unit of `count` bytes as it is said: one `byte`, any other count
/// `bytes`.
pub(crate) const fn bytes(count: u64) -> &'static str {
    if count == 1 { "byte" } else { "bytes" }
}

impl fmt::Display for Came {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unit = bytes(self.bytes);
        match self.of {
            Some(of) => write!(formatter, "{} {unit} of {of} came", self.bytes),
            None => write!(formatter, "{} {unit} came", self.bytes),
        }
    }
}

/// A step that ended at the time it was given: where it was bound, what
/// it was doing, the time, and -- for an answer's body -- how much of
/// it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Late {
    /// What the step concerned: the host the resolver was asked for, for
    /// [`Step::Resolve`]; for every other step the host and port it was
    /// bound for -- a proxy's where it went to one.
    pub at: String,
    /// The step under way.
    pub step: Step,
    /// The time that ended it.
    pub given: Given,
    /// How much of the answer's body came, where the step is its body.
    pub came: Option<Came>,
}

impl fmt::Display for Late {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = &self.at;
        let under_way = match self.step {
            Step::Resolve => format!("the machine's resolver gave no address of {at}"),
            Step::Connect => format!("no connection to {at} was made"),
            Step::Send => format!("the request was not sent to {at}"),
            Step::SendBody => format!("the request's body was not sent to {at}"),
            Step::Answer => format!("{at} had not begun its answer"),
            Step::Body => format!("the answer of {at} had not arrived whole"),
        };
        let given = Interval(self.given.duration());
        write!(formatter, "{under_way} within {given}")?;
        if matches!(self.given, Given::Request(_)) {
            formatter.write_str(", the time the whole request is given")?;
        }
        match self.came {
            Some(came) => write!(formatter, ": {came}"),
            None => Ok(()),
        }
    }
}

/// A time as a person reads it, by its number and unit: `250 ms`, `1.5 s`,
/// `30 s` -- milliseconds below a second, to the microsecond; seconds
/// above, to the millisecond. The workspace's one form of a duration is
/// atomos-time-notation's (lane clocklocale2), on none of this crate's
/// bases yet: this one goes there with it (05-durationonce).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Interval(pub(crate) Duration);

impl fmt::Display for Interval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// `whole` and `fraction` of `digits` places, the fraction's
        /// trailing zeros left out.
        fn decimal(
            formatter: &mut fmt::Formatter<'_>,
            whole: u128,
            fraction: u128,
            digits: usize,
            unit: &str,
        ) -> Result<(), fmt::Error> {
            if fraction == 0 {
                return write!(formatter, "{whole} {unit}");
            }
            let written = format!("{fraction:0digits$}");
            write!(
                formatter,
                "{whole}.{} {unit}",
                written.trim_end_matches('0')
            )
        }
        let micros = self.0.as_micros();
        if micros < 1_000_000 {
            decimal(formatter, micros / 1000, micros % 1000, 3, "ms")
        } else {
            let millis = self.0.as_millis();
            decimal(formatter, millis / 1000, millis % 1000, 3, "s")
        }
    }
}

atomos_error::error! {
    /// The connection ended without TLS's closure before the answer was whole
    /// by its framing (RFC 9112 section 9.8; decision 0261, amended
    /// 2026-12-23): what came before it may be cut short anywhere.
    #[error(
        "the server ended the connection before its response was whole, without TLS's \
         close_notify (RFC 9112 section 9.8)"
    )]
    #[derive(Debug)]
    pub struct Incomplete(#[source] pub io::Error);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Came, Failure, Given, Incomplete, Interval, Late, Step};
    use crate::client::Unaddressed;

    /// The host and port every case of these tests concerns.
    const AT: &str = "registry.test:443";

    /// Each step's sentence, as a person reads it, by the time it was
    /// given and whose that time is: the step's own, or the whole
    /// request's. Technique: every step, each kind of time. Oracle: the
    /// sentences, written out.
    #[test]
    fn a_late_step_says_what_was_under_way_where_and_the_time_it_was_given() {
        for (step, at, said) in [
            (
                Step::Resolve,
                "registry.test",
                "the machine's resolver gave no address of registry.test within 2 s",
            ),
            (
                Step::Connect,
                AT,
                "no connection to registry.test:443 was made within 2 s",
            ),
            (
                Step::Send,
                AT,
                "the request was not sent to registry.test:443 within 2 s",
            ),
            (
                Step::SendBody,
                AT,
                "the request's body was not sent to registry.test:443 within 2 s",
            ),
            (
                Step::Answer,
                AT,
                "registry.test:443 had not begun its answer within 2 s",
            ),
            (
                Step::Body,
                AT,
                "the answer of registry.test:443 had not arrived whole within 2 s",
            ),
        ] {
            let late = Late {
                at: at.to_owned(),
                step,
                given: Given::Step(Duration::from_secs(2)),
                came: None,
            };
            assert_eq!(atomos_error::said(&Failure::Late(late.clone())), said);
            let whole = Late {
                given: Given::Request(Duration::from_secs(2)),
                ..late
            };
            assert_eq!(
                whole.to_string(),
                format!("{said}, the time the whole request is given")
            );
        }
        let body = Late {
            at: AT.to_owned(),
            step: Step::Body,
            given: Given::Step(Duration::from_millis(1500)),
            came: Some(Came {
                bytes: 5,
                of: Some(100),
            }),
        };
        assert_eq!(
            body.to_string(),
            "the answer of registry.test:443 had not arrived whole within 1.5 s: 5 bytes of 100 came"
        );
        assert_eq!(
            Given::Request(Duration::from_secs(9)).duration(),
            Duration::from_secs(9)
        );
    }

    /// How much of a body came, by its count and the length its head
    /// stated, where it stated one; one byte said in the singular.
    /// Technique: boundary of the count. Oracle: the sentences.
    #[test]
    fn what_came_is_said_by_its_count_and_the_length_stated() {
        for (came, said) in [
            (
                Came {
                    bytes: 0,
                    of: Some(4),
                },
                "0 bytes of 4 came",
            ),
            (
                Came {
                    bytes: 1,
                    of: Some(4),
                },
                "1 byte of 4 came",
            ),
            (Came { bytes: 1, of: None }, "1 byte came"),
            (Came { bytes: 9, of: None }, "9 bytes came"),
        ] {
            assert_eq!(came.to_string(), said);
        }
    }

    /// A time by its number and unit: milliseconds below a second, seconds
    /// from one, each without trailing zeros. Technique: boundaries of
    /// the units and of the places. Oracle: the forms, written out.
    #[test]
    fn a_time_is_said_by_its_number_and_unit() {
        for (time, said) in [
            (Duration::ZERO, "0 ms"),
            (Duration::from_micros(250), "0.25 ms"),
            (Duration::from_micros(1), "0.001 ms"),
            (Duration::from_millis(300), "300 ms"),
            (Duration::from_micros(999_999), "999.999 ms"),
            (Duration::from_secs(1), "1 s"),
            (Duration::from_millis(1500), "1.5 s"),
            (Duration::from_millis(2_001), "2.001 s"),
            (Duration::from_nanos(2_000_000_900), "2 s"),
            (Duration::from_secs(120), "120 s"),
        ] {
            assert_eq!(Interval(time).to_string(), said, "{time:?}");
        }
    }

    /// §6: no failure says what the request carried; each names the host,
    /// or its host and port, it concerns. Technique: one case per kind of
    /// failure. Oracle: each one's words, written out.
    #[test]
    fn a_failure_says_its_condition_and_its_host_and_never_what_the_request_carried() {
        let at = || AT.to_owned();
        for (failure, expected) in [
            (
                Failure::Insecure {
                    host: "registry.test".to_owned(),
                },
                "the address of registry.test is a plain HTTP one, and the request is made over HTTPS alone",
            ),
            (
                Failure::Unfound {
                    host: "registry.test".to_owned(),
                    cause: None,
                },
                "the machine's resolver knows no address of registry.test",
            ),
            (
                Failure::Unfamiliar {
                    host: "registry.test".to_owned(),
                },
                "the machine's resolver knows no IPv4 address of registry.test, \
                 and its program connects over IPv4 alone",
            ),
            (
                Failure::Unreached {
                    host: "registry.test".to_owned(),
                },
                "the address names registry.test, a host its program does not reach",
            ),
            (
                Failure::Redirects { at: at(), most: 5 },
                "registry.test:443 redirected the request once more after 5 redirects, the most its program follows",
            ),
            (
                Failure::Unlocated {
                    at: at(),
                    cause: Unaddressed::Scheme,
                },
                "registry.test:443 redirected the request to an address no request is made to: \
                 it is no absolute http or https address",
            ),
            (
                Failure::Unaddressed(Unaddressed::Scheme),
                "the address is none a request is made to: it is no absolute http or https address",
            ),
            (
                Failure::Malformed {
                    at: at(),
                    cause: atomos_http::client::Failed::Interim { most: 16 },
                },
                "the answer of registry.test:443 is no HTTP/1.1: the server sent more than 16 interim answers",
            ),
            (
                Failure::Unwritable {
                    at: at(),
                    cause: atomos_http::Invalid::FieldName,
                },
                "the request to registry.test:443 is none HTTP/1.1 writes: a field's name is a token (RFC 9110 section 5.1)",
            ),
            (
                Failure::Unsent {
                    at: at(),
                    cause: atomos_http::Unwritten::Short { left: 5 },
                },
                "the request's body to registry.test:443 is not as its head framed it: \
                 the content ended 5 bytes short of its Content-Length",
            ),
            (
                Failure::Unbounded,
                "the device's answer says no end of its content, and a link never closes",
            ),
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

    /// The system's error, the resolver's, a proxy's refusal and atomos's
    /// own TLS refusal are kept as the cause beneath, which a caller may
    /// ask (§5d rule 39), said once. Technique: one case per kind of cause.
    /// Oracle: the sentences, written out.
    #[test]
    fn the_system_s_error_and_a_tls_refusal_are_kept_beneath() {
        let at = || AT.to_owned();
        let broken = Failure::Connection {
            at: at(),
            cause: std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer"),
        };
        assert_eq!(
            atomos_error::said(&broken),
            "the connection to registry.test:443 failed: reset by peer"
        );
        assert!(!broken.device_gone());
        let gone = Failure::Connection {
            at: "localhost:80".to_owned(),
            cause: std::io::Error::from(std::io::ErrorKind::NotConnected),
        };
        assert!(gone.device_gone());
        assert!(
            !Failure::BodyUnread(std::io::Error::from(std::io::ErrorKind::NotConnected))
                .device_gone()
        );
        for (failure, said) in [
            (
                Failure::Refused {
                    at: at(),
                    cause: std::io::Error::other("no root is trusted"),
                },
                "TLS refused the server registry.test:443: no root is trusted",
            ),
            (
                Failure::Unconnected {
                    at: at(),
                    cause: std::io::Error::other("refused"),
                },
                "no connection to registry.test:443 could be made: refused",
            ),
            (
                Failure::Unresolved {
                    host: "registry.test".to_owned(),
                    cause: std::io::Error::other("Temporary failure in name resolution"),
                },
                "the machine's resolver could not look registry.test up: \
                 Temporary failure in name resolution",
            ),
            (
                Failure::Unfound {
                    host: "registry.test".to_owned(),
                    cause: Some(std::io::Error::other("Name or service not known")),
                },
                "the machine's resolver knows no address of registry.test: \
                 Name or service not known",
            ),
            (
                Failure::Proxy(std::io::Error::other("the proxy refused the tunnel")),
                "the proxy refused the tunnel",
            ),
            (
                Failure::BodyUnread(std::io::Error::other("the file was removed")),
                "the request's body could not be read: the file was removed",
            ),
        ] {
            assert_eq!(atomos_error::said(&failure), said);
        }
    }
}
