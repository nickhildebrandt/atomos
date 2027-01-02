// SPDX-License-Identifier: Apache-2.0

//! The API's `Status` (`meta.k8s.io/v1`, the API conventions' "Response
//! Status Kind"): what the API server answers a request it refuses with --
//! its HTTP code, a reason the conventions list (`Conflict`, `NotFound`,
//! `Forbidden`, `Invalid`, ...) and a message for a person. Read by one
//! reader ([`read`]); a refusal whose body is no `Status` is its code alone
//! ([`Refusal::of_code`]). Where a `Status` is no JSON, or none of a
//! `Status`'s form, the refusal says where it stops being so and never
//! what it holds ([`NotJson`]): a refusal of a write may answer with what
//! was written. What a `Status` holds beyond the members read here is
//! skipped, never copied.

use std::fmt;
use std::time::Duration;

use serde::Deserialize;

use crate::NotJson;

atomos_error::error! {
    /// Why a body is no `Status`.
    #[derive(Debug)]
    pub enum Error {
        /// It is no JSON, or none of the form a `Status` has.
        #[error(transparent)]
        NotJson(#[from] NotJson),
        /// It is an object of another kind.
        #[error("the answer is a {kind}, no Status")]
        OtherKind {
            /// The kind it says it is.
            kind: String,
        },
        /// Its code is no HTTP status.
        #[error("the Status's code {code} is no HTTP status")]
        Uncoded {
            /// The code it says.
            code: i64,
        },
    }
}

/// A refusal of the API server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Its HTTP status.
    pub code: u16,
    /// The reason the API conventions name it by; empty where it gives
    /// none.
    pub reason: String,
    /// What it says to a person; empty where it says nothing.
    pub message: String,
    /// How long the API server asks its client to wait before it asks
    /// again: the answer's `Retry-After` (RFC 9110 10.2.3, in seconds), or
    /// the `Status`'s `details.retryAfterSeconds` -- which the API
    /// conventions give a refusal of too many requests (429) and of a
    /// server that cannot answer now (503, 500 `ServerTimeout`); none where
    /// it asks for no wait. At most [`MOST_WAIT`] seconds.
    pub retry_after: Option<Duration>,
}

/// The longest wait read, in seconds: the most of the API's own
/// `retryAfterSeconds`, an `int32`. A wait asked beyond it is no wait read
/// -- a delay no client keeps, which a caller adding it to a time could
/// not even count.
pub const MOST_WAIT: u64 = 2_147_483_647;

impl Refusal {
    /// A refusal known by its HTTP status alone: its body was no `Status`.
    #[must_use]
    pub fn of_code(code: u16) -> Self {
        Self {
            code,
            reason: String::new(),
            message: String::new(),
            retry_after: None,
        }
    }

    /// Whether it refuses a write whose version is no longer the object's:
    /// the API's compare-and-swap lost.
    #[must_use]
    pub fn conflict(&self) -> bool {
        self.code == 409 && self.reason == "Conflict"
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "HTTP {}", self.code)?;
        if !self.reason.is_empty() {
            write!(formatter, " {}", self.reason)?;
        }
        if !self.message.is_empty() {
            write!(formatter, ": {}", self.message)?;
        }
        if let Some(wait) = self.retry_after {
            write!(formatter, " (asked again after {} s)", wait.as_secs())?;
        }
        Ok(())
    }
}

/// The wait a `Retry-After` header's value asks for, read `now` seconds
/// after 1970 by atomos-http's one reader of it (RFC 9110 10.2.3): its
/// delay in seconds, the form the API server writes, or the time until the
/// HTTP date it names; none for a value that is neither, or a wait beyond
/// [`MOST_WAIT`], this client's own bound on it.
#[must_use]
pub fn retry_after(header: &str, now: u64) -> Option<Duration> {
    waited(atomos_http::retry_after(header, now)?)
}

/// `seconds` as a wait, where it is one read ([`MOST_WAIT`]).
fn waited(seconds: u64) -> Option<Duration> {
    (seconds <= MOST_WAIT).then(|| Duration::from_secs(seconds))
}

/// A `Status` as the API writes it, the members this reader takes; every
/// other member skipped unread.
#[derive(Deserialize)]
struct Written {
    kind: String,
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    details: Option<Details>,
}

/// A `Status`'s `details`, the member this reader takes.
#[derive(Deserialize)]
struct Details {
    #[serde(default, rename = "retryAfterSeconds")]
    retry_after_seconds: Option<u64>,
}

/// The refusal `input`, a `Status` as the API server answers it, says.
///
/// # Errors
///
/// [`Error`] where `input` is no `Status`, or its code no HTTP status.
pub fn read(input: &[u8]) -> Result<Refusal, Error> {
    let written: Written = atomos_json::from_slice(input).map_err(|error| NotJson::of(&error))?;
    if written.kind != "Status" {
        return Err(Error::OtherKind { kind: written.kind });
    }
    // A code absent or null is none: 0, no HTTP status.
    let said = written.code.unwrap_or_default();
    let code = u16::try_from(said)
        .ok()
        .filter(|code| (100..600).contains(code))
        .ok_or(Error::Uncoded { code: said })?;
    Ok(Refusal {
        code,
        reason: written.reason.unwrap_or_default(),
        message: written.message.unwrap_or_default(),
        retry_after: written
            .details
            .and_then(|details| details.retry_after_seconds)
            .and_then(waited),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{Just, any, prop_oneof, proptest};

    use super::{Error, MOST_WAIT, Refusal, read, retry_after};
    use crate::NotJson;

    /// Whether `said` is a refusal of an answer whose JSON is of another
    /// form than a `Status`'s, on its first line.
    fn misshaped(said: &Result<Refusal, Error>) -> bool {
        matches!(
            said,
            Err(Error::NotJson(NotJson { why, line: 1, .. }))
                if *why == "a value is not what the document holds there"
        )
    }

    /// Verifies: REQ-KUBERNETES-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_status_is_read_with_its_code_reason_and_message() {
        let read = read(
            br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure",
                "message":"Operation cannot be fulfilled on leases.coordination.k8s.io \"db\": the object has been modified; please apply your changes to the latest version and try again",
                "reason":"Conflict","details":{"name":"db","group":"coordination.k8s.io","kind":"leases"},"code":409}"#,
        )
        .expect("a Status");
        assert!(read.conflict());
        assert_eq!(read.code, 409);
        assert!(read.to_string().starts_with(
            "HTTP 409 Conflict: Operation cannot be fulfilled on leases.coordination.k8s.io"
        ));
        // Another reason with the same code is no conflict of versions.
        let exists = read_of(r#"{"kind":"Status","code":409,"reason":"AlreadyExists"}"#);
        assert!(!exists.conflict());
        assert_eq!(exists.to_string(), "HTTP 409 AlreadyExists");
        assert_eq!(Refusal::of_code(502).to_string(), "HTTP 502");
    }

    fn read_of(text: &str) -> Refusal {
        read(text.as_bytes()).expect("a Status")
    }

    /// Verifies: REQ-KUBERNETES-2. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_no_status_is_refused_by_its_cause() {
        assert_eq!(
            read(b"<html>").expect_err("refused").to_string(),
            "the answer is no JSON of the form asked: it is no JSON, at line 1, column 1"
        );
        for answer in [
            &br#""Status""#[..],
            br#"{"code":409}"#,
            br#"{"kind":5}"#,
            br#"{"kind":"Status","code":"409"}"#,
            br#"{"kind":"Status","code":409,"message":["a"]}"#,
            br#"{"kind":"Status","code":429,"details":"soon"}"#,
            br#"{"kind":"Status","code":429,"details":{"retryAfterSeconds":-1}}"#,
            br#"{"kind":"Status","code":429,"details":{"retryAfterSeconds":1.5}}"#,
        ] {
            assert!(
                misshaped(&read(answer)),
                "{}",
                String::from_utf8_lossy(answer)
            );
        }
        assert!(matches!(
            read(br#"{"kind":"Lease"}"#),
            Err(Error::OtherKind { kind }) if kind == "Lease"
        ));
        for absent in [r#"{"kind":"Status"}"#, r#"{"kind":"Status","code":null}"#] {
            assert!(matches!(
                read(absent.as_bytes()),
                Err(Error::Uncoded { code: 0 })
            ));
        }
        for code in [0, 99, 600, -1, 70_000] {
            let text = format!(r#"{{"kind":"Status","code":{code}}}"#);
            assert!(matches!(
                read(text.as_bytes()),
                Err(Error::Uncoded { code: said }) if said == code
            ));
        }
    }

    /// Verifies: REQ-KUBERNETES-9. Technique: partition -- a `Status`
    /// that asks for a wait, one that asks for none. Oracle: specification
    /// (Kubernetes' API conventions: `details.retryAfterSeconds` of a 429
    /// and a 503).
    #[test]
    fn a_status_s_asked_wait_is_read_with_it() {
        let throttled = read(
            br#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"Too many requests, please try again later.","reason":"TooManyRequests","details":{"retryAfterSeconds":3},"code":429}"#,
        )
        .expect("a Status");
        assert_eq!(throttled.retry_after, Some(Duration::from_secs(3)));
        assert_eq!(
            throttled.to_string(),
            "HTTP 429 TooManyRequests: Too many requests, please try again later. (asked again \
             after 3 s)"
        );
        let none = read(br#"{"kind":"Status","code":503,"details":{"retryAfterSeconds":null}}"#)
            .expect("a Status");
        assert_eq!(none.retry_after, None);
        // The most the API's int32 holds is read; one more is no wait.
        let most = format!(
            r#"{{"kind":"Status","code":429,"details":{{"retryAfterSeconds":{MOST_WAIT}}}}}"#
        );
        assert_eq!(
            read_of(&most).retry_after,
            Some(Duration::from_secs(MOST_WAIT))
        );
        let beyond = format!(
            r#"{{"kind":"Status","code":429,"details":{{"retryAfterSeconds":{}}}}}"#,
            MOST_WAIT + 1
        );
        assert_eq!(read_of(&beyond).retry_after, None);
    }

    /// Verifies: REQ-KUBERNETES-9. Technique: boundary -- no digit, one,
    /// the most wait read and one past it, the largest of 64 bits and one
    /// past it, a sign, a date ahead and one gone by. Oracle: specification
    /// (RFC 9110 10.2.3: `Retry-After` is a delay in seconds of digits
    /// alone, or an HTTP date; the API's `retryAfterSeconds` an `int32`).
    #[test]
    fn a_retry_after_header_is_a_delay_or_a_date() {
        // 2026-10-21 07:28:00 UTC, the moment of the date below.
        const AT: u64 = 1_792_567_680;
        assert_eq!(retry_after(" 0 ", AT), Some(Duration::ZERO));
        assert_eq!(retry_after("7", AT), Some(Duration::from_secs(7)));
        assert_eq!(
            retry_after("2147483647", AT),
            Some(Duration::from_secs(MOST_WAIT))
        );
        let date = "Wed, 21 Oct 2026 07:28:00 GMT";
        let ahead = retry_after(date, AT - 60).map(|wait| wait.as_secs());
        assert_eq!(ahead, Some(60));
        assert_eq!(retry_after(date, AT + 60), Some(Duration::ZERO));
        for refused in [
            "",
            "2147483648",
            "18446744073709551615",
            "18446744073709551616",
            "+7",
            "-7",
            "7.5",
            "Wed, 21 Oct 2026 07:28:00",
        ] {
            assert_eq!(retry_after(refused, AT), None, "{refused:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-KUBERNETES-2. Technique: property. Oracle: invariant.
        #[test]
        fn any_input_is_read_or_refused_and_never_panics(
            input in prop_oneof![
                any::<Vec<u8>>(),
                Just(br#"{"kind":"Status","code":409,"reason":"Conflict"}"#.to_vec()),
            ],
        ) {
            proptest::prop_assert!(read(&input).ok().is_none_or(|read| (100..600).contains(&read.code)));
        }
    }
}
