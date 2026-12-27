// SPDX-License-Identifier: Apache-2.0

//! The API's `Status` (`meta.k8s.io/v1`, the API conventions' "Response
//! Status Kind"): what the API server answers a request it refuses with --
//! its HTTP code, a reason the conventions list (`Conflict`, `NotFound`,
//! `Forbidden`, `Invalid`, ...) and a message for a person. Read by one
//! reader ([`read`]); a refusal whose body is no `Status` is its code alone
//! ([`Refusal::of_code`]).

use std::fmt;

use serde::Deserialize;

/// Why a body is no `Status`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is no JSON of the form a `Status` has.
    #[error("the answer is no Status of the API's")]
    Unread(#[source] atomos_json::Error),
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
}

impl Refusal {
    /// A refusal known by its HTTP status alone: its body was no `Status`.
    #[must_use]
    pub fn of_code(code: u16) -> Self {
        Self {
            code,
            reason: String::new(),
            message: String::new(),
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
        Ok(())
    }
}

/// A `Status` as the API writes it, the members this reader takes.
#[derive(Deserialize)]
struct Written {
    kind: String,
    #[serde(default)]
    code: i64,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    message: String,
}

/// The refusal `input`, a `Status` as the API server answers it, says.
///
/// # Errors
///
/// [`Error`] where `input` is no `Status`, or its code no HTTP status.
pub fn read(input: &[u8]) -> Result<Refusal, Error> {
    let written: Written = atomos_json::from_slice(input).map_err(Error::Unread)?;
    if written.kind != "Status" {
        return Err(Error::OtherKind { kind: written.kind });
    }
    let code = u16::try_from(written.code)
        .ok()
        .filter(|code| (100..600).contains(code))
        .ok_or(Error::Uncoded { code: written.code })?;
    Ok(Refusal {
        code,
        reason: written.reason,
        message: written.message,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, Refusal, read};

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
        assert!(matches!(read(b"<html>"), Err(Error::Unread(_))));
        assert!(matches!(
            read(br#"{"kind":"Lease"}"#),
            Err(Error::OtherKind { kind }) if kind == "Lease"
        ));
        for code in [0, 99, 600, -1, 70_000] {
            let text = format!(r#"{{"kind":"Status","code":{code}}}"#);
            assert!(matches!(
                read(text.as_bytes()),
                Err(Error::Uncoded { code: said }) if said == code
            ));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-KUBERNETES-2. Technique: property. Oracle: invariant.
        #[test]
        fn any_input_is_read_or_refused_and_never_panics(input in any::<Vec<u8>>()) {
            if let Ok(read) = read(&input) {
                proptest::prop_assert!((100..600).contains(&read.code));
            }
        }
    }
}
