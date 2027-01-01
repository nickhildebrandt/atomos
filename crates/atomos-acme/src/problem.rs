// SPDX-License-Identifier: Apache-2.0

//! A problem document (RFC 7807, as RFC 8555 section 6.7 uses it): how a
//! server says why it refused, its kind one of the ACME error types of the
//! registry `urn:ietf:params:acme:error:` (RFC 8555 section 9.7.4), with
//! the HTTP status each is answered with.

use serde::{Deserialize, Serialize};

use crate::resource::Identifier;

/// The prefix of every ACME error type.
const PREFIX: &str = "urn:ietf:params:acme:error:";

/// A kind of problem: an ACME error type, or another a server names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// The request named an account that does not exist.
    AccountDoesNotExist,
    /// The certificate an order says it replaces was replaced already
    /// (RFC 9773 section 5).
    AlreadyReplaced,
    /// The certificate was revoked already.
    AlreadyRevoked,
    /// A `device-attest-01` attestation statement is unacceptable
    /// (draft-ietf-acme-device-attest-03 section 8).
    BadAttestationStatement,
    /// The certificate signing request is unacceptable.
    BadCsr,
    /// The nonce is not one the server issued, or was used.
    BadNonce,
    /// The public key is unacceptable.
    BadPublicKey,
    /// The revocation reason is not allowed.
    BadRevocationReason,
    /// The JWS algorithm is not supported.
    BadSignatureAlgorithm,
    /// A CAA record forbids issuance.
    Caa,
    /// Several problems, in `subproblems`.
    Compound,
    /// The server could not connect to validate.
    Connection,
    /// DNS failed during validation.
    Dns,
    /// An External Account Binding is required.
    ExternalAccountRequired,
    /// The response to a challenge was not right.
    IncorrectResponse,
    /// A contact URL is invalid.
    InvalidContact,
    /// The request is malformed.
    Malformed,
    /// The order is not ready to be finalized.
    OrderNotReady,
    /// A rate limit was exceeded.
    RateLimited,
    /// The server will not issue for the identifier.
    RejectedIdentifier,
    /// The server failed.
    ServerInternal,
    /// TLS failed during validation.
    Tls,
    /// The client is not authorized.
    Unauthorized,
    /// A contact URL's scheme is not supported.
    UnsupportedContact,
    /// The identifier's type is not supported.
    UnsupportedIdentifier,
    /// A person must act: agree to new terms, for one.
    UserActionRequired,
    /// Another type, by its URI.
    Other(String),
}

/// Every ACME error type of RFC 8555 section 6.7, RFC 9773 and
/// draft-ietf-acme-device-attest-03, by its name in the registry.
const KINDS: [(Kind, &str); 26] = [
    (Kind::AccountDoesNotExist, "accountDoesNotExist"),
    (Kind::AlreadyReplaced, "alreadyReplaced"),
    (Kind::AlreadyRevoked, "alreadyRevoked"),
    (Kind::BadAttestationStatement, "badAttestationStatement"),
    (Kind::BadCsr, "badCSR"),
    (Kind::BadNonce, "badNonce"),
    (Kind::BadPublicKey, "badPublicKey"),
    (Kind::BadRevocationReason, "badRevocationReason"),
    (Kind::BadSignatureAlgorithm, "badSignatureAlgorithm"),
    (Kind::Caa, "caa"),
    (Kind::Compound, "compound"),
    (Kind::Connection, "connection"),
    (Kind::Dns, "dns"),
    (Kind::ExternalAccountRequired, "externalAccountRequired"),
    (Kind::IncorrectResponse, "incorrectResponse"),
    (Kind::InvalidContact, "invalidContact"),
    (Kind::Malformed, "malformed"),
    (Kind::OrderNotReady, "orderNotReady"),
    (Kind::RateLimited, "rateLimited"),
    (Kind::RejectedIdentifier, "rejectedIdentifier"),
    (Kind::ServerInternal, "serverInternal"),
    (Kind::Tls, "tls"),
    (Kind::Unauthorized, "unauthorized"),
    (Kind::UnsupportedContact, "unsupportedContact"),
    (Kind::UnsupportedIdentifier, "unsupportedIdentifier"),
    (Kind::UserActionRequired, "userActionRequired"),
];

impl Kind {
    /// Its URI, as a problem's `type` writes it.
    #[must_use]
    pub fn uri(&self) -> String {
        match self {
            Self::Other(uri) => uri.clone(),
            known => KINDS
                .iter()
                .find(|(kind, _)| kind == known)
                .map_or_else(String::new, |(_, name)| format!("{PREFIX}{name}")),
        }
    }

    /// The kind of a problem that names none: `about:blank`, the problem
    /// its status says (RFC 7807 section 4.2).
    #[must_use]
    pub fn blank() -> Self {
        Self::Other("about:blank".to_owned())
    }

    /// The kind `uri` names.
    #[must_use]
    pub fn read(uri: &str) -> Self {
        uri.strip_prefix(PREFIX)
            .and_then(|name| KINDS.iter().find(|(_, known)| *known == name))
            .map_or_else(|| Self::Other(uri.to_owned()), |(kind, _)| kind.clone())
    }

    /// The HTTP status it is answered with: 403 for a refusal of who asks
    /// or of when (`unauthorized`, `orderNotReady`,
    /// `externalAccountRequired`, `userActionRequired`), 409 for a
    /// certificate replaced already (RFC 9773 section 5), 429 for a rate
    /// limit, 500 for the server's own failure, and 400 for every other
    /// (RFC 8555 section 6.7 and its examples; RFC 9110 section 15).
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Unauthorized
            | Self::OrderNotReady
            | Self::ExternalAccountRequired
            | Self::UserActionRequired => 403,
            Self::AlreadyReplaced => 409,
            Self::RateLimited => 429,
            Self::ServerInternal => 500,
            _ => 400,
        }
    }
}

impl Serialize for Kind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.uri())
    }
}

impl<'de> Deserialize<'de> for Kind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::read(&String::deserialize(deserializer)?))
    }
}

atomos_error::error! {
    /// A problem document.
    #[error("{}: {detail}", kind.uri())]
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Problem {
        /// Its kind; `about:blank` where it names none (RFC 7807 section
        /// 3.1).
        #[serde(rename = "type", default = "Kind::blank")]
        pub kind: Kind,
        /// What went wrong, for a person.
        #[serde(default)]
        pub detail: String,
        /// The HTTP status it was answered with.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<u16>,
        /// The identifier it is about, in a subproblem.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<Box<Identifier>>,
        /// Its parts, in a `compound` problem.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub subproblems: Vec<Problem>,
        /// The algorithms a server takes, in a `badSignatureAlgorithm` (RFC
        /// 8555 section 6.2).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub algorithms: Vec<String>,
    }
}

impl Problem {
    /// A problem of `kind`, with `detail`, answered with the kind's status.
    #[must_use]
    pub fn new(kind: Kind, detail: impl Into<String>) -> Self {
        let status = Some(kind.status());
        Self {
            kind,
            detail: detail.into(),
            status,
            identifier: None,
            subproblems: Vec::new(),
            algorithms: Vec::new(),
        }
    }

    /// The HTTP status it is answered with: its own, or its kind's.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.status.unwrap_or_else(|| self.kind.status())
    }

    /// The problem `bytes`, a problem document, writes.
    ///
    /// # Errors
    ///
    /// [`crate::json::Malformed`], where it is none.
    pub fn read(bytes: &[u8]) -> Result<Self, crate::json::Malformed> {
        crate::json::read_bytes("a problem document", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{KINDS, Kind, Problem};
    use crate::resource::{Identifier, IdentifierKind};

    /// Verifies: REQ-ACME-9. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_8555_s_compound_example_is_read_with_its_subproblems() {
        // RFC 8555 section 6.7.1's example.
        let problem = Problem::read(
            br#"{
              "type": "urn:ietf:params:acme:error:malformed",
              "detail": "Some of the identifiers requested were rejected",
              "subproblems": [
                {
                  "type": "urn:ietf:params:acme:error:malformed",
                  "detail": "Invalid underscore in DNS name \"_example.org\"",
                  "identifier": { "type": "dns", "value": "_example.org" }
                },
                {
                  "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                  "detail": "This CA will not issue for \"example.net\"",
                  "identifier": { "type": "dns", "value": "example.net" }
                }
              ]
            }"#,
        )
        .expect("the example");
        assert_eq!(problem.kind, Kind::Malformed);
        assert_eq!(problem.http_status(), 400);
        assert_eq!(problem.subproblems.len(), 2);
        assert_eq!(
            problem
                .subproblems
                .get(1)
                .and_then(|sub| sub.identifier.clone()),
            Some(Box::new(Identifier {
                kind: IdentifierKind::Dns,
                value: "example.net".to_owned()
            }))
        );
        assert_eq!(
            problem.to_string(),
            "urn:ietf:params:acme:error:malformed: Some of the identifiers requested were rejected"
        );
        let again = Problem::read(&crate::json::write(&problem)).expect("again");
        assert_eq!(again, problem);
    }

    /// Verifies: REQ-ACME-9. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_registered_type_is_written_and_read_by_its_uri_with_its_status() {
        for (kind, name) in KINDS {
            let uri = kind.uri();
            assert_eq!(uri, format!("urn:ietf:params:acme:error:{name}"));
            assert_eq!(Kind::read(&uri), kind);
            let expected = match name {
                "unauthorized"
                | "orderNotReady"
                | "externalAccountRequired"
                | "userActionRequired" => 403,
                "alreadyReplaced" => 409,
                "rateLimited" => 429,
                "serverInternal" => 500,
                _ => 400,
            };
            assert_eq!(Problem::new(kind, "x").http_status(), expected);
        }
        let other = Kind::read("about:blank");
        assert_eq!(other, Kind::Other("about:blank".to_owned()));
        assert_eq!(other.uri(), "about:blank");
        assert_eq!(other.status(), 400);
        assert_eq!(
            Kind::read("urn:ietf:params:acme:error:noSuchType"),
            Kind::Other("urn:ietf:params:acme:error:noSuchType".to_owned())
        );
        let unstated = Problem::read(br#"{"type": "urn:ietf:params:acme:error:rateLimited"}"#)
            .expect("a problem");
        assert_eq!((unstated.status, unstated.http_status()), (None, 429));
        // A document that names no type is `about:blank`'s, the problem its
        // status says (RFC 7807 section 3.1).
        let blank = Problem::read(br#"{"detail": "slow down", "status": 429}"#).expect("a problem");
        assert_eq!(
            (blank.http_status(), blank.kind, blank.detail.as_str()),
            (429, Kind::blank(), "slow down")
        );
        assert!(Problem::read(b"\"slow down\"").is_err());
    }
}
