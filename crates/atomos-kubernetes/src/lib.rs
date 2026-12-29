// SPDX-License-Identifier: Apache-2.0

//! The one client of Kubernetes' API (decision 0389): synchronous, as
//! everything outside the desktop is (CONTRIBUTING.md §14), over the one
//! HTTPS client (`atomos-https`, Q-237) -- the cluster's servers' authority
//! its only anchor, a certificate the cluster's clients' authority issued
//! presented to the API server, no redirect followed, and every request
//! bounded, its answer read by the one bounded read. Every program of
//! atomos's that asks a cluster's API server asks through it, by its own
//! policy ([`atomos_http_agent::policy`]) and as a user of its own.
//!
//! It speaks the API's JSON as the API documents it and no more: an object
//! read ([`get`](Client::get)), a list of them by a label
//! ([`get`](Client::get) of a list's path), and an object written back
//! whole over what the API holds ([`replace`](Client::replace), an HTTP
//! `PUT` that names the version it replaces, the API's compare-and-swap).
//! A refusal is read as the API's `Status` ([`status`]), so that a conflict
//! -- the version replaced is no longer the one the API holds -- is told
//! from every other refusal. What it reads, it reads by one reader
//! ([`object::read`]), and each kind atomos uses is a view of its own on
//! what was read ([`lease`], [`node`], [`pod`]), which writes the object
//! back with every field it did not change as the API gave it.
//!
//! Not `kube-rs` and `k8s-openapi`: both are asynchronous, which §14 rules
//! out, and the latter compiles every kind of every API group in.
//!
//! ```
//! let read = atomos_kubernetes::status::read(
//!     br#"{"kind":"Status","apiVersion":"v1","status":"Failure",
//!          "message":"the object has been modified","reason":"Conflict","code":409}"#,
//! )?;
//! assert!(read.conflict());
//! # Ok::<(), atomos_kubernetes::status::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod lease;
pub mod node;
pub mod object;
pub mod pod;
pub mod status;

use atomos_cryptography::tls;
use atomos_http_agent::policy::{Policy, Scheme};
use atomos_http_agent::{Answer, Bound, Failure, Unread, Unsucceeded, succeeded};

use crate::status::Refusal;

/// The most of an answer read: a list of every node or every pod of a
/// site's cluster is far below it.
pub const MOST_ANSWERED: u64 = 4 << 20;

/// The content type of everything written: the API's JSON.
const JSON: &str = "application/json";

/// Why a request had no answer the caller can use.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The policy it was to ask by would take plain HTTP or follow a
    /// redirect, which a client of the API server never does: the server
    /// it trusts is the one it was given, over TLS.
    #[error("the policy of {program} would take plain HTTP or follow a redirect")]
    Unfit {
        /// The program whose policy it is.
        program: &'static str,
    },
    /// No client could be made of the servers' authority and the client's
    /// certificate.
    #[error("no client of the API server could be made")]
    Unagented(#[source] tls::Error),
    /// No answer came within the request's bound: whether a write was made
    /// is not known.
    #[error("the API server did not answer")]
    Unanswered(#[source] Failure),
    /// An answer came, and its body was not read whole within its bound.
    #[error("the API server's answer was not read")]
    Unread(#[source] Unread),
    /// The API server refused the request.
    #[error("the API server refused: {0}")]
    Refused(Refusal),
}

impl Error {
    /// Whether the API server refused the request as a conflict: the
    /// version a write named is no longer the object's.
    #[must_use]
    pub fn conflict(&self) -> bool {
        matches!(self, Self::Refused(refusal) if refusal.conflict())
    }

    /// Whether the API server has no such object.
    #[must_use]
    pub fn absent(&self) -> bool {
        matches!(self, Self::Refused(refusal) if refusal.code == 404)
    }
}

/// A client of one API server.
#[derive(Debug)]
pub struct Client {
    https: atomos_https::Client,
    server: String,
    bound: Bound,
}

impl Client {
    /// A client of the API server at `server` (`https://<host>:<port>`),
    /// asking by `policy` -- its program's, which takes HTTPS alone and
    /// follows no redirect -- trusting the servers' authority `authority`
    /// (PEM) alone and presenting `certified`. Each request is answered
    /// whole within the policy's deadline, or not at all; the answer's body
    /// is at most [`MOST_ANSWERED`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] where `policy` takes plain HTTP or follows a
    /// redirect; [`Error::Unagented`] where `authority` holds no
    /// certificate OpenSSL reads.
    pub fn new(
        policy: Policy,
        server: &str,
        authority: &str,
        certified: &tls::Certified,
    ) -> Result<Self, Error> {
        if policy.scheme() != Scheme::Https || policy.redirects() != 0 {
            return Err(Error::Unfit {
                program: policy.program(),
            });
        }
        let server = server.trim_end_matches('/').to_owned();
        let https = atomos_https::Client::trusting_only_presenting(policy, authority, certified)
            .map_err(Error::Unagented)?
            .reaching(&server);
        Ok(Self {
            https,
            server,
            bound: Bound::new(MOST_ANSWERED, policy.deadline()),
        })
    }

    /// The object or list at `path` (an API path, its query with it).
    ///
    /// # Errors
    ///
    /// [`Error`]: no answer, an answer not read, or a refusal.
    pub fn get(&self, path: &str) -> Result<Vec<u8>, Error> {
        answered(
            self.https
                .get(&format!("{}{path}", self.server))
                .header("Accept", JSON)
                .call(self.bound),
        )
    }

    /// `body`, an object as the API writes it, written over the object at
    /// `path` (`PUT`): the API's compare-and-swap where `body` names the
    /// version it replaces. The object as the API then holds it.
    ///
    /// # Errors
    ///
    /// [`Error`]: no answer, an answer not read, or a refusal -- a conflict
    /// where the version `body` names is no longer the object's
    /// ([`Error::conflict`]).
    pub fn replace(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, Error> {
        answered(
            self.https
                .put(&format!("{}{path}", self.server))
                .header("Accept", JSON)
                .header("Content-Type", JSON)
                .send(body, self.bound),
        )
    }
}

/// What `made` came to, judged by the one client's [`succeeded`]: the body
/// of a success, else the refusal its body says -- by the status alone
/// where the body is no `Status`.
fn answered(made: Result<Answer, Failure>) -> Result<Vec<u8>, Error> {
    succeeded(made).map_err(|unsucceeded| match unsucceeded {
        Unsucceeded::Unanswered(failure) => Error::Unanswered(failure),
        Unsucceeded::Unread(unread) => Error::Unread(unread),
        Unsucceeded::Unsuccessful { status: code, body } => {
            Error::Refused(status::read(&body).unwrap_or_else(|_| Refusal::of_code(code)))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, answered};
    use crate::status::Refusal;

    /// Verifies: REQ-KUBERNETES-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_is_a_conflict_or_an_absence_by_its_code_and_reason() {
        let conflict = Error::Refused(Refusal {
            code: 409,
            reason: "Conflict".to_owned(),
            message: String::new(),
        });
        assert!(conflict.conflict() && !conflict.absent());
        let absent = Error::Refused(Refusal::of_code(404));
        assert!(absent.absent() && !absent.conflict());
        let unanswered = Error::Unanswered(atomos_http_agent::Failure::Other("gone"));
        assert!(!unanswered.absent() && !unanswered.conflict());
    }

    /// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
    #[test]
    fn no_answer_is_said_as_unanswered() {
        let made = Err(atomos_http_agent::Failure::Unconnected);
        assert!(matches!(answered(made), Err(Error::Unanswered(_))));
    }
}
