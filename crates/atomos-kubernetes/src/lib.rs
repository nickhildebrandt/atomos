// SPDX-License-Identifier: Apache-2.0

//! The one client of Kubernetes' API (decision 0127; roadmap M5.114, whose
//! node agent `atomos-holder` is its first caller, and M5.37, whose
//! `atomos-secrets` is the next): synchronous, as everything outside the
//! desktop is (CONTRIBUTING.md §14), over the one HTTPS client
//! (`atomos-https`, Q-237) -- the cluster's servers' authority its only
//! anchor, a certificate the cluster's client authority issued presented to
//! the API server, and every request bounded, its answer read by the one
//! bounded read.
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

use std::time::Duration;

use atomos_cryptography::tls;
use atomos_https::Bound;

use crate::status::Refusal;

/// The most of an answer read: a list of every guard Lease of a site's
/// cluster is far below it.
pub const MOST_ANSWERED: u64 = 4 << 20;

/// The content type of everything written: the API's JSON.
const JSON: &str = "application/json";

/// Why a request had no answer the caller can use.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No client could be made of the servers' authority and the client's
    /// certificate.
    #[error("no client of the API server could be made")]
    Unagented(#[source] tls::Error),
    /// No answer came within the request's bound: whether a write was made
    /// is not known.
    #[error("the API server did not answer")]
    Unanswered(#[source] atomos_https::Failure),
    /// An answer came, and its body was not read whole within its bound.
    #[error("the API server's answer was not read")]
    Unread(#[source] atomos_https::Unread),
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

    /// Whether the API server refused a write by its own rules, so that the
    /// write was surely not made: a conflict ([`Error::conflict`]), or
    /// forbidden (403) -- by a role, or an admission policy's refusal.
    /// Any other refusal -- a fault of the server's own, a gateway's
    /// timeout -- leaves it unknown, as does no answer.
    #[must_use]
    pub fn rejected(&self) -> bool {
        self.conflict() || matches!(self, Self::Refused(refusal) if refusal.code == 403)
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
    agent: ureq::Agent,
    server: String,
    within: Duration,
}

impl Client {
    /// A client of the API server at `server` (`https://<host>:<port>`),
    /// trusting the servers' authority `authority` (PEM) alone and
    /// presenting `certified`; each request answered whole `within` that
    /// long, or not at all.
    ///
    /// # Errors
    ///
    /// [`Error::Unagented`] where `authority` holds no certificate OpenSSL
    /// reads.
    pub fn new(
        server: &str,
        authority: &str,
        certified: &tls::Certified,
        within: Duration,
    ) -> Result<Self, Error> {
        let configuration = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(within));
        let agent =
            atomos_https::agent_trusting_only_presenting(configuration, authority, certified)
                .map_err(Error::Unagented)?;
        Ok(Self {
            agent,
            server: server.trim_end_matches('/').to_owned(),
            within,
        })
    }

    /// The object or list at `path` (an API path, its query with it).
    ///
    /// # Errors
    ///
    /// [`Error`]: no answer, an answer not read, or a refusal.
    pub fn get(&self, path: &str) -> Result<Vec<u8>, Error> {
        let request = self
            .agent
            .get(format!("{}{path}", self.server))
            .header("Accept", JSON);
        answered(atomos_https::call(request, self.bound()))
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
        let request = self
            .agent
            .put(format!("{}{path}", self.server))
            .header("Accept", JSON)
            .header("Content-Type", JSON);
        answered(atomos_https::send(request, body, self.bound()))
    }

    /// Every answer's bound: [`MOST_ANSWERED`] bytes within the request's
    /// time.
    fn bound(&self) -> Bound {
        Bound::new(MOST_ANSWERED, self.within)
    }
}

/// What `made` came to: the body of a success, else the refusal its body
/// says -- by the status alone where the body is no `Status`.
fn answered(made: Result<atomos_https::Answer, ureq::Error>) -> Result<Vec<u8>, Error> {
    let answer = made.map_err(|error| Error::Unanswered(error.into()))?;
    let code = answer.status();
    let body = answer.read().map_err(Error::Unread)?;
    if (200..300).contains(&code) {
        return Ok(body);
    }
    Err(Error::Refused(
        status::read(&body).unwrap_or_else(|_| Refusal::of_code(code)),
    ))
}

#[cfg(test)]
mod tests {
    use super::{Error, answered};
    use crate::status::Refusal;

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
        let unanswered = Error::Unanswered(atomos_https::Failure::Other("gone"));
        assert!(!unanswered.absent() && !unanswered.conflict());
    }

    #[test]
    fn a_write_is_rejected_by_a_conflict_or_a_refusal_of_the_server_s_rules_alone() {
        let refusal = |code: u16, reason: &str| {
            Error::Refused(Refusal {
                code,
                reason: reason.to_owned(),
                message: String::new(),
            })
        };
        assert!(refusal(409, "Conflict").rejected());
        assert!(refusal(403, "Forbidden").rejected());
        for unknown in [
            refusal(500, "InternalError"),
            refusal(504, "Timeout"),
            refusal(409, "AlreadyExists"),
            Error::Unanswered(atomos_https::Failure::Other("gone")),
        ] {
            assert!(!unknown.rejected(), "{unknown:?}");
        }
    }

    #[test]
    fn no_answer_is_said_as_unanswered() {
        let made = Err(ureq::Error::ConnectionFailed);
        assert!(matches!(answered(made), Err(Error::Unanswered(_))));
    }
}
