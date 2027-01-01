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
//! A Secret is written otherwise, by server-side apply
//! ([`apply_secret`](Client::apply_secret), as [`FIELD_MANAGER`], never
//! forced) with no read before it, and deleted by its name
//! ([`delete_secret`](Client::delete_secret)); what the API answers of it
//! is read without its values ([`secret`]) and wiped.
//! A refusal is read as the API's `Status` ([`status`]), so that a conflict
//! -- the version replaced is no longer the one the API holds -- is told
//! from every other refusal, with the wait the server asks for before the
//! next request where it asks for one. What it reads, it reads by one reader
//! ([`object::read`]), and each kind atomos uses is a view of its own on
//! what was read ([`lease`], [`node`], [`pod`]), which writes the object
//! back with every field it did not change as the API gave it. An answer
//! that is no JSON is refused by where it stops being JSON, never by what
//! it holds ([`NotJson`]).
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
pub mod secret;
pub mod status;

use std::time::Duration;

use atomos_cryptography::tls;
use atomos_cryptography::tls::revocation::Checked;
use atomos_http_agent::policy::{Policy, Scheme};
use atomos_http_agent::{Answer, Bound, Failure, Unread};
use atomos_secret::Bytes;

use crate::object::{Name, Namespace};
use crate::status::Refusal;

/// The most of an answer read: a list of every node or every pod of a
/// site's cluster is far below it.
pub const MOST_ANSWERED: u64 = 4 << 20;

/// The most of an answer read into secret memory -- a Secret's answer and
/// the body of every refusal. A Secret's, its values at most
/// [`secret::MOST_DATA`] in base64 -- four thirds of it -- with its
/// metadata, is under it. [`atomos_secret::whole`] doubles a full box
/// before it frees the old one, so an answer this long holds three times
/// it at once, 6 MiB: under the 8 MiB of memory that systemd's default lets
/// a unit lock (`DefaultLimitMEMLOCK`), which secret memory counts against
/// -- where [`MOST_ANSWERED`] would ask for 12 MiB and end the program in
/// `atomos_secret`'s refusal rather than in [`Error::Unread`].
pub const MOST_WIPED: usize = 2 << 20;

/// The content type of everything written: the API's JSON.
const JSON: &str = "application/json";

/// The content type of a server-side apply: the object as its writer wants
/// it, in YAML -- of which JSON is a part, and JSON is what is written.
const APPLY: &str = "application/apply-patch+yaml";

/// The name every apply of atomos's is made under, its field manager's
/// (Kubernetes' server-side apply): the fields atomos sets are atomos's,
/// and an apply never takes a field another manager holds -- `force` is
/// never asked, so that such an apply is refused as a conflict.
pub const FIELD_MANAGER: &str = "atomos";

atomos_error::error! {
    /// Where an answer stops being JSON, or JSON of the form it is read as,
    /// and of what kind its fault is -- never what it holds: the JSON reader's
    /// own message may quote the bytes it stopped at, and an answer of the API
    /// server's may hold a Secret's value (C-ERROR-8). The kind is said in
    /// `atomos-json`'s one wording ([`atomos_json::Error::fault`]).
    #[error("the answer is no JSON of the form asked: {why}, at line {line}, column {column}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NotJson {
        /// The kind of fault, in words that name nothing read.
        pub why: &'static str,
        /// The line, from one.
        pub line: usize,
        /// The column, in characters, from one.
        pub column: usize,
    }
}

impl NotJson {
    /// Where `error` was found and of what kind it is, and nothing else of
    /// it.
    #[must_use]
    pub fn of(error: &atomos_json::Error) -> Self {
        Self {
            why: error.fault(),
            line: error.line(),
            column: error.column(),
        }
    }
}

atomos_error::error! {
    /// Why a request had no answer the caller can use.
    #[derive(Debug)]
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
        /// The API server answered a write with what is no Secret.
        #[error("the API server's answer is no Secret")]
        Misread(#[source] secret::Error),
    }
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

    /// How long the API server asked its client to wait before it asks
    /// again, where it refused with such a wait ([`Refusal::retry_after`]).
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Refused(refusal) => refusal.retry_after,
            _ => None,
        }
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
    /// (PEM) alone and presenting `certified`, each server's chain taken
    /// by the cluster's own authority
    /// ([`Authority::Cluster`](atomos_cryptography::tls::revocation::Authority::Cluster)):
    /// the chain, the name and the term are judged, and no list names it;
    /// the register is not asked of it yet (03-clientstanding brings that),
    /// and the connection's verdict says so. Each
    /// request is answered whole within the policy's deadline, or not at
    /// all; the answer's body is at most [`MOST_ANSWERED`] bytes.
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
        checked: Checked,
    ) -> Result<Self, Error> {
        if policy.scheme() != Scheme::Https || policy.redirects() != 0 {
            return Err(Error::Unfit {
                program: policy.program(),
            });
        }
        let server = server.trim_end_matches('/').to_owned();
        let https = atomos_https::Client::trusting_only_presenting(
            policy,
            authority,
            certified,
            atomos_cryptography::tls::revocation::Authority::Cluster,
            checked,
        )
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
        )?
        .read()
        .map_err(Error::Unread)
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
        )?
        .read()
        .map_err(Error::Unread)
    }

    /// `applied` written by server-side apply (`PATCH` of the
    /// type `application/apply-patch+yaml`, as [`FIELD_MANAGER`], `force` never): the Secret
    /// made where there is none, or its fields atomos manages set to what
    /// `applied` says, whatever the API held -- no read before it and no
    /// version named. The Secret as the API then holds it, read without
    /// its values; the answer, which holds them, is read in place in
    /// atomos's one box of a secret ([`atomos_secret::whole`]) and wiped.
    ///
    /// # Errors
    ///
    /// [`Error`]: no answer, an answer not read, a refusal -- a conflict
    /// where another manager holds a field `applied` sets -- or an answer
    /// that is no Secret ([`Error::Misread`]).
    pub fn apply_secret(&self, applied: &secret::Applied) -> Result<secret::Secret, Error> {
        let body = applied.body();
        let answer = wiped(answered(
            self.https
                .patch(&format!(
                    "{}{}?fieldManager={FIELD_MANAGER}",
                    self.server,
                    secret::path(applied.namespace(), applied.name())
                ))
                .header("Accept", JSON)
                .header("Content-Type", APPLY)
                .send(body.expose_secret(), self.bound),
        )?)?;
        secret::read(answer.expose_secret()).map_err(Error::Misread)
    }

    /// The Secret `name` in `namespace` deleted (`DELETE`). The answer --
    /// the `Status` of its success, or the Secret as it was where a
    /// finalizer still holds it, its values with it -- is read in place
    /// and wiped unlooked at, as an apply's is.
    ///
    /// # Errors
    ///
    /// [`Error`]: no answer, an answer not read, or a refusal -- one of an
    /// absent Secret among them ([`Error::absent`]).
    pub fn delete_secret(&self, namespace: &Namespace, name: &Name) -> Result<(), Error> {
        wiped(answered(
            self.https
                .delete(&format!("{}{}", self.server, secret::path(namespace, name)))
                .header("Accept", JSON)
                .call(self.bound),
        )?)
        .map(drop)
    }
}

/// What `made` came to: the answer of a success, its body unread, else the
/// refusal its body says -- by the status alone where the body is no
/// `Status` -- with the wait its `Retry-After` asks for, where it asks for
/// one. A refusal's body is read as a Secret's answer is ([`wiped`]): a
/// refusal of a write may hold what was written.
fn answered(made: Result<Answer, Failure>) -> Result<Answer, Error> {
    let answer = made.map_err(Error::Unanswered)?;
    let code = answer.status();
    if (200..300).contains(&code) {
        return Ok(answer);
    }
    let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap_or(0);
    let asked = answer
        .header("Retry-After")
        .and_then(|header| status::retry_after(header, now));
    let body = wiped(answer)?;
    let mut refusal = status::read(body.expose_secret()).unwrap_or_else(|_| Refusal::of_code(code));
    refusal.retry_after = asked.or(refusal.retry_after);
    Err(Error::Refused(refusal))
}

/// The body of `answer`, read in place in atomos's one box of a secret
/// ([`atomos_secret::whole`]): every place it leaves as it grows wiped
/// before it is freed, and the bytes wiped when the caller drops them --
/// where a plain read leaves each smaller buffer it outgrew, the values in
/// it, unwiped. What lies in the TLS and HTTP libraries' own buffers below
/// it is theirs. Held to [`MOST_WIPED`], below the answer's own bound, so
/// that the secret memory it takes stays within what its unit may lock.
fn wiped(answer: Answer) -> Result<Bytes, Error> {
    atomos_secret::whole(&mut answer.undecoded(), MOST_WIPED)
        .map_err(|error| Error::Unread(Unread::from(error)))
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
            retry_after: None,
        });
        assert!(conflict.conflict() && !conflict.absent());
        let absent = Error::Refused(Refusal::of_code(404));
        assert!(absent.absent() && !absent.conflict());
        let unanswered = Error::Unanswered(atomos_http_agent::Failure::Unbounded);
        assert!(!unanswered.absent() && !unanswered.conflict());
        assert_eq!(unanswered.retry_after(), None);
    }

    /// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
    #[test]
    fn no_answer_is_said_as_unanswered() {
        let made = Err(atomos_http_agent::Failure::Unconnected {
            at: "kubernetes.test:6443".to_owned(),
            cause: std::io::ErrorKind::ConnectionRefused.into(),
        });
        assert!(matches!(answered(made), Err(Error::Unanswered(_))));
    }
}
