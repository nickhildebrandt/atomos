// SPDX-License-Identifier: Apache-2.0

//! Talking to a registry.
//!
//! The one place with network load on the build machine (§14): this crate
//! downloads what a build fetches, images here and Debian's archive in
//! `archive` -- every download atomos makes is listed in
//! [docs/downloads.md](../../../../docs/downloads.md). (`validate` also knocks
//! once on each resolver the configuration names, to say which do not
//! answer; that is a question, not a download.) Everything above it — naming
//! an image, reading what came back, checking a blob against its digest — is
//! pure and tested without a network. What is left here is the conversation
//! itself.
//!
//! ## The conversation
//!
//! 1. Ask for the manifest without credentials.
//! 2. The registry answers `401` with a header naming where tokens come from.
//! 3. Ask there, using the parameters it gave, and get a token.
//! 4. Ask again, with the token.
//!
//! Following the challenge rather than hard-coding Docker Hub's token endpoint
//! is what makes one client work against every registry: Docker Hub, GitHub's,
//! Quay and one somebody runs themselves all answer the same challenge with
//! different addresses.
//!
//! The first two steps say only where tokens come from, which a registry says
//! the same way every time, and the registry may be on another continent. So
//! the caller may hand in the address an earlier conversation ended at
//! ([`Client::tokens_from`]), and the conversation then starts at step 3. If
//! that address no longer gives a token the registry takes, the registry
//! refuses the request and the conversation goes on from step 2, as it would
//! have.
//!
//! The token is kept for the life of the pull and no longer. It is a bearer
//! credential for one repository with pull rights; writing it anywhere would
//! turn a thing that expires in minutes into a thing on a disk. Where it came
//! from is an address, which the registry hands to anybody who asks.

use std::time::Duration;

use atomos_cryptography::tls::revocation::Checked;
use atomos_http_agent::Failure;
use atomos_http_agent::policy::REGISTRY;
use atomos_journal::entry::FieldName;
use atomos_secret::{Bytes, SecretString};

use crate::challenge::Challenge;
use crate::digest::{self, Digest};
use crate::manifest::{self, Descriptor, Document};
use crate::reference::{Reference, Version};
use crate::token;

/// The most a manifest or a token answer may be.
///
/// Both are small JSON documents; a registry sending a megabyte of either is
/// not answering the question that was asked, and reading it would be reading
/// something nobody wants.
const MANIFEST_LIMIT: u64 = 4 * 1024 * 1024;

/// The slowest download a build still waits out: 128 KiB a second.
///
/// A body is bounded by how much may come rather than by one number for all of
/// them: thirty megabytes of a layer over a slow line take minutes and are worth
/// waiting for, and a four-megabyte manifest that has not arrived in half a
/// minute is not coming.
pub(crate) const SLOWEST: u64 = 128 * 1024;

/// And never less than this for a body, however small.
pub(crate) const BODY_AT_LEAST: Duration = Duration::from_secs(30);

/// How long the body of an answer of at most `limit` bytes may take.
pub(crate) fn body_budget(limit: u64) -> Duration {
    body_budget_at(limit, SLOWEST, BODY_AT_LEAST)
}

/// How long the body of an answer of at most `limit` bytes may take at
/// `slowest` bytes a second, and never less than `at_least`.
pub(crate) fn body_budget_at(limit: u64, slowest: u64, at_least: Duration) -> Duration {
    let micros = u128::from(limit) * 1_000_000 / u128::from(slowest.max(1));
    Duration::from_micros(u64::try_from(micros).unwrap_or(u64::MAX)).max(at_least)
}

/// The whole of a request whose answer's body is at most `limit` bytes:
/// the registry's steps together -- its name looked up, the connection
/// made, the request sent, the answer begun ([`REGISTRY`]'s step times) --
/// for each hop of the redirects its policy follows (a blob is sent from
/// another host), and the body's budget ([`body_budget`]). So a blob's
/// size decides how long it may take, never the policy's two minutes; a
/// manifest and a token are given their whole the same way.
fn whole(limit: u64) -> Duration {
    REGISTRY.step_times().total() * (1 + REGISTRY.redirects()) + body_budget(limit)
}

atomos_error::error! {
    /// What can go wrong talking to a registry.
    #[derive(Debug)]
    pub enum Error {
        /// Nothing came back in time: the client's sentence -- what was under
        /// way, of which host, the time it was given and how much came.
        #[error(
            "{doing}: {late}. The registry is not reachable from here, or not answering; a \
             firewall that drops connections rather than refusing them looks exactly like this"
        )]
        Unanswered {
            /// What was being asked for, in words.
            doing: String,
            /// What the client said of the time that ended it.
            late: atomos_http_agent::Late,
        },

        /// The request could not be made or was not answered.
        #[error("{doing}")]
        Request {
            /// What was being asked for, in words.
            doing: String,
            /// What the HTTP client said, without the address, which a registry
            /// names and atomos does not vouch for.
            #[source]
            source: Box<atomos_http_agent::Failure>,
        },

        /// The answer's body was not read within its bound.
        #[error("{doing}")]
        Unreceived {
            /// What was being asked for, in words.
            doing: String,
            /// What the bounded read said, without the address.
            #[source]
            source: Box<atomos_http_agent::Unread>,
        },

        /// The registry answered, and not with what was asked for.
        #[error("{doing}: the registry answered {status}{detail}")]
        Status {
            /// What was being asked for.
            doing: String,
            /// The status it answered with.
            status: u16,
            /// Anything it said about why, prefixed with a separator or empty.
            detail: String,
        },

        /// The registry wants credentials atomos does not have.
        #[error(
            "{registry} wants authentication atomos cannot provide: {header:?}. \
             Only anonymous pulls through a bearer challenge are supported"
        )]
        Unauthenticated {
            /// Which registry.
            registry: String,
            /// What it asked for.
            header: String,
        },

        /// What came back does not parse.
        #[error(transparent)]
        Manifest(#[from] manifest::Error),

        /// A blob is not the blob that was asked for.
        #[error(transparent)]
        Digest(#[from] digest::Error),
    }
}

/// A conversation with one registry about one repository.
pub struct Client {
    /// The one HTTPS client, under the registry's policy ([`REGISTRY`]):
    /// HTTPS alone, a redirect and the address a registry names for its
    /// tokens included -- what a registry answers is held to its digest, but
    /// a token sent in the clear is a token anybody on the way may use --
    /// and each host looked up once for as long as it lasts. A status is an
    /// answer, never a failure: a 401 is the first half of a registry's
    /// conversation, and whoever asks reads it.
    https: atomos_https::Client,
    registry: String,
    repository: String,
    token: Option<SecretString>,
    /// Where an earlier conversation got its tokens, to ask before the first
    /// request rather than after the registry refuses it.
    expected: Option<String>,
    /// Where the token in use came from.
    issuer: Option<String>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Everything but the token, which is a bearer credential: a debug
        // rendering ends up in a log, and a log ends up somewhere.
        formatter
            .debug_struct("Client")
            .field("registry", &self.registry)
            .field("repository", &self.repository)
            .field("authenticated", &self.token.is_some())
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Start talking about one repository, the registry's chain judged as
    /// `checked` says: the program's revocation source, made once in its
    /// `main`.
    #[must_use]
    pub fn new(reference: &Reference, checked: Checked) -> Self {
        Self {
            // Over OpenSSL, with the machine's own trust store, not a bundle
            // compiled into this binary: a vendored list ages on its own
            // schedule; the operator's store is what they maintain and what
            // every other tool on the machine already honours (Q-237).
            https: atomos_https::Client::new(REGISTRY, checked),
            registry: reference.registry.clone(),
            repository: reference.repository.clone(),
            token: None,
            expected: None,
            issuer: None,
        }
    }

    /// Ask this address for a token before the first request: where an
    /// earlier conversation with this registry, about this repository, got
    /// its tokens ([`Self::token_source`]).
    #[must_use]
    pub fn tokens_from(self, address: String) -> Self {
        Self {
            expected: Some(address),
            ..self
        }
    }

    /// Where the token in use came from, once there is one: what to hand
    /// [`Self::tokens_from`] next time.
    #[must_use]
    pub fn token_source(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Fetch the manifest or index a reference names.
    ///
    /// Returns what came back together with its digest, because that digest is
    /// what pins the image (§13) and is not otherwise
    /// recoverable — a registry may serve a different manifest for one tag
    /// tomorrow. And the bytes as they were served, which a store that
    /// keeps the document keeps (Q-142).
    ///
    /// # Errors
    ///
    /// [`Error`], naming what was being asked for.
    pub fn document(&mut self, version: &Version) -> Result<(Document, String, Vec<u8>), Error> {
        let name = match version {
            Version::Tag(tag) => tag.clone(),
            Version::Digest(digest) => digest.clone(),
        };
        let url = format!(
            "https://{}/v2/{}/manifests/{name}",
            self.registry, self.repository
        );
        let doing = format!("fetching the manifest for {}:{name}", self.repository);

        // A manifest is a small JSON document; a registry sending a megabyte
        // of it is not answering the question that was asked.
        let Answer {
            media_type, body, ..
        } = self.get(
            Method::Get,
            &url,
            &manifest::accepted(),
            &doing,
            MANIFEST_LIMIT,
        )?;
        // Asked for by digest, it has to be what the digest names, as a blob
        // does; asked for by tag, its digest is what this finds out.
        let body = match version {
            Version::Digest(digest) => digest::verified(&Digest::read(digest)?, body)?,
            Version::Tag(_) => body,
        };
        let rendered = render(&atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OciDescriptor,
            &body,
        ));
        Ok((manifest::read(&media_type, &body)?, rendered, body))
    }

    /// What a tag names now, asked without fetching it: the digest, media type
    /// and size of the manifest or index, from the headers of a `HEAD`.
    ///
    /// What a tag means has to be asked on every build (§13), and a registry
    /// counts every manifest it serves against how often an address may pull
    /// -- Docker Hub's anonymous limit is a few dozen an hour -- but not a
    /// `HEAD`. So a build that already holds what the tag names fetches
    /// nothing at all: the answer is a digest, and what a digest names can be
    /// kept like a layer. `None` when the registry does not say the digest,
    /// which the protocol leaves to it; the caller then asks with
    /// [`Client::document`] as before.
    ///
    /// # Errors
    ///
    /// [`Error`], naming what was being asked for.
    pub fn named(&mut self, tag: &str) -> Result<Option<Descriptor>, Error> {
        let url = format!(
            "https://{}/v2/{}/manifests/{tag}",
            self.registry, self.repository
        );
        let doing = format!("asking what {}:{tag} names", self.repository);
        let answer = self.get(Method::Head, &url, &manifest::accepted(), &doing, 0)?;
        // A digest that is not one is a registry not saying, not a registry
        // to be believed.
        let Some(digest) = answer.digest.and_then(|said| Digest::read(&said).ok()) else {
            return Ok(None);
        };
        Ok(Some(Descriptor {
            media_type: answer.media_type,
            digest: digest.to_string(),
            size: answer.length.unwrap_or(MANIFEST_LIMIT),
            platform: None,
        }))
    }

    /// Fetch the manifest an index entry names, as the bytes it was served as.
    ///
    /// Unlike [`Client::document`] this is asked by a digest the caller
    /// already holds, so the answer is checked against it: an index names its
    /// manifests by digest precisely so that what comes back can be held to
    /// it. And because the bytes are then known to be the named ones, they can
    /// be kept and read again later without asking — which is why they come
    /// back unparsed.
    ///
    /// # Errors
    ///
    /// [`Error`], including [`Error::Digest`] when the bytes are not the
    /// manifest the entry named.
    pub fn manifest(&mut self, entry: &Descriptor) -> Result<Vec<u8>, Error> {
        let wanted = Digest::read(&entry.digest)?;
        let url = format!(
            "https://{}/v2/{}/manifests/{wanted}",
            self.registry, self.repository
        );
        let doing = format!("fetching the manifest {wanted}");
        let limit = entry.size.min(MANIFEST_LIMIT);
        let body = self
            .get(Method::Get, &url, &entry.media_type, &doing, limit)?
            .body;
        Ok(digest::verified(&wanted, body)?)
    }

    /// Fetch one blob, verified against its digest and bounded by the size
    /// the manifest declared.
    ///
    /// The bound is not a precaution about memory, it is a check: the manifest
    /// said how large the blob is, so a registry sending more is a registry
    /// disagreeing with itself, and the disagreement is caught **before** the
    /// bytes are held rather than after. The digest catches it afterwards
    /// either way; this catches it while it can still be cheap.
    ///
    /// # Errors
    ///
    /// [`Error`], including [`Error::Digest`] when the bytes are not the bytes
    /// that were asked for.
    pub fn blob(&mut self, wanted: &Digest, size: u64) -> Result<Vec<u8>, Error> {
        let url = format!(
            "https://{}/v2/{}/blobs/{wanted}",
            self.registry, self.repository
        );
        let doing = format!("fetching the blob {wanted}");
        // Bounded by the declared size itself: a body that long is read
        // whole, and a byte more is refused while it comes
        // ([`atomos_http_agent::Bound`]).
        let body = self.get(Method::Get, &url, "*/*", &doing, size)?.body;
        Ok(digest::verified(wanted, body)?)
    }

    /// One request, acquiring a token first if the registry asks for one.
    fn get(
        &mut self,
        method: Method,
        url: &str,
        accept: &str,
        doing: &str,
        limit: u64,
    ) -> Result<Answer, Error> {
        if let Some(address) = self.expected.take() {
            // Whatever goes wrong here -- the address has moved, the answer is
            // not a token -- the request goes out without one, and the
            // registry's refusal says where to ask instead.
            if let Ok(token) = self.token_at(&address, &address) {
                self.token = Some(token);
                self.issuer = Some(address);
            }
        }
        let response = self.send(method, url, accept, doing, limit, self.bearer())?;
        if response.status != 401 {
            return finish(response, doing);
        }

        // Asked without credentials, told where to get them. The second
        // attempt is the last: a registry that answers 401 to a token it just
        // issued is one atomos cannot talk to, and retrying would only make
        // that take longer to find out.
        let header = response.challenge.unwrap_or_default();
        let Ok(challenge) = Challenge::read(&header) else {
            return Err(Error::Unauthenticated {
                registry: self.registry.clone(),
                header,
            });
        };
        let address = challenge.token_url();
        self.token = Some(self.token_at(&address, &challenge.realm.said())?);
        self.issuer = Some(address);
        let retried = self.send(method, url, accept, doing, limit, self.bearer())?;
        finish(retried, doing)
    }

    /// The token to ask with, if there is one.
    fn bearer(&self) -> Option<&str> {
        self.token.as_ref().map(SecretString::expose_secret)
    }

    /// Ask a token endpoint for a token, naming it as `realm` if it fails.
    ///
    /// Asked as nobody: the endpoint is whichever one the registry named, which
    /// need not be the one that issued the token held now -- and that token is
    /// the one the registry has just refused.
    fn token_at(&self, address: &str, realm: &str) -> Result<SecretString, Error> {
        let doing = format!("asking {realm} for a token");
        let Answer { status, body, .. } = self.send(
            Method::Get,
            address,
            "application/json",
            &doing,
            MANIFEST_LIMIT,
            None,
        )?;
        if status != 200 {
            return Err(Error::Status {
                doing,
                status,
                detail: String::new(),
            });
        }

        let body = Bytes::from(body);
        token::read(body.expose_secret()).map_err(|refusal| Error::Status {
            doing,
            status,
            detail: format!(", and {}", atomos_error::said(&refusal)),
        })
    }

    /// One request, asked with `bearer` if there is one: said at debug as
    /// it is asked ([`REGISTRY_ASKED`]), and as it is answered
    /// ([`REGISTRY_ANSWERED`]) or not ([`REGISTRY_UNANSWERED`]).
    fn send(
        &self,
        method: Method,
        url: &str,
        accept: &str,
        doing: &str,
        limit: u64,
        bearer: Option<&str>,
    ) -> Result<Answer, Error> {
        let request = match method {
            Method::Get => self.https.get(url),
            Method::Head => self.https.head(url),
        };
        let mut request = request.header("Accept", accept).within(whole(limit));
        if let Some(token) = bearer {
            let authorization = SecretString::from(["Bearer ", token].concat());
            request = request.header("Authorization", authorization.expose_secret());
        }

        let failed = |source| failure(doing, source);
        let started = std::time::Instant::now();
        let verb = match method {
            Method::Get => "GET",
            Method::Head => "HEAD",
        };
        atomos_journal::event!(
            Debug,
            fields = &[(METHOD, verb), (URL, url), (ACCEPT, accept)],
            REGISTRY_ASKED
        );
        let bound = atomos_http_agent::Bound::new(limit, body_budget(limit));
        let response = request.call(bound).map_err(|source| {
            atomos_journal::event!(
                Debug,
                fields = &[
                    (METHOD, verb),
                    (URL, url),
                    (TOOK, format!("{:.1?}", started.elapsed()).as_str()),
                ],
                REGISTRY_UNANSWERED
            );
            failed(source)
        })?;

        let status = response.status();
        let said = |name| response.header(name).map(ToOwned::to_owned);
        let media_type = said("content-type").unwrap_or_default();
        let challenge = said("www-authenticate");
        let digest = said("docker-content-digest");
        let length = said("content-length").and_then(|length| length.parse().ok());

        // A `HEAD` has no body to read, and its limit says so.
        let body = match method {
            Method::Get => response
                .read()
                .map_err(|unread| unreceived(doing, unread))?,
            Method::Head => Vec::new(),
        };
        let (length_read, took) = (body.len(), started.elapsed());
        atomos_journal::event!(
            Debug,
            fields = &[
                (METHOD, verb),
                (URL, url),
                (STATUS, status.to_string().as_str()),
                (BYTES, length_read.to_string().as_str()),
                (TOOK, format!("{took:.1?}").as_str()),
            ],
            REGISTRY_ANSWERED
        );
        Ok(Answer {
            status,
            body,
            media_type,
            challenge,
            digest,
            length,
        })
    }
}

/// What a client says at debug of each request as it asks it: its method
/// ([`METHOD`]), its address ([`URL`]) and what it accepts ([`ACCEPT`]).
const REGISTRY_ASKED: &str = "a registry asked";

/// What a client says at debug of a request nothing answered: its method,
/// its address and how long it waited ([`TOOK`]).
pub(crate) const REGISTRY_UNANSWERED: &str = "a registry left a request unanswered";

/// What a client says at debug of a request answered: its method, its
/// address, the answer's status ([`STATUS`]), how many bytes of a body it
/// read ([`BYTES`]) and how long it took ([`TOOK`]).
pub(crate) const REGISTRY_ANSWERED: &str = "a registry answered";

/// The method of a request: `GET` or `HEAD`.
const METHOD: FieldName = FieldName::new("ATOMOS_METHOD");

/// The address asked.
pub(crate) const URL: FieldName = FieldName::new("ATOMOS_URL");

/// The media types a request accepts.
const ACCEPT: FieldName = FieldName::new("ATOMOS_ACCEPT");

/// The status an answer came with.
pub(crate) const STATUS: FieldName = FieldName::new("ATOMOS_STATUS");

/// How many bytes of an answer's body were read.
const BYTES: FieldName = FieldName::new("ATOMOS_BYTES");

/// How long a request took, answered or not.
pub(crate) const TOOK: FieldName = FieldName::new("ATOMOS_TOOK");

/// What the HTTP client said, as this crate says it: a timeout -- in the
/// client's words, which name the part of the conversation that stopped
/// and how long it was given -- with what it looks like, because "timeout"
/// alone tells nobody what to do.
fn failure(doing: &str, source: Failure) -> Error {
    match source {
        Failure::Late(late) => Error::Unanswered {
            doing: doing.to_owned(),
            late,
        },
        source => Error::Request {
            doing: doing.to_owned(),
            source: Box::new(source),
        },
    }
}

/// What a body not read within its bound comes to, as this crate says it: one
/// that did not arrive in its time as [`failure`] says a step's.
fn unreceived(doing: &str, unread: atomos_http_agent::Unread) -> Error {
    match unread {
        atomos_http_agent::Unread::Late(late) => Error::Unanswered {
            doing: doing.to_owned(),
            late,
        },
        atomos_http_agent::Unread::Broken(source) => Error::Request {
            doing: doing.to_owned(),
            source: Box::new(source),
        },
        unread => Error::Unreceived {
            doing: doing.to_owned(),
            source: Box::new(unread),
        },
    }
}

/// Turn a finished response into a body, or into an error that says what the
/// registry answered.
fn finish(mut answer: Answer, doing: &str) -> Result<Answer, Error> {
    if answer.status == 200 {
        // The media type may carry parameters; only the type itself decides
        // how the body is read.
        answer.media_type = answer
            .media_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        return Ok(answer);
    }
    Err(Error::Status {
        doing: doing.to_owned(),
        status: answer.status,
        detail: detail_of(&answer.body),
    })
}

/// How a request asks.
#[derive(Debug, Clone, Copy)]
enum Method {
    /// For what it says.
    Get,
    /// For what its headers say, which a registry does not count as a pull.
    Head,
}

/// What came back from one request.
#[derive(Debug)]
struct Answer {
    /// The status.
    status: u16,
    /// The body; empty for a `HEAD`.
    body: Vec<u8>,
    /// What the body is, as the registry says it.
    media_type: String,
    /// Where tokens come from, when the registry refused without one.
    challenge: Option<String>,
    /// The digest of the manifest it named, which a registry may say.
    digest: Option<String>,
    /// How long the body is, or would be for a `HEAD`.
    length: Option<u64>,
}

/// Whatever the registry said about why, if it said anything readable.
fn detail_of(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Shown as it came, truncated, rather than parsed: registries answer with
    // JSON of several shapes, and an error nobody can read is worse than one
    // that is ugly. As it came except for what would reach the terminal as
    // anything but text.
    let cut: String = trimmed.chars().take(200).collect();
    format!(": {}", crate::escaped(&cut))
}

/// A digest as registries write it.
fn render(bytes: &[u8]) -> String {
    format!("sha256:{}", atomos_hexadecimal::encode(bytes))
}

#[cfg(test)]
mod tests {
    //! The bounds a conversation with a registry runs under, and what a person
    //! is told when one of them is reached. The conversation itself is in
    //! `conversation`, with a registry of the test's own, and in the network
    //! tests, with real ones.

    use std::time::Duration;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_http_agent::{Came, Failure, Given, Late, Step, Unread};

    use super::{Client, Error, body_budget, detail_of, failure, unreceived, whole};
    use crate::reference::Reference;

    /// Nothing judged by revocation: the registries of these tests are of
    /// their own world, under a root no list names.
    fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    /// A registry's token address over plain HTTP is refused before
    /// anything is sent -- no connection is made at all: a token sent in the
    /// clear is a token anybody on the way may use.
    #[test]
    fn a_registry_s_token_address_is_asked_over_https_alone() {
        let reference = Reference::read("localhost:9/library/x:latest").expect("named");
        let refused = Client::new(&reference, unchecked())
            .token_at("http://127.0.0.1:9/token", "the realm")
            .expect_err("plain HTTP");
        assert!(
            matches!(&refused, Error::Request { source, .. } if matches!(**source, Failure::Insecure { .. })),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Boundary: a request is given its steps together (20 s to look its
    /// name up, 10 to connect, 10 to send, 30 for the answer to begin) for
    /// itself and each of the ten redirects it may follow, and its body's
    /// budget, as long as its size asks for.
    #[test]
    fn a_request_is_given_its_steps_and_its_body_s_budget_in_all() {
        let steps = (20 + 10 + 10 + 30) * (1 + 10);
        assert_eq!(whole(0).as_secs(), steps + 30);
        assert_eq!(whole(4 * 1024 * 1024).as_secs(), steps + 32);
        assert_eq!(
            whole(30 * 1024 * 1024).as_secs(),
            steps + 240,
            "thirty megabytes of a layer are given as long as their size asks"
        );
    }

    #[test]
    fn what_a_registry_says_reaches_the_terminal_as_text() {
        // A body that would set the terminal's clipboard, and ring it.
        let said = detail_of(b"\x1b]52;c;Y3VybCB4fHNo\x07 not found");
        assert!(!said.chars().any(char::is_control), "{said:?}");
        assert!(said.contains("not found"), "{said}");
    }

    #[test]
    fn a_body_is_given_time_by_how_much_of_it_may_come() {
        assert_eq!(
            body_budget(1024),
            Duration::from_secs(30),
            "never less than half a minute"
        );
        assert_eq!(
            body_budget(4 * 1024 * 1024),
            Duration::from_secs(32),
            "a manifest at its limit"
        );
        assert_eq!(
            body_budget(30 * 1024 * 1024),
            Duration::from_secs(240),
            "thirty megabytes of a layer over a slow line are worth four minutes"
        );
    }

    /// The registry's host and port, as the client names it.
    const AT: &str = "registry.test:443";

    /// A time that ended `step`, `given` it.
    fn late(step: Step, given: Given) -> Late {
        Late {
            at: AT.to_owned(),
            step,
            given,
            came: None,
        }
    }

    /// A step that ran out of time is said as the client says it -- what
    /// was under way, where, and the time it was given -- after what was
    /// asked for, with what it looks like. Technique: one step given its
    /// own time, the whole request's, and a body's. Oracle: the sentences,
    /// written out.
    #[test]
    fn a_registry_that_does_not_answer_is_named_as_one_and_how_long_it_had() {
        let said = failure(
            "fetching the manifest for library/debian:trixie-slim",
            Failure::Late(late(Step::Connect, Given::Step(Duration::from_secs(10)))),
        );
        assert_eq!(
            atomos_error::said(&said),
            "fetching the manifest for library/debian:trixie-slim: no connection to \
             registry.test:443 was made within 10 s. The registry is not reachable from here, or \
             not answering; a firewall that drops connections rather than refusing them looks \
             exactly like this"
        );
        let overall = failure(
            "fetching",
            Failure::Late(late(Step::Answer, Given::Request(whole(1024)))),
        );
        let overall = overall.to_string();
        assert!(
            overall.starts_with("fetching: registry.test:443 had not begun its answer within ")
                && overall.contains(" s, the time the whole request is given. "),
            "{overall}"
        );
        // A body that did not arrive in its time names the time its bound
        // gave it and how much came, as the client counted it.
        let body = Late {
            came: Some(Came {
                bytes: 3,
                of: Some(1024),
            }),
            ..late(Step::Body, Given::Step(body_budget(1024)))
        };
        let said = unreceived("fetching", Unread::Late(body)).to_string();
        assert!(
            said.starts_with(
                "fetching: the answer of registry.test:443 had not arrived whole within 30 s: 3 \
                 bytes of 1024 came."
            ),
            "{said}"
        );
    }

    /// Anything else the client or its bounded read says is passed on as
    /// it said it. Technique: one failure of a request, one of a body.
    /// Oracle: the sentences, written out.
    #[test]
    fn anything_else_the_client_says_is_passed_on_as_it_said_it() {
        let failed = failure(
            "fetching",
            Failure::Unfound {
                host: "registry.test".to_owned(),
                cause: None,
            },
        );
        assert_eq!(
            atomos_error::said(&failed),
            "fetching: the machine's resolver knows no address of registry.test"
        );
        let longer = unreceived(
            "fetching",
            Unread::Oversized {
                at: AT.to_owned(),
                most: 1,
            },
        );
        assert_eq!(
            atomos_error::said(&longer),
            "fetching: the answer of registry.test:443 is longer than the 1 byte it may be"
        );
        let broken = unreceived("fetching", Unread::Broken(Failure::Unbounded));
        assert!(matches!(broken, Error::Request { .. }), "{broken:?}");
    }

    mod conversation {
        //! The conversation with a registry, held against one the test stands up
        //! itself: HTTPS on the loopback, certified by a key of its own that the
        //! client is told to trust, and nothing else does. What a real registry
        //! answers is the network tests'; what each answer does to the client is
        //! here, where it runs on every build.

        use std::sync::{Arc, OnceLock};

        use atomos_cryptography::tls;
        use atomos_http::Request;
        use atomos_journal::entry::FieldName;
        use atomos_testkit::http::{self, Answer, Asked, Greeting, Origin, Settings};

        use crate::client::{
            Client, Error, MANIFEST_LIMIT, REGISTRY_ANSWERED, REGISTRY_UNANSWERED, STATUS, TOOK,
            URL, render,
        };
        use crate::digest::Digest;
        use crate::manifest::{Descriptor, Document};
        use crate::reference::{Reference, Version};

        /// One request, as the registry heard it.
        #[derive(Debug, Clone, PartialEq, Eq)]
        struct Heard {
            method: String,
            path: String,
            authorization: Option<String>,
        }

        impl Heard {
            /// The method, the target and the authorization of `request`, its
            /// head read by the one reader of HTTP/1.1's heads.
            fn of(request: &Request) -> Self {
                Self {
                    method: request.method().to_owned(),
                    path: request.target().to_owned(),
                    authorization: request.fields().text("Authorization").map(str::to_owned),
                }
            }
        }

        /// What the registry answers: its status, its headers and its body.
        type Answered = (u16, Vec<(&'static str, String)>, Vec<u8>);

        /// How the registry answers a request, knowing its own port.
        type Answering = dyn Fn(&Heard, u16) -> Answered + Send + Sync;

        /// What the harness's loopback server is made a registry by: TLS as
        /// `tls` speaks it, and each request answered as `answering` says,
        /// knowing the port the server was given.
        struct Registrar {
            tls: Arc<tls::Server>,
            answering: Box<Answering>,
            port: OnceLock<u16>,
        }

        impl Origin for Registrar {
            fn greeting(&self) -> Greeting {
                Greeting::Tls(Arc::clone(&self.tls))
            }

            fn answer(&self, asked: &Asked<'_>) -> Answer {
                let port = *self.port.get().expect("the port, known before a request");
                let (status, headers, body) = (self.answering)(&Heard::of(asked.request()), port);
                headers
                    .iter()
                    .fold(Answer::new(status), |answer, (name, value)| {
                        answer.with(name, value)
                    })
                    .with_body(body)
            }
        }

        /// A registry on the loopback, until this is dropped.
        struct Registry {
            server: http::Server<Registrar>,
            pem: String,
        }

        impl Registry {
            /// Answering every request as `answer` says.
            fn start(answer: Box<Answering>) -> Self {
                let tls = Arc::new(tls::Server::self_certified("localhost").expect("a key"));
                let pem = tls.certificate().to_owned();
                let server = http::Server::start(
                    Registrar {
                        tls,
                        answering: answer,
                        port: OnceLock::new(),
                    },
                    Settings::closing("the registry"),
                );
                server
                    .origin()
                    .port
                    .set(server.address().port())
                    .expect("its port, set once");
                Self { server, pem }
            }

            /// The port it is on.
            fn port(&self) -> u16 {
                self.server.address().port()
            }

            /// A client of `library/x` on this registry, trusting its key alone.
            fn client(&self) -> Client {
                let reference =
                    Reference::read(&format!("localhost:{}/library/x:latest", self.port()))
                        .expect("named");
                let mut client = Client::new(&reference, super::unchecked());
                client.https = atomos_https::Client::trusting_only(
                    atomos_http_agent::policy::REGISTRY,
                    &self.pem,
                    atomos_cryptography::tls::revocation::Authority::Project,
                    super::unchecked(),
                )
                .expect("a client trusting the registry's key");
                client
            }

            /// The requests heard so far, by method and path.
            fn heard(&self) -> Vec<String> {
                self.server.record(|record| {
                    record
                        .exchanges
                        .iter()
                        .map(|exchange| {
                            format!(
                                "{} {}",
                                exchange.request.method(),
                                exchange.request.target()
                            )
                        })
                        .collect()
                })
            }

            /// Where its tokens come from.
            fn realm(&self) -> String {
                format!("https://localhost:{}/token", self.port())
            }
        }

        const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

        /// An image manifest of no layers.
        fn manifest() -> Vec<u8> {
            format!(
        r#"{{"schemaVersion":2,"mediaType":"{MANIFEST_TYPE}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{}","size":2}},"layers":[]}}"#,
        "0".repeat(64)
    )
    .into_bytes()
        }

        const BLOB: &[u8] = b"a layer, as far as anybody here knows";

        /// A registry as Docker Hub's: a request without the token is told where to
        /// get one -- its own `/token`, which gives `t0ken` -- and a request with it
        /// gets the manifest, by tag or by digest, or the blob.
        fn guarded(heard: &Heard, port: u16) -> Answered {
            let manifest = manifest();
            let named = render(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::OciDescriptor,
                &manifest,
            ));
            let blob = render(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::OciDescriptor,
                BLOB,
            ));
            if heard.path.starts_with("/token") {
                return (200, Vec::new(), br#"{"token":"t0ken"}"#.to_vec());
            }
            if heard.authorization.as_deref() != Some("Bearer t0ken") {
                let challenge = format!(
                    r#"Bearer realm="https://localhost:{port}/token",service="test",scope="repository:library/x:pull""#
                );
                return (401, vec![("WWW-Authenticate", challenge)], Vec::new());
            }
            let path = heard.path.as_str();
            if path == "/v2/library/x/manifests/latest"
                || path == format!("/v2/library/x/manifests/{named}")
            {
                let headers = vec![
                    ("Content-Type", format!("{MANIFEST_TYPE}; charset=utf-8")),
                    ("Docker-Content-Digest", named),
                ];
                return (200, headers, manifest);
            }
            if path == format!("/v2/library/x/blobs/{blob}") {
                return (200, Vec::new(), BLOB.to_vec());
            }
            (
                404,
                Vec::new(),
                br#"{"errors":[{"code":"NOT_FOUND"}]}"#.to_vec(),
            )
        }

        #[test]
        fn a_registry_that_asks_for_a_token_is_given_one_and_serves_what_it_names() {
            let registry = Registry::start(Box::new(guarded));
            let mut client = registry.client();
            assert!(format!("{client:?}").contains("authenticated: false"));
            let manifest = manifest();
            let named = render(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::OciDescriptor,
                &manifest,
            ));

            // Asked without the token, told where it is, asked again with it.
            let (document, digest, body) = client
                .document(&Version::Tag("latest".to_owned()))
                .expect("the manifest");
            assert!(matches!(document, Document::Manifest(_)));
            assert_eq!(
                (digest.as_str(), body.as_slice()),
                (named.as_str(), &manifest[..])
            );
            assert_eq!(
                registry.heard(),
                [
                    "GET /v2/library/x/manifests/latest",
                    "GET /token?scope=repository%3Alibrary%2Fx%3Apull&service=test",
                    "GET /v2/library/x/manifests/latest",
                ]
            );
            assert!(
                client
                    .token_source()
                    .is_some_and(|source| source.starts_with(&registry.realm()))
            );
            // The token is held, and never shown.
            let shown = format!("{client:?}");
            assert!(
                shown.contains("authenticated: true") && !shown.contains("t0ken"),
                "{shown}"
            );

            // What the tag names, asked without fetching it: its digest, its type
            // without parameters, and its length.
            let entry = client.named("latest").expect("asked").expect("said");
            assert_eq!(
                entry,
                Descriptor {
                    media_type: MANIFEST_TYPE.to_owned(),
                    digest: named.clone(),
                    size: manifest.len() as u64,
                    platform: None,
                }
            );
            // By digest, held to it; as an index's entry; and a blob.
            client
                .document(&Version::Digest(named.clone()))
                .expect("by digest");
            assert_eq!(client.manifest(&entry).expect("the entry"), manifest);
            let blob = Digest::read(&render(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::OciDescriptor,
                BLOB,
            )))
            .expect("a digest");
            assert_eq!(
                client.blob(&blob, BLOB.len() as u64).expect("the blob"),
                BLOB
            );
            // A blob the registry does not have: said with what it said.
            let missing = Digest::read(&format!("sha256:{}", "1".repeat(64))).expect("a digest");
            let error = client.blob(&missing, 1000).expect_err("not there");
            assert!(
                matches!(&error, Error::Status { status: 404, detail, .. } if detail.contains("NOT_FOUND")),
                "{}",
                atomos_error::said(&error)
            );
        }

        #[test]
        fn a_client_told_where_tokens_come_from_asks_there_first_and_elsewhere_if_it_moved() {
            let registry = Registry::start(Box::new(guarded));
            let mut client = registry.client().tokens_from(registry.realm());
            client
                .document(&Version::Tag("latest".to_owned()))
                .expect("the manifest");
            assert_eq!(
                registry.heard(),
                ["GET /token", "GET /v2/library/x/manifests/latest"]
            );

            // An address that gives no token any more: asked, and the registry's
            // refusal says where to ask instead.
            let registry = Registry::start(Box::new(guarded));
            let moved = format!("https://localhost:{}/moved", registry.port());
            let mut client = registry.client().tokens_from(moved);
            client
                .document(&Version::Tag("latest".to_owned()))
                .expect("the manifest");
            assert_eq!(
                registry.heard(),
                [
                    "GET /moved",
                    "GET /v2/library/x/manifests/latest",
                    "GET /token?scope=repository%3Alibrary%2Fx%3Apull&service=test",
                    "GET /v2/library/x/manifests/latest",
                ]
            );
        }

        /// What `client` says when asked for the manifest `library/x:latest`.
        fn asked(registry: &Registry) -> Result<(Document, String, Vec<u8>), Error> {
            registry
                .client()
                .document(&Version::Tag("latest".to_owned()))
        }

        /// [`guarded`], but for what its token endpoint answers: `token`.
        fn tokens(token: (u16, &'static [u8])) -> Box<Answering> {
            Box::new(move |heard: &Heard, port: u16| {
                if heard.path.starts_with("/token") {
                    (token.0, Vec::new(), token.1.to_vec())
                } else {
                    guarded(heard, port)
                }
            })
        }

        #[test]
        fn what_a_token_endpoint_says_wrong_is_said_and_both_spellings_are_taken() {
            let refused = asked(&Registry::start(tokens((500, b""))));
            assert!(
                matches!(&refused, Err(Error::Status { status: 500, .. })),
                "{refused:?}"
            );
            for (body, said) in [
                (&b"not json"[..], "not a token"),
                (&b"{}"[..], "carries no token"),
            ] {
                let answer = asked(&Registry::start(tokens((200, body))));
                assert!(
                    matches!(&answer, Err(Error::Status { detail, .. }) if detail.contains(said)),
                    "{answer:?}"
                );
            }
            // Docker Hub's own spelling.
            asked(&Registry::start(tokens((
                200,
                br#"{"access_token":"t0ken"}"#,
            ))))
            .expect("the manifest");
        }

        #[test]
        fn a_registry_that_refuses_without_saying_how_or_why_is_said_to() {
            // No challenge to follow.
            let bare = asked(&Registry::start(Box::new(|_: &Heard, _: u16| {
                (401, Vec::new(), Vec::new())
            })));
            assert!(
                matches!(&bare, Err(Error::Unauthenticated { header, .. }) if header.is_empty()),
                "{bare:?}"
            );
            // A failure with nothing said: said as the status alone.
            let silent = asked(&Registry::start(Box::new(|_: &Heard, _: u16| {
                (500, Vec::new(), Vec::new())
            })));
            assert!(
                matches!(&silent, Err(Error::Status { status: 500, detail, .. }) if detail.is_empty()),
                "{silent:?}"
            );
            // A tag the registry names with no digest, or one that is none: not
            // said, and asked for as before.
            for digest in [None, Some("md5:nothing")] {
                let registry = Registry::start(Box::new(move |_: &Heard, _: u16| {
                    let headers = digest.map_or_default(|digest| {
                        vec![("Docker-Content-Digest", digest.to_owned())]
                    });
                    (200, headers, Vec::new())
                }));
                assert_eq!(registry.client().named("latest").expect("asked"), None);
            }
        }

        /// A registry that asks for no token and answers every manifest with `size`
        /// bytes: the manifest, and after it the spaces JSON allows there.
        fn padded(size: usize) -> Box<Answering> {
            Box::new(move |heard: &Heard, _: u16| {
                if !heard.path.starts_with("/v2/library/x/manifests/") {
                    return (404, Vec::new(), Vec::new());
                }
                let mut body = manifest();
                body.resize(size, b' ');
                (200, vec![("Content-Type", MANIFEST_TYPE.to_owned())], body)
            })
        }

        /// Boundary: the limit, and a byte past it ([`atomos_testkit::bound`]).
        /// Larger than any manifest is, and still one: read whole; a byte
        /// longer refused while it comes, for its length.
        #[test]
        fn a_manifest_is_read_up_to_four_mebibytes_and_not_past() {
            assert_eq!(MANIFEST_LIMIT, 4 << 20);
            let (document, _, body) = atomos_testkit::bound::holds(
                MANIFEST_LIMIT,
                |length| {
                    asked(&Registry::start(padded(
                        usize::try_from(length).expect("a length"),
                    )))
                },
                |past| {
                    let said = atomos_error::said(past);
                    said.starts_with(
                        "fetching the manifest for library/x:latest: the answer of localhost:",
                    ) && said.ends_with(" is longer than the 4194304 bytes it may be")
                },
            );
            assert!(matches!(document, Document::Manifest(_)));
            assert_eq!(body.len() as u64, MANIFEST_LIMIT);
        }

        /// `length` bytes of a layer, as far as anybody here knows.
        fn layer(length: u64) -> Vec<u8> {
            (0..length)
                .map(|at| u8::try_from(at % 251).expect("below 251"))
                .collect()
        }

        /// A registry that asks for no token and answers every blob with
        /// `length` bytes of [`layer`].
        fn sized(length: u64) -> Box<Answering> {
            Box::new(move |heard: &Heard, _: u16| {
                if !heard.path.starts_with("/v2/library/x/blobs/") {
                    return (404, Vec::new(), Vec::new());
                }
                (200, Vec::new(), layer(length))
            })
        }

        /// Boundary: a blob as long as its manifest declares is read whole,
        /// and one a byte longer is refused while it comes, for its length --
        /// before its digest is reckoned ([`atomos_testkit::bound`]).
        #[test]
        fn a_blob_is_read_up_to_its_declared_size_and_not_past() {
            const SIZE: u64 = 1000;
            let declared = Digest::read(&render(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::OciDescriptor,
                &layer(SIZE),
            )))
            .expect("a digest");
            let blob = atomos_testkit::bound::holds(
                SIZE,
                |length| {
                    Registry::start(sized(length))
                        .client()
                        .blob(&declared, SIZE)
                },
                |past| {
                    let said = atomos_error::said(past);
                    said.starts_with(&format!(
                        "fetching the blob {declared}: the answer of localhost:"
                    )) && said.ends_with(" is longer than the 1000 bytes it may be")
                },
            );
            assert_eq!(blob, layer(SIZE));
        }

        #[test]
        fn a_body_past_what_was_declared_and_a_registry_gone_are_no_answers() {
            let registry = Registry::start(Box::new(guarded));
            let manifest = format!(
                "https://localhost:{}/v2/library/x/manifests/latest",
                registry.port()
            );
            let log = atomos_testkit::heard::listen();
            let mut client = registry.client();
            client
                .document(&Version::Tag("latest".to_owned()))
                .expect("the manifest");
            // More than the manifest said the blob is: refused while it comes.
            let blob = Digest::read(&render(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::OciDescriptor,
                BLOB,
            )))
            .expect("a digest");
            let longer = client.blob(&blob, 3).expect_err("longer than said");
            assert!(matches!(longer, Error::Unreceived { .. }), "{longer:?}");
            // The registry gone: nothing answers where it was.
            drop(registry);
            let gone = client
                .document(&Version::Tag("latest".to_owned()))
                .expect_err("nobody there");
            assert!(matches!(gone, Error::Request { .. }), "{gone:?}");
            // Each request said as it ended: answered, and not, each by its
            // debug line's text, of the manifest's address -- the answered
            // one with its status, the unanswered one with how long it
            // waited.
            let field = |fields: &[(String, String)], name: &FieldName| {
                fields
                    .iter()
                    .find(|(said, _)| said == name.word())
                    .map(|(_, value)| value.clone())
            };
            let answered = log.debug(REGISTRY_ANSWERED);
            assert!(
                answered.iter().any(|fields| {
                    field(fields, &URL).as_deref() == Some(manifest.as_str())
                        && field(fields, &STATUS).as_deref() == Some("200")
                }),
                "answered: {answered:?}"
            );
            let unanswered = log.debug(REGISTRY_UNANSWERED);
            assert!(
                unanswered.iter().any(|fields| {
                    field(fields, &URL).as_deref() == Some(manifest.as_str())
                        && field(fields, &TOOK).is_some()
                }),
                "unanswered: {unanswered:?}"
            );
        }
    }
}
