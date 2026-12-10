// SPDX-License-Identifier: Apache-2.0

//! Talking to a registry.
//!
//! The one place with network load on the build machine (§14): this crate
//! downloads what a build fetches, images here and Debian's archive in
//! `archive` -- every download atomos makes is listed in
//! [docs/downloads.md](../../../docs/downloads.md). (`validate` also knocks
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

use serde::Deserialize;

use crate::challenge::Challenge;
use crate::digest::{self, Digest};
use crate::manifest::{self, Descriptor, Document};
use crate::reference::{Reference, Version};

/// The most a manifest or a token answer may be.
///
/// Both are small JSON documents; a registry sending a megabyte of either is
/// not answering the question that was asked, and reading it would be reading
/// something nobody wants.
const MANIFEST_LIMIT: u64 = 4 * 1024 * 1024;

/// How long a connection — TLS included — may take to be made.
///
/// A registry that answers at all does this in well under a second. Ten is for a
/// slow network; past it, the registry is not slow but unreachable, and a
/// firewall that drops rather than refuses would otherwise hold the build for as
/// long as anything is willing to wait (§13: both paths).
pub(crate) const CONNECT: Duration = Duration::from_secs(10);

/// How long a name may take to resolve: past the C library's own patience,
/// which decides.
///
/// The C library asks the machine's resolver, gives it five seconds, and
/// asks again and gives that ten more: by fifteen it has an answer or says
/// it has none, so a resolver that is not there is still said, at fifteen
/// seconds rather than ten. Ten cut its second try short: on the build
/// machine, whose router loses an answer now and then -- three lookups of
/// thirty, and five of three hundred, took five seconds on 2026-10-27 --
/// the merge gate failed twice in one day on a name the next lookup found.
pub(crate) const RESOLVE: Duration = Duration::from_secs(20);

/// How long a registry may think before it starts to answer.
pub(crate) const ANSWER: Duration = Duration::from_secs(30);

/// The slowest download a build still waits out: 128 KiB a second.
///
/// A body is bounded by how much may come rather than by one number for all of
/// them: thirty megabytes of a layer over a slow line take minutes and are worth
/// waiting for, and a four-megabyte manifest that has not arrived in half a
/// minute is not coming.
const SLOWEST: u64 = 128 * 1024;

/// And never less than this for a body, however small.
const BODY_AT_LEAST: Duration = Duration::from_secs(30);

/// How long the body of an answer of at most `limit` bytes may take.
pub(crate) fn body_budget(limit: u64) -> Duration {
    Duration::from_secs(limit / SLOWEST).max(BODY_AT_LEAST)
}

/// An HTTP client with this crate's patience and trust.
///
/// A status is not an error here: a 401 is the first half of a registry's
/// conversation, not a failure, and with the default the headers naming where
/// to get a token never reach this code. Whoever asks reads the status.
///
/// And each host is looked up once, for as long as the client lasts
/// ([`Remembering`]).
///
/// HTTPS alone, a redirect and the address a registry names for its tokens
/// included: what a registry answers is held to its digest, but a token sent
/// in the clear is a token anybody on the way may use.
pub(crate) fn agent() -> ureq::Agent {
    configured(true)
}

/// [`agent`], for Debian's archive, asked over plain HTTP as apt asks it:
/// every byte of it is held to a hash a release file names, whose signature
/// is checked, and none is a secret.
pub(crate) fn archive_agent() -> ureq::Agent {
    configured(false)
}

/// The client, asking over HTTPS alone where `https_only` says so.
fn configured(https_only: bool) -> ureq::Agent {
    // Over OpenSSL, with the machine's own trust store, not a bundle compiled
    // into this binary: a vendored list ages on its own schedule; the
    // operator's store is what they maintain and what every other tool on
    // the machine already honours (Q-237).
    atomos_https::agent_resolving(config(https_only), Remembering::default())
}

/// This crate's patience, and HTTPS alone where `https_only` says so.
fn config(https_only: bool) -> ureq::config::Config {
    ureq::Agent::config_builder()
        .https_only(https_only)
        .timeout_resolve(Some(RESOLVE))
        .timeout_connect(Some(CONNECT))
        .timeout_send_request(Some(CONNECT))
        .timeout_recv_response(Some(ANSWER))
        .user_agent(concat!("atomos/", env!("CARGO_PKG_VERSION")))
        .http_status_as_error(false)
        .build()
}

/// The machine's resolver, asked once for each host and port for as long as
/// the client lasts -- and again, a few times, where it says its failure is
/// temporary ([`atomos_https::Patient`]).
///
/// The client asks for a name at every request, a kept connection or not,
/// and a resolver that loses a question is waited out by the C library for
/// five seconds before it asks again. Measured on a build machine whose
/// router lost about every other one: a fresh build fetching seventy-six
/// packages, one after another, stood still for five seconds at every third,
/// and took more than twice as long as apt fetching them itself. A build
/// lasts minutes; an address the archive moves within one is the next
/// build's to find.
#[derive(Debug, Default)]
struct Remembering {
    asked: atomos_https::Patient,
    known: std::sync::Mutex<
        std::collections::BTreeMap<String, ureq::unversioned::resolver::ResolvedSocketAddrs>,
    >,
}

impl ureq::unversioned::resolver::Resolver for Remembering {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let host = format!(
            "{}://{}",
            uri.scheme_str().unwrap_or_default(),
            uri.authority()
                .map_or_default(ureq::http::uri::Authority::as_str)
        );
        let known = |known: &Self| {
            known
                .known
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&host)
                .cloned()
        };
        if let Some(addresses) = known(self) {
            return Ok(addresses);
        }
        let addresses = self.asked.resolve(uri, config, timeout)?;
        self.known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(host, addresses.clone());
        Ok(addresses)
    }
}

/// What can go wrong talking to a registry.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Nothing came back in time.
    #[error(
        "{doing}: nothing came back in {waited:?} while {during}. The registry is not \
         reachable from here, or not answering; a firewall that drops connections rather \
         than refusing them looks exactly like this"
    )]
    Unanswered {
        /// What was being asked for, in words.
        doing: String,
        /// Which part of the conversation it stopped in.
        during: &'static str,
        /// How long that part was given.
        waited: Duration,
    },

    /// The request could not be made or was not answered.
    #[error("{doing}")]
    Request {
        /// What was being asked for, in words.
        doing: String,
        /// What the HTTP client said.
        #[source]
        source: Box<ureq::Error>,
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

/// A conversation with one registry about one repository.
pub struct Client {
    agent: ureq::Agent,
    registry: String,
    repository: String,
    token: Option<String>,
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

/// What a token endpoint answers with.
///
/// Two spellings of one thing: the specification says `token`, and Docker Hub
/// has always also sent `access_token`. Accepting both is one line here and a
/// confusing failure otherwise.
#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

impl Client {
    /// Start talking about one repository.
    #[must_use]
    pub fn new(reference: &Reference) -> Self {
        let agent = agent();
        Self {
            agent,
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
    /// what a build's record names its base by (§13) and is not otherwise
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
            Version::Digest(digest) => digest::verified(&Digest::parse(digest)?, body)?,
            Version::Tag(_) => body,
        };
        let rendered = render(&openssl::sha::sha256(&body));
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
        let Some(digest) = answer.digest.and_then(|said| Digest::parse(&said).ok()) else {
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
        let wanted = Digest::parse(&entry.digest)?;
        let url = format!(
            "https://{}/v2/{}/manifests/{wanted}",
            self.registry, self.repository
        );
        let doing = format!("fetching the manifest {wanted}");
        let limit = entry.size.saturating_add(1).min(MANIFEST_LIMIT);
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
        // One byte more than declared: the reader refuses the read *after* the
        // limit is reached, and reading to the end always tries one more. With
        // the bare size a blob of exactly the right length is rejected, which
        // is every blob.
        let body = self
            .get(Method::Get, &url, "*/*", &doing, size.saturating_add(1))?
            .body;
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
        let response = self.send(method, url, accept, doing, limit, self.token.as_deref())?;
        if response.status != 401 {
            return finish(response, doing);
        }

        // Asked without credentials, told where to get them. The second
        // attempt is the last: a registry that answers 401 to a token it just
        // issued is one atomos cannot talk to, and retrying would only make
        // that take longer to find out.
        let header = response.challenge.unwrap_or_default();
        let Some(challenge) = Challenge::parse(&header) else {
            return Err(Error::Unauthenticated {
                registry: self.registry.clone(),
                header,
            });
        };
        let address = challenge.token_url();
        self.token = Some(self.token_at(&address, &challenge.realm)?);
        self.issuer = Some(address);
        let retried = self.send(method, url, accept, doing, limit, self.token.as_deref())?;
        finish(retried, doing)
    }

    /// Ask a token endpoint for a token, naming it as `realm` if it fails.
    ///
    /// Asked as nobody: the endpoint is whichever one the registry named, which
    /// need not be the one that issued the token held now -- and that token is
    /// the one the registry has just refused.
    fn token_at(&self, address: &str, realm: &str) -> Result<String, Error> {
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

        let answer: TokenResponse = serde_json::from_slice(&body).map_err(|_| Error::Status {
            doing: doing.clone(),
            status,
            detail: ", and its answer is not a token".to_owned(),
        })?;
        answer
            .token
            .or(answer.access_token)
            .ok_or_else(|| Error::Status {
                doing,
                status,
                detail: ", and its answer carries no token".to_owned(),
            })
    }

    /// One request, asked with `bearer` if there is one.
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
            Method::Get => self.agent.get(url),
            Method::Head => self.agent.head(url),
        };
        let mut request = request
            .config()
            .timeout_recv_body(Some(body_budget(limit)))
            .build()
            .header("Accept", accept);
        if let Some(token) = bearer {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }

        let failed = |source| failure(doing, limit, source);
        let started = std::time::Instant::now();
        let verb = match method {
            Method::Get => "GET",
            Method::Head => "HEAD",
        };
        tracing::trace!("{verb} {url}, accepting {accept}");
        let mut response = request.call().map_err(|source| {
            tracing::debug!("{verb} {url}: no answer after {:.1?}", started.elapsed());
            failed(source)
        })?;

        let status = response.status().as_u16();
        let said = |name| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        };
        let media_type = said("content-type").unwrap_or_default();
        let challenge = said("www-authenticate");
        let digest = said("docker-content-digest");
        let length = said("content-length").and_then(|length| length.parse().ok());

        // A `HEAD` has no body to read, and its limit says so.
        let body = match method {
            Method::Get => response
                .body_mut()
                .with_config()
                .limit(limit)
                .read_to_vec()
                .map_err(failed)?,
            Method::Head => Vec::new(),
        };
        let (length_read, took) = (body.len(), started.elapsed());
        tracing::debug!("{verb} {url}: {status}, {length_read} bytes in {took:.1?}");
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

/// What the HTTP client said, as this crate says it: a timeout names the part
/// of the conversation that stopped and how long it was given, because
/// "timeout" alone tells nobody what to do.
fn failure(doing: &str, limit: u64, source: ureq::Error) -> Error {
    let (during, waited) = match &source {
        ureq::Error::Timeout(ureq::Timeout::Resolve) => ("looking up its name", RESOLVE),
        ureq::Error::Timeout(ureq::Timeout::Connect) => ("connecting", CONNECT),
        ureq::Error::Timeout(ureq::Timeout::SendRequest) => ("asking", CONNECT),
        ureq::Error::Timeout(ureq::Timeout::RecvResponse) => ("waiting for an answer", ANSWER),
        ureq::Error::Timeout(ureq::Timeout::RecvBody) => ("receiving it", body_budget(limit)),
        _ => {
            return Error::Request {
                doing: doing.to_owned(),
                source: Box::new(source),
            };
        }
    };
    Error::Unanswered {
        doing: doing.to_owned(),
        during,
        waited,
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
    format!(": {}", crate::shown(&cut))
}

/// A digest as registries write it.
fn render(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("sha256:");
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod conversation;

#[cfg(test)]
mod tests {
    //! The bounds a conversation with a registry runs under, and what a person
    //! is told when one of them is reached. The conversation itself is in
    //! `conversation`, with a registry of the test's own, and in the network
    //! tests, with real ones.

    use std::time::Duration;

    use super::{Error, agent, archive_agent, body_budget, detail_of, failure};

    #[test]
    fn a_registry_is_asked_over_https_alone_and_the_archive_over_http_too() {
        // Refused before anything is sent: no connection is made at all.
        let refused = agent()
            .get("http://127.0.0.1:9/v2/")
            .call()
            .expect_err("plain HTTP");
        assert!(
            matches!(refused, ureq::Error::RequireHttpsOnly(_)),
            "{refused}"
        );
        // The archive's is let out over HTTP, and finds nobody there.
        let unanswered = archive_agent()
            .get("http://127.0.0.1:9/debian/dists/stable/InRelease")
            .call()
            .expect_err("nobody listens");
        assert!(
            !matches!(unanswered, ureq::Error::RequireHttpsOnly(_)),
            "{unanswered}"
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

    #[test]
    fn a_registry_that_does_not_answer_is_named_as_one_and_how_long_it_had() {
        let said = failure(
            "fetching the manifest for library/debian:trixie-slim",
            0,
            ureq::Error::Timeout(ureq::Timeout::Connect),
        )
        .to_string();
        assert!(said.contains("library/debian:trixie-slim"), "{said}");
        assert!(said.contains("10s while connecting"), "{said}");
        assert!(
            said.contains("firewall"),
            "what it looks like, so a person can tell: {said}"
        );

        for (timeout, during) in [
            (ureq::Timeout::Resolve, "looking up its name"),
            (ureq::Timeout::SendRequest, "asking"),
            (ureq::Timeout::RecvResponse, "waiting for an answer"),
            (ureq::Timeout::RecvBody, "receiving it"),
        ] {
            let said = failure("fetching", 1024, ureq::Error::Timeout(timeout)).to_string();
            assert!(said.contains(during), "{said}");
        }
    }

    #[test]
    fn anything_else_the_client_says_is_passed_on_as_it_said_it() {
        let failed = failure("fetching", 0, ureq::Error::HostNotFound);
        assert!(matches!(failed, Error::Request { .. }), "{failed:?}");
    }
}
