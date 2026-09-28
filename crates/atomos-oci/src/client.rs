// SPDX-License-Identifier: Apache-2.0

//! Talking to a registry.
//!
//! The only part of atomos that makes an outbound request, and the only crate
//! §14 allows one in. Everything above it — naming an image, reading what came
//! back, checking a blob against its digest — is pure and tested without a
//! network. What is left here is the conversation itself.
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
//! The token is kept for the life of the pull and no longer. It is a bearer
//! credential for one repository with pull rights; writing it anywhere would
//! turn a thing that expires in minutes into a thing on a disk.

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

/// How long to wait before deciding a registry is not going to answer.
///
/// Generous, because a slow mirror is common and a failed build is expensive;
/// bounded, because a build that hangs is worse than one that fails.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// What can go wrong talking to a registry.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request could not be made or was not answered.
    #[error("{doing}: {source}")]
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
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("atomos/", env!("CARGO_PKG_VERSION")))
            // A 401 is the first half of the conversation, not a failure. With
            // the default the headers naming where to get a token never reach
            // this code, and every anonymous pull ends as "authentication
            // atomos cannot provide".
            .http_status_as_error(false)
            // The machine's own trust store, not a bundle compiled into this
            // binary. A vendored list ages on its own schedule; the operator's
            // store is what they maintain and what every other tool on the
            // machine already honours.
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        Self {
            agent,
            registry: reference.registry.clone(),
            repository: reference.repository.clone(),
            token: None,
        }
    }

    /// Fetch the manifest or index a reference names.
    ///
    /// Returns what came back together with its digest, because that digest is
    /// what a lockfile pins to (§13) and is not otherwise recoverable — a
    /// registry may serve a different manifest for one tag tomorrow.
    ///
    /// # Errors
    ///
    /// [`Error`], naming what was being asked for.
    pub fn document(&mut self, version: &Version) -> Result<(Document, String), Error> {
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
        let (media_type, body) = self.get(&url, &manifest::accepted(), &doing, MANIFEST_LIMIT)?;
        let rendered = render(&<sha2::Sha256 as sha2::Digest>::digest(&body));
        Ok((manifest::read(&media_type, &body)?, rendered))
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
        let (_, body) = self.get(&url, &entry.media_type, &doing, limit)?;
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
        let (_, body) = self.get(&url, "*/*", &doing, size.saturating_add(1))?;
        Ok(digest::verified(wanted, body)?)
    }

    /// One request, acquiring a token first if the registry asks for one.
    fn get(
        &mut self,
        url: &str,
        accept: &str,
        doing: &str,
        limit: u64,
    ) -> Result<(String, Vec<u8>), Error> {
        let response = self.send(url, accept, doing, limit)?;
        if response.0 != 401 {
            return finish(response, doing);
        }

        // Asked without credentials, told where to get them. The second
        // attempt is the last: a registry that answers 401 to a token it just
        // issued is one atomos cannot talk to, and retrying would only make
        // that take longer to find out.
        let header = response.3.unwrap_or_default();
        let Some(challenge) = Challenge::parse(&header) else {
            return Err(Error::Unauthenticated {
                registry: self.registry.clone(),
                header,
            });
        };
        self.token = Some(self.token_from(&challenge)?);
        let retried = self.send(url, accept, doing, limit)?;
        finish(retried, doing)
    }

    /// Ask a token endpoint for a token.
    fn token_from(&self, challenge: &Challenge) -> Result<String, Error> {
        let url = challenge.token_url();
        let doing = format!("asking {} for a token", challenge.realm);
        let (status, body, _, _) = self.send(&url, "application/json", &doing, MANIFEST_LIMIT)?;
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

    /// Status, body, media type, and the authentication challenge if there was
    /// one.
    fn send(
        &self,
        url: &str,
        accept: &str,
        doing: &str,
        limit: u64,
    ) -> Result<(u16, Vec<u8>, String, Option<String>), Error> {
        let mut request = self.agent.get(url).header("Accept", accept);
        if let Some(token) = &self.token {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }

        let mut response = request.call().map_err(|source| Error::Request {
            doing: doing.to_owned(),
            source: Box::new(source),
        })?;

        let status = response.status().as_u16();
        let media_type = header(&response, "content-type");
        let challenge = response
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);

        let body = response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|source| Error::Request {
                doing: doing.to_owned(),
                source: Box::new(source),
            })?;
        Ok((status, body, media_type, challenge))
    }
}

/// Turn a finished response into a body, or into an error that says what the
/// registry answered.
fn finish(
    response: (u16, Vec<u8>, String, Option<String>),
    doing: &str,
) -> Result<(String, Vec<u8>), Error> {
    let (status, body, media_type, challenge) = response;
    if status == 200 {
        // The media type may carry parameters; only the type itself decides
        // how the body is read.
        let media_type = media_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        return Ok((media_type, body));
    }
    let _ = challenge;
    Err(Error::Status {
        doing: doing.to_owned(),
        status,
        detail: detail_of(&body),
    })
}

/// Whatever the registry said about why, if it said anything readable.
fn detail_of(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Registries answer errors as JSON with a `message`; anything else is
    // shown as it came, truncated, because an error nobody can read is worse
    // than one that is ugly.
    let shown: String = trimmed.chars().take(200).collect();
    format!(": {shown}")
}

fn header(response: &ureq::http::Response<ureq::Body>, name: &str) -> String {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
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
