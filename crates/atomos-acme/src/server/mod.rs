// SPDX-License-Identifier: Apache-2.0

//! The server's half of the protocol: a request verified -- its JWS, its
//! nonce, its URL, the account it names and that account's state -- and
//! the resource it asks for read, made or moved along RFC 8555 section
//! 7.1.6's diagrams, as a pure function over a [`Store`] and an
//! [`Authority`] its caller supplies, the CA (roadmap M18.7).
//!
//! What takes time or judgement is the caller's, handed out as [`Work`]
//! beside the response: a challenge's validation -- for `device-attest-01`
//! the attestation read here, its evidence judged by the CA on the TPM's
//! verifier -- and an order's issuance. The caller settles each when it is
//! done ([`Server::settle_challenge`], [`Server::settle_order`]), and the
//! client sees the outcome when it next asks.
//!
//! Every resource lives below one base URL, named by what the store
//! draws: `directory`, `new-nonce`, `new-account`, `new-order`,
//! `account/<name>`, `order/<name>` and its `finalize`,
//! `authorization/<name>`, `challenge/<name>`, `certificate/<name>` and
//! `renewal-info/<certificate>`. Every response carries a link to the
//! directory, and every response to a POST or to `newNonce` a fresh nonce
//! (RFC 8555 sections 6.5 and 7.1); a POST is read only where it is sent
//! as `application/jose+json` (section 6.2).
//!
//! A request is handed in as atomos-http's server read it -- its head, the
//! one canonical authority it asks and its target's form
//! ([`atomos_http::server::Inbound`]) -- with its body, and answered as
//! atomos-http's response head with a body: the CA's HTTP server hands it on
//! and sends the answer back with no conversion between two models of a
//! message. A request reaches a resource where it asks the base's authority
//! and a path below the base's, in origin form or absolute.

mod nonces;

use atomos_cryptography::base64::decode_url;
use atomos_cryptography::jose::{Jwk, Thumbprint};
use atomos_cryptography::mac;
use atomos_error::said;
use atomos_http::server::Inbound;
use atomos_http::{Invalid, RequestLine, Response, Scheme, StatusLine, Target};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;

use crate::attestation::{self, AttestationObject};
use crate::binding;
use crate::json;
use crate::jws::{Signatory, Unverified};
use crate::key::KeyAuthorization;
use crate::media::{self, CHAIN, JOSE, JSON, PROBLEM};
use crate::nonce::{self, Nonce};
use crate::problem::{Kind, Problem};
use crate::renewal::{CertificateIdentifier, RenewalInformation};
use crate::resource::{
    Account, AccountUpdate, AttestationAnswer, Authorization, AuthorizationUpdate, Challenge,
    ChallengeKind, Directory, Finalize, Identifier, IdentifierKind, Meta, NewAccount, NewOrder,
    Order, Token, Url,
};
use crate::status::{AccountStatus, AuthorizationStatus, ChallengeStatus, OrderStatus, Undrawn};

/// An account, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    /// Its key.
    pub key: Jwk,
    /// Its state.
    pub status: AccountStatus,
    /// Its contacts.
    pub contact: Vec<String>,
    /// Whether it agreed to the terms of service.
    pub terms_of_service_agreed: bool,
    /// The external account it is bound to, by its identifier.
    pub binding: Option<String>,
}

/// An order, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderRecord {
    /// The account that placed it.
    pub account: String,
    /// Its state, as last stored.
    pub status: OrderStatus,
    /// When it ends unissued.
    pub expires: Timestamp,
    /// What the certificate is to name.
    pub identifiers: Vec<Identifier>,
    /// When the certificate is to begin.
    pub not_before: Option<Timestamp>,
    /// When the certificate is to end.
    pub not_after: Option<Timestamp>,
    /// Its authorizations, by name.
    pub authorization_names: Vec<String>,
    /// Its certificate, by name, once issued.
    pub certificate: Option<String>,
    /// Why it is invalid.
    pub error: Option<Problem>,
    /// The certificate it replaces (RFC 9773).
    pub replaces: Option<String>,
    /// The profile it is issued under.
    pub profile: Option<String>,
}

/// An authorization, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRecord {
    /// The account it is for.
    pub account: String,
    /// What it authorizes.
    pub identifier: Identifier,
    /// Its state, as last stored.
    pub status: AuthorizationStatus,
    /// When it ends.
    pub expires: Timestamp,
    /// Its challenges, by name.
    pub challenges: Vec<String>,
    /// Whether it was asked for a wildcard name.
    pub wildcard: bool,
}

/// A challenge, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeRecord {
    /// Its authorization, by name.
    pub authorization_name: String,
    /// Its kind.
    pub kind: ChallengeKind,
    /// Its token.
    pub token: Token,
    /// Its state.
    pub status: ChallengeStatus,
    /// When it was validated.
    pub validated: Option<Timestamp>,
    /// Why its validation failed.
    pub error: Option<Problem>,
}

/// A certificate issued, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRecord {
    /// The account it was issued to.
    pub account: String,
    /// The chain, PEM, the certificate first (RFC 8555 section 9.1).
    pub chain: Vec<u8>,
}

/// What the server keeps, the caller's: the CA's embedded store, or a
/// test's memory. Every name is one the server drew from [`Store::draw`].
pub trait Store {
    /// Sixteen bytes nobody can guess, from the caller's randomness: a
    /// name, a token or a nonce is made of them (RFC 8555 sections 6.5 and
    /// 8.1 ask for at least 128 bits).
    fn draw(&mut self) -> [u8; 16];
    /// Spends the nonce drawn as `unique`, good until `expires`: whether it
    /// was not spent before. A nonce handed out is kept nowhere -- it
    /// carries its own validity, a MAC by the server's key -- so only the
    /// spent ones are kept, each until `expires`, after which the store may
    /// forget it at any `now`: its time refuses it then (RFC 8555 section
    /// 6.5).
    fn spend_nonce(&mut self, unique: [u8; 16], expires: Timestamp, now: Timestamp) -> bool;
    /// The account named `name`.
    fn account(&self, name: &str) -> Option<AccountRecord>;
    /// The name of the account whose key has `thumbprint`.
    fn account_of(&self, thumbprint: &Thumbprint) -> Option<String>;
    /// Keeps the account `name`.
    fn put_account(&mut self, name: &str, record: AccountRecord);
    /// The order named `name`.
    fn order(&self, name: &str) -> Option<OrderRecord>;
    /// Keeps the order `name`.
    fn put_order(&mut self, name: &str, record: OrderRecord);
    /// The authorization named `name`.
    fn authorization(&self, name: &str) -> Option<AuthorizationRecord>;
    /// Keeps the authorization `name`.
    fn put_authorization(&mut self, name: &str, record: AuthorizationRecord);
    /// The challenge named `name`.
    fn challenge(&self, name: &str) -> Option<ChallengeRecord>;
    /// Keeps the challenge `name`.
    fn put_challenge(&mut self, name: &str, record: ChallengeRecord);
    /// The certificate named `name`.
    fn certificate(&self, name: &str) -> Option<CertificateRecord>;
    /// Keeps the certificate `name`.
    fn put_certificate(&mut self, name: &str, record: CertificateRecord);
}

/// What the CA decides: which challenges prove an identifier, whether an
/// order is admitted, the external accounts' MAC keys and the renewal
/// windows.
pub trait Authority {
    /// The kinds of challenge any one of which proves `identifier`, or the
    /// problem it is refused with (`rejectedIdentifier`,
    /// `unsupportedIdentifier`).
    ///
    /// # Errors
    ///
    /// The problem.
    fn challenges(&self, identifier: &Identifier) -> Result<Vec<ChallengeKind>, Problem>;

    /// Whether the account `account` may place `order` -- its profile, the
    /// certificate it replaces, its validity -- or the problem it is
    /// refused with.
    ///
    /// # Errors
    ///
    /// The problem.
    fn admit(&self, account: &str, order: &NewOrder) -> Result<(), Problem>;

    /// Whether the CA issues `order` by the certificate signing request
    /// `request`, PKCS #10 in DER -- its names those of the order, its key
    /// one the profile takes, its signature its key's -- or the problem it
    /// is refused with, `badCSR` (RFC 8555 section 7.4). Asked before the
    /// order is processing, so that a refused request leaves it ready.
    ///
    /// # Errors
    ///
    /// The problem.
    fn signing_request(&self, order: &OrderRecord, request: &[u8]) -> Result<(), Problem>;

    /// The MAC key of the external account `identifier`, where the CA
    /// knows one.
    fn binding_key(&self, identifier: &str) -> Option<&mac::Key>;

    /// The renewal information of `certificate`, where the CA issued it.
    fn renewal_information(
        &self,
        certificate: &CertificateIdentifier,
    ) -> Option<RenewalInformation>;
}

/// What the server is told once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The URL every resource lives below: an `https` URL (RFC 8555
    /// section 6.1) without a query, a fragment or a trailing slash.
    pub base: Url,
    /// What the directory says of the server: an External Account Binding
    /// required, the terms of service, the profiles.
    pub meta: Meta,
    /// How long an order lives unissued.
    pub order_lifetime: SignedDuration,
    /// How long an authorization lives.
    pub authorization_lifetime: SignedDuration,
    /// How long a nonce is good from the second it is handed out.
    pub nonce_lifetime: SignedDuration,
    /// The seconds a client is told to wait before it asks again
    /// (`Retry-After`).
    pub retry_after: u64,
}

/// What the caller is to do, beside answering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    /// Validate a challenge, then settle it.
    Validate(Validation),
    /// Issue an order's certificate, then settle it.
    Issue(Issuance),
}

/// A challenge to validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validation {
    /// The challenge, by name.
    pub challenge: String,
    /// The account that answered it.
    pub account: String,
    /// Its kind.
    pub kind: ChallengeKind,
    /// What it is to prove.
    pub identifier: Identifier,
    /// The key authorization the answer must hold.
    pub key_authorization: KeyAuthorization,
    /// The attestation a `device-attest-01` was answered with.
    pub attestation: Option<AttestationObject>,
}

/// An order to issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuance {
    /// The order, by name.
    pub order: String,
    /// The account that placed it.
    pub account: String,
    /// What the certificate is to name.
    pub identifiers: Vec<Identifier>,
    /// The certificate signing request, PKCS #10 in DER.
    pub request: Vec<u8>,
    /// The profile it is issued under.
    pub profile: Option<String>,
    /// The certificate it replaces.
    pub replaces: Option<String>,
}

/// A request handled: the response, and what the caller is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handled {
    /// The response's head: its status and its fields, those that frame
    /// its body left to the HTTP server that sends it.
    pub response: Response,
    /// The response's body, as its answer has it -- a refused `HEAD`'s
    /// problem document too. Its length frames the response, and the HTTP
    /// server sends none of it after a response to a `HEAD` (RFC 9110
    /// section 9.3.2), as atomos-http's server machine says.
    pub body: Vec<u8>,
    /// The work it started.
    pub work: Option<Work>,
}

atomos_error::error! {
    /// Why no server was made: its base names no place every resource can be
    /// named below.
    #[error(
        "the base `{base}` is no https URL without a query, a fragment or a trailing slash, which a request line holds (RFC 8555 section 6.1)"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unserved {
        /// The base.
        pub base: Url,
    }
}

atomos_error::error! {
    /// Why a settlement was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unsettled {
        /// No resource of that name.
        #[error("no {0} of that name")]
        Unknown(&'static str),
        /// Its state draws no such transition.
        #[error("its state draws no such transition")]
        Undrawn(#[source] Undrawn),
    }
}

/// A resource below the base, by its path.
#[derive(Clone, PartialEq, Eq)]
enum Route {
    Directory,
    NewNonce,
    RenewalInfo(String),
    NewAccount,
    Owned(Owned),
}

/// A resource an account asks for, by a request it signs.
#[derive(Clone, PartialEq, Eq)]
enum Owned {
    Account(String),
    NewOrder,
    Order(String),
    Finalize(String),
    Authorization(String),
    Challenge(String),
    Certificate(String),
}

/// A response before its nonce and link: a status, a media type and a
/// body, and the header fields of its own.
struct Answer {
    status: u16,
    media: Option<&'static str>,
    body: Vec<u8>,
    headers: Vec<(&'static str, String)>,
    work: Option<Work>,
}

impl Answer {
    /// `value` as JSON, with `status`.
    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        Self {
            status,
            media: Some(JSON),
            body: json::write(value),
            headers: Vec::new(),
            work: None,
        }
    }

    /// With the header field `name` set to `value`.
    fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

/// The server's half.
#[derive(Debug)]
pub struct Server {
    settings: Settings,
    nonce_key: mac::Key,
    /// The base's authority, canonical: the one a request asks.
    authority: atomos_http::Authority,
    /// The base's path, which every resource's is below.
    path: String,
}

impl Server {
    /// The server `settings` describe, its nonces authenticated by `nonce_key`,
    /// which only it holds: a key drawn as it starts serves, since a nonce
    /// is good for minutes and a client refused one asks for another.
    ///
    /// # Errors
    ///
    /// [`Unserved`], where the base is no `https` URL a request line holds,
    /// or holds a query, a fragment or a trailing slash.
    pub fn new(settings: Settings, nonce_key: mac::Key) -> Result<Self, Unserved> {
        let base = settings.base.as_str();
        let unserved = || Unserved {
            base: settings.base.clone(),
        };
        // A base a request line holds names no character a field's value
        // refuses either: every URL the server writes in a field -- `Link`,
        // `Location` -- is the base and a name drawn in base64url.
        RequestLine::new("GET", base).map_err(|_| unserved())?;
        let Ok(Target::Absolute {
            scheme: Scheme::Https,
            authority,
            path,
        }) = Target::read("GET", base)
        else {
            return Err(unserved());
        };
        let path = &base[path..];
        if path.contains('?') || path.ends_with('/') {
            return Err(unserved());
        }
        Ok(Self {
            path: path.to_owned(),
            authority,
            settings,
            nonce_key,
        })
    }

    /// The URL of the directory, where a client starts.
    #[must_use]
    pub fn directory_url(&self) -> Url {
        self.url("directory")
    }

    /// The directory.
    #[must_use]
    pub fn directory(&self) -> Directory {
        Directory {
            new_nonce: self.url("new-nonce"),
            new_account: self.url("new-account"),
            new_order: self.url("new-order"),
            new_authz: None,
            revoke_cert: None,
            key_change: None,
            renewal_info: Some(self.url("renewal-info")),
            meta: Some(self.settings.meta.clone()),
        }
    }

    /// `request`, with `body`, answered at `now`, with what the caller is
    /// to do.
    ///
    /// # Errors
    ///
    /// [`Invalid::Status`], where the authority refused with a problem
    /// whose status is none HTTP has (not from 100 to 599): the CA's to
    /// answer `500`. Of the request, only its nonce was spent: the
    /// authority is asked before the store is written.
    pub fn handle(
        &self,
        store: &mut dyn Store,
        authority: &dyn Authority,
        request: &Inbound,
        body: &[u8],
        now: Timestamp,
    ) -> Result<Handled, Invalid> {
        let below = self.below(request);
        let route = below.and_then(route);
        let method = request.head().method();
        // A nonce is handed out where a client asks for one and with every
        // answer to a POST, a refusal too (RFC 8555 section 6.5). It is made
        // before the request is acted on, so that a nonce that cannot be
        // made leaves the store as it was and the request is answered as
        // the server's failure, with no nonce.
        let nonced = method == "POST" || route == Some(Route::NewNonce);
        let minted = nonced
            .then(|| nonces::mint(&self.nonce_key, store.draw(), now))
            .transpose();
        let minted = minted.map_err(|refused| Problem::new(Kind::ServerInternal, said(&refused)));
        let allowed = match &route {
            Some(Route::Directory | Route::RenewalInfo(_)) => Some("GET"),
            Some(Route::NewNonce) => Some("GET, HEAD"),
            Some(Route::NewAccount | Route::Owned(_)) => Some("POST"),
            None => None,
        };
        let asked = Asked {
            method,
            url: below.map(|path| self.url(path)),
            jose: request
                .head()
                .fields()
                .media_type()
                .is_some_and(|named| media::is(&named, JOSE)),
            body,
        };
        let answer = minted
            .as_ref()
            .map_err(Problem::clone)
            .and_then(|_| self.answer(store, authority, &asked, route, now))
            .unwrap_or_else(|problem| Self::problem_answer(&problem, allowed));
        self.handled(minted.ok().flatten(), answer)
    }

    /// `request`, which reached `route`, answered at `now`, or the problem
    /// it is refused with.
    fn answer(
        &self,
        store: &mut dyn Store,
        authority: &dyn Authority,
        request: &Asked<'_>,
        route: Option<Route>,
        now: Timestamp,
    ) -> Result<Answer, Problem> {
        match (request.method, route) {
            ("POST", Some(Route::NewAccount | Route::Owned(_))) if !request.jose => Err(Problem {
                status: Some(415),
                ..Problem::new(Kind::Malformed, format!("a request is sent as {JOSE}"))
            }),
            (_, None) => Err(Problem {
                status: Some(404),
                ..Problem::new(Kind::Malformed, "no resource is at this URL")
            }),
            ("GET", Some(Route::Directory)) => Ok(Answer::json(200, &self.directory())),
            ("HEAD", Some(Route::NewNonce)) => Ok(Self::nonce_answer(200)),
            ("GET", Some(Route::NewNonce)) => Ok(Self::nonce_answer(204)),
            ("GET", Some(Route::RenewalInfo(identifier))) => {
                self.renewal_information(authority, &identifier)
            }
            ("POST", Some(Route::NewAccount)) => self.post(store, authority, request, None, now),
            ("POST", Some(Route::Owned(owned))) => {
                self.post(store, authority, request, Some(owned), now)
            }
            (method, Some(_)) => Err(Problem {
                status: Some(405),
                ..Problem::new(Kind::Malformed, format!("{method} is not allowed here"))
            }),
        }
    }

    /// `problem` as an answer; a 405 says what `allowed` is (RFC 9110
    /// section 15.5.6).
    fn problem_answer(problem: &Problem, allowed: Option<&str>) -> Answer {
        let mut headers = Vec::new();
        if let (Some(405), Some(allowed)) = (problem.status, allowed) {
            headers.push(("Allow", allowed.to_owned()));
        }
        Answer {
            status: problem.http_status(),
            media: Some(PROBLEM),
            body: json::write(problem),
            headers,
            work: None,
        }
    }

    /// `answer` as the response, with `nonce` where one was made and the
    /// link to the directory.
    ///
    /// # Errors
    ///
    /// [`Invalid::Status`], where its status is none HTTP has: a problem's
    /// of the authority's. Every field is one that reads: its name the
    /// server's own, its value a nonce or a number, or the base -- which
    /// [`Server::new`] took only where a request line holds it -- and a name
    /// drawn in base64url.
    fn handled(&self, nonce: Option<Nonce>, answer: Answer) -> Result<Handled, Invalid> {
        let mut response = Response::new(StatusLine::new(answer.status)?);
        if let Some(nonce) = nonce {
            response = response.with(nonce::HEADER, nonce.as_str())?;
        }
        response = response.with("Link", format!("<{}>;rel=\"index\"", self.directory_url()))?;
        if let Some(media) = answer.media {
            response = response.with("Content-Type", media)?;
        }
        for (name, value) in answer.headers {
            response = response.with(name, value)?;
        }
        Ok(Handled {
            response,
            body: answer.body,
            work: answer.work,
        })
    }

    /// Settles the challenge `name` as validated, or failed with the
    /// problem, at `now`; its authorization follows.
    ///
    /// # Errors
    ///
    /// [`Unsettled`], where no challenge has that name or it is not being
    /// processed.
    pub fn settle_challenge(
        &self,
        store: &mut dyn Store,
        name: &str,
        outcome: Result<(), Problem>,
        now: Timestamp,
    ) -> Result<(), Unsettled> {
        let record = store
            .challenge(name)
            .ok_or(Unsettled::Unknown("challenge"))?;
        Self::settle(store, name, record, outcome, now).map_err(Unsettled::Undrawn)
    }

    /// Settles the challenge `name`, whose `record` is in hand, as
    /// validated or failed with the problem, at `now`, by its state's
    /// diagram; its authorization follows. The one way a challenge settles,
    /// whether the validation's work ends it or its answer does.
    fn settle(
        store: &mut dyn Store,
        name: &str,
        mut record: ChallengeRecord,
        outcome: Result<(), Problem>,
        now: Timestamp,
    ) -> Result<(), Undrawn> {
        record.status = record.status.settled(outcome.is_ok())?;
        match outcome {
            Ok(()) => record.validated = Some(now),
            Err(problem) => record.error = Some(problem),
        }
        let authorization = record.authorization_name.clone();
        store.put_challenge(name, record);
        // The authorization's state follows now; what the store lost under
        // it is said when the authorization is read.
        let _ = Self::authorization_now(store, &authorization, now);
        Ok(())
    }

    /// Settles the order `name` as issued, with its chain, or failed with
    /// the problem.
    ///
    /// # Errors
    ///
    /// [`Unsettled`], where no order has that name or it is not being
    /// processed.
    pub fn settle_order(
        &self,
        store: &mut dyn Store,
        name: &str,
        outcome: Result<Vec<u8>, Problem>,
    ) -> Result<(), Unsettled> {
        let mut record = store.order(name).ok_or(Unsettled::Unknown("order"))?;
        record.status = record
            .status
            .settled(outcome.is_ok())
            .map_err(Unsettled::Undrawn)?;
        match outcome {
            Ok(chain) => {
                let certificate = drawn(store);
                store.put_certificate(
                    &certificate,
                    CertificateRecord {
                        account: record.account.clone(),
                        chain,
                    },
                );
                record.certificate = Some(certificate);
            }
            Err(problem) => record.error = Some(problem),
        }
        store.put_order(name, record);
        Ok(())
    }

    /// The URL of `path` below the base.
    fn url(&self, path: &str) -> Url {
        Url::new(format!("{}/{path}", self.settings.base))
    }

    /// The path below the base that `request` asks for, without the `/`
    /// that begins it: none where it asks another authority, or a path not
    /// below the base's.
    fn below<'request>(&self, request: &'request Inbound) -> Option<&'request str> {
        if *request.authority() != self.authority {
            return None;
        }
        let target = request.head().target();
        let path = match request.target() {
            Target::Origin => target,
            // An absolute form names its scheme, which only the base's
            // reaches a resource by: `http` and `https` drop their own ports
            // alike, so the authority alone would not tell them apart.
            Target::Absolute {
                scheme: Scheme::Https,
                path,
                ..
            } => &target[*path..],
            Target::Absolute { .. } | Target::Authority(_) | Target::Asterisk => return None,
        };
        path.strip_prefix(self.path.as_str())?.strip_prefix('/')
    }
    /// An answer to a request for a nonce (RFC 8555 section 7.2), which
    /// [`Server::handle`] gives its nonce; it tells caches to keep nothing.
    fn nonce_answer(status: u16) -> Answer {
        Answer {
            status,
            media: None,
            body: Vec::new(),
            headers: vec![("Cache-Control", "no-store".to_owned())],
            work: None,
        }
    }

    /// The renewal information of the certificate `identifier` names.
    fn renewal_information(
        &self,
        authority: &dyn Authority,
        identifier: &str,
    ) -> Result<Answer, Problem> {
        let identifier = CertificateIdentifier::read(identifier)
            .map_err(|refused| Problem::new(Kind::Malformed, said(&refused)))?;
        let information = authority
            .renewal_information(&identifier)
            .ok_or_else(|| Problem {
                status: Some(404),
                ..Problem::new(
                    Kind::Malformed,
                    "the CA issued no certificate of this identifier",
                )
            })?;
        Ok(Answer::json(200, &information)
            .with("Retry-After", self.settings.retry_after.to_string()))
    }

    /// A signed request: verified, then acted on. `owned` is what an
    /// account asks for; none is a new account.
    fn post(
        &self,
        store: &mut dyn Store,
        authority: &dyn Authority,
        request: &Asked<'_>,
        owned: Option<Owned>,
        now: Timestamp,
    ) -> Result<Answer, Problem> {
        let signed = Unverified::read(request.body).map_err(|refused| refused.problem())?;
        if request.url.as_ref() != Some(signed.url()) {
            return Err(Problem::new(
                Kind::Unauthorized,
                "the request is signed for another URL than it was sent to",
            ));
        }
        let fresh = nonces::good(
            &self.nonce_key,
            signed.nonce(),
            now,
            self.settings.nonce_lifetime,
        )
        .is_some_and(|good| store.spend_nonce(good.unique, good.expires, now));
        if !fresh {
            return Err(Problem::new(
                Kind::BadNonce,
                "the nonce was not handed out by this server, ran out, or was used",
            ));
        }
        let (owned, kid) = match (owned, signed.signatory()) {
            (None, Signatory::Key(key)) => {
                verified(&signed, key)?;
                return self.new_account(store, authority, &signed, key);
            }
            (None, Signatory::Account(_)) => {
                return Err(Problem::new(
                    Kind::Malformed,
                    "a new account is signed by its key itself, `jwk`",
                ));
            }
            (Some(_), Signatory::Key(_)) => {
                return Err(Problem::new(
                    Kind::Malformed,
                    "a request of an account names it by its URL, `kid`",
                ));
            }
            (Some(owned), Signatory::Account(kid)) => (owned, kid),
        };
        let account = kid
            .as_str()
            .strip_prefix(self.url("account/").as_str())
            .and_then(|name| store.account(name).map(|record| (name.to_owned(), record)));
        let Some((name, record)) = account else {
            return Err(Problem::new(
                Kind::AccountDoesNotExist,
                "no account of this server is at that URL",
            ));
        };
        verified(&signed, &record.key)?;
        usable(&record)?;
        let key = record.key.clone();
        match owned {
            Owned::Account(asked) => Self::account_update(store, &name, &asked, record, &signed),
            Owned::NewOrder => self.new_order(store, authority, &name, &signed, now),
            Owned::Order(order) => {
                fetched(&signed)?;
                let record = Self::owned_order(store, &name, &order, now)?;
                Ok(Answer::json(200, &self.order_object(&order, &record)))
            }
            Owned::Finalize(order) => self.finalize(store, authority, &name, &order, &signed, now),
            Owned::Authorization(authorization) => {
                self.authorization(store, &name, &authorization, &signed, now)
            }
            Owned::Challenge(challenge) => {
                self.challenge(store, &name, &key, &challenge, &signed, now)
            }
            Owned::Certificate(certificate) => {
                fetched(&signed)?;
                let record = store
                    .certificate(&certificate)
                    .ok_or_else(|| missing("certificate"))?;
                owned_by(&record.account, &name)?;
                Ok(Answer {
                    status: 200,
                    media: Some(CHAIN),
                    body: record.chain,
                    headers: Vec::new(),
                    work: None,
                })
            }
        }
    }

    /// A new account, or the one of `key` (RFC 8555 section 7.3).
    fn new_account(
        &self,
        store: &mut dyn Store,
        authority: &dyn Authority,
        signed: &Unverified,
        key: &Jwk,
    ) -> Result<Answer, Problem> {
        let asked: NewAccount = read("a new account", signed.payload())?;
        if let Some(name) = store.account_of(&key.thumbprint()) {
            let record = store.account(&name).ok_or_else(|| missing("account"))?;
            usable(&record)?;
            return Ok(Answer::json(200, &Self::account_object(&record))
                .with("Location", self.url(&format!("account/{name}")).as_str()));
        }
        if asked.only_return_existing {
            return Err(Problem::new(
                Kind::AccountDoesNotExist,
                "no account has this key",
            ));
        }
        let binding = match &asked.external_account_binding {
            Some(binding) => Some(binding::verify(binding, key, signed.url(), |identifier| {
                authority.binding_key(identifier)
            })?),
            None if self.settings.meta.external_account_required => {
                return Err(Problem::new(
                    Kind::ExternalAccountRequired,
                    "an account is made here only with an external account binding",
                ));
            }
            None => None,
        };
        if self.settings.meta.terms_of_service.is_some()
            && asked.terms_of_service_agreed != Some(true)
        {
            return Err(Problem::new(
                Kind::Malformed,
                "the account does not agree to the terms of service",
            ));
        }
        contacts(&asked.contact)?;
        let record = AccountRecord {
            key: key.clone(),
            status: AccountStatus::Valid,
            contact: asked.contact,
            terms_of_service_agreed: asked.terms_of_service_agreed == Some(true),
            binding,
        };
        let name = drawn(store);
        let object = Self::account_object(&record);
        store.put_account(&name, record);
        Ok(Answer::json(201, &object)
            .with("Location", self.url(&format!("account/{name}")).as_str()))
    }

    /// The account `name` read, deactivated or given new contacts (RFC
    /// 8555 sections 7.3.2 and 7.3.6), at its own URL alone.
    fn account_update(
        store: &mut dyn Store,
        name: &str,
        asked: &str,
        mut record: AccountRecord,
        signed: &Unverified,
    ) -> Result<Answer, Problem> {
        if asked != name {
            return Err(Problem::new(
                Kind::Unauthorized,
                "an account reads and changes itself alone",
            ));
        }
        if !signed.is_fetch() {
            let update: AccountUpdate = read("an account's change", signed.payload())?;
            if let Some(status) = update.status {
                if status != AccountStatus::Deactivated {
                    return Err(Problem::new(
                        Kind::Malformed,
                        "an account's state is changed only to deactivated",
                    ));
                }
                // Only a valid account acts (`post`): a valid account is
                // deactivated, the one transition of the account's diagram a
                // client makes (RFC 8555 section 7.1.6).
                record.status = AccountStatus::Deactivated;
            }
            if let Some(contact) = update.contact {
                contacts(&contact)?;
                record.contact = contact;
            }
            store.put_account(name, record.clone());
        }
        Ok(Answer::json(200, &Self::account_object(&record)))
    }

    /// A new order (RFC 8555 section 7.4), an authorization for each
    /// identifier and a challenge of each kind the authority names.
    fn new_order(
        &self,
        store: &mut dyn Store,
        authority: &dyn Authority,
        account: &str,
        signed: &Unverified,
        now: Timestamp,
    ) -> Result<Answer, Problem> {
        let asked: NewOrder = read("a new order", signed.payload())?;
        if asked.identifiers.is_empty() {
            return Err(Problem::new(
                Kind::Malformed,
                "an order names at least one identifier",
            ));
        }
        if let Some(profile) = &asked.profile
            && !self.settings.meta.profiles.contains_key(profile)
        {
            return Err(Problem::new(
                Kind::Malformed,
                "the profile asked for is none the directory offers",
            ));
        }
        if let Some(replaced) = &asked.replaces {
            CertificateIdentifier::read(replaced)
                .map_err(|refused| Problem::new(Kind::Malformed, said(&refused)))?;
        }
        let kinds = asked
            .identifiers
            .iter()
            .map(|identifier| Self::proofs(authority, identifier))
            .collect::<Result<Vec<_>, Problem>>()?;
        authority.admit(account, &asked)?;
        let mut authorizations = Vec::with_capacity(kinds.len());
        for (identifier, kinds) in asked.identifiers.iter().zip(kinds) {
            let authorization = drawn(store);
            let mut challenges = Vec::with_capacity(kinds.len());
            for kind in kinds {
                let challenge = drawn(store);
                let token = Token::drawn(&store.draw());
                store.put_challenge(
                    &challenge,
                    ChallengeRecord {
                        authorization_name: authorization.clone(),
                        kind,
                        token,
                        status: ChallengeStatus::Pending,
                        validated: None,
                        error: None,
                    },
                );
                challenges.push(challenge);
            }
            // A wildcard is authorized for the name below it, one label
            // taken off (RFC 8555 section 7.1.3); what that name may be is
            // the authority's to say, asked above.
            let (value, wildcard) = match identifier.value.strip_prefix("*.") {
                Some(below) if identifier.kind == IdentifierKind::Dns => (below, true),
                _ => (identifier.value.as_str(), false),
            };
            store.put_authorization(
                &authorization,
                AuthorizationRecord {
                    account: account.to_owned(),
                    identifier: Identifier {
                        kind: identifier.kind.clone(),
                        value: value.to_owned(),
                    },
                    status: AuthorizationStatus::Pending,
                    expires: later(now, self.settings.authorization_lifetime),
                    challenges,
                    wildcard,
                },
            );
            authorizations.push(authorization);
        }
        let record = OrderRecord {
            account: account.to_owned(),
            status: OrderStatus::Pending,
            expires: later(now, self.settings.order_lifetime),
            identifiers: asked.identifiers,
            not_before: asked.not_before,
            not_after: asked.not_after,
            authorization_names: authorizations,
            certificate: None,
            error: None,
            replaces: asked.replaces,
            profile: asked.profile,
        };
        let name = drawn(store);
        let object = self.order_object(&name, &record);
        store.put_order(&name, record);
        Ok(
            Answer::json(201, &object)
                .with("Location", self.url(&format!("order/{name}")).as_str()),
        )
    }

    /// The kinds of challenge any one of which proves `identifier`, as the
    /// authority names them; a type no registry names is refused before the
    /// authority is asked, and an identifier the authority names no
    /// challenge for is the authority's fault, never an authorization that
    /// can never be valid.
    fn proofs(
        authority: &dyn Authority,
        identifier: &Identifier,
    ) -> Result<Vec<ChallengeKind>, Problem> {
        let about = |problem: Problem| Problem {
            identifier: Some(Box::new(identifier.clone())),
            ..problem
        };
        // A type none of the registry's is said without the word read, and
        // without the identifier that holds it (C-SECRET-1).
        if let IdentifierKind::Other(_) = &identifier.kind {
            return Err(Problem::new(
                Kind::UnsupportedIdentifier,
                "an identifier's type is none of the registry's",
            ));
        }
        let kinds = authority.challenges(identifier).map_err(about)?;
        if kinds.is_empty() {
            return Err(about(Problem::new(
                Kind::ServerInternal,
                "the CA names no challenge that proves the identifier",
            )));
        }
        Ok(kinds)
    }

    /// An order finalised with its certificate signing request (RFC 8555
    /// section 7.4): only a ready one, and only by a request the authority
    /// takes; else the order stays as it was.
    fn finalize(
        &self,
        store: &mut dyn Store,
        authority: &dyn Authority,
        account: &str,
        name: &str,
        signed: &Unverified,
        now: Timestamp,
    ) -> Result<Answer, Problem> {
        let mut record = Self::owned_order(store, account, name, now)?;
        let processing = record.status.finalised().map_err(|undrawn| {
            Problem::new(
                Kind::OrderNotReady,
                format!("the order is {}, not ready", undrawn.from),
            )
        })?;
        let asked: Finalize = read("a finalization", signed.payload())?;
        let request = decode_url(&asked.csr)
            .ok()
            .filter(|request| !request.is_empty())
            .ok_or_else(|| {
                Problem::new(
                    Kind::BadCsr,
                    "the certificate signing request is not base64url",
                )
            })?;
        authority.signing_request(&record, &request)?;
        record.status = processing;
        let work = Work::Issue(Issuance {
            order: name.to_owned(),
            account: account.to_owned(),
            identifiers: record.identifiers.clone(),
            request,
            profile: record.profile.clone(),
            replaces: record.replaces.clone(),
        });
        let object = self.order_object(name, &record);
        store.put_order(name, record);
        Ok(Answer {
            work: Some(work),
            ..Answer::json(200, &object)
                .with("Location", self.url(&format!("order/{name}")).as_str())
                .with("Retry-After", self.settings.retry_after.to_string())
        })
    }

    /// An authorization read, or deactivated (RFC 8555 section 7.5.2).
    fn authorization(
        &self,
        store: &mut dyn Store,
        account: &str,
        name: &str,
        signed: &Unverified,
        now: Timestamp,
    ) -> Result<Answer, Problem> {
        let mut record =
            Self::authorization_now(store, name, now)?.ok_or_else(|| missing("authorization"))?;
        owned_by(&record.account, account)?;
        if !signed.is_fetch() {
            let update: AuthorizationUpdate = read("an authorization's change", signed.payload())?;
            if update.status != AuthorizationStatus::Deactivated {
                return Err(Problem::new(
                    Kind::Malformed,
                    "an authorization's state is changed only to deactivated",
                ));
            }
            record.status = record
                .status
                .deactivated()
                .map_err(|undrawn| Problem::new(Kind::Malformed, said(&undrawn)))?;
            store.put_authorization(name, record.clone());
        }
        Ok(Answer::json(
            200,
            &self.authorization_object(store, &record),
        ))
    }

    /// A challenge read, or answered (RFC 8555 section 7.5.1).
    fn challenge(
        &self,
        store: &mut dyn Store,
        account: &str,
        key: &Jwk,
        name: &str,
        signed: &Unverified,
        now: Timestamp,
    ) -> Result<Answer, Problem> {
        let mut record = store.challenge(name).ok_or_else(|| missing("challenge"))?;
        let authorization = Self::authorization_now(store, &record.authorization_name, now)?
            .ok_or_else(|| missing("authorization"))?;
        owned_by(&authorization.account, account)?;
        let up = format!(
            "<{}>;rel=\"up\"",
            self.url(&format!("authorization/{}", record.authorization_name))
        );
        if signed.is_fetch() {
            return Ok(Answer::json(200, &self.challenge_object(name, &record)).with("Link", up));
        }
        if authorization.status != AuthorizationStatus::Pending {
            return Err(Problem::new(
                Kind::Malformed,
                format!("the authorization is {}", authorization.status.word()),
            ));
        }
        record.status = record.status.answered().map_err(undrawn)?;
        let attestation = if record.kind == ChallengeKind::DeviceAttest01 {
            let answer: AttestationAnswer = read("an attestation", signed.payload())?;
            let object = decode_url(&answer.att_obj).map_err(|_| {
                Problem::new(Kind::Malformed, "the attestation object is not base64url")
            })?;
            match attestation::read(&object) {
                Ok(object) => Some(object),
                // An attestation that fails makes the challenge invalid,
                // its problem kept on it (draft-ietf-acme-device-attest-10
                // section 5), and with it its authorization (RFC 8555
                // section 7.1.6): it is answered no more.
                Err(refused) => {
                    let problem = Problem::new(Kind::BadAttestationStatement, said(&refused));
                    Self::settle(store, name, record, Err(problem.clone()), now)
                        .map_err(undrawn)?;
                    return Err(problem);
                }
            }
        } else {
            let _: atomos_json::Map<String, atomos_json::Value> =
                read("a challenge's answer", signed.payload())?;
            None
        };
        let work = Work::Validate(Validation {
            challenge: name.to_owned(),
            account: account.to_owned(),
            kind: record.kind.clone(),
            identifier: authorization.identifier,
            key_authorization: KeyAuthorization::new(&record.token, key),
            attestation,
        });
        let object = self.challenge_object(name, &record);
        store.put_challenge(name, record);
        Ok(Answer {
            work: Some(work),
            ..Answer::json(200, &object).with("Link", up)
        })
    }

    /// The order `name` of `account`, its state derived at `now`.
    fn owned_order(
        store: &mut dyn Store,
        account: &str,
        name: &str,
        now: Timestamp,
    ) -> Result<OrderRecord, Problem> {
        let mut record = store.order(name).ok_or_else(|| missing("order"))?;
        owned_by(&record.account, account)?;
        // An authorization the store lost is a fault of the store's, said
        // as one: never left out, which would let the rest make the order
        // ready.
        let statuses = record
            .authorization_names
            .iter()
            .map(|authorization| {
                Self::authorization_now(store, authorization, now)?
                    .map(|authorization| authorization.status)
                    .ok_or_else(|| {
                        Problem::new(
                            Kind::ServerInternal,
                            "an authorization of the order is missing from the store",
                        )
                    })
            })
            .collect::<Result<Vec<AuthorizationStatus>, Problem>>()?;
        let status = record.status.derived(&statuses, now >= record.expires);
        if status != record.status {
            if status == OrderStatus::Invalid && record.error.is_none() {
                record.error = Some(Problem::new(
                    Kind::Unauthorized,
                    "an authorization of the order failed or ran out, or the order did",
                ));
            }
            record.status = status;
            store.put_order(name, record.clone());
        }
        Ok(record)
    }

    /// The authorization `name`, its state derived at `now` and kept; none
    /// where there is no such authorization.
    ///
    /// # Errors
    ///
    /// `serverInternal`, where the store lost a challenge of it: never left
    /// out, which would leave an invalid one's authorization pending.
    fn authorization_now(
        store: &mut dyn Store,
        name: &str,
        now: Timestamp,
    ) -> Result<Option<AuthorizationRecord>, Problem> {
        let Some(mut record) = store.authorization(name) else {
            return Ok(None);
        };
        let challenges = record
            .challenges
            .iter()
            .map(|challenge| {
                store
                    .challenge(challenge)
                    .map(|challenge| challenge.status)
                    .ok_or_else(|| {
                        Problem::new(
                            Kind::ServerInternal,
                            "a challenge of the authorization is missing from the store",
                        )
                    })
            })
            .collect::<Result<Vec<ChallengeStatus>, Problem>>()?;
        let status = record.status.derived(&challenges, now >= record.expires);
        if status != record.status {
            record.status = status;
            store.put_authorization(name, record.clone());
        }
        Ok(Some(record))
    }

    /// The account object of `record`.
    fn account_object(record: &AccountRecord) -> Account {
        Account {
            status: record.status,
            contact: record.contact.clone(),
            terms_of_service_agreed: Some(record.terms_of_service_agreed),
            orders: None,
        }
    }

    /// The order object of `record`, named `name`.
    fn order_object(&self, name: &str, record: &OrderRecord) -> Order {
        Order {
            status: record.status,
            expires: Some(record.expires),
            identifiers: record.identifiers.clone(),
            not_before: record.not_before,
            not_after: record.not_after,
            error: record.error.clone(),
            authorizations: record
                .authorization_names
                .iter()
                .map(|authorization| self.url(&format!("authorization/{authorization}")))
                .collect(),
            finalize: self.url(&format!("order/{name}/finalize")),
            certificate: record
                .certificate
                .as_ref()
                .map(|certificate| self.url(&format!("certificate/{certificate}"))),
            replaces: record.replaces.clone(),
            profile: record.profile.clone(),
        }
    }

    /// The authorization object of `record`, with its challenges.
    fn authorization_object(
        &self,
        store: &dyn Store,
        record: &AuthorizationRecord,
    ) -> Authorization {
        Authorization {
            identifier: record.identifier.clone(),
            status: record.status,
            expires: Some(record.expires),
            // Every challenge is in the store: the authorization was read
            // by `authorization_now` just before, which refuses one lost.
            challenges: record
                .challenges
                .iter()
                .filter_map(|name| {
                    store
                        .challenge(name)
                        .map(|challenge| self.challenge_object(name, &challenge))
                })
                .collect(),
            wildcard: record.wildcard.then_some(true),
        }
    }

    /// The challenge object of `record`, named `name`.
    fn challenge_object(&self, name: &str, record: &ChallengeRecord) -> Challenge {
        Challenge {
            kind: record.kind.clone(),
            url: self.url(&format!("challenge/{name}")),
            status: record.status,
            validated: record.validated,
            error: record.error.clone(),
            token: Some(record.token.clone()),
        }
    }
}

/// A request as the server acts on it: its method, the URL it was sent to,
/// whether its body is sent as [`JOSE`], and its body.
struct Asked<'request> {
    method: &'request str,
    /// The base and the path below it the request asks for: none where it
    /// asks for nothing below the base.
    url: Option<Url>,
    jose: bool,
    body: &'request [u8],
}

/// The resource `path`, below the base, names.
fn route(path: &str) -> Option<Route> {
    let named = |prefix: &str| {
        path.strip_prefix(prefix)
            .filter(|name| !name.is_empty() && !name.contains('/'))
            .map(str::to_owned)
    };
    let route = match path {
        "directory" => Route::Directory,
        "new-nonce" => Route::NewNonce,
        "new-account" => Route::NewAccount,
        "new-order" => Route::Owned(Owned::NewOrder),
        _ => {
            if let Some(order) = path
                .strip_suffix("/finalize")
                .and_then(|order| order.strip_prefix("order/"))
                .filter(|name| !name.is_empty() && !name.contains('/'))
            {
                Route::Owned(Owned::Finalize(order.to_owned()))
            } else if let Some(identifier) = named("renewal-info/") {
                Route::RenewalInfo(identifier)
            } else {
                [
                    ("account/", Owned::Account as fn(String) -> Owned),
                    ("order/", Owned::Order),
                    ("authorization/", Owned::Authorization),
                    ("challenge/", Owned::Challenge),
                    ("certificate/", Owned::Certificate),
                ]
                .into_iter()
                .find_map(|(prefix, owned)| named(prefix).map(owned))
                .map(Route::Owned)?
            }
        }
    };
    Some(route)
}

/// A fresh name, of what the store draws.
fn drawn(store: &mut dyn Store) -> String {
    atomos_cryptography::base64::encode_url(&store.draw())
}

/// `lifetime` after `now`, or the last instant there is.
fn later(now: Timestamp, lifetime: SignedDuration) -> Timestamp {
    now.checked_add(lifetime).unwrap_or(Timestamp::MAX)
}

/// The payload `bytes` read as `what`, or `malformed` with where it fails.
fn read<T: serde::de::DeserializeOwned>(what: &'static str, bytes: &[u8]) -> Result<T, Problem> {
    json::read_bytes(what, bytes).map_err(|refused| Problem::new(Kind::Malformed, said(&refused)))
}

/// Whether `signed` is signed by `key`: the check before anything of a
/// request is believed.
fn verified(signed: &Unverified, key: &Jwk) -> Result<(), Problem> {
    if signed.verified_by(key) {
        Ok(())
    } else {
        Err(Problem::new(
            Kind::Malformed,
            "the signature does not verify with the account's key",
        ))
    }
}

/// Nothing, where `account` may sign requests; else 401 `unauthorized`,
/// which RFC 8555 section 7.3.6 answers a deactivated account with, a
/// revoked one alike.
fn usable(account: &AccountRecord) -> Result<(), Problem> {
    if account.status == AccountStatus::Valid {
        Ok(())
    } else {
        Err(Problem {
            status: Some(401),
            ..Problem::new(
                Kind::Unauthorized,
                format!("the account is {}", account.status.word()),
            )
        })
    }
}

/// Nothing, where `signed` is a POST-as-GET, as a resource that is only
/// read is asked for (RFC 8555 section 6.3); else `malformed`.
fn fetched(signed: &Unverified) -> Result<(), Problem> {
    if signed.is_fetch() {
        Ok(())
    } else {
        Err(Problem::new(
            Kind::Malformed,
            "this resource is only read: by a POST-as-GET, its payload empty",
        ))
    }
}

/// The problem of a step its resource's state does not allow: a challenge
/// answered again, or one no answer has drawn to processing.
fn undrawn(step: Undrawn) -> Problem {
    Problem::new(Kind::Malformed, said(&step))
}

/// The problem of a resource of `what` not found.
fn missing(what: &str) -> Problem {
    Problem {
        status: Some(404),
        ..Problem::new(Kind::Malformed, format!("no {what} of that name"))
    }
}

/// Whether a resource of `owner` is asked for by `account`: another
/// account's is refused (RFC 8555 section 7.5: "the server MUST ... only
/// allow" the account it belongs to).
fn owned_by(owner: &str, account: &str) -> Result<(), Problem> {
    if owner == account {
        Ok(())
    } else {
        Err(Problem::new(
            Kind::Unauthorized,
            "the resource belongs to another account",
        ))
    }
}

/// Whether every contact is a `mailto:` URL, the scheme every server
/// supports (RFC 8555 section 7.3): the first that is not refused by its
/// place in the list, never by what it says (C-SECRET-1).
fn contacts(contact: &[String]) -> Result<(), Problem> {
    match contact
        .iter()
        .position(|contact| !contact.starts_with("mailto:"))
    {
        Some(index) => Err(Problem::new(
            Kind::UnsupportedContact,
            format!("contact {} of the list is no mailto: URL", index + 1),
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
