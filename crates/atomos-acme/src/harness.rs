// SPDX-License-Identifier: Apache-2.0

//! The reference store and authority the server half is driven against
//! by the tests and the fuzz target `drive_acme_server` (CONTRIBUTING §7,
//! "A protocol a server keeps state for is driven, not only read"): every
//! record in memory, names counted rather than drawn -- so a run is
//! repeated exactly, and nothing here may serve a real client --, each
//! identifier proved by the challenges its kind admits, every order
//! admitted -- and a software account key that signs as a client's would;
//! and a request's head read as the CA's HTTP server reads it, so that what
//! the server half is handed is what a connection carried. Compiled for the
//! tests and under the feature `harness`, which no build root of the main
//! workspace turns on (`fuzzing-only`, C-CRYPTO-3).

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::collections::BTreeMap;

use atomos_cryptography::jose::{Jwk, Signature, Signer, Thumbprint, Unsigning, Unusable};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::SignatureScheme;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::public_key::ecdsa_integers;
use atomos_cryptography::{Refused, mac};
use atomos_http::server::{Heard, Inbound, Receiving};
use atomos_http::{Head, Limits, MessageLimits, Request, Scheme};
use jiff::Timestamp;

use crate::problem::{Kind, Problem};
use crate::renewal::{CertificateIdentifier, RenewalInformation};
use crate::resource::{ChallengeKind, Identifier, IdentifierKind, NewOrder};
use crate::server::{
    AccountRecord, Authority, AuthorizationRecord, CertificateRecord, ChallengeRecord, OrderRecord,
    Store,
};

/// A store in memory.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    counter: u128,
    spent: BTreeMap<[u8; 16], Timestamp>,
    accounts: BTreeMap<String, AccountRecord>,
    orders: BTreeMap<String, OrderRecord>,
    authorizations: BTreeMap<String, AuthorizationRecord>,
    challenges: BTreeMap<String, ChallengeRecord>,
    certificates: BTreeMap<String, CertificateRecord>,
}

impl Memory {
    /// How many spent nonces it keeps.
    #[must_use]
    pub fn spent(&self) -> usize {
        self.spent.len()
    }
}

impl Store for Memory {
    fn draw(&mut self) -> [u8; 16] {
        self.counter += 1;
        self.counter.to_be_bytes()
    }

    fn spend_nonce(&mut self, unique: [u8; 16], expires: Timestamp, now: Timestamp) -> bool {
        self.spent.retain(|_, until| *until > now);
        self.spent.insert(unique, expires).is_none()
    }

    fn account(&self, name: &str) -> Option<AccountRecord> {
        self.accounts.get(name).cloned()
    }

    fn account_of(&self, thumbprint: &Thumbprint) -> Option<String> {
        self.accounts
            .iter()
            .find(|(_, record)| record.key.thumbprint() == *thumbprint)
            .map(|(name, _)| name.clone())
    }

    fn put_account(&mut self, name: &str, record: AccountRecord) {
        self.accounts.insert(name.to_owned(), record);
    }

    fn order(&self, name: &str) -> Option<OrderRecord> {
        self.orders.get(name).cloned()
    }

    fn put_order(&mut self, name: &str, record: OrderRecord) {
        self.orders.insert(name.to_owned(), record);
    }

    fn authorization(&self, name: &str) -> Option<AuthorizationRecord> {
        self.authorizations.get(name).cloned()
    }

    fn put_authorization(&mut self, name: &str, record: AuthorizationRecord) {
        self.authorizations.insert(name.to_owned(), record);
    }

    fn challenge(&self, name: &str) -> Option<ChallengeRecord> {
        self.challenges.get(name).cloned()
    }

    fn put_challenge(&mut self, name: &str, record: ChallengeRecord) {
        self.challenges.insert(name.to_owned(), record);
    }

    fn certificate(&self, name: &str) -> Option<CertificateRecord> {
        self.certificates.get(name).cloned()
    }

    fn put_certificate(&mut self, name: &str, record: CertificateRecord) {
        self.certificates.insert(name.to_owned(), record);
    }
}

/// An authority that proves a domain name or an address by the challenges
/// RFC 8555 and RFC 8737 define for it and a device by
/// `device-attest-01`, admits every order, takes every certificate
/// signing request unless told to refuse them, and knows the external
/// accounts and renewal windows it is given.
#[derive(Debug, Default)]
pub struct Open {
    /// The external accounts' MAC keys, by identifier.
    pub bindings: BTreeMap<String, mac::Key>,
    /// The renewal information of certificates, by identifier.
    pub renewals: BTreeMap<CertificateIdentifier, RenewalInformation>,
    /// The problem every certificate signing request is refused with,
    /// where one is given.
    pub refused_requests: Option<Problem>,
}

impl Authority for Open {
    fn challenges(&self, identifier: &Identifier) -> Result<Vec<ChallengeKind>, Problem> {
        Ok(match identifier.kind {
            IdentifierKind::Dns => vec![
                ChallengeKind::Http01,
                ChallengeKind::Dns01,
                ChallengeKind::TlsAlpn01,
            ],
            IdentifierKind::Ip => vec![ChallengeKind::Http01, ChallengeKind::TlsAlpn01],
            IdentifierKind::PermanentIdentifier => vec![ChallengeKind::DeviceAttest01],
            IdentifierKind::HardwareModule | IdentifierKind::Other(_) => {
                return Err(Problem::new(
                    Kind::UnsupportedIdentifier,
                    "no certificate names an identifier of this type here",
                ));
            }
        })
    }

    fn admit(&self, _: &str, _: &NewOrder) -> Result<(), Problem> {
        Ok(())
    }

    fn signing_request(&self, _: &OrderRecord, _: &[u8]) -> Result<(), Problem> {
        self.refused_requests.clone().map_or(Ok(()), Err)
    }

    fn binding_key(&self, identifier: &str) -> Option<&mac::Key> {
        self.bindings.get(identifier)
    }

    fn renewal_information(
        &self,
        certificate: &CertificateIdentifier,
    ) -> Option<RenewalInformation> {
        self.renewals.get(certificate).cloned()
    }
}

/// A software account key on P-384, OpenSSL's, as a test's client signs
/// with.
pub struct Software {
    key: PrivateKey,
    public: Jwk,
}

impl std::fmt::Debug for Software {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Software")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why no software key was made.
    #[derive(Debug)]
    pub enum Unmade {
        /// OpenSSL did not make it.
        #[error("OpenSSL made no key")]
        Key(#[source] Refused),
        /// Its public half is no account key.
        #[error("the key's public half is no account key")]
        Public(#[source] Unusable),
    }
}

impl Software {
    /// A key nobody has seen.
    ///
    /// # Errors
    ///
    /// [`Unmade`], where OpenSSL made none.
    pub fn new() -> Result<Self, Unmade> {
        let key = PrivateKey::made(KeyKind::TestAcmeAccount).map_err(Unmade::Key)?;
        let der = key
            .public()
            .and_then(|public| public.der())
            .map_err(Unmade::Key)?;
        let public =
            Jwk::from_der(SignatureScheme::EcdsaP384Sha384, &der).map_err(Unmade::Public)?;
        Ok(Self { key, public })
    }
}

impl Signer for Software {
    fn key(&self) -> &Jwk {
        &self.public
    }

    fn sign(&self, input: &[u8]) -> Result<Signature, Unsigning> {
        // OpenSSL signs in DER, `ECDSA-Sig-Value`; atomos-cryptography reads
        // its two integers back, as a JSON Web Signature carries them.
        let (r, s) = ecdsa_integers(&self.key.sign(input)?)?;
        Ok(Signature { r, s })
    }
}

/// `head` as atomos-http's server reads it off a connection of TLS, within
/// the standard limits of a head: none where it does not read -- a request
/// with no `Host`, or two of them, or a target of no form its method takes.
#[must_use]
pub fn inbound(head: &Request) -> Option<Inbound> {
    let limits = MessageLimits {
        head: Limits::STANDARD,
        length: 1 << 20,
        extension: 1 << 10,
        trailers: 1 << 10,
        interim: 0,
    };
    match Receiving::new(limits, Scheme::Https).read(&head.written()) {
        Ok(Heard::Arrived(arrival)) => Some(arrival.request),
        _ => None,
    }
}
