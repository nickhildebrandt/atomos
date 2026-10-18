// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134): a root and two intermediates, made once.
//!
//! The root signs the two intermediates and nothing else; its key stays in
//! the operator's keys directory. The **servers'** intermediate signs what
//! Caddy serves on the machine, which is why its key is the vault's and the
//! machine's; the **clients'** intermediate signs each person's certificate at
//! build time, from the keys directory. A client trusts the root, and learns
//! the intermediate from whoever presents a certificate.
//!
//! What is decided here:
//!
//! - **ECDSA over P-256 with SHA-256**, which every TLS client verifies; an
//!   Ed25519 certificate is one browsers do not.
//! - **The instance's domain, and nothing else** (name constraints): the root
//!   and the servers' intermediate may vouch for names under it alone, so that
//!   trusting the root is trusting it for this instance's names, and a key
//!   taken from the machine issues nothing for anybody else's.
//! - **One intermediate below the root, none below an intermediate**
//!   (`pathLenConstraint` 1 and 0), and each intermediate for one purpose:
//!   serving, or proving who a client is.
//! - **How long each lives**: [`ROOT_DAYS`] and [`INTERMEDIATE_DAYS`], Q-162's
//!   b until it is answered.

use std::time::SystemTime;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints, PKCS_ECDSA_P256_SHA256,
};
use zeroize::Zeroizing;

/// How long the root is good for: ten years (Q-162).
pub const ROOT_DAYS: i64 = 3650;

/// How long each intermediate is good for: one year, renewed from the root's
/// key (Q-162).
pub const INTERMEDIATE_DAYS: i64 = 365;

/// How far back a certificate is valid from: an hour before it was made, so
/// that a client whose clock is a little behind does not refuse it.
const SKEW: time::Duration = time::Duration::hours(1);

/// What could not be made.
#[derive(Debug, thiserror::Error)]
#[error("the internal CA: {what}: {why}")]
pub struct Error {
    what: &'static str,
    why: String,
}

/// A certificate and its private key, both in PEM.
pub struct Certified {
    certificate: String,
    key: Zeroizing<String>,
}

impl std::fmt::Debug for Certified {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Certified")
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

impl Certified {
    /// The certificate, which anybody may have.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// The private key, as PKCS #8, for the one place that keeps it.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
}

/// The three of them.
#[derive(Debug)]
pub struct Authority {
    /// The root, which signs the two below it.
    pub root: Certified,
    /// What signs the names the machine serves.
    pub servers: Certified,
    /// What signs each person's certificate.
    pub clients: Certified,
}

impl Authority {
    /// A CA nobody has seen before, for the instance `instance` and its
    /// `domain` -- as the configuration's check accepted it, which is what
    /// makes it a name -- valid from `now`.
    ///
    /// A person's certificate this CA's clients' intermediate signs carries no
    /// DNS name: the root's name constraints hold for everything below it,
    /// and who a client is, is not a name under the domain.
    ///
    /// # Errors
    ///
    /// [`Error`] if a key cannot be made -- the machine's randomness -- or a
    /// certificate cannot be signed.
    pub fn made(instance: &str, domain: &str, now: SystemTime) -> Result<Self, Error> {
        let from = time::OffsetDateTime::from(now) - SKEW;
        let root_key = key("the root's key")?;
        let mut root = params(&format!("atomos {instance} root"), from, ROOT_DAYS);
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        root.name_constraints = Some(within(domain));
        let root_certificate = root
            .self_signed(&root_key)
            .map_err(|error| failed("signing the root", &error))?;
        let issuer = Issuer::from_params(&root, &root_key);

        let below = |name: &str, purpose: ExtendedKeyUsagePurpose, constrained: bool| {
            let key = key("an intermediate's key")?;
            let mut intermediate = params(
                &format!("atomos {instance} {name}"),
                from,
                INTERMEDIATE_DAYS,
            );
            intermediate.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            intermediate.extended_key_usages = vec![purpose];
            intermediate.use_authority_key_identifier_extension = true;
            if constrained {
                intermediate.name_constraints = Some(within(domain));
            }
            let certificate = intermediate
                .signed_by(&key, &issuer)
                .map_err(|error| failed("signing an intermediate", &error))?;
            Ok(Certified {
                certificate: certificate.pem(),
                key: Zeroizing::new(key.serialize_pem()),
            })
        };
        Ok(Self {
            servers: below("servers", ExtendedKeyUsagePurpose::ServerAuth, true)?,
            clients: below("clients", ExtendedKeyUsagePurpose::ClientAuth, false)?,
            root: Certified {
                certificate: root_certificate.pem(),
                key: Zeroizing::new(root_key.serialize_pem()),
            },
        })
    }
}

/// A CA certificate's parameters: its name, and from when for how long.
fn params(name: &str, from: time::OffsetDateTime, days: i64) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.not_before = from;
    params.not_after = from + time::Duration::days(days);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// Names under `domain`, and no others.
fn within(domain: &str) -> NameConstraints {
    NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(domain.to_owned())],
        excluded_subtrees: Vec::new(),
    }
}

/// A P-256 key from the machine's randomness.
fn key(what: &'static str) -> Result<KeyPair, Error> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|error| failed(what, &error))
}

fn failed(what: &'static str, error: &rcgen::Error) -> Error {
    Error {
        what,
        why: error.to_string(),
    }
}
