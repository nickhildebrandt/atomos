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
//! - **ECDSA over P-384 with SHA-384** (Q-202), which every TLS client
//!   verifies; an Ed25519 certificate is one browsers do not. Made by OpenSSL,
//!   the one cryptography library (decision 0040).
//! - **The instance's domain, and nothing else** (name constraints): the root
//!   and the servers' intermediate may vouch for names under it alone, so that
//!   trusting the root is trusting it for this instance's names, and a key
//!   taken from the machine issues nothing for anybody else's.
//! - **One intermediate below the root, none below an intermediate**
//!   (`pathLenConstraint` 1 and 0), and each intermediate for one purpose:
//!   serving, or proving who a client is.
//! - **How long each lives**: [`ROOT_DAYS`] and [`INTERMEDIATE_DAYS`] (Q-162).

use std::time::SystemTime;

use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509Builder, X509Extension, X509NameBuilder};
use zeroize::Zeroizing;

/// How long the root is good for: ten years (Q-162).
pub const ROOT_DAYS: i64 = 3650;

/// How long each intermediate is good for: one year, renewed from the root's
/// key (Q-162).
pub const INTERMEDIATE_DAYS: i64 = 365;

/// How far back a certificate is valid from: an hour before it was made, so
/// that a client whose clock is a little behind does not refuse it.
const SKEW: i64 = 60 * 60;

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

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
        let since = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .ok_or(Error {
                what: "the time",
                why: "this machine's clock is before 1970".to_owned(),
            })?;
        let from = since - SKEW;
        let root_key = key("the root's key")?;
        let root = signed(
            &format!("atomos {instance} root"),
            (from, ROOT_DAYS),
            &root_key,
            None,
            |builder| {
                within(builder, domain)?;
                builder
                    .append_extension(BasicConstraints::new().critical().ca().pathlen(1).build()?)
            },
        )
        .map_err(|error| failed("signing the root", &error))?;

        let below = |name: &str, purpose: Purpose, constrained: bool| {
            let key = key("an intermediate's key")?;
            let certificate = signed(
                &format!("atomos {instance} {name}"),
                (from, INTERMEDIATE_DAYS),
                &key,
                Some((&root, &root_key)),
                |builder| {
                    builder.append_extension(
                        BasicConstraints::new().critical().ca().pathlen(0).build()?,
                    )?;
                    let mut usage = ExtendedKeyUsage::new();
                    match purpose {
                        Purpose::Serving => usage.server_auth(),
                        Purpose::Proving => usage.client_auth(),
                    };
                    builder.append_extension(usage.build()?)?;
                    if constrained {
                        within(builder, domain)?;
                    }
                    Ok(())
                },
            )
            .map_err(|error| failed("signing an intermediate", &error))?;
            Ok(Certified {
                certificate: pem(&certificate)
                    .map_err(|error| failed("writing an intermediate", &error))?,
                key: private(&key)
                    .map_err(|error| failed("writing an intermediate's key", &error))?,
            })
        };
        Ok(Self {
            servers: below("servers", Purpose::Serving, true)?,
            clients: below("clients", Purpose::Proving, false)?,
            root: Certified {
                certificate: pem(&root).map_err(|error| failed("writing the root", &error))?,
                key: private(&root_key)
                    .map_err(|error| failed("writing the root's key", &error))?,
            },
        })
    }
}

/// What an intermediate is for.
#[derive(Clone, Copy)]
enum Purpose {
    /// Serving names: what Caddy presents.
    Serving,
    /// Proving who a client is.
    Proving,
}

/// A CA certificate for `name`, valid from `from` for so many days, for the
/// public half of `key`: signed by `issuer` and its key, or by `key` itself
/// where there is none. `extended` adds what is particular to it.
fn signed(
    name: &str,
    (from, days): (i64, i64),
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    extended: impl FnOnce(&mut X509Builder) -> Result<(), ErrorStack>,
) -> Result<X509, ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_nid(Nid::COMMONNAME, name)?;
    let subject = subject.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    // A serial nobody can guess, positive and below 2^159, as RFC 5280 asks.
    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    let serial: Asn1Integer = Asn1Integer::from_bn(&serial)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&subject)?;
    builder
        .set_issuer_name(issuer.map_or(&subject, |(certificate, _)| certificate.subject_name()))?;
    builder.set_pubkey(key)?;
    let (before, after): (Asn1Time, Asn1Time) = (
        Asn1Time::from_unix(from)?,
        Asn1Time::from_unix(from + days * DAY)?,
    );
    builder.set_not_before(&before)?;
    builder.set_not_after(&after)?;
    builder.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;
    let identifier = SubjectKeyIdentifier::new().build(
        &builder.x509v3_context(issuer.map(|(certificate, _)| certificate.as_ref()), None),
    )?;
    builder.append_extension(identifier)?;
    if let Some((certificate, _)) = issuer {
        let authority = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(certificate), None))?;
        builder.append_extension(authority)?;
    }
    extended(&mut builder)?;
    let signing = issuer.map_or(key, |(_, issuing)| issuing);
    builder.sign(signing, MessageDigest::sha384())?;
    Ok(builder.build())
}

/// Names under `domain`, and no others: the name constraints extension,
/// critical, permitting the one DNS subtree. Its DER is written here -- a
/// structure, not cryptography -- since OpenSSL's builders have none for it.
fn within(builder: &mut X509Builder, domain: &str) -> Result<(), ErrorStack> {
    use crate::der::{explicit, sequence, tagged};
    // permittedSubtrees [0], one GeneralSubtree, a dNSName [2] IMPLICIT.
    let name = tagged(0x82, domain.as_bytes());
    let constraints = sequence(&[&explicit(0, &sequence(&[&name]))]);
    let name: Asn1Object = Asn1Object::from_str("2.5.29.30")?;
    let value: Asn1OctetString = Asn1OctetString::new_from_bytes(&constraints)?;
    let extension = X509Extension::new_from_der(&name, true, &value)?;
    builder.append_extension(extension)
}

/// A P-384 key from the machine's randomness.
fn key(what: &'static str) -> Result<PKey<Private>, Error> {
    EcGroup::from_curve_name(Nid::SECP384R1)
        .and_then(|group| EcKey::generate(&group))
        .and_then(PKey::from_ec_key)
        .map_err(|error| failed(what, &error))
}

/// A certificate, in PEM.
fn pem(certificate: &X509) -> Result<String, ErrorStack> {
    certificate
        .to_pem()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// A private key, as PKCS #8 in PEM, held where it is wiped when it goes.
fn private(key: &PKey<Private>) -> Result<Zeroizing<String>, ErrorStack> {
    let bytes = Zeroizing::new(key.private_key_to_pem_pkcs8()?);
    Ok(Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()))
}

fn failed(what: &'static str, error: &ErrorStack) -> Error {
    Error {
        what,
        why: error.to_string(),
    }
}
