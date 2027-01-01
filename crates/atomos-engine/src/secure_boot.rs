// SPDX-License-Identifier: Apache-2.0

//! Signing a UKI for Secure Boot (Q-137): Authenticode, with the db key.
//!
//! The firmware hashes the image as Authenticode defines and believes the hash
//! a signature vouches for when the signature's certificate is in its db.
//! The `SignedData` it reads -- and the one the kernel reads after a module --
//! is written by [`atomos_image::signed_data`] through
//! `atomos_cryptography::cms`, as every CMS of atomos's is (decision 0368);
//! that module also believes a UKI as atomos signs it where a UKI is
//! admitted to be written (roadmap M8.51): always in atomos Setup and the
//! updater, and in `atomos install --image` only where the project's keys
//! directory holds the project's db certificate -- without it, `atomos
//! install` writes the finished build's UKI and boot loader unchecked and
//! says so in a note. The ranges of the image it covers are
//! [`atomos_image::authenticode`]'s. This is the key's half: the db key read,
//! or made for a project or a test run, and checked against its certificate.
//!
//! What is decided here:
//!
//! - **RSA with SHA-256, PKCS #1 v1.5**, which every firmware verifies; the
//!   key is the operator's, handed in as PKCS #8.
//! - **The certificate checked against the key** before anything is signed:
//!   a key and a certificate that are not each other's make a signature no
//!   firmware believes, discovered only at a boot that does not happen.

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_error::said;
use atomos_image::signed_data::{self, Signatory};

atomos_error::error! {
    /// What could not be signed, or signed with.
    #[derive(Debug)]
    pub enum Error {
        /// The key or the certificate is not one.
        #[error("secure boot: {what}: {why}")]
        Unusable {
            /// Which of the two, and what of it.
            what: &'static str,
            /// What the reader said.
            why: String,
        },

        /// The key is not the certificate's.
        #[error(
            "secure boot: the db key is not the key of the db certificate beside it; a signature \
             made with it is one no firmware that trusts the certificate believes"
        )]
        Mismatched,

        /// The image could not be signed, or the certificate is not one a
        /// signature names.
        #[error(transparent)]
        Signature(#[from] signed_data::Error),

        /// A key -- a project's, or a test run's -- could not be made: what
        /// OpenSSL said, as words (decision 0074).
        #[error("secure boot: a key could not be made")]
        Unmade(#[from] Refused),

        /// The signer's certificate could not be made by its profile (decision
        /// 0346).
        #[error("secure boot: the signer's certificate could not be made")]
        Uncertified(#[from] atomos_pki::profile::Unissued),
    }
}

/// A day, in seconds.
const DAY: i64 = 86_400;

/// A key of a test run's own and its certificate: RSA-2048, self-signed,
/// for a day, its serial drawn at random.
fn made_for_a_test_run() -> Result<(PrivateKey, Certificate), Error> {
    made("atomos test run", |now| now + DAY)
}

/// The latest time a certificate can name: RFC 5280's (4.1.2.5) for one with
/// no expiry of its own. Firmware compares no time with a db certificate --
/// it has no clock it trusts -- so a db certificate that expired would only
/// mislead whoever reads it. `99991231235959Z`, in seconds since 1970.
const NEVER: i64 = 253_402_300_799;

/// A project's db key and its certificate (Q-405): RSA-2048 (Q-202),
/// self-signed and named after `project`, its serial drawn at random, valid
/// from now on with no expiry (RFC 5280's latest time). The key as PKCS #8, both in PEM:
/// what [`Signer::new`] reads.
///
/// # Errors
///
/// [`Error::Unmade`] where OpenSSL could not make it.
pub fn made_for_a_project(project: &str) -> Result<(atomos_secret::SecretString, String), Error> {
    let (key, certificate) = made(&format!("atomos {project} db"), |_| NEVER)?;
    Ok((key.pem()?, certificate.pem()?))
}

/// An RSA-2048 key and its self-signed certificate, `common_name` its
/// subject and issuer, valid from now until what `until` makes of now, its
/// serial drawn at random: a Secure Boot signer's profile (decision 0346),
/// a leaf, its key's use a digital signature.
fn made(
    common_name: &str,
    until: impl FnOnce(i64) -> i64,
) -> Result<(PrivateKey, Certificate), Error> {
    let key = PrivateKey::made(KeyKind::SecureBootDb)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    let certificate = atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner { name: common_name },
        &key.public()?,
        Issuer::Itself(&key),
        now,
        until(now),
    )?;
    Ok((key, certificate))
}

/// The db key and its certificate, ready to sign with.
pub struct Signer {
    key: PrivateKey,
    signatory: Signatory,
}

impl std::fmt::Debug for Signer {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signer")
            .field(
                "certificate",
                &format_args!("{} bytes", self.signatory.certificate().len()),
            )
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// The db key, as PKCS #8 in PEM, and its certificate, in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a key or certificate that is not one, and
    /// [`Error::Mismatched`] for a key that is not the certificate's.
    pub fn new(key: &str, certificate: &str) -> Result<Self, Error> {
        let unusable = |what: &'static str, why: String| Error::Unusable { what, why };
        match label(key) {
            Some("PRIVATE KEY") => {}
            Some(other) => {
                return Err(unusable(
                    "the db key",
                    format!("a {other} block where a PRIVATE KEY block belongs"),
                ));
            }
            None => return Err(unusable("the db key", "not PEM".to_owned())),
        }
        let key = PrivateKey::read_pem(key.as_bytes()).map_err(|error| {
            unusable("the db key", format!("not a key in PEM: {}", said(&error)))
        })?;
        if !matches!(key.kind(), Some(Kind::Rsa(_))) {
            return Err(unusable(
                "the db key",
                "not an RSA key of 2048, 3072 or 4096 bits and the exponent 65537, which is \
                 what firmware verifies"
                    .to_owned(),
            ));
        }
        let certificate = Certificate::read_pem(certificate.as_bytes()).map_err(|error| {
            unusable(
                "the db certificate",
                format!("not X.509 in PEM: {}", said(&error)),
            )
        })?;
        Self::of(key, &certificate)
    }

    /// A key of a test run's own, which nothing but the firmware of that
    /// run trusts (roadmap M0.47): RSA-2048, as every Secure Boot key here
    /// is (Q-202), its certificate self-signed, both held in memory alone
    /// and gone with the run. What a test makes of an image is signed with
    /// it and never with the db key: a test image carries a daemon that
    /// runs what it is asked, and every machine that trusts
    /// the db key would start one signed with it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL could not make it.
    pub fn of_a_test_run() -> Result<Self, Error> {
        let (key, certificate) = made_for_a_test_run()?;
        Self::of(key, &certificate)
    }

    /// The db key and its certificate, checked against each other.
    fn of(key: PrivateKey, certificate: &Certificate) -> Result<Self, Error> {
        let signatory = Signatory::of(certificate)?;
        if !signatory.signs_with(&key) {
            return Err(Error::Mismatched);
        }
        Ok(Self { key, signatory })
    }

    /// Its certificate, in DER: what a firmware's db enrols to believe what
    /// this signs (roadmap M0.47).
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        self.signatory.certificate()
    }

    /// Its certificate, in PEM: what every image the build signs with it
    /// names as its project's ([`atomos_image::admission::SIGNERS`]), so
    /// that the running system admits a version this key signed (roadmap
    /// M8.51).
    #[must_use]
    pub fn certificate_pem(&self) -> &str {
        self.signatory.pem()
    }

    /// `image`, signed.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] for an image the signature cannot be put in, or
    /// a key that cannot sign.
    pub fn sign(&self, image: Vec<u8>) -> Result<Vec<u8>, Error> {
        Ok(self.signatory.signed(image, &self.key)?)
    }

    /// The SHA-256 of the db certificate, as DER: what names this signer
    /// where a result it signed is kept, so that a result signed with one
    /// key is never served to a build with another.
    #[must_use]
    pub fn certificate_digest(&self) -> [u8; 32] {
        self.signatory.fingerprint()
    }

    /// `module`, a kernel module ([decision 0054]),
    /// signed as the kernel's own `scripts/sign-file` signs one -- so that
    /// Debian's kernel, which checks a module its built-in keys do not know
    /// against the platform keyring, the UEFI db, loads it under
    /// `module.sig_enforce=1`.
    ///
    /// The format is the kernel's (`include/linux/module_signature.h`): the
    /// module, a PKCS #7 `SignedData` ([`Signatory::detached`]), then the
    /// twelve bytes of `struct module_signature`, which name its length and
    /// say "PKCS #7", then the magic string. RSA PKCS #1 v1.5 is
    /// deterministic, so the same module and key give the same bytes as
    /// `sign-file`.
    ///
    /// A module is signed before it is compressed: the kernel checks the
    /// signature on what it decompressed.
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the module carries a signature already,
    /// and [`Error::Signature`] where the key cannot sign.
    pub fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Error> {
        const MAGIC: &[u8] = b"~Module signature appended~\n";
        /// `PKEY_ID_PKCS7`, the kernel's `id_type` for this format.
        const PKCS7: u8 = 2;
        if module.ends_with(MAGIC) {
            return Err(Error::Unusable {
                what: "the module",
                why: "it is signed already".to_owned(),
            });
        }
        let pkcs7 = self.signatory.detached(module, &self.key)?;
        let length = signature_length(pkcs7.len())?;
        let mut signed = Vec::with_capacity(module.len() + pkcs7.len() + 12 + MAGIC.len());
        signed.extend_from_slice(module);
        signed.extend_from_slice(&pkcs7);
        // algo, hash, id_type, signer_len, key_id_len, three bytes of
        // padding, and the signature's length, big-endian.
        signed.extend_from_slice(&[0, 0, PKCS7, 0, 0, 0, 0, 0]);
        signed.extend_from_slice(&length);
        signed.extend_from_slice(MAGIC);
        Ok(signed)
    }
}

/// `struct module_signature`'s `sig_len` for a signature `bytes` long: 32
/// bits, big-endian -- or [`Error::Unusable`] for a signature longer than
/// they can say.
fn signature_length(bytes: usize) -> Result<[u8; 4], Error> {
    u32::try_from(bytes)
        .map(u32::to_be_bytes)
        .map_err(|_| Error::Unusable {
            what: "the module's signature",
            why: "longer than the kernel's format can say".to_owned(),
        })
}

/// What a PEM block says it is: the label of its first `BEGIN` line.
fn label(text: &str) -> Option<&str> {
    text.trim_start()
        .strip_prefix("-----BEGIN ")?
        .split_once("-----")
        .map(|(label, _)| label)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{Kind, PrivateKey};
    use atomos_cryptography::policy::keys::KeyKind;

    use super::{Error, Signer, made, made_for_a_test_run, signature_length};

    /// Whether `refused` is [`Error::Unusable`] for `what`, its reason
    /// beginning with `begins` and saying more after it.
    fn unusable(refused: &Error, what: &str, begins: &str) -> bool {
        matches!(
            refused,
            Error::Unusable { what: named, why }
                if *named == what && why.starts_with(begins) && why.len() > begins.len()
        )
    }

    #[test]
    fn a_signer_that_would_end_before_it_begins_is_refused_by_its_profile() {
        // Boundary of a certificate's lifetime (decision 0346): its end a
        // second before its start.
        let refused = made("db", |now| now - 1).map(|_| ()).expect_err("refused");
        assert!(
            matches!(refused, Error::Uncertified(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).ends_with("it would end before it begins"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_key_of_another_kind_or_another_certificate_s_is_refused_before_anything_is_signed() {
        let (key, certificate) = made_for_a_test_run().expect("a key of the run's own");
        let certificate = certificate.pem().expect("PEM");
        // An Ed25519 key, which no firmware verifies.
        let ed25519 = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
        let refused = Signer::new(ed25519.pem().expect("PEM").expose_secret(), &certificate)
            .map(|_| ())
            .expect_err("refused");
        assert!(
            unusable(&refused, "the db key", "not an RSA key"),
            "{}",
            atomos_error::said(&refused)
        );
        // The key of another run's certificate.
        let (_, other) = made_for_a_test_run().expect("another");
        let refused = Signer::new(
            key.pem().expect("PEM").expose_secret(),
            &other.pem().expect("PEM"),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(refused, Error::Mismatched), "{refused:?}");
    }

    /// Decision 0074: an OpenSSL refusal leaves the error as OpenSSL's
    /// words, held as `atomos_cryptography::Refused`, beneath what failed
    /// (the oracle is OpenSSL's own words for the refusal).
    #[test]
    fn an_openssl_refusal_is_said_as_its_words_beneath_the_failure() {
        let refused = PrivateKey::read_pem(b"not a key").expect_err("refused");
        let words = atomos_error::said(&refused);
        let error = Error::from(refused);
        assert!(matches!(error, Error::Unmade(_)));
        assert_eq!(
            atomos_error::said(&error),
            format!("secure boot: a key could not be made: {words}")
        );
    }

    #[test]
    fn a_key_or_a_certificate_pem_holds_nothing_of_is_refused_saying_what_openssl_said() {
        let (key, certificate) = made_for_a_test_run().expect("a key of the run's own");
        let key = key.pem().expect("PEM").expose_secret().to_owned();
        let certificate = certificate.pem().expect("PEM");
        let empty = |label: &str| format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
        for (key, certificate, what, says) in [
            (
                empty("PRIVATE KEY"),
                certificate.clone(),
                "the db key",
                "not a key in PEM: ",
            ),
            (
                key,
                empty("CERTIFICATE"),
                "the db certificate",
                "not X.509 in PEM: ",
            ),
        ] {
            let refused = Signer::new(&key, &certificate)
                .map(|_| ())
                .expect_err("refused");
            // OpenSSL's own words follow: the reason it gave, never empty.
            assert!(
                unusable(&refused, what, says),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-SIGN-37. Technique: boundary. Oracle: specification.
    ///
    /// The kernel's `struct module_signature` says a signature's length in
    /// 32 bits, big-endian (`include/linux/module_signature.h`): the longest
    /// they hold is said, and one byte more -- or as long as a `usize` can
    /// say -- is refused, never cut short to a length the kernel would read
    /// a wrong signature by.
    #[test]
    fn a_module_signature_s_length_is_said_in_its_32_bits_or_refused() {
        assert_eq!(signature_length(0).expect("said"), [0; 4]);
        assert_eq!(signature_length(0x0102_0304).expect("said"), [1, 2, 3, 4]);
        let longest = usize::try_from(u32::MAX).expect("a usize of 32 bits or more");
        assert_eq!(signature_length(longest).expect("said"), [0xff; 4]);
        let past = longest.checked_add(1).expect("a usize of 64 bits");
        for length in [past, usize::MAX] {
            let refused = signature_length(length).expect_err("refused");
            assert!(
                unusable(
                    &refused,
                    "the module's signature",
                    "longer than the kernel's format"
                ),
                "{length}: {}",
                atomos_error::said(&refused)
            );
        }
    }
}
