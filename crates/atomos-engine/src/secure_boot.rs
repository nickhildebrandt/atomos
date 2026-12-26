// SPDX-License-Identifier: Apache-2.0

//! Signing a UKI for Secure Boot (Q-137): Authenticode, with the db key.
//!
//! The firmware hashes the image as Authenticode defines and believes the hash
//! a signature vouches for when the signature's certificate is in its db.
//! What it reads is a PKCS #7 `SignedData` in the image's certificate table:
//! the hash, wrapped in Microsoft's `SpcIndirectDataContent`; attributes
//! naming that content and its own hash; and an RSA signature over the
//! attributes, by the key whose certificate travels beside it. Which ranges of
//! the image are hashed, and where the table goes, is the image format's
//! ([`atomos_image::authenticode`]); this is the signature.
//!
//! What is decided here:
//!
//! - **RSA with SHA-256, PKCS #1 v1.5**, which every firmware verifies; the
//!   key is the operator's, handed in as PKCS #8.
//! - **No signing time**, nor any other attribute but the two the format
//!   needs: the same image signed twice is the same bytes (§13), and the
//!   firmware has no clock it trusts to compare a time with.
//! - **The certificate checked against the key** before anything is signed:
//!   a key and a certificate that are not each other's make a signature no
//!   firmware believes, discovered only at a boot that does not happen.
//!
//! The `SignedData` is `atomos_cryptography::cms`'s, as every CMS of
//! atomos's is (decision 0368); this module holds the keys, and what
//! Secure Boot and the kernel ask of them.
//!
//! An image signed here is checked here too ([`Vouching`]), as `atomos
//! install` checks a finished build it is handed: the hash the signature
//! vouches for is the image's, the signature is the certificate's key's, and
//! the `SignedData` is byte for byte the one this signer makes -- no other
//! signer's is believed, as no other is made.

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::cms::{self, Attributes, Content, Draft, Identifier};
use atomos_cryptography::key::{Kind, PrivateKey, PublicKey};
use atomos_cryptography::policy::CmsSignature;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_error::said;

/// What could not be signed, or signed with.
#[derive(Debug, thiserror::Error)]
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

    /// The image is not one this certificate's key signed.
    #[error("secure boot: {0}")]
    Unvouched(&'static str),

    /// The image could not be read or signed.
    #[error(transparent)]
    Image(#[from] atomos_image::authenticode::Error),

    /// A key -- a project's, or a test run's -- could not be made: what
    /// OpenSSL said, as words (decision 0074).
    #[error("secure boot: a key could not be made")]
    Unmade(#[from] Refused),

    /// The `SignedData` could not be written: the key would not sign.
    #[error("secure boot: the signature could not be written")]
    Unwritten(#[from] cms::Unwritten),

    /// The signer's certificate could not be made by its profile (decision
    /// 0346).
    #[error("secure boot: the signer's certificate could not be made")]
    Uncertified(#[from] atomos_pki::profile::Unissued),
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
    certificate: Vec<u8>,
    /// How a `SignerInfo` names the certificate: its issuer and serial
    /// number.
    identifier: Identifier,
}

impl std::fmt::Debug for Signer {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signer")
            .field(
                "certificate",
                &format_args!("{} bytes", self.certificate.len()),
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
        let unusable = |what: &'static str, why: String| Error::Unusable { what, why };
        let public = certificate.public_key().map_err(|error| {
            unusable(
                "the db certificate",
                format!("its key cannot be read: {}", said(&error)),
            )
        })?;
        if !public.is_public_half_of(&key) {
            return Err(Error::Mismatched);
        }
        let Named {
            certificate,
            identifier,
        } = named(certificate)?;
        Ok(Self {
            key,
            certificate,
            identifier,
        })
    }

    /// Its certificate, in DER: what a firmware's db enrols to believe what
    /// this signs (roadmap M0.47).
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// `image`, signed.
    ///
    /// # Errors
    ///
    /// [`Error::Image`] for an image the signature cannot be put in, and
    /// [`Error::Unwritten`] where the key cannot sign.
    pub fn sign(&self, image: Vec<u8>) -> Result<Vec<u8>, Error> {
        let unsigned = atomos_image::authenticode::unsigned(image)?;
        let mut hash = atomos_cryptography::digest::Hashing::standard(
            atomos_cryptography::digest::Standard::Authenticode,
        );
        for range in unsigned.covered() {
            hash.update(range);
        }
        let signature = self.signed_data(&hash.finish())?;
        Ok(unsigned.signed(&signature)?)
    }

    /// The `SignedData` that vouches for an image of this hash.
    fn signed_data(&self, hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
        Ok(authenticode(&self.certificate, &self.identifier, hash)?
            .sign(&[cms::Key::Private(&self.key)])?)
    }

    /// The SHA-256 of the db certificate, as DER: what names this signer
    /// where a result it signed is kept, so that a result signed with one
    /// key is never served to a build with another.
    #[must_use]
    pub fn certificate_digest(&self) -> [u8; 32] {
        atomos_cryptography::digest::content(&self.certificate)
    }

    /// `module`, a kernel module ([decision 0054]),
    /// signed as the kernel's own `scripts/sign-file` signs one -- so that
    /// Debian's kernel, which checks a module its built-in keys do not know
    /// against the platform keyring, the UEFI db, loads it under
    /// `module.sig_enforce=1`.
    ///
    /// The format is the kernel's (`include/linux/module_signature.h`): the
    /// module, a PKCS #7 `SignedData` -- detached, no certificates, no
    /// signed attributes, the signer by issuer and serial number, RSA over
    /// the module's SHA-256 -- then the twelve bytes of `struct
    /// module_signature`, which name its length and say "PKCS #7", then the
    /// magic string. RSA PKCS #1 v1.5 is deterministic, so the same module
    /// and key give the same bytes as `sign-file`.
    ///
    /// A module is signed before it is compressed: the kernel checks the
    /// signature on what it decompressed.
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the module carries a signature already,
    /// and [`Error::Unwritten`] where the key cannot sign.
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
        let pkcs7 = Draft::new(
            Content::Detached(module),
            vec![cms::Signer {
                identifier: self.identifier.clone(),
                algorithm: CmsSignature::RsaPkcs1Sha256,
            }],
            &[],
            Attributes::None,
        )?
        .sign(&[cms::Key::Private(&self.key)])?;
        let length = u32::try_from(pkcs7.len()).map_err(|_| Error::Unusable {
            what: "the module's signature",
            why: "longer than the kernel's format can say".to_owned(),
        })?;
        let mut signed = Vec::with_capacity(module.len() + pkcs7.len() + 12 + MAGIC.len());
        signed.extend_from_slice(module);
        signed.extend_from_slice(&pkcs7);
        // algo, hash, id_type, signer_len, key_id_len, three bytes of
        // padding, and the signature's length, big-endian.
        signed.extend_from_slice(&[0, 0, PKCS7, 0, 0, 0, 0, 0]);
        signed.extend_from_slice(&length.to_be_bytes());
        signed.extend_from_slice(MAGIC);
        Ok(signed)
    }
}

/// The db certificate, believed as the one key that signs a UKI: what
/// checks that an image is one its key signed, as this signer signs.
pub struct Vouching {
    certificate: Vec<u8>,
    identifier: Identifier,
    public: PublicKey,
}

impl std::fmt::Debug for Vouching {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vouching")
            .field(
                "certificate",
                &format_args!("{} bytes", self.certificate.len()),
            )
            .finish_non_exhaustive()
    }
}

impl Vouching {
    /// The db certificate, in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for one that is not X.509, or whose key is no
    /// RSA key.
    pub fn new(certificate: &str) -> Result<Self, Error> {
        let unusable = |why: String| Error::Unusable {
            what: "the db certificate",
            why,
        };
        let read = Certificate::read_pem(certificate.as_bytes())
            .map_err(|error| unusable(format!("not X.509 in PEM: {}", said(&error))))?;
        let public = read
            .public_key()
            .ok()
            .filter(|public| matches!(public.kind(), Some(Kind::Rsa(_))))
            .ok_or_else(|| {
                unusable(
                    "its key is no RSA key of 2048, 3072 or 4096 bits and the exponent 65537, \
                     which is what firmware verifies"
                        .to_owned(),
                )
            })?;
        let Named {
            certificate,
            identifier,
        } = named(&read)?;
        Ok(Self {
            certificate,
            identifier,
            public,
        })
    }

    /// The certificate, in DER: what firmware that trusts its key enrols.
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// Whether `image` is one this certificate's key signed: the hash its
    /// signature vouches for the image's, the `SignedData` the one a
    /// [`Signer`] of this certificate makes, and its signature the key's.
    ///
    /// # Errors
    ///
    /// [`Error::Image`] for an image that is not signed or no image, and
    /// [`Error::Unvouched`] for one this key did not sign.
    pub fn vouches_for(&self, image: &[u8]) -> Result<(), Error> {
        let (unsigned, found) = atomos_image::authenticode::signed(image)?;
        let mut hash = atomos_cryptography::digest::Hashing::standard(
            atomos_cryptography::digest::Standard::Authenticode,
        );
        for range in unsigned.covered() {
            hash.update(range);
        }
        let hash = hash.finish();
        // The signature is as long as the modulus.
        let length = usize::try_from(self.public.bits().div_ceil(8)).unwrap_or(usize::MAX);
        let signature = found
            .len()
            .checked_sub(length)
            .map(|from| &found[from..])
            .ok_or(Error::Unvouched("its signature is shorter than the key's"))?;
        let draft = authenticode(&self.certificate, &self.identifier, &hash)?;
        if draft.finish(&[signature])? != found {
            return Err(Error::Unvouched(
                "its signature vouches for another image, or names another signer",
            ));
        }
        if !draft
            .to_be_signed(0)
            .is_some_and(|signed| self.public.verify(signed, signature))
        {
            return Err(Error::Unvouched(
                "its signature was not made with the db certificate's key",
            ));
        }
        Ok(())
    }
}

/// A certificate, in DER, and how a `SignedData` names it as its signer.
struct Named {
    certificate: Vec<u8>,
    identifier: Identifier,
}

/// `certificate` as a `SignedData` names its signer: the certificate, and
/// its issuer and serial number.
fn named(certificate: &Certificate) -> Result<Named, Error> {
    Ok(Named {
        certificate: usable("the db certificate", certificate.der())?,
        identifier: usable(
            "the db certificate's issuer and serial",
            Identifier::of(certificate),
        )?,
    })
}

/// `result`, OpenSSL's refusal said as `what` being unusable.
fn usable<T>(what: &'static str, result: Result<T, Refused>) -> Result<T, Error> {
    result
        .map_err(|error| said(&error))
        .map_err(|why| Error::Unusable { what, why })
}

/// The `SignedData` of Authenticode that vouches for an image of `hash`,
/// before its signature: RSA PKCS #1 v1.5 over SHA-256 (EX-1), by the
/// signer `identifier` names, carrying `certificate`.
fn authenticode<'a>(
    certificate: &[u8],
    identifier: &Identifier,
    hash: &'a [u8; 32],
) -> Result<Draft<'a>, cms::Unwritten> {
    Draft::new(
        Content::Authenticode(hash),
        vec![cms::Signer {
            identifier: identifier.clone(),
            algorithm: CmsSignature::RsaPkcs1Sha256,
        }],
        &[certificate],
        Attributes::Signed,
    )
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

    use super::{Error, Signer, made, made_for_a_test_run, usable};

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
        let Error::Unusable { what, why } = &refused else {
            panic!("{}", atomos_error::said(&refused));
        };
        assert_eq!(*what, "the db key");
        assert!(why.starts_with("not an RSA key"), "{why}");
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

    /// Verifies: REQ-SIGN-51. Technique: partition. Oracle: specification.
    /// What OpenSSL refuses of the db certificate's DER, its issuer or its
    /// serial -- none of which a certificate it read refuses -- is the
    /// certificate's being unusable, in OpenSSL's words, and what it gives
    /// passes unchanged.
    #[test]
    fn an_openssl_refusal_of_the_db_certificate_s_parts_says_the_part_unusable() {
        let refused = PrivateKey::read_pem(b"not a key").expect_err("refused");
        let words = atomos_error::said(&refused);
        let error = usable::<()>("the db certificate", Err(refused)).expect_err("refused");
        let Error::Unusable { what, why } = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(
            (*what, why.as_str()),
            ("the db certificate", words.as_str())
        );
        assert_eq!(usable("the db certificate", Ok(7)).ok(), Some(7));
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
            let Error::Unusable { what: named, why } = &refused else {
                panic!("{}", atomos_error::said(&refused));
            };
            // OpenSSL's own words follow: the reason it gave, never empty.
            assert!(
                *named == what && why.starts_with(says) && why.len() > says.len(),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }
}
