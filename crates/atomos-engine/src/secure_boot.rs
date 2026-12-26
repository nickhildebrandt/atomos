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
//! An image signed here is checked here too ([`Vouching`]), as `atomos
//! install` checks a finished build it is handed: the hash the signature
//! vouches for is the image's, the signature is the certificate's key's, and
//! the `SignedData` is byte for byte the one this signer makes -- no other
//! signer's is believed, as no other is made.

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey, PublicKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_error::said;

use crate::der::{self, Arcs};

const SIGNED_DATA: Arcs = Arcs(1, 2, &[840, 113_549, 1, 7, 2]);
/// `id-data`: what a detached signature over plain bytes names as its content.
const DATA: Arcs = Arcs(1, 2, &[840, 113_549, 1, 7, 1]);
const SHA256: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 1]);
const RSA_ENCRYPTION: Arcs = Arcs(1, 2, &[840, 113_549, 1, 1, 1]);
const CONTENT_TYPE: Arcs = Arcs(1, 2, &[840, 113_549, 1, 9, 3]);
const MESSAGE_DIGEST: Arcs = Arcs(1, 2, &[840, 113_549, 1, 9, 4]);
/// `SPC_INDIRECT_DATA_OBJID`: what Authenticode signs.
const INDIRECT_DATA: Arcs = Arcs(1, 3, &[6, 1, 4, 1, 311, 2, 1, 4]);
/// `SPC_PE_IMAGE_DATAOBJ`: that it is a PE image's hash.
const PE_IMAGE_DATA: Arcs = Arcs(1, 3, &[6, 1, 4, 1, 311, 2, 1, 15]);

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
    /// The certificate's issuer, as its DER says it.
    issuer: Vec<u8>,
    /// The certificate's serial number, as its DER says it.
    serial: Vec<u8>,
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
            issuer,
            serial,
        } = named(certificate)?;
        Ok(Self {
            key,
            certificate,
            issuer,
            serial,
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
    /// [`Error::Unusable`] where the key cannot sign.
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
        let signature = self.signature(&attributes(hash))?;
        Ok(signed_data(
            (&self.certificate, &self.issuer, &self.serial),
            hash,
            &signature,
        ))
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
    /// [`Error::Unusable`] where the key cannot sign, or the module carries a
    /// signature already.
    pub fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Error> {
        use der::{explicit, octets, oid, sequence, set_of, small};
        const MAGIC: &[u8] = b"~Module signature appended~\n";
        /// `PKEY_ID_PKCS7`, the kernel's `id_type` for this format.
        const PKCS7: u8 = 2;
        if module.ends_with(MAGIC) {
            return Err(Error::Unusable {
                what: "the module",
                why: "it is signed already".to_owned(),
            });
        }
        let signature = self.signature(module)?;
        // SHA-256 with its parameters absent, as OpenSSL writes a SHA-2
        // digest algorithm; the signature algorithm's are NULL.
        let digest = sequence(&[&oid(&SHA256)]);
        let signer_info = sequence(&[
            &small(1),
            &sequence(&[&self.issuer, &self.serial]),
            &digest,
            &algorithm(&RSA_ENCRYPTION),
            &octets(&signature),
        ]);
        let data = sequence(&[
            &small(1),
            &set_of(&[&digest]),
            &sequence(&[&oid(&DATA)]),
            &set_of(&[&signer_info]),
        ]);
        let pkcs7 = sequence(&[&oid(&SIGNED_DATA), &explicit(0, &data)]);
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

    /// RSA with SHA-256, PKCS #1 v1.5, over `attributes`: the scheme of an
    /// RSA key's kind. The one place the db key signs, for an image and for
    /// a module alike.
    fn signature(&self, attributes: &[u8]) -> Result<Vec<u8>, Error> {
        self.key.sign(attributes).map_err(|error| Error::Unusable {
            what: "the db key",
            why: format!("it could not sign: {}", said(&error)),
        })
    }
}

/// The db certificate, believed as the one key that signs a UKI: what
/// checks that an image is one its key signed, as this signer signs.
pub struct Vouching {
    certificate: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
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
            issuer,
            serial,
        } = named(&read)?;
        Ok(Self {
            certificate,
            issuer,
            serial,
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
        let expected = signed_data(
            (&self.certificate, &self.issuer, &self.serial),
            &hash,
            signature,
        );
        if expected != found {
            return Err(Error::Unvouched(
                "its signature vouches for another image, or names another signer",
            ));
        }
        if !self.public.verify(&attributes(&hash), signature) {
            return Err(Error::Unvouched(
                "its signature was not made with the db certificate's key",
            ));
        }
        Ok(())
    }
}

/// A certificate as a `SignedData` names its signer, each part in DER.
struct Named {
    certificate: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
}

/// `certificate` as a `SignedData` names its signer: the certificate, its
/// issuer and its serial number.
fn named(certificate: &Certificate) -> Result<Named, Error> {
    let unusable = |what: &'static str, why: String| Error::Unusable { what, why };
    let der = |what, result: Result<Vec<u8>, Refused>| {
        result.map_err(|error| unusable(what, said(&error)))
    };
    Ok(Named {
        certificate: der("the db certificate", certificate.der())?,
        issuer: der("the db certificate's issuer", certificate.issuer_der())?,
        // An INTEGER of the serial's contents, as DER has them.
        serial: der::tagged(
            0x02,
            &der("the db certificate's serial", certificate.serial())?,
        ),
    })
}

/// The attributes a signature over an image of `hash` signs: that what is
/// signed is `SpcIndirectDataContent`, and its hash -- of its contents
/// without its own header, as Authenticode has it.
fn attributes(hash: &[u8; 32]) -> Vec<u8> {
    use der::{octets, oid, sequence, set_of};
    let content = indirect_data(hash);
    set_of(&[
        &sequence(&[&oid(&CONTENT_TYPE), &set_of(&[&oid(&INDIRECT_DATA)])]),
        &sequence(&[
            &oid(&MESSAGE_DIGEST),
            &set_of(&[&octets(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::CmsMessageDigest,
                &content,
            ))]),
        ]),
    ])
}

/// The `SignedData` that vouches for an image of `hash` with `signature`,
/// by the signer whose certificate, issuer and serial number are these.
fn signed_data(
    (certificate, issuer, serial): (&[u8], &[u8], &[u8]),
    hash: &[u8; 32],
    signature: &[u8],
) -> Vec<u8> {
    use der::{explicit, implicit, octets, oid, sequence, set_of, small};
    // The attributes are signed as the SET they are, and carried as the
    // signer's [0] IMPLICIT: the same bytes, the first one a context tag.
    let carried = implicit(0, &attributes(hash));
    let signer = sequence(&[
        &small(1),
        &sequence(&[issuer, serial]),
        &algorithm(&SHA256),
        &carried,
        &algorithm(&RSA_ENCRYPTION),
        &octets(signature),
    ]);
    let data = sequence(&[
        &small(1),
        &set_of(&[&algorithm(&SHA256)]),
        &sequence(&[
            &oid(&INDIRECT_DATA),
            &explicit(0, &der::tagged(0x30, &indirect_data(hash))),
        ]),
        &implicit(0, &set_of(&[certificate])),
        &set_of(&[&signer]),
    ]);
    sequence(&[&oid(&SIGNED_DATA), &explicit(0, &data)])
}

/// What a PEM block says it is: the label of its first `BEGIN` line.
fn label(text: &str) -> Option<&str> {
    text.trim_start()
        .strip_prefix("-----BEGIN ")?
        .split_once("-----")
        .map(|(label, _)| label)
}

/// `SpcIndirectDataContent`'s contents -- without its own header: a PE
/// image's hash, as Authenticode says it.
fn indirect_data(hash: &[u8; 32]) -> Vec<u8> {
    use der::{bmp, explicit, implicit, no_bits, octets, oid, sequence};
    // SpcPeImageData: no flags, and the file named the one way the format
    // still writes it.
    let file = explicit(2, &implicit(0, &bmp("<<<Obsolete>>>")));
    let data = sequence(&[
        &oid(&PE_IMAGE_DATA),
        &sequence(&[&no_bits(), &explicit(0, &file)]),
    ]);
    let digest = sequence(&[&algorithm(&SHA256), &octets(hash)]);
    [data, digest].concat()
}

/// An algorithm identifier with its parameters NULL, as both of these take.
fn algorithm(which: &Arcs) -> Vec<u8> {
    der::sequence(&[&der::oid(which), &der::null()])
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{Kind, PrivateKey};
    use atomos_cryptography::policy::keys::KeyKind;

    use super::{Error, Signer, made, made_for_a_test_run};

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

    /// Verifies: REQ-SIGN-51. Technique: partition. Oracle: specification.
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
