// SPDX-License-Identifier: Apache-2.0

//! The PKCS #7 `SignedData` of a signed boot file (Q-137, decision 0037):
//! written for a UKI's certificate table as Authenticode has it, and for a
//! kernel module as the kernel reads it -- and believed, for a UKI, where it
//! is the very one a key of the certificates believed makes.
//!
//! What a UKI's signature is: the image's hash ([`crate::authenticode`]'s
//! ranges), wrapped in Microsoft's `SpcIndirectDataContent`; two attributes
//! naming that content and its own hash; RSA with SHA-256, PKCS #1 v1.5, over
//! the attributes, by the key whose certificate travels beside it. **No
//! signing time**, nor any other attribute: the same image signed twice is
//! the same bytes (§13), and the firmware has no clock it trusts to compare
//! a time with.
//!
//! The `SignedData` is `atomos_cryptography::cms`'s, as every CMS of
//! atomos's is (decision 0368); this module holds what Secure Boot and the
//! kernel ask of it, and believes a UKI's.
//!
//! **Believed by being written again** ([`Vouching`]). An image is one a
//! certificate's key signed where the `SignedData` its table holds is byte
//! for byte the one [`Signatory::signed`] makes of the image's hash, its
//! signature the certificate's key's. Nothing of the `SignedData` is read:
//! what an attacker hands over is compared, never parsed, so the only
//! reader of what comes from outside is the PE's ([`crate::authenticode::signed`]).
//! The firmware believes more -- any `SignedData` whose signer chains to a
//! certificate in its db (UEFI 2.11, section 32.5.3) -- and atomos believes
//! less: what atomos's own build signed, as it signs. An image signed with
//! the project's key by another tool is refused here and started there; no
//! build of atomos makes one.
//!
//! **Several certificates** are believed at once ([`Vouching::new`]): the
//! project's, and the one that follows it where the running image names
//! both, so that a version signed by the next key is admitted by a machine
//! that still runs one signed by the first (roadmap M8.51, item 5).

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::cms::{self, Attributes, Content, Draft, Identifier};
use atomos_cryptography::digest::{self, Hashing, Standard};
use atomos_cryptography::key::{Kind, PrivateKey, PublicKey};
use atomos_cryptography::policy::CmsSignature;
use atomos_error::said;

use crate::authenticode;

atomos_error::error! {
    /// What could not be signed, or believed as a signer.
    #[derive(Debug)]
    pub enum Error {
        /// A certificate or a key that is not one a firmware verifies.
        #[error("secure boot: {what}: {why}")]
        Unusable {
            /// Which, and what of it.
            what: &'static str,
            /// What the reader said.
            why: String,
        },

        /// No certificate to believe.
        #[error("secure boot: no certificate is named to believe a signature by")]
        Nobody,

        /// The image could not be read or signed.
        #[error(transparent)]
        Image(#[from] authenticode::Error),

        /// A signature a signer answered that this certificate's key did not
        /// make of what it was asked to sign: never laid into what is signed.
        #[error(
            "secure boot: the signature answered for {what} was not made with the key of the \
             certificate {signer}"
        )]
        Unbelieved {
            /// What was signed: a UKI, a module.
            what: &'static str,
            /// The certificate, by its SHA-256.
            signer: String,
        },

        /// The `SignedData` could not be written: the key would not sign.
        #[error("secure boot: the signature could not be written")]
        Unwritten(#[from] cms::Unwritten),
    }
}

atomos_error::error! {
    /// Why an image is not one a certificate believed signed: each way an
    /// image can fail it, told apart for whoever is told (roadmap M8.51).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unvouched {
        /// It carries no signature.
        #[error("it carries no signature")]
        Unsigned,

        /// It is no PE image whose headers describe it, or its certificate
        /// table is not one a signature is kept in.
        #[error("it is no image a signature covers: {0}")]
        NotAnImage(String),

        /// Its signature names none of the certificates believed.
        #[error("it is signed by a certificate other than {believed}")]
        Foreign {
            /// The certificates believed, by their SHA-256.
            believed: String,
        },

        /// Its signature names a certificate believed, and is not the one
        /// atomos makes over the image's bytes: changed after it was signed,
        /// or signed otherwise than atomos signs.
        #[error(
            "its signature names the certificate {signer} and is not the one atomos makes over the \
             image's bytes: the image was changed after it was signed, or signed otherwise than \
             atomos signs"
        )]
        Changed {
            /// The certificate, by its SHA-256.
            signer: String,
        },

        /// Its signature names a certificate believed and was not made with that
        /// certificate's key.
        #[error(
            "its signature names the certificate {signer} and was not made with that certificate's \
             key"
        )]
        Forged {
            /// The certificate, by its SHA-256.
            signer: String,
        },
    }
}

/// A certificate, as a `SignedData` names its signer by it: the certificate
/// in DER, how a `SignerInfo` names it -- its issuer and serial number --
/// and its key.
pub struct Signatory {
    certificate: Vec<u8>,
    pem: String,
    identifier: Identifier,
    public: PublicKey,
}

impl std::fmt::Debug for Signatory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signatory")
            .field("certificate", &self.named())
            .finish_non_exhaustive()
    }
}

impl Signatory {
    /// `certificate`, whose key is an RSA key, as every firmware verifies
    /// one.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a certificate whose key is no RSA key, or
    /// whose parts OpenSSL would not write.
    pub fn of(certificate: &Certificate) -> Result<Self, Error> {
        let unusable = |what: &'static str, why: String| Error::Unusable { what, why };
        let public = certificate
            .public_key()
            .ok()
            .filter(|public| matches!(public.kind(), Some(Kind::Rsa(_))))
            .ok_or_else(|| {
                unusable(
                    "the db certificate",
                    "its key is no RSA key of 2048, 3072 or 4096 bits and the exponent 65537, \
                     which is what firmware verifies"
                        .to_owned(),
                )
            })?;
        Ok(Self {
            certificate: usable("the db certificate", certificate.der())?,
            pem: usable("its PEM", certificate.pem())?,
            identifier: usable(
                "the db certificate's issuer and serial",
                Identifier::of(certificate),
            )?,
            public,
        })
    }

    /// The certificate, in DER: what firmware that trusts its key enrols.
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The certificate, in PEM: as an image names its project's
    /// (`crate::admission::SIGNERS`).
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// The SHA-256 of the certificate, as DER: what names it.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        digest::content(&self.certificate)
    }

    /// The certificate named as its SHA-256 in hexadecimal.
    fn named(&self) -> String {
        atomos_hexadecimal::encode(self.fingerprint())
    }

    /// Whether `key` is the certificate's key.
    #[must_use]
    pub fn signs_with(&self, key: &PrivateKey) -> bool {
        self.public.is_public_half_of(key)
    }

    /// `image`, signed with `key`, this certificate's key, as Authenticode
    /// has it: the `SignedData` over its hash in its certificate table --
    /// for a holder of the key, which a build never is.
    ///
    /// # Errors
    ///
    /// [`Error::Image`] for an image the signature cannot be put in, and
    /// [`Error::Unwritten`] where the key cannot sign.
    pub fn signed(&self, image: Vec<u8>, key: &PrivateKey) -> Result<Vec<u8>, Error> {
        let (unsigned, hash) = authenticode_hash(image)?;
        let signature = key
            .sign(&self.authenticode_message(&hash)?)
            .map_err(cms::Unwritten::from)?;
        self.signed_by(unsigned, &hash, &signature)
    }

    /// What the key signs for an image of the Authenticode hash `hash`: the
    /// signed attributes of its `SignedData`, as the `SET` they are --
    /// built from the hash by whoever holds the key, never handed to it
    /// (roadmap M15.155).
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where the policy writes no such `SignedData`.
    pub fn authenticode_message(&self, hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let draft = self.authenticode(hash)?;
        // Authenticode's one signer always signs attributes.
        let message = draft.to_be_signed(0).ok_or(cms::Unwritten::Attributeless)?;
        Ok(message.to_vec())
    }

    /// `unsigned`, whose Authenticode hash is `hash`, carrying the
    /// `SignedData` of `signature` -- once the signature is shown to be
    /// this certificate's key's over [`Self::authenticode_message`]: what a
    /// build lays into an image with a signature its signer answered.
    ///
    /// # Errors
    ///
    /// [`Error::Unbelieved`] for a signature the key did not make of it,
    /// [`Error::Image`] for an image the signature cannot be put in.
    pub fn signed_by(
        &self,
        unsigned: authenticode::Unsigned,
        hash: &[u8; 32],
        signature: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let draft = self.authenticode(hash)?;
        let message = draft.to_be_signed(0).ok_or(cms::Unwritten::Attributeless)?;
        if !self.public.verify(message, signature) {
            return Err(self.unbelieved("a UKI"));
        }
        Ok(unsigned.signed(&draft.finish(&[signature])?)?)
    }

    /// The `SignedData` the kernel reads after `module` ([decision 0054]),
    /// carrying `signature`, this certificate's key's over the module's
    /// SHA-256: detached -- its content plain data, not carried -- with no
    /// certificates and no signed attributes, the signer by issuer and
    /// serial number, RSA over the module's SHA-256, as the kernel's own
    /// `scripts/sign-file` writes it. The kernel refuses a module's
    /// signature that carries signed attributes, so what is signed is the
    /// module's digest itself.
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    ///
    /// # Errors
    ///
    /// [`Error::Unbelieved`] for a signature the key did not make of the
    /// module; [`Error::Unwritten`] where the policy writes no such
    /// `SignedData`.
    pub fn detached_by(&self, module: &[u8], signature: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.public.verify(module, signature) {
            return Err(self.unbelieved("a kernel module"));
        }
        Ok(Draft::new(
            Content::Detached(module),
            vec![cms::Signer {
                identifier: self.identifier.clone(),
                algorithm: CmsSignature::RsaPkcs1Sha256,
            }],
            &[],
            Attributes::None,
        )?
        .finish(&[signature])?)
    }

    /// A signature of `what` that is not this certificate's key's.
    fn unbelieved(&self, what: &'static str) -> Error {
        Error::Unbelieved {
            what,
            signer: self.named(),
        }
    }

    /// The `SignedData` of Authenticode that vouches for an image of
    /// `hash`, before its signature: RSA PKCS #1 v1.5 over SHA-256 (EX-1),
    /// by this certificate, carrying it.
    fn authenticode<'a>(&self, hash: &'a [u8; 32]) -> Result<Draft<'a>, cms::Unwritten> {
        Draft::new(
            Content::Authenticode(hash),
            vec![cms::Signer {
                identifier: self.identifier.clone(),
                algorithm: CmsSignature::RsaPkcs1Sha256,
            }],
            &[&self.certificate],
            Attributes::Signed,
        )
    }

    /// Whether `found`, the `SignedData` of an image of `hash`, is the one
    /// this certificate's key made: `None` where it does not name this
    /// certificate at all.
    fn vouches(&self, hash: &[u8; 32], found: &[u8]) -> Option<Result<(), Unvouched>> {
        // A SignedData this signer makes carries the certificate whole;
        // one that does not is another signer's.
        if !found
            .windows(self.certificate.len())
            .any(|window| window == self.certificate)
        {
            return None;
        }
        let changed = || Unvouched::Changed {
            signer: self.named(),
        };
        // The signature is as long as the modulus, and last: the
        // SignedData carries the certificate, which is longer.
        let length = usize::try_from(self.public.bits().div_ceil(8)).unwrap_or(usize::MAX);
        let signature = &found[found.len().saturating_sub(length)..];
        // A draft the policy would not write is no SignedData atomos makes.
        let draft = self.authenticode(hash).ok();
        let written = draft
            .as_ref()
            .and_then(|draft| draft.finish(&[signature]).ok());
        if written.as_deref() != Some(found) {
            return Some(Err(changed()));
        }
        if !draft
            .as_ref()
            .and_then(|draft| draft.to_be_signed(0))
            .is_some_and(|signed| self.public.verify(signed, signature))
        {
            return Some(Err(Unvouched::Forged {
                signer: self.named(),
            }));
        }
        Some(Ok(()))
    }
}

/// The certificates whose keys' signatures are believed: what judges that
/// a UKI is one of them signed, as atomos signs ([`Signatory::signed`]).
/// One at least, by its type: the first, and any others after it.
#[derive(Debug)]
pub struct Vouching {
    first: Signatory,
    others: Vec<Signatory>,
}

impl Vouching {
    /// `certificates`, each believed.
    ///
    /// # Errors
    ///
    /// [`Error::Nobody`] for none, [`Error::Unusable`] for one whose key is
    /// no RSA key.
    pub fn new(certificates: &[Certificate]) -> Result<Self, Error> {
        let Some((first, others)) = certificates.split_first() else {
            return Err(Error::Nobody);
        };
        Ok(Self {
            first: Signatory::of(first)?,
            others: others.iter().map(Signatory::of).collect::<Result<_, _>>()?,
        })
    }

    /// The certificates in `pem`, one or more PEM blocks, each believed.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for text that holds no certificate in PEM, a
    /// block that is none, or one whose key is no RSA key.
    pub fn read_pem(pem: &str) -> Result<Self, Error> {
        let unusable = |why: String| Error::Unusable {
            what: "the db certificate",
            why,
        };
        let read = Certificate::read_pem_chain(pem.as_bytes())
            .map_err(|error| unusable(format!("not X.509 in PEM: {}", said(&error))))?;
        if read.is_empty() {
            return Err(unusable("the text holds no certificate in PEM".to_owned()));
        }
        Self::new(&read)
    }

    /// The first certificate believed: the one a list names first.
    #[must_use]
    pub const fn first(&self) -> &Signatory {
        &self.first
    }

    /// The certificates believed after the first, in their order.
    #[must_use]
    pub fn others(&self) -> &[Signatory] {
        &self.others
    }

    /// The certificates believed, in their order: the first, then the
    /// others.
    pub fn signatories(&self) -> impl Iterator<Item = &Signatory> {
        std::iter::once(&self.first).chain(&self.others)
    }

    /// The certificate whose key signed `image`, as atomos signs: the hash
    /// its signature vouches for the image's, the `SignedData` the one
    /// [`Signatory::signed`] makes, and its signature the key's.
    ///
    /// # Errors
    ///
    /// [`Unvouched`]: why it is none of theirs.
    pub fn vouched(&self, image: &[u8]) -> Result<&Signatory, Unvouched> {
        let (covered, found) = authenticode::signed(image).map_err(|error| match error {
            authenticode::Error::Unsigned => Unvouched::Unsigned,
            other => Unvouched::NotAnImage(other.to_string()),
        })?;
        let hash = hashed(covered.covered());
        for signatory in self.signatories() {
            if let Some(vouched) = signatory.vouches(&hash, found) {
                return vouched.map(|()| signatory);
            }
        }
        Err(Unvouched::Foreign {
            believed: self
                .signatories()
                .map(Signatory::named)
                .collect::<Vec<_>>()
                .join(" and "),
        })
    }
}

/// `image` made ready to carry a signature, and its Authenticode hash: what
/// a build asks its signer to sign ([`Signatory::signed_by`]).
///
/// # Errors
///
/// [`Error::Image`] for no PE image a signature can be put in.
pub fn authenticode_hash(image: Vec<u8>) -> Result<(authenticode::Unsigned, [u8; 32]), Error> {
    let unsigned = authenticode::unsigned(image)?;
    let hash = hashed(unsigned.covered());
    Ok((unsigned, hash))
}

/// The Authenticode hash of an image whose `covered` ranges a signature
/// covers: SHA-256 over them, in order.
fn hashed<'a>(covered: impl Iterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hash = Hashing::standard(Standard::Authenticode);
    for range in covered {
        hash.update(range);
    }
    hash.finish()
}

/// `result`, OpenSSL's refusal said as `what` being unusable.
fn usable<T>(what: &'static str, result: Result<T, Refused>) -> Result<T, Error> {
    result
        .map_err(|error| said(&error))
        .map_err(|why| Error::Unusable { what, why })
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::PrivateKey;

    use super::{Error, usable};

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
}
