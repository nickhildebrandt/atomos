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

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::digest::{self, Hashing, Standard};
use atomos_cryptography::key::{Kind, PrivateKey, PublicKey};
use atomos_error::said;

use crate::authenticode;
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

/// What could not be signed, or believed as a signer.
#[derive(Debug, thiserror::Error)]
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

    /// The key could not sign: what OpenSSL said, as words (decision
    /// 0074).
    #[error("secure boot: the db key could not sign")]
    Unsigning(#[from] Refused),
}

/// Why an image is not one a certificate believed signed: each way an
/// image can fail it, told apart for whoever is told (roadmap M8.51).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// A certificate, as a `SignedData` names its signer by it: the certificate,
/// its issuer and its serial number, each in DER, and its key.
pub struct Signatory {
    certificate: Vec<u8>,
    pem: String,
    issuer: Vec<u8>,
    serial: Vec<u8>,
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
        let der = |what, result: Result<Vec<u8>, Refused>| {
            result.map_err(|error| unusable(what, said(&error)))
        };
        let pem = certificate
            .pem()
            .map_err(|error| unusable("its PEM", said(&error)))?;
        Ok(Self {
            certificate: der("the db certificate", certificate.der())?,
            pem,
            issuer: der("the db certificate's issuer", certificate.issuer_der())?,
            // An INTEGER of the serial's contents, as DER has them.
            serial: der::tagged(
                0x02,
                &der("the db certificate's serial", certificate.serial())?,
            ),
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
        hex::encode(self.fingerprint())
    }

    /// Whether `key` is the certificate's key.
    #[must_use]
    pub fn signs_with(&self, key: &PrivateKey) -> bool {
        self.public.is_public_half_of(key)
    }

    /// `image`, signed with `key`, this certificate's key, as Authenticode
    /// has it: the `SignedData` over its hash in its certificate table.
    ///
    /// # Errors
    ///
    /// [`Error::Image`] for an image the signature cannot be put in, and
    /// [`Error::Unsigning`] where the key cannot sign.
    pub fn signed(&self, image: Vec<u8>, key: &PrivateKey) -> Result<Vec<u8>, Error> {
        let unsigned = authenticode::unsigned(image)?;
        let hash = hashed(unsigned.covered());
        let signature = key.sign(&attributes(&hash))?;
        Ok(unsigned.signed(&self.signed_data(&hash, &signature))?)
    }

    /// The `SignedData` the kernel reads after a module ([decision 0054]):
    /// detached -- its content plain data, not carried -- with no
    /// certificates and no signed attributes, the signer by issuer and serial
    /// number, and `signature`, RSA over the module's SHA-256, as the
    /// kernel's own `scripts/sign-file` writes it.
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    #[must_use]
    pub fn detached(&self, signature: &[u8]) -> Vec<u8> {
        use der::{explicit, octets, oid, sequence, set_of, small};
        // SHA-256 with its parameters absent, as OpenSSL writes a SHA-2
        // digest algorithm; the signature algorithm's are NULL.
        let digest = sequence(&[&oid(&SHA256)]);
        let signer_info = sequence(&[
            &small(1),
            &sequence(&[&self.issuer, &self.serial]),
            &digest,
            &algorithm(&RSA_ENCRYPTION),
            &octets(signature),
        ]);
        let data = sequence(&[
            &small(1),
            &set_of(&[&digest]),
            &sequence(&[&oid(&DATA)]),
            &set_of(&[&signer_info]),
        ]);
        sequence(&[&oid(&SIGNED_DATA), &explicit(0, &data)])
    }

    /// The `SignedData` that vouches for an image of `hash` with
    /// `signature`, by this certificate.
    fn signed_data(&self, hash: &[u8; 32], signature: &[u8]) -> Vec<u8> {
        use der::{explicit, implicit, octets, oid, sequence, set_of, small};
        // The attributes are signed as the SET they are, and carried as the
        // signer's [0] IMPLICIT: the same bytes, the first one a context tag.
        let carried = implicit(0, &attributes(hash));
        let signer = sequence(&[
            &small(1),
            &sequence(&[&self.issuer, &self.serial]),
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
            &implicit(0, &set_of(&[&self.certificate])),
            &set_of(&[&signer]),
        ]);
        sequence(&[&oid(&SIGNED_DATA), &explicit(0, &data)])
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
        if self.signed_data(hash, signature) != found {
            return Some(Err(changed()));
        }
        if !self.public.verify(&attributes(hash), signature) {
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

/// The Authenticode hash of an image whose `covered` ranges a signature
/// covers: SHA-256 over them, in order.
fn hashed<'a>(covered: impl Iterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hash = Hashing::standard(Standard::Authenticode);
    for range in covered {
        hash.update(range);
    }
    hash.finish()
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
            &set_of(&[&octets(&digest::standard(
                Standard::CmsMessageDigest,
                &content,
            ))]),
        ]),
    ])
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
