// SPDX-License-Identifier: Apache-2.0

//! Every signature atomos makes: RFC 10073's composite
//! `COMPSIG-MLDSA87-ECDSA-P384-SHA512` (the policy's
//! [`Purpose::Signature`](crate::policy::Purpose::Signature), the
//! standard's section 3.2), ML-DSA-87 and ECDSA P-384 over one message
//! representative, both required.
//!
//! ```text
//! M'  = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//! sig = ML-DSA-87.Sign(sk, M', context = Label)      4627 bytes
//!    || ECDSA-P384-SHA384.Sign(sk, M')               DER, 8 to 104 bytes
//! ```
//!
//! `Prefix` is `CompositeAlgorithmSignatures2025`, `Label` the algorithm's
//! own, `COMPSIG-MLDSA87-ECDSA-P384-SHA512` (OID 1.3.6.1.5.5.7.6.49), and
//! `ctx` the application's context, `atomos/<namespace>/v1`: a signature
//! made under one [`Namespace`] verifies under no other. A signature is
//! valid only where both halves verify; a length outside
//! [`SIGNATURE_MIN`]..=[`SIGNATURE_MAX`] is refused before any arithmetic,
//! and every error of parsing is a signature that does not verify. The
//! ML-DSA half is FIPS 204's pure and hedged signing; the ECDSA half takes
//! RFC 6979's deterministic nonce, so that it does not depend on the
//! random generator at the moment of signing.
//!
//! A key comes from a 32-byte seed alone (the standard's section 3.3):
//! ML-DSA-87's seed is HKDF-SHA-256's under `atomos composite ml-dsa-87
//! v1`, and the P-384 scalar is reduced, as FIPS 186-5 A.2.1 asks, from 56
//! bytes of HKDF-SHA-384 under `atomos composite ecdsa-p384 v1`. Keys are
//! made for the composite and never used outside it (RFC 10073 section
//! 9.3).
//!
//! The scheme is not strongly unforgeable (RFC 10073 section 9.2.2): an
//! ECDSA signature has a twin, and the halves of two signatures of one
//! message recombine. Nothing is named by a signature's bytes; a signed
//! record is named by the digest of what it signs.
//!
//! The forms, each one way (the standard's section 3.2):
//!
//! - **A public key** is RFC 10073's `SubjectPublicKeyInfo` (section 5):
//!   [`PUBLIC_KEY_INFO_LEN`] bytes of DER, a header of 21 that names the
//!   composite's object identifier with its parameters absent, then the
//!   key. In a file it is one PEM block, `PUBLIC KEY`
//!   ([`PublicKey::to_pem`]), which composite tooling reads as it is; in
//!   YAML one string, that DER in base64
//!   ([`PublicKey::to_text`]). Its [`Fingerprint`] is SHA-512 over that
//!   DER, so that it names the algorithm with the keys.
//! - **A signature** is its bytes as they are: in a file of its own beside
//!   what it signs, `<file>.sig` ([`beside`], [`Signature::read_from`]); in YAML
//!   one string, its bytes in base64 ([`Signature::to_text`]).
//!
//! Every reader is bounded: a length outside its bounds is refused before
//! anything is parsed. The DER, the YAML forms and a signature's bytes are
//! taken only as their writer writes them; a PEM file is read as RFC 7468
//! reads one, laxly -- text before and after its block, lines of any
//! length -- and then held to the DER's strictness.

use std::ffi::CStr;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use atomos_openssl::bn::{BigNumContext, BigNumRef};
use atomos_openssl::ec::{EcGroup, EcGroupRef, EcPoint};
use atomos_openssl::error::ErrorStack;
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pem::Undecoded;
use atomos_openssl::pkey::{KeyType, PKey, Private, Public};
use atomos_openssl::pkey_ctx::NonceType;
use atomos_openssl::sign::{Signer, Verifier};
use atomos_secret::Key;
use atomos_syscall_process::bounded;

use crate::derive;
use crate::policy::KEY_DERIVATION;

/// The composite's object identifier, `1.3.6.1.5.5.7.6.49`
/// (RFC 10073's `id-MLDSA87-ECDSA-P384-SHA512`), in DER: what a format
/// that names its signature's algorithm names it by.
pub const OID: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31];

/// How long a composite public key is, in bytes: ML-DSA-87's key, 2592,
/// then the P-384 point, uncompressed, 97 (RFC 10073 section 4.1).
pub const PUBLIC_KEY_LEN: usize = ML_DSA_PUBLIC + POINT;

/// The shortest composite signature, in bytes: ML-DSA-87's 4627 and the
/// shortest DER `Ecdsa-Sig-Value`, 8.
pub const SIGNATURE_MIN: usize = ML_DSA_SIGNATURE + ECDSA_SHORTEST;

/// The longest composite signature, in bytes: ML-DSA-87's 4627 and the
/// longest DER `Ecdsa-Sig-Value` of P-384, 104 -- RFC 10073's Appendix A.
pub const SIGNATURE_MAX: usize = ML_DSA_SIGNATURE + ECDSA_LONGEST;

/// How long a composite `SubjectPublicKeyInfo` is, in DER: its header and
/// the key, 2710 bytes (RFC 10073 section 5).
pub const PUBLIC_KEY_INFO_LEN: usize = INFO_HEADER.len() + PUBLIC_KEY_LEN;

/// The extension of a signature's file, beside the file it signs.
pub const EXTENSION: &str = "sig";

/// The DER every composite `SubjectPublicKeyInfo` begins with, its key
/// after it: the outer sequence, the `AlgorithmIdentifier` with the
/// object identifier [`OID`] and its parameters absent (RFC 10073 section
/// 5), and the head of the `BIT STRING` that holds the key, no bit unused.
const INFO_HEADER: [u8; 21] = [
    0x30, 0x82, 0x0a, 0x92, // SEQUENCE, 2706 bytes
    0x30, 0x0a, // SEQUENCE, 10 bytes: the AlgorithmIdentifier
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31, // OID
    0x03, 0x82, 0x0a, 0x82, 0x00, // BIT STRING, 2690 bytes, none unused
];

/// The longest text a key's PEM file is read from: its block, 3725 bytes,
/// and room for lines of text around it.
pub const PEM_LONGEST: usize = 16 * 1024;

/// The label of a public key's PEM block (RFC 7468 section 13).
const PEM_LABEL: &CStr = c"PUBLIC KEY";

/// ML-DSA-87's public key, in bytes (FIPS 204, Table 2).
const ML_DSA_PUBLIC: usize = 2592;

/// A P-384 point, uncompressed: its form's byte and two coordinates.
const POINT: usize = 1 + 2 * 48;

/// The byte an uncompressed point begins with (SEC 1, 2.3.3).
const UNCOMPRESSED: u8 = 0x04;

/// ML-DSA-87's signature, in bytes (FIPS 204, Table 2).
const ML_DSA_SIGNATURE: usize = 4627;

/// The shortest DER `Ecdsa-Sig-Value`: a sequence of two one-byte integers.
const ECDSA_SHORTEST: usize = 2 + 2 * 3;

/// The longest DER `Ecdsa-Sig-Value` of P-384: a sequence of two integers
/// of 48 bytes and a leading nought each.
const ECDSA_LONGEST: usize = 2 + 2 * (2 + 49);

/// RFC 10073's prefix, the same for every composite (section 2.2).
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073's label of this composite (section 6), which is ML-DSA's
/// context too.
const LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// The context field of the empty context: its length, nought, and
/// nothing after it (RFC 10073 section 2.2).
const EMPTY_CONTEXT: &[u8] = &[0];

/// The HKDF label ML-DSA-87's seed is derived from a seed under.
const ML_DSA_SEED: &[u8] = b"atomos composite ml-dsa-87 v1";

/// The HKDF label the bytes of the P-384 scalar are derived under.
const ECDSA_SCALAR: &[u8] = b"atomos composite ecdsa-p384 v1";

/// What a signature is about: RFC 10073's application context,
/// `atomos/<namespace>/v1`. A signature made under one verifies under no
/// other. Each further namespace of the standard's section 3.2 --
/// `update`, `admission` and the others -- is added by the work that signs
/// under it. A release signs each of its lists under a context of the
/// list's kind (archreview-r30), so that a signature of one kind of list
/// is no signature of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Namespace {
    /// A checkpoint of an append-only log (`atomos-ledger`).
    Ledger,
    /// The release index: what a line's version holds, and until when
    /// (`atomos-release-index`).
    ReleaseIndex,
    /// The release timestamp: which release index is the newest, and until
    /// when that is known (`atomos-release-index`).
    ReleaseTimestamp,
    /// A release's list of its files' sums.
    ReleaseSums,
    /// A release's statement of its build: its in-toto provenance.
    ReleaseStatement,
    /// What a release's signature attests, written by its signer from the
    /// one build's statement and list: `CHECKS.txt` (decision 0115).
    ReleaseChecks,
    /// A release's bill of materials.
    ReleaseBillOfMaterials,
    /// A release's document: the manifest of its archive (Q-504, roadmap
    /// M14.1).
    ReleaseDocument,
    /// A batch of a person's collection, signed by the device that wrote it
    /// (`atomos-collection`, decision 0316 point 4).
    CollectionBatch,
}

impl Namespace {
    /// Every namespace.
    pub const ALL: [Self; 9] = [
        Self::Ledger,
        Self::ReleaseIndex,
        Self::ReleaseTimestamp,
        Self::ReleaseSums,
        Self::ReleaseStatement,
        Self::ReleaseChecks,
        Self::ReleaseBillOfMaterials,
        Self::ReleaseDocument,
        Self::CollectionBatch,
    ];

    /// The application context it signs under.
    #[must_use]
    pub fn context(self) -> &'static [u8] {
        &self.field()[1..]
    }

    /// The context as M' holds it: its length, one byte, then the context;
    /// what a signer of another scheme places before the message it signs
    /// under the namespace (`atomos-ledger`'s ECDSA type).
    #[must_use]
    pub fn field(self) -> &'static [u8] {
        match self {
            Self::Ledger => b"\x10atomos/ledger/v1",
            Self::ReleaseIndex => b"\x17atomos/release-index/v1",
            Self::ReleaseTimestamp => b"\x1batomos/release-timestamp/v1",
            Self::ReleaseSums => b"\x16atomos/release-sums/v1",
            Self::ReleaseStatement => b"\x1batomos/release-statement/v1",
            Self::ReleaseChecks => b"\x18atomos/release-checks/v1",
            Self::ReleaseBillOfMaterials => b"\x23atomos/release-bill-of-materials/v1",
            Self::ReleaseDocument => b"\x1aatomos/release-document/v1",
            Self::CollectionBatch => b"\x1aatomos/collection-batch/v1",
        }
    }
}

atomos_error::error! {
    /// OpenSSL refused to make a key from a seed.
    #[error("the composite signing key could not be made from its seed: {why}")]
    #[derive(Debug)]
    pub struct Unmade {
        /// What OpenSSL said.
        pub why: crate::Refused,
    }
}

atomos_error::error! {
    /// OpenSSL refused to sign.
    #[error("the composite signature could not be made: {why}")]
    #[derive(Debug)]
    pub struct Unsigned {
        /// What OpenSSL said.
        pub why: crate::Refused,
    }
}

atomos_error::error! {
    /// Why bytes are no composite public key.
    #[derive(Debug)]
    pub enum Unreadable {
        /// Not [`PUBLIC_KEY_LEN`] bytes.
        #[error("a composite public key is {PUBLIC_KEY_LEN} bytes, and these are {length}")]
        Length {
            /// How many there are.
            length: usize,
        },
        /// The P-384 point is not written uncompressed.
        #[error(
            "the P-384 point of a composite public key is written uncompressed, beginning with \
             0x04, and this one begins with {first:#04x}"
        )]
        Compressed {
            /// The byte it begins with.
            first: u8,
        },
        /// OpenSSL refused a half: a point not on the curve.
        #[error("a half of the composite public key is no key: {why}")]
        Refused {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// Not RFC 10073's `SubjectPublicKeyInfo` of this composite.
        #[error(
            "a composite SubjectPublicKeyInfo is {PUBLIC_KEY_INFO_LEN} bytes of DER beginning with \
             the composite's algorithm, and these {length} bytes are not one"
        )]
        Info {
            /// How many bytes there are.
            length: usize,
        },
        /// No PEM block OpenSSL reads.
        #[error("no PEM block: {why}")]
        Pem {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// A PEM block of another label than a public key's.
        #[error("a composite public key's PEM block is labelled PUBLIC KEY, and this one {label:?}")]
        Label {
            /// Its label.
            label: String,
        },
        /// A PEM file longer than any key's, refused unread.
        #[error(
            "a composite public key's PEM file is at most {PEM_LONGEST} bytes, and this one is \
             {length}"
        )]
        Oversized {
            /// How many bytes there are.
            length: usize,
        },
        /// A PEM block with header lines, which a public key's has none of.
        #[error("a composite public key's PEM block has no header lines, and this one has")]
        Header,
        /// Not the base64 of a `SubjectPublicKeyInfo` as it is written.
        #[error(
            "a composite public key's text is its SubjectPublicKeyInfo in base64, padded, on one \
             line, and this is not"
        )]
        Text,
    }
}

atomos_error::error! {
    /// Why bytes are no composite signature.
    #[derive(Debug)]
    pub enum Malformed {
        /// Not of a composite signature's length.
        #[error(
            "a composite signature is {SIGNATURE_MIN} to {SIGNATURE_MAX} bytes, and this one is \
             {length}"
        )]
        Length {
            /// How many bytes there are.
            length: usize,
        },
        /// More bytes than any composite signature has: a reader stops there.
        #[error("a composite signature is at most {SIGNATURE_MAX} bytes, and this one is longer")]
        Longer,
        /// Not the base64 of a signature as it is written.
        #[error(
            "a composite signature's text is its bytes in base64, padded, on one line, and this is not"
        )]
        Text,
        /// Its file could not be read.
        #[error("the composite signature could not be read")]
        Unread(#[source] std::io::Error),
    }
}

/// A composite signing key, made from a seed. It is printed as nothing
/// but its name, and OpenSSL wipes its halves when it goes.
pub struct SigningKey {
    ml_dsa: PKey<Private>,
    ecdsa: PKey<Private>,
    public: PublicKey,
}

impl fmt::Debug for SigningKey {
    /// By its name alone: a signing key is a secret.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningKey(withheld)")
    }
}

impl SigningKey {
    /// The key `seed` gives: the same key for the same seed, every time.
    ///
    /// # Errors
    ///
    /// [`Unmade`], where OpenSSL refused.
    pub fn from_seed(seed: &Key) -> Result<Self, Unmade> {
        let made = (|| {
            let mut xi = Key::default();
            derive::hkdf(
                KEY_DERIVATION.digest,
                seed.expose_secret(),
                None,
                ML_DSA_SEED,
                xi.expose_secret_mut(),
            )?;
            let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
            let scalar = derive::p384_scalar(seed.expose_secret(), ECDSA_SCALAR)?;
            Self::of(xi.expose_secret(), &group, &scalar)
        })();
        made.map_err(|why| Unmade { why: why.into() })
    }

    /// The composite key of ML-DSA-87's seed `xi` and the P-384 scalar
    /// `scalar` of `group`: RFC 10073's private key, a seed and a scalar,
    /// with the public point the scalar gives.
    fn of(xi: &[u8], group: &EcGroupRef, scalar: &BigNumRef) -> Result<Self, ErrorStack> {
        let ecdsa = PKey::private_key_from_ec_scalar(group, scalar)?;
        let ml_dsa = PKey::private_key_from_seed(KeyType::ML_DSA_87, xi)?;
        let mut written = ml_dsa.raw_public_key()?;
        written.extend(ecdsa.ec_public_point()?);
        let public = PublicKey::of_halves(written.into_boxed_slice())?;
        Ok(Self {
            ml_dsa,
            ecdsa,
            public,
        })
    }

    /// The public key that verifies what this key signs.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.public.clone()
    }

    /// `message` signed under `namespace`.
    ///
    /// # Errors
    ///
    /// [`Unsigned`], where OpenSSL refused.
    pub fn sign(&self, namespace: Namespace, message: &[u8]) -> Result<Signature, Unsigned> {
        self.signed(namespace.field(), message)
    }

    /// `message` signed under the empty context, as a composite signature
    /// in CMS is made (draft-ietf-lamps-cms-composite-sigs): what
    /// [`crate::cms`] alone asks for, whose `SignerInfo` names what is
    /// signed.
    pub(crate) fn sign_without_context(&self, message: &[u8]) -> Result<Signature, Unsigned> {
        self.signed(EMPTY_CONTEXT, message)
    }

    /// `message` signed under the context `field` holds -- its length,
    /// one byte, then the context.
    fn signed(&self, field: &[u8], message: &[u8]) -> Result<Signature, Unsigned> {
        let representative = representative(field, message);
        let signed = (|| {
            let mut ml_dsa = Signer::new_without_digest(&self.ml_dsa)?;
            ml_dsa.set_context_string(LABEL)?;
            let mut signature = ml_dsa.sign_oneshot_to_vec(&representative)?;
            signature.extend(self.ecdsa_signed(&representative)?);
            Ok::<_, ErrorStack>(signature)
        })();
        let signature = signed.map_err(|why| Unsigned { why: why.into() })?;
        Ok(Signature(signature))
    }

    /// The ECDSA half's signature of `message`: ECDSA over P-384 with
    /// SHA-384, its nonce RFC 6979's deterministic one, in DER.
    fn ecdsa_signed(&self, message: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let mut ecdsa = Signer::new(MessageDigest::sha384(), &self.ecdsa)?;
        ecdsa.set_nonce_type(NonceType::DETERMINISTIC_K)?;
        ecdsa.sign_oneshot_to_vec(message)
    }
}

/// A composite public key: ML-DSA-87's key and the P-384 point, as RFC
/// 10073 writes them one after the other.
#[derive(Clone)]
pub struct PublicKey {
    bytes: Box<[u8]>,
    ml_dsa: PKey<Public>,
    ecdsa: PKey<Public>,
}

impl fmt::Debug for PublicKey {
    /// By the first bytes of its ML-DSA key and its point: enough to tell
    /// two keys apart when reading.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "PublicKey({}.., {}..)",
            atomos_hexadecimal::encode(&self.bytes[..8]),
            atomos_hexadecimal::encode(&self.bytes[ML_DSA_PUBLIC..ML_DSA_PUBLIC + 8])
        )
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// The key `bytes` write: [`PUBLIC_KEY_LEN`] bytes, ML-DSA-87's key and
    /// a P-384 point on the curve, uncompressed.
    ///
    /// # Errors
    ///
    /// [`Unreadable`]: another length, a point written otherwise, or a half
    /// OpenSSL refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unreadable> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Unreadable::Length {
                length: bytes.len(),
            });
        }
        let first = bytes[ML_DSA_PUBLIC];
        if first != UNCOMPRESSED {
            return Err(Unreadable::Compressed { first });
        }
        Self::of_halves(bytes.into()).map_err(|why| Unreadable::Refused { why: why.into() })
    }

    /// The key of `bytes`, of [`PUBLIC_KEY_LEN`] bytes, each half as
    /// OpenSSL reads it.
    fn of_halves(bytes: Box<[u8]>) -> Result<Self, ErrorStack> {
        let (ml_dsa, point) = bytes.split_at(ML_DSA_PUBLIC);
        let ml_dsa = PKey::public_key_from_raw_bytes_ex(KeyType::ML_DSA_87, ml_dsa)?;
        let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
        let mut context = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, point, &mut context)?;
        let ecdsa = PKey::public_key_from_ec_point(&group, &point)?;
        Ok(Self {
            bytes,
            ml_dsa,
            ecdsa,
        })
    }

    /// The key as RFC 10073 writes it, [`PUBLIC_KEY_LEN`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// The key's `SubjectPublicKeyInfo` (RFC 10073 section 5), in DER:
    /// [`PUBLIC_KEY_INFO_LEN`] bytes.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        let mut der = Vec::with_capacity(PUBLIC_KEY_INFO_LEN);
        der.extend_from_slice(&INFO_HEADER);
        der.extend_from_slice(&self.bytes);
        der
    }

    /// The key a `SubjectPublicKeyInfo` holds, in DER: exactly
    /// [`PUBLIC_KEY_INFO_LEN`] bytes, the composite's header and a key
    /// [`PublicKey::from_bytes`] reads. DER has one encoding of the
    /// structure, so the header is compared whole.
    ///
    /// # Errors
    ///
    /// [`Unreadable::Info`] for another length or header, and what
    /// [`PublicKey::from_bytes`] refuses of the key.
    pub fn read(der: &[u8]) -> Result<Self, Unreadable> {
        let key = (der.len() == PUBLIC_KEY_INFO_LEN)
            .then(|| der.strip_prefix(&INFO_HEADER[..]))
            .flatten()
            .ok_or(Unreadable::Info { length: der.len() })?;
        Self::from_bytes(key)
    }

    /// The key's file form: its `SubjectPublicKeyInfo` as one PEM block
    /// labelled `PUBLIC KEY` (RFC 7468 section 13), as OpenSSL writes one.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`], where OpenSSL could not write it.
    pub fn to_pem(&self) -> Result<String, crate::Refused> {
        Ok(atomos_openssl::pem::encode(PEM_LABEL, &self.to_der())?)
    }

    /// The key of the first PEM block in `text`, as OpenSSL reads one: a
    /// block labelled `PUBLIC KEY`, with no header lines, holding a key
    /// [`PublicKey::read`] reads.
    ///
    /// # Errors
    ///
    /// [`Unreadable::Oversized`] for a text longer than [`PEM_LONGEST`]
    /// bytes, [`Unreadable::Pem`] where OpenSSL reads no block,
    /// [`Unreadable::Label`]
    /// and [`Unreadable::Header`] for a block of another kind, and what
    /// [`PublicKey::read`] refuses of its bytes.
    pub fn read_pem(text: &[u8]) -> Result<Self, Unreadable> {
        if text.len() > PEM_LONGEST {
            return Err(Unreadable::Oversized { length: text.len() });
        }
        let der =
            atomos_openssl::pem::decode(text, PEM_LABEL).map_err(|refused| match refused {
                Undecoded::Unread(why) => Unreadable::Pem { why: why.into() },
                Undecoded::Label { label } => Unreadable::Label { label },
                Undecoded::Header => Unreadable::Header,
            })?;
        Self::read(&der)
    }

    /// The key's text form, as YAML holds it: its `SubjectPublicKeyInfo`
    /// in base64, padded, on one line.
    #[must_use]
    pub fn to_text(&self) -> String {
        crate::base64::encode(&self.to_der())
    }

    /// The key `text` writes as [`PublicKey::to_text`] writes it, and in no
    /// other way: no white space, no line breaks, the padding as written.
    ///
    /// # Errors
    ///
    /// [`Unreadable::Text`] for text written otherwise, and what
    /// [`PublicKey::read`] refuses of its bytes.
    pub fn read_text(text: &str) -> Result<Self, Unreadable> {
        // A text longer than a key's is refused unread.
        if text.len() > PUBLIC_KEY_INFO_LEN.div_ceil(3) * 4 {
            return Err(Unreadable::Text);
        }
        let der = crate::base64::decode(text).map_err(|_| Unreadable::Text)?;
        Self::read(&der)
    }

    /// The key's fingerprint: SHA-512 over its `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(atomos_openssl::sha::sha512(&self.to_der()))
    }

    /// Whether `signature` is this key's over `message` under `namespace`:
    /// both halves verify, or it is not.
    #[must_use]
    pub fn verify(&self, namespace: Namespace, message: &[u8], signature: &[u8]) -> bool {
        self.verifies(namespace.field(), message, signature)
    }

    /// [`Self::verify`] under the empty context, as a composite signature
    /// in CMS is verified: what [`crate::cms`] alone asks for.
    pub(crate) fn verify_without_context(&self, message: &[u8], signature: &[u8]) -> bool {
        self.verifies(EMPTY_CONTEXT, message, signature)
    }

    /// [`Self::verify`] under the context `field` holds -- its length, one
    /// byte, then the context -- for a context no [`Namespace`] names: an
    /// RFC's known answers.
    fn verifies(&self, field: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if !(SIGNATURE_MIN..=SIGNATURE_MAX).contains(&signature.len()) {
            return false;
        }
        let representative = representative(field, message);
        let (ml_dsa, ecdsa) = signature.split_at(ML_DSA_SIGNATURE);
        let ml_dsa = (|| {
            let mut verifier = Verifier::new_without_digest(&self.ml_dsa)?;
            verifier.set_context_string(LABEL)?;
            verifier.verify_oneshot(ml_dsa, &representative)
        })();
        // OpenSSL reads the DER, and refuses a form that is not the one DER
        // encoding, or has anything after it.
        let ecdsa = Verifier::new(MessageDigest::sha384(), &self.ecdsa)
            .and_then(|mut verifier| verifier.verify_oneshot(ecdsa, &representative));
        matches!(ml_dsa, Ok(true)) && matches!(ecdsa, Ok(true))
    }
}

/// A composite signature, as [`SigningKey::sign`] made it:
/// [`SIGNATURE_MIN`] to [`SIGNATURE_MAX`] bytes. A type of its own so that
/// what was signed is never mistaken for other bytes; a signature handed to
/// [`PublicKey::verify`] is bytes, which are nothing until they verify.
#[derive(Clone)]
pub struct Signature(Vec<u8>);

impl fmt::Debug for Signature {
    /// By its length: its bytes are nothing to read.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Signature({} bytes)", self.0.len())
    }
}

impl Signature {
    /// The signature `bytes` are: [`SIGNATURE_MIN`] to [`SIGNATURE_MAX`] of
    /// them, which is all a signature is until it verifies.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] for another length.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        if (SIGNATURE_MIN..=SIGNATURE_MAX).contains(&bytes.len()) {
            Ok(Self(bytes.to_vec()))
        } else {
            Err(Malformed::Length {
                length: bytes.len(),
            })
        }
    }

    /// The signature a `.sig` file holds, read from `reader` to its end:
    /// its bytes as they are, read through the one bounded read
    /// (`atomos_syscall_process::bounded`) to [`SIGNATURE_MAX`], which
    /// reads no more than one byte past it and so tells a file that is too
    /// long.
    ///
    /// # Errors
    ///
    /// [`Malformed::Longer`] for more bytes than a signature has,
    /// [`Malformed::Length`] for fewer, and [`Malformed::Unread`] where
    /// the reader failed.
    pub fn read_from(reader: impl Read) -> Result<Self, Malformed> {
        let most = u64::try_from(SIGNATURE_MAX).unwrap_or(u64::MAX);
        let bytes = bounded::read(reader, most).map_err(|error| match error {
            bounded::Error::Unread { source, .. } => Malformed::Unread(source),
            bounded::Error::Longer { .. } => Malformed::Longer,
        })?;
        Self::read(&bytes)
    }

    /// Its text form, as YAML holds it: its bytes in base64, padded, on one
    /// line.
    #[must_use]
    pub fn to_text(&self) -> String {
        crate::base64::encode(&self.0)
    }

    /// The signature `text` writes as [`Signature::to_text`] writes it, and
    /// in no other way.
    ///
    /// # Errors
    ///
    /// [`Malformed::Text`] for text written otherwise, and
    /// [`Malformed::Length`] for a signature of another length.
    pub fn read_text(text: &str) -> Result<Self, Malformed> {
        // A text longer than the longest signature's is refused unread.
        if text.len() > SIGNATURE_MAX.div_ceil(3) * 4 {
            return Err(Malformed::Text);
        }
        let bytes = crate::base64::decode(text).map_err(|_| Malformed::Text)?;
        Self::read(&bytes)
    }

    /// Its bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Its bytes, taken.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// The file a signature of `signed` is kept in: beside it, its name and
/// `.sig` -- `SHA512SUMS.sig` for `SHA512SUMS`.
#[must_use]
pub fn beside(signed: &Path) -> PathBuf {
    let mut name = signed.as_os_str().to_owned();
    name.push(".");
    name.push(EXTENSION);
    PathBuf::from(name)
}

/// A composite public key's fingerprint: SHA-512 over its
/// `SubjectPublicKeyInfo`, so that it names the algorithm with the keys
/// (the standard's section 3.2). Written as 128 hexadecimal digits, small.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 64]);

impl Fingerprint {
    /// Its 64 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Fingerprint({self})")
    }
}

/// RFC 10073's message representative M' of `message` under the context
/// `field` holds -- its length, one byte, then the context (section 2.2).
fn representative(field: &[u8], message: &[u8]) -> Vec<u8> {
    let digest = atomos_openssl::sha::sha512(message);
    let mut representative =
        Vec::with_capacity(PREFIX.len() + LABEL.len() + field.len() + digest.len());
    representative.extend_from_slice(PREFIX);
    representative.extend_from_slice(LABEL);
    representative.extend_from_slice(field);
    representative.extend_from_slice(&digest);
    representative
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_openssl::bn::{BigNum, BigNumContext};
    use atomos_openssl::ec::{EcGroup, EcPoint, PointConversionForm};
    use atomos_openssl::nid::Nid;
    use atomos_secret::SecretBox;
    use proptest::prelude::*;

    use super::{
        EXTENSION, INFO_HEADER, LABEL, ML_DSA_PUBLIC, Malformed, Namespace, OID, PEM_LONGEST,
        PREFIX, PUBLIC_KEY_INFO_LEN, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_MAX, SIGNATURE_MIN,
        Signature, SigningKey, Unmade, Unreadable, Unsigned, beside, representative,
    };
    use crate::base64;

    /// RFC 10073's known answers for this composite (Appendix E), as
    /// `data/composite/make-fixtures.sh` took them from the
    /// vectors the RFC cites: one field a line, its name and its base64.
    fn rfc_10073() -> BTreeMap<&'static str, Vec<u8>> {
        include_str!("../data/composite/id-MLDSA87-ECDSA-P384-SHA512.txt")
            .lines()
            .map(|line| {
                let (name, value) = line.split_once(' ').expect("a name and a value");
                (name, base64::decode(value).expect("base64"))
            })
            .collect()
    }

    /// The context `context` as M' holds it.
    fn field(context: &[u8]) -> Vec<u8> {
        let mut field = vec![u8::try_from(context.len()).expect("at most 255 bytes")];
        field.extend_from_slice(context);
        field
    }

    /// A reader that fails at once, as a disk that cannot be read.
    struct Failing;

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk"))
        }
    }

    /// A key of a seed of `byte`s.
    fn key(byte: u8) -> SigningKey {
        SigningKey::from_seed(&SecretBox::new(Box::new([byte; 32]))).expect("a key")
    }

    #[test]
    fn the_object_identifier_is_1_3_6_1_5_5_7_6_49_in_der() {
        // Every arc below 128 is one byte; the first two are 40 * 1 + 3.
        let arcs: [u8; 7] = [6, 1, 5, 5, 7, 6, 49];
        let mut der = vec![0x06, 8, 40 + 3];
        der.extend_from_slice(&arcs);
        assert_eq!(OID.as_slice(), der.as_slice());
    }

    #[test]
    fn the_rfc_s_signatures_verify_with_its_key_under_their_contexts_alone() {
        let known = rfc_10073();
        let public = PublicKey::from_bytes(&known["pk"]).expect("the RFC's key");
        assert_eq!(public.to_bytes(), known["pk"]);
        let (message, context) = (&known["m"], &known["ctx"]);
        assert_eq!(message, b"The quick brown fox jumps over the lazy dog.");
        assert_eq!(known["s"].len(), 4730);
        assert!(public.verifies(&field(b""), message, &known["s"]));
        assert!(public.verifies(&field(context), message, &known["sWithContext"]));
        // Each under the other's context, or the ledger's, verifies not.
        assert!(!public.verifies(&field(context), message, &known["s"]));
        assert!(!public.verifies(&field(b""), message, &known["sWithContext"]));
        assert!(!public.verify(Namespace::Ledger, message, &known["s"]));
        assert!(!public.verifies(&field(b""), b"The quick brown fox", &known["s"]));
    }

    /// Verifies: REQ-SIGN-199. Technique: partition. Oracle: specification.
    /// RFC 10073's Appendix E, whose `s` is made under the empty context, the
    /// one a composite signature in CMS is made under.
    #[test]
    fn the_empty_context_cms_signs_under_is_the_rfc_s_and_no_namespace_s() {
        let known = rfc_10073();
        let public = PublicKey::from_bytes(&known["pk"]).expect("the RFC's key");
        assert!(public.verify_without_context(&known["m"], &known["s"]));
        assert!(!public.verify_without_context(&known["m"], &known["sWithContext"]));
        let signing = key(5);
        let signature = signing
            .sign_without_context(b"signed attributes")
            .expect("signed");
        let public = signing.public();
        assert!(public.verify_without_context(b"signed attributes", signature.as_bytes()));
        assert!(!public.verify(
            Namespace::Ledger,
            b"signed attributes",
            signature.as_bytes()
        ));
        assert!(!public.verify_without_context(b"other attributes", signature.as_bytes()));
    }

    #[test]
    fn the_rfc_s_private_key_gives_its_public_key_and_signs_what_its_public_key_verifies() {
        let known = rfc_10073();
        // RFC 10073's private key: ML-DSA-87's seed, then the P-384
        // ECPrivateKey without its public key -- its version, its 48-byte
        // scalar and P-384's name, in DER -- whose point the key computes.
        let (xi, ecdsa) = known["sk"].split_at(32);
        assert_eq!(atomos_hexadecimal::encode(&ecdsa[..7]), "303e0201010430");
        assert_eq!(
            atomos_hexadecimal::encode(&ecdsa[55..]),
            "a00706052b81040022"
        );
        let scalar = BigNum::from_slice(&ecdsa[7..55]).expect("a number");
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let signing = SigningKey::of(xi, &group, &scalar).expect("the RFC's key");
        assert_eq!(signing.public().to_bytes(), known["pk"]);
        let public = PublicKey::from_bytes(&known["pk"]).expect("the RFC's key");
        let signature = signing
            .sign(Namespace::Ledger, &known["m"])
            .expect("signed");
        assert!(public.verify(Namespace::Ledger, &known["m"], signature.as_bytes()));
    }

    #[test]
    fn the_representative_is_the_rfc_s_with_this_composite_s_label() {
        // Appendix D's second example, M of ten bytes and a context of
        // eight, whose prefix, length, context and SHA-512 are the RFC's;
        // its label is the example's composite's, ours is ours.
        let message = atomos_hexadecimal::decode::<Vec<u8>>("00010203040506070809").expect("hex");
        let context = atomos_hexadecimal::decode::<Vec<u8>>("0813061205162623").expect("hex");
        let made = representative(&field(&context), &message);
        assert_eq!(
            atomos_hexadecimal::encode(&made[..32]),
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
        );
        assert_eq!(&made[..32], PREFIX);
        assert_eq!(&made[32..65], b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
        assert_eq!(
            atomos_hexadecimal::encode(&made[65..74]),
            "080813061205162623"
        );
        assert_eq!(
            atomos_hexadecimal::encode(&made[74..]),
            "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f\
             202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
        );
        assert_eq!(made.len(), 32 + 33 + 1 + 8 + 64);
        assert_eq!(LABEL.len(), 33);
    }

    #[test]
    fn each_namespace_s_context_is_atomos_s_its_length_its_own_and_no_two_alike() {
        // M' holds the context's length before it: every namespace is held
        // here to its own length, to the form `atomos/<namespace>/v1` of
        // the standard's section 3.2, and to a context of its own.
        let contexts: Vec<&str> = Namespace::ALL
            .iter()
            .map(|namespace| {
                assert_eq!(namespace.field(), field(namespace.context()));
                std::str::from_utf8(namespace.context()).expect("ASCII")
            })
            .collect();
        assert_eq!(
            contexts,
            [
                "atomos/ledger/v1",
                "atomos/release-index/v1",
                "atomos/release-timestamp/v1",
                "atomos/release-sums/v1",
                "atomos/release-statement/v1",
                "atomos/release-checks/v1",
                "atomos/release-bill-of-materials/v1",
                "atomos/release-document/v1",
                "atomos/collection-batch/v1",
            ]
        );
        let distinct: std::collections::BTreeSet<_> = contexts.iter().collect();
        assert_eq!(distinct.len(), Namespace::ALL.len());
    }

    #[test]
    fn a_signature_under_one_namespace_verifies_under_it_and_under_no_other() {
        let signing = key(2);
        let public = signing.public();
        for namespace in Namespace::ALL {
            let signature = signing.sign(namespace, b"a list").expect("signed");
            for other in Namespace::ALL {
                assert_eq!(
                    public.verify(other, b"a list", signature.as_bytes()),
                    other == namespace,
                    "{namespace:?} under {other:?}"
                );
            }
        }
    }

    #[test]
    fn the_info_header_is_the_der_of_the_composite_s_algorithm_and_the_key_s_length() {
        // RFC 10073 section 5's SubjectPublicKeyInfo, by X.690's rules: a
        // BIT STRING of the key and a byte of no unused bits, after an
        // AlgorithmIdentifier of the object identifier alone, in a
        // sequence; a length above 255 is 0x82 and two bytes.
        let long = |tag: u8, length: usize| {
            let [high, low] = u16::try_from(length).expect("two bytes").to_be_bytes();
            vec![tag, 0x82, high, low]
        };
        let algorithm = [&[0x30, u8::try_from(OID.len()).expect("short")][..], &OID].concat();
        let bits = [long(0x03, PUBLIC_KEY_LEN + 1), vec![0x00]].concat();
        let inner = algorithm.len() + bits.len() + PUBLIC_KEY_LEN;
        let header = [long(0x30, inner), algorithm, bits].concat();
        assert_eq!(header, INFO_HEADER);
        assert_eq!(PUBLIC_KEY_INFO_LEN, 2710);
        assert_eq!(key(2).public().to_der().len(), PUBLIC_KEY_INFO_LEN);
    }

    #[test]
    fn the_rfc_s_certificate_holds_the_rfc_s_key_as_it_is_written_here() {
        // The SubjectPublicKeyInfo of RFC 10073's test certificate, `x5c`,
        // written by another implementation, is the one written here of the
        // RFC's key, byte for byte, and read back as that key.
        let known = rfc_10073();
        let public = PublicKey::from_bytes(&known["pk"]).expect("the RFC's key");
        let der = public.to_der();
        let certificate = &known["x5c"];
        let at = certificate
            .windows(der.len())
            .position(|window| window == der.as_slice())
            .expect("the certificate holds the key's SubjectPublicKeyInfo");
        assert_eq!(
            PublicKey::read(&certificate[at..at + der.len()]).expect("read"),
            public
        );
        // The certificate is that key's own signature over its
        // TBSCertificate under the empty context (RFC 10073 section 4.3,
        // RFC 5280 4.1): a sequence of the TBSCertificate, the
        // signatureAlgorithm -- the composite's identifier alone -- and a
        // BIT STRING of the signature, each of a two-byte length.
        let element = |at: usize, tag: u8| {
            assert_eq!(certificate[at..at + 2], [tag, 0x82], "{at}");
            let length = usize::from(u16::from_be_bytes([
                certificate[at + 2],
                certificate[at + 3],
            ]));
            (at + 4, at + 4 + length)
        };
        let (start, end) = element(0, 0x30);
        assert_eq!(end, certificate.len());
        let (tbs_start, tbs_end) = element(start, 0x30);
        let tbs = &certificate[tbs_start - 4..tbs_end];
        let algorithm = [&[0x30, 0x0a][..], &OID].concat();
        assert_eq!(certificate[tbs_end..tbs_end + 12], algorithm);
        let (bits, signature_end) = element(tbs_end + 12, 0x03);
        assert_eq!(signature_end, certificate.len());
        assert_eq!(certificate[bits], 0x00);
        let signature = &certificate[bits + 1..];
        assert!((SIGNATURE_MIN..=SIGNATURE_MAX).contains(&signature.len()));
        assert!(public.verifies(&field(b""), tbs, signature));
        assert!(!public.verifies(&field(b"x"), tbs, signature));
    }

    #[test]
    fn a_key_is_written_and_read_back_in_each_of_its_forms() {
        let public = key(2).public();
        let der = public.to_der();
        assert_eq!(&der[..21], INFO_HEADER);
        assert_eq!(der[21..], public.to_bytes());
        assert_eq!(PublicKey::read(&der).expect("read"), public);
        let pem = public.to_pem().expect("written");
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN PUBLIC KEY-----"));
        assert_eq!(lines.last(), Some(&"-----END PUBLIC KEY-----"));
        // 2710 bytes are 3616 characters of base64: 56 lines of 64 and one
        // of 32.
        assert_eq!(lines.len(), 2 + 57);
        assert!(lines[1..57].iter().all(|line| line.len() == 64));
        assert_eq!(lines[57].len(), 32);
        assert_eq!(lines[1..58].concat(), public.to_text());
        assert_eq!(PublicKey::read_pem(pem.as_bytes()).expect("read"), public);
        let text = public.to_text();
        assert_eq!(base64::decode(&text).expect("base64"), der);
        assert_eq!(PublicKey::read_text(&text).expect("read"), public);
    }

    #[test]
    fn a_key_info_of_another_length_header_or_key_is_refused() {
        let der = key(2).public().to_der();
        for length in [0, 21, PUBLIC_KEY_INFO_LEN - 1, PUBLIC_KEY_INFO_LEN + 1] {
            let mut bytes = der.clone();
            bytes.resize(length, 0);
            let said = PublicKey::read(&bytes).expect_err("refused");
            assert!(matches!(said, Unreadable::Info { length: l } if l == length));
        }
        // Each byte of the header changed, the object identifier's among
        // them: ML-DSA-87's alone, 2.16.840.1.101.3.4.3.19, is another
        // algorithm, whatever key follows.
        for at in 0..INFO_HEADER.len() {
            let mut bytes = der.clone();
            bytes[at] ^= 0x01;
            assert!(
                matches!(
                    PublicKey::read(&bytes),
                    Err(Unreadable::Info { length: 2710 })
                ),
                "{at}"
            );
        }
        assert_eq!(
            PublicKey::read(&der[1..]).expect_err("refused").to_string(),
            "a composite SubjectPublicKeyInfo is 2710 bytes of DER beginning with the \
             composite's algorithm, and these 2709 bytes are not one"
        );
        // The header right and the key not: what the key's reader says.
        let mut compressed = der.clone();
        compressed[21 + ML_DSA_PUBLIC] = 0x02;
        assert!(matches!(
            PublicKey::read(&compressed),
            Err(Unreadable::Compressed { first: 0x02 })
        ));
    }

    #[test]
    fn a_pem_block_of_another_label_with_header_lines_or_none_is_refused() {
        let public = key(2).public();
        let pem = public.to_pem().expect("written");
        let relabelled = pem.replace("PUBLIC KEY", "CERTIFICATE");
        let said = PublicKey::read_pem(relabelled.as_bytes()).expect_err("refused");
        assert!(matches!(&said, Unreadable::Label { label } if label == "CERTIFICATE"));
        assert_eq!(
            said.to_string(),
            "a composite public key's PEM block is labelled PUBLIC KEY, and this one \
             \"CERTIFICATE\""
        );
        let headed = pem.replacen(
            "-----BEGIN PUBLIC KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\nProc-Type: 4,CRL\n\n",
            1,
        );
        let said = PublicKey::read_pem(headed.as_bytes()).expect_err("refused");
        assert!(matches!(said, Unreadable::Header));
        assert_eq!(
            said.to_string(),
            "a composite public key's PEM block has no header lines, and this one has"
        );
        for text in ["", "-----BEGIN PUBLIC KEY-----\n", &pem[..pem.len() - 10]] {
            let said = PublicKey::read_pem(text.as_bytes()).expect_err("refused");
            assert!(matches!(said, Unreadable::Pem { .. }), "{text}");
            assert!(said.to_string().starts_with("no PEM block: "));
        }
        // A block of the key's raw bytes, not its SubjectPublicKeyInfo.
        let raw = atomos_openssl::pem::encode(c"PUBLIC KEY", &public.to_bytes()).expect("written");
        assert!(matches!(
            PublicKey::read_pem(raw.as_bytes()),
            Err(Unreadable::Info { length: 2689 })
        ));
        // Text around the block is OpenSSL's to skip, as RFC 7468 reads it,
        // up to a file of 16 KiB; a longer file is refused unread.
        let around = format!("the release key\n{pem}\n");
        assert_eq!(
            PublicKey::read_pem(around.as_bytes()).expect("read"),
            public
        );
        let mut longest = pem.clone().into_bytes();
        longest.resize(PEM_LONGEST, b'\n');
        assert_eq!(PublicKey::read_pem(&longest).expect("read"), public);
        longest.push(b'\n');
        let said = PublicKey::read_pem(&longest).expect_err("refused");
        assert!(matches!(said, Unreadable::Oversized { length: 16_385 }));
        assert_eq!(
            said.to_string(),
            "a composite public key's PEM file is at most 16384 bytes, and this one is 16385"
        );
    }

    #[test]
    fn a_key_s_text_written_otherwise_is_refused() {
        let public = key(2).public();
        let text = public.to_text();
        let wrapped = format!("{}\n{}", &text[..64], &text[64..]);
        for written in [
            format!(" {text}"),
            format!("{text}\n"),
            format!("{text}AAAA"),
            wrapped,
            text.trim_end_matches('=').to_owned(),
            text.replace('A', "!"),
        ] {
            let said = PublicKey::read_text(&written).expect_err("refused");
            assert!(matches!(said, Unreadable::Text), "{written:?}");
        }
        assert_eq!(
            Unreadable::Text.to_string(),
            "a composite public key's text is its SubjectPublicKeyInfo in base64, padded, on \
             one line, and this is not"
        );
        // The raw key's base64, and no text at all, are text written right
        // of no key info.
        assert!(matches!(
            PublicKey::read_text(&base64::encode(&public.to_bytes())),
            Err(Unreadable::Info { length: 2689 })
        ));
        assert!(matches!(
            PublicKey::read_text(""),
            Err(Unreadable::Info { length: 0 })
        ));
    }

    #[test]
    fn the_fingerprint_is_sha_512_over_the_key_info_and_names_one_key() {
        let public = key(2).public();
        let fingerprint = public.fingerprint();
        assert_eq!(
            fingerprint.as_bytes(),
            &atomos_openssl::sha::sha512(&public.to_der())
        );
        assert_ne!(fingerprint, key(3).public().fingerprint());
        let written = fingerprint.to_string();
        assert_eq!(written.len(), 128);
        assert!(
            written
                .bytes()
                .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_eq!(written, atomos_hexadecimal::encode(fingerprint.as_bytes()));
        assert_eq!(
            format!("{fingerprint:?}"),
            format!("Fingerprint({written})")
        );
    }

    #[test]
    fn a_signature_of_a_signature_s_length_is_read_from_its_bytes_and_no_other() {
        for length in [SIGNATURE_MIN, SIGNATURE_MAX] {
            let read = Signature::read(&vec![0x30; length]).expect("read");
            assert_eq!(read.as_bytes().len(), length);
        }
        for length in [0, SIGNATURE_MIN - 1, SIGNATURE_MAX + 1] {
            let said = Signature::read(&vec![0; length]).expect_err("refused");
            assert!(matches!(said, Malformed::Length { length: l } if l == length));
            assert_eq!(
                said.to_string(),
                format!("a composite signature is 4635 to 4731 bytes, and this one is {length}")
            );
        }
    }

    #[test]
    fn a_sig_file_is_its_signature_s_bytes_beside_what_it_signs() {
        assert_eq!(
            beside(std::path::Path::new("release/SHA512SUMS")),
            std::path::Path::new("release/SHA512SUMS.sig")
        );
        assert_eq!(
            beside(std::path::Path::new("model.json")),
            std::path::Path::new("model.json.sig")
        );
        assert_eq!(EXTENSION, "sig");
        let signing = key(2);
        let signature = signing
            .sign(Namespace::ReleaseSums, b"sums")
            .expect("signed");
        let read = Signature::read_from(signature.as_bytes()).expect("read");
        assert_eq!(read.as_bytes(), signature.as_bytes());
        assert!(
            signing
                .public()
                .verify(Namespace::ReleaseSums, b"sums", read.as_bytes())
        );
        // A file longer than any signature is refused after one byte more
        // than the longest is read; a short one by its length.
        let mut long = signature.as_bytes().to_vec();
        long.resize(SIGNATURE_MAX + 1, 0);
        let said = Signature::read_from(long.as_slice()).expect_err("refused");
        assert!(matches!(said, Malformed::Longer));
        assert_eq!(
            said.to_string(),
            "a composite signature is at most 4731 bytes, and this one is longer"
        );
        let mut endless = std::io::repeat(0x30);
        assert!(matches!(
            Signature::read_from(&mut endless),
            Err(Malformed::Longer)
        ));
        assert!(matches!(
            Signature::read_from(&signature.as_bytes()[..100]),
            Err(Malformed::Length { length: 100 })
        ));
        // A reader that fails says so.
        let said = Signature::read_from(Failing).expect_err("refused");
        assert!(matches!(said, Malformed::Unread(_)));
        assert_eq!(
            said.to_string(),
            "the composite signature could not be read"
        );
    }

    #[test]
    fn a_signature_s_text_is_its_base64_and_nothing_written_otherwise() {
        let signature = key(2).sign(Namespace::Ledger, b"m").expect("signed");
        let text = signature.to_text();
        assert_eq!(base64::decode(&text).expect("base64"), signature.as_bytes());
        assert_eq!(
            Signature::read_text(&text).expect("read").as_bytes(),
            signature.as_bytes()
        );
        // Each change below is written by no writer of any signature: white
        // space, padding where none belongs or a character cut off, a text
        // longer than the longest signature's, no base64.
        for written in [
            format!("{text}\n"),
            format!(" {text}"),
            format!("{text}="),
            text[..text.len() - 1].to_owned(),
            "A".repeat(SIGNATURE_MAX.div_ceil(3) * 4 + 4),
            "!".to_owned(),
        ] {
            assert!(
                matches!(Signature::read_text(&written), Err(Malformed::Text)),
                "{written:?}"
            );
        }
        assert!(matches!(
            Signature::read_text(&base64::encode(&[0; 12])),
            Err(Malformed::Length { length: 12 })
        ));
        assert_eq!(
            Malformed::Text.to_string(),
            "a composite signature's text is its bytes in base64, padded, on one line, and this \
             is not"
        );
    }

    /// The line of atomos's own known answers that holds the signature,
    /// before its text.
    const SIGNED: &str = "s atomos/ledger/v1 ";

    /// How `kept`, atomos's own known answers as kept, holds to `made`, this
    /// run's: alike where `kept` is `made` byte for byte with the kept
    /// signature in place of this run's -- a hedged signature differs from
    /// run to run -- and `public` verifies it over `message`; otherwise the
    /// test says nothing, and they differ as text does.
    fn vectors_alike(
        kept: &[u8],
        made: &str,
        public: &PublicKey,
        message: &[u8],
    ) -> Option<atomos_testkit::golden::Judged> {
        let kept = std::str::from_utf8(kept).ok()?;
        let text = kept.lines().find_map(|line| line.strip_prefix(SIGNED))?;
        let ours = made.lines().find_map(|line| line.strip_prefix(SIGNED))?;
        let signature = Signature::read_text(text).ok()?;
        let with_the_kept =
            made.replacen(&format!("{SIGNED}{ours}"), &format!("{SIGNED}{text}"), 1);
        (with_the_kept == kept && public.verify(Namespace::Ledger, message, signature.as_bytes()))
            .then(|| {
                atomos_testkit::golden::Judged::Alike(
                    "a hedged signature made anew; the one kept verified by the key".to_owned(),
                )
            })
    }

    /// The breakers of [`vectors_alike`] (REQ-CI-796): a signature made
    /// anew by the key is alike; another line, a signature over another
    /// message, line ends of another form and a file without its last line's
    /// end each differ, so that blessing writes this run's and a comparison
    /// is red.
    ///
    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn the_known_answers_are_alike_where_their_signature_alone_is_drawn_anew() {
        let message = b"The quick brown fox jumps over the lazy dog.";
        let signing = key(2);
        let public = signing.public();
        let signed = |message: &[u8]| {
            signing
                .sign(Namespace::Ledger, message)
                .expect("signed")
                .to_text()
        };
        let written = |signature: &str| format!("spki {}\n{SIGNED}{signature}\n", public.to_text());
        let made = written(&signed(message));
        let anew = written(&signed(message));
        assert_ne!(anew, made, "a hedged signature drawn anew");
        assert!(vectors_alike(anew.as_bytes(), &made, &public, message).is_some());
        let other_line = anew.replacen("spki ", "spki x", 1);
        let other_message = written(&signed(b"another message"));
        let crlf = anew.replace('\n', "\r\n");
        let unended = anew.trim_end_matches('\n').to_owned();
        for kept in [other_line, other_message, crlf, unended] {
            assert_eq!(
                vectors_alike(kept.as_bytes(), &made, &public, message),
                None,
                "{kept:?}"
            );
        }
    }

    /// atomos's own known answers (the standard's section 3.2), blessed
    /// from a run of this code with `ATOMOS_BLESS=1` and held to it ever
    /// after: M' of the RFC's message under each namespace, the
    /// `SubjectPublicKeyInfo` and fingerprint of the key of the seed of twos,
    /// and one signature by it, which is hedged and so only verified.
    #[test]
    fn atomos_s_own_vectors_are_the_ones_blessed() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("data/composite/atomos-MLDSA87-ECDSA-P384-SHA512.txt");
        let message = b"The quick brown fox jumps over the lazy dog.";
        let signing = key(2);
        let public = signing.public();
        let mut lines: Vec<String> = Namespace::ALL
            .into_iter()
            .map(|namespace| {
                let context = std::str::from_utf8(namespace.context()).expect("ASCII");
                let made = representative(namespace.field(), message);
                format!("m' {context} {}", base64::encode(&made))
            })
            .collect();
        lines.push(format!("spki {}", public.to_text()));
        lines.push(format!("fingerprint {}", public.fingerprint()));
        let signature = signing
            .sign(Namespace::Ledger, message)
            .expect("signed")
            .to_text();
        lines.push(format!("{SIGNED}{signature}"));
        let made = lines.join("\n") + "\n";
        // A hedged signature differs from run to run: the one kept is alike
        // where the key verifies it, so that blessing twice writes nothing
        // (REQ-CI-796).
        atomos_testkit::golden::held_by(&path, &made, |kept| {
            vectors_alike(kept, &made, &public, message)
        });
        let blessed = std::fs::read_to_string(&path).expect("held");
        let mut representatives = 0;
        for line in blessed.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            match fields.as_slice() {
                ["m'", context, value] => {
                    let namespace = Namespace::ALL
                        .into_iter()
                        .find(|namespace| namespace.context() == context.as_bytes())
                        .expect("a namespace");
                    let made = representative(namespace.field(), message);
                    assert_eq!(base64::encode(&made), *value, "{context}");
                    // M' is the prefix, the label, the context's field and
                    // SHA-512 of the message, as the RFC builds it.
                    assert_eq!(
                        made,
                        [
                            &PREFIX[..],
                            LABEL,
                            &field(context.as_bytes()),
                            &atomos_openssl::sha::sha512(message)
                        ]
                        .concat()
                    );
                    representatives += 1;
                }
                ["spki", value] => assert_eq!(public.to_text(), *value),
                ["fingerprint", value] => assert_eq!(public.fingerprint().to_string(), *value),
                ["s", "atomos/ledger/v1", value] => {
                    let signature = Signature::read_text(value).expect("a signature");
                    assert!(public.verify(Namespace::Ledger, message, signature.as_bytes()));
                }
                _ => panic!("a line of no field: {line}"),
            }
        }
        assert_eq!(representatives, Namespace::ALL.len());
        assert_eq!(blessed.lines().count(), Namespace::ALL.len() + 3);
    }

    #[test]
    fn a_seed_gives_its_key_every_time_and_another_seed_another() {
        let one = key(2);
        assert_eq!(one.public(), key(2).public());
        assert_ne!(one.public(), key(3).public());
        let written = one.public().to_bytes();
        assert_eq!(written.len(), PUBLIC_KEY_LEN);
        assert_eq!(written[2592], 0x04);
        // Blessed from a run of this code on 2026-12-23, and held to
        // OpenSSL's own commands by
        // `the_key_of_a_seed_is_the_one_openssl_s_commands_derive`.
        assert_eq!(
            atomos_hexadecimal::encode(atomos_openssl::sha::sha512(&written)),
            "09575eb065abdeb170051ae5e96524ec4cd9d670ae88a4914f1b58f051e6b3db\
             88db984147a075da57c1b0b17df8ec5b8f16157421460f15e390366cee1740e8"
        );
    }

    #[test]
    fn the_ecdsa_half_s_point_is_the_seed_s_p384_scalar_times_the_generator() {
        // The scalar is `derive`'s one P-384 scalar of the seed under the
        // composite's label (roadmap M4.31), and the key's point that
        // scalar times the generator: one point for each scalar.
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut context = BigNumContext::new_secure().expect("a context");
        let scalar = crate::derive::p384_scalar(&[2; 32], b"atomos composite ecdsa-p384 v1")
            .expect("a scalar");
        let mut point = EcPoint::new(&group).expect("a point");
        point
            .mul_generator(&group, &scalar, &mut context)
            .expect("multiplied");
        let written = point
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
            .expect("written");
        assert_eq!(key(2).public().to_bytes()[ML_DSA_PUBLIC..], written);
    }

    #[test]
    fn a_signing_key_says_nothing_of_itself_when_it_is_printed() {
        let signing = key(2);
        assert_eq!(format!("{signing:?}"), "SigningKey(withheld)");
        let public = signing.public();
        let written = public.to_bytes();
        assert_eq!(
            format!("{public:?}"),
            format!(
                "PublicKey({}.., {}..)",
                atomos_hexadecimal::encode(&written[..8]),
                atomos_hexadecimal::encode(&written[2592..2600])
            )
        );
        let signature = signing.sign(Namespace::Ledger, b"m").expect("signed");
        let length = signature.as_bytes().len();
        assert_eq!(
            format!("{signature:?}"),
            format!("Signature({length} bytes)")
        );
    }

    #[test]
    fn the_ecdsa_half_signs_with_rfc_6979_s_nonce_as_its_known_answers_say() {
        // RFC 6979 A.2.6: P-384's key x, and the signatures (r, s) of
        // "sample" and "test" with SHA-384, which only its deterministic
        // nonce gives; written here as DER writes them, each number of 49
        // bytes behind its sign's zero.
        let scalar = BigNum::from_hex_str(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8\
             96D5724E4C70A825F872C9EA60D2EDF5",
        )
        .expect("x");
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let signing = SigningKey::of(&[0; 32], &group, &scalar).expect("a key");
        assert_eq!(
            atomos_hexadecimal::encode_upper(&signing.public().to_bytes()[ML_DSA_PUBLIC..]),
            "04EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
             DEF8F0EA9055866064A254515480BC13\
             8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1\
             288B231C3AE0D4FE7344FD2533264720"
        );
        for (message, r, s) in [
            (
                &b"sample"[..],
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
                 81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
                 A329C145786E679E7B82C71A38628AC8",
            ),
            (
                b"test",
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB\
                 0542A7F0812998DA8F1DD3CA3CF023DB",
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0\
                 6A739F040649A667BF3B828246BAA5A5",
            ),
        ] {
            let signed = signing.ecdsa_signed(message).expect("signed");
            assert_eq!(
                atomos_hexadecimal::encode_upper(signed),
                format!("3066023100{r}023100{s}"),
                "{}",
                String::from_utf8_lossy(message)
            );
        }
    }

    #[test]
    fn ecdsa_s_half_is_deterministic_and_ml_dsa_s_hedged() {
        let signing = key(2);
        let one = signing
            .sign(Namespace::Ledger, b"a checkpoint")
            .expect("signed");
        let other = signing
            .sign(Namespace::Ledger, b"a checkpoint")
            .expect("signed");
        let (one, other) = (one.into_bytes(), other.into_bytes());
        assert_ne!(one[..4627], other[..4627]);
        assert_eq!(one[4627..], other[4627..]);
        let public = signing.public();
        for signature in [&one, &other] {
            assert!((SIGNATURE_MIN..=SIGNATURE_MAX).contains(&signature.len()));
            assert!(public.verify(Namespace::Ledger, b"a checkpoint", signature));
        }
        // RFC 10073 section 9.2.2: the halves of two signatures of one
        // message recombine, which is why nothing is named by them.
        let mut recombined = other[..4627].to_vec();
        recombined.extend_from_slice(&one[4627..]);
        assert!(public.verify(Namespace::Ledger, b"a checkpoint", &recombined));
    }

    #[test]
    fn a_signature_verifies_under_its_namespace_its_message_and_its_key_alone() {
        let signing = key(2);
        let public = signing.public();
        let message = b"a checkpoint";
        let signature = signing.sign(Namespace::Ledger, message).expect("signed");
        let signature = signature.as_bytes();
        assert!(public.verify(Namespace::Ledger, message, signature));
        assert!(public.verifies(&field(b"atomos/ledger/v1"), message, signature));
        for context in [&b""[..], b"atomos/release/v1", b"atomos/ledger/v2"] {
            assert!(!public.verifies(&field(context), message, signature));
        }
        assert!(!public.verify(Namespace::Ledger, b"a checkpoinT", signature));
        assert!(
            !key(3)
                .public()
                .verify(Namespace::Ledger, message, signature)
        );
        // Halves of two keys over one message: each key refuses.
        let other = key(3).sign(Namespace::Ledger, message).expect("signed");
        let mut mixed = signature[..4627].to_vec();
        mixed.extend_from_slice(&other.as_bytes()[4627..]);
        assert!(!public.verify(Namespace::Ledger, message, &mixed));
        assert!(!key(3).public().verify(Namespace::Ledger, message, &mixed));
    }

    #[test]
    fn a_changed_bit_a_half_alone_or_a_length_out_of_bounds_verifies_not() {
        let signing = key(2);
        let public = signing.public();
        let message = b"a checkpoint";
        let signature = signing
            .sign(Namespace::Ledger, message)
            .expect("signed")
            .into_bytes();
        let refused = |bytes: &[u8]| !public.verify(Namespace::Ledger, message, bytes);
        // A bit flipped in ML-DSA's half, at its start and its end, and in
        // ECDSA's, in its header, in r and at the end of s.
        for at in [0, 4626, 4627, 4627 + 5, signature.len() - 1] {
            let mut flipped = signature.clone();
            flipped[at] ^= 0x01;
            assert!(refused(&flipped), "{at}");
        }
        // Each half alone, and ML-DSA's with ECDSA's own twice.
        assert!(refused(&signature[..4627]));
        assert!(refused(&signature[4627..]));
        let mut twice = signature[..4627].to_vec();
        twice.extend_from_slice(&signature[..4627]);
        assert!(refused(&twice));
        // A byte after the DER, a byte short, none.
        let mut longer = signature.clone();
        longer.push(0);
        assert!(refused(&longer));
        assert!(refused(&signature[..signature.len() - 1]));
        assert!(refused(&[]));
        // Out of bounds: refused before OpenSSL is asked, whatever is in
        // them; the bounds themselves are RFC 10073's.
        assert_eq!((SIGNATURE_MIN, SIGNATURE_MAX), (4635, 4731));
        let mut short = signature[..4627].to_vec();
        short.extend_from_slice(&[0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01]);
        assert_eq!(short.len(), 4634);
        assert!(refused(&short));
        let mut long = signature.clone();
        long.resize(4732, 0);
        assert!(refused(&long));
    }

    #[test]
    fn a_public_key_of_another_length_a_compressed_point_or_one_off_the_curve_is_refused() {
        let written = key(2).public().to_bytes();
        for length in [0, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
            let mut bytes = written.clone();
            bytes.resize(length, 0);
            let said = PublicKey::from_bytes(&bytes).expect_err("refused");
            assert!(matches!(said, Unreadable::Length { length: l } if l == length));
            assert_eq!(
                said.to_string(),
                format!("a composite public key is 2689 bytes, and these are {length}")
            );
        }
        // A hybrid point (0x06, 0x07) is as long as an uncompressed one.
        for first in [0x02, 0x06, 0x07, 0x00] {
            let mut bytes = written.clone();
            bytes[2592] = first;
            let said = PublicKey::from_bytes(&bytes).expect_err("refused");
            assert!(matches!(said, Unreadable::Compressed { first: f } if f == first));
        }
        let mut hybrid = written.clone();
        hybrid[2592] = 0x06;
        assert_eq!(
            PublicKey::from_bytes(&hybrid)
                .expect_err("refused")
                .to_string(),
            "the P-384 point of a composite public key is written uncompressed, beginning with \
             0x04, and this one begins with 0x06"
        );
        // Below the composite's own check, the binding refuses the same
        // point in its hybrid form too: SEC 1 section 2.3.3's 0x06 or 0x07,
        // the parity of y in the tag, a point on the curve all the same.
        let mut hybrid = written.clone();
        hybrid[2592] = 0x06 | (written[PUBLIC_KEY_LEN - 1] & 1);
        assert!(PublicKey::of_halves(hybrid.into()).is_err());
        let mut off = written.clone();
        off[PUBLIC_KEY_LEN - 1] ^= 0x01;
        let said = PublicKey::from_bytes(&off).expect_err("refused");
        assert!(
            matches!(said, Unreadable::Refused { .. }),
            "{}",
            atomos_error::said(&said)
        );
        assert!(
            said.to_string()
                .starts_with("a half of the composite public key is no key: "),
            "{}",
            atomos_error::said(&said)
        );
        assert_eq!(
            PublicKey::from_bytes(&written).expect("a key").to_bytes(),
            written
        );
    }

    #[test]
    fn a_refusal_says_what_openssl_said() {
        let refused =
            || crate::Refused::from(BigNum::from_hex_str("not hexadecimal").expect_err("refused"));
        let said = refused().to_string();
        assert_eq!(
            Unmade { why: refused() }.to_string(),
            format!("the composite signing key could not be made from its seed: {said}")
        );
        assert_eq!(
            Unsigned { why: refused() }.to_string(),
            format!("the composite signature could not be made: {said}")
        );
    }

    #[test]
    #[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
    fn the_key_of_a_seed_is_the_one_openssl_s_commands_derive() {
        let directory = crate::tls::tests::directory("signature-seed");
        let at = directory.path();
        let seed = "02".repeat(32);
        let derived = |digest: &str, label: &str, length: &str| {
            let done = atomos_testkit::run::command("openssl")
                .args(["kdf", "-binary", "-keylen", length, "-kdfopt"])
                .arg(format!("digest:{digest}"))
                .args(["-kdfopt", &format!("hexkey:{seed}"), "-kdfopt"])
                .arg(format!("info:{label}"))
                .args(["-kdfopt", "mode:EXTRACT_AND_EXPAND", "HKDF"])
                .output()
                .expect("openssl runs");
            assert!(
                done.status.success(),
                "{}",
                String::from_utf8_lossy(&done.stderr)
            );
            done.stdout
        };
        // ML-DSA-87's key from its seed, by `openssl genpkey`.
        let xi = derived("SHA256", "atomos composite ml-dsa-87 v1", "32");
        crate::tls::tests::openssl(
            at,
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-87",
                "-pkeyopt",
                &format!("hexseed:{}", atomos_hexadecimal::encode(&xi)),
                "-out",
                "ml-dsa.pem",
            ],
        );
        crate::tls::tests::openssl(
            at,
            &[
                "pkey",
                "-in",
                "ml-dsa.pem",
                "-pubout",
                "-outform",
                "DER",
                "-out",
                "ml-dsa.der",
            ],
        );
        // P-384's from FIPS 186-5's reduction of HKDF-SHA-384's bytes, as
        // an ECPrivateKey without its public key, which `openssl ec` adds.
        let wide = derived("SHA384", "atomos composite ecdsa-p384 v1", "56");
        let mut context = BigNumContext::new().expect("a context");
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut order = BigNum::new().expect("a number");
        group.order(&mut order, &mut context).expect("the order");
        let mut less_one = BigNum::new().expect("a number");
        less_one
            .checked_sub(&order, &BigNum::from_u32(1).expect("one"))
            .expect("n - 1");
        let mut scalar = BigNum::new().expect("a number");
        let whole = BigNum::from_slice(&wide).expect("a number");
        scalar
            .nnmod(&whole, &less_one, &mut context)
            .expect("reduced");
        scalar.add_word(1).expect("added");
        let mut der = atomos_hexadecimal::decode::<Vec<u8>>("303e0201010430").expect("hex");
        der.extend(scalar.to_vec_padded(48).expect("48 bytes"));
        der.extend(atomos_hexadecimal::decode::<Vec<u8>>("a00706052b81040022").expect("hex"));
        std::fs::write(at.join("p384.der"), der).expect("written");
        crate::tls::tests::openssl(
            at,
            &[
                "ec", "-inform", "DER", "-in", "p384.der", "-pubout", "-outform", "DER", "-out",
                "p384.pub",
            ],
        );
        let ml_dsa = std::fs::read(at.join("ml-dsa.der")).expect("read");
        let point = std::fs::read(at.join("p384.pub")).expect("read");
        let mut expected = ml_dsa[ml_dsa.len() - 2592..].to_vec();
        expected.extend_from_slice(&point[point.len() - 97..]);
        assert_eq!(key(2).public().to_bytes(), expected);
    }

    #[test]
    #[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
    fn openssl_s_commands_verify_each_half_over_the_representative() {
        let directory = crate::tls::tests::directory("signature-halves");
        let at = directory.path();
        let signing = key(2);
        let written = signing.public().to_bytes();
        let message = b"a checkpoint";
        let signature = signing
            .sign(Namespace::Ledger, message)
            .expect("signed")
            .into_bytes();
        // M', as a shell script writes it with OpenSSL's commands alone (the
        // standard's section 3.2): the prefix,
        // the label, the context's length and the context, and SHA-512.
        let mut representative = b"CompositeAlgorithmSignatures2025".to_vec();
        representative.extend_from_slice(b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
        representative.push(16);
        representative.extend_from_slice(b"atomos/ledger/v1");
        representative.extend_from_slice(&atomos_openssl::sha::sha512(message));
        // Each half's SubjectPublicKeyInfo: its fixed DER prefix (RFC
        // 10073's Appendix C), then the key.
        let mut ml_dsa =
            atomos_hexadecimal::decode::<Vec<u8>>("30820a32300b060960864801650304031303820a2100")
                .expect("hex");
        ml_dsa.extend_from_slice(&written[..2592]);
        let mut point =
            atomos_hexadecimal::decode::<Vec<u8>>("3076301006072a8648ce3d020106052b81040022036200")
                .expect("hex");
        point.extend_from_slice(&written[2592..]);
        for (name, bytes) in [
            ("m.bin", representative.as_slice()),
            ("ml-dsa.der", &ml_dsa),
            ("p384.der", &point),
            ("ml-dsa.sig", &signature[..4627]),
            ("p384.sig", &signature[4627..]),
        ] {
            std::fs::write(at.join(name), bytes).expect("written");
        }
        crate::tls::tests::openssl(
            at,
            &[
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "ml-dsa.der",
                "-in",
                "m.bin",
                "-sigfile",
                "ml-dsa.sig",
                "-pkeyopt",
                "context-string:COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            ],
        );
        crate::tls::tests::openssl(
            at,
            &[
                "dgst",
                "-sha384",
                "-keyform",
                "DER",
                "-verify",
                "p384.der",
                "-signature",
                "p384.sig",
                "m.bin",
            ],
        );
    }

    #[test]
    #[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
    fn openssl_s_commands_read_the_pem_as_a_subject_public_key_info_of_the_composite() {
        // The file form read with OpenSSL's commands alone, as a shell script
        // reads it (the standard's section 3.2): OpenSSL's
        // base64 decodes the block, and its ASN.1 parser finds a sequence of
        // the algorithm's identifier, 1.3.6.1.5.5.7.6.49, its parameters
        // absent, and a BIT STRING of the key.
        let directory = crate::tls::tests::directory("signature-pem");
        let at = directory.path();
        let public = key(2).public();
        std::fs::write(at.join("key.pem"), public.to_pem().expect("written")).expect("written");
        let parsed = atomos_testkit::run::command("openssl")
            .args(["asn1parse", "-inform", "PEM", "-in", "key.pem"])
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            parsed.status.success(),
            "{}",
            String::from_utf8_lossy(&parsed.stderr)
        );
        let said = String::from_utf8_lossy(&parsed.stdout);
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 4, "{said}");
        assert!(
            lines[0].contains("d=0  hl=4 l=2706 cons: SEQUENCE"),
            "{said}"
        );
        assert!(
            lines[1].contains("d=1  hl=2 l=  10 cons: SEQUENCE"),
            "{said}"
        );
        assert!(
            lines[2].contains("prim: OBJECT") && lines[2].contains(":1.3.6.1.5.5.7.6.49"),
            "{said}"
        );
        assert!(
            lines[3].contains("d=1  hl=4 l=2690 prim: BIT STRING"),
            "{said}"
        );
        crate::tls::tests::openssl(at, &["base64", "-d", "-in", "key.pem", "-out", "key.der"]);
        // `openssl base64 -d` reads the block's lines alone, the first and
        // last skipped as no base64: the DER the key writes.
        let decoded = std::fs::read(at.join("key.der")).expect("read");
        assert_eq!(decoded, public.to_der());
        // The fingerprint is what OpenSSL's own SHA-512 command says of the
        // DER.
        let digest = atomos_testkit::run::command("openssl")
            .args(["dgst", "-sha512", "-r", "key.der"])
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            digest.status.success(),
            "{}",
            String::from_utf8_lossy(&digest.stderr)
        );
        let said = String::from_utf8_lossy(&digest.stdout);
        assert_eq!(
            said.split(' ').next(),
            Some(public.fingerprint().to_string().as_str()),
            "{said}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever is signed verifies, and a message with any one byte
        /// changed does not.
        #[test]
        fn any_message_signed_verifies_and_changed_in_one_byte_verifies_not(
            message in proptest::collection::vec(any::<u8>(), 0..512),
            at in any::<prop::sample::Index>(),
            change in 1u8..,
        ) {
            let signing = key(2);
            let public = signing.public();
            let signature = signing.sign(Namespace::Ledger, &message).expect("signed");
            prop_assert!(public.verify(Namespace::Ledger, &message, signature.as_bytes()));
            if !message.is_empty() {
                let mut changed = message.clone();
                changed[at.index(message.len())] ^= change;
                prop_assert!(!public.verify(Namespace::Ledger, &changed, signature.as_bytes()));
            }
        }

        /// Any bytes are read as a key or refused, and none of a length
        /// within the bounds verifies: nothing panics.
        #[test]
        fn any_bytes_are_refused_as_a_key_or_a_signature(
            bytes in proptest::collection::vec(any::<u8>(), 0..=SIGNATURE_MAX + 1),
        ) {
            let public = key(2).public();
            prop_assert!(!public.verify(Namespace::Ledger, b"m", &bytes));
            if let Ok(read) = PublicKey::from_bytes(&bytes) {
                prop_assert_eq!(read.to_bytes(), bytes);
            }
        }

        /// Any bytes are read as a key's `SubjectPublicKeyInfo`, its PEM
        /// block or its text, or refused, and a key read is written back as
        /// those bytes: nothing panics.
        #[test]
        fn any_bytes_are_read_as_a_key_in_its_forms_and_written_back_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..=PUBLIC_KEY_INFO_LEN + 1),
            at in any::<prop::sample::Index>(),
            change in 1u8..,
        ) {
            let mut changed = key(2).public().to_der();
            changed[at.index(PUBLIC_KEY_INFO_LEN)] ^= change;
            for bytes in [bytes, changed] {
                if let Ok(read) = PublicKey::read(&bytes) {
                    prop_assert_eq!(read.to_der(), bytes.clone());
                }
                if let Ok(read) = PublicKey::read_pem(&bytes) {
                    prop_assert_eq!(read.to_der().len(), PUBLIC_KEY_INFO_LEN);
                }
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if let Ok(read) = PublicKey::read_text(&text) {
                    prop_assert_eq!(read.to_text(), text.clone());
                }
                if let Ok(read) = Signature::read_text(&text) {
                    prop_assert_eq!(read.to_text(), text);
                }
            }
        }

        /// Bytes of a key's length -- any, or a key's with one byte
        /// changed -- are read as a key and written back as themselves, or
        /// refused: nothing panics.
        #[test]
        fn bytes_of_a_key_s_length_are_read_back_as_themselves_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), PUBLIC_KEY_LEN),
            at in any::<proptest::sample::Index>(),
            change in 1u8..,
        ) {
            let mut changed = key(2).public().to_bytes();
            changed[at.index(PUBLIC_KEY_LEN)] ^= change;
            for bytes in [bytes, changed] {
                if let Ok(read) = PublicKey::from_bytes(&bytes) {
                    prop_assert_eq!(read.to_bytes(), bytes);
                }
            }
        }
    }
}
