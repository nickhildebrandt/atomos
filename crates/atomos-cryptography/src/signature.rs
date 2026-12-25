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

use std::fmt;

use atomos_openssl::bn::{BigNum, BigNumContext, BigNumContextRef, BigNumRef};
use atomos_openssl::ec::{EcGroup, EcGroupRef, EcKey, EcPoint, PointConversionForm};
use atomos_openssl::error::ErrorStack;
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{KeyType, PKey, Private, Public};
use atomos_openssl::pkey_ctx::NonceType;
use atomos_openssl::sign::{Signer, Verifier};
use atomos_secret::{Key, SecretBox};

use crate::derive;
use crate::policy::{Digest, KEY_DERIVATION};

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

/// How many bytes the P-384 scalar is reduced from: its 48 and 64 bits more
/// (FIPS 186-5 A.2.1), so that the reduction's bias is negligible.
const SCALAR_WIDE: usize = 48 + 8;

/// What a signature is about: RFC 10073's application context,
/// `atomos/<namespace>/v1`. A signature made under one verifies under no
/// other. Each further namespace of the standard's section 3.2 --
/// `release`, `update`, `admission` and the others -- is added by the work
/// that signs under it.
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
}

impl Namespace {
    /// The application context it signs under.
    #[must_use]
    pub fn context(self) -> &'static [u8] {
        &self.field()[1..]
    }

    /// The context as M' holds it: its length, one byte, then the context.
    fn field(self) -> &'static [u8] {
        match self {
            Self::Ledger => b"\x10atomos/ledger/v1",
            Self::ReleaseIndex => b"\x17atomos/release-index/v1",
            Self::ReleaseTimestamp => b"\x1batomos/release-timestamp/v1",
        }
    }
}

/// OpenSSL refused to make a key from a seed.
#[derive(Debug, thiserror::Error)]
#[error("the composite signing key could not be made from its seed: {why}")]
pub struct Unmade {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// OpenSSL refused to sign.
#[derive(Debug, thiserror::Error)]
#[error("the composite signature could not be made: {why}")]
pub struct Unsigned {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// Why bytes are no composite public key.
#[derive(Debug, thiserror::Error)]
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
                ML_DSA_SEED,
                xi.expose_secret_mut(),
            )?;
            let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
            let mut context = BigNumContext::new_secure()?;
            let mut wide = SecretBox::new(Box::new([0u8; SCALAR_WIDE]));
            derive::hkdf(
                Digest::Sha384,
                seed.expose_secret(),
                ECDSA_SCALAR,
                wide.expose_secret_mut(),
            )?;
            let scalar = reduced(wide.expose_secret(), &group, &mut context)?;
            Self::of(xi.expose_secret(), &group, &scalar, &mut context)
        })();
        made.map_err(|why| Unmade { why: why.into() })
    }

    /// The composite key of ML-DSA-87's seed `xi` and the P-384 scalar
    /// `scalar` of `group`: RFC 10073's private key, a seed and a scalar,
    /// with the public point the scalar gives.
    fn of(
        xi: &[u8],
        group: &EcGroupRef,
        scalar: &BigNumRef,
        context: &mut BigNumContextRef,
    ) -> Result<Self, ErrorStack> {
        let mut point = EcPoint::new(group)?;
        point.mul_generator(group, scalar, context)?;
        let ecdsa = PKey::from_ec_key(EcKey::from_private_components(group, scalar, &point)?)?;
        let ml_dsa = PKey::private_key_from_seed(KeyType::ML_DSA_87, xi)?;
        let mut written = ml_dsa.raw_public_key()?;
        let point = ecdsa.ec_key()?;
        let mut context = BigNumContext::new()?;
        written.extend(point.public_key().to_bytes(
            point.group(),
            PointConversionForm::UNCOMPRESSED,
            &mut context,
        )?);
        let public = PublicKey::read(written.into_boxed_slice())?;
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
            let mut ecdsa = Signer::new(MessageDigest::sha384(), &self.ecdsa)?;
            ecdsa.set_nonce_type(NonceType::DETERMINISTIC_K)?;
            signature.extend(ecdsa.sign_oneshot_to_vec(&representative)?);
            Ok::<_, ErrorStack>(signature)
        })();
        let signature = signed.map_err(|why| Unsigned { why: why.into() })?;
        Ok(Signature(signature))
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
            hex::encode(&self.bytes[..8]),
            hex::encode(&self.bytes[ML_DSA_PUBLIC..ML_DSA_PUBLIC + 8])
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
        Self::read(bytes.into()).map_err(|why| Unreadable::Refused { why: why.into() })
    }

    /// The key of `bytes`, of [`PUBLIC_KEY_LEN`] bytes, each half as
    /// OpenSSL reads it.
    fn read(bytes: Box<[u8]>) -> Result<Self, ErrorStack> {
        let (ml_dsa, point) = bytes.split_at(ML_DSA_PUBLIC);
        let ml_dsa = PKey::public_key_from_raw_bytes_ex(KeyType::ML_DSA_87, ml_dsa)?;
        let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
        let mut context = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, point, &mut context)?;
        let ecdsa = PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)?;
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

/// FIPS 186-5 A.2.1's scalar of `wide`, of P-384's order n: `wide` mod
/// (n - 1) + 1, from 1 to n - 1 -- the ECDSA half of the key a seed gives
/// ([`SigningKey::from_seed`]), as RFC 10073's private key is a scalar.
/// The number lives on OpenSSL's secure heap, wiped when it goes, and is
/// reduced on OpenSSL's constant-time path. OpenSSL derives no ECDSA key
/// from a seed itself (`EVP_PKEY_fromdata` takes a scalar and leaves the
/// public point unset), so the reduction is written here, of its numbers.
fn reduced(
    wide: &[u8],
    group: &EcGroupRef,
    context: &mut BigNumContextRef,
) -> Result<BigNum, ErrorStack> {
    let mut whole = BigNum::new_secure()?;
    whole.set_const_time();
    whole.copy_from_slice(wide)?;
    let mut order = BigNum::new()?;
    group.order(&mut order, context)?;
    let mut less_one = BigNum::new()?;
    let one = BigNum::from_u32(1)?;
    less_one.checked_sub(&order, &one)?;
    let mut scalar = BigNum::new_secure()?;
    scalar.set_const_time();
    scalar.nnmod(&whole, &less_one, context)?;
    scalar.add_word(1)?;
    Ok(scalar)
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
        LABEL, ML_DSA_PUBLIC, Namespace, OID, PREFIX, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_MAX,
        SIGNATURE_MIN, SigningKey, Unmade, Unreadable, Unsigned, reduced, representative,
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
        assert_eq!(hex::encode(&ecdsa[..7]), "303e0201010430");
        assert_eq!(hex::encode(&ecdsa[55..]), "a00706052b81040022");
        let scalar = BigNum::from_slice(&ecdsa[7..55]).expect("a number");
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut context = BigNumContext::new().expect("a context");
        let signing = SigningKey::of(xi, &group, &scalar, &mut context).expect("the RFC's key");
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
        let message = hex::decode("00010203040506070809").expect("hex");
        let context = hex::decode("0813061205162623").expect("hex");
        let made = representative(&field(&context), &message);
        assert_eq!(
            hex::encode(&made[..32]),
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
        );
        assert_eq!(&made[..32], PREFIX);
        assert_eq!(&made[32..65], b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
        assert_eq!(hex::encode(&made[65..74]), "080813061205162623");
        assert_eq!(
            hex::encode(&made[74..]),
            "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f\
             202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
        );
        assert_eq!(made.len(), 32 + 33 + 1 + 8 + 64);
        assert_eq!(LABEL.len(), 33);
    }

    #[test]
    fn each_namespace_s_context_is_atomos_s_and_its_length_is_its_own() {
        // Requirement: M' holds the context's length before it (RFC 10073
        // section 2.2), the context `atomos/<namespace>/v1` (the standard's
        // section 3.2). Technique: equivalence partitioning, one case per
        // namespace. Oracle: the context's text and its length, counted.
        for (namespace, context) in [
            (Namespace::Ledger, &b"atomos/ledger/v1"[..]),
            (Namespace::ReleaseIndex, b"atomos/release-index/v1"),
            (Namespace::ReleaseTimestamp, b"atomos/release-timestamp/v1"),
        ] {
            assert_eq!(namespace.context(), context);
            assert_eq!(namespace.field(), field(context));
        }
    }

    #[test]
    fn a_signature_under_one_namespace_verifies_under_no_other() {
        // Requirement: one context per kind of signed object (RFC 10073
        // section 3.2's application context). Technique: equivalence
        // partitioning over the namespaces. Oracle: a signature verifies
        // under the namespace it was made under alone.
        let every = [
            Namespace::Ledger,
            Namespace::ReleaseIndex,
            Namespace::ReleaseTimestamp,
        ];
        let signing = key(4);
        let public = signing.public();
        for made in every {
            let signature = signing.sign(made, b"a note").expect("signed");
            for asked in every {
                assert_eq!(
                    public.verify(asked, b"a note", signature.as_bytes()),
                    asked == made,
                    "{made:?} under {asked:?}"
                );
            }
        }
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
            hex::encode(atomos_openssl::sha::sha512(&written)),
            "09575eb065abdeb170051ae5e96524ec4cd9d670ae88a4914f1b58f051e6b3db\
             88db984147a075da57c1b0b17df8ec5b8f16157421460f15e390366cee1740e8"
        );
    }

    #[test]
    fn the_scalar_is_reduced_into_one_to_the_order_less_one() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut context = BigNumContext::new_secure().expect("a context");
        let mut order = BigNum::new().expect("a number");
        group.order(&mut order, &mut context).expect("the order");
        let wide = |number: &BigNum| number.to_vec_padded(56).expect("56 bytes");
        // A number compared by its bytes, as OpenSSL writes them.
        let reduce = |number: &BigNum, context: &mut BigNumContext| {
            reduced(&wide(number), &group, context)
                .expect("reduced")
                .to_vec()
        };
        let mut less_one = BigNum::new().expect("a number");
        less_one
            .checked_sub(&order, &BigNum::from_u32(1).expect("one"))
            .expect("n - 1");
        // Nought and n - 1 are 1; n - 2 is n - 1, the greatest.
        let one = BigNum::from_u32(1).expect("one");
        assert_eq!(
            reduce(&BigNum::new().expect("nought"), &mut context),
            one.to_vec()
        );
        assert_eq!(reduce(&less_one, &mut context), one.to_vec());
        let mut less_two = BigNum::new().expect("a number");
        less_two.checked_sub(&less_one, &one).expect("n - 2");
        assert_eq!(reduce(&less_two, &mut context), less_one.to_vec());
        // The widest, 2^448 - 1, is (2^448 - 1) mod (n - 1) + 1.
        let widest = BigNum::from_slice(&[0xff; 56]).expect("a number");
        let mut expected = BigNum::new().expect("a number");
        expected
            .nnmod(&widest, &less_one, &mut context)
            .expect("reduced");
        expected.add_word(1).expect("added");
        assert_eq!(reduce(&widest, &mut context), expected.to_vec());
        // HKDF-SHA-384's bytes of the seed of twos, as `openssl kdf` gives
        // them (`derive`'s test), make the key's scalar.
        let derived = hex::decode(
            "95bf0b44a8414dbcc429b7f6e5ffdf806d4ed330e58fa4ee13d97b526cafac6b\
             5da67d1239884c5658e331aa4a120aff393f90ea84507078",
        )
        .expect("hex");
        // Its public point, that scalar times the generator, is the key's:
        // one point for each scalar from 1 to n - 1.
        let scalar = reduced(&derived, &group, &mut context).expect("reduced");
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
                hex::encode(&written[..8]),
                hex::encode(&written[2592..2600])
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
                &format!("hexseed:{}", hex::encode(&xi)),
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
        let mut der = hex::decode("303e0201010430").expect("hex");
        der.extend(scalar.to_vec_padded(48).expect("48 bytes"));
        der.extend(hex::decode("a00706052b81040022").expect("hex"));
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
        // M', as the standard's verify-release.sh writes it: the prefix,
        // the label, the context's length and the context, and SHA-512.
        let mut representative = b"CompositeAlgorithmSignatures2025".to_vec();
        representative.extend_from_slice(b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
        representative.push(16);
        representative.extend_from_slice(b"atomos/ledger/v1");
        representative.extend_from_slice(&atomos_openssl::sha::sha512(message));
        // Each half's SubjectPublicKeyInfo: its fixed DER prefix (RFC
        // 10073's Appendix C), then the key.
        let mut ml_dsa = hex::decode("30820a32300b060960864801650304031303820a2100").expect("hex");
        ml_dsa.extend_from_slice(&written[..2592]);
        let mut point = hex::decode("3076301006072a8648ce3d020106052b81040022036200").expect("hex");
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

    proptest! {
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
