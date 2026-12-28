// SPDX-License-Identifier: Apache-2.0

//! The KEM MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 section
//! 4.3) in draft-irtf-cfrg-hybrid-kems-12's CG framework (section 5.5):
//! ML-KEM-1024 beside the nominal group P-384, their two shared secrets
//! joined by the C2PRI combiner, `SHA3-256(ss_PQ || ss_T || ct_T || ek_T ||
//! "MLKEM1024-P384")`; and HPKE's `DeriveKeyPair` of it
//! (draft-ietf-hpke-pq-05 section 4), SHAKE256's labelled derivation of its
//! 32-byte seed (draft-ietf-hpke-hpke-06's `LabeledDerive`).
//!
//! A key pair is its seed's: SHAKE256 expands the seed to ML-KEM-1024's
//! `d` and `z` and to 48 bytes P-384's scalar is sampled from
//! (`expandDecapsKeyG`). A sender's ephemeral scalar is the draft's
//! `RandomScalar(random(48))`: 48 bytes of OpenSSL's private generator,
//! sampled as a seed's are, so that one way makes every P-384 key of the
//! suite; the draft's sampling is held to its vectors by the ephemeral
//! points of appendix B.3.

use atomos_openssl::bn::BigNumContext;
use atomos_openssl::derive::Deriver;
use atomos_openssl::ec::{EcGroup, EcPoint, PointConversionForm};
use atomos_openssl::hash::{Hasher, MessageDigest};
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{PKey, Private, Public};
use atomos_secret::SecretBox;

use crate::{Refused, derive, kem};

/// The length of a public key in bytes, `Npk`: ML-KEM-1024's encapsulation
/// key, then P-384's point.
pub const PUBLIC_KEY: usize = kem::ENCAPSULATION_KEY + POINT;

/// The length of an encapsulated key in bytes, `Nenc`: ML-KEM-1024's
/// ciphertext, then the sender's ephemeral P-384 point.
pub const ENCAPSULATED_KEY: usize = kem::CIPHERTEXT + POINT;

/// The least key material [`PrivateKey::derive`] takes, in bytes: the
/// draft's "SHOULD be at least 32 bytes long" (draft-ietf-hpke-pq-05
/// section 4), held.
pub const KEY_MATERIAL: usize = 32;

/// The length of the KEM's shared secret in bytes, `Nsecret`.
pub(super) const SHARED_SECRET: usize = 32;

/// The length of the KEM's seed in bytes, `Nsk`: a private key in its seed
/// form.
pub(super) const SEED: usize = 32;

/// The length of a P-384 point in SEC 1's uncompressed form (section
/// 2.3.3), `Nelem`: its tag and its two coordinates.
const POINT: usize = 1 + 2 * derive::P384_SCALAR;

/// The tag of SEC 1's uncompressed form, the one the draft takes.
const UNCOMPRESSED: u8 = 0x04;

/// How long a seed is expanded to: ML-KEM-1024's seed and the bytes P-384's
/// scalar is sampled from.
const EXPANDED: usize = kem::SEED + derive::P384_SCALAR;

/// The hybrid KEM's label, the combiner's last input.
const LABEL: &[u8] = b"MLKEM1024-P384";

/// The KEM's `suite_id` in `LabeledDerive`: "KEM" and the KEM's identifier,
/// 0x0051 (draft-ietf-hpke-pq-05 section 4).
const SUITE: &[u8] = b"KEM\x00\x51";

/// The label of `DeriveKeyPair`'s derivation.
const DERIVE_KEY_PAIR: &[u8] = b"DeriveKeyPair";

/// The label's length, `I2OSP(13, 2)`: `lengthPrefixed`'s prefix.
const DERIVE_KEY_PAIR_LENGTH: &[u8] = &[0, 13];

/// The derived seed's length, `I2OSP(32, 2)`.
const SEED_LENGTH: &[u8] = &[0, 32];

// The two lengths are the label's and the seed's: a label or a seed of
// another length would not build.
const _: () = assert!(DERIVE_KEY_PAIR.len() == 13 && SEED == 32);

/// HPKE's version label, in front of every labelled input (RFC 9180
/// section 4).
pub(super) const VERSION: &[u8] = b"HPKE-v1";

/// A recipient's private key: ML-KEM-1024's decapsulation key and P-384's
/// scalar, made from one seed, and its public half.
pub struct PrivateKey {
    /// ML-KEM-1024's decapsulation key, inside OpenSSL.
    ml_kem: kem::DecapsulationKey,
    /// P-384's private key, inside OpenSSL.
    p384: PKey<Private>,
    /// The public half.
    public: PublicKey,
}

impl std::fmt::Debug for PrivateKey {
    /// By its name alone: nothing of the key is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PrivateKey")
    }
}

/// A recipient's public key, `pkR`: ML-KEM-1024's encapsulation key and
/// P-384's point, as its [`PUBLIC_KEY`] bytes write them.
#[derive(Clone)]
pub struct PublicKey {
    /// ML-KEM-1024's encapsulation key.
    ml_kem: kem::EncapsulationKey,
    /// P-384's public key.
    p384: PKey<Public>,
    /// Its encoding.
    bytes: Box<[u8; PUBLIC_KEY]>,
}

impl std::fmt::Debug for PublicKey {
    /// By its name alone, as every key here.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PublicKey")
    }
}

/// An encapsulated key, `enc`: ML-KEM-1024's ciphertext and the sender's
/// ephemeral P-384 point, as its [`ENCAPSULATED_KEY`] bytes write them --
/// what a sender sends beside its messages.
#[derive(Clone)]
pub struct EncapsulatedKey {
    /// The ephemeral point, as a public key.
    p384: PKey<Public>,
    /// Its encoding.
    bytes: Box<[u8; ENCAPSULATED_KEY]>,
}

impl std::fmt::Debug for EncapsulatedKey {
    /// By its name alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncapsulatedKey")
    }
}

impl PrivateKey {
    /// HPKE's `DeriveKeyPair(ikm)` (draft-ietf-hpke-pq-05 section 4): the key
    /// pair `material` derives, the same for the same material every time
    /// -- `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`, the seed,
    /// and the KEM's own `DeriveKeyPair` of it.
    ///
    /// # Errors
    ///
    /// [`Refused`] for material shorter than [`KEY_MATERIAL`], where the
    /// seed's P-384 scalar is out of range (fewer than one seed in 2^192),
    /// and where OpenSSL refuses.
    pub fn derive(material: &SecretBox<[u8]>) -> Result<Self, Refused> {
        Self::from_seed(&seed(material)?)
    }

    /// Its public half.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The KEM's `DeriveKeyPair(seed)` (draft-irtf-cfrg-hybrid-kems-12
    /// section 5.5, `expandDecapsKeyG`): the seed expanded by SHAKE256,
    /// ML-KEM-1024's key from the first 64 bytes, P-384's scalar sampled
    /// from the other 48 and its point the generator times it.
    pub(super) fn from_seed(seed: &SecretBox<[u8; SEED]>) -> Result<Self, Refused> {
        let expanded = expanded(seed)?;
        let (ml_kem_seed, p384_seed) = expanded.expose_secret().split_at(kem::SEED);
        let mut ml_kem_box = SecretBox::new(Box::new([0u8; kem::SEED]));
        ml_kem_box.expose_secret_mut().copy_from_slice(ml_kem_seed);
        let ml_kem = kem::DecapsulationKey::from_seed(&ml_kem_box)?;
        let (p384, encoded) = p384_pair(&derive::p384_sampled_scalar(p384_seed)?)?;
        let ml_kem_public = ml_kem.encapsulation_key()?.bytes()?;
        let public = PublicKey::read(&[ml_kem_public.as_slice(), &encoded].concat())?;
        Ok(Self {
            ml_kem,
            p384,
            public,
        })
    }

    /// The KEM's `Decaps(dk, enc)`: the shared secret `encapsulated`
    /// carries to this key -- or, where its ML-KEM-1024 part was altered,
    /// one no sender knows (ML-KEM's implicit rejection), which the AEAD
    /// above refuses.
    pub(super) fn decapsulate(
        &self,
        encapsulated: &EncapsulatedKey,
    ) -> Result<SecretBox<[u8; SHARED_SECRET]>, Refused> {
        let (ciphertext, point) = encapsulated.bytes.split_at(kem::CIPHERTEXT);
        let ml_kem = self.ml_kem.decapsulate(ciphertext)?;
        let p384 = agreed(&self.p384, &encapsulated.p384)?;
        combined(&ml_kem, &p384, point, self.public.point())
    }
}

impl PublicKey {
    /// The public key `bytes` encode (`DeserializePublicKey`):
    /// [`PUBLIC_KEY`] bytes, ML-KEM-1024's encapsulation key checked as
    /// FIPS 203 section 7.2 asks, and a P-384 point in SEC 1's uncompressed
    /// form that is on the curve.
    ///
    /// # Errors
    ///
    /// [`Refused`] for bytes that are no such key.
    pub fn read(bytes: &[u8]) -> Result<Self, Refused> {
        let bytes: Box<[u8; PUBLIC_KEY]> = Box::new(bytes.try_into().map_err(|_| {
            Refused::policy("an HPKE public key of MLKEM1024-P384 is 1665 bytes long")
        })?);
        let (ml_kem, point) = bytes.split_at(kem::ENCAPSULATION_KEY);
        let ml_kem = kem::EncapsulationKey::read(ml_kem)?;
        let p384 = point_key(point)?;
        Ok(Self {
            ml_kem,
            p384,
            bytes,
        })
    }

    /// Its encoding (`SerializePublicKey`), [`PUBLIC_KEY`] bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// P-384's point, `ek_T`, as the encoding writes it.
    fn point(&self) -> &[u8] {
        &self.bytes[kem::ENCAPSULATION_KEY..]
    }

    /// The KEM's `Encaps(ek)`: a fresh shared secret and the encapsulated
    /// key that carries it to this key's holder.
    pub(super) fn encapsulate(
        &self,
    ) -> Result<(SecretBox<[u8; SHARED_SECRET]>, EncapsulatedKey), Refused> {
        let (ciphertext, ml_kem) = self.ml_kem.encapsulate()?;
        // A draw at or past the order, which the sampling refuses, comes
        // once in more than 2^189 draws: refused, never drawn again.
        let mut random = SecretBox::new(Box::new([0u8; derive::P384_SCALAR]));
        crate::random::private(random.expose_secret_mut())
            .map_err(|unavailable| unavailable.why)?;
        let (ephemeral, point) = p384_pair(&derive::p384_sampled_scalar(random.expose_secret())?)?;
        let p384 = agreed(&ephemeral, &self.p384)?;
        let secret = combined(&ml_kem, &p384, &point, self.point())?;
        let encapsulated = EncapsulatedKey::read(&[ciphertext.as_slice(), &point].concat())?;
        Ok((secret, encapsulated))
    }
}

impl EncapsulatedKey {
    /// The encapsulated key `bytes` encode: [`ENCAPSULATED_KEY`] bytes,
    /// their last 97 a P-384 point in SEC 1's uncompressed form that is on
    /// the curve. ML-KEM-1024's ciphertext is any bytes of its length.
    ///
    /// # Errors
    ///
    /// [`Refused`] for bytes that are no such key.
    pub fn read(bytes: &[u8]) -> Result<Self, Refused> {
        let bytes: Box<[u8; ENCAPSULATED_KEY]> = Box::new(bytes.try_into().map_err(|_| {
            Refused::policy("an HPKE encapsulated key of MLKEM1024-P384 is 1665 bytes long")
        })?);
        let p384 = point_key(&bytes[kem::CIPHERTEXT..])?;
        Ok(Self { p384, bytes })
    }

    /// Its encoding, [`ENCAPSULATED_KEY`] bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// The P-384 public key of the point `bytes` write in SEC 1's uncompressed
/// form: the form the draft names, never the compressed or hybrid one
/// OpenSSL reads too, and a point OpenSSL finds on the curve.
fn point_key(bytes: &[u8]) -> Result<PKey<Public>, Refused> {
    if bytes.first() != Some(&UNCOMPRESSED) {
        return Err(Refused::policy(
            "a P-384 point of HPKE's MLKEM1024-P384 is in SEC 1's uncompressed form",
        ));
    }
    let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
    let mut context = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, bytes, &mut context)?;
    Ok(PKey::public_key_from_ec_point(&group, &point)?)
}

/// The suite's P-384 key of `scalar` and its point in SEC 1's uncompressed
/// form: the one way a P-384 private key of the suite is made, from a
/// [`derive::SampledScalar`] alone -- the rejection sampling the suite's
/// specification fixes -- so that a scalar of `derive::p384_scalar`'s
/// reduction, which would give other keys than the specification's, cannot
/// be taken for it (roadmap M4.31, the coordinator's ruling of 2026-12-25).
pub(super) fn p384_pair(
    scalar: &derive::SampledScalar,
) -> Result<(PKey<Private>, Vec<u8>), Refused> {
    let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
    let mut context = BigNumContext::new_secure()?;
    let mut point = EcPoint::new(&group)?;
    point.mul_generator(&group, scalar.number(), &mut context)?;
    let encoded = point.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
    let key = PKey::private_key_from_ec_components(&group, scalar.number(), &point)?;
    Ok((key, encoded))
}

/// P-384's shared secret, `ElementToSharedSecret(Exp(theirs, own))`: the x
/// coordinate of the point the two agree on, written in the field's 48
/// bytes (SEC 1's Field-Element-to-Octet-String) -- OpenSSL's ECDH pads it
/// to the field's length, which a test holds for an x with a leading zero
/// byte.
pub(super) fn agreed(
    own: &PKey<Private>,
    theirs: &PKey<Public>,
) -> Result<SecretBox<[u8; P384_SECRET]>, Refused> {
    let mut deriver = Deriver::new(own)?;
    deriver.set_peer(theirs)?;
    let mut agreed = SecretBox::<[u8; P384_SECRET]>::default();
    // Written whole, as the field's length: OpenSSL pads the x coordinate,
    // and refuses a shorter room.
    deriver.derive(agreed.expose_secret_mut())?;
    Ok(agreed)
}

/// How long P-384's shared secret is: the field's 48 bytes.
const P384_SECRET: usize = 48;

/// The C2PRI combiner (draft-irtf-cfrg-hybrid-kems-12 section 5.1.3) over
/// SHA3-256: the two shared secrets, the sender's ephemeral point and the
/// recipient's point, then the label.
fn combined(
    ml_kem: &SecretBox<[u8; kem::SHARED_SECRET]>,
    p384: &SecretBox<[u8; P384_SECRET]>,
    ephemeral: &[u8],
    recipient: &[u8],
) -> Result<SecretBox<[u8; SHARED_SECRET]>, Refused> {
    let mut hasher = Hasher::new(MessageDigest::sha3_256())?;
    for part in [
        ml_kem.expose_secret().as_slice(),
        p384.expose_secret().as_slice(),
        ephemeral,
        recipient,
        LABEL,
    ] {
        hasher.update(part)?;
    }
    let mut secret = SecretBox::new(Box::new([0u8; SHARED_SECRET]));
    hasher.finish_into(secret.expose_secret_mut())?;
    Ok(secret)
}

/// HPKE's `DeriveKeyPair` derivation of the KEM's seed from `material`:
/// `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`, the labelled
/// input `ikm || "HPKE-v1" || suite_id || lengthPrefixed(label) ||
/// I2OSP(32, 2) || ""` (draft-ietf-hpke-hpke-06 section 4).
pub(super) fn seed(material: &SecretBox<[u8]>) -> Result<SecretBox<[u8; SEED]>, Refused> {
    if material.expose_secret().len() < KEY_MATERIAL {
        return Err(Refused::policy(
            "HPKE's DeriveKeyPair takes 32 bytes of key material or more \
             (draft-ietf-hpke-pq-05, section 4)",
        ));
    }
    let mut hasher = Hasher::new(MessageDigest::shake_256())?;
    for part in [
        material.expose_secret(),
        VERSION,
        SUITE,
        DERIVE_KEY_PAIR_LENGTH,
        DERIVE_KEY_PAIR,
        SEED_LENGTH,
    ] {
        hasher.update(part)?;
    }
    let mut seed = SecretBox::new(Box::new([0u8; SEED]));
    hasher.finish_xof(seed.expose_secret_mut())?;
    Ok(seed)
}

/// The seed expanded by the KEM's PRG, SHAKE256, to [`EXPANDED`] bytes.
pub(super) fn expanded(seed: &SecretBox<[u8; SEED]>) -> Result<SecretBox<[u8; EXPANDED]>, Refused> {
    let mut hasher = Hasher::new(MessageDigest::shake_256())?;
    hasher.update(seed.expose_secret())?;
    let mut expanded = SecretBox::new(Box::new([0u8; EXPANDED]));
    hasher.finish_xof(expanded.expose_secret_mut())?;
    Ok(expanded)
}
