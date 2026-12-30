// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0's credential protection, worked out without a TPM: what
//! `TPM2_MakeCredential` makes (TPM 2.0 Part 3, §12.6), done in software
//! by whoever challenges a TPM -- a verifier, a certificate authority --
//! which so needs no TPM of its own (TPM 2.0 Part 1, §24).
//!
//! A credential is a secret the challenger chooses, readable only by the
//! TPM that holds a given endorsement key, and only where that TPM also
//! holds an object of a given Name -- the attestation key it claims to
//! hold (`TPM2_ActivateCredential`, Part 3 §12.5). The construction:
//!
//! 1. a seed, as long as a digest of the endorsement key's name algorithm,
//!    shared with the endorsement key under the label `IDENTITY`: on an ECC
//!    key by an ephemeral Diffie-Hellman exchange and `KDFe` over its `x`
//!    (Part 1, §C.6.4's one-pass exchange; SP 800-56A's concatenation KDF);
//!    on an RSA key drawn at random and encrypted to it by RSA-OAEP, OAEP's
//!    digest and its MGF1's the name algorithm (Part 1, Annex B.10.3);
//! 2. from the seed by `KDFa` (Part 1, §11.4.10.2; SP 800-108's counter mode
//!    over HMAC): the symmetric key, under `STORAGE` and the object's Name,
//!    and the HMAC key, under `INTEGRITY`;
//! 3. the credential marshalled as a `TPM2B_DIGEST`, encrypted by the
//!    endorsement key's symmetric algorithm in CFB mode under an IV of
//!    noughts (`encIdentity`), and an HMAC over that ciphertext and the
//!    object's Name (`integrityHMAC`, §24.5), which the TPM checks first.
//!
//! An RSA endorsement key is of the EK Credential Profile's sizes alone --
//! 2048 bits (L-1), 3072 (H-6) and 4096 (H-7) --, which a TPM makes; RSA is
//! below atomos's standard and taken because the TPM dictates it (EX-3).
//! The ECC key stays the one atomos takes first where a TPM certifies both
//! (the device identity, as proposed for M18.4).
//!
//! How the halves are marshalled -- `TPM2B_ID_OBJECT`,
//! `TPM2B_ENCRYPTED_SECRET` -- is `atomos-attestation`'s, which reads the
//! endorsement key's public area; what is here is the cryptography alone.

use std::ffi::CStr;

use atomos_openssl::bn::BigNumContext;
use atomos_openssl::derive::Deriver;
use atomos_openssl::ec::{EcGroup, EcPoint};
use atomos_openssl::pkey::PKey;
use atomos_openssl::tpm_credential::{Key, Label, NameAlgorithm, encrypt, encrypt_seed};
use atomos_secret::Zeroize;

use crate::Refused;
use crate::digest::{Sha2, TpmDigest};
use crate::public_key::Curve;

/// The symmetric algorithm an endorsement key names in its
/// `TPMT_SYM_DEF_OBJECT`, which encrypts a credential made for it: AES in
/// CFB mode, of 128 bits (the TCG's templates L-1, L-2, H-1, H-2) or of
/// 256 (H-3 and above).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symmetric {
    /// AES-128-CFB.
    Aes128,
    /// AES-256-CFB.
    Aes256,
}

impl Symmetric {
    /// How long its key is, in bits.
    #[must_use]
    pub fn bits(self) -> u16 {
        match self {
            Self::Aes128 => 128,
            Self::Aes256 => 256,
        }
    }
}

/// An ECC endorsement key's public point: its curve and its coordinates,
/// big-endian.
#[derive(Debug, Clone, Copy)]
pub struct EccEndorsement<'a> {
    /// The curve.
    pub curve: Curve,
    /// The point's `x`.
    pub x: &'a [u8],
    /// The point's `y`.
    pub y: &'a [u8],
}

/// An RSA endorsement key's public key: its modulus, big-endian, as long
/// as its size, and its public exponent.
#[derive(Debug, Clone, Copy)]
pub struct RsaEndorsement<'a> {
    /// The modulus.
    pub modulus: &'a [u8],
    /// The public exponent -- 65537 where the TPM's area says nought.
    pub exponent: u32,
}

/// The endorsement key a credential is made for.
#[derive(Debug, Clone, Copy)]
pub enum Endorsement<'a> {
    /// An ECC key: the seed agreed with it.
    Ecc(EccEndorsement<'a>),
    /// An RSA key: the seed encrypted to it.
    Rsa(RsaEndorsement<'a>),
}

/// The seed as the TPM is handed it, its key's kind's: what the
/// `TPM2B_ENCRYPTED_SECRET` of the credential holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptedSeed {
    /// For an ECC key, the ephemeral public point the seed was agreed with,
    /// the endorsement key's curve's coordinates, each as long as the
    /// curve's: a `TPMS_ECC_POINT`.
    Point(Point),
    /// For an RSA key, the seed encrypted by RSA-OAEP, as long as the
    /// key's modulus.
    Oaep(Vec<u8>),
}

/// A credential protected for one endorsement key and one object's Name:
/// what `TPM2_ActivateCredential` takes, its halves unmarshalled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    /// `integrityHMAC`: the HMAC of `identity` and the object's Name.
    pub integrity: Vec<u8>,
    /// `encIdentity`: the credential as a `TPM2B_DIGEST`, encrypted.
    pub identity: Vec<u8>,
    /// The seed as the TPM is handed it -- agreed by a point, or
    /// encrypted -- never the seed itself.
    pub encrypted: EncryptedSeed,
}

/// The `KDFa` label of the symmetric key. Each label is a C string: TPM
/// 2.0 counts its terminating nought as part of it.
const STORAGE: &CStr = c"STORAGE";
/// The `KDFa` label of the HMAC key.
const INTEGRITY: &CStr = c"INTEGRITY";
/// The label of the seed: `KDFe`'s for an ECC key, OAEP's for an RSA key.
const IDENTITY: &CStr = Label::Identity.text();

/// The sizes of an RSA endorsement key, in bytes: the EK Credential
/// Profile's L-1, H-6 and H-7.
const RSA_SIZES: [usize; 3] = [256, 384, 512];

/// The public exponent of an RSA endorsement key: 65537, which each of the
/// profile's RSA templates gives by its nought.
const RSA_EXPONENT: u32 = 65_537;

/// `credential` protected for the endorsement key `endorsement`, whose
/// name algorithm is `name_hash` and symmetric algorithm `symmetric`, and
/// for the object of `name` -- its Name as the TPM gives it, the name
/// algorithm's identifier and the digest.
///
/// # Errors
///
/// [`Refused`] where `credential` is empty or longer than a digest of
/// `name_hash` (the most `TPM2_ActivateCredential` hands back), `name` is
/// empty, an ECC key's point is not on its curve, an RSA key is of
/// another size than 2048, 3072 or 4096 bits, the machine gives no
/// randomness, or OpenSSL refuses.
pub fn protect(
    endorsement: Endorsement<'_>,
    name_hash: Sha2,
    symmetric: Symmetric,
    name: &[u8],
    credential: &[u8],
) -> Result<Protected, Refused> {
    if credential.is_empty() || credential.len() > name_hash.length() {
        return Err(Refused::policy(
            "a credential is one to as many bytes as a digest of the endorsement key's name \
             algorithm",
        ));
    }
    if name.is_empty() {
        return Err(Refused::policy("a credential is made for an object's Name"));
    }
    let (seed, encrypted) = match endorsement {
        Endorsement::Ecc(key) => {
            agreed(key, name_hash).map(|(seed, point)| (seed, EncryptedSeed::Point(point)))?
        }
        Endorsement::Rsa(key) => {
            drawn(key, name_hash).map(|(seed, oaep)| (seed, EncryptedSeed::Oaep(oaep)))?
        }
    };
    let (integrity, identity) = sealed(&seed, name_hash, symmetric, name, credential)?;
    Ok(Protected {
        integrity,
        identity,
        encrypted,
    })
}

/// A seed drawn at random, as long as a digest of `name_hash`, and the
/// seed encrypted to `endorsement` by RSA-OAEP under the label `IDENTITY`,
/// OAEP's digest and its MGF1's `name_hash` (Part 1, Annex B.10.3 and
/// §24.4).
fn drawn(
    endorsement: RsaEndorsement<'_>,
    name_hash: Sha2,
) -> Result<(atomos_secret::Bytes, Vec<u8>), Refused> {
    let modulus = endorsement.modulus;
    if !RSA_SIZES.contains(&modulus.len()) || modulus.first().is_none_or(|top| top & 0x80 == 0) {
        return Err(Refused::policy(
            "an RSA endorsement key is of 2048, 3072 or 4096 bits, the EK Credential Profile's \
             L-1, H-6 and H-7",
        ));
    }
    // An exponent the profile's templates do not give -- 1 above all, under
    // which the ciphertext is OAEP's encoding itself, readable by anyone --
    // is no endorsement key's.
    if endorsement.exponent != RSA_EXPONENT {
        return Err(Refused::policy(
            "an RSA endorsement key's public exponent is 65537, as the EK Credential Profile's \
             templates make it",
        ));
    }
    let key = crate::key::PublicKey::rsa(modulus, &endorsement.exponent.to_be_bytes())?;
    let mut seed = atomos_secret::bytes(&vec![0; name_hash.length()]);
    crate::random::private(seed.expose_secret_mut()).map_err(|unavailable| unavailable.why)?;
    let algorithm = match name_hash {
        Sha2::Sha256 => NameAlgorithm::Sha256,
        Sha2::Sha384 => NameAlgorithm::Sha384,
        Sha2::Sha512 => NameAlgorithm::Sha512,
    };
    let encrypted = encrypt_seed(&key.key, algorithm, Label::Identity, seed.expose_secret())?;
    Ok((seed, encrypted))
}

/// A point's coordinates, `x` then `y`, big-endian, each as long as its
/// curve's.
pub type Point = (Vec<u8>, Vec<u8>);

/// A seed agreed with `endorsement` by a fresh ephemeral key, and that
/// key's public point: `KDFe` over the shared point's `x`, with the
/// ephemeral `x` as the party U's information and the endorsement key's
/// `x` as V's (Part 1, §C.6.4).
fn agreed(
    endorsement: EccEndorsement<'_>,
    name_hash: Sha2,
) -> Result<(atomos_secret::Bytes, Point), Refused> {
    let length = endorsement.curve.coordinate_length();
    let padded = |coordinate: &[u8]| -> Result<Vec<u8>, Refused> {
        let padding = length.checked_sub(coordinate.len()).ok_or_else(|| {
            Refused::policy("a coordinate is longer than the curve's: no point of it")
        })?;
        let mut out = vec![0; padding];
        out.extend_from_slice(coordinate);
        Ok(out)
    };
    let (x, y) = (padded(endorsement.x)?, padded(endorsement.y)?);
    let group = EcGroup::from_curve_name(endorsement.curve.nid())?;
    let mut context = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, &[&[0x04][..], &x, &y].concat(), &mut context)?;
    let theirs = PKey::public_key_from_ec_point(&group, &point)?;
    let ours = PKey::generate_ec(&group)?;
    let mut deriver = Deriver::new(&ours)?;
    deriver.set_peer(&theirs)?;
    // ECDH's secret is the shared point's `x`, as long as the curve's field
    // (SEC 1, section 3.3.1): derived straight into secret memory, written
    // whole -- OpenSSL pads the x coordinate, and refuses a shorter room.
    let mut shared = atomos_secret::bytes(&vec![0; length]);
    deriver.derive(shared.expose_secret_mut())?;
    let uncompressed = ours.ec_public_point()?;
    // 0x04 and the two coordinates, each as long as the curve's.
    let coordinates = uncompressed.get(1..).unwrap_or_default();
    let (ephemeral_x, ephemeral_y) = coordinates.split_at(coordinates.len() / 2);
    let bits = bits_of(name_hash.length());
    let seed = kdfe(
        name_hash,
        shared.expose_secret(),
        IDENTITY,
        ephemeral_x,
        &x,
        bits,
    );
    Ok((seed, (ephemeral_x.to_vec(), ephemeral_y.to_vec())))
}

/// `integrityHMAC` and `encIdentity` of `credential` under `seed`
/// (Part 1, §24.4 and §24.5): the deterministic half of [`protect`].
fn sealed(
    seed: &atomos_secret::Bytes,
    name_hash: Sha2,
    symmetric: Symmetric,
    name: &[u8],
    credential: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Refused> {
    let seed = seed.expose_secret();
    let key = kdfa(name_hash, seed, STORAGE, name, &[], symmetric.bits())?;
    let hmac_key = kdfa(
        name_hash,
        seed,
        INTEGRITY,
        &[],
        &[],
        bits_of(name_hash.length()),
    )?;
    // The credential as a TPM2B_DIGEST: its size, then its bytes.
    let length = u16::try_from(credential.len())
        .map_err(|_| Refused::policy("a credential longer than a TPM2B holds"))?;
    let mut joined = [&length.to_be_bytes()[..], credential].concat();
    let plain = atomos_secret::bytes(&joined);
    joined.zeroize();
    let key = key.expose_secret();
    let identity = match symmetric {
        Symmetric::Aes128 => <&[u8; 16]>::try_from(key).map(Key::Aes128),
        Symmetric::Aes256 => <&[u8; 32]>::try_from(key).map(Key::Aes256),
    }
    .map_err(|_| Refused::policy("KDFa gave a key of another length than asked"))
    .and_then(|key| encrypt(key, plain.expose_secret()).map_err(Refused::from))?;
    let integrity = hmac(
        name_hash,
        hmac_key.expose_secret(),
        &[identity.as_slice(), name],
    )?;
    Ok((integrity, identity))
}

/// How many bits `bytes` are.
fn bits_of(bytes: usize) -> u16 {
    // A digest of SHA-2 is at most 64 bytes, 512 bits.
    u16::try_from(bytes * 8).unwrap_or(u16::MAX)
}

/// HMAC of `parts`, one after the other, under `key`, over `hash`: the
/// crate's one MAC ([`crate::mac::Key::over`]), over the digest TPM 2.0
/// fixes -- the name algorithm's, so its length is known at run time
/// alone. The parts are counters, labels, Names and ciphertext, nothing
/// secret, fed one by one; the key is held by OpenSSL alone.
fn hmac(hash: Sha2, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, Refused> {
    let key = crate::mac::Key::over(hash, key)?;
    let mut message = key.message()?;
    for part in parts {
        message.update(part)?;
    }
    let mut made = vec![0; key.length()];
    message.finish_into(&mut made)?;
    Ok(made)
}

/// `KDFa` (TPM 2.0 Part 1, §11.4.10.2; SP 800-108's KDF in counter mode over
/// HMAC): `bits` of key from `key`, each block the HMAC of a 32-bit
/// counter from one, `label` with its terminating nought, `context_u`,
/// `context_v` and `bits` as 32 bits, all big-endian.
pub(crate) fn kdfa(
    hash: Sha2,
    key: &[u8],
    label: &CStr,
    context_u: &[u8],
    context_v: &[u8],
    bits: u16,
) -> Result<atomos_secret::Bytes, Refused> {
    let wanted = usize::from(bits).div_ceil(8);
    let mut out = Vec::with_capacity(wanted + hash.length());
    let mut counter: u32 = 1;
    while out.len() < wanted {
        let mut block = hmac(
            hash,
            key,
            &[
                &counter.to_be_bytes(),
                label.to_bytes_with_nul(),
                context_u,
                context_v,
                &u32::from(bits).to_be_bytes(),
            ],
        )?;
        out.extend_from_slice(&block);
        block.zeroize();
        counter += 1;
    }
    Ok(boxed(out, wanted))
}

/// `KDFe` (TPM 2.0 Part 1, §11.4.10.3; SP 800-56A's concatenation KDF):
/// `bits` of key from the shared value `z`, each block the digest of a
/// 32-bit counter from one, `z`, `label` with its terminating nought,
/// `party_u` and `party_v`.
pub(crate) fn kdfe(
    hash: Sha2,
    z: &[u8],
    label: &CStr,
    party_u: &[u8],
    party_v: &[u8],
    bits: u16,
) -> atomos_secret::Bytes {
    let wanted = usize::from(bits).div_ceil(8);
    let mut out = Vec::with_capacity(wanted + hash.length());
    let mut counter: u32 = 1;
    while out.len() < wanted {
        let mut input = [
            &counter.to_be_bytes()[..],
            z,
            label.to_bytes_with_nul(),
            party_u,
            party_v,
        ]
        .concat();
        let mut block = crate::digest::tpm(hash, TpmDigest::Kdfe, &input);
        out.extend_from_slice(&block);
        input.zeroize();
        block.zeroize();
        counter += 1;
    }
    boxed(out, wanted)
}

/// The first `wanted` bytes of `out`, key material, held as a secret, and
/// `out` wiped -- its spare capacity too.
fn boxed(mut out: Vec<u8>, wanted: usize) -> atomos_secret::Bytes {
    let secret = atomos_secret::bytes(out.get(..wanted).unwrap_or(&out));
    out.zeroize();
    secret
}

#[cfg(test)]
mod tests {
    use super::{
        EccEndorsement, EncryptedSeed, Endorsement, IDENTITY, INTEGRITY, RsaEndorsement, STORAGE,
        Symmetric, hmac, kdfa, kdfe, protect, sealed,
    };
    use crate::digest::{Sha2, TpmDigest};
    use crate::key::tests::{foreign, openssl};
    use crate::public_key::Curve;

    /// Verifies: REQ-TPM-26. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 1, §11.4.10.2: each block is the HMAC of the counter,
    /// the label, the contexts and the length in bits).
    #[test]
    fn kdfa_is_the_counted_hmac_blocks_cut_to_the_bits_asked() {
        let key = [7; 32];
        let block = |counter: u32, bits: u32| {
            hmac(
                Sha2::Sha256,
                &key,
                &[
                    &counter.to_be_bytes(),
                    b"STORAGE\0",
                    b"name",
                    &bits.to_be_bytes(),
                ],
            )
            .expect("an HMAC")
        };
        let short = kdfa(Sha2::Sha256, &key, STORAGE, b"name", &[], 128).expect("derived");
        assert_eq!(short.expose_secret(), &block(1, 128)[..16]);
        let long = kdfa(Sha2::Sha256, &key, STORAGE, b"name", &[], 384).expect("derived");
        assert_eq!(
            long.expose_secret(),
            &[block(1, 384), block(2, 384)].concat()[..48]
        );
    }

    /// Verifies: REQ-TPM-26. Technique: partition. Oracle: specification
    /// (Part 1, §11.4.10.3: each block is the digest of the counter, Z, the
    /// label and the two parties' information).
    #[test]
    fn kdfe_is_the_counted_digest_blocks_cut_to_the_bits_asked() {
        let block = |counter: u32| {
            crate::digest::tpm(
                Sha2::Sha384,
                TpmDigest::Kdfe,
                &[&counter.to_be_bytes()[..], b"z", b"IDENTITY\0", b"u", b"v"].concat(),
            )
        };
        let seed = kdfe(Sha2::Sha384, b"z", IDENTITY, b"u", b"v", 384);
        assert_eq!(seed.expose_secret(), &block(1));
        let longer = kdfe(Sha2::Sha384, b"z", IDENTITY, b"u", b"v", 400);
        assert_eq!(longer.expose_secret(), &[block(1), block(2)].concat()[..50]);
    }

    /// Verifies: REQ-TPM-26. Technique: partition. Oracle: specification
    /// (Part 1, §24.5: the HMAC is over the ciphertext followed by the
    /// Name, under the key `KDFa` gives under `INTEGRITY`).
    #[test]
    fn the_integrity_is_the_hmac_of_the_identity_and_the_name_under_the_integrity_key() {
        let seed = atomos_secret::bytes(&[3; 48]);
        let name = [0x00, 0x0c, 9, 9, 9];
        let (integrity, identity) =
            sealed(&seed, Sha2::Sha384, Symmetric::Aes256, &name, b"secret").expect("sealed");
        // The credential as a TPM2B, encrypted as a stream: two bytes more.
        assert_eq!(identity.len(), 2 + 6);
        let key = kdfa(Sha2::Sha384, &[3; 48], INTEGRITY, &[], &[], 384).expect("derived");
        assert_eq!(
            integrity,
            hmac(Sha2::Sha384, key.expose_secret(), &[&identity, &name]).expect("an HMAC")
        );
        // Another Name, another HMAC and another key: the binding to the
        // object (Part 1, §24.1).
        let (other, other_identity) = sealed(
            &seed,
            Sha2::Sha384,
            Symmetric::Aes256,
            &[0, 0x0c, 8],
            b"secret",
        )
        .expect("sealed");
        assert_ne!(other, integrity);
        assert_ne!(other_identity, identity);
    }

    /// The generator of P-256 (SP 800-186, 3.2.1.3): a point on the curve.
    fn generator() -> (Vec<u8>, Vec<u8>) {
        let hex = |text: &str| {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
                .collect::<Vec<u8>>()
        };
        (
            hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        )
    }

    /// Verifies: REQ-TPM-26. Technique: boundary. Oracle: specification
    /// (Part 3, §12.6: a credential is at most a digest of the name
    /// algorithm; a point is on its curve).
    #[test]
    fn a_credential_is_protected_only_within_its_bounds_and_for_a_point_of_its_curve() {
        let (x, y) = generator();
        let endorsement = Endorsement::Ecc(EccEndorsement {
            curve: Curve::P256,
            x: &x,
            y: &y,
        });
        let name = [0, 0x0b, 1];
        let made = protect(
            endorsement,
            Sha2::Sha256,
            Symmetric::Aes128,
            &name,
            &[1; 32],
        )
        .expect("protected");
        assert_eq!(made.integrity.len(), 32);
        assert_eq!(made.identity.len(), 34);
        let EncryptedSeed::Point((ephemeral_x, ephemeral_y)) = &made.encrypted else {
            panic!(
                "an ECC key's seed is agreed by a point: {:?}",
                made.encrypted
            );
        };
        assert_eq!((ephemeral_x.len(), ephemeral_y.len()), (32, 32));
        // A fresh ephemeral key each time: two protections differ.
        let again = protect(
            endorsement,
            Sha2::Sha256,
            Symmetric::Aes128,
            &name,
            &[1; 32],
        )
        .expect("protected");
        assert_ne!(made.encrypted, again.encrypted);
        for credential in [&[][..], &[1; 33][..]] {
            assert!(
                protect(
                    endorsement,
                    Sha2::Sha256,
                    Symmetric::Aes128,
                    &name,
                    credential
                )
                .is_err()
            );
        }
        assert!(protect(endorsement, Sha2::Sha256, Symmetric::Aes128, &[], &[1]).is_err());
        let off = [1; 32];
        assert!(
            protect(
                Endorsement::Ecc(EccEndorsement {
                    curve: Curve::P256,
                    x: &x,
                    y: &off,
                }),
                Sha2::Sha256,
                Symmetric::Aes128,
                &name,
                &[1]
            )
            .is_err(),
            "a point off the curve"
        );
        let long = [1; 33];
        assert!(
            protect(
                Endorsement::Ecc(EccEndorsement {
                    curve: Curve::P256,
                    x: &long,
                    y: &y,
                }),
                Sha2::Sha256,
                Symmetric::Aes128,
                &name,
                &[1]
            )
            .is_err(),
            "a coordinate longer than the curve's"
        );
        assert_eq!(
            (Symmetric::Aes128.bits(), Symmetric::Aes256.bits()),
            (128, 256)
        );
    }

    /// `IDENTITY` and its terminating nought, in hexadecimal, as
    /// `openssl pkeyutl` takes an OAEP label.
    const IDENTITY_HEX: &str = "4944454e5449545900";

    /// An RSA key of `bits` made by the `openssl` command in `directory`,
    /// kept there as `foreign.pem`: its modulus and its exponent.
    fn reference_rsa(directory: &std::path::Path, bits: usize) -> (Vec<u8>, u32) {
        let size = format!("rsa_keygen_bits:{bits}");
        let key = foreign(directory, &["-algorithm", "RSA", "-pkeyopt", &size]);
        let (modulus, exponent) = key
            .public()
            .expect("its public half")
            .rsa_components()
            .expect("an RSA key");
        let exponent = exponent
            .iter()
            .fold(0_u32, |number, byte| (number << 8) | u32::from(*byte));
        (modulus, exponent)
    }

    /// The file `name` of `directory`, written as `bytes`, by its name.
    fn written(directory: &std::path::Path, name: &'static str, bytes: &[u8]) -> &'static str {
        std::fs::write(directory.join(name), bytes).expect("written");
        name
    }

    /// `KDFa` as the `openssl` command derives it -- SP 800-108's KDF in
    /// counter mode over HMAC (`KBKDF`), whose input is the counter, the
    /// label, a nought, the context and the length in bits, as TPM 2.0's
    /// (Part 1, §11.4.10.2) with the label's own nought -- `bytes` long.
    fn reference_kdfa(
        directory: &std::path::Path,
        digest: &str,
        key: &[u8],
        label: &str,
        context: &[u8],
        bytes: usize,
    ) -> Vec<u8> {
        let (length, mac_digest, key, salt) = (
            bytes.to_string(),
            format!("digest:{digest}"),
            format!("hexkey:{}", atomos_hexadecimal::encode(key)),
            format!("salt:{label}"),
        );
        let info = format!("hexinfo:{}", atomos_hexadecimal::encode(context));
        let mut arguments = vec![
            "kdf",
            "-keylen",
            &length,
            "-binary",
            "-out",
            "kdfa",
            "-kdfopt",
            "mac:HMAC",
            "-kdfopt",
            &mac_digest,
            "-kdfopt",
            &key,
            "-kdfopt",
            &salt,
        ];
        if !context.is_empty() {
            arguments.extend(["-kdfopt", &info]);
        }
        arguments.push("KBKDF");
        openssl(directory, &arguments);
        std::fs::read(directory.join("kdfa")).expect("derived")
    }

    /// `integrityHMAC` and `encIdentity` of `credential` under `seed`
    /// (Part 1, §24.4 and §24.5) as the `openssl` command works them out:
    /// its `KBKDF` for both keys, its AES in CFB mode under an IV of
    /// noughts, its HMAC.
    fn reference_sealed(
        directory: &std::path::Path,
        digest: &str,
        seed: &[u8],
        symmetric: Symmetric,
        name: &[u8],
        credential: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let (cipher, key_length) = match symmetric {
            Symmetric::Aes128 => ("-aes-128-cfb", 16),
            Symmetric::Aes256 => ("-aes-256-cfb", 32),
        };
        let key = reference_kdfa(directory, digest, seed, "STORAGE", name, key_length);
        let digest_length = seed.len();
        let hmac_key = reference_kdfa(directory, digest, seed, "INTEGRITY", &[], digest_length);
        let length = u16::try_from(credential.len()).expect("short");
        let plain = [&length.to_be_bytes()[..], credential].concat();
        let (key, iv) = (
            atomos_hexadecimal::encode(key),
            atomos_hexadecimal::encode([0; 16]),
        );
        let input = written(directory, "credential", &plain);
        openssl(
            directory,
            &[
                "enc", cipher, "-K", &key, "-iv", &iv, "-in", input, "-out", "identity",
            ],
        );
        let identity = std::fs::read(directory.join("identity")).expect("encrypted");
        let input = written(
            directory,
            "integrity-input",
            &[&identity[..], name].concat(),
        );
        let (mac_digest, mac_key) = (
            format!("digest:{digest}"),
            format!("hexkey:{}", atomos_hexadecimal::encode(hmac_key)),
        );
        openssl(
            directory,
            &[
                "mac",
                "-macopt",
                &mac_digest,
                "-macopt",
                &mac_key,
                "-binary",
                "-in",
                input,
                "-out",
                "integrity",
                "HMAC",
            ],
        );
        let integrity = std::fs::read(directory.join("integrity")).expect("the HMAC");
        (integrity, identity)
    }

    /// Verifies: REQ-TPM-26. Technique: differential. Oracle: reference
    /// (the `openssl` command: its decryption under OAEP, `pkeyutl
    /// -decrypt`, opens the seed; its `KBKDF`, AES-CFB and HMAC seal the
    /// credential under it as TPM 2.0 Part 1, Annex B.10.3 and §24.4-§24.5
    /// say).
    ///
    /// For each RSA key of the EK Credential Profile -- L-1's 2048 bits
    /// under SHA-256 and AES-128, H-6's 3072 and H-7's 4096 under SHA-384
    /// and AES-256 -- and a key under SHA-512, the encrypted seed is as long
    /// as the modulus, the reference opens it to a seed of the digest's
    /// length under the name algorithm and the label `IDENTITY` with its
    /// nought, and the credential's two halves are the ones the reference
    /// seals under that seed; a seed is drawn anew for each credential.
    #[test]
    fn an_rsa_key_s_seed_is_opened_by_the_reference_and_seals_the_credential() {
        let name = [0, 0x0b, 4, 5, 6];
        for (bits, name_hash, digest, symmetric) in [
            (2048, Sha2::Sha256, "sha256", Symmetric::Aes128),
            (3072, Sha2::Sha384, "sha384", Symmetric::Aes256),
            (4096, Sha2::Sha384, "sha384", Symmetric::Aes256),
            (2048, Sha2::Sha512, "sha512", Symmetric::Aes256),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let (modulus, exponent) = reference_rsa(directory.path(), bits);
            let endorsement = Endorsement::Rsa(RsaEndorsement {
                modulus: &modulus,
                exponent,
            });
            let made =
                protect(endorsement, name_hash, symmetric, &name, b"a secret").expect("protected");
            let EncryptedSeed::Oaep(encrypted) = &made.encrypted else {
                panic!("an RSA key's seed is encrypted to it: {:?}", made.encrypted);
            };
            assert_eq!(encrypted.len(), bits / 8);
            let input = written(directory.path(), "seed.oaep", encrypted);
            let (md, mgf1, label) = (
                format!("rsa_oaep_md:{digest}"),
                format!("rsa_mgf1_md:{digest}"),
                format!("rsa_oaep_label:{IDENTITY_HEX}"),
            );
            openssl(
                directory.path(),
                &[
                    "pkeyutl",
                    "-decrypt",
                    "-inkey",
                    "foreign.pem",
                    "-in",
                    input,
                    "-out",
                    "seed",
                    "-pkeyopt",
                    "rsa_padding_mode:oaep",
                    "-pkeyopt",
                    &md,
                    "-pkeyopt",
                    &mgf1,
                    "-pkeyopt",
                    &label,
                ],
            );
            let seed = std::fs::read(directory.path().join("seed")).expect("the seed");
            assert_eq!(seed.len(), name_hash.length(), "{bits}");
            assert_eq!(
                (made.integrity.clone(), made.identity.clone()),
                reference_sealed(
                    directory.path(),
                    digest,
                    &seed,
                    symmetric,
                    &name,
                    b"a secret"
                ),
                "{bits}, {digest}"
            );
            let again =
                protect(endorsement, name_hash, symmetric, &name, b"a secret").expect("protected");
            assert_ne!(again.encrypted, made.encrypted, "a seed drawn anew");
            assert_ne!(again.identity, made.identity, "and so another key");
        }
    }

    /// Verifies: REQ-TPM-26. Technique: boundary. Oracle: specification
    /// (the EK Credential Profile's RSA templates: 2048, 3072 and 4096
    /// bits, the exponent 65537).
    ///
    /// A modulus of 2048 bits under the exponent 65537 is taken; each length
    /// a byte around the profile's three -- 255 and 257, 383 and 385, 511 and
    /// 513 bytes, their top bit set --, one of 1024 bits, one of 2048 bits'
    /// length whose top bit is clear (a smaller key, padded) and none at all
    /// are refused before OpenSSL is asked, naming the sizes; and so are the
    /// exponents 1, 3, 65535 and 65539, naming the exponent.
    #[test]
    fn an_rsa_key_is_taken_of_the_profile_s_sizes_and_exponent_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let (modulus, exponent) = reference_rsa(directory.path(), 2048);
        let made = |modulus: &[u8], exponent: u32| {
            protect(
                Endorsement::Rsa(RsaEndorsement { modulus, exponent }),
                Sha2::Sha256,
                Symmetric::Aes128,
                &[0, 0x0b, 1],
                &[1; 32],
            )
            .map_err(|refused| atomos_error::said(&refused))
        };
        assert!(made(&modulus, exponent).is_ok());
        let sizes = "an RSA endorsement key is of 2048, 3072 or 4096 bits, the EK Credential \
                     Profile's L-1, H-6 and H-7";
        let mut padded = vec![0];
        padded.extend_from_slice(&modulus[1..]);
        let refused = [255, 257, 383, 385, 511, 513, 128]
            .map(|length| vec![0xff; length])
            .into_iter()
            .chain([padded, Vec::new()]);
        for modulus in refused {
            assert_eq!(
                made(&modulus, exponent),
                Err(sizes.to_owned()),
                "{}",
                modulus.len()
            );
        }
        // Breakers: the exponent 1, under which OAEP's encoding is its own
        // ciphertext, and those beside 65537.
        let exponents = "an RSA endorsement key's public exponent is 65537, as the EK Credential \
                         Profile's templates make it";
        for other in [1, 3, 65_535, 65_539] {
            assert_eq!(made(&modulus, other), Err(exponents.to_owned()), "{other}");
        }
    }
}
