// SPDX-License-Identifier: Apache-2.0

//! Public keys and signatures in the forms the standards write them, for
//! keys whose private half is not atomos's to hold: an ECDSA key inside a
//! TPM, which gives its point and its signatures as bare integers (TPM 2.0
//! Part 2, `TPMS_ECC_POINT`, `TPMS_SIGNATURE_ECDSA`), and the RSA key of a
//! signed PCR policy, whose public half an image carries as PEM (decision
//! 0065). The standing exceptions the curves and RSA-2048 are: "a key
//! inside a TPM, what the TPM offers", and the PCR policy's key (EX-3b).
//! OpenSSL reads every form and writes those its binding builds (§4,
//! Q-205); the two it builds no value of -- an ECDSA signature from its
//! integers, an RSA key as PKCS #1 writes it -- are written by the crate's
//! one DER writer (`crate::der`), and read back by OpenSSL.
//!
//! A [`VerificationKey`] is such a key whose signatures atomos verifies by
//! a scheme the policy grants ([`SignatureScheme`]): the key another party
//! dictates -- an ACME account's, a JSON Web Key's, an authenticator's --
//! named with its scheme, checked on its curve when it is made, and asked
//! of a signature in either form the standards write one in: the two
//! integers one after the other, each as long as the curve's order (IEEE
//! 1363, as JSON Web Signatures and COSE write it), or DER (X9.62, as X.509
//! and WebAuthn's packed attestation write it), its one encoding alone.

use atomos_openssl::bn::BigNumContext;
use atomos_openssl::ec::{EcGroup, EcPoint, PointConversionForm};
use atomos_openssl::ecdsa::EcdsaSig;
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::PKey;
use atomos_openssl::sign::Verifier;

use crate::policy::SignatureScheme;
use crate::{Refused, der};

/// An elliptic curve a key inside a TPM is on, by the TCG's and NIST's
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256, which every PC Client TPM offers.
    P256,
    /// NIST P-384, atomos's curve (CONTRIBUTING §4), which a TPM may offer.
    P384,
}

impl Curve {
    /// How long a digest signed on it is, in bytes: SHA-256's on P-256,
    /// SHA-384's on P-384, each the curve's strength.
    #[must_use]
    pub fn digest_length(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    /// The digest of `message` that is signed on it: atomos's one scheme on
    /// each curve, ECDSA with the digest of the curve's strength -- SHA-256
    /// on P-256, SHA-384 on P-384 -- which a key inside a TPM names as its
    /// scheme, and a key that names another is refused where it is read
    /// (`atomos-tpm`).
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL would not compute it.
    pub fn digest(self, message: &[u8]) -> Result<Vec<u8>, crate::Refused> {
        let mut digest =
            crate::digest::Digesting::new(self.sha2(), crate::digest::SignatureFormat::Ecdsa)?;
        digest.update(message)?;
        Ok(digest.finish()?.as_bytes().to_vec())
    }

    /// The curve by the TCG's identifier (`TPM_ECC_CURVE`, TPM 2.0 Part 2
    /// §6.4).
    #[must_use]
    pub fn of(identifier: u16) -> Option<Self> {
        match identifier {
            0x0003 => Some(Self::P256),
            0x0004 => Some(Self::P384),
            _ => None,
        }
    }

    /// How long each coordinate of a point on it is, in bytes, and so each
    /// integer of a signature on it (RFC 7518 section 3.4).
    #[must_use]
    pub fn coordinate_length(self) -> usize {
        self.digest_length()
    }

    /// The digest OpenSSL computes of a message signed on it.
    fn message_digest(self) -> MessageDigest {
        crate::digest::message_digest(self.sha2())
    }

    /// The SHA-2 of its strength, which ECDSA signs on it.
    fn sha2(self) -> crate::digest::Sha2 {
        match self {
            Self::P256 => crate::digest::Sha2::Sha256,
            Self::P384 => crate::digest::Sha2::Sha384,
        }
    }

    /// OpenSSL's identifier.
    fn nid(self) -> Nid {
        match self {
            Self::P256 => Nid::X9_62_PRIME256V1,
            Self::P384 => Nid::SECP384R1,
        }
    }
}

impl std::fmt::Display for Curve {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        })
    }
}

/// The point (`x`, `y`) on `curve`, big-endian, as a `SubjectPublicKeyInfo` in
/// DER (RFC 5480): what any verifier takes.
///
/// # Errors
///
/// [`Refused`] where a coordinate is longer than the curve's or the point
/// is not on the curve. On P-256 and P-384, whose cofactor is one, a point
/// on the curve and not at infinity -- which SEC 1's uncompressed form
/// cannot write -- is of the group's prime order: the whole of a public
/// key's validation (SEC 1, section 3.2.2.1).
pub fn ecc_subject_public_key_info(curve: Curve, x: &[u8], y: &[u8]) -> Result<Vec<u8>, Refused> {
    let length = curve.coordinate_length();
    let mut uncompressed = vec![0x04];
    for coordinate in [x, y] {
        let Some(padding) = length.checked_sub(coordinate.len()) else {
            return Err(Refused::policy(
                "a coordinate is longer than the curve's: no point of it",
            ));
        };
        uncompressed.resize(uncompressed.len() + padding, 0);
        uncompressed.extend_from_slice(coordinate);
    }
    let group = EcGroup::from_curve_name(curve.nid())?;
    let mut context = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, &uncompressed, &mut context)?;
    Ok(PKey::public_key_from_ec_point(&group, &point)?.public_key_to_der()?)
}

/// The point of the key `public`, a `SubjectPublicKeyInfo` in DER on
/// `curve`, as its coordinates (`x`, `y`), big-endian, each as long as the
/// curve's: what a JSON Web Key writes of it (RFC 7518 section 6.2.1) --
/// [`ecc_subject_public_key_info`] read backwards.
///
/// # Errors
///
/// [`Refused`] where the key cannot be read or is not on `curve`.
pub fn ecc_point(curve: Curve, public: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Refused> {
    let key = PKey::public_key_from_der(public)?;
    if key.ec_curve() != Some(curve.nid()) {
        return Err(Refused::policy("the key is not on the curve named"));
    }
    // OpenSSL's own writing of the key, a named curve's
    // SubjectPublicKeyInfo, ends with its point in SEC 1's form (section
    // 2.3.3): uncompressed, 0x04 and the two coordinates; compressed, 0x02
    // or 0x03 and `x` alone. The point is read as the curve's own, and
    // written again uncompressed.
    let info = key.public_key_to_der()?;
    let length = curve.coordinate_length();
    let group = EcGroup::from_curve_name(curve.nid())?;
    let mut context = BigNumContext::new()?;
    let tail = |size: usize| {
        info.get(info.len().saturating_sub(size)..)
            .unwrap_or_default()
    };
    let point = match EcPoint::from_bytes(&group, tail(1 + 2 * length), &mut context) {
        Ok(point) => point,
        // Not the uncompressed form: the compressed one, or OpenSSL's word
        // why the key's point is not the curve's.
        Err(_) => EcPoint::from_bytes(&group, tail(1 + length), &mut context)?,
    };
    let uncompressed = point.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
    let coordinates = uncompressed.get(1..).unwrap_or_default();
    let (x, y) = coordinates.split_at(coordinates.len() / 2);
    Ok((x.to_vec(), y.to_vec()))
}

/// An ECDSA signature given as its integers `r` and `s`, big-endian, in
/// DER (`ECDSA-Sig-Value`, RFC 5480 / SEC 1): what any verifier takes --
/// a SEQUENCE of the two, each an unsigned INTEGER in as few bytes as it
/// takes.
///
/// # Errors
///
/// [`Refused`] where `r` or `s` is zero, which no ECDSA signature is (SEC
/// 1 §4.1.3: each lies in [1, n-1]).
pub fn ecdsa_signature(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Refused> {
    if [r, s]
        .iter()
        .any(|integer| integer.iter().all(|byte| *byte == 0))
    {
        return Err(Refused::policy(
            "an ECDSA signature's r or s is zero: no signature",
        ));
    }
    Ok(der::sequence(&[&der::unsigned(r), &der::unsigned(s)]))
}

/// The integers `r` and `s` of `signature`, an ECDSA signature in DER
/// (`ECDSA-Sig-Value`), big-endian, each in as few bytes as it takes:
/// [`ecdsa_signature`] read backwards, for a format that carries the two
/// integers themselves, as a JSON Web Signature does (RFC 7518 section
/// 3.4). OpenSSL reads the structure (`d2i_ECDSA_SIG`); the crate's writer
/// then writes it again from what was read, and only a signature that
/// comes back byte for byte is taken -- DER has one encoding of a value,
/// so another encoding, or bytes after the structure, which OpenSSL's
/// reader leaves unread, are refused.
///
/// # Errors
///
/// [`Refused`] where `signature` is no ECDSA signature in DER, or one with
/// `r` or `s` zero.
pub fn ecdsa_integers(signature: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Refused> {
    let read = EcdsaSig::from_der(signature)?;
    let (r, s) = (read.r().to_vec(), read.s().to_vec());
    if ecdsa_signature(&r, &s)? != signature {
        return Err(Refused::policy(
            "the ECDSA signature is not in DER, or bytes follow it",
        ));
    }
    Ok((r, s))
}

/// Whether `signature`, DER, is an ECDSA signature of `message` by the key
/// `public`, a `SubjectPublicKeyInfo` in DER on `curve`, over the curve's
/// digest.
///
/// # Errors
///
/// [`Refused`] where the key cannot be read or is not on `curve`.
pub fn ecdsa_verified(
    curve: Curve,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Refused> {
    let key = PKey::public_key_from_der(public)?;
    if key.ec_curve() != Some(curve.nid()) {
        return Err(Refused::policy("the key is not on the curve named"));
    }
    let mut verifier = Verifier::new(curve.message_digest(), &key)?;
    // OpenSSL answers an error for a signature it cannot read as DER: that
    // is no signature of the message's, never a refusal of the key.
    Ok(verifier.verify_oneshot(signature, message).unwrap_or(false))
}

/// An RSA public key, as a TPM is told it and a signed PCR policy names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublic {
    /// Its modulus, big-endian.
    pub modulus: Vec<u8>,
    /// Its exponent, big-endian.
    pub exponent: Vec<u8>,
    /// SHA-256 of its public half as PKCS #1 writes it in DER: what
    /// `.pcrsig` names it by (`pkfp`, systemd-measure's).
    pub fingerprint: [u8; 32],
}

/// The RSA public key in `pem`, a `SubjectPublicKeyInfo` -- what
/// `.pcrpkey` holds, and the one form systemd reads it in
/// (`PEM_read_PUBKEY`).
///
/// # Errors
///
/// [`Refused`] where `pem` holds no RSA public key.
pub fn rsa_public(pem: &[u8]) -> Result<RsaPublic, Refused> {
    let Some((modulus, exponent)) = crate::key::PublicKey::read_pem(pem)?.rsa_components() else {
        return Err(Refused::policy("the key is not an RSA key"));
    };
    Ok(RsaPublic {
        fingerprint: rsa_fingerprint(&modulus, &exponent),
        modulus,
        exponent,
    })
}

/// What systemd names an RSA public key by, `pkfp` in systemd-measure's
/// signed policy: SHA-256 of the key as PKCS #1 writes it in DER
/// (`RSAPublicKey`, RFC 8017 appendix A.1.1), a SEQUENCE of the modulus
/// and the exponent, each an unsigned INTEGER, both given big-endian.
#[must_use]
pub fn rsa_fingerprint(modulus: &[u8], exponent: &[u8]) -> [u8; 32] {
    crate::digest::shared(
        crate::digest::Shared::SystemdKeyFingerprint,
        &der::sequence(&[&der::unsigned(modulus), &der::unsigned(exponent)]),
    )
}

/// A public key another party holds, and the scheme the policy verifies
/// its signatures by: the key a signature's holder dictates, never one
/// atomos signs with. A scheme is verified only in the places its row
/// names ([`crate::policy::SignatureScheme::row`]): P-256 for a key inside
/// a TPM alone (EX-3), which the caller knows and this type cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationKey {
    /// The scheme its signatures are verified by.
    scheme: SignatureScheme,
    /// Its point's `x`, as long as the curve's coordinates.
    x: Vec<u8>,
    /// Its point's `y`, as long as the curve's coordinates.
    y: Vec<u8>,
    /// The key as a `SubjectPublicKeyInfo` in DER: what OpenSSL verifies
    /// with.
    info: Vec<u8>,
}

impl VerificationKey {
    /// The key of `scheme` whose point is (`x`, `y`), big-endian, each as
    /// long as the curve's coordinates (RFC 7518 section 6.2.1.2, RFC 9053
    /// section 7.1.1: both write a coordinate at its full length).
    ///
    /// # Errors
    ///
    /// [`Refused`] for a coordinate of another length, or a point that is
    /// not on the curve.
    pub fn from_point(scheme: SignatureScheme, x: &[u8], y: &[u8]) -> Result<Self, Refused> {
        let length = scheme.curve().coordinate_length();
        if x.len() != length || y.len() != length {
            return Err(Refused::policy(
                "a coordinate is not as long as the curve's",
            ));
        }
        let info = ecc_subject_public_key_info(scheme.curve(), x, y)?;
        Ok(Self {
            scheme,
            x: x.to_vec(),
            y: y.to_vec(),
            info,
        })
    }

    /// The key of `scheme` that `info`, a `SubjectPublicKeyInfo` in DER,
    /// holds.
    ///
    /// # Errors
    ///
    /// [`Refused`] where `info` is no key on the scheme's curve.
    pub fn from_der(scheme: SignatureScheme, info: &[u8]) -> Result<Self, Refused> {
        let (x, y) = ecc_point(scheme.curve(), info)?;
        Self::from_point(scheme, &x, &y)
    }

    /// The scheme its signatures are verified by.
    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// Its point's `x`, as long as the curve's coordinates.
    #[must_use]
    pub fn x(&self) -> &[u8] {
        &self.x
    }

    /// Its point's `y`, as long as the curve's coordinates.
    #[must_use]
    pub fn y(&self) -> &[u8] {
        &self.y
    }

    /// The key as a `SubjectPublicKeyInfo` in DER (RFC 5480).
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.info
    }

    /// Whether `signature` -- the integers `r` and `s`, each as long as the
    /// curve's order, one after the other (IEEE 1363; RFC 7518 section
    /// 3.4, RFC 9053 section 2.1) -- is its signature of `message`. A
    /// signature of another length is none.
    #[must_use]
    pub fn verify_fixed(&self, message: &[u8], signature: &[u8]) -> bool {
        let length = self.scheme.curve().coordinate_length();
        if signature.len() != 2 * length {
            return false;
        }
        let (r, s) = signature.split_at(length);
        ecdsa_signature(r, s).is_ok_and(|signature| self.verified(message, &signature))
    }

    /// Whether `signature`, an `ECDSA-Sig-Value` in DER, is its signature of
    /// `message`. Only the one DER encoding of its integers is a signature:
    /// one in another encoding of BER, or with bytes after it, is none --
    /// what OpenSSL's reader would take besides, [`ecdsa_integers`]
    /// refuses.
    #[must_use]
    pub fn verify_der(&self, message: &[u8], signature: &[u8]) -> bool {
        ecdsa_integers(signature).is_ok() && self.verified(message, signature)
    }

    /// Whether `signature`, in DER, is its signature of `message`, by the
    /// scheme's digest.
    fn verified(&self, message: &[u8], signature: &[u8]) -> bool {
        ecdsa_verified(self.scheme.curve(), &self.info, message, signature).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use atomos_openssl::bn::{BigNum, BigNumContext};
    use atomos_openssl::ec::{EcGroup, EcPoint};
    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::pkey_ctx::NonceType;
    use atomos_openssl::sign::Signer;
    use proptest::prelude::*;

    use super::{
        Curve, ecc_point, ecc_subject_public_key_info, ecdsa_integers, ecdsa_signature,
        ecdsa_verified, rsa_public,
    };

    /// A key on `curve` made by OpenSSL, with its point's coordinates.
    fn key(curve: Curve) -> (PKey<Private>, Vec<u8>, Vec<u8>) {
        let group = EcGroup::from_curve_name(curve.nid()).expect("a group");
        let key = PKey::generate_ec(&group).expect("a key");
        // A named curve's SubjectPublicKeyInfo ends with its point,
        // uncompressed: 0x04, then x and y (SEC 1 §2.3.3).
        let info = key.public_key_to_der().expect("its public half");
        let point = info
            .len()
            .checked_sub(1 + 2 * curve.coordinate_length())
            .and_then(|at| info.get(at..))
            .expect("the point");
        let (form, coordinates) = point.split_first().expect("its form");
        assert_eq!(*form, 0x04, "an uncompressed point");
        let (x, y) = coordinates.split_at(curve.coordinate_length());
        (key, x.to_vec(), y.to_vec())
    }

    /// `text`, hexadecimal as RFC 6979 writes it.
    fn bytes(text: &str) -> Vec<u8> {
        hex::decode(text.replace([' ', '\n'], "")).expect("hexadecimal")
    }

    /// A curve's vectors of RFC 6979: the curve, the public point's `x` and
    /// `y`, and for each message its `r` and `s`, hexadecimal.
    type Vectors = (
        Curve,
        &'static str,
        &'static str,
        [(&'static str, &'static str, &'static str); 2],
    );

    /// RFC 6979 appendix A.2.5's and A.2.6's keys and signatures with the
    /// digest of each curve's strength: the curve, the public point, and
    /// for "sample" and "test" their `r` and `s`.
    fn rfc_6979() -> [Vectors; 2] {
        [
            (
                Curve::P256,
                "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
                "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
                [
                    (
                        "sample",
                        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
                    ),
                    (
                        "test",
                        "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                        "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
                    ),
                ],
            ),
            (
                Curve::P384,
                "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
                 DEF8F0EA9055866064A254515480BC13",
                "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1\
                 288B231C3AE0D4FE7344FD2533264720",
                [
                    (
                        "sample",
                        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
                         81A648152E44ACF96E36DD1E80FABE46",
                        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
                         A329C145786E679E7B82C71A38628AC8",
                    ),
                    (
                        "test",
                        "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB\
                         0542A7F0812998DA8F1DD3CA3CF023DB",
                        "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0\
                         6A739F040649A667BF3B828246BAA5A5",
                    ),
                ],
            ),
        ]
    }

    /// RFC 6979's private keys of A.2.5 and A.2.6.
    fn rfc_6979_key(curve: Curve) -> PKey<Private> {
        let private = bytes(match curve {
            Curve::P256 => "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
            Curve::P384 => {
                "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8\
                 96D5724E4C70A825F872C9EA60D2EDF5"
            }
        });
        let group = EcGroup::from_curve_name(curve.nid()).expect("a group");
        let mut context = BigNumContext::new().expect("a context");
        let private = BigNum::from_slice(&private).expect("the scalar");
        let mut public = EcPoint::new(&group).expect("a point");
        public
            .mul_generator(&group, &private, &mut context)
            .expect("the point");
        PKey::private_key_from_ec_components(&group, &private, &public).expect("the key")
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: reference.
    #[test]
    fn a_tpm_s_point_and_integers_are_a_key_and_a_signature_any_verifier_takes() {
        for curve in [Curve::P256, Curve::P384] {
            let (key, x, y) = key(curve);
            let public = ecc_subject_public_key_info(curve, &x, &y).expect("a key");
            assert_eq!(public, key.public_key_to_der().expect("DER"), "{curve}");
            let message = b"atomos journal boot start v1\0";
            let made = Signer::new(curve.message_digest(), &key)
                .expect("a signer")
                .sign_oneshot_to_vec(message)
                .expect("signed");
            // OpenSSL's own DER, written again from its two integers, byte
            // for byte -- and again from integers of the TPM's fixed width,
            // padded with noughts in front.
            let (r, s) = ecdsa_integers(&made).expect("its integers");
            assert_eq!(ecdsa_signature(&r, &s).expect("DER"), made, "{curve}");
            let width = |integer: &[u8]| {
                let value = integer.strip_prefix(&[0][..]).unwrap_or(integer);
                let mut padded = vec![0; curve.coordinate_length() - value.len()];
                padded.extend_from_slice(value);
                padded
            };
            let signature = ecdsa_signature(&width(&r), &width(&s)).expect("DER");
            assert_eq!(signature, made, "{curve}");
            assert!(ecdsa_verified(curve, &public, message, &signature).expect("checked"));
            assert!(!ecdsa_verified(curve, &public, b"another", &signature).expect("checked"));
            assert!(!ecdsa_verified(curve, &public, message, b"no DER").expect("checked"));
        }
    }

    /// Verifies: REQ-ACME-1. Technique: partition of the encodings around
    /// the one DER encoding. Oracle: specification (X.690 section 10, SEC 1
    /// section 4.1.3), the bytes written out by hand.
    #[test]
    fn a_signature_s_integers_are_read_from_its_one_der_encoding_alone() {
        // SEQUENCE { INTEGER 1, INTEGER 0x0080 }: the sign byte left out.
        let der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80];
        assert_eq!(
            ecdsa_integers(&der).expect("its integers"),
            (vec![0x01], vec![0x80])
        );
        for (refused, what) in [
            (
                &[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80, 0x00][..],
                "a byte after it",
            ),
            (
                &[0x30, 0x81, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80][..],
                "a long length",
            ),
            (
                &[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x7f][..],
                "a needless nought",
            ),
            (
                &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01][..],
                "r zero",
            ),
            (&[0x30, 0x03, 0x02, 0x01, 0x01][..], "one integer"),
            (&[0x02, 0x01, 0x01][..], "no sequence"),
            (&[][..], "nothing"),
        ] {
            assert!(ecdsa_integers(refused).is_err(), "{what}");
        }
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_point_off_the_curve_a_coordinate_too_long_or_a_key_on_another_curve_is_refused() {
        let (_, x, y) = key(Curve::P256);
        assert!(ecc_subject_public_key_info(Curve::P256, &x, &x).is_err());
        let mut longer = vec![0];
        longer.extend_from_slice(&x);
        assert!(ecc_subject_public_key_info(Curve::P256, &longer, &y).is_err());
        let public = ecc_subject_public_key_info(Curve::P256, &x, &y).expect("a key");
        let refused = ecdsa_verified(Curve::P384, &public, b"", &[]).expect_err("refused");
        assert_eq!(refused.to_string(), "the key is not on the curve named");
    }

    /// Verifies: REQ-TPM-4. Technique: differential. Oracle: reference
    /// (RFC 6979 appendix A.2.5 and A.2.6, each `r` and `s` with its first
    /// bit set, and one `s` of P-256 whose first byte is 0x01), read by
    /// OpenSSL.
    #[test]
    fn the_rfc_s_points_and_integers_are_a_key_and_signatures_openssl_verifies() {
        for (curve, x, y, signatures) in rfc_6979() {
            let public = ecc_subject_public_key_info(curve, &bytes(x), &bytes(y)).expect("a key");
            let private = rfc_6979_key(curve);
            assert_eq!(
                public,
                private.public_key_to_der().expect("its public half"),
                "{curve}: the key OpenSSL writes of the RFC's private key"
            );
            for (message, r, s) in signatures {
                let signature = ecdsa_signature(&bytes(r), &bytes(s)).expect("DER");
                assert!(
                    ecdsa_verified(curve, &public, message.as_bytes(), &signature).expect("read"),
                    "{curve} {message}"
                );
                assert!(!ecdsa_verified(curve, &public, b"another", &signature).expect("read"));
            }
        }
    }

    /// Verifies: REQ-TPM-4. Technique: equivalence of two writers over
    /// OpenSSL's own deterministic signatures (RFC 6979), among them those
    /// whose `r` or `s` is shorter than the curve's order -- a leading zero
    /// byte -- and those whose first bit is set. Oracle: reference, OpenSSL
    /// writing the same signature in DER.
    #[test]
    fn a_signature_s_integers_are_written_as_openssl_writes_them_byte_for_byte() {
        for (curve, count) in [(Curve::P256, 4096), (Curve::P384, 2048)] {
            let key = rfc_6979_key(curve);
            let public = key.public_key_to_der().expect("its public half");
            let (mut short, mut first_bit) = (0, 0);
            for number in 0..count {
                let message = format!("atomos {number}");
                let mut signer = Signer::new(curve.message_digest(), &key).expect("a signer");
                signer
                    .set_nonce_type(NonceType::DETERMINISTIC_K)
                    .expect("RFC 6979's nonce");
                signer.update(message.as_bytes()).expect("fed");
                let made = signer.sign_to_vec().expect("signed");
                let (r, s) = ecdsa_integers(&made).expect("its integers");
                let length = curve.coordinate_length();
                short += usize::from(r.len() < length) + usize::from(s.len() < length);
                first_bit += usize::from(r.len() == length && r[0] & 0x80 != 0)
                    + usize::from(s.len() == length && s[0] & 0x80 != 0);
                assert_eq!(
                    ecdsa_signature(&r, &s).expect("DER"),
                    made,
                    "{curve} {message}"
                );
                // Handed at the curve's length, as a TPM hands them.
                let padded = |integer: &[u8]| {
                    let mut padded = vec![0; length - integer.len()];
                    padded.extend_from_slice(integer);
                    padded
                };
                assert_eq!(
                    ecdsa_signature(&padded(&r), &padded(&s)).expect("DER"),
                    made
                );
                if number % 256 == 0 {
                    assert!(
                        ecdsa_verified(curve, &public, message.as_bytes(), &made).expect("read")
                    );
                }
            }
            assert!(
                short > 0 && first_bit > 0,
                "{curve}: {short} short, {first_bit} led by a set bit"
            );
        }
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification
    /// (SEC 1 §2.3.4: a point that is not on the curve, and the point at
    /// infinity, are no public key).
    #[test]
    fn a_point_off_the_curve_at_infinity_or_too_long_is_refused() {
        let (curve, x, y, _) = rfc_6979()[0];
        let (x, y) = (bytes(x), bytes(y));
        assert!(ecc_subject_public_key_info(curve, &x, &x).is_err());
        assert!(ecc_subject_public_key_info(curve, &[0; 32], &[0; 32]).is_err());
        assert!(ecc_subject_public_key_info(curve, &[], &[]).is_err());
        let mut longer = vec![1];
        longer.extend_from_slice(&x);
        assert!(ecc_subject_public_key_info(curve, &longer, &y).is_err());
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification
    /// (an ECDSA signature's integers lie in [1, n-1]; a key verifies only
    /// on its own curve).
    #[test]
    fn a_zero_integer_a_key_of_another_curve_and_no_der_are_refused() {
        assert!(ecdsa_signature(&[], &[1]).is_err());
        assert!(ecdsa_signature(&[1], &[0, 0]).is_err());
        let (curve, x, y, signatures) = rfc_6979()[0];
        let public = ecc_subject_public_key_info(curve, &bytes(x), &bytes(y)).expect("a key");
        let (message, r, s) = signatures[0];
        let signature = ecdsa_signature(&bytes(r), &bytes(s)).expect("DER");
        assert!(ecdsa_verified(Curve::P384, &public, message.as_bytes(), &signature).is_err());
        assert!(ecdsa_verified(curve, b"no key", message.as_bytes(), &signature).is_err());
        assert!(!ecdsa_verified(curve, &public, message.as_bytes(), b"no DER").unwrap_or(false));
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_curve_is_known_by_the_tcg_s_identifier_and_signs_its_strength_s_digest() {
        assert_eq!(Curve::of(0x0003), Some(Curve::P256));
        assert_eq!(Curve::of(0x0004), Some(Curve::P384));
        assert_eq!(Curve::of(0x0005), None);
        for curve in [Curve::P256, Curve::P384] {
            assert_eq!(
                curve.digest(b"").expect("a digest").len(),
                curve.digest_length()
            );
        }
        assert_eq!(Curve::P384.digest_length(), 48);
        assert_eq!(Curve::P384.to_string(), "P-384");
        assert_eq!(Curve::P256.to_string(), "P-256");
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: reference.
    #[test]
    fn an_rsa_key_s_modulus_exponent_and_fingerprint_are_read_from_its_subject_public_key_info() {
        let key = PKey::generate_rsa(2048).expect("a key");
        let (modulus, exponent) = (
            key.rsa_modulus().expect("its modulus").to_vec(),
            key.rsa_public_exponent().expect("its exponent").to_vec(),
        );
        let public = rsa_public(&key.public_key_to_pem().expect("PEM")).expect("read");
        assert_eq!(public.modulus, modulus);
        assert_eq!(public.exponent, vec![1, 0, 1]);
        assert_eq!(public.exponent, exponent);
        // OpenSSL's `SubjectPublicKeyInfo` of RSA-2048 carries PKCS #1's
        // `RSAPublicKey` whole in its BIT STRING, from its 25th byte on:
        // the fingerprint is SHA-256 of that, as systemd-measure's `pkfp`.
        let spki = key.public_key_to_der().expect("DER");
        assert_eq!(
            (spki[19], spki[23]),
            (0x03, 0x00),
            "a BIT STRING of no unused bits"
        );
        assert_eq!(
            public.fingerprint,
            crate::digest::shared(crate::digest::Shared::SystemdKeyFingerprint, &spki[24..])
        );
        assert!(rsa_public(b"no key").is_err());
        let refused = rsa_public(&key_of_another_kind()).expect_err("refused");
        assert_eq!(refused.to_string(), "the key is not an RSA key");
    }

    /// An EC key's `SubjectPublicKeyInfo` in PEM: a public key, not RSA's.
    fn key_of_another_kind() -> Vec<u8> {
        let (key, _, _) = key(Curve::P256);
        key.public_key_to_pem().expect("PEM")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-4. Technique: property over any two non-zero
        /// integers. Oracle: the integers OpenSSL's reader reads back from
        /// the DER, apart from the writer.
        #[test]
        fn any_two_integers_are_read_back_from_their_signature(
            r in proptest::collection::vec(any::<u8>(), 1..49),
            s in proptest::collection::vec(any::<u8>(), 1..49),
        ) {
            prop_assume!(r.iter().any(|byte| *byte != 0) && s.iter().any(|byte| *byte != 0));
            let signature = ecdsa_signature(&r, &s).expect("DER");
            let (read_r, read_s) = ecdsa_integers(&signature).expect("its integers");
            let significant = |integer: &[u8]| -> Vec<u8> {
                integer.iter().copied().skip_while(|byte| *byte == 0).collect()
            };
            prop_assert_eq!(read_r, significant(&r));
            prop_assert_eq!(read_s, significant(&s));
        }
    }

    /// Verifies: REQ-ACME-4. Technique: partition, property. Oracle: relation.
    #[test]
    fn a_point_is_read_back_as_the_coordinates_it_was_written_from() {
        for curve in [Curve::P256, Curve::P384] {
            let (_, x, y) = key(curve);
            let public = ecc_subject_public_key_info(curve, &x, &y).expect("a key");
            assert_eq!(ecc_point(curve, &public).expect("its point"), (x, y));
            let other = match curve {
                Curve::P256 => Curve::P384,
                Curve::P384 => Curve::P256,
            };
            assert_eq!(
                ecc_point(other, &public).map_err(|refused| refused.to_string()),
                Err("the key is not on the curve named".to_owned())
            );
        }
        assert!(ecc_point(Curve::P384, b"no key").is_err());
    }

    /// Verifies: REQ-ACME-4. Technique: partition (SEC 1's two forms of a
    /// point, section 2.3.3). Oracle: specification (the compressed form is
    /// `x` and the parity of `y`, RFC 5480's `SubjectPublicKeyInfo` around it).
    #[test]
    fn a_key_written_with_its_point_compressed_is_read_as_its_coordinates() {
        for (curve, info) in [
            (
                Curve::P256,
                &[
                    0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00,
                ][..],
            ),
            (
                Curve::P384,
                &[
                    0x30, 0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00,
                ][..],
            ),
        ] {
            let (_, x, y) = key(curve);
            let parity = y.last().map_or(0, |last| last & 1);
            let mut compressed = info.to_vec();
            compressed.push(0x02 | parity);
            compressed.extend_from_slice(&x);
            assert_eq!(ecc_point(curve, &compressed).expect("its point"), (x, y));
        }
    }
}
