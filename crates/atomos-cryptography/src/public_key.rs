// SPDX-License-Identifier: Apache-2.0

//! Public keys and signatures in the forms the standards write them, for
//! keys whose private half is not atomos's to hold: an ECDSA key inside a
//! TPM, which gives its point and its signatures as bare integers (TPM 2.0
//! Part 2, `TPMS_ECC_POINT`, `TPMS_SIGNATURE_ECDSA`), and the RSA key of a
//! signed PCR policy, whose public half an image carries as PEM (decision
//! 0065). The standing exceptions the curves and RSA-2048 are: "a key
//! inside a TPM, what the TPM offers", and the PCR policy's key (EX-3b).
//! OpenSSL writes and reads every form (§4, Q-205).

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::PKey;

use crate::Refused;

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

    /// The digest of `message` that is signed on it.
    #[must_use]
    pub fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::P256 => openssl::sha::sha256(message).to_vec(),
            Self::P384 => openssl::sha::sha384(message).to_vec(),
        }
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
/// [`Refused`] where the point is not on the curve.
pub fn ecc_subject_public_key_info(curve: Curve, x: &[u8], y: &[u8]) -> Result<Vec<u8>, Refused> {
    let group = EcGroup::from_curve_name(curve.nid())?;
    let mut context = BigNumContext::new()?;
    let mut point = EcPoint::new(&group)?;
    let (x, y) = (BigNum::from_slice(x)?, BigNum::from_slice(y)?);
    point.set_affine_coordinates_gfp(&group, &x, &y, &mut context)?;
    let key = EcKey::from_public_key(&group, &point)?;
    key.check_key()?;
    Ok(PKey::from_ec_key(key)?.public_key_to_der()?)
}

/// An ECDSA signature given as its integers `r` and `s`, big-endian, in
/// DER (`ECDSA-Sig-Value`, RFC 5480 / SEC 1): what any verifier takes.
///
/// # Errors
///
/// [`Refused`] where OpenSSL cannot write it.
pub fn ecdsa_signature(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Refused> {
    let signature =
        EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?;
    Ok(signature.to_der()?)
}

/// Whether `signature`, DER, is an ECDSA signature of `message` by the key
/// `public`, a `SubjectPublicKeyInfo` in DER on `curve`, over the curve's
/// digest.
///
/// # Errors
///
/// [`Refused`] where the key or the signature cannot be read.
pub fn ecdsa_verified(
    curve: Curve,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Refused> {
    let key = PKey::public_key_from_der(public)?.ec_key()?;
    let signature = EcdsaSig::from_der(signature)?;
    Ok(signature.verify(&curve.digest(message), &key)?)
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

/// The RSA public key in `pem` -- `SubjectPublicKeyInfo` or PKCS #1, as
/// `.pcrpkey` may hold it.
///
/// # Errors
///
/// [`Refused`] where `pem` holds no RSA public key.
pub fn rsa_public(pem: &[u8]) -> Result<RsaPublic, Refused> {
    let rsa = match openssl::rsa::Rsa::public_key_from_pem(pem) {
        Ok(rsa) => rsa,
        Err(_) => openssl::rsa::Rsa::public_key_from_pem_pkcs1(pem)?,
    };
    Ok(RsaPublic {
        modulus: rsa.n().to_vec(),
        exponent: rsa.e().to_vec(),
        fingerprint: openssl::sha::sha256(&rsa.public_key_to_der_pkcs1()?),
    })
}

#[cfg(test)]
mod tests {
    use super::{Curve, ecc_subject_public_key_info, ecdsa_signature, ecdsa_verified, rsa_public};

    /// A key on `curve` made by OpenSSL, as its point's coordinates, with
    /// itself.
    fn key(curve: Curve) -> (openssl::ec::EcKey<openssl::pkey::Private>, Vec<u8>, Vec<u8>) {
        let group = openssl::ec::EcGroup::from_curve_name(curve.nid()).expect("a group");
        let key = openssl::ec::EcKey::generate(&group).expect("a key");
        let mut x = openssl::bn::BigNum::new().expect("x");
        let mut y = openssl::bn::BigNum::new().expect("y");
        let mut context = openssl::bn::BigNumContext::new().expect("a context");
        key.public_key()
            .affine_coordinates(&group, &mut x, &mut y, &mut context)
            .expect("coordinates");
        (key, x.to_vec(), y.to_vec())
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: reference.
    #[test]
    fn a_tpm_s_point_and_integers_are_a_key_and_a_signature_any_verifier_takes() {
        for curve in [Curve::P256, Curve::P384] {
            let (key, x, y) = key(curve);
            let public = ecc_subject_public_key_info(curve, &x, &y).expect("a key");
            assert_eq!(
                openssl::pkey::PKey::public_key_from_der(&public)
                    .expect("read")
                    .ec_key()
                    .expect("EC")
                    .public_key_to_der()
                    .expect("DER"),
                key.public_key_to_der().expect("DER"),
                "{curve}"
            );
            let message = b"atomos journal boot start v1\0";
            let made =
                openssl::ecdsa::EcdsaSig::sign(&curve.digest(message), &key).expect("signed");
            let signature = ecdsa_signature(&made.r().to_vec(), &made.s().to_vec()).expect("DER");
            assert!(ecdsa_verified(curve, &public, message, &signature).expect("checked"));
            assert!(!ecdsa_verified(curve, &public, b"another", &signature).expect("checked"));
        }
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_point_off_the_curve_is_refused() {
        let (_, x, _) = key(Curve::P256);
        assert!(ecc_subject_public_key_info(Curve::P256, &x, &x).is_err());
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_curve_is_known_by_the_tcg_s_identifier_and_signs_its_strength_s_digest() {
        assert_eq!(Curve::of(0x0003), Some(Curve::P256));
        assert_eq!(Curve::of(0x0004), Some(Curve::P384));
        assert_eq!(Curve::of(0x0005), None);
        assert_eq!(Curve::P256.digest(b"").len(), Curve::P256.digest_length());
        assert_eq!(Curve::P384.digest(b"").len(), Curve::P384.digest_length());
        assert_eq!(Curve::P384.digest_length(), 48);
        assert_eq!(Curve::P384.to_string(), "P-384");
        assert_eq!(Curve::P256.to_string(), "P-256");
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: reference.
    #[test]
    fn an_rsa_key_s_modulus_exponent_and_fingerprint_are_read_from_either_pem() {
        let rsa = openssl::rsa::Rsa::generate(2048).expect("a key");
        let spki = openssl::pkey::PKey::from_rsa(rsa.clone())
            .expect("a key")
            .public_key_to_pem()
            .expect("PEM");
        let pkcs1 = rsa.public_key_to_pem_pkcs1().expect("PEM");
        for pem in [spki, pkcs1] {
            let public = rsa_public(&pem).expect("read");
            assert_eq!(public.modulus, rsa.n().to_vec());
            assert_eq!(public.exponent, vec![1, 0, 1]);
            assert_eq!(
                public.fingerprint,
                openssl::sha::sha256(&rsa.public_key_to_der_pkcs1().expect("DER"))
            );
        }
        assert!(rsa_public(b"no key").is_err());
    }
}
