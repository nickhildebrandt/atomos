// SPDX-License-Identifier: Apache-2.0

//! An X.509 certificate someone else issued, read from its DER, and a
//! signature someone else made verified by its key: what a trusted list's
//! XML signature (ETSI TS 119 612) and, later, a document's are checked
//! with.
//!
//! The algorithm is the signer's, not atomos's: a signature atomos makes
//! follows the standard's [`crate::policy::Purpose::Signature`] row, while
//! one it verifies was made by whoever signed. So what is verified is held
//! to a floor instead -- the digests the standard knows ([`Digest`]), RSA
//! of at least [`RSA_FLOOR`] bits (BSI TR-02102-1 and ETSI TS 119 312 agree
//! on 2048 bits as the least still acceptable), and ECDSA on the NIST
//! curves P-256, P-384 and P-521 -- and a signature beneath it is refused
//! by name ([`Error`]) rather than judged.

use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Verifier};
use openssl::x509::X509;

use crate::Refused;
use crate::policy::Digest;

/// The fewest bits an RSA key a signature is verified with may have.
pub const RSA_FLOOR: u32 = 2048;

/// A signature algorithm, as a verified signature names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// RSASSA-PKCS1-v1_5 (RFC 8017, section 8.2) over the digest.
    Pkcs1(Digest),
    /// RSASSA-PSS (RFC 8017, section 8.1) over the digest, MGF1 with the
    /// same digest and a salt as long as it (RFC 6931, section 2.3.10).
    Pss(Digest),
    /// ECDSA (FIPS 186-5) over the digest, the signature written as its
    /// two integers, `r` then `s`, each as long as the curve's order (RFC
    /// 4050; XML Signature 1.1, section 6.4.3).
    Ecdsa(Digest),
}

/// Why a certificate cannot be read or a signature cannot be judged.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No certificate OpenSSL reads.
    #[error("no X.509 certificate in DER")]
    Unread(#[source] Refused),
    /// A certificate with bytes after it, or whose outer structure is not
    /// in DER.
    #[error("a certificate with bytes after it, or its outer structure not in DER")]
    Encoding,
    /// An RSA key beneath [`RSA_FLOOR`].
    #[error("its RSA key has {bits} bits, fewer than the {RSA_FLOOR} a signature is verified with")]
    Weak {
        /// The key's bits.
        bits: u32,
    },
    /// An elliptic curve other than P-256, P-384 and P-521.
    #[error("its key is on a curve other than P-256, P-384 and P-521")]
    Curve,
    /// A key of another kind than the algorithm's.
    #[error("its key is no {0} key")]
    Kind(&'static str),
    /// An ECDSA signature other than two integers as long as the curve's
    /// order.
    #[error("an ECDSA signature of {found} bytes, and the curve's two integers are {wanted} bytes")]
    Halves {
        /// The signature's bytes.
        found: usize,
        /// The bytes of the curve's two integers.
        wanted: usize,
    },
    /// What OpenSSL refused.
    #[error("OpenSSL refused")]
    Refused(#[from] Refused),
}

/// A certificate, and the DER it was read from.
#[derive(Clone)]
pub struct Certificate {
    /// OpenSSL's.
    certificate: X509,
    /// Its DER, as handed in.
    der: Vec<u8>,
}

impl std::fmt::Debug for Certificate {
    /// By its subject.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Certificate")
            .field(&self.subject())
            .finish()
    }
}

impl PartialEq for Certificate {
    /// The same DER.
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for Certificate {}

impl Certificate {
    /// The certificate `der` is.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`], where OpenSSL reads none; [`Error::Encoding`],
    /// where it reads one that it writes otherwise than handed in.
    ///
    /// What the comparison holds: no bytes after the certificate, and its
    /// outer structure -- the sequence, the signature's algorithm and value
    /// -- in DER. The `tbsCertificate` is not held to DER by it: OpenSSL
    /// keeps that part's encoding as received, since the issuer's signature
    /// is over those bytes, and writes them back unchanged. Nothing here
    /// needs more: a key, a subject and a digest are read from what was
    /// signed, as it was signed.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let certificate =
            X509::from_der(der).map_err(|stack| Error::Unread(Refused::from(stack)))?;
        let written = certificate.to_der().map_err(Refused::from)?;
        if written != der {
            return Err(Error::Encoding);
        }
        Ok(Self {
            certificate,
            der: der.to_vec(),
        })
    }

    /// Its DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The digest `digest` of its DER: what `XAdES` names a signing
    /// certificate by.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], where OpenSSL could not compute it.
    pub fn digest(&self, digest: Digest) -> Result<Vec<u8>, Error> {
        crate::digest::of(digest, &self.der).map_err(Error::Refused)
    }

    /// The SHA-256 of its subject's public key, the DER of its
    /// `SubjectPublicKeyInfo`: what tells a key, whichever certificate
    /// carries it.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], where OpenSSL could not write the key.
    pub fn key_digest(&self) -> Result<[u8; 32], Error> {
        let key = self
            .certificate
            .public_key()
            .and_then(|key| key.public_key_to_der());
        let key = key.map_err(Refused::from)?;
        Ok(openssl::sha::sha256(&key))
    }

    /// Its subject: each field by its long name and its value, separated
    /// by commas.
    #[must_use]
    pub fn subject(&self) -> String {
        self.certificate
            .subject_name()
            .entries()
            .map(|entry| {
                format!(
                    "{}={}",
                    entry.object(),
                    String::from_utf8_lossy(entry.data().as_slice())
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The country its subject names (`countryName`, ISO 3166-1's two
    /// letters); `None` where it names none, or one of other bytes.
    #[must_use]
    pub fn country(&self) -> Option<String> {
        self.certificate
            .subject_name()
            .entries_by_nid(Nid::COUNTRYNAME)
            .next()
            .and_then(|entry| std::str::from_utf8(entry.data().as_slice()).ok())
            .map(str::to_owned)
    }

    /// Whether `signature` is its key's signature of `message` under
    /// `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Error`], where its key is beneath the floor or of another kind
    /// than the algorithm's, or OpenSSL refused.
    pub fn verifies(
        &self,
        algorithm: Algorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        let key = self.certificate.public_key().map_err(Refused::from)?;
        match algorithm {
            Algorithm::Pkcs1(_) | Algorithm::Pss(_) => {
                let bits = rsa(&key, matches!(algorithm, Algorithm::Pss(_)))?;
                if bits < RSA_FLOOR {
                    return Err(Error::Weak { bits });
                }
            }
            Algorithm::Ecdsa(_) => {
                let wanted = 2 * curve(&key)?;
                if signature.len() != wanted {
                    return Err(Error::Halves {
                        found: signature.len(),
                        wanted,
                    });
                }
            }
        }
        Ok(verified(&key, algorithm, message, signature).map_err(Refused::from)?)
    }
}

/// Whether `signature` is `key`'s signature of `message` under
/// `algorithm`, as OpenSSL verifies it: ECDSA's two integers written as
/// the DER structure OpenSSL reads first. A signature OpenSSL cannot read
/// is no signature of the key.
fn verified(
    key: &PKey<Public>,
    algorithm: Algorithm,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorStack> {
    let (Algorithm::Pkcs1(digest) | Algorithm::Pss(digest) | Algorithm::Ecdsa(digest)) = algorithm;
    let mut verifier = Verifier::new(digest.message_digest(), key)?;
    let encoded = match algorithm {
        Algorithm::Pkcs1(_) => signature.to_vec(),
        Algorithm::Pss(_) => {
            verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
            verifier.set_rsa_mgf1_md(digest.message_digest())?;
            verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            signature.to_vec()
        }
        Algorithm::Ecdsa(_) => {
            let (r, s) = signature.split_at(signature.len() / 2);
            let r = BigNum::from_slice(r)?;
            let s = BigNum::from_slice(s)?;
            EcdsaSig::from_private_components(r, s)?.to_der()?
        }
    };
    verifier.update(message)?;
    Ok(verifier.verify(&encoded).unwrap_or(false))
}

/// The bits of `key`, an RSA key -- or, for a PSS signature, an RSA key
/// restricted to PSS (RFC 4055, `id-RSASSA-PSS`).
fn rsa(key: &PKey<Public>, pss: bool) -> Result<u32, Error> {
    if key.id() == Id::RSA || (pss && key.id() == Id::RSA_PSS) {
        Ok(key.bits())
    } else {
        Err(Error::Kind("RSA"))
    }
}

/// The bytes of the order of `key`'s curve, where it is an elliptic-curve
/// key on P-256, P-384 or P-521.
fn curve(key: &PKey<Public>) -> Result<usize, Error> {
    if key.id() != Id::EC {
        return Err(Error::Kind("elliptic-curve"));
    }
    let ec = key.ec_key().map_err(Refused::from)?;
    let named = ec.group().curve_name();
    match named {
        Some(Nid::X9_62_PRIME256V1) => Ok(32),
        Some(Nid::SECP384R1) => Ok(48),
        Some(Nid::SECP521R1) => Ok(66),
        _ => Err(Error::Curve),
    }
}
