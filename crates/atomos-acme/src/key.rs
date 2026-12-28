// SPDX-License-Identifier: Apache-2.0

//! An account's key: the public half as a JSON Web Key (RFC 7517, RFC 7518
//! section 6.2), the JWS algorithm it signs with (RFC 7518 section 3.4),
//! its thumbprint (RFC 7638) and the key authorization a challenge is
//! answered with (RFC 8555 section 8.1).
//!
//! Two algorithms, each ECDSA with the digest of its curve's strength:
//! `ES384` on P-384, atomos's one classical curve (CONTRIBUTING §4), and
//! `ES256` on P-256, what every PC Client TPM offers -- a key inside a TPM
//! signs with what the TPM offers, the policy's standing exception EX-3.
//! Every other algorithm is refused where a request names it, with
//! `badSignatureAlgorithm` and these two (RFC 8555 section 6.2).

use std::fmt;

use atomos_cryptography::base64::{decode_url, encode_url};
use atomos_cryptography::digest::{Standard, standard};
use atomos_cryptography::public_key::{
    Curve, ecc_point, ecc_subject_public_key_info, ecdsa_signature, ecdsa_verified,
};
use serde::{Deserialize, Serialize};

/// A JWS algorithm an account key signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA over P-256 with SHA-256.
    Es256,
    /// ECDSA over P-384 with SHA-384.
    Es384,
}

impl Algorithm {
    /// Every algorithm, in the order a `badSignatureAlgorithm` names them.
    pub const ALL: [Self; 2] = [Self::Es384, Self::Es256];

    /// Its name, as a JWS's `alg` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// The algorithm `word` names, where it is one of these.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.word() == word)
    }

    /// The curve its key is on.
    #[must_use]
    pub const fn curve(self) -> Curve {
        match self {
            Self::Es256 => Curve::P256,
            Self::Es384 => Curve::P384,
        }
    }

    /// The name of the curve, as a JWK's `crv` writes it.
    #[must_use]
    pub const fn curve_word(self) -> &'static str {
        match self {
            Self::Es256 => "P-256",
            Self::Es384 => "P-384",
        }
    }

    /// How long each of a signature's integers, and each coordinate of a
    /// key, is: the curve's order in bytes (RFC 7518 section 3.4).
    #[must_use]
    pub const fn length(self) -> usize {
        match self {
            Self::Es256 => 32,
            Self::Es384 => 48,
        }
    }
}

/// Why a JSON Web Key is no account key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unusable {
    /// Its `kty` is not `EC`: no key of an algorithm here. Said without
    /// the word read, as every refusal of what a party sent (C-SECRET-1),
    /// and so is the curve.
    #[error("the key's type is not EC, the one type of ES256 and ES384")]
    Type,
    /// Its `crv` is not P-256 or P-384.
    #[error("the curve is not P-256 or P-384")]
    Curve,
    /// A coordinate is not base64url, or not as long as the curve's.
    #[error("the coordinate `{0}` is not the curve's length in base64url")]
    Coordinate(&'static str),
    /// The point is not on the curve.
    #[error("the point is not on the curve")]
    Point,
    /// Its members are not those of a JWK of an elliptic curve.
    #[error("the key's members are not a JWK's of an elliptic curve")]
    Members,
    /// It holds the private half, `d`, which no request may carry.
    #[error("the key holds its private half, which no request may carry")]
    Private,
}

/// An account key's public half, as a JSON Web Key writes it: the curve
/// and the point, checked to be on the curve when it is made.
#[derive(Clone, PartialEq, Eq)]
pub struct Jwk {
    algorithm: Algorithm,
    x: Vec<u8>,
    y: Vec<u8>,
    /// The key as a `SubjectPublicKeyInfo` in DER, what OpenSSL verifies
    /// with.
    public: Vec<u8>,
}

impl fmt::Debug for Jwk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Jwk")
            .field("algorithm", &self.algorithm)
            .field("thumbprint", &self.thumbprint().to_string())
            .finish_non_exhaustive()
    }
}

impl Jwk {
    /// The key of `algorithm` whose point is (`x`, `y`), big-endian, each
    /// as long as the curve's.
    ///
    /// # Errors
    ///
    /// [`Unusable::Coordinate`] for a coordinate of another length,
    /// [`Unusable::Point`] for a point that is not on the curve.
    pub fn new(algorithm: Algorithm, x: &[u8], y: &[u8]) -> Result<Self, Unusable> {
        for (name, coordinate) in [("x", x), ("y", y)] {
            if coordinate.len() != algorithm.length() {
                return Err(Unusable::Coordinate(name));
            }
        }
        let public =
            ecc_subject_public_key_info(algorithm.curve(), x, y).map_err(|_| Unusable::Point)?;
        Ok(Self {
            algorithm,
            x: x.to_vec(),
            y: y.to_vec(),
            public,
        })
    }

    /// The key of `algorithm` that `public`, a `SubjectPublicKeyInfo` in
    /// DER, holds.
    ///
    /// # Errors
    ///
    /// [`Unusable::Point`] where it is no key on the algorithm's curve.
    pub fn from_der(algorithm: Algorithm, public: &[u8]) -> Result<Self, Unusable> {
        let (x, y) = ecc_point(algorithm.curve(), public).map_err(|_| Unusable::Point)?;
        Self::new(algorithm, &x, &y)
    }

    /// The key a JSON value of a JWK writes.
    ///
    /// # Errors
    ///
    /// [`Unusable`], where it is no account key: [`Unusable::Members`]
    /// where its members are not a JWK's of an elliptic curve.
    pub fn read_value(value: atomos_json::Value) -> Result<Self, Unusable> {
        let members: Members = atomos_json::from_value(value).map_err(|_| Unusable::Members)?;
        Self::try_from(members)
    }

    /// The algorithm it signs with.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Whether `signature` -- the integers `r` and `s`, each as long as the
    /// curve's, one after the other (RFC 7518 section 3.4) -- is its
    /// signature of `input`.
    #[must_use]
    pub fn verify(&self, input: &[u8], signature: &[u8]) -> bool {
        if signature.len() != 2 * self.algorithm.length() {
            return false;
        }
        let (r, s) = signature.split_at(self.algorithm.length());
        let Ok(signature) = ecdsa_signature(r, s) else {
            return false;
        };
        ecdsa_verified(self.algorithm.curve(), &self.public, input, &signature).unwrap_or(false)
    }

    /// Its thumbprint (RFC 7638): the SHA-256 of its required members,
    /// `crv`, `kty`, `x` and `y`, in that order and with no white space.
    #[must_use]
    pub fn thumbprint(&self) -> Thumbprint {
        Thumbprint(standard(
            Standard::JwkThumbprint,
            &crate::json::write(&self.members()),
        ))
    }

    /// Its members as a JWK writes them.
    fn members(&self) -> Members {
        Members {
            crv: self.algorithm.curve_word().to_owned(),
            d: None,
            kty: "EC".to_owned(),
            x: encode_url(&self.x),
            y: encode_url(&self.y),
        }
    }
}

/// A JWK's members, as RFC 7518 section 6.2 names them, in RFC 7638's
/// lexicographic order.
#[derive(Debug, Serialize, Deserialize)]
struct Members {
    crv: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    d: Option<String>,
    kty: String,
    x: String,
    y: String,
}

impl Serialize for Jwk {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.members().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Jwk {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let members = Members::deserialize(deserializer)?;
        Self::try_from(members).map_err(serde::de::Error::custom)
    }
}

impl TryFrom<Members> for Jwk {
    type Error = Unusable;

    fn try_from(members: Members) -> Result<Self, Unusable> {
        if members.d.is_some() {
            return Err(Unusable::Private);
        }
        if members.kty != "EC" {
            return Err(Unusable::Type);
        }
        let algorithm = Algorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.curve_word() == members.crv)
            .ok_or(Unusable::Curve)?;
        let x = decode_url(&members.x).map_err(|_| Unusable::Coordinate("x"))?;
        let y = decode_url(&members.y).map_err(|_| Unusable::Coordinate("y"))?;
        Self::new(algorithm, &x, &y)
    }
}

/// A key's thumbprint (RFC 7638), written in base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Thumbprint([u8; 32]);

impl Thumbprint {
    /// Its 32 bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Thumbprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&encode_url(&self.0))
    }
}

/// A challenge's key authorization (RFC 8555 section 8.1): its token, a
/// full stop and the account key's thumbprint -- what binds a challenge
/// answered to the account that answers it.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyAuthorization(String);

impl fmt::Debug for KeyAuthorization {
    /// Its text: nothing secret, as every part of it is shown to whoever
    /// reads the authorization and the key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("KeyAuthorization")
            .field(&self.0)
            .finish()
    }
}

impl KeyAuthorization {
    /// The key authorization of `token` for the account key `key`.
    #[must_use]
    pub fn new(token: &crate::resource::Token, key: &Jwk) -> Self {
        Self(format!("{}.{}", token.as_str(), key.thumbprint()))
    }

    /// Its text: what `http-01` serves.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its SHA-256: what `tls-alpn-01`'s `acmeIdentifier` extension holds
    /// (RFC 8737 section 3), and the qualifying data a TPM's `TPM2_Certify`
    /// and `TPM2_Quote` sign in `device-attest-01`'s attestation, the
    /// challenge WebAuthn's attestation is computed over (the draft's
    /// section 5).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        standard(Standard::AcmeKeyAuthorization, self.0.as_bytes())
    }

    /// The text of the TXT record `dns-01` publishes (RFC 8555 section
    /// 8.4): its SHA-256 in base64url.
    #[must_use]
    pub fn dns_record(&self) -> String {
        encode_url(&self.digest())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_cryptography::base64::{decode_url, encode_url};

    use super::{Algorithm, Jwk, KeyAuthorization, Members, Unusable};
    use crate::resource::Token;

    /// RFC 7515 appendix A.3's P-256 key: `x` and `y`.
    pub(crate) const A3_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    pub(crate) const A3_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

    /// RFC 7515 appendix A.3's key.
    pub(crate) fn a3() -> Jwk {
        Jwk::new(
            Algorithm::Es256,
            &decode_url(A3_X).expect("x"),
            &decode_url(A3_Y).expect("y"),
        )
        .expect("the appendix's key")
    }

    /// Verifies: REQ-ACME-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_s_members_are_written_as_rfc_7518_names_them_and_read_back() {
        let key = a3();
        let written = String::from_utf8(crate::json::write(&key)).expect("UTF-8");
        assert_eq!(
            written,
            format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{A3_X}\",\"y\":\"{A3_Y}\"}}")
        );
        assert_eq!(crate::json::read::<Jwk>("a key", &written), Ok(key.clone()));
        assert_eq!(key.algorithm(), Algorithm::Es256);
        assert!(format!("{key:?}").starts_with("Jwk { algorithm: Es256, thumbprint: "));
    }

    /// Verifies: REQ-ACME-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_that_is_no_account_key_is_refused_by_its_reason() {
        let base = || Members {
            crv: "P-256".to_owned(),
            d: None,
            kty: "EC".to_owned(),
            x: A3_X.to_owned(),
            y: A3_Y.to_owned(),
        };
        let cases = [
            (
                Members {
                    d: Some("AAAA".to_owned()),
                    ..base()
                },
                Unusable::Private,
            ),
            (
                Members {
                    kty: "RSA".to_owned(),
                    ..base()
                },
                Unusable::Type,
            ),
            (
                Members {
                    crv: "P-521".to_owned(),
                    ..base()
                },
                Unusable::Curve,
            ),
            (
                Members {
                    x: "AAAA".to_owned(),
                    ..base()
                },
                Unusable::Coordinate("x"),
            ),
            (
                Members {
                    y: "not base64url!".to_owned(),
                    ..base()
                },
                Unusable::Coordinate("y"),
            ),
            (
                Members {
                    y: A3_X.to_owned(),
                    ..base()
                },
                Unusable::Point,
            ),
        ];
        for (members, refusal) in cases {
            assert_eq!(Jwk::try_from(members), Err(refusal));
        }
        let text = String::from_utf8(crate::json::write(&Members {
            d: Some("AAAA".to_owned()),
            ..base()
        }))
        .expect("UTF-8");
        let refused = crate::json::read::<Jwk>("a key", &text).expect_err("private");
        assert_eq!(
            refused.why,
            "the key holds its private half, which no request may carry"
        );
        assert_eq!(
            Jwk::from_der(Algorithm::Es384, b"no key"),
            Err(Unusable::Point)
        );
        assert_eq!(
            Jwk::read_value(atomos_json::json!({"kty": "RSA", "n": "AQAB"})),
            Err(Unusable::Members)
        );
        assert_eq!(Unusable::Point.to_string(), "the point is not on the curve");
    }

    /// Verifies: REQ-ACME-4, REQ-ACME-5. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_7638_s_and_rfc_8555_s_derivations_hold_for_the_appendix_key() {
        let key = a3();
        let thumbprint = key.thumbprint();
        // RFC 7638 section 3.1's own example is an RSA key, which no account
        // here may hold; this is section 3.2's construction for an EC key
        // -- `{"crv":...,"kty":"EC","x":...,"y":...}`, the required
        // members alone in lexical order, no whitespace -- over RFC 7515
        // A.3's key, its SHA-256 taken by `openssl dgst -sha256` and
        // written by `basenc --base64url`.
        assert_eq!(
            thumbprint.to_string(),
            "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
        );
        assert_eq!(thumbprint.to_string(), encode_url(thumbprint.bytes()));
        assert_eq!(
            String::from_utf8(crate::json::write(&key.members())).expect("text"),
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{A3_X}","y":"{A3_Y}"}}"#)
        );
        let token = Token::new("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA").expect("a token");
        let authorization = KeyAuthorization::new(&token, &key);
        assert_eq!(
            authorization.as_str(),
            "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
        );
        // The same tools' SHA-256 of the key authorization.
        assert_eq!(
            authorization.dns_record(),
            "ZaJgFtIV4WA0t2MzN7kbSk0sfRd2GZjaxRqaSTAK6lI"
        );
        assert_eq!(
            encode_url(&authorization.digest()),
            "ZaJgFtIV4WA0t2MzN7kbSk0sfRd2GZjaxRqaSTAK6lI"
        );
        assert!(format!("{authorization:?}").contains(authorization.as_str()));
    }

    /// Verifies: REQ-ACME-2. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn rfc_7515_s_es256_example_verifies_and_a_changed_one_does_not() {
        // RFC 7515 appendix A.3.1: the signing input and the signature.
        let input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let signature = decode_url("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
            .expect("the signature");
        let key = a3();
        assert!(key.verify(input.as_bytes(), &signature));
        assert!(!key.verify(b"another input", &signature));
        assert!(!key.verify(input.as_bytes(), &signature[1..]));
        assert!(!key.verify(input.as_bytes(), &[0; 64]));
        for algorithm in Algorithm::ALL {
            assert_eq!(Algorithm::read(algorithm.word()), Some(algorithm));
        }
        assert_eq!(Algorithm::read("none"), None);
        assert_eq!(Algorithm::read("HS256"), None);
    }
}
