// SPDX-License-Identifier: Apache-2.0

//! JSON Web Keys (RFC 7517) of the elliptic curves the policy names (RFC
//! 7518 section 6.2), JWK Sets (RFC 7517 section 5) and a key's thumbprint
//! (RFC 7638).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_openssl::pkey::PKey;
use serde::{Deserialize, Serialize};

use super::{Algorithm, Error, Unusable, read_json};
use crate::Refused;
use crate::base64::{decode_url, encode_url};
use crate::digest::{Standard, standard};
use crate::key::PublicKey;
use crate::policy::{Exception, Purpose, SignatureScheme};
use crate::public_key::{ecc_point, ecc_subject_public_key_info};

/// A key's public half, as a JSON Web Key writes it: the curve and the
/// point, checked on the curve when it is made, and the algorithm its
/// curve signs with -- ES384 on P-384, ES256 on P-256 (RFC 7518 section
/// 3.4). Its signatures are verified by the one verification of another's
/// signature, [`PublicKey::verifies`], as a token's
/// ([`Purpose::SignedTokens`]): by the closed list, never the wide one of
/// documents.
#[derive(Clone)]
pub struct Jwk {
    /// The scheme its signatures are verified by.
    scheme: SignatureScheme,
    /// Its point's `x`, as long as the curve's coordinates.
    x: Vec<u8>,
    /// Its point's `y`, as long as the curve's coordinates.
    y: Vec<u8>,
    /// The key, as OpenSSL verifies with it.
    key: PublicKey,
}

impl PartialEq for Jwk {
    /// By its scheme and its point, which are the key.
    fn eq(&self, other: &Self) -> bool {
        (self.scheme, &self.x, &self.y) == (other.scheme, &other.x, &other.y)
    }
}

impl Eq for Jwk {}

impl fmt::Debug for Jwk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Jwk")
            .field("algorithm", &self.algorithm())
            .field("thumbprint", &self.thumbprint().to_string())
            .finish_non_exhaustive()
    }
}

/// The name of a curve, as a JWK's `crv` writes it (RFC 7518 section
/// 6.2.1.1).
const fn curve_word(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::EcdsaP384Sha384 => "P-384",
        SignatureScheme::EcdsaP256Sha256 => "P-256",
    }
}

impl Jwk {
    /// The key of `scheme` whose point is (`x`, `y`), big-endian, each as
    /// long as the curve's coordinates (RFC 7518 section 6.2.1.2: a
    /// coordinate is written at its full length). The caller names the
    /// scheme: a device's own key, made inside its TPM, is P-256's by EX-3.
    ///
    /// # Errors
    ///
    /// [`Unusable::Point`] for a coordinate of another length or a point
    /// that is not on the curve.
    pub fn from_point(scheme: SignatureScheme, x: &[u8], y: &[u8]) -> Result<Self, Unusable> {
        let length = scheme.curve().coordinate_length();
        if x.len() != length || y.len() != length {
            return Err(Unusable::Point);
        }
        let key = ecc_subject_public_key_info(scheme.curve(), x, y)
            .and_then(|info| PKey::public_key_from_der(&info).map_err(Refused::from))
            .map_err(|_| Unusable::Point)?;
        Ok(Self {
            scheme,
            x: x.to_vec(),
            y: y.to_vec(),
            key: PublicKey { key },
        })
    }

    /// The key of `scheme` that `info`, a `SubjectPublicKeyInfo` in DER,
    /// holds.
    ///
    /// # Errors
    ///
    /// [`Unusable::Point`] where it is no key on the scheme's curve.
    pub fn from_der(scheme: SignatureScheme, info: &[u8]) -> Result<Self, Unusable> {
        let (x, y) = ecc_point(scheme.curve(), info).map_err(|_| Unusable::Point)?;
        Self::from_point(scheme, &x, &y)
    }

    /// The JWK `text` writes (RFC 7517 section 4), another party's: its
    /// members of an elliptic curve's key, an `alg` its curve's where it
    /// names one, and any other member left aside, as the RFC asks. Its
    /// scheme must be one the policy verifies from any party: ES384 alone
    /// until identitycrypto2's rows; a P-256 key is EX-3's, read by
    /// [`Jwk::read_under`].
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it is no JSON object, [`Error::Key`] where it
    /// is no key atomos verifies by.
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        let members: Members = read_json("a JWK", text).map_err(Error::Json)?;
        Self::admitted(members, None).map_err(Error::Key)
    }

    /// The JWK `text` writes, as [`Jwk::read`] reads it, but in a place
    /// the policy's `exception` grants a scheme of its own: EX-3's P-256,
    /// a key inside a TPM, and an ACME account key, which RFC 8555 lets
    /// any client make and decision 0385 accepts.
    ///
    /// # Errors
    ///
    /// As [`Jwk::read`].
    pub fn read_under(text: &[u8], exception: Exception) -> Result<Self, Error> {
        let members: Members = read_json("a JWK", text).map_err(Error::Json)?;
        Self::admitted(members, Some(exception)).map_err(Error::Key)
    }

    /// The key `members` write, where its scheme is one the policy grants
    /// any party or one `under`, the exception of the place it is read
    /// in, grants. A key is known first by what says whether atomos
    /// verifies by it at all -- its type, its curve, its use, its
    /// algorithm, its scheme's grant -- so that a key of another kind is
    /// told apart from a malformed one (RFC 7517 section 5), and only then
    /// by its private half and its point.
    pub(super) fn admitted(members: Members, under: Option<Exception>) -> Result<Self, Unusable> {
        if members.kty != "EC" {
            return Err(Unusable::Type);
        }
        let crv = members.crv.ok_or(Unusable::Members)?;
        let scheme = SignatureScheme::ALL
            .into_iter()
            .find(|scheme| curve_word(*scheme) == crv)
            .ok_or(Unusable::Curve)?;
        if members.usage.is_some_and(|usage| usage != "sig")
            || members
                .key_ops
                .is_some_and(|operations| !operations.iter().any(|operation| operation == "verify"))
        {
            return Err(Unusable::Use);
        }
        if let Some(alg) = members.alg
            && alg != Algorithm::of(scheme).word()
        {
            return Err(Unusable::Algorithm);
        }
        if !scheme.granted(under) {
            return Err(Unusable::Scheme(scheme));
        }
        if members.d {
            return Err(Unusable::Private);
        }
        let (Some(x), Some(y)) = (members.x, members.y) else {
            return Err(Unusable::Members);
        };
        let x = decode_url(&x).map_err(|_| Unusable::Coordinate("x"))?;
        let y = decode_url(&y).map_err(|_| Unusable::Coordinate("y"))?;
        Self::from_point(scheme, &x, &y)
    }

    /// The key.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The scheme its signatures are verified by.
    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The algorithm it signs with.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        Algorithm::of(self.scheme)
    }

    /// Whether `signature` -- the integers `r` and `s`, each as long as the
    /// curve's, one after the other (RFC 7518 section 3.4) -- is its
    /// signature of `input`, verified as a token's
    /// ([`Purpose::SignedTokens`]) by its scheme. A signature of another
    /// length is none.
    #[must_use]
    pub fn verify(&self, input: &[u8], signature: &[u8]) -> bool {
        matches!(
            self.key.verifies(
                Purpose::SignedTokens,
                self.scheme.algorithm(),
                input,
                signature
            ),
            Ok(true)
        )
    }

    /// Its thumbprint (RFC 7638): the SHA-256 of its required members,
    /// `crv`, `kty`, `x` and `y`.
    #[must_use]
    pub fn thumbprint(&self) -> Thumbprint {
        let x = encode_url(&self.x);
        let y = encode_url(&self.y);
        Thumbprint::of(&BTreeMap::from([
            ("crv", curve_word(self.scheme)),
            ("kty", "EC"),
            ("x", x.as_str()),
            ("y", y.as_str()),
        ]))
    }

    /// Its members as a JWK writes them, with `id` as its `kid` where it
    /// has one.
    fn members(&self, id: Option<&str>) -> Members {
        Members {
            alg: None,
            crv: Some(curve_word(self.scheme).to_owned()),
            d: false,
            key_ops: None,
            kid: id.map(str::to_owned),
            kty: "EC".to_owned(),
            usage: None,
            x: Some(encode_url(&self.x)),
            y: Some(encode_url(&self.y)),
        }
    }
}

/// A JWK's members, as RFC 7517 section 4 and RFC 7518 section 6.2 name
/// them, in RFC 7638's lexicographic order; every other member is left
/// aside (RFC 7517 section 4). `crv`, `x` and `y` are an elliptic curve
/// key's alone, so a key of another type is known by its `kty` first. A
/// member that is there is read as its type, a `null` refused with any
/// other value of another type; the private `d` is there or not. Read
/// through a struct, a member named twice is refused, in a JWK alone, in a
/// JWS's header and in a set.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Members {
    #[serde(
        default,
        deserialize_with = "super::given",
        skip_serializing_if = "Option::is_none"
    )]
    alg: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::given",
        skip_serializing_if = "Option::is_none"
    )]
    crv: Option<String>,
    #[serde(default, deserialize_with = "super::present", skip_serializing)]
    d: bool,
    #[serde(
        default,
        deserialize_with = "super::given",
        skip_serializing_if = "Option::is_none"
    )]
    key_ops: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "super::given",
        skip_serializing_if = "Option::is_none"
    )]
    kid: Option<String>,
    kty: String,
    #[serde(
        default,
        deserialize_with = "super::given",
        rename = "use",
        skip_serializing_if = "Option::is_none"
    )]
    usage: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::given",
        skip_serializing_if = "Option::is_none"
    )]
    x: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::given",
        skip_serializing_if = "Option::is_none"
    )]
    y: Option<String>,
}

impl Serialize for Jwk {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.members(None).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Jwk {
    /// Another party's JWK, as [`Jwk::read`] takes it.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let members = Members::deserialize(deserializer)?;
        Self::admitted(members, None).map_err(serde::de::Error::custom)
    }
}

/// A key's thumbprint (RFC 7638), written in base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Thumbprint([u8; 32]);

impl Thumbprint {
    /// The thumbprint of a key whose required members are `members`, each
    /// a string (RFC 7638 section 3.2): the SHA-256 of the JSON object of
    /// them alone, in its canonical form (RFC 8785): its members in
    /// lexicographic order, with no white space.
    fn of(members: &BTreeMap<&str, &str>) -> Self {
        // atomos-json refuses to write only a map whose keys are no strings
        // and a value whose own `Serialize` fails: a map of strings to
        // strings is neither, so nothing is ever refused.
        Self(standard(
            Standard::JwkThumbprint,
            &atomos_json::canonical::to_vec(members).unwrap_or_default(),
        ))
    }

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

/// A key of a set, and the `kid` it is named by there, where it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifiedKey {
    /// Its `kid` (RFC 7517 section 4.5).
    pub id: Option<String>,
    /// The key.
    pub key: Jwk,
}

/// A JWK Set (RFC 7517 section 5): the keys a party publishes, each named
/// by its `kid` where it has one, no two by the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwkSet {
    /// The keys it holds, in its order.
    keys: Vec<IdentifiedKey>,
    /// How many keys it does not verify by were left aside.
    ignored: usize,
}

/// A JWK Set's one member, its keys, each read as a JWK's members before
/// it is known to be a key atomos verifies by.
#[derive(Deserialize)]
struct SetMembers {
    keys: Vec<Members>,
}

/// A JWK Set as it is written.
#[derive(Serialize)]
struct Written {
    keys: Vec<Members>,
}

impl JwkSet {
    /// The set of `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::Duplicate`] where two keys share their `kid`.
    pub fn new(keys: Vec<IdentifiedKey>) -> Result<Self, Error> {
        let mut seen = BTreeSet::new();
        for id in keys.iter().filter_map(|key| key.id.as_deref()) {
            if !seen.insert(id) {
                return Err(Error::Duplicate);
            }
        }
        Ok(Self { keys, ignored: 0 })
    }

    /// The JWK Set `text` writes, another party's. A key atomos does not
    /// verify by is left aside and counted (RFC 7517 section 5: "SHOULD
    /// ignore JWKs within a JWK Set that use `kty` values that are not
    /// understood"): one of another type or curve, one published for
    /// another use than signatures or with another algorithm than its
    /// curve's signatures, and one of a scheme the policy verifies only
    /// under an exception -- P-256, EX-3's, until identitycrypto2's rows. A
    /// key atomos would verify by that is malformed, or holds its private
    /// half, refuses the set.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it is no JSON object of a `keys` array,
    /// [`Error::Key`] for a key refused, [`Error::Duplicate`] where two
    /// keys share their `kid`.
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        let members: SetMembers = read_json("a JWK Set", text).map_err(Error::Json)?;
        let mut keys = Vec::with_capacity(members.keys.len());
        let mut ignored = 0;
        for members in members.keys {
            let id = members.kid.clone();
            match Jwk::admitted(members, None) {
                Ok(key) => keys.push(IdentifiedKey { id, key }),
                Err(
                    Unusable::Type
                    | Unusable::Curve
                    | Unusable::Use
                    | Unusable::Algorithm
                    | Unusable::Scheme(_),
                ) => ignored += 1,
                Err(refusal) => return Err(Error::Key(refusal)),
            }
        }
        Ok(Self {
            ignored,
            ..Self::new(keys)?
        })
    }

    /// The set as JSON, on one line: each key's members and its `kid`.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        super::write_json(&Written {
            keys: self
                .keys
                .iter()
                .map(|key| key.key.members(key.id.as_deref()))
                .collect(),
        })
    }

    /// The keys it holds, in its order.
    #[must_use]
    pub fn keys(&self) -> &[IdentifiedKey] {
        &self.keys
    }

    /// The key named `id`, where it holds one.
    #[must_use]
    pub fn find(&self, id: &str) -> Option<&Jwk> {
        self.keys
            .iter()
            .find(|key| key.id.as_deref() == Some(id))
            .map(|key| &key.key)
    }

    /// How many keys of a type or a curve it does not understand, or for
    /// another use than signatures, were left aside when it was read.
    #[must_use]
    pub const fn ignored(&self) -> usize {
        self.ignored
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::{Error, IdentifiedKey, Jwk, JwkSet, Members, Thumbprint, Unusable};
    use crate::base64::{decode_url, encode_url};
    use crate::jose::Algorithm;
    use crate::key::{Kind, PrivateKey};
    use crate::policy::{Exception, SignatureScheme};

    /// RFC 7515 appendix A.3's P-256 key: `x` and `y`.
    pub(crate) const A3_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    pub(crate) const A3_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

    /// RFC 7515 appendix A.3's key.
    pub(crate) fn a3() -> Jwk {
        Jwk::from_point(
            SignatureScheme::EcdsaP256Sha256,
            &decode_url(A3_X).expect("x"),
            &decode_url(A3_Y).expect("y"),
        )
        .expect("the appendix's key")
    }

    /// A P-384 key nobody has seen, the scheme the policy verifies from
    /// any party.
    #[expect(
        clippy::disallowed_types,
        reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
    )]
    fn p384() -> Jwk {
        let der = PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384))
            .and_then(|key| key.public())
            .and_then(|public| public.der())
            .expect("a key");
        Jwk::from_der(SignatureScheme::EcdsaP384Sha384, &der).expect("a JWK")
    }

    /// The members `key` writes, without their braces, for a test to add
    /// its own to.
    fn inner(key: &Jwk) -> String {
        let written = String::from_utf8(super::super::write_json(key)).expect("UTF-8");
        written
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .expect("an object")
            .to_owned()
    }

    /// The members of RFC 7515 appendix A.3's key, as a test changes them.
    fn base() -> Members {
        Members {
            alg: None,
            crv: Some("P-256".to_owned()),
            d: false,
            key_ops: None,
            kid: None,
            kty: "EC".to_owned(),
            usage: None,
            x: Some(A3_X.to_owned()),
            y: Some(A3_Y.to_owned()),
        }
    }

    /// `members` admitted where EX-3 grants P-256, as ACME's requests are
    /// read.
    fn under_ex3(members: Members) -> Result<Jwk, Unusable> {
        Jwk::admitted(members, Some(Exception::Ex3))
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7517 section 4, RFC 7518 section 6.2).
    #[test]
    fn a_key_s_members_are_written_as_rfc_7518_names_them_and_read_back() {
        let key = a3();
        let written = String::from_utf8(super::super::write_json(&key)).expect("UTF-8");
        assert_eq!(
            written,
            format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{A3_X}\",\"y\":\"{A3_Y}\"}}")
        );
        let ex3 = |text: &str| Jwk::read_under(text.as_bytes(), Exception::Ex3);
        assert_eq!(ex3(&written), Ok(key.clone()));
        assert_eq!(key.algorithm(), Algorithm::Es256);
        assert!(format!("{key:?}").starts_with("Jwk { algorithm: Es256, thumbprint: "));
        // Another member is left aside, an `alg` of the curve's own taken.
        let with = format!(
            r#"{{"alg":"ES256","kid":"1","use":"sig","crv":"P-256","kty":"EC","x":"{A3_X}","y":"{A3_Y}"}}"#
        );
        assert_eq!(ex3(&with), Ok(key.clone()));
        let operations = format!(
            r#"{{"key_ops":["verify"],"crv":"P-256","kty":"EC","x":"{A3_X}","y":"{A3_Y}"}}"#
        );
        assert_eq!(ex3(&operations), Ok(key.clone()));
        let der = key.key().der().expect("its DER");
        assert_eq!(
            Jwk::from_der(SignatureScheme::EcdsaP256Sha256, &der),
            Ok(key)
        );
        let other = p384();
        let written = super::super::write_json(&other);
        assert_eq!(Jwk::read(&written), Ok(other.clone()));
        assert_eq!(
            atomos_json::from_slice::<Jwk>(&written).expect("a JWK"),
            other
        );
    }

    /// Verifies: REQ-CRYPTO-262. Technique: partition. Oracle: specification
    /// (the policy's P-256 row: a key inside a TPM, EX-3, and ACME's account
    /// keys, decision 0385; no row for another party's P-256 until
    /// identitycrypto2's).
    #[test]
    fn another_party_s_p256_key_is_refused_by_every_reader_and_taken_under_ex3() {
        let written = String::from_utf8(super::super::write_json(&a3())).expect("UTF-8");
        let scheme = Unusable::Scheme(SignatureScheme::EcdsaP256Sha256);
        assert_eq!(
            Jwk::read(written.as_bytes()),
            Err(Error::Key(scheme.clone()))
        );
        let refused = atomos_json::from_str::<Jwk>(&written).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.starts_with(&scheme.to_string()), "{said}");
        let set = JwkSet::read(format!(r#"{{"keys":[{written}]}}"#).as_bytes()).expect("a set");
        assert_eq!((set.ignored(), set.keys().len()), (1, 0));
        assert_eq!(
            Jwk::read_under(written.as_bytes(), Exception::Ex3),
            Ok(a3())
        );
        // Another exception grants it not.
        assert_eq!(
            Jwk::read_under(written.as_bytes(), Exception::Ex2),
            Err(Error::Key(scheme.clone()))
        );
        assert_eq!(
            scheme.to_string(),
            "the policy verifies `ECDSA P-256 with SHA-256` keys only under its standing exception"
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7517 section 4; RFC 7518 section 6.2.1).
    #[test]
    fn a_key_atomos_does_not_verify_by_is_refused_by_its_reason() {
        let cases = [
            (Members { d: true, ..base() }, Unusable::Private),
            (
                Members {
                    kty: "RSA".to_owned(),
                    ..base()
                },
                Unusable::Type,
            ),
            (
                Members {
                    crv: Some("P-521".to_owned()),
                    ..base()
                },
                Unusable::Curve,
            ),
            (
                Members {
                    alg: Some("ES384".to_owned()),
                    ..base()
                },
                Unusable::Algorithm,
            ),
            (
                Members {
                    x: Some("AAAA".to_owned()),
                    ..base()
                },
                Unusable::Point,
            ),
            (
                Members {
                    y: Some("not base64url!".to_owned()),
                    ..base()
                },
                Unusable::Coordinate("y"),
            ),
            (
                Members {
                    y: Some(encode_url(&[0; 33])),
                    ..base()
                },
                Unusable::Point,
            ),
            (
                Members {
                    y: Some(A3_X.to_owned()),
                    ..base()
                },
                Unusable::Point,
            ),
        ];
        for (members, refusal) in cases {
            assert_eq!(under_ex3(members), Err(refusal));
        }
        let private = format!(r#"{{{},"d":"AAAA"}}"#, inner(&p384()));
        assert_eq!(
            Jwk::read(private.as_bytes()),
            Err(Error::Key(Unusable::Private))
        );
        let refused = atomos_json::from_str::<Jwk>(&private).expect_err("private");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("the key holds its private half, which no key read here may carry"),
            "{said}"
        );
        assert_eq!(
            Jwk::from_der(SignatureScheme::EcdsaP384Sha384, b"no key"),
            Err(Unusable::Point)
        );
        assert_eq!(
            Jwk::read(br#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#),
            Err(Error::Key(Unusable::Type))
        );
        let Err(Error::Json(malformed)) = Jwk::read(b"{\"kty\": 1}") else {
            panic!("a member of another type is no JWK");
        };
        assert_eq!((malformed.what, malformed.at.line()), ("a JWK", 1));
        assert_eq!(
            Unusable::Point.to_string(),
            "the point is not one on the curve"
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7517 section 5: a key is first known by whether atomos verifies
    /// by it at all -- its type, curve, use and algorithm -- and only then
    /// by its private half and its point).
    #[test]
    fn a_key_is_known_by_its_kind_before_its_private_half_and_its_point() {
        let cases = [
            // A key for key agreement, its `alg` ECDH-ES: its use first.
            (
                Members {
                    usage: Some("enc".to_owned()),
                    alg: Some("ECDH-ES".to_owned()),
                    ..base()
                },
                Unusable::Use,
            ),
            (
                Members {
                    alg: Some("ECDH-ES".to_owned()),
                    d: true,
                    ..base()
                },
                Unusable::Algorithm,
            ),
            (
                Members {
                    kty: "RSA".to_owned(),
                    d: true,
                    crv: None,
                    ..base()
                },
                Unusable::Type,
            ),
            (
                Members {
                    usage: Some("enc".to_owned()),
                    x: Some("AAAA".to_owned()),
                    ..base()
                },
                Unusable::Use,
            ),
        ];
        for (members, refusal) in cases {
            assert_eq!(under_ex3(members), Err(refusal));
        }
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7517 sections 4.2 and 4.3: a key published for encrypting, or
    /// for operations that do not include verifying, is not one to verify
    /// by; RFC 7518 section 6.2.1: an elliptic curve key names its curve).
    #[test]
    fn a_key_for_another_use_or_of_members_missing_null_or_twice_is_refused() {
        let cases = [
            (
                Members {
                    usage: Some("enc".to_owned()),
                    ..base()
                },
                Err(Unusable::Use),
            ),
            (
                Members {
                    key_ops: Some(vec!["sign".to_owned(), "encrypt".to_owned()]),
                    ..base()
                },
                Err(Unusable::Use),
            ),
            (
                Members {
                    usage: Some("sig".to_owned()),
                    key_ops: Some(vec!["verify".to_owned()]),
                    ..base()
                },
                Ok(a3()),
            ),
            (
                Members {
                    crv: None,
                    ..base()
                },
                Err(Unusable::Members),
            ),
            (Members { x: None, ..base() }, Err(Unusable::Members)),
        ];
        for (members, expected) in cases {
            assert_eq!(under_ex3(members), expected);
        }
        // A member that is there is read as its type: a `null` is no absent
        // member, a `d` of `null` still the private half; a member named
        // twice is refused; and a JWK names its type.
        let key = inner(&p384());
        let x = &key[key.find(r#""x":"#).expect("x")..key.find(r#","y":"#).expect("y")];
        for (text, what) in [
            (format!(r#"{{{key},"kid":null}}"#), "a null kid"),
            (format!(r#"{{{key},"use":null}}"#), "a null use"),
            (format!("{{{key},{x}}}"), "x twice"),
            (
                format!("{{{}}}", key.replacen(r#""kty":"EC","#, "", 1)),
                "no kty",
            ),
        ] {
            let Err(Error::Json(malformed)) = Jwk::read(text.as_bytes()) else {
                panic!("{what} is refused");
            };
            assert_eq!(malformed.what, "a JWK", "{what}");
        }
        assert_eq!(
            Jwk::read(format!(r#"{{{key},"d":null}}"#).as_bytes()),
            Err(Error::Key(Unusable::Private))
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7638 section 3.1's example, and section 3.2's construction for
    /// RFC 7515 appendix A.3's key, its SHA-256 by `openssl dgst -sha256`).
    #[test]
    fn rfc_7638_s_thumbprints_hold_for_its_example_and_the_appendix_key() {
        // RFC 7638 section 3.1: an RSA key's required members, `e`, `kty`
        // and `n`, and the thumbprint the RFC gives of them.
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        let thumbprint = Thumbprint::of(&BTreeMap::from([("n", n), ("kty", "RSA"), ("e", "AQAB")]));
        assert_eq!(
            thumbprint.to_string(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
        let key = a3();
        let thumbprint = key.thumbprint();
        assert_eq!(
            thumbprint.to_string(),
            "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
        );
        assert_eq!(thumbprint.to_string(), encode_url(thumbprint.bytes()));
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7517 section 5 and appendix A.1's set, whose encryption key and
    /// RSA key are left aside, and whose P-256 key no row grants from
    /// another party).
    #[test]
    fn a_set_holds_its_keys_by_kid_and_leaves_a_type_it_does_not_understand_aside() {
        // RFC 7517 appendix A.1, its RSA key's `n` shortened: a key for
        // encrypting and a key of a type atomos does not verify by, both
        // left aside whatever they hold; its P-256 key is left aside for
        // signatures as well.
        let appendix = r#"{"keys":
            [
              {"kty":"EC",
               "crv":"P-256",
               "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
               "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
               "use":"enc",
               "kid":"1"},
              {"kty":"RSA",
               "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4",
               "e":"AQAB",
               "alg":"RS256",
               "kid":"2011-04-29"}
            ]
          }"#;
        let set = JwkSet::read(appendix.as_bytes()).expect("the appendix's set");
        assert_eq!((set.ignored(), set.keys().len()), (2, 0));
        let text = appendix.replace(r#""use":"enc""#, r#""use":"sig""#);
        let set = JwkSet::read(text.as_bytes()).expect("the set");
        assert_eq!((set.ignored(), set.keys().len()), (2, 0));
        // A P-384 key for signatures beside them is held, by its kid.
        let key = p384();
        let members = inner(&key);
        let text = appendix.replacen('[', &format!(r#"[{{{members},"kid":"2"}},"#), 1);
        let set = JwkSet::read(text.as_bytes()).expect("the set");
        assert_eq!((set.ignored(), set.keys().len()), (2, 1));
        assert_eq!(set.find("2"), Some(&key));
        assert_eq!(set.find("1"), None);
        assert_eq!(set.find("2011-04-29"), None);
        let written = set.write();
        let mut kid = members.clone();
        kid.insert_str(members.find(r#""kty""#).expect("kty"), r#""kid":"2","#);
        assert_eq!(
            String::from_utf8(written.clone()).expect("UTF-8"),
            format!(r#"{{"keys":[{{{kid}}}]}}"#)
        );
        let again = JwkSet::read(&written).expect("read back");
        assert_eq!(again.keys(), set.keys());
        assert_eq!(again.ignored(), 0);
        // Left aside as well: a P-521 key; a key agreement's key, its `use`
        // enc and its `alg` ECDH-ES; a key of another `alg`; a private key
        // of another type. A private key atomos would verify by refuses the
        // set, and so do two keys named alike.
        for aside in [
            r#"{"kty":"EC","crv":"P-521","x":"AA","y":"AA"}"#.to_owned(),
            format!(r#"{{{members},"use":"enc","alg":"ECDH-ES"}}"#),
            format!(r#"{{{members},"alg":"ECDH-ES+A128KW"}}"#),
            r#"{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}"#.to_owned(),
        ] {
            let text = format!(r#"{{"keys":[{aside},{{{members}}}]}}"#);
            let set = JwkSet::read(text.as_bytes()).expect("a set");
            assert_eq!((set.ignored(), set.keys().len()), (1, 1), "{aside}");
        }
        let private = format!(r#"{{"keys":[{{{members},"d":"AA"}}]}}"#);
        assert_eq!(
            JwkSet::read(private.as_bytes()),
            Err(Error::Key(Unusable::Private))
        );
        let twice = IdentifiedKey {
            id: Some("k".to_owned()),
            key: a3(),
        };
        assert_eq!(
            JwkSet::new(vec![twice.clone(), twice]),
            Err(Error::Duplicate)
        );
        assert_eq!(
            Error::Duplicate.to_string(),
            "two keys of the set are named alike"
        );
        let Err(Error::Json(malformed)) = JwkSet::read(b"{\"keys\": {}}") else {
            panic!("keys that are no array are no set");
        };
        assert_eq!(malformed.what, "a JWK Set");
    }
}
