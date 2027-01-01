// SPDX-License-Identifier: Apache-2.0

//! JOSE, as atomos speaks it: the one JSON Web Signature (RFC 7515) and
//! JSON Web Key (RFC 7517) of atomos (decision 0074; coretech-r3, the
//! coordinator's rulings 5 and 6). ACME's requests (RFC 8555 section 6.2),
//! the identity provider's tokens, `DPoP` proofs and client assertions are
//! each a [`Jws`]; their keys are each a [`Jwk`].
//!
//! - **The algorithms** are a closed enum of the policy's: [`Algorithm`]
//!   holds ES384, ECDSA on P-384, the policy's one classical curve; ES256,
//!   ECDSA on P-256, what a key inside a TPM signs with (EX-3); and HS256,
//!   HMAC-SHA-256, the policy's one MAC, for ACME's External Account
//!   Binding (RFC 8555 section 7.3.4). `none`, and every algorithm the
//!   policy has no row for, cannot be named: a header naming one is
//!   refused when it is read, and no code can sign or verify by it.
//! - **A JWS** is read in either serialisation, compact (RFC 7515 section
//!   7.1) or flattened JSON (section 7.2.2, the one ACME speaks: a member
//!   besides `protected`, `payload` and `signature` is refused), its
//!   payload attached and its header protected; what it signs is built in
//!   one function, [`Jws::signing_input`] (section 5.1). Its protected
//!   header's `crit` is refused, since atomos understands no extension
//!   (section 4.1.11); the members an application adds -- ACME's `nonce`
//!   and `url` -- are the application's to read from [`Jws::protected`].
//! - **A signature** is made by a [`Signer`], whatever holds the key: a
//!   TPM through `atomos-device-signer`, the edge's keys, a test's software
//!   key. It answers ECDSA's two integers, which [`sign`] writes as RFC
//!   7518 section 3.4 asks; a MAC is made by [`mac`]. A signature is
//!   verified by the key's own scheme alone ([`Jws::verified_by`]), as a
//!   token's -- by the one verification of another's signature,
//!   [`crate::key::PublicKey::verifies`], under the closed list of the
//!   policy's [`crate::policy::Purpose::SignedTokens`] --, a MAC by HS256
//!   alone ([`Jws::verified_by_mac`]): the header's algorithm must be the
//!   key's, so that no key is tried under another algorithm.
//! - **A key** is a [`Jwk`] of an elliptic curve the policy names, its
//!   point checked on the curve when it is read, its private half refused;
//!   a [`JwkSet`] holds a provider's keys by their `kid`, the keys of a type
//!   it does not understand left aside as RFC 7517 section 5 asks; a key's
//!   [`Thumbprint`] is RFC 7638's.
//!
//! JWE is not built: nothing of atomos encrypts a token (decision 0280,
//! section 6).
//!
//! Its JSON is read and written by `atomos-json`, atomos's one JSON
//! (decision 0007), a refusal at the line and column it stood at
//! (C-REFUSALS-1).

mod jws;
mod key;

use atomos_text_location::Location;
use serde::de::DeserializeOwned;

use crate::policy::SignatureScheme;

pub use jws::{Header, Jws, Signature, Signer, Unsigned, Unsigning, mac, sign};
pub use key::{IdentifiedKey, Jwk, JwkSet, Thumbprint};

/// A JWS algorithm (RFC 7518 section 3.1), each a value of the policy's:
/// the closed list of what atomos signs, verifies and MACs a JWS with.
///
/// No variant names an algorithm the policy has no row for, so code can
/// name none:
///
/// ```compile_fail
/// let none = atomos_cryptography::jose::Algorithm::None;
/// ```
///
/// while its twin, which names the policy's own, compiles:
///
/// ```
/// let es384 = atomos_cryptography::jose::Algorithm::Es384;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Algorithm {
    /// ECDSA on P-384 over SHA-384:
    /// [`SignatureScheme::EcdsaP384Sha384`].
    Es384,
    /// ECDSA on P-256 over SHA-256, for a key inside a TPM:
    /// [`SignatureScheme::EcdsaP256Sha256`] (EX-3).
    Es256,
    /// HMAC-SHA-256: [`crate::policy::MAC`].
    Hs256,
}

impl Algorithm {
    /// Every algorithm: the signatures, the policy's own curve first, then
    /// the MAC.
    pub const ALL: [Self; 3] = [Self::Es384, Self::Es256, Self::Hs256];

    /// Its name, as a JWS's `alg` and a JWK's `alg` write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Es384 => "ES384",
            Self::Es256 => "ES256",
            Self::Hs256 => "HS256",
        }
    }

    /// The signature scheme it is, where it is a signature; `None` for the
    /// MAC.
    #[must_use]
    pub const fn scheme(self) -> Option<SignatureScheme> {
        match self {
            Self::Es384 => Some(SignatureScheme::EcdsaP384Sha384),
            Self::Es256 => Some(SignatureScheme::EcdsaP256Sha256),
            Self::Hs256 => None,
        }
    }

    /// The signature algorithm of `scheme`.
    #[must_use]
    pub const fn of(scheme: SignatureScheme) -> Self {
        match scheme {
            SignatureScheme::EcdsaP384Sha384 => Self::Es384,
            SignatureScheme::EcdsaP256Sha256 => Self::Es256,
        }
    }
}

impl std::str::FromStr for Algorithm {
    type Err = Error;

    /// The algorithm `word` names, as `alg` writes it: case-sensitive (RFC
    /// 7515 section 4.1.1).
    fn from_str(word: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.word() == word)
            .ok_or(Error::Algorithm)
    }
}

atomos_error::error! {
    /// A JSON text that is no JSON of the object it was read as, at the place
    /// the reader stood when it refused.
    #[error("{what}, at {at}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// What was read: "a JWK", "a protected header".
        pub what: &'static str,
        /// Where the reader stood when it refused.
        pub at: Location,
        /// The kind of fault, in the one wording of every reader of JSON
        /// ([`atomos_json::Error::fault`]), which names nothing read: the text
        /// is another party's.
        pub why: &'static str,
    }
}

atomos_error::error! {
    /// Why a JSON Web Key is no key atomos verifies by.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unusable {
        /// Its `kty` is not `EC`: no key of an algorithm here. Said without
        /// the word read, as every refusal of what a party sent (C-SECRET-1),
        /// and so are the curve, the algorithm and a key's `kid`.
        #[error("the key's type is not EC, the one type of ES384 and ES256")]
        Type,
        /// Its `crv` is not P-384 or P-256.
        #[error("the curve is not P-384 or P-256")]
        Curve,
        /// A coordinate is not base64url.
        #[error("the coordinate `{0}` is not base64url")]
        Coordinate(&'static str),
        /// The point is not one on the curve: a coordinate of another length
        /// than the curve's, or a point off it.
        #[error("the point is not one on the curve")]
        Point,
        /// Its members are not those of a JWK of an elliptic curve.
        #[error("the key's members are not a JWK's of an elliptic curve")]
        Members,
        /// It holds the private half, `d`, which no key read here may carry.
        #[error("the key holds its private half, which no key read here may carry")]
        Private,
        /// Its `alg` names another algorithm than its curve's.
        #[error("the key's `alg` names another algorithm than its curve's")]
        Algorithm,
        /// Its scheme is one the policy verifies only under a standing
        /// exception the place it is read in does not have: P-256, EX-3's, from
        /// a party that is no TPM.
        #[error("the policy verifies `{}` keys only under its standing exception", .0.word())]
        Scheme(SignatureScheme),
        /// Its `use` is not `sig`, or its `key_ops` do not hold `verify`: it
        /// is published for another use than verifying signatures (RFC 7517
        /// sections 4.2 and 4.3).
        #[error("the key is published for another use than verifying signatures")]
        Use,
    }
}

atomos_error::error! {
    /// Why a JWS, a JWK or a JWK Set is refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is no JSON of its form.
        #[error("the JOSE object is no JSON of its form")]
        Json(#[source] Malformed),
        /// A compact JWS is not three parts joined by full stops.
        #[error("the compact JWS is not three parts joined by full stops")]
        Parts,
        /// A part is not base64url.
        #[error("the JWS's {0} is not base64url")]
        Encoding(&'static str),
        /// The algorithm is none of [`Algorithm::ALL`].
        #[error("the algorithm is none of ES384, ES256 and HS256")]
        Algorithm,
        /// The protected header names extensions that must be understood.
        #[error("the protected header names extensions that must be understood")]
        Critical,
        /// A key is no key atomos verifies by.
        #[error("the key is unusable")]
        Key(#[source] Unusable),
        /// Two keys of a set share their `kid`.
        #[error("two keys of the set are named alike")]
        Duplicate,
    }
}

/// `bytes`, which must be UTF-8 (RFC 8259 section 8.1), read as the JSON
/// of `what` by `atomos-json`.
///
/// # Errors
///
/// [`Malformed`], where it is not UTF-8, no JSON or not that object's, at
/// the place `atomos-json` stood when it refused.
fn read_json<T: DeserializeOwned>(what: &'static str, bytes: &[u8]) -> Result<T, Malformed> {
    atomos_json::from_slice(bytes).map_err(|error| Malformed {
        what,
        at: error.location(),
        why: error.fault(),
    })
}

/// That a member is there, whatever its value: a member whose presence
/// alone decides, as `crit` (RFC 7515 section 4.1.11) and a JWK's private
/// `d`.
fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    <serde::de::IgnoredAny as serde::Deserialize>::deserialize(deserializer).map(|_| true)
}

/// A member's value, which must be a `T` where the member is there: its
/// `null` is no absent member, but a value of another type, refused.
fn given<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// `value` written as JSON, on one line, its members in the order its type
/// declares them.
fn write_json<T: serde::Serialize>(value: &T) -> Vec<u8> {
    // atomos-json refuses to write only a map whose keys are no strings and a
    // value whose own `Serialize` fails: every type written here is a struct
    // of strings and of such structs, with serde's derived `Serialize`, so
    // nothing is ever refused.
    atomos_json::to_vec(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, Error, read_json};
    use crate::policy::{self, SignatureScheme};

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7518 section 3.1's names, the policy's rows).
    #[test]
    fn each_algorithm_is_its_word_and_its_policy_row_and_no_other_is_named() {
        for algorithm in Algorithm::ALL {
            assert_eq!(algorithm.word().parse::<Algorithm>(), Ok(algorithm));
            if let Some(scheme) = algorithm.scheme() {
                assert_eq!(Algorithm::of(scheme), algorithm);
            }
        }
        assert_eq!(
            Algorithm::ALL.map(Algorithm::word),
            ["ES384", "ES256", "HS256"]
        );
        assert_eq!(
            Algorithm::ALL.map(Algorithm::scheme),
            [
                Some(SignatureScheme::EcdsaP384Sha384),
                Some(SignatureScheme::EcdsaP256Sha256),
                None
            ]
        );
        // HS256 is the policy's one MAC.
        assert_eq!(policy::MAC.digest, policy::Digest::Sha256);
        for refused in ["none", "es384", "RS256", "EdDSA", "HS512", "ES512", ""] {
            assert_eq!(refused.parse::<Algorithm>(), Err(Error::Algorithm));
        }
        // Said without the word read (C-SECRET-1).
        assert_eq!(
            Error::Algorithm.to_string(),
            "the algorithm is none of ES384, ES256 and HS256"
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: compile-fail twin (the refused
    /// text of `Algorithm`'s `compile_fail` example, with the policy's own
    /// variant in its place, compiles). Oracle: construction.
    #[test]
    fn the_twin_of_the_refused_algorithm_names_the_policy_s_own() {
        let es384 = crate::jose::Algorithm::Es384;
        assert_eq!(es384.word(), "ES384");
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition, boundary. Oracle:
    /// specification (C-REFUSALS-1: the line and the column in characters).
    #[test]
    fn a_refusal_of_json_names_the_line_and_the_column_in_characters() {
        let refused = read_json::<std::collections::BTreeMap<String, u8>>(
            "a map",
            "{\n  \"\u{e9}t\u{e9}\": 300\n}".as_bytes(),
        )
        .expect_err("300 is no byte");
        assert_eq!((refused.at.line(), refused.at.column()), (2, 12));
        assert_eq!(
            refused.to_string(),
            "a map, at line 2, column 12: a value is not what the document holds there"
        );
        // A byte that is not UTF-8 is no JSON (RFC 8259 section 8.1), refused
        // on its line.
        let foreign = read_json::<String>("a text", b"\"ab\xff\"").expect_err("not UTF-8");
        assert_eq!(
            (foreign.what, foreign.at.line(), foreign.why),
            ("a text", 1, "it is no JSON")
        );
        assert_eq!(
            read_json::<String>("a text", b"\"ab\""),
            Ok("ab".to_owned())
        );
    }
}
