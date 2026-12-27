// SPDX-License-Identifier: Apache-2.0

//! The JWS every request is signed in (RFC 7515, as RFC 8555 section 6.2
//! restricts it): the flattened JSON serialization alone, one signature,
//! no unprotected header, the payload attached; a protected header that
//! names the algorithm, a nonce, the URL the request is sent to, and
//! exactly one of the account key itself (`jwk`, for a new account) or the
//! account's URL (`kid`, for everything else).
//!
//! The client signs through a [`Signer`]: the account key is the caller's
//! -- a key inside a TPM, signing through the device's signer, or a
//! software key -- and this crate never holds it. The server reads a body
//! into an [`Unverified`] request, finds the key it claims to be signed
//! by, and checks the signature with [`Unverified::verified_by`]: nothing
//! of a request is acted on before.

use std::error::Error;

use atomos_cryptography::base64::{decode_url, encode_url};
use serde::{Deserialize, Serialize};

use crate::json::{self, Malformed};
use crate::key::{Algorithm, Jwk, Unusable};
use crate::nonce::Nonce;
use crate::problem::{Kind, Problem};
use crate::resource::Url;

/// A flattened JWS, its three parts in base64url (RFC 7515 section 7.2.2).
/// A member besides these -- an unprotected `header`, the general
/// serialization's `signatures` -- is refused (RFC 8555 section 6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jws {
    /// The protected header.
    pub protected: String,
    /// The payload: empty in a POST-as-GET (RFC 8555 section 6.3).
    pub payload: String,
    /// The signature.
    pub signature: String,
}

impl Jws {
    /// What the signature is over: the protected header and the payload,
    /// joined by a full stop (RFC 7515 section 5.1).
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        format!("{}.{}", self.protected, self.payload).into_bytes()
    }
}

/// An ECDSA signature as its two integers, big-endian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// `r`.
    pub r: Vec<u8>,
    /// `s`.
    pub s: Vec<u8>,
}

/// What signs a client's requests: the account key, which the caller
/// holds.
pub trait Signer {
    /// The key's public half.
    fn key(&self) -> &Jwk;

    /// The key's signature of `input`, by its algorithm: ECDSA over the
    /// digest of its curve's strength. A TPM gives the two integers (TPM
    /// 2.0 Part 2, `TPMS_SIGNATURE_ECDSA`).
    ///
    /// # Errors
    ///
    /// Whatever kept the key from signing.
    fn sign(&self, input: &[u8]) -> Result<Signature, Box<dyn Error + Send + Sync>>;
}

/// Why a request could not be signed.
#[derive(Debug, thiserror::Error)]
pub enum Unsigned {
    /// The signer did not sign.
    #[error("the account key did not sign")]
    Signer(#[source] Box<dyn Error + Send + Sync>),
    /// The signer gave an integer longer than its curve's.
    #[error("the account key's signature holds an integer longer than its curve's")]
    Integer,
}

/// Who a request is signed by, as its header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signatory {
    /// The key itself, `jwk`: a new account (RFC 8555 section 7.3).
    Key(Jwk),
    /// An account, by its URL, `kid`.
    Account(Url),
}

/// The protected header, as it is read.
#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    jwk: Option<atomos_json::Value>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    url: Option<String>,
    /// Extensions a recipient must understand (RFC 7515 section 4.1.11):
    /// none here, so any is refused.
    #[serde(default)]
    crit: Option<atomos_json::Value>,
}

/// The protected header, as [`sign`] writes it: the key itself or the
/// account's URL, never both (RFC 8555 section 6.2).
#[derive(Serialize)]
struct Written<'a> {
    alg: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwk: Option<&'a Jwk>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    nonce: &'a str,
    url: &'a str,
}

/// `payload` -- none for a POST-as-GET -- signed by `signer` for `url`
/// with `nonce`, its header naming `account` where there is one, and the
/// key itself otherwise (a new account).
///
/// # Errors
///
/// [`Unsigned`], where the signer did not sign.
pub fn sign(
    signer: &dyn Signer,
    account: Option<&Url>,
    nonce: &Nonce,
    url: &Url,
    payload: Option<&[u8]>,
) -> Result<Jws, Unsigned> {
    let key = signer.key();
    let header = Written {
        alg: key.algorithm().word(),
        jwk: account.is_none().then_some(key),
        kid: account.map(Url::as_str),
        nonce: nonce.as_str(),
        url: url.as_str(),
    };
    let mut jws = Jws {
        protected: encode_url(&json::write(&header)),
        payload: payload.map_or_else(String::new, encode_url),
        signature: String::new(),
    };
    let signature = signer
        .sign(&jws.signing_input())
        .map_err(Unsigned::Signer)?;
    jws.signature = encode_url(&fixed(key.algorithm(), &signature)?);
    Ok(jws)
}

/// `signature`'s integers, each as long as `algorithm`'s curve, one after
/// the other (RFC 7518 section 3.4).
fn fixed(algorithm: Algorithm, signature: &Signature) -> Result<Vec<u8>, Unsigned> {
    let length = algorithm.length();
    let mut out = Vec::with_capacity(2 * length);
    for integer in [&signature.r, &signature.s] {
        let significant = &integer[integer.iter().take_while(|byte| **byte == 0).count()..];
        let padding = length
            .checked_sub(significant.len())
            .ok_or(Unsigned::Integer)?;
        out.resize(out.len() + padding, 0);
        out.extend_from_slice(significant);
    }
    Ok(out)
}

/// Why a body is no request a server reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// It is no flattened JWS, or its header no JSON object.
    #[error("the request is no flattened JWS")]
    Json(#[source] Malformed),
    /// A part is not base64url.
    #[error("the JWS's {0} is not base64url")]
    Encoding(&'static str),
    /// The algorithm is none of [`Algorithm::ALL`].
    #[error("the algorithm `{0}` is not ES256 or ES384")]
    Algorithm(String),
    /// A member the header must hold is missing.
    #[error("the protected header holds no `{0}`")]
    Missing(&'static str),
    /// The header names both the key and an account, or neither.
    #[error("the protected header names neither or both of `jwk` and `kid`")]
    Signatory,
    /// The header names extensions that must be understood.
    #[error("the protected header names extensions that must be understood")]
    Critical,
    /// The key is no account key.
    #[error("the protected header's key is no account key")]
    Key(#[source] Unusable),
    /// The nonce is not base64url.
    #[error("the protected header's nonce is not base64url")]
    Nonce,
}

impl Refusal {
    /// The problem a server answers it with: `badSignatureAlgorithm` with
    /// the algorithms it takes, `badPublicKey` for a key, `badNonce` for a
    /// nonce, `malformed` for the rest.
    #[must_use]
    pub fn problem(&self) -> Problem {
        let detail = atomos_error::said(self);
        match self {
            Self::Algorithm(_) => Problem {
                algorithms: Algorithm::ALL
                    .iter()
                    .map(|algorithm| algorithm.word().to_owned())
                    .collect(),
                ..Problem::new(Kind::BadSignatureAlgorithm, detail)
            },
            Self::Key(_) => Problem::new(Kind::BadPublicKey, detail),
            Self::Nonce => Problem::new(Kind::BadNonce, detail),
            Self::Json(_)
            | Self::Encoding(_)
            | Self::Missing(_)
            | Self::Signatory
            | Self::Critical => Problem::new(Kind::Malformed, detail),
        }
    }
}

/// A request read, its signature not yet checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unverified {
    /// The algorithm it says it is signed with.
    algorithm: Algorithm,
    /// Its nonce.
    nonce: Nonce,
    /// The URL it says it is sent to.
    url: Url,
    /// Who it says signed it.
    signatory: Signatory,
    /// Its payload, decoded: empty in a POST-as-GET.
    payload: Vec<u8>,
    /// What the signature is over.
    input: Vec<u8>,
    /// The signature.
    signature: Vec<u8>,
}

impl Unverified {
    /// The request `body` holds.
    ///
    /// # Errors
    ///
    /// [`Refusal`], where it is no request of RFC 8555 section 6.2's form.
    pub fn read(body: &[u8]) -> Result<Self, Refusal> {
        let jws: Jws = json::read_bytes("a request", body).map_err(Refusal::Json)?;
        let protected =
            decode_url(&jws.protected).map_err(|_| Refusal::Encoding("protected header"))?;
        let payload = decode_url(&jws.payload).map_err(|_| Refusal::Encoding("payload"))?;
        let signature = decode_url(&jws.signature).map_err(|_| Refusal::Encoding("signature"))?;
        let header: Header =
            json::read_bytes("a protected header", &protected).map_err(Refusal::Json)?;
        if header.crit.is_some() {
            return Err(Refusal::Critical);
        }
        let algorithm = Algorithm::read(&header.alg).ok_or(Refusal::Algorithm(header.alg))?;
        let signatory = match (header.jwk, header.kid) {
            (Some(jwk), None) => Signatory::Key(Jwk::read_value(jwk).map_err(Refusal::Key)?),
            (None, Some(kid)) => Signatory::Account(Url::new(kid)),
            _ => return Err(Refusal::Signatory),
        };
        let nonce =
            Nonce::read(&header.nonce.ok_or(Refusal::Missing("nonce"))?).ok_or(Refusal::Nonce)?;
        let url = Url::new(header.url.ok_or(Refusal::Missing("url"))?);
        Ok(Self {
            algorithm,
            nonce,
            url,
            signatory,
            payload,
            input: jws.signing_input(),
            signature,
        })
    }

    /// The algorithm it says it is signed with.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Its nonce.
    #[must_use]
    pub const fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    /// The URL it says it is sent to.
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.url
    }

    /// Who it says signed it.
    #[must_use]
    pub const fn signatory(&self) -> &Signatory {
        &self.signatory
    }

    /// Its payload, decoded: empty in a POST-as-GET.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Whether it is signed by `key`, with the key's algorithm: the one
    /// check before anything of it is believed.
    #[must_use]
    pub fn verified_by(&self, key: &Jwk) -> bool {
        key.algorithm() == self.algorithm && key.verify(&self.input, &self.signature)
    }

    /// Whether it is a POST-as-GET: its payload empty (RFC 8555 section
    /// 6.3).
    #[must_use]
    pub fn is_fetch(&self) -> bool {
        self.payload.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use atomos_cryptography::base64::{decode_url, encode_url};
    use atomos_cryptography::public_key::Curve;
    use proptest::prelude::*;

    use super::{Jws, Refusal, Signatory, Signature, Signer, Unsigned, Unverified, fixed, sign};
    use crate::harness::Software;
    use crate::key::{Algorithm, Jwk};
    use crate::nonce::Nonce;
    use crate::problem::Kind;
    use crate::resource::Url;

    /// A signer that does not sign.
    struct Broken(Jwk);

    impl Signer for Broken {
        fn key(&self) -> &Jwk {
            &self.0
        }

        fn sign(&self, _: &[u8]) -> Result<Signature, Box<dyn Error + Send + Sync>> {
            Err("the TPM is gone".into())
        }
    }

    fn nonce() -> Nonce {
        Nonce::new(&[7; 16])
    }

    fn url() -> Url {
        Url::new("https://ca.example/acme/new-order")
    }

    /// Verifies: REQ-ACME-1, REQ-ACME-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_signed_by_the_key_itself_is_read_back_and_verified() {
        let signer = Software::new().expect("a key");
        let jws = sign(&signer, None, &nonce(), &url(), Some(b"{}")).expect("signed");
        let header: atomos_json::Value =
            atomos_json::from_slice(&decode_url(&jws.protected).expect("b64u")).expect("JSON");
        assert_eq!(header["alg"], "ES384");
        assert_eq!(header["nonce"], nonce().as_str());
        assert_eq!(header["url"], url().as_str());
        assert_eq!(header["jwk"]["crv"], "P-384");
        assert!(header.get("kid").is_none());
        assert_eq!(decode_url(&jws.signature).expect("b64u").len(), 96);
        let read = Unverified::read(&crate::json::write(&jws)).expect("read");
        assert_eq!(*read.signatory(), Signatory::Key(signer.key().clone()));
        assert_eq!(
            (read.algorithm(), read.nonce(), read.url()),
            (Algorithm::Es384, &nonce(), &url())
        );
        assert_eq!(read.payload(), b"{}");
        assert!(!read.is_fetch());
        assert!(read.verified_by(signer.key()));
        assert!(!read.verified_by(Software::new().expect("a key").key()));
        assert!(!read.verified_by(&crate::key::tests::a3()));
    }

    /// Verifies: REQ-ACME-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_of_an_account_names_it_by_kid_and_a_fetch_has_no_payload() {
        let signer = Software::new().expect("a key");
        let account = Url::new("https://ca.example/acme/account/1");
        let jws = sign(&signer, Some(&account), &nonce(), &url(), None).expect("signed");
        assert_eq!(jws.payload, "");
        let read = Unverified::read(&crate::json::write(&jws)).expect("read");
        assert_eq!(*read.signatory(), Signatory::Account(account));
        assert!(read.is_fetch());
        assert!(read.verified_by(signer.key()));
        let broken = sign(&Broken(signer.key().clone()), None, &nonce(), &url(), None)
            .expect_err("unsigned");
        assert_eq!(
            atomos_error::said(&broken),
            "the account key did not sign: the TPM is gone"
        );
    }

    /// Verifies: REQ-ACME-1. Technique: boundary. Oracle: specification.
    #[test]
    fn integers_are_padded_to_the_curve_and_a_longer_one_refused() {
        let short = Signature {
            r: vec![0, 0, 1],
            s: vec![2; 48],
        };
        let written = fixed(Algorithm::Es384, &short).expect("fixed");
        assert_eq!(written.len(), 96);
        assert_eq!(written[47], 1);
        assert!(written[..47].iter().all(|byte| *byte == 0));
        let long = Signature {
            r: vec![1; 33],
            s: vec![1],
        };
        assert!(matches!(
            fixed(Algorithm::Es256, &long),
            Err(Unsigned::Integer)
        ));
        assert_eq!(Algorithm::Es256.curve(), Curve::P256);
    }

    /// The body of a JWS whose protected header is `header`, payload empty
    /// and signature `AAAA`.
    fn with_header(header: &str) -> Vec<u8> {
        crate::json::write(&Jws {
            protected: encode_url(header.as_bytes()),
            payload: String::new(),
            signature: "AAAA".to_owned(),
        })
    }

    /// Verifies: REQ-ACME-2. Technique: partition, decision-table. Oracle: specification.
    #[test]
    fn a_body_outside_rfc_8555_s_form_is_refused_with_its_problem() {
        let key = crate::json::write(&crate::key::tests::a3());
        let key = String::from_utf8(key).expect("UTF-8");
        let n = nonce();
        let cases: Vec<(Vec<u8>, Refusal, Kind)> = vec![
            (
                br#"{"protected":"","payload":"","signature":"","header":{}}"#.to_vec(),
                Refusal::Json(
                    crate::json::read::<Jws>(
                        "a request",
                        r#"{"protected":"","payload":"","signature":"","header":{}}"#,
                    )
                    .expect_err("refused"),
                ),
                Kind::Malformed,
            ),
            (
                br#"{"protected":"e30=","payload":"","signature":""}"#.to_vec(),
                Refusal::Encoding("protected header"),
                Kind::Malformed,
            ),
            (
                br##"{"protected":"e30","payload":"#","signature":""}"##.to_vec(),
                Refusal::Encoding("payload"),
                Kind::Malformed,
            ),
            (
                br#"{"protected":"e30","payload":"","signature":"="}"#.to_vec(),
                Refusal::Encoding("signature"),
                Kind::Malformed,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"none","jwk":{key},"nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Algorithm("none".to_owned()),
                Kind::BadSignatureAlgorithm,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"HS256","kid":"k","nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Algorithm("HS256".to_owned()),
                Kind::BadSignatureAlgorithm,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"ES256","jwk":{key},"kid":"k","nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Signatory,
                Kind::Malformed,
            ),
            (
                with_header(&format!(r#"{{"alg":"ES256","nonce":"{n}","url":"u"}}"#)),
                Refusal::Signatory,
                Kind::Malformed,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"ES256","kid":"k","nonce":"{n}","url":"u","crit":["b64"]}}"#
                )),
                Refusal::Critical,
                Kind::Malformed,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"ES256","jwk":{{"kty":"RSA"}},"nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Key(crate::key::Unusable::Members),
                Kind::BadPublicKey,
            ),
            (
                with_header(r#"{"alg":"ES256","kid":"k","url":"u"}"#),
                Refusal::Missing("nonce"),
                Kind::Malformed,
            ),
            (
                with_header(r#"{"alg":"ES256","kid":"k","nonce":"a=","url":"u"}"#),
                Refusal::Nonce,
                Kind::BadNonce,
            ),
            (
                with_header(&format!(r#"{{"alg":"ES256","kid":"k","nonce":"{n}"}}"#)),
                Refusal::Missing("url"),
                Kind::Malformed,
            ),
        ];
        for (body, refusal, kind) in cases {
            let refused = Unverified::read(&body).expect_err("refused");
            assert_eq!(refused, refusal);
            assert_eq!(refused.problem().kind, kind);
        }
    }

    /// Verifies: REQ-ACME-2, REQ-ACME-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_refused_algorithm_is_answered_with_the_algorithms_taken() {
        let problem = Refusal::Algorithm("RS256".to_owned()).problem();
        assert_eq!(problem.algorithms, ["ES384", "ES256"]);
        assert_eq!(
            problem.detail,
            "the algorithm `RS256` is not ES256 or ES384"
        );
        assert_eq!(
            Refusal::Missing("nonce").problem().detail,
            "the protected header holds no `nonce`"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-ACME-1, REQ-ACME-2. Technique: property. Oracle: invariant.
        #[test]
        fn every_signed_request_verifies_and_no_single_byte_change_does(
            payload in proptest::collection::vec(any::<u8>(), 0..64),
            part in 0_usize..3,
            at in any::<prop::sample::Index>(),
            flip in 1_u8..=255,
        ) {
            let signer = Software::new().expect("a key");
            let jws = sign(&signer, None, &nonce(), &url(), Some(&payload)).expect("signed");
            let read = Unverified::read(&crate::json::write(&jws)).expect("read");
            prop_assert!(read.verified_by(signer.key()));
            // One byte of one decoded part changed, the part encoded again.
            let mut parts = [
                decode_url(&jws.protected).expect("b64u"),
                decode_url(&jws.payload).expect("b64u"),
                decode_url(&jws.signature).expect("b64u"),
            ];
            prop_assume!(!parts[part].is_empty());
            let index = at.index(parts[part].len());
            parts[part][index] ^= flip;
            let changed = Jws {
                protected: encode_url(&parts[0]),
                payload: encode_url(&parts[1]),
                signature: encode_url(&parts[2]),
            };
            if let Ok(read) = Unverified::read(&crate::json::write(&changed)) {
                prop_assert!(!read.verified_by(signer.key()));
            }
        }
    }
}
