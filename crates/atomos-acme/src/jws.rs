// SPDX-License-Identifier: Apache-2.0

//! The JWS every request is signed in: atomos's one JWS
//! ([`atomos_cryptography::jose`]) as RFC 8555 section 6.2 restricts it --
//! the flattened JSON serialization alone, one signature, no unprotected
//! header, the payload attached; a protected header that names a signature
//! algorithm, a nonce, the URL the request is sent to, and exactly one of
//! the account key itself (`jwk`, for a new account) or the account's URL
//! (`kid`, for everything else). JOSE reads and writes the JWS, its
//! algorithm, its key and its signature; this module, ACME's members of
//! its header.
//!
//! The client signs through a [`Signer`]: the account key is the caller's
//! -- a key inside a TPM, signing through the device's signer, or a
//! software key -- and this crate never holds it. The server reads a body
//! into an [`Unverified`] request, finds the key it claims to be signed
//! by, and checks the signature with [`Unverified::verified_by`]: nothing
//! of a request is acted on before.

use atomos_cryptography::jose::{self, Algorithm, Jwk, Jws, Signer, Unsigned};
use atomos_cryptography::policy::Exception;
use serde::{Deserialize, Serialize};

use crate::json::{self, Malformed};
use crate::nonce::Nonce;
use crate::problem::{Kind, Problem};
use crate::resource::Url;

/// Who a request is signed by, as its header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signatory {
    /// The key itself, `jwk`: a new account (RFC 8555 section 7.3).
    Key(Jwk),
    /// An account, by its URL, `kid`.
    Account(Url),
}

/// ACME's members of the protected header, as they are read: JOSE reads
/// `alg`, `crit`, `jwk` and `kid`.
#[derive(Debug, Deserialize)]
struct Members {
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

/// ACME's members of the protected header, as [`sign`] writes them: the
/// key itself or the account's URL, never both (RFC 8555 section 6.2).
#[derive(Serialize)]
struct Written<'a> {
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
    let members = Written {
        jwk: account.is_none().then(|| signer.key()),
        kid: account.map(Url::as_str),
        nonce: nonce.as_str(),
        url: url.as_str(),
    };
    jose::sign(signer, &members, payload.unwrap_or_default())
}

atomos_error::error! {
    /// Why a body is no request a server reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// It is no flattened JWS, or its header no JSON object of ACME's
        /// members.
        #[error("the request is no flattened JWS")]
        Json(#[source] Malformed),
        /// JOSE refused it: a part that is not base64url, a header that is no
        /// JSON object of an `alg` or names `crit`, a key that is no account
        /// key.
        #[error("the request's JWS is refused")]
        Jose(#[source] jose::Error),
        /// The algorithm signs no request: no algorithm of JOSE's, or HS256,
        /// which MACs. Said without the word read, as every refusal of what a
        /// client sent (C-SECRET-1).
        #[error("the algorithm is not ES256 or ES384")]
        Algorithm,
        /// A member the header must hold is missing.
        #[error("the protected header holds no `{0}`")]
        Missing(&'static str),
        /// The header names both the key and an account, or neither.
        #[error("the protected header names neither or both of `jwk` and `kid`")]
        Signatory,
        /// The nonce is not base64url.
        #[error("the protected header's nonce is not base64url")]
        Nonce,
    }
}

impl From<jose::Error> for Refusal {
    fn from(error: jose::Error) -> Self {
        match error {
            jose::Error::Algorithm => Self::Algorithm,
            other => Self::Jose(other),
        }
    }
}

impl Refusal {
    /// The algorithms a request may be signed with, in the order a
    /// `badSignatureAlgorithm` names them: JOSE's signatures.
    #[must_use]
    pub fn algorithms() -> Vec<String> {
        Algorithm::ALL
            .into_iter()
            .filter(|algorithm| algorithm.scheme().is_some())
            .map(|algorithm| algorithm.word().to_owned())
            .collect()
    }

    /// The problem a server answers it with: `badSignatureAlgorithm` with
    /// the algorithms it takes, `badPublicKey` for a key, `badNonce` for a
    /// nonce, `malformed` for the rest.
    #[must_use]
    pub fn problem(&self) -> Problem {
        let detail = atomos_error::said(self);
        match self {
            Self::Algorithm => Problem {
                algorithms: Self::algorithms(),
                ..Problem::new(Kind::BadSignatureAlgorithm, detail)
            },
            Self::Jose(jose::Error::Key(_)) => Problem::new(Kind::BadPublicKey, detail),
            Self::Nonce => Problem::new(Kind::BadNonce, detail),
            Self::Json(_) | Self::Jose(_) | Self::Missing(_) | Self::Signatory => {
                Problem::new(Kind::Malformed, detail)
            }
        }
    }
}

/// A request read, its signature not yet checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unverified {
    /// The algorithm it says it is signed with: a signature's.
    algorithm: Algorithm,
    /// Its nonce.
    nonce: Nonce,
    /// The URL it says it is sent to.
    url: Url,
    /// Who it says signed it.
    signatory: Signatory,
    /// Its payload, decoded: empty in a POST-as-GET.
    payload: Vec<u8>,
    /// The JWS.
    jws: Jws,
}

impl Unverified {
    /// The request `body` holds.
    ///
    /// # Errors
    ///
    /// [`Refusal`], where it is no request of RFC 8555 section 6.2's form.
    pub fn read(body: &[u8]) -> Result<Self, Refusal> {
        let jws: Jws = json::read_bytes("a request", body).map_err(Refusal::Json)?;
        let payload = jws.payload_bytes()?;
        jws.signature_bytes()?;
        // An account key of ES256 is any client's to make (RFC 8555 section
        // 6.2) and atomos accepts it (decision 0385): the place EX-3's P-256
        // is granted beyond a key inside a TPM.
        let header = jws.header_under(Exception::Ex3)?;
        if header.algorithm.scheme().is_none() {
            return Err(Refusal::Algorithm);
        }
        let members: Members =
            json::read_bytes("a protected header", &jws.header_bytes()?).map_err(Refusal::Json)?;
        let signatory = match (header.key, header.key_id) {
            (Some(jwk), None) => Signatory::Key(jwk),
            (None, Some(kid)) => Signatory::Account(Url::new(kid)),
            _ => return Err(Refusal::Signatory),
        };
        let nonce =
            Nonce::read(&members.nonce.ok_or(Refusal::Missing("nonce"))?).ok_or(Refusal::Nonce)?;
        let url = Url::new(members.url.ok_or(Refusal::Missing("url"))?);
        Ok(Self {
            algorithm: header.algorithm,
            nonce,
            url,
            signatory,
            payload,
            jws,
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
        self.jws.verified_by(key)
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
    use atomos_cryptography::base64::{decode_url, encode_url};
    use atomos_cryptography::jose::{self, Algorithm, Jws, Signature, Signer, Unsigning, Unusable};
    use proptest::prelude::{any, prop, prop_assert, prop_assume, proptest};

    use super::{Refusal, Signatory, Unverified, sign};
    use crate::harness::Software;
    use crate::nonce::Nonce;
    use crate::problem::Kind;
    use crate::resource::Url;

    /// A signer that does not sign.
    struct Broken(jose::Jwk);

    impl Signer for Broken {
        fn key(&self) -> &jose::Jwk {
            &self.0
        }

        fn sign(&self, _: &[u8]) -> Result<Signature, Unsigning> {
            Err(Unsigning {
                why: "the TPM is gone".to_owned(),
            })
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
            "the key did not sign: the TPM is gone"
        );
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

    /// Verifies: REQ-ACME-2. Technique: partition. Oracle: specification
    /// (RFC 8555 section 6.2; decision 0385: a new account's key of ES256,
    /// on P-256, which any client may make, is read as the signatory, where
    /// JOSE refuses another party's P-256 key elsewhere).
    #[test]
    fn a_new_account_s_p256_key_is_its_signatory() {
        let key = crate::key::tests::a3();
        let written = String::from_utf8(crate::json::write(&key)).expect("UTF-8");
        let n = nonce();
        let body = with_header(&format!(
            r#"{{"alg":"ES256","jwk":{written},"nonce":"{n}","url":"u"}}"#
        ));
        let read = Unverified::read(&body).expect("a request");
        assert_eq!(read.signatory(), &Signatory::Key(key));
        assert_eq!(read.algorithm(), Algorithm::Es256);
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
                Refusal::Jose(jose::Error::Encoding("protected header")),
                Kind::Malformed,
            ),
            (
                br##"{"protected":"e30","payload":"#","signature":""}"##.to_vec(),
                Refusal::Jose(jose::Error::Encoding("payload")),
                Kind::Malformed,
            ),
            (
                br#"{"protected":"e30","payload":"","signature":"="}"#.to_vec(),
                Refusal::Jose(jose::Error::Encoding("signature")),
                Kind::Malformed,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"none","jwk":{key},"nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Algorithm,
                Kind::BadSignatureAlgorithm,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"HS256","kid":"k","nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Algorithm,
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
                Refusal::Jose(jose::Error::Critical),
                Kind::Malformed,
            ),
            (
                with_header(&format!(
                    r#"{{"alg":"ES256","jwk":{{"kty":"RSA"}},"nonce":"{n}","url":"u"}}"#
                )),
                Refusal::Jose(jose::Error::Key(Unusable::Type)),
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
        let number = with_header(r#"{"alg":"ES256","kid":"k","nonce":7}"#);
        let Err(Refusal::Json(found)) = Unverified::read(&number) else {
            panic!("a nonce that is no string is no header of ACME's");
        };
        assert_eq!(found.what, "a protected header");
    }

    /// Verifies: REQ-ACME-2, REQ-ACME-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_refused_algorithm_is_answered_with_the_algorithms_taken() {
        let problem = Refusal::Algorithm.problem();
        assert_eq!(problem.algorithms, ["ES384", "ES256"]);
        assert_eq!(problem.detail, "the algorithm is not ES256 or ES384");
        assert_eq!(
            Refusal::Missing("nonce").problem().detail,
            "the protected header holds no `nonce`"
        );
        assert_eq!(
            Refusal::Jose(jose::Error::Critical).problem().detail,
            "the request's JWS is refused: the protected header names extensions that must be \
             understood"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-ACME-1, REQ-ACME-2. Technique: property. Oracle:
        /// invariant (a request ACME signs is read by ACME and verifies, and
        /// no single byte changed in any part of it does).
        #[test]
        fn every_signed_request_verifies_and_no_single_byte_change_does(
            payload in proptest::collection::vec(any::<u8>(), 0..64),
            part in 0_usize..3,
            at in any::<prop::sample::Index>(),
            flip in 1_u8..=255,
        ) {
            let signer = Software::new().expect("a key");
            let jws = sign(&signer, None, &nonce(), &url(), Some(&payload)).expect("signed");
            let read = Unverified::read(&jws.flattened()).expect("read");
            prop_assert!(read.verified_by(signer.key()));
            // One byte of one decoded part changed, the part encoded again.
            let mut parts = [
                decode_url(&jws.protected).expect("b64u"),
                decode_url(&jws.payload).expect("b64u"),
                decode_url(&jws.signature).expect("b64u"),
            ];
            prop_assume!(parts.get(part).is_some_and(|bytes| !bytes.is_empty()));
            let bytes = parts.get_mut(part).expect("a part");
            let index = at.index(bytes.len());
            if let Some(byte) = bytes.get_mut(index) {
                *byte ^= flip;
            }
            let [protected, payload, signature] = parts.map(|bytes| encode_url(&bytes));
            let changed = Jws {
                protected,
                payload,
                signature,
            };
            if let Ok(read) = Unverified::read(&changed.flattened()) {
                prop_assert!(!read.verified_by(signer.key()));
            }
        }
    }
}
