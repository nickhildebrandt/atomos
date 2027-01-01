// SPDX-License-Identifier: Apache-2.0

//! JSON Web Signatures (RFC 7515): read in either serialisation, signed by
//! a [`Signer`] or given a MAC, and verified by the key's own algorithm alone.

use serde::{Deserialize, Serialize};

use super::{Algorithm, Error, Jwk, read_json, write_json};
use crate::base64::{decode_url, encode_url};
use crate::mac;
use crate::policy::{Exception, SignatureScheme};

/// A JWS: its protected header, its payload and its signature, each in
/// base64url as they were sent, which is what the signature is over (RFC
/// 7515 section 5.2). As serde reads and writes it, it is the flattened
/// JSON serialisation (section 7.2.2) alone: a member besides these three
/// -- an unprotected `header`, the general serialisation's `signatures` --
/// is refused, as RFC 8555 section 6.2 asks of ACME.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jws {
    /// The protected header.
    pub protected: String,
    /// The payload: empty in ACME's POST-as-GET (RFC 8555 section 6.3).
    pub payload: String,
    /// The signature, or the MAC.
    pub signature: String,
}

/// The members of a protected header that JOSE itself defines and atomos
/// reads (RFC 7515 section 4.1): every other is the application's, read by
/// it from [`Jws::header_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// `alg`: what it says it is signed or given its MAC with.
    pub algorithm: Algorithm,
    /// `jwk`: the key it says it is signed by, where it carries one.
    pub key: Option<Jwk>,
    /// `kid`: the name of the key it says it is signed by, where it gives
    /// one.
    pub key_id: Option<String>,
}

/// The registered members of a protected header, as they are read: a
/// member that is there is read as what RFC 7515 section 4.1 says it is,
/// `null` no less than any other value, and `crit` is there or not.
#[derive(Deserialize)]
struct Registered {
    alg: String,
    #[serde(default, deserialize_with = "super::present")]
    crit: bool,
    #[serde(default, deserialize_with = "super::given")]
    jwk: Option<super::key::Members>,
    #[serde(default, deserialize_with = "super::given")]
    kid: Option<String>,
}

impl Jws {
    /// The JWS `input` holds, in either serialisation: the flattened JSON
    /// serialisation where it is a JSON object (RFC 7515 section 9), the
    /// compact serialisation (section 7.1) otherwise -- three parts in
    /// base64url joined by full stops, nothing before, between or after
    /// them. Each part is held to the one text base64url writes of its
    /// bytes. The header is read by [`Jws::header`].
    ///
    /// # Errors
    ///
    /// [`Error::Json`] for a flattened JWS that is no JSON of its three
    /// members, [`Error::Parts`] for a compact one of another number of
    /// parts, [`Error::Encoding`] for a part that is not base64url.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let jws = if input.trim_ascii_start().starts_with(b"{") {
            read_json("a flattened JWS", input).map_err(Error::Json)?
        } else {
            let text = std::str::from_utf8(input).map_err(|_| Error::Parts)?;
            let mut parts = text.split('.');
            let (Some(protected), Some(payload), Some(signature), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(Error::Parts);
            };
            Self {
                protected: protected.to_owned(),
                payload: payload.to_owned(),
                signature: signature.to_owned(),
            }
        };
        jws.header_bytes()?;
        jws.payload_bytes()?;
        jws.signature_bytes()?;
        Ok(jws)
    }

    /// The JWS in the compact serialisation (RFC 7515 section 7.1).
    #[must_use]
    pub fn compact(&self) -> String {
        format!("{}.{}.{}", self.protected, self.payload, self.signature)
    }

    /// The JWS in the flattened JSON serialisation (RFC 7515 section
    /// 7.2.2), on one line.
    #[must_use]
    pub fn flattened(&self) -> Vec<u8> {
        write_json(self)
    }

    /// What the signature is over: the protected header and the payload,
    /// as they were sent, joined by a full stop (RFC 7515 section 5.1): the
    /// one place atomos builds it.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        let mut input = Vec::with_capacity(self.protected.len() + 1 + self.payload.len());
        input.extend_from_slice(self.protected.as_bytes());
        input.push(b'.');
        input.extend_from_slice(self.payload.as_bytes());
        input
    }

    /// The protected header's bytes: a JSON object, for an application to
    /// read its own members from.
    ///
    /// # Errors
    ///
    /// [`Error::Encoding`] where it is not base64url.
    pub fn header_bytes(&self) -> Result<Vec<u8>, Error> {
        decode_url(&self.protected).map_err(|_| Error::Encoding("protected header"))
    }

    /// The payload's bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Encoding`] where it is not base64url.
    pub fn payload_bytes(&self) -> Result<Vec<u8>, Error> {
        decode_url(&self.payload).map_err(|_| Error::Encoding("payload"))
    }

    /// The signature's bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Encoding`] where it is not base64url.
    pub fn signature_bytes(&self) -> Result<Vec<u8>, Error> {
        decode_url(&self.signature).map_err(|_| Error::Encoding("signature"))
    }

    /// The protected header's members JOSE defines: its algorithm, one of
    /// the policy's; the key it carries, one atomos verifies by; the name
    /// of the key. A header that names extensions which must be understood
    /// (`crit`) is refused, as atomos understands none (RFC 7515 section
    /// 4.1.11).
    ///
    /// # Errors
    ///
    /// [`Error::Encoding`] or [`Error::Json`] for a header that is no JSON
    /// object of an `alg`, [`Error::Critical`] for one that names `crit`,
    /// [`Error::Algorithm`] for an algorithm of none of the policy's,
    /// [`Error::Key`] for a `jwk` that is no key atomos verifies by: one
    /// another party sends is read as [`Jwk::read`] reads it.
    pub fn header(&self) -> Result<Header, Error> {
        self.header_admitting(None)
    }

    /// The protected header's members JOSE defines, as [`Jws::header`]
    /// reads them, but in a place the policy's `exception` grants a scheme
    /// of its own, its `jwk` read as [`Jwk::read_under`] reads it: ACME's
    /// requests, whose account key may be P-256 (decision 0385).
    ///
    /// # Errors
    ///
    /// As [`Jws::header`].
    pub fn header_under(&self, exception: Exception) -> Result<Header, Error> {
        self.header_admitting(Some(exception))
    }

    /// The header, its `jwk` admitted `under` the exception of the place.
    fn header_admitting(&self, under: Option<Exception>) -> Result<Header, Error> {
        let (algorithm, registered) = self.registered()?;
        let key = registered
            .jwk
            .map(|members| Jwk::admitted(members, under))
            .transpose()
            .map_err(Error::Key)?;
        Ok(Header {
            algorithm,
            key,
            key_id: registered.kid,
        })
    }

    /// The header's registered members and its algorithm, with `crit`
    /// refused: what a verification needs of it, whatever key it carries.
    fn registered(&self) -> Result<(Algorithm, Registered), Error> {
        let registered: Registered =
            read_json("a protected header", &self.header_bytes()?).map_err(Error::Json)?;
        if registered.crit {
            return Err(Error::Critical);
        }
        Ok((registered.alg.parse()?, registered))
    }

    /// Whether it is signed by `key`, with the key's algorithm: the header's
    /// algorithm must be the key's, and the signature its signature of the
    /// signing input -- the one check before anything of it is believed.
    #[must_use]
    pub fn verified_by(&self, key: &Jwk) -> bool {
        self.registered()
            .is_ok_and(|(algorithm, _)| algorithm == key.algorithm())
            && self
                .signature_bytes()
                .is_ok_and(|signature| key.verify(&self.signing_input(), &signature))
    }

    /// Whether its MAC is `key`'s, by HS256: the header's algorithm must
    /// be HS256, the key one of the policy's MAC, HMAC-SHA-256, and at
    /// least as long as SHA-256's output (RFC 7518 section 3.2), and the
    /// MAC `key`'s of the signing input, compared in constant time.
    #[must_use]
    pub fn verified_by_mac(&self, key: &mac::Key) -> bool {
        key.length() == mac::LENGTH
            && key.secret_length() >= mac::LENGTH
            && self
                .registered()
                .is_ok_and(|(algorithm, _)| algorithm == Algorithm::Hs256)
            && self.signature_bytes().is_ok_and(|tag| {
                key.verify::<{ mac::LENGTH }>(&self.signing_input(), &tag)
                    .is_ok_and(|verified| verified)
            })
    }
}

/// An ECDSA signature as its two integers, big-endian, each in as few or
/// as many bytes as its signer gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// `r`.
    pub r: Vec<u8>,
    /// `s`.
    pub s: Vec<u8>,
}

/// What signs a JWS: the key's holder, which keeps the private half -- a
/// TPM through the device's signer, a software key.
pub trait Signer {
    /// The key's public half.
    fn key(&self) -> &Jwk;

    /// The key's signature of `input`, by its algorithm: ECDSA over the
    /// digest of its curve's strength. A TPM gives the two integers (TPM
    /// 2.0 Part 2, `TPMS_SIGNATURE_ECDSA`).
    ///
    /// # Errors
    ///
    /// [`Unsigning`]: what kept the key from signing.
    fn sign(&self, input: &[u8]) -> Result<Signature, Unsigning>;
}

atomos_error::error! {
    /// Why a key's holder did not sign, in its words: what went wrong -- a
    /// TPM gone, a key refused -- and never what it was handed to sign, which
    /// a JWS's payload may make a secret's (§6, a secret's causes).
    #[error("{why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unsigning {
        /// What went wrong, naming nothing it was handed.
        pub why: String,
    }
}

impl From<crate::Refused> for Unsigning {
    /// A key of atomos-cryptography's that did not sign: what OpenSSL or
    /// the policy said, with every cause under it.
    fn from(refused: crate::Refused) -> Self {
        Self {
            why: atomos_error::said(&refused),
        }
    }
}

atomos_error::error! {
    /// Why a JWS could not be signed or given its MAC.
    #[derive(Debug)]
    pub enum Unsigned {
        /// The header's members are no JSON object, or name `alg` or `crit`,
        /// which JOSE writes itself.
        #[error("the header's members are no JSON object without `alg` and `crit`")]
        Members,
        /// The signer did not sign.
        #[error("the key did not sign")]
        Signer(#[source] Unsigning),
        /// The signer gave an integer longer than its curve's.
        #[error("the key's signature holds an integer longer than its curve's")]
        Integer,
        /// The MAC's key is shorter than SHA-256's output, which RFC 7518
        /// section 3.2 refuses: its length in bytes.
        #[error("the MAC's key is {0} bytes, fewer than HS256's 32")]
        Short(usize),
        /// The MAC's key is of another digest than HS256's SHA-256: one a
        /// protocol fixes ([`mac::Key::over`]).
        #[error("the MAC's key is over another digest than HS256's SHA-256")]
        Digest,
        /// OpenSSL would not MAC.
        #[error("the MAC could not be made")]
        Mac(#[source] mac::Refused),
    }
}

/// The protected header of `algorithm` and `members`, in base64url: every
/// member, `alg` among them, in lexicographic order: the order of
/// `atomos_json::Map`, a `BTreeMap` that has no feature to keep the members'
/// order instead.
fn protected(algorithm: Algorithm, members: &impl Serialize) -> Result<String, Unsigned> {
    let Ok(atomos_json::Value::Object(mut header)) = atomos_json::to_value(members) else {
        return Err(Unsigned::Members);
    };
    if header.contains_key("alg") || header.contains_key("crit") {
        return Err(Unsigned::Members);
    }
    header.insert("alg".to_owned(), algorithm.word().into());
    Ok(encode_url(&write_json(&header)))
}

/// `payload` signed by `signer`, its protected header naming the signer's
/// algorithm and holding `members` -- an application's, ACME's `jwk` or
/// `kid`, `nonce` and `url` -- besides.
///
/// # Errors
///
/// [`Unsigned`], where the members are no JSON object of their own, or the
/// signer did not sign.
pub fn sign(
    signer: &dyn Signer,
    members: &impl Serialize,
    payload: &[u8],
) -> Result<Jws, Unsigned> {
    let key = signer.key();
    let mut jws = Jws {
        protected: protected(key.algorithm(), members)?,
        payload: encode_url(payload),
        signature: String::new(),
    };
    let signature = signer
        .sign(&jws.signing_input())
        .map_err(Unsigned::Signer)?;
    jws.signature = encode_url(&fixed(key.scheme(), &signature)?);
    Ok(jws)
}

/// `payload` given its MAC by `key` with HS256 (RFC 7518 section 3.2), its
/// protected header holding `members` besides: ACME's External Account
/// Binding (RFC 8555 section 7.3.4).
///
/// # Errors
///
/// [`Unsigned`], where the key is over another digest than SHA-256 or
/// shorter than SHA-256's output (RFC 7518 section 3.2), the members are no
/// JSON object of their own, or OpenSSL would not MAC.
pub fn mac(key: &mac::Key, members: &impl Serialize, payload: &[u8]) -> Result<Jws, Unsigned> {
    if key.length() != mac::LENGTH {
        return Err(Unsigned::Digest);
    }
    if key.secret_length() < mac::LENGTH {
        return Err(Unsigned::Short(key.secret_length()));
    }
    let mut jws = Jws {
        protected: protected(Algorithm::Hs256, members)?,
        payload: encode_url(payload),
        signature: String::new(),
    };
    let tag: [u8; mac::LENGTH] = key.sign(&jws.signing_input()).map_err(Unsigned::Mac)?;
    jws.signature = encode_url(&tag);
    Ok(jws)
}

/// `signature`'s integers, each as long as `scheme`'s curve, one after the
/// other (RFC 7518 section 3.4).
fn fixed(scheme: SignatureScheme, signature: &Signature) -> Result<Vec<u8>, Unsigned> {
    let length = scheme.curve().coordinate_length();
    let mut out = Vec::with_capacity(2 * length);
    for integer in [&signature.r, &signature.s] {
        let zeros = integer.iter().take_while(|byte| **byte == 0).count();
        let significant = integer.get(zeros..).unwrap_or_default();
        let padding = length
            .checked_sub(significant.len())
            .ok_or(Unsigned::Integer)?;
        out.resize(out.len() + padding, 0);
        out.extend_from_slice(significant);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use atomos_openssl::ec::EcGroup;
    use atomos_openssl::hash::MessageDigest;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{PKey, Private};
    use proptest::prelude::*;

    use super::{Header, Jws, Signature, Signer, Unsigned, Unsigning, fixed, mac, sign};
    use crate::base64::{decode_url, encode_url};
    use crate::jose::key::tests::a3;
    use crate::jose::{Algorithm, Error, Jwk, Malformed, Unusable};
    use crate::key::{Kind, PrivateKey};
    use crate::policy::{Exception, SignatureScheme};
    use crate::public_key::ecdsa_integers;

    /// RFC 7515 appendix A.3.1's JWS: ES256 by the appendix's key.
    /// RFC 7515 appendix A.4's JWS, ES512 over P-521, in the compact
    /// serialisation the RFC publishes in section A.4.1.
    const A4: &str = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn";

    const A3: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    /// A software key that signs as a TPM or a client would: OpenSSL's,
    /// on P-384 or P-256, its two integers read back from DER.
    struct Software {
        key: PKey<Private>,
        public: Jwk,
        digest: MessageDigest,
    }

    impl Software {
        #[expect(
            clippy::disallowed_types,
            reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
        )]
        fn new(scheme: SignatureScheme) -> Self {
            let (key, digest) = match scheme {
                SignatureScheme::EcdsaP384Sha384 => {
                    let key =
                        PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384))
                            .expect("a key");
                    (key.key, crate::policy::Digest::Sha384.message_digest())
                }
                SignatureScheme::EcdsaP256Sha256 => {
                    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
                    (
                        PKey::generate_ec(&group).expect("a key"),
                        crate::policy::Digest::Sha256.message_digest(),
                    )
                }
            };
            let der = key.public_key_to_der().expect("its public half");
            let public = Jwk::from_der(scheme, &der).expect("a JWK");
            Self {
                key,
                public,
                digest,
            }
        }
    }

    impl Signer for Software {
        fn key(&self) -> &Jwk {
            &self.public
        }

        fn sign(&self, input: &[u8]) -> Result<Signature, Unsigning> {
            let unsigning = |why: &dyn std::error::Error| Unsigning {
                why: atomos_error::said(why),
            };
            let mut signer = atomos_openssl::sign::Signer::new(self.digest, &self.key)
                .map_err(|stack| unsigning(&stack))?;
            let der = signer
                .sign_oneshot_to_vec(input)
                .map_err(|stack| unsigning(&stack))?;
            let (r, s) = ecdsa_integers(&der).map_err(|refused| unsigning(&refused))?;
            Ok(Signature { r, s })
        }
    }

    /// A signer that does not sign.
    struct Broken(Jwk);

    impl Signer for Broken {
        fn key(&self) -> &Jwk {
            &self.0
        }

        fn sign(&self, _: &[u8]) -> Result<Signature, Unsigning> {
            Err(Unsigning {
                why: "the TPM is gone".to_owned(),
            })
        }
    }

    /// The members an application adds to a header: ACME's.
    #[derive(serde::Serialize)]
    struct Members<'a> {
        nonce: &'a str,
        url: &'a str,
    }

    const MEMBERS: Members<'static> = Members {
        nonce: "AAAA",
        url: "https://ca.example/acme/new-order",
    };

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7515 appendix A.3: read, verified and written back byte for
    /// byte in both serialisations).
    #[test]
    fn rfc_7515_s_es256_example_is_read_verified_and_written_back_byte_for_byte() {
        let jws = Jws::read(A3.as_bytes()).expect("the appendix's JWS");
        assert_eq!(jws.compact(), A3);
        assert_eq!(
            jws.header(),
            Ok(Header {
                algorithm: Algorithm::Es256,
                key: None,
                key_id: None,
            })
        );
        assert!(jws.verified_by(&a3()));
        assert_eq!(
            jws.signing_input(),
            A3.rsplit_once('.').expect("three parts").0.as_bytes()
        );
        assert_eq!(
            jws.payload_bytes().expect("payload"),
            b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
        );
        let flattened = jws.flattened();
        assert_eq!(Jws::read(&flattened), Ok(jws.clone()));
        assert_eq!(
            Jws::read(&[b" \n", &flattened[..]].concat()),
            Ok(jws.clone())
        );
        // Under another key, or another algorithm's, it verifies not.
        assert!(!jws.verified_by(Software::new(SignatureScheme::EcdsaP256Sha256).key()));
        assert!(!jws.verified_by(Software::new(SignatureScheme::EcdsaP384Sha384).key()));
        let key =
            crate::mac::Key::new(&atomos_secret::SecretBox::new(Box::new([7; 32]))).expect("a key");
        assert!(!jws.verified_by_mac(&key));
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7515 appendix A.7, whose unprotected header RFC 8555 section 6.2
    /// refuses, and appendix A.4's ES512, which is not the policy's).
    #[test]
    fn the_flattened_example_s_unprotected_header_and_es512_are_refused() {
        let a7 = r#"{"payload":"eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ","protected":"eyJhbGciOiJFUzI1NiJ9","header":{"kid":"e9bc097a-ce51-4036-9562-d2ade882db0d"},"signature":"DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"}"#;
        let Err(Error::Json(Malformed { what, at, why })) = Jws::read(a7.as_bytes()) else {
            panic!("an unprotected header is refused");
        };
        assert_eq!((what, at.line()), ("a flattened JWS", 1));
        // The fault said by its kind, never by the member another party
        // named.
        assert_eq!(why, "a value is not what the document holds there");
        let a7 = a7.replace(
            r#""header":{"kid":"e9bc097a-ce51-4036-9562-d2ade882db0d"},"#,
            "",
        );
        let jws = Jws::read(a7.as_bytes()).expect("without its unprotected header");
        assert_eq!(jws.compact(), A3);
        assert!(jws.verified_by(&a3()));
        // Appendix A.4's JWS as the RFC publishes it (section A.4.1, its
        // signature P-521's 132 bytes): read, and its header refused.
        let a4 = Jws::read(A4.as_bytes()).expect("the appendix's JWS");
        assert_eq!(a4.compact(), A4);
        assert_eq!(a4.signature_bytes().map(|bytes| bytes.len()), Ok(132));
        assert_eq!(a4.header(), Err(Error::Algorithm));
        assert!(!a4.verified_by(&a3()));
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7520 section 4.4's HS256 JWS, its MAC computed by `openssl dgst
    /// -sha256 -mac HMAC` too).
    #[test]
    fn rfc_7520_s_hs256_example_is_made_again_and_verified_byte_for_byte() {
        /// The cookbook's member beside `alg`.
        #[derive(serde::Serialize)]
        struct Kid {
            kid: &'static str,
        }

        let protected =
            "eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LWVlZjMxNGJjNzAzNyJ9";
        let payload = "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4";
        let signature = "s0h6KThzkfBBBkLspW1h84VsJZFTsPPqMDA7g1Md7p0";
        let text = format!("{protected}.{payload}.{signature}");
        let jws = Jws::read(text.as_bytes()).expect("the cookbook's JWS");
        let secret = decode_url("hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg").expect("its key");
        // The cookbook's key is another party's, of the length it chose.
        let key = crate::mac::Key::over(crate::digest::Sha2::Sha256, &secret).expect("a key");
        assert!(jws.verified_by_mac(&key));
        assert_eq!(
            jws.header().expect("a header").key_id.as_deref(),
            Some("018c0ae5-4d9b-471b-bfd6-eef314bc7037")
        );
        // Its MAC made again: the cookbook writes `alg` first, as atomos
        // does; the members' order is the header's alone.
        let made = mac(
            &key,
            &Kid {
                kid: "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
            },
            &jws.payload_bytes().expect("payload"),
        )
        .expect("a MAC");
        assert_eq!(made.compact(), text);
        let other =
            crate::mac::Key::new(&atomos_secret::SecretBox::new(Box::new([7; 32]))).expect("a key");
        assert!(!jws.verified_by_mac(&other));
        assert!(!jws.verified_by(&a3()));
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7515 sections 4.1.1, 4.1.3, 4.1.11, 7.1 and 7.2.2).
    #[test]
    fn a_jws_outside_its_forms_is_refused_by_its_reason() {
        let header = |text: &str| Jws {
            protected: encode_url(text.as_bytes()),
            payload: String::new(),
            signature: "AAAA".to_owned(),
        };
        for (input, refusal) in [
            (&b"a.b"[..], Error::Parts),
            (b"a.b.c.d", Error::Parts),
            (b"\xff.b.c", Error::Parts),
            (b"e30=.e30.AAAA", Error::Encoding("protected header")),
            (b"e30.#.AAAA", Error::Encoding("payload")),
            (b"e30.e30.A", Error::Encoding("signature")),
            (b" e30.e30.AAAA", Error::Encoding("protected header")),
        ] {
            assert_eq!(Jws::read(input), Err(refusal));
        }
        let Err(Error::Json(malformed)) = Jws::read(br#"{"protected":"e30","payload":""}"#) else {
            panic!("a member is missing");
        };
        assert_eq!(
            malformed.why,
            "a value is not what the document holds there"
        );
        let key = String::from_utf8(crate::jose::write_json(&a3())).expect("UTF-8");
        for (text, refusal) in [
            (r#"{"alg":"none"}"#.to_owned(), Error::Algorithm),
            (
                r#"{"alg":"ES256","crit":["b64"]}"#.to_owned(),
                Error::Critical,
            ),
            (
                r#"{"alg":"ES256","jwk":{"kty":"RSA"}}"#.to_owned(),
                Error::Key(Unusable::Type),
            ),
            (
                r#"{"alg":"ES256","jwk":{"kty":"EC"}}"#.to_owned(),
                Error::Key(Unusable::Members),
            ),
        ] {
            assert_eq!(header(&text).header(), Err(refusal));
        }
        let both = header(&format!(r#"{{"alg":"ES256","jwk":{key},"kid":"k"}}"#));
        // Another party's P-256 key is no row's; ACME's, under EX-3, is.
        assert_eq!(
            both.header(),
            Err(Error::Key(Unusable::Scheme(
                SignatureScheme::EcdsaP256Sha256
            )))
        );
        let both = both
            .header_under(Exception::Ex3)
            .expect("JOSE reads both; an application refuses what it must");
        assert_eq!((both.key, both.key_id.as_deref()), (Some(a3()), Some("k")));
        let Err(Error::Json(malformed)) = header(r#"{"kid":"k"}"#).header() else {
            panic!("no algorithm");
        };
        assert_eq!(
            malformed.to_string(),
            "a protected header, at line 1, column 11: a value is not what the document holds there"
        );
        // A registered member is read as its type: `crit` is refused
        // whatever its value, a `null` is no absent member, and a key's
        // member named twice is refused as a JWK alone refuses it.
        assert_eq!(
            header(r#"{"alg":"ES256","crit":null}"#).header(),
            Err(Error::Critical)
        );
        for text in [
            r#"{"alg":"ES256","kid":null}"#.to_owned(),
            r#"{"alg":"ES256","jwk":null}"#.to_owned(),
            key.replacen('{', r#"{"alg":"ES256","jwk":{"x":"AA","#, 1) + "}",
        ] {
            assert!(
                matches!(header(&text).header(), Err(Error::Json(_))),
                "{text}"
            );
        }
        assert_eq!(
            Error::Encoding("payload").to_string(),
            "the JWS's payload is not base64url"
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7518 section 3.4, RFC 7515 section 4.1).
    #[test]
    fn a_signer_signs_with_its_curve_s_algorithm_and_what_cannot_be_signed_is_said() {
        /// Members that name `alg`, which JOSE writes itself.
        #[derive(serde::Serialize)]
        struct Alg {
            alg: &'static str,
        }
        /// Members that name `crit`.
        #[derive(serde::Serialize)]
        struct Crit {
            crit: [&'static str; 0],
        }

        for scheme in SignatureScheme::ALL {
            let signer = Software::new(scheme);
            let jws = sign(&signer, &MEMBERS, b"{}").expect("signed");
            let header: atomos_json::Value =
                atomos_json::from_slice(&jws.header_bytes().expect("b64u")).expect("JSON");
            assert_eq!(
                header,
                atomos_json::json!({
                    "alg": Algorithm::of(scheme).word(),
                    "nonce": MEMBERS.nonce,
                    "url": MEMBERS.url,
                })
            );
            assert_eq!(
                jws.signature_bytes().expect("b64u").len(),
                2 * scheme.curve().coordinate_length()
            );
            assert!(jws.verified_by(signer.key()));
        }
        let signer = Software::new(SignatureScheme::EcdsaP384Sha384);
        let broken = sign(&Broken(signer.key().clone()), &MEMBERS, b"").expect_err("unsigned");
        assert_eq!(
            atomos_error::said(&broken),
            "the key did not sign: the TPM is gone"
        );
        for refused in [
            sign(&signer, &Alg { alg: "none" }, b""),
            sign(&signer, &Crit { crit: [] }, b""),
            sign(&signer, &"a string", b""),
        ] {
            assert!(matches!(refused, Err(Unsigned::Members)));
        }
        let key =
            crate::mac::Key::new(&atomos_secret::SecretBox::new(Box::new([7; 32]))).expect("a key");
        assert!(matches!(
            mac(&key, &Alg { alg: "HS512" }, b""),
            Err(Unsigned::Members)
        ));
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (RFC 7515 section 5.1: the protected header is signed as it is
    /// written; atomos writes its members in lexicographic order, `alg`
    /// among them, so that one header is one text).
    #[test]
    fn a_header_s_members_are_written_in_lexicographic_order_alg_among_them() {
        /// Members one of which sorts before `alg` and one after.
        #[derive(serde::Serialize)]
        struct Around {
            zed: &'static str,
            aaa: &'static str,
        }

        let key =
            crate::mac::Key::new(&atomos_secret::SecretBox::new(Box::new([7; 32]))).expect("a key");
        let jws = mac(&key, &Around { zed: "z", aaa: "a" }, b"").expect("a MAC");
        assert_eq!(
            jws.header_bytes().expect("b64u"),
            br#"{"aaa":"a","alg":"HS256","zed":"z"}"#
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §6: a signer's refusal is said in words, never as a
    /// cause that could echo what it was handed).
    #[test]
    fn a_key_of_atomos_s_that_does_not_sign_is_said_in_words() {
        let unsigning = Unsigning::from(crate::Refused::policy("the key is not an EC key"));
        assert_eq!(unsigning.why, "the key is not an EC key");
        assert_eq!(
            Unsigned::Signer(unsigning).to_string(),
            "the key did not sign"
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: boundary. Oracle: specification
    /// (RFC 7518 section 3.2: "A key of the same size as the hash output
    /// ... or larger MUST be used with this algorithm").
    #[test]
    fn hs256_takes_a_key_of_32_bytes_and_refuses_one_shorter() {
        // A key of atomos's own is 32 bytes by its type: a shorter one is one
        // a protocol fixes.
        let short = crate::mac::Key::over(crate::digest::Sha2::Sha256, &[7; 31]).expect("a key");
        assert!(matches!(
            mac(&short, &MEMBERS, b"payload"),
            Err(Unsigned::Short(31))
        ));
        // A MAC the short key did make, by hand, verifies not.
        let mut jws = Jws {
            protected: encode_url(br#"{"alg":"HS256"}"#),
            payload: encode_url(b"payload"),
            signature: String::new(),
        };
        let tag: [u8; crate::mac::LENGTH] = short.sign(&jws.signing_input()).expect("a MAC");
        jws.signature = encode_url(&tag);
        assert!(!jws.verified_by_mac(&short));
        let enough =
            crate::mac::Key::new(&atomos_secret::SecretBox::new(Box::new([7; 32]))).expect("a key");
        let jws = mac(&enough, &MEMBERS, b"payload").expect("a MAC");
        assert!(jws.verified_by_mac(&enough));
        assert_eq!(
            Unsigned::Short(31).to_string(),
            "the MAC's key is 31 bytes, fewer than HS256's 32"
        );
        // A key over another digest than SHA-256, one a protocol fixes, is
        // no HS256 key, however long its secret.
        let sha384 = crate::mac::Key::over(crate::digest::Sha2::Sha384, &[7; 48]).expect("a key");
        assert!(matches!(
            mac(&sha384, &MEMBERS, b"payload"),
            Err(Unsigned::Digest)
        ));
        let mut jws = Jws {
            protected: encode_url(br#"{"alg":"HS256"}"#),
            payload: encode_url(b"payload"),
            signature: String::new(),
        };
        let tag: [u8; 48] = sha384.sign(&jws.signing_input()).expect("a MAC");
        jws.signature = encode_url(&tag);
        assert!(!jws.verified_by_mac(&sha384));
        assert_eq!(
            Unsigned::Digest.to_string(),
            "the MAC's key is over another digest than HS256's SHA-256"
        );
    }

    /// Verifies: REQ-CRYPTO-261. Technique: boundary. Oracle: specification
    /// (RFC 7518 section 3.4: each integer as long as the curve's order).
    #[test]
    fn integers_are_padded_to_the_curve_and_a_longer_one_refused() {
        let short = Signature {
            r: vec![0, 0, 1],
            s: vec![2; 48],
        };
        let written = fixed(SignatureScheme::EcdsaP384Sha384, &short).expect("fixed");
        assert_eq!(written.len(), 96);
        assert_eq!(written[47], 1);
        assert!(written[..47].iter().all(|byte| *byte == 0));
        let long = Signature {
            r: vec![1; 33],
            s: vec![1],
        };
        assert!(matches!(
            fixed(SignatureScheme::EcdsaP256Sha256, &long),
            Err(Unsigned::Integer)
        ));
        let exact = Signature {
            r: vec![0, 1, 2],
            s: vec![3; 32],
        };
        assert_eq!(
            fixed(SignatureScheme::EcdsaP256Sha256, &exact)
                .expect("fixed")
                .len(),
            64
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CRYPTO-261. Technique: property. Oracle: invariant
        /// (a JWS reads back as itself in both serialisations; RFC 7515
        /// section 5.2: one byte changed anywhere in the signing input or
        /// the signature verifies not).
        #[test]
        fn every_signed_jws_round_trips_and_no_single_byte_change_verifies(
            payload in proptest::collection::vec(any::<u8>(), 0..64),
            p256 in any::<bool>(),
            part in 0_usize..3,
            at in any::<prop::sample::Index>(),
            flip in 1_u8..=255,
        ) {
            let scheme = if p256 {
                SignatureScheme::EcdsaP256Sha256
            } else {
                SignatureScheme::EcdsaP384Sha384
            };
            let signer = Software::new(scheme);
            let jws = sign(&signer, &MEMBERS, &payload).expect("signed");
            prop_assert_eq!(Jws::read(jws.compact().as_bytes()), Ok(jws.clone()));
            prop_assert_eq!(Jws::read(&jws.flattened()), Ok(jws.clone()));
            prop_assert_eq!(jws.payload_bytes(), Ok(payload));
            prop_assert!(jws.verified_by(signer.key()));
            let mut parts = [
                jws.header_bytes().expect("b64u"),
                jws.payload_bytes().expect("b64u"),
                jws.signature_bytes().expect("b64u"),
            ];
            prop_assume!(!parts[part].is_empty());
            let index = at.index(parts[part].len());
            parts[part][index] ^= flip;
            let changed = Jws {
                protected: encode_url(&parts[0]),
                payload: encode_url(&parts[1]),
                signature: encode_url(&parts[2]),
            };
            prop_assert!(!changed.verified_by(signer.key()));
        }

        /// Verifies: REQ-CRYPTO-261. Technique: property. Oracle: invariant
        /// (a MAC verifies under its key alone, and not once a byte of what
        /// it is over changed).
        #[test]
        fn every_jws_with_a_mac_verifies_under_its_key_alone(
            payload in proptest::collection::vec(any::<u8>(), 0..64),
            secret in any::<[u8; 32]>(),
            at in any::<prop::sample::Index>(),
        ) {
            let key = crate::mac::Key::new(&atomos_secret::SecretBox::new(Box::new(secret)))
                .expect("a key");
            let jws = mac(&key, &MEMBERS, &payload).expect("a MAC");
            prop_assert!(jws.verified_by_mac(&key));
            let mut tag = jws.signature_bytes().expect("b64u");
            let index = at.index(tag.len());
            tag[index] ^= 1;
            let changed = Jws {
                signature: encode_url(&tag),
                ..jws
            };
            prop_assert!(!changed.verified_by_mac(&key));
        }
    }
}
