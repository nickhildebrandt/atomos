// SPDX-License-Identifier: Apache-2.0

//! OAuth 2.0 and OpenID Connect as atomos speaks them (decision 0280): every
//! request and response of a provider's endpoints read and written, the
//! metadata of the provider and of its clients, and the checks the
//! specifications ask of each -- PKCE, client assertions, logout tokens,
//! redirect URIs -- with no input or output. atomos Identity's provider
//! (`atomos-identity`, `atomos-identityd`) and its Unix client
//! (`atomos-identity-unix`) both speak through it, so that the two ends of
//! each message are one code.
//!
//! Each module is one endpoint's or one document's vocabulary, with its
//! `read`, its writer and one `Error` of what it refuses as read or
//! checked -- beside which `authentication::Unknown` refuses a method's
//! word read alone, and `claims::Unsigned` is a signer's failure, not a
//! refusal:
//!
//! | Module | What it reads and writes | Specification |
//! |---|---|---|
//! | [`authorisation`] | the authorisation request, inline or by reference, and its response | RFC 6749 section 4.1, RFC 7636, RFC 9207, OpenID Connect Core section 3.1.2 |
//! | [`pushed`] | the pushed authorisation request and its response | RFC 9126 |
//! | [`token`] | the token request -- code, refresh, device code, client credentials -- and its response | RFC 6749 sections 4 to 6, RFC 8628 section 3.4 |
//! | [`device`] | the device authorisation request and its response | RFC 8628 section 3.1 and 3.2 |
//! | [`introspection`] | the introspection request and its response | RFC 7662 |
//! | [`revocation`] | the revocation request | RFC 7009 |
//! | [`provider`] | the provider's metadata | RFC 8414, OpenID Connect Discovery 1.0 |
//! | [`client`] | a client's metadata, as configuration delivers it | RFC 7591 section 2, RFC 8705 section 2.1.2 |
//! | [`authentication`] | a client's authentication at the direct endpoints | RFC 6749 section 2.3, RFC 8705 section 2 |
//! | [`assertion`] | a client assertion | RFC 7523 as RFC 10070 updates it, OpenID Connect Core section 9 |
//! | [`logout`] | a back-channel logout token and its request | OpenID Connect Back-Channel Logout 1.0 |
//! | [`pkce`] | the code verifier and its challenge | RFC 7636 |
//! | [`redirect`] | a redirect URI, registered and matched | RFC 6749 section 3.1.2, RFC 8252 section 7, RFC 9700 section 2.1 |
//! | [`error_response`] | an error response | RFC 6749 sections 4.1.2.1 and 5.2 |
//!
//! The floor is RFC 9700's for every client (decision 0280 section 6), and
//! what it refuses cannot be written: the authorisation code is the one
//! response type, PKCE by `S256` is in every authorisation request, a
//! refused method (`plain`) and a refused grant (the implicit flow, the
//! password) have no value to name them, the issuer is in every
//! authorisation response, and a token is signed by an algorithm of the
//! policy's (`atomos_cryptography::jose`), which cannot name `none`.
//!
//! A refusal names the kind of what it read, never the value: a token, a
//! secret or a code written in a refused place stays unsaid (C-SECRET-1).
//! The values that grant whoever holds them -- a code, a token, a secret,
//! a device code -- are each a [`Bearer`], whose `Debug` says its length
//! alone and which compares in constant time.
//!
//! # Example
//!
//! A public client's authorisation request by PKCE, as the provider reads
//! it, and the code it answers with, as the client reads that back:
//!
//! ```
//! use atomos_oauth::authorisation::{Asked, Outcome, Response};
//! use atomos_oauth::pkce::{Challenge, Verifier};
//! use atomos_oauth::Bearer;
//!
//! let verifier = Verifier::read("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")?;
//! let query = format!(
//!     "response_type=code&client_id=s6BhdRkqt3&state=xyz\
//!      &redirect_uri=http%3A%2F%2F127.0.0.1%3A51004%2Fcb\
//!      &code_challenge={}&code_challenge_method=S256",
//!     Challenge::of(&verifier),
//! );
//! let Asked::Inline(request) = Asked::read(query.as_bytes())? else {
//!     unreachable!("the request is inline");
//! };
//! assert!(request.challenge.verifies(&verifier));
//!
//! let response = Response {
//!     outcome: Outcome::Code(Bearer::from("SplxlOBeZQQYbYS6WxSbIA")),
//!     state: request.state.clone(),
//!     issuer: "https://id.example.org".to_owned(),
//! };
//! let location = response.redirected("http://127.0.0.1:51004/cb");
//! let (_, back) = location.split_once('?').expect("a query");
//! let read = Response::read(back.as_bytes())?;
//! assert_eq!(
//!     read.checked("https://id.example.org", Some("xyz")),
//!     Ok(&Outcome::Code(Bearer::from("SplxlOBeZQQYbYS6WxSbIA"))),
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt;

pub mod assertion;
pub mod authentication;
pub mod authorisation;
pub mod claims;
pub mod client;
pub mod device;
pub mod error_response;
pub mod form;
mod grammar;
pub mod introspection;
pub mod json;
pub mod logout;
pub mod pkce;
pub mod provider;
pub mod pushed;
pub mod redirect;
pub mod revocation;
pub mod scope;
pub mod token;

/// A value that grants whoever holds it: an authorisation code, an access
/// or refresh token, a device code, a client's secret. Its `Debug` says
/// its length alone, and it is compared in constant time.
#[derive(Clone)]
pub struct Bearer(String);

impl Bearer {
    /// Its text, as a message sends it.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Bearer {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl From<String> for Bearer {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl PartialEq for Bearer {
    /// Compared in constant time, as every secret is.
    fn eq(&self, other: &Self) -> bool {
        atomos_cryptography::secret::equal(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for Bearer {}

impl fmt::Debug for Bearer {
    /// Its length alone.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Bearer({} bytes)", self.0.len())
    }
}

impl serde::Serialize for Bearer {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Bearer {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::Bearer;

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: invariant.
    /// C-SECRET-1: a bearer value is never said.
    #[test]
    fn a_bearer_value_says_its_length_alone() {
        let token = Bearer::from("2YotnFZFEjr1zCsicMWpAA");
        assert_eq!(format!("{token:?}"), "Bearer(22 bytes)");
        assert_eq!(token, Bearer::from("2YotnFZFEjr1zCsicMWpAA".to_owned()));
        assert_ne!(token, Bearer::from("2YotnFZFEjr1zCsicMWpAB"));
        assert_ne!(token, Bearer::from("2Yotn"));
        assert_eq!(token.text(), "2YotnFZFEjr1zCsicMWpAA");
        let read: Bearer = atomos_json::from_str("\"a\"").expect("JSON");
        assert_eq!(atomos_json::to_string(&read).expect("written"), "\"a\"");
    }

    /// The tests' software key: a client's or a provider's key on P-384,
    /// OpenSSL's, made for one run, that signs the tokens the tests read back.
    pub(crate) mod keys {
        use atomos_cryptography::jose::{Jwk, Signature, Signer, Unsigning};
        use atomos_cryptography::key::PrivateKey;
        use atomos_cryptography::policy::SignatureScheme;
        use atomos_cryptography::policy::keys::KeyKind;
        use atomos_cryptography::public_key::ecdsa_integers;

        /// A key nobody else has, and its public half as a JWK.
        pub(crate) struct Software {
            key: PrivateKey,
            public: Jwk,
        }

        impl Software {
            /// A key nobody has seen.
            pub(crate) fn new() -> Self {
                let key = PrivateKey::made(KeyKind::TestOauthClient).expect("a key");
                let der = key
                    .public()
                    .and_then(|public| public.der())
                    .expect("its public half");
                let public = Jwk::from_der(SignatureScheme::EcdsaP384Sha384, &der).expect("a JWK");
                Self { key, public }
            }

            /// Its public half.
            pub(crate) const fn public(&self) -> &Jwk {
                &self.public
            }
        }

        impl Signer for Software {
            fn key(&self) -> &Jwk {
                &self.public
            }

            fn sign(&self, input: &[u8]) -> Result<Signature, Unsigning> {
                let (r, s) = ecdsa_integers(&self.key.sign(input)?)?;
                Ok(Signature { r, s })
            }
        }
    }
}
