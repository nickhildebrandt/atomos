// SPDX-License-Identifier: Apache-2.0

//! ACME, the Automatic Certificate Management Environment (RFC 8555), for
//! both ends, as protocol alone (decision 0385): the objects, the JWS each
//! request is signed in, a [`client`] as an automaton its caller drives
//! over any transport, the [`server`]'s verification and state transitions
//! over a store its caller keeps, ACME Renewal Information (RFC 9773,
//! [`renewal`]), `device-attest-01`'s attestation object ([`attestation`],
//! draft-ietf-acme-device-attest-03) and External Account Binding
//! ([`binding`]).
//!
//! It does no input or output, keeps no clock and draws no randomness: the
//! transport, the time and the store are its caller's -- atomos-https and
//! the device's signer on a device (`atomos-certificate`, roadmap M18.10),
//! the CA's HTTP server, its embedded store and the TPM's verifier on the CA
//! (roadmap M18.7). Its messages are atomos-http's, the one model of an HTTP
//! message in atomos: a request's head as the HTTP server read it and a
//! response's head as the server writes it, each beside its body
//! ([`media`]). Every signature, digest, MAC and base64url is
//! atomos-cryptography's (decision 0074), and the attestation object is
//! read by atomos-cbor (decision 0322).
//!
//! A device proves itself by its TPM, never by a code: External Account
//! Binding is for external clients, an ACME client on a Linux machine
//! atomos does not build (roadmap M18.14), and admits no device (Q-484).
//!
//! A refusal names the kind of what it read, never the value or the word
//! (C-SECRET-1): the problem document the server answers a request it
//! cannot read or will not take with names the member, its place and what
//! it takes, and nothing the request held there -- an algorithm, a key's
//! type, a profile, an identifier's type, a contact or an instant written
//! wrongly stays unsaid, as does serde's own message.
//!
//! # Example
//!
//! A challenge's key authorization and the TXT record `dns-01` publishes
//! of it, for RFC 7515 appendix A.3's key:
//!
//! ```
//! use atomos_acme::key::KeyAuthorization;
//! use atomos_acme::resource::Token;
//! use atomos_cryptography::base64::decode_url;
//! use atomos_cryptography::jose::Jwk;
//! use atomos_cryptography::policy::SignatureScheme;
//!
//! let key = Jwk::from_point(
//!     SignatureScheme::EcdsaP256Sha256,
//!     &decode_url("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU").expect("x"),
//!     &decode_url("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0").expect("y"),
//! )
//! .expect("a key on P-256");
//! let token = Token::new("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA").expect("a token");
//! let authorization = KeyAuthorization::new(&token, &key);
//! assert_eq!(
//!     authorization.as_str(),
//!     "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
//! );
//! assert_eq!(authorization.dns_record(), "ZaJgFtIV4WA0t2MzN7kbSk0sfRd2GZjaxRqaSTAK6lI");
//! ```

#![forbid(unsafe_code)]

pub mod attestation;
pub mod binding;
pub mod client;
#[cfg(any(test, feature = "harness"))]
pub mod harness;
pub mod json;
pub mod jws;
pub mod key;
pub mod media;
pub mod nonce;
pub mod problem;
pub mod renewal;
pub mod resource;
pub mod server;
pub mod status;
