// SPDX-License-Identifier: Apache-2.0

//! The key authorization a challenge is answered with (RFC 8555 section
//! 8.1): what binds a challenge to an account's key, its thumbprint
//! (RFC 7638) by atomos's one JWK ([`atomos_cryptography::jose::Jwk`]).
//!
//! An account key signs with one of JOSE's two signature algorithms, each
//! ECDSA with the digest of its curve's strength: `ES384` on P-384,
//! atomos's one classical curve (CONTRIBUTING §4), and `ES256` on P-256,
//! what every PC Client TPM offers -- a key inside a TPM signs with what
//! the TPM offers, the policy's standing exception EX-3. Every other
//! algorithm is refused where a request names it, with
//! `badSignatureAlgorithm` and these two (RFC 8555 section 6.2).

use std::fmt;

use atomos_cryptography::base64::encode_url;
use atomos_cryptography::digest::{Standard, standard};
use atomos_cryptography::jose::Jwk;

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
    use atomos_cryptography::jose::Jwk;
    use atomos_cryptography::policy::SignatureScheme;

    use super::KeyAuthorization;
    use crate::resource::Token;

    /// RFC 7515 appendix A.3's P-256 key.
    pub(crate) fn a3() -> Jwk {
        Jwk::from_point(
            SignatureScheme::EcdsaP256Sha256,
            &decode_url("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU").expect("x"),
            &decode_url("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0").expect("y"),
        )
        .expect("the appendix's key")
    }

    /// Verifies: REQ-ACME-4, REQ-ACME-5. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_8555_s_key_authorization_holds_for_the_appendix_key() {
        let key = a3();
        // RFC 7638 section 3.2's construction over RFC 7515 A.3's key, its
        // SHA-256 taken by `openssl dgst -sha256` and written by `basenc
        // --base64url`.
        assert_eq!(
            key.thumbprint().to_string(),
            "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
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
}
