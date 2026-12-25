// SPDX-License-Identifier: Apache-2.0

//! A MAC, where a protocol asks for one: HMAC (RFC 2104) over the digest
//! the policy names, [`policy::MAC`] -- HMAC-SHA-256, which TSIG (RFC 8945
//! section 6) requires every implementation to have. atomos's own integrity
//! is an AEAD or a signature; this is for the protocols that fix it.

use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::sign::Signer;

use crate::policy;
use crate::secret;

/// How long a MAC of the policy's profile is, in bytes ([`policy::MAC`]).
pub const LENGTH: usize = policy::MAC.digest.length();

/// OpenSSL would not hold the secret as a key, or would not sign with it.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct Refused {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// A key a peer shares.
pub struct Key {
    /// The key, as OpenSSL holds it.
    key: PKey<Private>,
}

impl std::fmt::Debug for Key {
    /// Nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Key { .. }")
    }
}

impl Key {
    /// The key whose secret is `secret`, of the policy's profile
    /// ([`policy::MAC`]).
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not hold it.
    pub fn new(secret: &atomos_secret::Bytes) -> Result<Self, Refused> {
        PKey::hmac(secret.expose_secret())
            .map(|key| Self { key })
            .map_err(|why| Refused { why: why.into() })
    }

    /// The MAC of `message` under this key.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        let made = (|| {
            let mut signer = Signer::new(policy::MAC.digest.message_digest(), &self.key)?;
            signer.update(message)?;
            signer.sign_to_vec()
        })();
        made.map_err(|why| Refused { why: why.into() })
    }

    /// Whether `mac` is the MAC of `message` under this key, compared in
    /// constant time.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn verify(&self, message: &[u8], mac: &[u8]) -> Result<bool, Refused> {
        Ok(secret::equal(&self.sign(message)?, mac))
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::bytes;

    use super::{Key, LENGTH, Refused};

    #[test]
    fn a_secret_of_no_bytes_is_no_key_openssl_holds() {
        // OpenSSL 3 refuses an HMAC key of length zero.
        let refused = Key::new(&bytes(&[])).expect_err("no key");
        assert_eq!(refused.why.to_string(), "OpenSSL error");
    }

    #[test]
    fn rfc_4231_s_first_two_cases_come_out_and_verify() {
        // Section 4.2 and 4.3: HMAC-SHA-256.
        for (key, message, expected) in [
            (
                &[0x0b; 20][..],
                &b"Hi There"[..],
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
        ] {
            let key = Key::new(&bytes(key)).expect("a key");
            let mac = key.sign(message).expect("signed");
            assert_eq!(mac.len(), LENGTH);
            assert_eq!(atomos_hexadecimal::encode(&mac), expected);
            assert_eq!(key.verify(message, &mac).ok(), Some(true));
            let mut forged = mac.clone();
            forged[LENGTH - 1] ^= 1;
            assert_eq!(key.verify(message, &forged).ok(), Some(false));
            assert_eq!(key.verify(message, &mac[..LENGTH - 1]).ok(), Some(false));
        }
    }

    #[test]
    fn a_key_says_nothing_of_its_secret() {
        let key = Key::new(&bytes(b"a shared secret")).expect("a key");
        assert_eq!(format!("{key:?}"), "Key { .. }");
        let said = Refused {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert_eq!(said, atomos_openssl::error::ErrorStack::get().to_string());
    }
}
