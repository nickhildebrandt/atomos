// SPDX-License-Identifier: Apache-2.0

//! A MAC, where a protocol asks for one: HMAC-SHA-256 (RFC 2104), which TSIG
//! (RFC 8945 section 6) requires every implementation to have (the
//! standard's section 3.1 and EX-5). atomos's own integrity is an AEAD or a
//! signature; this is for the protocols that fix it.

use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use secrecy::ExposeSecret as _;

use crate::{policy, secret};

/// How long a MAC is, in bytes: the policy's digest's ([`policy::MAC`]).
pub const LENGTH: usize = policy::MAC.digest.length();

/// OpenSSL would not hold the secret as a key, or would not sign with it.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct Refused {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// A key a peer shares.
pub struct Key(PKey<Private>);

impl std::fmt::Debug for Key {
    /// Nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Key { .. }")
    }
}

impl Key {
    /// The key whose secret is `secret`.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not hold it.
    pub fn new(secret: &secret::Bytes) -> Result<Self, Refused> {
        let made = PKey::hmac(secret.expose_secret());
        made.map(Self).map_err(|why| Refused { why: why.into() })
    }

    /// The MAC of `message` under this key.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        let made = (|| {
            let mut signer = Signer::new(policy::MAC.digest.message_digest(), &self.0)?;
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
    use super::{Key, LENGTH, Refused};
    use crate::secret::bytes;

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
            assert_eq!(hex::encode(&mac), expected);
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
            why: openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert_eq!(said, openssl::error::ErrorStack::get().to_string());
    }
}
