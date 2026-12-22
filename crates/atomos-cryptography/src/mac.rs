// SPDX-License-Identifier: Apache-2.0

//! A MAC, where a protocol asks for one: HMAC (RFC 2104) over the digest
//! of a profile the policy names -- [`policy::MAC`], HMAC-SHA-256, which
//! TSIG (RFC 8945 section 6) requires every implementation to have; and
//! [`policy::JOURNAL_SEAL`], HMAC-SHA-256 as journald's Forward Secure
//! Sealing fixes it, keyed with each epoch's key ([`crate::fsprg`]) over the
//! parts of a journal file it seals (the standard's section 3.1 and EX-5).
//! A key is made for one profile and keeps it, so that a change of the
//! policy's MAC never reaches a format whose peer dictates its own. atomos's
//! own integrity is an AEAD or a signature; this is for the protocols that
//! fix it.

use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::sign::Signer;

use crate::policy::{self, MacProfile};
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

/// A key a peer shares, and the profile it makes its MACs with.
pub struct Key {
    /// The key, as OpenSSL holds it.
    key: PKey<Private>,
    /// The profile.
    profile: &'static MacProfile,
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
        Self::of(secret, &policy::MAC)
    }

    /// The key whose secret is `secret`, of `profile`: one of the policy's,
    /// [`policy::JOURNAL_SEAL`] for a format that fixes its own.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not hold it.
    pub fn of(
        secret: &atomos_secret::Bytes,
        profile: &'static MacProfile,
    ) -> Result<Self, Refused> {
        let made = PKey::hmac(secret.expose_secret());
        made.map(|key| Self { key, profile })
            .map_err(|why| Refused { why: why.into() })
    }

    /// The MAC of `message` under this key.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        self.sign_parts([message])
    }

    /// The MAC of `parts`, one after the other, under this key: what a
    /// format MACs where its message is not one run of bytes -- the fields
    /// of a journal file's objects journald seals, between the fields it
    /// does not.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn sign_parts<'a>(
        &self,
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Vec<u8>, Refused> {
        let made = (|| {
            let mut signer = Signer::new(self.profile.digest.message_digest(), &self.key)?;
            for part in parts {
                signer.update(part)?;
            }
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
        self.verify_parts([message], mac)
    }

    /// Whether `mac` is the MAC of `parts`, one after the other, under this
    /// key ([`Key::sign_parts`]), compared in constant time.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn verify_parts<'a>(
        &self,
        parts: impl IntoIterator<Item = &'a [u8]>,
        mac: &[u8],
    ) -> Result<bool, Refused> {
        Ok(secret::equal(&self.sign_parts(parts)?, mac))
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::bytes;

    use super::{Key, LENGTH, Refused};
    use crate::policy::{self, Digest, MacProfile};

    #[test]
    fn a_secret_of_no_bytes_is_no_key_openssl_holds() {
        // OpenSSL 3 refuses an HMAC key of length zero, for every profile.
        for profile in [&policy::MAC, &policy::JOURNAL_SEAL] {
            let refused = Key::of(&bytes(&[]), profile).expect_err("no key");
            assert_eq!(refused.why.to_string(), "OpenSSL error");
        }
        assert!(Key::new(&bytes(&[])).is_err());
    }

    #[test]
    fn a_key_makes_its_macs_with_its_own_profile_whatever_the_policy_s_is() {
        /// A profile other than the policy's.
        static WIDER: MacProfile = MacProfile {
            digest: Digest::Sha384,
        };
        let secret = bytes(b"a shared secret");
        let wider = Key::of(&secret, &WIDER).expect("a key");
        let mac = wider.sign(b"m").expect("signed");
        assert_eq!(mac.len(), 48);
        assert_eq!(wider.verify(b"m", &mac).ok(), Some(true));
        // journald's seal is HMAC-SHA-256, as its format fixes it: RFC
        // 4231's first case, whatever the policy's MAC becomes.
        let sealed = Key::of(&bytes(&[0x0b; 20]), &policy::JOURNAL_SEAL)
            .expect("a key")
            .sign(b"Hi There")
            .expect("signed");
        assert_eq!(
            hex::encode(sealed),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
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
            assert_eq!(hex::encode(&mac), expected);
            assert_eq!(key.verify(message, &mac).ok(), Some(true));
            let mut forged = mac.clone();
            forged[LENGTH - 1] ^= 1;
            assert_eq!(key.verify(message, &forged).ok(), Some(false));
            assert_eq!(key.verify(message, &mac[..LENGTH - 1]).ok(), Some(false));
            // The same message in parts, however it is cut, is the same
            // MAC; the parts in another order are another.
            let (head, tail) = message.split_at(message.len() / 2);
            assert_eq!(key.sign_parts([head, b"", tail]).ok(), Some(mac.clone()));
            assert_eq!(key.verify_parts([head, tail], &mac).ok(), Some(true));
            assert_eq!(key.verify_parts([tail, head], &mac).ok(), Some(false));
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
